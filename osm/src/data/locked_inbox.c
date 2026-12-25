/* Device-tier encrypted queue of ciphertext envelopes received while locked.
 * Entries contain only already-encrypted transport envelopes and their host
 * id; they are decrypted/processed after PIN unlock. */
#include "locked_inbox.h"
#include "../crypto.h"
#include "../json_stream.h"
#include "../security/secure_storage.h"
#include "../hal/hal_time.h"
#include "../hal/hal_coop.h"
#include "../hal/hal_log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOCKED_INBOX_FILE "data_locked_inbox.json"

/* Envelopes are ASCII protocol strings (prefixes, base64url recipient and
 * base64 ciphertext). Reject characters that would corrupt the JSON-ish
 * device-tier file or cannot be a valid envelope. */
static bool valid_envelope_range(const char *s, size_t len)
{
    if (!s || len == 0 || len >= MAX_LOCKED_ENVELOPE_LEN) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x21 || c > 0x7E || c == '"' || c == '\\') return false;
    }
    return true;
}

static bool valid_host_range(const char *s, size_t len)
{
    if (!s || len == 0 || len >= HOST_ID_LEN) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x21 || c > 0x7E || c == '"' || c == '\\') return false;
    }
    return true;
}

static bool valid_envelope_text(const char *s)
{
    return s && valid_envelope_range(s, strlen(s));
}

static bool valid_host_text(const char *s)
{
    return s && valid_host_range(s, strlen(s));
}

bool locked_inbox_load(void)
{
    g_app.locked_inbox_count = 0;
    g_app.locked_inbox_corrupt = false;
    if (!secure_storage_exists(SEC_TIER_DEVICE, LOCKED_INBOX_FILE))
        return true;
    secure_storage_reader_t *r =
        secure_storage_reader_open(SEC_TIER_DEVICE, LOCKED_INBOX_FILE, NULL);
    if (!r) {
        g_app.locked_inbox_corrupt = true;
        g_app.storage_error = true;
        hal_log("Lock", "Locked inbox unreadable/corrupt; refusing overwrite");
        return false;
    }
    const size_t cap = MAX_LOCKED_ENVELOPE_LEN + HOST_ID_LEN + 128;
    char *line = malloc(cap);
    if (!line) {
        secure_storage_reader_close(r);
        g_app.locked_inbox_corrupt = true;
        g_app.storage_error = true;
        return false;
    }
    secure_storage_line_reader_t lr;
    secure_storage_line_reader_init(&lr, r);
    bool read_err = false, line_overflow = false;
    bool have_first = false;
    char first_ch = '\0', last_ch = '\0';
    bool saw_env = false;
    for (;;) {
        size_t len = 0;
        int rr = secure_storage_line_reader_next(&lr, line, cap, &len);
        if (rr == 0) break;
        if (rr == -1) { read_err = true; break; }
        if (rr == -2) { line_overflow = true; break; }
        for (size_t i = 0; i < len; i++) {
            unsigned char c = (unsigned char)line[i];
            if (c <= ' ') continue;
            if (!have_first) { first_ch = (char)c; have_first = true; }
            last_ch = (char)c;
        }
        if (strstr(line, "\"env\":")) saw_env = true;
        if (g_app.locked_inbox_count >= MAX_LOCKED_INBOX) continue;

        const char *line_end = line + len;
        const char *env_tag = strstr(line, "\"env\":\"");
        if (!env_tag) continue;
        const char *env_str = env_tag + 7;
        const char *env_end = memchr(env_str, '"',
                                     (size_t)(line_end - env_str));
        if (!env_end) continue;
        const char *host_tag = strstr(env_end, "\"host\":\"");
        if (!host_tag || host_tag >= line_end) continue;
        const char *host_str = host_tag + 8;
        const char *host_end = memchr(host_str, '"',
                                      (size_t)(line_end - host_str));
        if (!host_end) continue;
        size_t elen = (size_t)(env_end - env_str);
        size_t hlen = (size_t)(host_end - host_str);
        if (!valid_envelope_range(env_str, elen) ||
            !valid_host_range(host_str, hlen))
            continue;
        const char *ts_str = strstr(host_end, "\"ts\":");
        if (ts_str && ts_str >= line_end) ts_str = NULL;
        locked_inbox_entry_t *e =
            &g_app.locked_inbox[g_app.locked_inbox_count];
        memset(e, 0, sizeof(*e));
        memcpy(e->envelope, env_str, elen);
        e->envelope[elen] = '\0';
        memcpy(e->host_id, host_str, hlen);
        e->host_id[hlen] = '\0';
        if (ts_str) {
            long long ts_ll = 0;
            if (sscanf(ts_str, "\"ts\":%lld", &ts_ll) == 1)
                e->ts = (time_t)ts_ll;
        }
        g_app.locked_inbox_count++;
    }
    if (!read_err && !line_overflow)
        read_err = !secure_storage_reader_finish(r);
    secure_storage_line_reader_wipe(&lr);
    crypto_wipe(line, cap);
    free(line);
    secure_storage_reader_close(r);

    if (read_err) {
        g_app.locked_inbox_count = 0;
        g_app.locked_inbox_corrupt = true;
        g_app.storage_error = true;
        hal_log("Lock", "Locked inbox unreadable/corrupt; refusing overwrite");
        return false;
    }
    bool doc_ok = have_first && first_ch == '[' && last_ch == ']';
    if (line_overflow || !doc_ok) {
        g_app.locked_inbox_count = 0;
        g_app.locked_inbox_corrupt = true;
        g_app.storage_error = true;
        hal_log("Lock", "Locked inbox malformed; refusing overwrite");
        return false;
    }
    if (g_app.locked_inbox_count == 0 && saw_env) {
        g_app.locked_inbox_count = 0;
        g_app.locked_inbox_corrupt = true;
        g_app.storage_error = true;
        hal_log("Lock", "Locked inbox contained no valid entries; refusing overwrite");
        return false;
    }
    return true;
}

#define LOCKED_INBOX_JSON_MAX_BYTES (2u * 1024u * 1024u)
typedef struct { size_t total; } locked_count_sink_t;

static bool locked_count_write(void *ctx, const char *data, size_t len)
{
    (void)data;
    locked_count_sink_t *c = (locked_count_sink_t *)ctx;
    if (len > (size_t)LOCKED_INBOX_JSON_MAX_BYTES - c->total) return false;
    c->total += len;
    return true;
}

static bool locked_file_write(void *ctx, const char *data, size_t len)
{
    return secure_storage_writer_write((secure_storage_writer_t *)ctx,
                                       data, len);
}

static bool locked_inbox_emit(json_stream_write_fn write, void *ctx,
                              time_t fallback_ts)
{
    json_stream_t o;
    json_stream_init(&o, write, ctx);
    json_stream_puts(&o, "[\n");
    for (uint32_t i = 0; i < g_app.locked_inbox_count && o.ok; i++) {
        hal_cooperate();
        locked_inbox_entry_t *e = &g_app.locked_inbox[i];
        json_stream_puts(&o, "  {\"env\":\"");
        json_stream_puts(&o, e->envelope);
        json_stream_puts(&o, "\",\"host\":\"");
        json_stream_puts(&o, e->host_id);
        json_stream_puts(&o, "\",\"ts\":");
        json_stream_i64(&o, (int64_t)(e->ts ? e->ts : fallback_ts));
        json_stream_putc(&o, '}');
        if (i + 1 < g_app.locked_inbox_count) json_stream_putc(&o, ',');
        json_stream_putc(&o, '\n');
    }
    json_stream_puts(&o, "]\n");
    json_stream_finish(&o);
    return o.ok;
}

bool locked_inbox_save(void)
{
    if (g_app.locked_inbox_corrupt) {
        hal_log("Lock", "Refusing to overwrite corrupted locked inbox");
        g_app.storage_error = true;
        return false;
    }
    if (g_app.locked_inbox_count == 0) {
        if (!secure_storage_exists(SEC_TIER_DEVICE, LOCKED_INBOX_FILE))
            return true;
        if (!secure_storage_remove(SEC_TIER_DEVICE, LOCKED_INBOX_FILE)) {
            g_app.storage_error = true;
            return false;
        }
        return true;
    }
    time_t fallback_ts = hal_time_now();
    locked_count_sink_t count = {0};
    if (!locked_inbox_emit(locked_count_write, &count, fallback_ts) ||
        count.total == 0 || count.total > LOCKED_INBOX_JSON_MAX_BYTES) {
        g_app.storage_error = true;
        return false;
    }
    secure_storage_writer_t *w = secure_storage_writer_open(
        SEC_TIER_DEVICE, LOCKED_INBOX_FILE, count.total);
    if (!w) {
        g_app.storage_error = true;
        return false;
    }
    bool emitted = locked_inbox_emit(locked_file_write, w, fallback_ts);
    bool ok = secure_storage_writer_finish(w);
    if (!emitted || !ok) {
        g_app.storage_error = true;
        return false;
    }
    return true;
}

bool locked_inbox_add(const char *host_id, const char *envelope)
{
    if (g_app.locked_inbox_corrupt) return false;
    if (g_app.locked_inbox_count >= MAX_LOCKED_INBOX) return false;
    if (!valid_envelope_text(envelope)) return false;
    if (!valid_host_text(host_id)) return false;
    locked_inbox_entry_t *e =
        &g_app.locked_inbox[g_app.locked_inbox_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->envelope, sizeof(e->envelope), "%s", envelope);
    snprintf(e->host_id, sizeof(e->host_id), "%s", host_id ? host_id : "");
    e->ts = hal_time_now();
    return true;
}

void locked_inbox_clear(void)
{
    memset(g_app.locked_inbox, 0, sizeof(g_app.locked_inbox));
    g_app.locked_inbox_count = 0;
    if (secure_storage_exists(SEC_TIER_DEVICE, LOCKED_INBOX_FILE) &&
        !secure_storage_remove(SEC_TIER_DEVICE, LOCKED_INBOX_FILE)) {
        g_app.locked_inbox_corrupt = true;
        g_app.storage_error = true;
        hal_log("Lock", "Could not remove locked inbox file");
        return;
    }
    g_app.locked_inbox_corrupt = false;
}
