/* Device-tier encrypted queue of ciphertext envelopes received while locked.
 * Entries contain only already-encrypted transport envelopes and their host
 * id; they are decrypted/processed after PIN unlock. */
#include "locked_inbox.h"
#include "../crypto.h"
#include "../json_stream.h"
#include "../json_flat.h"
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

typedef struct {
    locked_inbox_entry_t *out;
} locked_parse_ctx_t;

static bool locked_inbox_parse_record(void *ctx,
                                      const json_flat_field_t *fields,
                                      size_t field_count)
{
    locked_parse_ctx_t *pctx = (locked_parse_ctx_t *)ctx;
    if (!pctx || !pctx->out || field_count != 3) return false;
    locked_inbox_entry_t rec;
    memset(&rec, 0, sizeof(rec));
    bool have_env = false, have_host = false, have_ts = false;
    for (size_t i = 0; i < field_count; i++) {
        const json_flat_field_t *f = &fields[i];
        if (f->key_len == 3 && memcmp(f->key, "env", 3) == 0) {
            if (have_env || f->type != JSON_FLAT_STRING ||
                !valid_envelope_range(f->value, f->value_len) ||
                f->value_len >= sizeof(rec.envelope))
                return false;
            memcpy(rec.envelope, f->value, f->value_len);
            rec.envelope[f->value_len] = '\0';
            have_env = true;
        } else if (f->key_len == 4 && memcmp(f->key, "host", 4) == 0) {
            if (have_host || f->type != JSON_FLAT_STRING ||
                !valid_host_range(f->value, f->value_len) ||
                f->value_len >= sizeof(rec.host_id))
                return false;
            memcpy(rec.host_id, f->value, f->value_len);
            rec.host_id[f->value_len] = '\0';
            have_host = true;
        } else if (f->key_len == 2 && memcmp(f->key, "ts", 2) == 0) {
            int64_t ts = 0;
            if (have_ts || !json_flat_to_i64(f, &ts)) return false;
            rec.ts = (time_t)ts;
            have_ts = true;
        } else {
            return false;
        }
    }
    if (!have_env || !have_host || !have_ts) return false;
    *pctx->out = rec;
    return true;
}

static const char *trim_line_span(const char *line, size_t len, size_t *out_len,
                                  bool *trailing_comma)
{
    const char *s = line;
    const char *e = line + len;
    while (s < e && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n'))
        s++;
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' ||
                     e[-1] == '\n'))
        e--;
    bool comma = false;
    if (e > s && e[-1] == ',') {
        comma = true;
        e--;
        while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' ||
                         e[-1] == '\n'))
            e--;
    }
    *out_len = (size_t)(e - s);
    *trailing_comma = comma;
    return s;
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
    bool read_err = false, malformed = false;
    bool started = false, closed = false, after_object = false;
    bool prev_comma = false;
    for (;;) {
        size_t len = 0;
        int rr = secure_storage_line_reader_next(&lr, line, cap, &len);
        if (rr == 0) break;
        if (rr == -1) { read_err = true; break; }
        if (rr == -2) { malformed = true; break; }
        bool had_comma = false;
        size_t tlen = 0;
        const char *p = trim_line_span(line, len, &tlen, &had_comma);
        if (tlen == 0) {
            if (had_comma) { malformed = true; break; }
            continue;
        }
        if (!started) {
            if (had_comma || tlen != 1 || p[0] != '[') {
                malformed = true;
                break;
            }
            started = true;
            continue;
        }
        if (closed) { malformed = true; break; }
        if (p[0] == ']') {
            if (tlen != 1 || had_comma || (after_object && prev_comma)) {
                malformed = true;
                break;
            }
            closed = true;
            continue;
        }
        if (after_object && !prev_comma) { malformed = true; break; }
        if (g_app.locked_inbox_count >= MAX_LOCKED_INBOX) {
            malformed = true;
            break;
        }
        locked_inbox_entry_t rec;
        locked_parse_ctx_t ctx = { .out = &rec };
        if (!json_flat_parse_object(p, tlen, locked_inbox_parse_record, &ctx)) {
            malformed = true;
            break;
        }
        g_app.locked_inbox[g_app.locked_inbox_count++] = rec;
        after_object = true;
        prev_comma = had_comma;
    }
    if (!read_err && !malformed)
        read_err = !secure_storage_reader_finish(r);
    secure_storage_line_reader_wipe(&lr);
    crypto_wipe(line, cap);
    free(line);
    secure_storage_reader_close(r);

    if (read_err || malformed || !started || !closed ||
        (after_object && prev_comma)) {
        memset(g_app.locked_inbox, 0, sizeof(g_app.locked_inbox));
        g_app.locked_inbox_count = 0;
        g_app.locked_inbox_corrupt = true;
        g_app.storage_error = true;
        hal_log("Lock", read_err
                ? "Locked inbox unreadable/corrupt; refusing overwrite"
                : "Locked inbox malformed; refusing overwrite");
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

static bool persist_empty_inbox(void)
{
    if (!secure_storage_exists(SEC_TIER_DEVICE, LOCKED_INBOX_FILE))
        return true;
    if (secure_storage_remove(SEC_TIER_DEVICE, LOCKED_INBOX_FILE))
        return true;
    /* If remove fails, atomically replacing with a valid empty list still
     * prevents a reboot from replaying already-processed envelopes. */
    static const char empty[] = "[\n]\n";
    if (secure_storage_write(SEC_TIER_DEVICE, LOCKED_INBOX_FILE,
                             empty, sizeof(empty) - 1)) {
        hal_log("Lock", "Locked inbox emptied by rewrite after remove failure");
        return true;
    }
    return false;
}

bool locked_inbox_save(void)
{
    if (g_app.locked_inbox_corrupt) {
        hal_log("Lock", "Refusing to overwrite corrupted locked inbox");
        g_app.storage_error = true;
        return false;
    }
    if (g_app.locked_inbox_count == 0) {
        if (!persist_empty_inbox()) {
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

bool locked_inbox_clear(void)
{
    crypto_wipe(g_app.locked_inbox, sizeof(g_app.locked_inbox));
    g_app.locked_inbox_count = 0;
    if (!persist_empty_inbox()) {
        g_app.locked_inbox_corrupt = true;
        g_app.storage_error = true;
        hal_log("Lock", "Could not clear locked inbox file");
        return false;
    }
    g_app.locked_inbox_corrupt = false;
    return true;
}
