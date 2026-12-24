/* Device-tier encrypted queue of ciphertext envelopes received while locked.
 * Entries contain only already-encrypted transport envelopes and their host
 * id; they are decrypted/processed after PIN unlock. */
#include "locked_inbox.h"
#include "../fmt_util.h"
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
    size_t len = 0;
    char *buf = secure_storage_read(SEC_TIER_DEVICE, LOCKED_INBOX_FILE, &len);
    if (!buf) {
        g_app.locked_inbox_corrupt = true;
        g_app.storage_error = true;
        hal_log("Lock", "Locked inbox unreadable/corrupt; refusing overwrite");
        return false;
    }
    bool doc_ok = false;
    if (len >= 2) {
        size_t i = 0;
        while (i < len && (unsigned char)buf[i] <= ' ') i++;
        size_t j = len;
        while (j > i && (unsigned char)buf[j - 1] <= ' ') j--;
        doc_ok = i < j && buf[i] == '[' && buf[j - 1] == ']';
    }
    if (!doc_ok) {
        secure_storage_free(buf, len);
        g_app.locked_inbox_corrupt = true;
        g_app.storage_error = true;
        hal_log("Lock", "Locked inbox malformed; refusing overwrite");
        return false;
    }
    const char *p = buf;
    while (g_app.locked_inbox_count < MAX_LOCKED_INBOX) {
        hal_cooperate();
        const char *env_str = strstr(p, "\"env\":\"");
        if (!env_str) break;
        env_str += 7;
        const char *env_end = strchr(env_str, '"');
        if (!env_end) break;
        const char *host_str = strstr(env_end, "\"host\":\"");
        if (!host_str) break;
        host_str += 8;
        const char *host_end = strchr(host_str, '"');
        if (!host_end) break;

        size_t elen = (size_t)(env_end - env_str);
        size_t hlen = (size_t)(host_end - host_str);
        const char *ts_str = strstr(host_end, "\"ts\":");
        if (!valid_envelope_range(env_str, elen) ||
            !valid_host_range(host_str, hlen)) {
            p = host_end + 1;
            continue;
        }
        locked_inbox_entry_t *e = &g_app.locked_inbox[g_app.locked_inbox_count];
        memset(e, 0, sizeof(*e));
        memcpy(e->envelope, env_str, elen);
        e->envelope[elen] = '\0';
        memcpy(e->host_id, host_str, hlen);
        e->host_id[hlen] = '\0';
        if (ts_str) {
            int64_t ts_ll = 0;
            if (osm_parse_i64(ts_str + 5, &ts_ll, NULL))
                e->ts = (time_t)ts_ll;
        }
        g_app.locked_inbox_count++;
        p = host_end + 1;
    }
    bool bad_entries = (g_app.locked_inbox_count == 0 &&
                        strstr(buf, "\"env\":") != NULL);
    secure_storage_free(buf, len);
    if (bad_entries) {
        g_app.locked_inbox_count = 0;
        g_app.locked_inbox_corrupt = true;
        g_app.storage_error = true;
        hal_log("Lock", "Locked inbox contained no valid entries; refusing overwrite");
        return false;
    }
    return true;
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
    size_t buf_size = 64 + (size_t)g_app.locked_inbox_count *
                      (MAX_LOCKED_ENVELOPE_LEN + HOST_ID_LEN + 64);
    char *buf = malloc(buf_size);
    if (!buf) { g_app.storage_error = true; return false; }
    int pos = 0;
    pos += snprintf(buf + pos, buf_size - (size_t)pos, "[\n");
    for (uint32_t i = 0; i < g_app.locked_inbox_count; i++) {
        hal_cooperate();
        locked_inbox_entry_t *e = &g_app.locked_inbox[i];
        char tsbuf[24];
        osm_i64_to_dec((int64_t)(e->ts ? e->ts : hal_time_now()),
                       tsbuf, sizeof(tsbuf));
        pos += snprintf(buf + pos, buf_size - (size_t)pos,
            "  {\"env\":\"%s\",\"host\":\"%s\",\"ts\":%s}%s\n",
            e->envelope, e->host_id, tsbuf,
            (i + 1 < g_app.locked_inbox_count) ? "," : "");
        if (pos >= (int)buf_size - 4) break;
    }
    pos += snprintf(buf + pos, buf_size - (size_t)pos, "]\n");
    bool ok = secure_storage_write(SEC_TIER_DEVICE, LOCKED_INBOX_FILE, buf,
                                   (size_t)pos);
    if (!ok) g_app.storage_error = true;
    secure_storage_free(buf, buf_size);
    return ok;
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
