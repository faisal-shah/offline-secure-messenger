/* Device-tier encrypted queue of ciphertext envelopes received while locked.
 * Entries contain only already-encrypted transport envelopes and their host
 * id; they are decrypted/processed after PIN unlock. */
#include "locked_inbox.h"
#include "../security/secure_storage.h"
#include "../hal/hal_time.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOCKED_INBOX_FILE "data_locked_inbox.json"

/* Envelopes are ASCII protocol strings (prefixes, base64url recipient and
 * base64 ciphertext). Reject characters that would corrupt the JSON-ish
 * device-tier file or cannot be a valid envelope. */
static bool valid_envelope_text(const char *s)
{
    if (!s || !s[0]) return false;
    size_t len = strlen(s);
    if (len >= MAX_LOCKED_ENVELOPE_LEN) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x21 || c > 0x7E || c == '"' || c == '\\') return false;
    }
    return true;
}

static bool valid_host_text(const char *s)
{
    if (!s || !s[0]) return false;
    size_t len = strlen(s);
    if (len >= HOST_ID_LEN) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x21 || c > 0x7E || c == '"' || c == '\\') return false;
    }
    return true;
}

void locked_inbox_load(void)
{
    g_app.locked_inbox_count = 0;
    size_t len = 0;
    char *buf = secure_storage_read(SEC_TIER_DEVICE, LOCKED_INBOX_FILE, &len);
    if (!buf) return;
    const char *p = buf;
    while (g_app.locked_inbox_count < MAX_LOCKED_INBOX) {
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
        char env_tmp[MAX_LOCKED_ENVELOPE_LEN];
        char host_tmp[HOST_ID_LEN];
        if (elen >= sizeof(env_tmp) || hlen >= sizeof(host_tmp)) break;
        memcpy(env_tmp, env_str, elen);
        env_tmp[elen] = '\0';
        memcpy(host_tmp, host_str, hlen);
        host_tmp[hlen] = '\0';
        if (!valid_envelope_text(env_tmp) || !valid_host_text(host_tmp)) {
            p = host_end + 1;
            continue;
        }
        locked_inbox_entry_t *e = &g_app.locked_inbox[g_app.locked_inbox_count];
        memset(e, 0, sizeof(*e));
        memcpy(e->envelope, env_tmp, elen + 1);
        memcpy(e->host_id, host_tmp, hlen + 1);
        if (ts_str) {
            long long ts_ll = 0;
            if (sscanf(ts_str, "\"ts\":%lld", &ts_ll) == 1)
                e->ts = (time_t)ts_ll;
        }
        g_app.locked_inbox_count++;
        p = host_end + 1;
    }
    secure_storage_free(buf, len);
}

void locked_inbox_save(void)
{
    if (g_app.locked_inbox_count == 0) {
        secure_storage_remove(SEC_TIER_DEVICE, LOCKED_INBOX_FILE);
        return;
    }
    size_t buf_size = 64 + (size_t)g_app.locked_inbox_count *
                      (MAX_LOCKED_ENVELOPE_LEN + HOST_ID_LEN + 64);
    char *buf = malloc(buf_size);
    if (!buf) { g_app.storage_error = true; return; }
    int pos = 0;
    pos += snprintf(buf + pos, buf_size - (size_t)pos, "[\n");
    for (uint32_t i = 0; i < g_app.locked_inbox_count; i++) {
        locked_inbox_entry_t *e = &g_app.locked_inbox[i];
        pos += snprintf(buf + pos, buf_size - (size_t)pos,
            "  {\"env\":\"%s\",\"host\":\"%s\",\"ts\":%lld}%s\n",
            e->envelope, e->host_id,
            (long long)(e->ts ? e->ts : hal_time_now()),
            (i + 1 < g_app.locked_inbox_count) ? "," : "");
        if (pos >= (int)buf_size - 4) break;
    }
    pos += snprintf(buf + pos, buf_size - (size_t)pos, "]\n");
    if (!secure_storage_write(SEC_TIER_DEVICE, LOCKED_INBOX_FILE, buf,
                              (size_t)pos))
        g_app.storage_error = true;
    secure_storage_free(buf, buf_size);
}

bool locked_inbox_add(const char *host_id, const char *envelope)
{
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
    secure_storage_remove(SEC_TIER_DEVICE, LOCKED_INBOX_FILE);
}
