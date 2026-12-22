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

        locked_inbox_entry_t *e = &g_app.locked_inbox[g_app.locked_inbox_count];
        memset(e, 0, sizeof(*e));
        size_t elen = (size_t)(env_end - env_str);
        if (elen >= sizeof(e->envelope)) elen = sizeof(e->envelope) - 1;
        memcpy(e->envelope, env_str, elen);
        size_t hlen = (size_t)(host_end - host_str);
        if (hlen >= sizeof(e->host_id)) hlen = sizeof(e->host_id) - 1;
        memcpy(e->host_id, host_str, hlen);
        const char *ts_str = strstr(host_end, "\"ts\":");
        if (ts_str) sscanf(ts_str, "\"ts\":%ld", (long *)&e->ts);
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
    if (!buf) return;
    int pos = 0;
    pos += snprintf(buf + pos, buf_size - (size_t)pos, "[\n");
    for (uint32_t i = 0; i < g_app.locked_inbox_count; i++) {
        locked_inbox_entry_t *e = &g_app.locked_inbox[i];
        pos += snprintf(buf + pos, buf_size - (size_t)pos,
            "  {\"env\":\"%s\",\"host\":\"%s\",\"ts\":%ld}%s\n",
            e->envelope, e->host_id, (long)(e->ts ? e->ts : hal_time_now()),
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
    if (!envelope || g_app.locked_inbox_count >= MAX_LOCKED_INBOX) return false;
    if (strlen(envelope) >= MAX_LOCKED_ENVELOPE_LEN) return false;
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
