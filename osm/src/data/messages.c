#include "messages.h"
#include "../fmt_util.h"
#include "../crypto.h"
#include "../data/contacts.h"
#include "../security/secure_storage.h"
#include "../hal/hal_storage.h"
#include "../hal/hal_sd.h"
#include "../hal/hal_time.h"
#include "../hal/hal_log.h"
#include "../hal/hal_coop.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define MESSAGES_FILE "data_messages.json"
#define MESSAGES_SD_FILE "osm_messages.dat"

/* Simple JSON escape: just strip quotes from plaintext for safety */
static void json_escape(char *dst, const char *src, size_t max)
{
    size_t j = 0;
    for (size_t i = 0; src[i] && j < max - 1; i++) {
        if (src[i] == '"') { if (j + 2 < max) { dst[j++] = '\\'; dst[j++] = '"'; } }
        else if (src[i] == '\\') { if (j + 2 < max) { dst[j++] = '\\'; dst[j++] = '\\'; } }
        else if (src[i] == '\n') { if (j + 2 < max) { dst[j++] = '\\'; dst[j++] = 'n'; } }
        else dst[j++] = src[i];
    }
    dst[j] = '\0';
}

static void json_unescape(char *dst, const char *src, size_t max)
{
    size_t j = 0;
    for (size_t i = 0; src[i] && j < max - 1; i++) {
        if (src[i] == '\\' && src[i+1]) {
            i++;
            if (src[i] == 'n') dst[j++] = '\n';
            else if (src[i] == '"') dst[j++] = '"';
            else if (src[i] == '\\') dst[j++] = '\\';
            else dst[j++] = src[i];
        } else {
            dst[j++] = src[i];
        }
    }
    dst[j] = '\0';
}

static void messages_hash_ciphertext(const char *ciphertext, uint8_t out[16])
{
    uint8_t digest[64];
    crypto_sha512_ctx_t ctx;
    crypto_sha512_init(&ctx);
    if (ciphertext) crypto_sha512_update(&ctx, ciphertext, strlen(ciphertext));
    crypto_sha512_final(&ctx, digest);
    memcpy(out, digest, 16);
    crypto_wipe(digest, sizeof(digest));
}

void messages_set_ciphertext_hash(message_t *m, const char *ciphertext)
{
    if (!m) return;
    if (!ciphertext || !ciphertext[0]) {
        memset(m->ct_hash, 0, sizeof(m->ct_hash));
        return;
    }
    messages_hash_ciphertext(ciphertext, m->ct_hash);
}

bool messages_ciphertext_hash_matches(const message_t *m, const char *ciphertext)
{
    if (!m || !ciphertext || !ciphertext[0]) return false;
    uint8_t h[16];
    messages_hash_ciphertext(ciphertext, h);
    bool eq = memcmp(m->ct_hash, h, sizeof(h)) == 0;
    crypto_wipe(h, sizeof(h));
    return eq;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void messages_parse_hash(const char *base, uint8_t out[16])
{
    const char *p = strstr(base, "\"ch\":\"");
    if (!p) return;
    p += 6;
    for (size_t i = 0; i < 16; i++) {
        int hi = hex_nibble(p[i * 2]);
        int lo = hex_nibble(p[i * 2 + 1]);
        if (hi < 0 || lo < 0) { memset(out, 0, 16); return; }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
}

static uint32_t messages_revision_of(const char *buf)
{
    if (!buf) return 0;
    const char *p = strstr(buf, "\"rev\":");
    if (!p) return 0;
    p += 6;
    while (*p == ' ' || *p == '\t') p++;
    if (*p < '0' || *p > '9') return 0;
    uint64_t v = 0;
    while (*p >= '0' && *p <= '9') {
        uint32_t d = (uint32_t)(*p - '0');
        if (v > (uint64_t)((UINT32_MAX - d) / 10)) return 0;
        v = v * 10 + d;
        p++;
    }
    return (uint32_t)v;
}

static void messages_parse(const char *buf, char *raw, size_t raw_cap)
{
    const char *p = buf;
    while (g_app.message_count < MAX_MESSAGES) {
        hal_cooperate();
        const char *id_str = strstr(p, "\"id\":");
        if (!id_str) break;

        message_t *m = &g_app.messages[g_app.message_count];
        memset(m, 0, sizeof(*m));

        sscanf(id_str, "\"id\":%u", &m->id);

        const char *cid_str = strstr(id_str, "\"cid\":");
        if (cid_str) sscanf(cid_str, "\"cid\":%u", &m->contact_id);

        const char *dir_str = strstr(id_str, "\"dir\":");
        if (dir_str) {
            int d = 0;
            if (sscanf(dir_str, "\"dir\":%d", &d) == 1 &&
                (d == MSG_SENT || d == MSG_RECEIVED))
                m->direction = (msg_direction_t)d;
        }

        const char *ts_str = strstr(id_str, "\"ts\":");
        if (ts_str) {
            int64_t ts_ll = 0;
            if (osm_parse_i64(ts_str + 5, &ts_ll, NULL))
                m->timestamp = (time_t)ts_ll;
        }

        const char *txt_str = strstr(id_str, "\"text\":\"");
        if (txt_str && raw && raw_cap > 1) {
            txt_str += 8;
            /* Find closing quote (handle escaped quotes) */
            size_t j = 0;
            for (size_t i = 0; txt_str[i] && j < raw_cap - 1; i++) {
                if (txt_str[i] == '\\' && txt_str[i + 1]) {
                    raw[j++] = txt_str[i++];
                    if (j < raw_cap - 1) raw[j++] = txt_str[i];
                } else if (txt_str[i] == '"') {
                    break;
                } else {
                    raw[j++] = txt_str[i];
                }
            }
            raw[j] = '\0';
            json_unescape(m->plaintext, raw, MAX_TEXT_LEN);
        }

        messages_parse_hash(id_str, m->ct_hash);

        if (m->id >= g_app.next_message_id)
            g_app.next_message_id = m->id + 1;

        g_app.message_count++;
        p = id_str + 5;
    }
}

static void messages_reset_state(void)
{
    memset(g_app.messages, 0, sizeof(g_app.messages));
    g_app.message_count = 0;
    g_app.message_revision = 0;
    g_app.next_message_id = 1;
}

static bool messages_doc_valid(const char *buf, size_t len)
{
    if (!buf || len < 4) return false;
    size_t i = 0;
    while (i < len && (unsigned char)buf[i] <= ' ') i++;
    size_t j = len;
    while (j > i && (unsigned char)buf[j - 1] <= ' ') j--;
    return i < j && buf[i] == '{' && buf[j - 1] == '}' &&
           strstr(buf, "\"messages\":") != NULL;
}

static bool messages_parse_buffer(const char *buf, size_t len)
{
    if (!messages_doc_valid(buf, len)) return false;
    char *raw = malloc(MAX_TEXT_LEN);
    if (!raw) {
        g_app.storage_error = true;
        return false;
    }
    messages_parse(buf, raw, MAX_TEXT_LEN);
    secure_storage_free(raw, MAX_TEXT_LEN);
    if (g_app.message_count == 0 && strstr(buf, "\"id\":") != NULL)
        return false;
    return true;
}

static bool messages_parse_internal_ram(void)
{
    size_t len = 0;
    if (!secure_storage_exists(SEC_TIER_VAULT, MESSAGES_FILE))
        return false;
    char *internal = secure_storage_read(SEC_TIER_VAULT, MESSAGES_FILE, &len);
    if (!internal) return false;
    messages_reset_state();
    if (!messages_parse_buffer(internal, len)) {
        messages_reset_state();
        secure_storage_free(internal, len);
        return false;
    }
    g_app.message_revision = messages_revision_of(internal);
    secure_storage_free(internal, len);
    return true;
}

bool messages_load(void)
{
    messages_reset_state();
    bool internal_present =
        secure_storage_exists(SEC_TIER_VAULT, MESSAGES_FILE);
    bool internal_valid = false;
    bool have_internal_data = false;
    uint32_t internal_rev = 0;

    /* Keep only one decrypted history buffer in RAM at a time: parse internal
     * first, free it, then inspect SD. On a 2 MB PSRAM build two 557 KB JSON
     * copies would otherwise exceed the budget together with g_app. */
    if (internal_present) {
        size_t internal_len = 0;
        char *internal = secure_storage_read(SEC_TIER_VAULT, MESSAGES_FILE,
                                             &internal_len);
        if (internal && messages_parse_buffer(internal, internal_len)) {
            internal_rev = messages_revision_of(internal);
            g_app.message_revision = internal_rev;
            internal_valid = true;
            have_internal_data = true;
        } else if (internal) {
            hal_log("Messages", "WARNING: internal history corrupt or unreadable");
            messages_reset_state();
        } else {
            hal_log("Messages", "WARNING: internal history read failed");
        }
        if (internal) secure_storage_free(internal, internal_len);
    }

    bool sd_file = hal_sd_is_mounted() &&
                   secure_storage_sd_exists(MESSAGES_SD_FILE);
    bool adopted_sd = false;
    if (!sd_file) {
        if (!internal_valid && internal_present)
            return false;
        return true;
    }

    bool sd_invalid = false;
    size_t sd_len = 0;
    char *sd = secure_storage_read_sd(MESSAGES_SD_FILE, &sd_len);
    if (!sd) {
        sd_invalid = true;
        hal_log("SD", have_internal_data
                ? "Messages archive failed integrity check; using internal mirror"
                : "Messages archive failed integrity check; internal copy unavailable");
    } else if (!messages_doc_valid(sd, sd_len)) {
        sd_invalid = true;
        hal_log("SD", "Messages archive malformed; ignoring SD mirror");
    } else {
        uint32_t sd_rev = messages_revision_of(sd);
        if (!internal_valid || sd_rev > internal_rev) {
            if (!internal_valid)
                hal_log("Messages", internal_present
                        ? "Internal copy corrupt; recovering from SD mirror"
                        : "Internal copy unavailable; using SD mirror");
            messages_reset_state();
            if (messages_parse_buffer(sd, sd_len)) {
                g_app.message_revision = sd_rev;
                adopted_sd = true;
            } else {
                hal_log("SD", "Messages archive contained no valid entries; ignoring");
                sd_invalid = true;
                /* Restore the valid internal copy if one was already in RAM. */
                if (internal_valid) {
                    messages_reset_state();
                    if (!messages_parse_internal_ram()) {
                        internal_valid = false;
                        have_internal_data = false;
                    }
                } else {
                    messages_reset_state();
                }
            }
        }
    }
    if (sd) secure_storage_free(sd, sd_len);

    if (!internal_valid && !adopted_sd) {
        if (internal_present) {
            hal_log("Messages", "Internal history corrupt and no valid SD mirror; failing closed");
            return false;
        }
        /* Fresh/missing internal history with an unusable card archive:
         * fall back to empty internal state (card is optional), as long as
         * the card archive itself was not the only copy of existing history. */
        return true;
    }
    if (adopted_sd) {
        /* Single source of truth: immediately update the internal encrypted
         * copy after adopting SD history, so removing the card later never
         * loses it. Repair failure is surfaced as a storage error but the
         * valid SD copy remains available. */
        if (!messages_save())
            hal_log("Messages", "Could not repair internal copy from SD mirror");
        else
            hal_log("Messages", "Synced SD history to internal storage");
    }
    (void)sd_invalid;
    return true;
}

bool messages_save(void)
{
    if (!secure_storage_vault_ready()) return false;
    /* Messages can be large; use heap buffer (backed by PSRAM on firmware). */
    size_t buf_size = 320 + (size_t)g_app.message_count *
                      (MAX_TEXT_LEN * 2 + 192);
    char *buf = malloc(buf_size);
    if (!buf) {
        g_app.storage_error = true;
        return false;
    }

    uint32_t rev = g_app.message_revision + 1;
    if (rev == 0) rev = 1;

    int pos = 0;
    pos += snprintf(buf + pos, buf_size - (size_t)pos,
                    "{\"rev\":%u,\"messages\":[\n", rev);
    for (uint32_t i = 0; i < g_app.message_count; i++) {
        hal_cooperate();
        message_t *m = &g_app.messages[i];
        char escaped[MAX_TEXT_LEN * 2];
        json_escape(escaped, m->plaintext, sizeof(escaped));
        char chhex[33];
        bool have_hash = false;
        for (size_t k = 0; k < sizeof(m->ct_hash); k++) {
            if (m->ct_hash[k]) { have_hash = true; break; }
        }
        if (have_hash) {
            static const char hex[] = "0123456789abcdef";
            for (size_t k = 0; k < sizeof(m->ct_hash); k++) {
                chhex[k * 2] = hex[m->ct_hash[k] >> 4];
                chhex[k * 2 + 1] = hex[m->ct_hash[k] & 0x0f];
            }
            chhex[32] = '\0';
        } else {
            chhex[0] = '\0';
        }
        char tsbuf[24];
        osm_i64_to_dec((int64_t)m->timestamp, tsbuf, sizeof(tsbuf));
        pos += snprintf(buf + pos, buf_size - (size_t)pos,
                "  {\"id\":%u, \"cid\":%u, \"dir\":%d, \"ts\":%s, \"text\":\"%s\"%s%s%s}%s\n",
                m->id, m->contact_id, m->direction, tsbuf, escaped,
                have_hash ? ", \"ch\":\"" : "",
                chhex,
                have_hash ? "\"" : "",
                (i < g_app.message_count - 1) ? "," : "");
    }
    pos += snprintf(buf + pos, buf_size - (size_t)pos, "]}\n");

    bool wrote_internal = secure_storage_write(SEC_TIER_VAULT, MESSAGES_FILE,
                                               buf, (size_t)pos);
    if (!wrote_internal) {
        g_app.storage_error = true;
        if (secure_storage_last_error() == LFS_ERR_NOSPC) g_app.storage_full = true;
    }
    bool wrote_sd = false;
    if (hal_sd_is_mounted()) {
        wrote_sd = secure_storage_write_sd(MESSAGES_SD_FILE, buf, (size_t)pos);
        if (!wrote_sd)
            hal_log("SD", "Message archive write failed");
    }
    if (wrote_internal || wrote_sd)
        g_app.message_revision = rev;
    secure_storage_free(buf, buf_size);
    return wrote_internal;
}

bool messages_make_ciphertext(uint32_t contact_id, const char *plaintext,
                              char *out_b64, size_t out_b64_len)
{
    if (!plaintext || !out_b64 || out_b64_len == 0) return false;
    uint8_t peer_pk[CRYPTO_PUBKEY_BYTES];
    contact_t *c = contacts_find_by_id(contact_id);
    if (!g_app.identity.valid || !c || c->public_key[0] == '\0' ||
        !crypto_b64_to_pubkey(c->public_key, peer_pk))
        return false;
    return crypto_encrypt(plaintext, peer_pk, g_app.identity.privkey,
                          out_b64, out_b64_len);
}

message_t *messages_add(uint32_t contact_id, msg_direction_t dir, const char *plaintext)
{
    if (!plaintext || strlen(plaintext) >= MAX_TEXT_LEN) return NULL;
    if (g_app.message_count >= MAX_MESSAGES) return NULL;

    message_t *m = &g_app.messages[g_app.message_count];
    memset(m, 0, sizeof(*m));
    m->id = g_app.next_message_id;
    m->contact_id = contact_id;
    m->direction = dir;
    strncpy(m->plaintext, plaintext, MAX_TEXT_LEN - 1);
    g_app.next_message_id++;
    m->timestamp = hal_time_now();
    g_app.message_count++;
    return m;
}

uint32_t messages_count_for_contact(uint32_t contact_id)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < g_app.message_count; i++) {
        if (g_app.messages[i].contact_id == contact_id) count++;
    }
    return count;
}

message_t *messages_get_latest_for_contact(uint32_t contact_id)
{
    message_t *latest = NULL;
    for (uint32_t i = 0; i < g_app.message_count; i++) {
        if (g_app.messages[i].contact_id == contact_id) latest = &g_app.messages[i];
    }
    return latest;
}

bool messages_delete_by_id(uint32_t id)
{
    for (uint32_t i = 0; i < g_app.message_count; i++) {
        if (g_app.messages[i].id == id) {
            for (uint32_t j = i; j < g_app.message_count - 1; j++) {
                g_app.messages[j] = g_app.messages[j + 1];
            }
            g_app.message_count--;
            memset(&g_app.messages[g_app.message_count], 0, sizeof(message_t));
            return true;
        }
    }
    return false;
}

void messages_delete_for_contact(uint32_t contact_id)
{
    uint32_t dst = 0;
    for (uint32_t src = 0; src < g_app.message_count; src++) {
        if (g_app.messages[src].contact_id != contact_id) {
            if (dst != src) g_app.messages[dst] = g_app.messages[src];
            dst++;
        }
    }
    /* Clear vacated slots */
    for (uint32_t i = dst; i < g_app.message_count; i++) {
        memset(&g_app.messages[i], 0, sizeof(message_t));
    }
    g_app.message_count = dst;
}
