#include "fido_store.h"
#include "fido_extram.h"
#include "fido_crypto.h"
#include "../crypto.h"
#include "../security/secure_storage.h"
#include "../hal/hal_time.h"
#include "../hal/hal_coop.h"
#include "../hal/hal_log.h"
#include "../text_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define STORE_MAGIC "OSMFIDO 2"
#define STORE_LINE_MAX 1024
#define STORE_MAX_BYTES (FIDO_MAX_CREDENTIALS * STORE_LINE_MAX + 64)
#define COUNTER_MAGIC "OSMFIDOCNT 1"
#define COUNTER_LINE_MAX 128
#define COUNTER_MAX_BYTES (FIDO_MAX_CREDENTIALS * COUNTER_LINE_MAX + 64)

static FIDO_EXT_RAM_BSS fido_credential_t s_creds[FIDO_MAX_CREDENTIALS];
static uint32_t s_cred_writes;
static uint32_t s_counter_writes;

static uint32_t store_used_count(void)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS; i++)
        if (s_creds[i].used) n++;
    return n;
}

void fido_store_get_write_stats(uint32_t *cred_writes, uint32_t *counter_writes)
{
    if (cred_writes) *cred_writes = s_cred_writes;
    if (counter_writes) *counter_writes = s_counter_writes;
}

static void cred_wipe(fido_credential_t *c)
{
    if (!c) return;
    crypto_wipe(c, sizeof(*c));
}

void fido_store_clear_ram(void)
{
    crypto_wipe(s_creds, sizeof(s_creds));
}

uint32_t fido_store_count(void)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS; i++)
        if (s_creds[i].used) n++;
    return n;
}

uint32_t fido_store_resident_count(void)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS; i++)
        if (s_creds[i].used && s_creds[i].resident) n++;
    return n;
}

fido_credential_t *fido_store_get(uint32_t index)
{
    if (index >= FIDO_MAX_CREDENTIALS) return NULL;
    return &s_creds[index];
}

fido_credential_t *fido_store_alloc(void)
{
    for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS; i++) {
        if (!s_creds[i].used) {
            cred_wipe(&s_creds[i]);
            return &s_creds[i];
        }
    }
    return NULL;
}

int fido_store_index_of(const fido_credential_t *cred)
{
    if (!cred) return -1;
    for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS; i++)
        if (cred == &s_creds[i] && s_creds[i].used) return (int)i;
    return -1;
}

fido_credential_t *fido_store_find_by_id(const uint8_t *id, size_t len)
{
    if (!id || len != FIDO_CRED_ID_LEN) return NULL;
    for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS; i++) {
        if (s_creds[i].used &&
            fido_bytes_equal(s_creds[i].cred_id, id, FIDO_CRED_ID_LEN))
            return &s_creds[i];
    }
    return NULL;
}

fido_credential_t *fido_store_find_by_id_rp(const uint8_t *id, size_t len,
                                            const uint8_t rp_hash[32])
{
    fido_credential_t *c = fido_store_find_by_id(id, len);
    if (!c || !rp_hash) return NULL;
    if (!fido_bytes_equal(c->rp_id_hash, rp_hash, FIDO_RP_HASH_LEN)) return NULL;
    return c;
}

void fido_store_u2f_rp_id(const uint8_t app_param[32],
                          char out[FIDO_RP_ID_MAX])
{
    char enc[64];
    size_t n = crypto_b64url_encode(app_param, 32, enc, sizeof(enc));
    snprintf(out, FIDO_RP_ID_MAX, "u2f:%.*s", (int)n, enc);
    crypto_wipe(enc, sizeof(enc));
}

static void encode_field(const uint8_t *data, size_t len,
                         char *out, size_t out_cap)
{
    if (len == 0) {
        if (out_cap >= 2) {
            out[0] = '~';
            out[1] = '\0';
        }
        return;
    }
    size_t n = crypto_b64url_encode(data, len, out, out_cap);
    if (n == 0 && out_cap) out[0] = '\0';
}

static bool decode_field(const char *token, uint8_t *out, size_t out_cap,
                         size_t *out_len)
{
    if (!token || !out || !out_len) return false;
    if (strcmp(token, "~") == 0) {
        *out_len = 0;
        return true;
    }
    if (token[0] == '\0') return false;
    return crypto_b64url_decode(token, out, out_cap, out_len);
}

static bool parse_u32(const char *s, uint32_t *out)
{
    if (!s || !s[0]) return false;
    uint64_t v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return false;
        v = v * 10 + (uint64_t)(*p - '0');
        if (v > 0xFFFFFFFFULL) return false;
    }
    *out = (uint32_t)v;
    return true;
}

/* Split next space-delimited token in place; returns NULL when absent. */
static char *next_token(char **cursor)
{
    char *p = *cursor;
    while (*p == ' ') p++;
    if (*p == '\0') return NULL;
    char *start = p;
    while (*p && *p != ' ') p++;
    if (*p == ' ') *p++ = '\0';
    *cursor = p;
    return start;
}

static bool parse_credential_line(char *line, fido_credential_t *c)
{
    if (strncmp(line, "R ", 2) != 0) return false;
    char *cur = line + 2;
    char *tok[13];
    for (int i = 0; i < 13; i++) {
        tok[i] = next_token(&cur);
        if (!tok[i]) return false;
    }
    while (*cur == ' ') cur++;
    if (*cur != '\0') return false;

    if (strcmp(tok[0], "0") == 0) c->resident = false;
    else if (strcmp(tok[0], "1") == 0) c->resident = true;
    else return false;

    if (!parse_u32(tok[1], &c->sign_count)) return false;
    if (!parse_u32(tok[2], &c->created_at)) return false;

    char rp_b64[256], name_b64[128], uid_b64[128], uname_b64[128];
    char udisp_b64[128], id_b64[64], priv_b64[64], x_b64[64], y_b64[64];
    char hash_b64[64];
    struct { char *dst; size_t cap; const char *src; } fields[] = {
        { rp_b64, sizeof(rp_b64), tok[3] },
        { name_b64, sizeof(name_b64), tok[4] },
        { uid_b64, sizeof(uid_b64), tok[5] },
        { uname_b64, sizeof(uname_b64), tok[6] },
        { udisp_b64, sizeof(udisp_b64), tok[7] },
        { id_b64, sizeof(id_b64), tok[8] },
        { priv_b64, sizeof(priv_b64), tok[9] },
        { x_b64, sizeof(x_b64), tok[10] },
        { y_b64, sizeof(y_b64), tok[11] },
        { hash_b64, sizeof(hash_b64), tok[12] },
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        if (strlen(fields[i].src) >= fields[i].cap) return false;
        snprintf(fields[i].dst, fields[i].cap, "%s", fields[i].src);
    }

    uint8_t tmp[FIDO_USER_ID_MAX + 8];
    size_t len = 0;
    bool ok = true;

    /* rp_id (must be non-empty and fit as a C string) */
    if (strcmp(tok[3], "~") == 0) return false;
    if (!decode_field(rp_b64, (uint8_t *)c->rp_id, FIDO_RP_ID_MAX - 1, &len) ||
        len == 0 || len >= FIDO_RP_ID_MAX)
        ok = false;
    else
        c->rp_id[len] = '\0';
    if (ok && (memchr(c->rp_id, '\0', len) ||
               !osm_utf8_valid(c->rp_id, len)))
        ok = false;

    if (ok) {
        if (!decode_field(name_b64, (uint8_t *)c->rp_name,
                          FIDO_RP_NAME_MAX - 1, &len) ||
            len >= FIDO_RP_NAME_MAX)
            ok = false;
        else if (memchr(c->rp_name, '\0', len) ||
                 !osm_utf8_valid(c->rp_name, len))
            ok = false;
        else c->rp_name[len] = '\0';
    }
    if (ok) {
        if (!decode_field(uid_b64, c->user_id, FIDO_USER_ID_MAX, &len))
            ok = false;
        else
            c->user_id_len = (uint8_t)len;
    }
    if (ok) {
        if (!decode_field(uname_b64, (uint8_t *)c->user_name,
                          FIDO_USER_NAME_MAX - 1, &len) ||
            len >= FIDO_USER_NAME_MAX)
            ok = false;
        else if (memchr(c->user_name, '\0', len) ||
                 !osm_utf8_valid(c->user_name, len))
            ok = false;
        else c->user_name[len] = '\0';
    }
    if (ok) {
        if (!decode_field(udisp_b64, (uint8_t *)c->user_display,
                          FIDO_USER_DISPLAY_MAX - 1, &len) ||
            len >= FIDO_USER_DISPLAY_MAX)
            ok = false;
        else if (memchr(c->user_display, '\0', len) ||
                 !osm_utf8_valid(c->user_display, len))
            ok = false;
        else c->user_display[len] = '\0';
    }
    if (ok) {
        if (!decode_field(id_b64, c->cred_id, FIDO_CRED_ID_LEN, &len) ||
            len != FIDO_CRED_ID_LEN)
            ok = false;
    }
    if (ok) {
        if (!decode_field(priv_b64, c->priv, 32, &len) || len != 32)
            ok = false;
    }
    if (ok) {
        if (!decode_field(x_b64, c->pub_x, 32, &len) || len != 32)
            ok = false;
    }
    if (ok) {
        if (!decode_field(y_b64, c->pub_y, 32, &len) || len != 32)
            ok = false;
    }
    if (ok) {
        if (!decode_field(hash_b64, c->rp_id_hash, 32, &len) || len != 32)
            ok = false;
    }
    if (ok) {
        /* Verify rp_id_hash matches rp_id (or the synthetic u2f: encoding). */
        uint8_t expected_hash[32];
        if (strncmp(c->rp_id, "u2f:", 4) == 0) {
            uint8_t app[32];
            size_t app_len = 0;
            if (!crypto_b64url_decode(c->rp_id + 4, app, sizeof(app),
                                      &app_len) ||
                app_len != 32 ||
                !fido_bytes_equal(app, c->rp_id_hash, 32))
                ok = false;
        } else {
            if (!fido_sha256((const uint8_t *)c->rp_id, strlen(c->rp_id),
                             expected_hash) ||
                !fido_bytes_equal(expected_hash, c->rp_id_hash, 32))
                ok = false;
        }
        crypto_wipe(expected_hash, sizeof(expected_hash));
    }
    if (ok) {
        /* Curve validity and private/public consistency check. */
        hal_cooperate();
        if (!fido_es256_pubkey_valid(c->pub_x, c->pub_y)) ok = false;
        else {
            uint8_t x[32], y[32];
            hal_cooperate();
            if (!fido_es256_pub_from_priv(c->priv, x, y) ||
                !fido_bytes_equal(x, c->pub_x, 32) ||
                !fido_bytes_equal(y, c->pub_y, 32))
                ok = false;
            crypto_wipe(x, sizeof(x));
            crypto_wipe(y, sizeof(y));
        }
    }
    crypto_wipe(tmp, sizeof(tmp));
    crypto_wipe(priv_b64, sizeof(priv_b64));
    c->used = ok;
    return ok;
}

static bool store_save_credentials_file(void);

static bool store_load_counters_file(uint32_t *parsed_out)
{
    if (parsed_out) *parsed_out = 0;
    bool present = secure_storage_exists(SEC_TIER_VAULT, FIDO_COUNTERS_FILE);
    if (!present) {
        /* Fail closed when credentials exist but the counter file vanished:
         * falling back to the structural snapshot could roll back counters. */
        if (store_used_count() > 0) return false;
        return true;
    }
    size_t len = 0;
    char *buf = secure_storage_read(SEC_TIER_VAULT, FIDO_COUNTERS_FILE, &len);
    if (!buf) return false;

    bool ok = true;
    size_t pos = 0;
    bool first = true;
    uint32_t parsed = 0;
    uint8_t seen[FIDO_MAX_CREDENTIALS][FIDO_CRED_ID_LEN];
    char line[COUNTER_LINE_MAX + 1];
    while (ok && pos < len) {
        size_t line_start = pos;
        size_t nl = pos;
        while (nl < len && buf[nl] != '\n') nl++;
        size_t ll = nl - line_start;
        if (ll > COUNTER_LINE_MAX) { ok = false; break; }
        if (ll > 0 && buf[line_start + ll - 1] == '\r') ll--;
        if (memchr(buf + line_start, '\0', nl - line_start) != NULL) {
            ok = false;
            break;
        }
        memcpy(line, buf + line_start, ll);
        line[ll] = '\0';
        pos = (nl < len) ? nl + 1 : len;

        if (first) {
            if (strcmp(line, COUNTER_MAGIC) != 0) { ok = false; break; }
            first = false;
            continue;
        }
        if (line[0] == '\0') continue;
        if (strncmp(line, "C ", 2) != 0) { ok = false; break; }
        char *cur = line + 2;
        char *cnt_tok = next_token(&cur);
        char *id_tok = next_token(&cur);
        while (*cur == ' ') cur++;
        if (!cnt_tok || !id_tok || *cur != '\0') { ok = false; break; }
        if (parsed >= FIDO_MAX_CREDENTIALS) { ok = false; break; }
        uint32_t count = 0;
        if (!parse_u32(cnt_tok, &count)) { ok = false; break; }
        uint8_t id[FIDO_CRED_ID_LEN];
        size_t id_len = 0;
        if (!decode_field(id_tok, id, sizeof(id), &id_len) ||
            id_len != FIDO_CRED_ID_LEN) {
            ok = false;
            break;
        }
        bool dup = false;
        for (uint32_t i = 0; i < parsed; i++) {
            if (fido_bytes_equal(seen[i], id, FIDO_CRED_ID_LEN)) {
                dup = true;
                break;
            }
        }
        if (dup) { ok = false; break; }
        memcpy(seen[parsed++], id, FIDO_CRED_ID_LEN);
        fido_credential_t *c = fido_store_find_by_id(id, sizeof(id));
        if (c && count > c->sign_count)
            c->sign_count = count;
    }
    crypto_wipe(line, sizeof(line));
    crypto_wipe(seen, sizeof(seen));
    secure_storage_free(buf, len);
    if (first) ok = false;
    if (ok && parsed_out) *parsed_out = parsed;
    return ok;
}

fido_store_load_result_t fido_store_load(void)
{
    fido_store_clear_ram();
    if (!secure_storage_vault_ready()) return FIDO_STORE_LOAD_CORRUPT;
    bool have_store = secure_storage_exists(SEC_TIER_VAULT, FIDO_STORE_FILE);
    if (!have_store) {
        uint32_t counter_entries = 0;
        if (!store_load_counters_file(&counter_entries)) {
            fido_store_clear_ram();
            return FIDO_STORE_LOAD_CORRUPT;
        }
        /* Counter lines prove credentials existed: a missing credential file
         * is partial corruption, not a legitimate first-save state. */
        if (counter_entries > 0) {
            fido_store_clear_ram();
            return FIDO_STORE_LOAD_CORRUPT;
        }
        return FIDO_STORE_LOAD_MISSING;
    }
    size_t len = 0;
    char *buf = secure_storage_read(SEC_TIER_VAULT, FIDO_STORE_FILE, &len);
    if (!buf) return FIDO_STORE_LOAD_CORRUPT;

    bool ok = true;
    size_t pos = 0;
    bool first = true;
    uint32_t parsed = 0;
    char line[STORE_LINE_MAX + 1];
    while (ok && pos < len) {
        size_t line_start = pos;
        size_t nl = pos;
        while (nl < len && buf[nl] != '\n') nl++;
        size_t ll = nl - line_start;
        if (ll > STORE_LINE_MAX) { ok = false; break; }
        if (ll > 0 && buf[line_start + ll - 1] == '\r') ll--;
        if (memchr(buf + line_start, '\0', nl - line_start) != NULL) {
            ok = false;
            break;
        }
        memcpy(line, buf + line_start, ll);
        line[ll] = '\0';
        pos = (nl < len) ? nl + 1 : len;

        if (first) {
            if (strcmp(line, STORE_MAGIC) != 0) {
                ok = false;
                break;
            }
            first = false;
            continue;
        }
        if (line[0] == '\0') continue;
        if (parsed >= FIDO_MAX_CREDENTIALS) {
            ok = false;
            break;
        }
        hal_cooperate();
        fido_credential_t tmp;
        memset(&tmp, 0, sizeof(tmp));
        if (!parse_credential_line(line, &tmp)) {
            cred_wipe(&tmp);
            ok = false;
            break;
        }
        bool dup = false;
        for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS; i++) {
            if (s_creds[i].used &&
                fido_bytes_equal(s_creds[i].cred_id, tmp.cred_id,
                                 FIDO_CRED_ID_LEN)) {
                dup = true;
                break;
            }
        }
        if (dup) {
            cred_wipe(&tmp);
            ok = false;
            break;
        }
        bool stored = false;
        for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS; i++) {
            if (!s_creds[i].used) {
                s_creds[i] = tmp;
                parsed++;
                stored = true;
                break;
            }
        }
        cred_wipe(&tmp);
        if (!stored) {
            ok = false;
            break;
        }
    }
    crypto_wipe(line, sizeof(line));
    if (first) ok = false; /* empty file/missing header */
    secure_storage_free(buf, len);
    if (ok)
        ok = store_load_counters_file(NULL);
    if (!ok) {
        fido_store_clear_ram();
        return FIDO_STORE_LOAD_CORRUPT;
    }
    return FIDO_STORE_LOAD_OK;
}

bool fido_store_save_counters(void)
{
    if (!secure_storage_vault_ready()) return false;
    char out[COUNTER_MAX_BYTES];
    int pos = snprintf(out, sizeof(out), "%s\n", COUNTER_MAGIC);
    if (pos < 0 || (size_t)pos >= sizeof(out)) {
        crypto_wipe(out, sizeof(out));
        return false;
    }
    bool ok = true;
    for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS && ok; i++) {
        fido_credential_t *c = &s_creds[i];
        if (!c->used) continue;
        char id_b64[64];
        encode_field(c->cred_id, FIDO_CRED_ID_LEN, id_b64, sizeof(id_b64));
        int n = snprintf(out + pos, sizeof(out) - (size_t)pos,
                         "C %u %s\n", (unsigned)c->sign_count, id_b64);
        if (n < 0 || (size_t)n >= sizeof(out) - (size_t)pos) {
            ok = false;
            break;
        }
        pos += n;
    }
    if (ok) ok = secure_storage_write(SEC_TIER_VAULT, FIDO_COUNTERS_FILE,
                                      out, (size_t)pos);
    crypto_wipe(out, sizeof(out));
    if (ok) s_counter_writes++;
    return ok;
}

static bool store_save_credentials_file(void)
{
    if (!secure_storage_vault_ready()) return false;
    size_t cap = STORE_MAX_BYTES;
    char *out = malloc(cap);
    if (!out) return false;
    memset(out, 0, cap);
    int pos = snprintf(out, cap, "%s\n", STORE_MAGIC);
    if (pos < 0 || (size_t)pos >= cap) {
        crypto_wipe(out, cap);
        free(out);
        return false;
    }
    bool ok = true;
    for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS && ok; i++) {
        fido_credential_t *c = &s_creds[i];
        if (!c->used) continue;
        char rp_b64[192], rpn_b64[96], uid_b64[96], un_b64[96], ud_b64[96];
        char id_b64[64], priv_b64[64], x_b64[64], y_b64[64], hash_b64[64];
        encode_field((const uint8_t *)c->rp_id, strlen(c->rp_id),
                     rp_b64, sizeof(rp_b64));
        encode_field((const uint8_t *)c->rp_name, strlen(c->rp_name),
                     rpn_b64, sizeof(rpn_b64));
        encode_field(c->user_id, c->user_id_len, uid_b64, sizeof(uid_b64));
        encode_field((const uint8_t *)c->user_name, strlen(c->user_name),
                     un_b64, sizeof(un_b64));
        encode_field((const uint8_t *)c->user_display,
                     strlen(c->user_display), ud_b64, sizeof(ud_b64));
        encode_field(c->cred_id, FIDO_CRED_ID_LEN, id_b64, sizeof(id_b64));
        encode_field(c->priv, 32, priv_b64, sizeof(priv_b64));
        encode_field(c->pub_x, 32, x_b64, sizeof(x_b64));
        encode_field(c->pub_y, 32, y_b64, sizeof(y_b64));
        encode_field(c->rp_id_hash, 32, hash_b64, sizeof(hash_b64));

        int n = snprintf(out + pos, cap - (size_t)pos,
                         "R %d %u %u %s %s %s %s %s %s %s %s %s %s\n",
                         c->resident ? 1 : 0, (unsigned)c->sign_count,
                         (unsigned)c->created_at,
                         rp_b64, rpn_b64, uid_b64, un_b64, ud_b64,
                         id_b64, priv_b64, x_b64, y_b64, hash_b64);
        crypto_wipe(priv_b64, sizeof(priv_b64));
        if (n < 0 || (size_t)n >= cap - (size_t)pos) {
            ok = false;
            break;
        }
        pos += n;
    }
    if (ok)
        ok = secure_storage_write(SEC_TIER_VAULT, FIDO_STORE_FILE,
                                  out, (size_t)pos);
    crypto_wipe(out, cap);
    free(out);
    if (ok) s_cred_writes++;
    return ok;
}

static bool store_save_empty_counters(void)
{
    if (!secure_storage_vault_ready()) return false;
    static const char marker[] = COUNTER_MAGIC "\n";
    return secure_storage_write(SEC_TIER_VAULT, FIDO_COUNTERS_FILE,
                                marker, sizeof(marker) - 1);
}

bool fido_store_save(void)
{
    bool have_counters = secure_storage_exists(SEC_TIER_VAULT,
                                               FIDO_COUNTERS_FILE);
    if (!have_counters) {
        /* First structural save: create the mandatory counter file first as
         * header-only (valid empty-store state), then credentials, then sync
         * the real counters. If the credential write fails, the header-only
         * counter file loads as an empty store instead of partial corruption. */
        if (!store_save_empty_counters()) return false;
        if (!store_save_credentials_file()) return false;
        if (!fido_store_save_counters()) {
            hal_log("FIDO", "Counter-file sync failed after first credential save");
        }
        return true;
    }
    /* Existing counter file: write the credential snapshot first. The
     * credential file carries current sign counts, so load's
     * max(snapshot, counter) stays monotonic even if the counter sync below
     * fails or power is lost between the two atomic renames. */
    if (!store_save_credentials_file()) return false;
    if (!fido_store_save_counters()) {
        /* The credential snapshot carries current signatures; a failed
         * counter sync remains monotonic because load takes max(snapshot,
         * counter). The credential save already succeeded. */
        hal_log("FIDO", "Counter-file sync failed after credential save");
    }
    return true;
}
