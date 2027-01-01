/* Encrypted TOTP authenticator store (data_totp.json, SEC_TIER_VAULT).
 * Strict fail-closed parser: unreadable/tampered/malformed JSON clears RAM
 * and returns false so app_load_vault() refuses unlock and offers recovery. */
#include "totp_store.h"
#include "../app.h"
#include "../crypto.h"
#include "../security/secure_storage.h"
#include "../hal/hal_log.h"
#include "../hal/hal_coop.h"
#include "../hal/hal_storage.h"
#include "../text_util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define TOTP_STORE_FILE "data_totp.json"
#define TOTP_STORE_VERSION 1u

void totp_clear(void)
{
    crypto_wipe(g_app.totp_entries, sizeof(g_app.totp_entries));
    g_app.totp_count = 0;
    g_app.next_totp_id = 1;
}

/* ---- Serialization ---- */

static size_t escaped_len(const char *s)
{
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\' || *p == '\n' || *p == '\r' ||
            *p == '\t')
            n += 2;
        else if (*p < 0x20)
            n += 6;
        else
            n++;
    }
    return n;
}

static char *write_escaped(char *out, const char *s)
{
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
        case '"':  *out++ = '\\'; *out++ = '"'; break;
        case '\\': *out++ = '\\'; *out++ = '\\'; break;
        case '\n': *out++ = '\\'; *out++ = 'n'; break;
        case '\r': *out++ = '\\'; *out++ = 'r'; break;
        case '\t': *out++ = '\\'; *out++ = 't'; break;
        default:
            if (*p < 0x20) {
                static const char hex[] = "0123456789abcdef";
                memcpy(out, "\\u00", 4);
                out += 4;
                *out++ = hex[(*p >> 4) & 0xF];
                *out++ = hex[*p & 0xF];
            } else {
                *out++ = (char)*p;
            }
            break;
        }
    }
    return out;
}

static size_t serialized_capacity(void)
{
    size_t cap = 96;
    for (uint32_t i = 0; i < g_app.totp_count; i++) {
        totp_entry_t *e = &g_app.totp_entries[i];
        cap += 320 + escaped_len(e->title) + escaped_len(e->issuer) +
               escaped_len(e->account);
    }
    return cap;
}

bool totp_save(void)
{
    if (!secure_storage_vault_ready()) return false;
    size_t cap = serialized_capacity();
    char *buf = malloc(cap);
    if (!buf) {
        g_app.storage_error = true;
        return false;
    }
    char secret_b32[TOTP_MAX_SECRET_BYTES * 2 + 8];
    crypto_wipe(secret_b32, sizeof(secret_b32));
    bool ok = false;
    char *p = buf;
    p += sprintf(p, "{\n  \"version\": %u,\n  \"entries\": [",
                 TOTP_STORE_VERSION);
    for (uint32_t i = 0; i < g_app.totp_count; i++) {
        hal_cooperate();
        totp_entry_t *e = &g_app.totp_entries[i];
        crypto_wipe(secret_b32, sizeof(secret_b32));
        if (!totp_base32_encode(e->secret, e->secret_len, secret_b32,
                                sizeof(secret_b32))) {
            g_app.storage_error = true;
            goto done;
        }
        p += sprintf(p, "%s\n    {\n      \"id\": %u,\n      \"title\": \"",
                     i ? "," : "", (unsigned)e->id);
        p = write_escaped(p, e->title);
        memcpy(p, "\",\n      \"issuer\": \"",
               sizeof("\",\n      \"issuer\": \"") - 1);
        p += sizeof("\",\n      \"issuer\": \"") - 1;
        p = write_escaped(p, e->issuer);
        memcpy(p, "\",\n      \"account\": \"",
               sizeof("\",\n      \"account\": \"") - 1);
        p += sizeof("\",\n      \"account\": \"") - 1;
        p = write_escaped(p, e->account);
        p += sprintf(p,
                     "\",\n      \"secret\": \"%s\",\n"
                     "      \"algorithm\": \"%s\",\n"
                     "      \"digits\": %u,\n      \"period\": %u\n    }",
                     secret_b32, totp_algorithm_name(e->algorithm),
                     (unsigned)e->digits, (unsigned)e->period);
        crypto_wipe(secret_b32, sizeof(secret_b32));
    }
    p += sprintf(p, "\n  ]\n}\n");
    size_t len = (size_t)(p - buf);
    ok = secure_storage_write(SEC_TIER_VAULT, TOTP_STORE_FILE, buf, len);
    if (!ok) {
        g_app.storage_error = true;
        if (secure_storage_last_error() == LFS_ERR_NOSPC)
            g_app.storage_full = true;
        hal_log("Authenticator", "TOTP store write failed");
    }

done:
    crypto_wipe(secret_b32, sizeof(secret_b32));
    secure_storage_free(buf, cap);
    return ok;
}

/* ---- Fail-closed JSON parser ---- */

typedef struct {
    const char *p;
    const char *end;
} jp_t;

static bool jp_skip_ws(jp_t *j)
{
    while (j->p < j->end) {
        char c = *j->p;
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') break;
        j->p++;
    }
    return true;
}

static bool jp_consume(jp_t *j, char c)
{
    jp_skip_ws(j);
    if (j->p >= j->end || *j->p != c) return false;
    j->p++;
    return true;
}

static bool jp_key(jp_t *j, const char *key)
{
    if (!jp_consume(j, '"')) return false;
    size_t klen = strlen(key);
    if ((size_t)(j->end - j->p) < klen + 1) return false;
    if (memcmp(j->p, key, klen) != 0 || j->p[klen] != '"') return false;
    j->p += klen + 1;
    return jp_consume(j, ':');
}

static bool jp_u32(jp_t *j, uint32_t *out)
{
    jp_skip_ws(j);
    if (j->p >= j->end || *j->p < '0' || *j->p > '9') return false;
    uint64_t v = 0;
    int digits = 0;
    while (j->p < j->end && *j->p >= '0' && *j->p <= '9') {
        if (++digits > 10) return false;
        v = v * 10u + (uint64_t)(*j->p - '0');
        if (v > UINT32_MAX) return false;
        j->p++;
    }
    *out = (uint32_t)v;
    return true;
}

static bool jp_string(jp_t *j, char *out, size_t cap)
{
    if (!jp_consume(j, '"')) return false;
    size_t n = 0;
    while (j->p < j->end) {
        unsigned char c = (unsigned char)*j->p++;
        if (c == '"') {
            if (n >= cap) return false;
            out[n] = '\0';
            return osm_utf8_valid(out, n);
        }
        if (c < 0x20) return false;
        if (c == '\\') {
            if (j->p >= j->end) return false;
            char esc = *j->p++;
            switch (esc) {
            case '"':  c = '"'; break;
            case '\\': c = '\\'; break;
            case '/':  c = '/'; break;
            case 'b':  c = '\b'; break;
            case 'f':  c = '\f'; break;
            case 'n':  c = '\n'; break;
            case 'r':  c = '\r'; break;
            case 't':  c = '\t'; break;
            default: return false;
            }
        }
        if (n + 1 >= cap) return false;
        out[n++] = (char)c;
    }
    return false;
}

static bool parse_entry(jp_t *j, totp_entry_t *e)
{
    crypto_wipe(e, sizeof(*e));
    char secret_text[256];
    char alg_text[16];
    crypto_wipe(secret_text, sizeof(secret_text));
    crypto_wipe(alg_text, sizeof(alg_text));
    bool ok = false;
    if (!jp_consume(j, '{')) goto done;
    if (!jp_key(j, "id")) goto done;
    uint32_t id = 0;
    if (!jp_u32(j, &id) || id == 0 || id == UINT32_MAX) goto done;
    if (!jp_consume(j, ',')) goto done;
    if (!jp_key(j, "title")) goto done;
    if (!jp_string(j, e->title, sizeof(e->title))) goto done;
    if (!totp_valid_title(e->title)) goto done;
    if (!jp_consume(j, ',')) goto done;
    if (!jp_key(j, "issuer")) goto done;
    if (!jp_string(j, e->issuer, sizeof(e->issuer))) goto done;
    if (!totp_valid_issuer(e->issuer)) goto done;
    if (!jp_consume(j, ',')) goto done;
    if (!jp_key(j, "account")) goto done;
    if (!jp_string(j, e->account, sizeof(e->account))) goto done;
    if (!totp_valid_account(e->account)) goto done;
    if (!jp_consume(j, ',')) goto done;
    if (!jp_key(j, "secret")) goto done;
    if (!jp_string(j, secret_text, sizeof(secret_text))) goto done;
    size_t slen = 0;
    if (totp_decode_secret(secret_text, e->secret, sizeof(e->secret),
                           &slen) != TOTP_OK)
        goto done;
    e->secret_len = (uint8_t)slen;
    if (!jp_consume(j, ',')) goto done;
    if (!jp_key(j, "algorithm")) goto done;
    if (!jp_string(j, alg_text, sizeof(alg_text))) goto done;
    uint8_t alg = 0;
    if (!totp_algorithm_parse(alg_text, &alg)) goto done;
    e->algorithm = alg;
    if (!jp_consume(j, ',')) goto done;
    if (!jp_key(j, "digits")) goto done;
    uint32_t digits = 0;
    if (!jp_u32(j, &digits) ||
        (digits != 6 && digits != 7 && digits != 8))
        goto done;
    e->digits = (uint8_t)digits;
    if (!jp_consume(j, ',')) goto done;
    if (!jp_key(j, "period")) goto done;
    uint32_t period = 0;
    if (!jp_u32(j, &period) || period < TOTP_PERIOD_MIN ||
        period > TOTP_PERIOD_MAX)
        goto done;
    e->period = (uint16_t)period;
    if (!jp_consume(j, '}')) goto done;
    e->id = id;
    ok = true;

done:
    crypto_wipe(secret_text, sizeof(secret_text));
    crypto_wipe(alg_text, sizeof(alg_text));
    if (!ok) crypto_wipe(e, sizeof(*e));
    return ok;
}

static bool parse_doc(const char *buf, size_t len)
{
    jp_t j = { buf, buf + len };
    if (!jp_consume(&j, '{')) return false;
    if (!jp_key(&j, "version")) return false;
    uint32_t version = 0;
    if (!jp_u32(&j, &version) || version != TOTP_STORE_VERSION) return false;
    if (!jp_consume(&j, ',')) return false;
    if (!jp_key(&j, "entries")) return false;
    if (!jp_consume(&j, '[')) return false;
    jp_skip_ws(&j);
    if (j.p < j.end && *j.p == ']') {
        j.p++;
    } else {
        for (;;) {
            if (g_app.totp_count >= MAX_TOTP_ENTRIES) return false;
            totp_entry_t *e = &g_app.totp_entries[g_app.totp_count];
            if (!parse_entry(&j, e)) return false;
            for (uint32_t i = 0; i < g_app.totp_count; i++) {
                if (g_app.totp_entries[i].id == e->id) return false;
            }
            g_app.totp_count++;
            if (e->id >= g_app.next_totp_id)
                g_app.next_totp_id = e->id + 1;
            jp_skip_ws(&j);
            if (j.p < j.end && *j.p == ',') {
                j.p++;
                continue;
            }
            break;
        }
        if (!jp_consume(&j, ']')) return false;
    }
    if (!jp_consume(&j, '}')) return false;
    jp_skip_ws(&j);
    return j.p == j.end;
}

bool totp_load(void)
{
    totp_clear();
    if (!secure_storage_vault_ready()) return false;
    if (!secure_storage_exists(SEC_TIER_VAULT, TOTP_STORE_FILE)) return true;
    size_t len = 0;
    char *buf = secure_storage_read(SEC_TIER_VAULT, TOTP_STORE_FILE, &len);
    if (!buf) {
        hal_log("Authenticator", "TOTP store unreadable/corrupt; failing closed");
        return false;
    }
    bool ok = parse_doc(buf, len);
    if (!ok) {
        totp_clear();
        hal_log("Authenticator", "TOTP store malformed; failing closed");
    }
    secure_storage_free(buf, len);
    return ok;
}

/* ---- Mutations ---- */

static void rollback_after_save_failure(void)
{
    if (!totp_load()) {
        totp_clear();
        app_vault_fail_closed(
            "Authenticator store rollback failed; locking fail-closed");
    }
}

totp_entry_t *totp_find(uint32_t id)
{
    if (id == 0 || id == UINT32_MAX) return NULL;
    for (uint32_t i = 0; i < g_app.totp_count; i++) {
        if (g_app.totp_entries[i].id == id) return &g_app.totp_entries[i];
    }
    return NULL;
}

static uint32_t alloc_entry_id(void)
{
    uint32_t id = g_app.next_totp_id ? g_app.next_totp_id : 1;
    if (id == UINT32_MAX) id = 1;
    for (uint32_t i = 0; i <= MAX_TOTP_ENTRIES; i++) {
        if (!totp_find(id)) {
            g_app.next_totp_id =
                (id == UINT32_MAX - 1u) ? UINT32_MAX : id + 1u;
            return id;
        }
        id = (id == UINT32_MAX - 1u) ? 1u : id + 1u;
    }
    return 0;
}

totp_entry_t *totp_find_duplicate(const char *issuer, const char *account,
                                  const uint8_t *secret, size_t secret_len,
                                  uint8_t algorithm, uint8_t digits,
                                  uint16_t period)
{
    if (!issuer || !account || !secret) return NULL;
    for (uint32_t i = 0; i < g_app.totp_count; i++) {
        totp_entry_t *e = &g_app.totp_entries[i];
        if (e->secret_len == secret_len &&
            memcmp(e->secret, secret, secret_len) == 0 &&
            e->algorithm == algorithm && e->digits == digits &&
            e->period == period && strcmp(e->issuer, issuer) == 0 &&
            strcmp(e->account, account) == 0)
            return e;
    }
    return NULL;
}

/* Wipe a destination buffer before replacing a text field so shorter values
 * never leave the previous suffix in RAM. */
static void wipe_copy(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) return;
    if (src && (uintptr_t)src >= (uintptr_t)dst &&
        (uintptr_t)src < (uintptr_t)dst + cap)
        return;
    crypto_wipe(dst, cap);
    snprintf(dst, cap, "%s", src ? src : "");
}

totp_entry_t *totp_add(const char *title, const char *issuer,
                       const char *account, const uint8_t *secret,
                       size_t secret_len, uint8_t algorithm, uint8_t digits,
                       uint16_t period)
{
    if (!totp_valid_title(title) || !totp_valid_issuer(issuer) ||
        !totp_valid_account(account))
        return NULL;
    if (!secret || secret_len < TOTP_MIN_SECRET_BYTES ||
        secret_len > TOTP_MAX_SECRET_BYTES)
        return NULL;
    if (algorithm > TOTP_ALG_SHA512) return NULL;
    if (digits != 6 && digits != 7 && digits != 8) return NULL;
    if (period < TOTP_PERIOD_MIN || period > TOTP_PERIOD_MAX) return NULL;
    if (g_app.totp_count >= MAX_TOTP_ENTRIES) return NULL;
    if (!secure_storage_vault_ready()) return NULL;
    if (g_app.totp_count >= MAX_TOTP_ENTRIES) return NULL;
    uint32_t id = alloc_entry_id();
    if (id == 0) return NULL;
    totp_entry_t *e = &g_app.totp_entries[g_app.totp_count];
    crypto_wipe(e, sizeof(*e));
    e->id = id;
    wipe_copy(e->title, sizeof(e->title), title);
    wipe_copy(e->issuer, sizeof(e->issuer), issuer ? issuer : "");
    wipe_copy(e->account, sizeof(e->account), account ? account : "");
    memcpy(e->secret, secret, secret_len);
    e->secret_len = (uint8_t)secret_len;
    e->algorithm = algorithm;
    e->digits = digits;
    e->period = period;
    g_app.totp_count++;
    if (!totp_save()) {
        rollback_after_save_failure();
        return NULL;
    }
    return totp_find(id);
}

bool totp_rename(uint32_t id, const char *title)
{
    if (!totp_valid_title(title)) return false;
    totp_entry_t *e = totp_find(id);
    if (!e) return false;
    if (strcmp(e->title, title) == 0) return true;
    char backup[TOTP_MAX_TITLE_LEN];
    memcpy(backup, e->title, sizeof(backup));
    wipe_copy(e->title, sizeof(e->title), title);
    if (!totp_save()) {
        wipe_copy(e->title, sizeof(e->title), backup);
        crypto_wipe(backup, sizeof(backup));
        rollback_after_save_failure();
        return false;
    }
    crypto_wipe(backup, sizeof(backup));
    return true;
}

bool totp_delete(uint32_t id)
{
    for (uint32_t i = 0; i < g_app.totp_count; i++) {
        if (g_app.totp_entries[i].id != id) continue;
        for (uint32_t k = i; k + 1 < g_app.totp_count; k++)
            g_app.totp_entries[k] = g_app.totp_entries[k + 1];
        g_app.totp_count--;
        crypto_wipe(&g_app.totp_entries[g_app.totp_count],
                    sizeof(totp_entry_t));
        if (!totp_save()) {
            rollback_after_save_failure();
            return false;
        }
        return true;
    }
    return false;
}

bool totp_generate_entry(const totp_entry_t *entry, uint64_t timestamp,
                         uint32_t *out_code)
{
    if (!entry || !out_code) return false;
    return totp_generate_code(entry->algorithm, entry->secret,
                              entry->secret_len, entry->digits, entry->period,
                              timestamp, out_code);
}
