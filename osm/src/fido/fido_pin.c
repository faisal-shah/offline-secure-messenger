#include "fido_pin.h"
#include "fido.h"
#include "fido_cbor.h"
#include "fido_crypto.h"
#include "../crypto.h"
#include "../hal/hal_rng.h"
#include "../hal/hal_time.h"
#include "../security/proto_crypto.h"
#include "../security/secure_storage.h"
#include "../text_util.h"

#include <mbedtls/aes.h>
#include <mbedtls/md.h>
#include <stdio.h>
#include <string.h>

#define FIDO_PIN_FILE_MAGIC "OSMPIN 1"
#define FIDO_PIN_CTAP_PROTO1 1u
#define FIDO_PIN_CTAP_PROTO2 2u
#define FIDO_PIN_TAG_LEN_PROTO1 16u
#define FIDO_PIN_TAG_LEN_PROTO2 32u
#define FIDO_PIN_MAX_REQUEST_PARAMS 12u
#define FIDO_PIN_MAX_KDF_OUT 64u
#define FIDO_PIN_MAX_PIN_BLOCK 64u
#define FIDO_PIN_DECRYPT_MAX 192u

typedef struct {
    bool ka_valid;
    uint8_t ka_priv[32];
    uint8_t ka_pub[65];

    bool token_valid;
    bool token_in_use;
    bool legacy; /* issued by legacy getPinToken (0x05), not 0x09 */
    uint8_t token[32];
    uint8_t perms;
    bool has_rp;
    uint8_t rp_hash[32];
    uint32_t issued_ms;
    uint32_t used_ms;
} fido_pin_proto_state_t;

static bool s_set;
static uint8_t s_hash[16];
static uint8_t s_retries = FIDO_PIN_MAX_RETRIES;
static bool s_force_change;
static bool s_storage_fault;     /* last PIN-state save failed */
static uint8_t s_mismatch;       /* consecutive mismatches since power-on */
static bool s_auth_blocked;      /* PIN_AUTH_BLOCKED until power cycle */
static uint32_t s_token_gen;
static fido_pin_proto_state_t s_proto[2];
#ifndef OSM_MCU_BUILD
static bool s_test_fail_save_once;
#endif

static bool token_time_ok(size_t idx);

static uint32_t now_ms(void)
{
    return hal_get_ms();
}

static void token_state_clear(fido_pin_proto_state_t *p)
{
    crypto_wipe(p->token, sizeof(p->token));
    p->token_valid = false;
    p->token_in_use = false;
    p->legacy = false;
    p->perms = 0;
    p->has_rp = false;
    crypto_wipe(p->rp_hash, sizeof(p->rp_hash));
    p->issued_ms = 0;
    p->used_ms = 0;
}

static void tokens_reset_all(void)
{
    for (size_t i = 0; i < 2; i++)
        token_state_clear(&s_proto[i]);
    s_token_gen++;
}

static void keys_clear_all(void)
{
    for (size_t i = 0; i < 2; i++) {
        crypto_wipe(s_proto[i].ka_priv, sizeof(s_proto[i].ka_priv));
        crypto_wipe(s_proto[i].ka_pub, sizeof(s_proto[i].ka_pub));
        s_proto[i].ka_valid = false;
    }
}

static void pin_state_clear_memory(void)
{
    s_set = false;
    crypto_wipe(s_hash, sizeof(s_hash));
    s_retries = FIDO_PIN_MAX_RETRIES;
    s_force_change = false;
}

void fido_pin_init(void)
{
    pin_state_clear_memory();
    s_storage_fault = false;
    s_mismatch = 0;
    s_auth_blocked = false;
    keys_clear_all();
    s_token_gen++;
    for (size_t i = 0; i < 2; i++)
        token_state_clear(&s_proto[i]);
}

void fido_pin_wipe_vault_state(void)
{
    pin_state_clear_memory();
    s_storage_fault = false;
    keys_clear_all();
    tokens_reset_all();
}

bool fido_pin_protocol_supported(uint8_t protocol)
{
    return protocol == FIDO_PIN_CTAP_PROTO1 || protocol == FIDO_PIN_CTAP_PROTO2;
}

bool fido_pin_is_set(void) { return s_set; }

uint8_t fido_pin_retries_remaining(void)
{
    return s_set ? s_retries : FIDO_PIN_MAX_RETRIES;
}

bool fido_pin_blocked(void)
{
    return s_set && s_retries == 0;
}

bool fido_pin_power_cycle_required(void)
{
    return s_set && s_retries > 0 && s_auth_blocked;
}

bool fido_pin_force_change(void) { return s_force_change; }
bool fido_pin_storage_fault(void) { return s_storage_fault; }

uint32_t fido_pin_token_generation(void) { return s_token_gen; }

bool fido_pin_token_active(void)
{
    for (size_t i = 0; i < 2; i++) {
        if (s_proto[i].token_valid && s_proto[i].token_in_use &&
            token_time_ok(i))
            return true;
    }
    return false;
}

static bool pin_hash16(const uint8_t *pin, size_t len, uint8_t out[16])
{
    uint8_t sha[32];
    if (!fido_sha256(pin, len, sha)) return false;
    memcpy(out, sha, 16);
    crypto_wipe(sha, sizeof(sha));
    return true;
}

bool fido_pin_validate(const uint8_t *pin, size_t len)
{
    if (!pin || len == 0 || len > FIDO_PIN_MAX_BYTES) return false;
    if (memchr(pin, 0, len)) return false;
    if (!osm_utf8_valid((const char *)pin, len)) return false;
    size_t cps = 0;
    for (size_t i = 0; i < len; i++) {
        if ((pin[i] & 0xC0u) != 0x80u) cps++;
    }
    return cps >= FIDO_PIN_MIN_CODE_POINTS && cps <= FIDO_PIN_MAX_BYTES;
}

/* ---- PIN state persistence (vault tier) ---- */

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_u32_dec(const char *s, uint32_t *out)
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

static bool parse_pin_file(const char *buf, size_t len)
{
    size_t pos = 0;
    int stage = 0; /* 0 header, 1 SET, 2 fields, 3 done */
    bool got_hash = false, got_retries = false, got_force = false;
    bool set = false;
    uint8_t hash[16];
    uint32_t retries = FIDO_PIN_MAX_RETRIES;
    bool force = false;
    bool ok = true;
    memset(hash, 0, sizeof(hash));

    while (ok && pos < len) {
        size_t start = pos;
        size_t nl = pos;
        while (nl < len && buf[nl] != '\n') nl++;
        size_t ll = nl - start;
        if (ll > 0 && buf[start + ll - 1] == '\r') ll--;
        if (memchr(buf + start, '\0', nl - start) != NULL) {
            ok = false;
            break;
        }
        char line[96];
        if (ll >= sizeof(line)) { ok = false; break; }
        memcpy(line, buf + start, ll);
        line[ll] = '\0';
        pos = (nl < len) ? nl + 1 : len;
        if (line[0] == '\0') continue;

        if (stage == 0) {
            if (strcmp(line, FIDO_PIN_FILE_MAGIC) != 0) { ok = false; break; }
            stage = 1;
        } else if (stage == 1) {
            if (strcmp(line, "SET 0") == 0) {
                set = false;
                stage = 3;
            } else if (strcmp(line, "SET 1") == 0) {
                set = true;
                stage = 2;
            } else {
                ok = false;
                break;
            }
        } else if (stage == 2) {
            if (strncmp(line, "HASH ", 5) == 0) {
                if (got_hash || strlen(line + 5) != 32) { ok = false; break; }
                for (size_t i = 0; i < 16; i++) {
                    int hi = hex_nibble(line[5 + i * 2]);
                    int lo = hex_nibble(line[5 + i * 2 + 1]);
                    if (hi < 0 || lo < 0) { ok = false; break; }
                    hash[i] = (uint8_t)((hi << 4) | lo);
                }
                if (ok) got_hash = true;
            } else if (strncmp(line, "RETRIES ", 8) == 0) {
                if (got_retries || !parse_u32_dec(line + 8, &retries) ||
                    retries > FIDO_PIN_MAX_RETRIES) {
                    ok = false;
                    break;
                }
                got_retries = true;
            } else if (strncmp(line, "FORCE ", 6) == 0) {
                if (got_force) { ok = false; break; }
                if (strcmp(line + 6, "0") == 0) force = false;
                else if (strcmp(line + 6, "1") == 0) force = true;
                else { ok = false; break; }
                got_force = true;
            } else {
                ok = false;
                break;
            }
            if (got_hash && got_retries && got_force) stage = 3;
        } else {
            ok = false; /* data after complete record */
        }
    }
    if (ok && stage != 3) ok = false;
    if (ok && set && (!got_hash || !got_retries || !got_force)) ok = false;
    if (ok) {
        s_set = set;
        memcpy(s_hash, hash, sizeof(s_hash));
        s_retries = set ? (uint8_t)retries : FIDO_PIN_MAX_RETRIES;
        s_force_change = set ? force : false;
    }
    crypto_wipe(hash, sizeof(hash));
    return ok;
}

fido_pin_load_result_t fido_pin_load(void)
{
    pin_state_clear_memory();
    s_storage_fault = false;
    keys_clear_all();
    tokens_reset_all();
    if (!secure_storage_vault_ready()) return FIDO_PIN_LOAD_CORRUPT;
    if (!secure_storage_exists(SEC_TIER_VAULT, FIDO_PIN_FILE)) {
        s_retries = FIDO_PIN_MAX_RETRIES;
        s_mismatch = 0;
        s_auth_blocked = false;
        return FIDO_PIN_LOAD_MISSING;
    }
    size_t len = 0;
    char *buf = secure_storage_read(SEC_TIER_VAULT, FIDO_PIN_FILE, &len);
    if (!buf) return FIDO_PIN_LOAD_CORRUPT;
    bool ok = parse_pin_file(buf, len);
    secure_storage_free(buf, len);
    if (!ok) {
        pin_state_clear_memory();
        return FIDO_PIN_LOAD_CORRUPT;
    }
    if (!s_set) {
        s_retries = FIDO_PIN_MAX_RETRIES;
        s_mismatch = 0;
        s_auth_blocked = false;
    } else if (s_retries == 0) {
        s_auth_blocked = false;
    }
    return FIDO_PIN_LOAD_OK;
}

bool fido_pin_save(void)
{
    if (!secure_storage_vault_ready()) return false;
#ifndef OSM_MCU_BUILD
    if (s_test_fail_save_once) {
        s_test_fail_save_once = false;
        return false;
    }
#endif
    char buf[160];
    int n = 0;
    if (s_set) {
        n = snprintf(buf, sizeof(buf), "%s\nSET 1\nHASH ", FIDO_PIN_FILE_MAGIC);
        if (n < 0 || (size_t)n + 32 + 48 >= sizeof(buf)) {
            crypto_wipe(buf, sizeof(buf));
            return false;
        }
        for (size_t i = 0; i < 16; i++)
            n += snprintf(buf + n, sizeof(buf) - (size_t)n, "%02x", s_hash[i]);
        n += snprintf(buf + n, sizeof(buf) - (size_t)n,
                      "\nRETRIES %u\nFORCE %d\n",
                      (unsigned)s_retries, s_force_change ? 1 : 0);
    } else {
        n = snprintf(buf, sizeof(buf), "%s\nSET 0\n", FIDO_PIN_FILE_MAGIC);
    }
    bool ok = n > 0 && (size_t)n < sizeof(buf) &&
              secure_storage_write(SEC_TIER_VAULT, FIDO_PIN_FILE,
                                   buf, (size_t)n);
    crypto_wipe(buf, sizeof(buf));
    return ok;
}

/* ---- PIN/UV auth protocol crypto ---- */

static bool hmac_sha256_2(const uint8_t *key, size_t key_len,
                          const uint8_t *p1, size_t l1,
                          const uint8_t *p2, size_t l2,
                          uint8_t out[32])
{
    if (!key || key_len == 0 || (!p1 && l1 > 0) || (!p2 && l2 > 0) || !out)
        return false;
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!info) return false;
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    bool ok = mbedtls_md_setup(&ctx, info, 1) == 0 &&
              mbedtls_md_hmac_starts(&ctx, key, key_len) == 0 &&
              (!l1 || mbedtls_md_hmac_update(&ctx, p1, l1) == 0) &&
              (!l2 || mbedtls_md_hmac_update(&ctx, p2, l2) == 0) &&
              mbedtls_md_hmac_finish(&ctx, out) == 0;
    mbedtls_md_free(&ctx);
    if (!ok) crypto_wipe(out, 32);
    return ok;
}

static bool pin_auth_compute(uint8_t proto, const uint8_t *key,
                             size_t key_len, const uint8_t *msg,
                             size_t msg_len, uint8_t out[32],
                             size_t *out_len)
{
    if (!key || key_len < 32 || !out || !out_len) return false;
    if (proto == FIDO_PIN_CTAP_PROTO2 && key_len > 32) key_len = 32;
    if (!proto_hmac_sha256(key, key_len, msg, msg_len, out)) return false;
    *out_len = (proto == FIDO_PIN_CTAP_PROTO1)
        ? FIDO_PIN_TAG_LEN_PROTO1 : FIDO_PIN_TAG_LEN_PROTO2;
    return true;
}

static bool aes_cbc_crypt(bool encrypt, const uint8_t key[32],
                          const uint8_t iv[16], const uint8_t *in,
                          uint8_t *out, size_t len)
{
    if (!key || !iv || !in || !out || len == 0 || (len % 16u) != 0)
        return false;
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int rc = encrypt ? mbedtls_aes_setkey_enc(&aes, key, 256)
                     : mbedtls_aes_setkey_dec(&aes, key, 256);
    if (rc == 0) {
        uint8_t ivbuf[16];
        memcpy(ivbuf, iv, sizeof(ivbuf));
        rc = mbedtls_aes_crypt_cbc(&aes,
                encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
                len, ivbuf, in, out);
        crypto_wipe(ivbuf, sizeof(ivbuf));
    }
    mbedtls_aes_free(&aes);
    crypto_wipe(&aes, sizeof(aes));
    return rc == 0;
}

static bool pin_kdf(uint8_t proto, const uint8_t z[32], uint8_t out[64],
                    size_t *out_len)
{
    if (proto == FIDO_PIN_CTAP_PROTO1) {
        if (!fido_sha256(z, 32, out)) return false;
        *out_len = 32;
        return true;
    }
    uint8_t zeros[32];
    memset(zeros, 0, sizeof(zeros));
    uint8_t prk[32];
    uint8_t hmac_key[32];
    uint8_t aes_key[32];
    bool ok = proto_hmac_sha256(zeros, sizeof(zeros), z, 32, prk) &&
              hmac_sha256_2(prk, sizeof(prk),
                            (const uint8_t *)"CTAP2 HMAC key", 14,
                            (const uint8_t *)"\x01", 1, hmac_key) &&
              hmac_sha256_2(prk, sizeof(prk),
                            (const uint8_t *)"CTAP2 AES key", 13,
                            (const uint8_t *)"\x01", 1, aes_key);
    if (ok) {
        memcpy(out, hmac_key, 32);
        memcpy(out + 32, aes_key, 32);
        *out_len = 64;
    }
    crypto_wipe(prk, sizeof(prk));
    crypto_wipe(hmac_key, sizeof(hmac_key));
    crypto_wipe(aes_key, sizeof(aes_key));
    return ok;
}

static bool pin_encrypt(uint8_t proto, const uint8_t *shared,
                        size_t shared_len, const uint8_t *pt, size_t pt_len,
                        uint8_t *out, size_t out_cap, size_t *out_len)
{
    *out_len = 0;
    if (!shared || !pt || !out || pt_len == 0 || (pt_len % 16u) != 0)
        return false;
    if (proto == FIDO_PIN_CTAP_PROTO1) {
        if (shared_len < 32 || out_cap < pt_len) return false;
        uint8_t zero_iv[16];
        memset(zero_iv, 0, sizeof(zero_iv));
        if (!aes_cbc_crypt(true, shared, zero_iv, pt, out, pt_len))
            return false;
        *out_len = pt_len;
        return true;
    }
    if (shared_len < 64 || out_cap < 16 + pt_len) return false;
    hal_random_bytes(out, 16);
    if (!aes_cbc_crypt(true, shared + 32, out, pt, out + 16, pt_len)) {
        crypto_wipe(out, 16 + pt_len);
        return false;
    }
    *out_len = 16 + pt_len;
    return true;
}

static bool pin_decrypt(uint8_t proto, const uint8_t *shared,
                        size_t shared_len, const uint8_t *ct, size_t ct_len,
                        uint8_t *out, size_t out_cap, size_t *out_len)
{
    *out_len = 0;
    if (!shared || !ct || !out) return false;
    if (proto == FIDO_PIN_CTAP_PROTO1) {
        if (shared_len < 32 || ct_len == 0 || (ct_len % 16u) != 0 ||
            ct_len > out_cap)
            return false;
        uint8_t zero_iv[16];
        memset(zero_iv, 0, sizeof(zero_iv));
        if (!aes_cbc_crypt(false, shared, zero_iv, ct, out, ct_len)) {
            crypto_wipe(out, ct_len);
            return false;
        }
        *out_len = ct_len;
        return true;
    }
    if (shared_len < 64 || ct_len < 16 + 16 || ((ct_len - 16) % 16u) != 0 ||
        ct_len - 16 > out_cap)
        return false;
    size_t plen = ct_len - 16;
    if (!aes_cbc_crypt(false, shared + 32, ct, ct + 16, out, plen)) {
        crypto_wipe(out, plen);
        return false;
    }
    *out_len = plen;
    return true;
}

static bool parse_key_agreement(const uint8_t *raw, size_t len,
                                uint8_t pub65[65])
{
    if (!raw || len == 0) return false;
    cbor_reader_t r;
    cbor_reader_init(&r, raw, len);
    size_t map_n = 0;
    if (!cbor_read_map(&r, &map_n) || map_n > 8) return false;
    bool have_kty = false, have_alg = false, have_crv = false;
    bool have_x = false, have_y = false;
    uint8_t x[32], y[32];
    for (size_t i = 0; i < map_n; i++) {
        cbor_item_t k;
        if (!cbor_read_item(&r, &k)) return false;
        bool is_kty = false, is_alg = false, is_crv = false;
        bool is_x = false, is_y = false;
        if (k.type == CBOR_TYPE_UINT) {
            if (k.u == 1) is_kty = true;
            else if (k.u == 3) is_alg = true;
        } else if (k.type == CBOR_TYPE_NEG) {
            if (k.u == 0) is_crv = true;      /* -1 crv */
            else if (k.u == 1) is_x = true;   /* -2 x */
            else if (k.u == 2) is_y = true;   /* -3 y */
        }
        if (is_kty) {
            uint64_t v = 0;
            if (have_kty || !cbor_read_uint(&r, &v) || v != 2) return false;
            have_kty = true;
        } else if (is_alg) {
            int64_t v = 0;
            if (have_alg || !cbor_read_int(&r, &v) || v != -25) return false;
            have_alg = true;
        } else if (is_crv) {
            uint64_t v = 0;
            if (have_crv || !cbor_read_uint(&r, &v) || v != 1) return false;
            have_crv = true;
        } else if (is_x || is_y) {
            const uint8_t *b = NULL;
            size_t blen = 0;
            if (!cbor_read_bytes(&r, &b, &blen) || blen != 32) return false;
            if (is_x) {
                if (have_x) return false;
                memcpy(x, b, 32);
                have_x = true;
            } else {
                if (have_y) return false;
                memcpy(y, b, 32);
                have_y = true;
            }
        } else {
            if (!cbor_skip(&r)) return false;
        }
    }
    if (!cbor_reader_at_end(&r)) return false;
    if (!have_kty || !have_alg || !have_crv || !have_x || !have_y)
        return false;
    pub65[0] = 0x04;
    memcpy(pub65 + 1, x, 32);
    memcpy(pub65 + 33, y, 32);
    bool ok = proto_p256_pub_valid(pub65);
    crypto_wipe(x, sizeof(x));
    crypto_wipe(y, sizeof(y));
    if (!ok) crypto_wipe(pub65, 65);
    return ok;
}

static bool ensure_ka_key(size_t idx)
{
    if (idx >= 2) return false;
    if (s_proto[idx].ka_valid) return true;
    if (!proto_p256_keygen(s_proto[idx].ka_pub, s_proto[idx].ka_priv))
        return false;
    s_proto[idx].ka_valid = true;
    return true;
}

/* Returns CTAP2_OK or INVALID_PARAMETER for key agreement errors. */
static uint8_t pin_decapsulate(uint8_t proto, const uint8_t *raw, size_t len,
                               uint8_t shared[64], size_t *shared_len)
{
    uint8_t peer[65];
    if (!parse_key_agreement(raw, len, peer))
        return FIDO_CTAP1_ERR_INVALID_PARAMETER;
    size_t idx = proto - 1;
    if (!ensure_ka_key(idx)) {
        crypto_wipe(peer, sizeof(peer));
        return FIDO_CTAP2_ERR_PROCESSING;
    }
    uint8_t z[32];
    bool ok = proto_p256_shared(s_proto[idx].ka_priv, peer, z) &&
              pin_kdf(proto, z, shared, shared_len);
    crypto_wipe(z, sizeof(z));
    crypto_wipe(peer, sizeof(peer));
    return ok ? FIDO_CTAP2_OK : FIDO_CTAP1_ERR_INVALID_PARAMETER;
}

static bool shared_auth_ok(uint8_t proto, const uint8_t *shared,
                           size_t shared_len, const uint8_t *p1, size_t l1,
                           const uint8_t *p2, size_t l2,
                           const uint8_t *sig, size_t sig_len)
{
    size_t klen = shared_len;
    if (proto == FIDO_PIN_CTAP_PROTO2 && klen > 32) klen = 32;
    if (klen < 32) return false;
    uint8_t mac[32];
    if (!hmac_sha256_2(shared, klen, p1, l1, p2, l2, mac)) return false;
    size_t want = (proto == FIDO_PIN_CTAP_PROTO1)
        ? FIDO_PIN_TAG_LEN_PROTO1 : FIDO_PIN_TAG_LEN_PROTO2;
    bool ok = sig_len == want && fido_bytes_equal(sig, mac, want);
    crypto_wipe(mac, sizeof(mac));
    return ok;
}

/* ---- retry / lockout state ---- */

static uint8_t pin_register_mismatch(void)
{
    uint8_t prev_retries = s_retries;
    uint8_t prev_mismatch = s_mismatch;
    bool prev_blocked = s_auth_blocked;
    if (s_retries > 0) s_retries--;
    if (s_mismatch < 255) s_mismatch++;
    if (s_retries == 0)
        s_auth_blocked = false;
    else if (s_mismatch >= 3)
        s_auth_blocked = true;
    /* A wrong PIN invalidates the session key agreement and any token. */
    keys_clear_all();
    tokens_reset_all();
    if (!fido_pin_save()) {
        /* Keep the counters consistent with disk and surface a distinct
         * storage fault instead of pretending retries reached zero. */
        s_retries = prev_retries;
        s_mismatch = prev_mismatch;
        s_auth_blocked = prev_blocked;
        s_storage_fault = true;
        return FIDO_CTAP2_ERR_PROCESSING;
    }
    if (s_retries == 0) return FIDO_CTAP2_ERR_PIN_BLOCKED;
    if (s_auth_blocked) return FIDO_CTAP2_ERR_PIN_AUTH_BLOCKED;
    return FIDO_CTAP2_ERR_PIN_INVALID;
}

static uint8_t pin_verify_current_hash(const uint8_t hash[16])
{
    if (s_storage_fault) return FIDO_CTAP2_ERR_PROCESSING;
    if (!s_set) return FIDO_CTAP2_ERR_PIN_NOT_SET;
    if (s_retries == 0) return FIDO_CTAP2_ERR_PIN_BLOCKED;
    if (s_auth_blocked) return FIDO_CTAP2_ERR_PIN_AUTH_BLOCKED;
    if (!fido_bytes_equal(hash, s_hash, 16))
        return pin_register_mismatch();
    bool dirty = s_retries != FIDO_PIN_MAX_RETRIES || s_mismatch != 0 ||
                 s_auth_blocked;
    uint8_t prev_retries = s_retries;
    uint8_t prev_mismatch = s_mismatch;
    bool prev_blocked = s_auth_blocked;
    s_retries = FIDO_PIN_MAX_RETRIES;
    s_mismatch = 0;
    s_auth_blocked = false;
    if (dirty && !fido_pin_save()) {
        s_retries = prev_retries;
        s_mismatch = prev_mismatch;
        s_auth_blocked = prev_blocked;
        s_storage_fault = true;
        return FIDO_CTAP2_ERR_PROCESSING;
    }
    return FIDO_CTAP2_OK;
}

/* Decrypt newPinEnc into pin[64] and validate policy. Returns CTAP status. */
static uint8_t decrypt_and_validate_new_pin(uint8_t proto,
                                            const uint8_t *shared,
                                            size_t shared_len,
                                            const uint8_t *enc,
                                            size_t enc_len,
                                            uint8_t pin_out[64],
                                            size_t *pin_len_out)
{
    *pin_len_out = 0;
    uint8_t padded[FIDO_PIN_DECRYPT_MAX];
    size_t plen = 0;
    if (!pin_decrypt(proto, shared, shared_len, enc, enc_len,
                     padded, sizeof(padded), &plen)) {
        crypto_wipe(padded, sizeof(padded));
        return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
    }
    if (plen != FIDO_PIN_MAX_PIN_BLOCK) {
        crypto_wipe(padded, sizeof(padded));
        return FIDO_CTAP1_ERR_INVALID_PARAMETER;
    }
    size_t len = plen;
    while (len > 0 && padded[len - 1] == 0) len--;
    uint8_t status = FIDO_CTAP2_OK;
    if (!fido_pin_validate(padded, len)) {
        status = FIDO_CTAP2_ERR_PIN_POLICY_VIOLATION;
    } else {
        memcpy(pin_out, padded, len);
        *pin_len_out = len;
    }
    crypto_wipe(padded, sizeof(padded));
    return status;
}

/* ---- authenticatorClientPIN request parsing/handlers ---- */

typedef struct {
    bool have_proto;
    uint64_t proto;
    bool have_sub;
    uint64_t sub;
    bool have_key;
    const uint8_t *key_raw;
    size_t key_len;
    bool have_pin_auth;
    const uint8_t *pin_auth;
    size_t pin_auth_len;
    bool have_new_pin;
    const uint8_t *new_pin;
    size_t new_pin_len;
    bool have_hash;
    const uint8_t *pin_hash;
    size_t pin_hash_len;
    bool have_perms;
    uint64_t perms;
    bool have_rpid;
    const uint8_t *rpid;
    size_t rpid_len;
} clientpin_req_t;

static uint8_t parse_raw_item(cbor_reader_t *r, cbor_type_t want,
                              const uint8_t **raw, size_t *raw_len)
{
    size_t start = r->pos;
    cbor_item_t item;
    if (!cbor_read_item(r, &item)) return FIDO_CTAP2_ERR_INVALID_CBOR;
    if (item.type != want) {
        if (!cbor_skip_item(r, &item)) return FIDO_CTAP2_ERR_INVALID_CBOR;
        return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    }
    if (!cbor_skip_item(r, &item)) return FIDO_CTAP2_ERR_INVALID_CBOR;
    size_t end = r->pos;
    *raw = r->buf + start;
    *raw_len = end - start;
    return FIDO_CTAP2_OK;
}

static uint8_t parse_clientpin_request(const uint8_t *body, size_t body_len,
                                       clientpin_req_t *req)
{
    memset(req, 0, sizeof(*req));
    if (!cbor_validate(body, body_len))
        return FIDO_CTAP2_ERR_INVALID_CBOR;
    cbor_reader_t r;
    cbor_reader_init(&r, body, body_len);
    size_t map_n = 0;
    if (!cbor_read_map(&r, &map_n))
        return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    if (map_n > 16) return FIDO_CTAP2_ERR_LIMIT_EXCEEDED;
    uint8_t err = FIDO_CTAP2_OK;
    for (size_t i = 0; i < map_n && err == FIDO_CTAP2_OK; i++) {
        cbor_item_t k;
        if (!cbor_read_item(&r, &k)) {
            err = FIDO_CTAP2_ERR_INVALID_CBOR;
            break;
        }
        if (k.type != CBOR_TYPE_UINT) {
            if (!cbor_skip_item(&r, &k)) err = FIDO_CTAP2_ERR_INVALID_CBOR;
            continue;
        }
        switch (k.u) {
        case 1:
            err = cbor_read_uint(&r, &req->proto)
                ? FIDO_CTAP2_OK : FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            if (err == FIDO_CTAP2_OK) req->have_proto = true;
            break;
        case 2:
            err = cbor_read_uint(&r, &req->sub)
                ? FIDO_CTAP2_OK : FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            if (err == FIDO_CTAP2_OK) req->have_sub = true;
            break;
        case 3:
            err = parse_raw_item(&r, CBOR_TYPE_MAP,
                                 &req->key_raw, &req->key_len);
            if (err == FIDO_CTAP2_OK) req->have_key = true;
            break;
        case 4: {
            const uint8_t *b = NULL; size_t blen = 0;
            err = cbor_read_bytes(&r, &b, &blen)
                ? FIDO_CTAP2_OK : FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            if (err == FIDO_CTAP2_OK) {
                req->pin_auth = b; req->pin_auth_len = blen;
                req->have_pin_auth = true;
            }
            break;
        }
        case 5: {
            const uint8_t *b = NULL; size_t blen = 0;
            err = cbor_read_bytes(&r, &b, &blen)
                ? FIDO_CTAP2_OK : FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            if (err == FIDO_CTAP2_OK) {
                req->new_pin = b; req->new_pin_len = blen;
                req->have_new_pin = true;
            }
            break;
        }
        case 6: {
            const uint8_t *b = NULL; size_t blen = 0;
            err = cbor_read_bytes(&r, &b, &blen)
                ? FIDO_CTAP2_OK : FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            if (err == FIDO_CTAP2_OK) {
                req->pin_hash = b; req->pin_hash_len = blen;
                req->have_hash = true;
            }
            break;
        }
        case 9:
            err = cbor_read_uint(&r, &req->perms)
                ? FIDO_CTAP2_OK : FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            if (err == FIDO_CTAP2_OK) req->have_perms = true;
            break;
        case 10: {
            const uint8_t *b = NULL; size_t blen = 0;
            err = cbor_read_text(&r, &b, &blen)
                ? FIDO_CTAP2_OK : FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            if (err == FIDO_CTAP2_OK) {
                req->rpid = b; req->rpid_len = blen;
                req->have_rpid = true;
            }
            break;
        }
        default:
            if (!cbor_skip(&r)) err = FIDO_CTAP2_ERR_INVALID_CBOR;
            break;
        }
    }
    if (err == FIDO_CTAP2_OK && !cbor_reader_at_end(&r))
        err = FIDO_CTAP2_ERR_INVALID_CBOR;
    return err;
}

static bool validate_rpid_text(const uint8_t *txt, size_t len)
{
    if (!txt || len == 0 || len >= FIDO_RP_ID_MAX) return false;
    if (memchr(txt, 0, len)) return false;
    if (!osm_utf8_valid((const char *)txt, len)) return false;
    for (size_t i = 0; i < len; i++) {
        if (txt[i] < 0x20 || txt[i] == 0x7F) return false;
    }
    return true;
}

static bool rpid_hash(const uint8_t *txt, size_t len, uint8_t out[32])
{
    if (!validate_rpid_text(txt, len)) return false;
    return fido_sha256(txt, len, out);
}

static uint8_t cp_get_retries(const clientpin_req_t *req, uint8_t *out,
                              size_t out_cap, size_t *out_len)
{
    (void)req;
    cbor_writer_t w;
    cbor_writer_init(&w, out, out_cap);
    cbor_write_map(&w, 2);
    cbor_write_uint(&w, 3);
    cbor_write_uint(&w, s_set ? s_retries : FIDO_PIN_MAX_RETRIES);
    cbor_write_uint(&w, 4);
    cbor_write_bool(&w, fido_pin_power_cycle_required());
    if (!cbor_writer_ok(&w)) return FIDO_CTAP2_ERR_PROCESSING;
    *out_len = w.len;
    return FIDO_CTAP2_OK;
}

static uint8_t cp_get_key_agreement(uint8_t proto, uint8_t *out,
                                    size_t out_cap, size_t *out_len)
{
    size_t idx = proto - 1;
    if (!ensure_ka_key(idx)) return FIDO_CTAP2_ERR_PROCESSING;
    cbor_writer_t w;
    cbor_writer_init(&w, out, out_cap);
    cbor_write_map(&w, 1);
    cbor_write_uint(&w, 1);
    cbor_write_map(&w, 5);
    cbor_write_uint(&w, 1); cbor_write_uint(&w, 2);
    cbor_write_uint(&w, 3); cbor_write_negint(&w, -25);
    cbor_write_negint(&w, -1); cbor_write_uint(&w, 1);
    cbor_write_negint(&w, -2);
    cbor_write_bytes(&w, s_proto[idx].ka_pub + 1, 32);
    cbor_write_negint(&w, -3);
    cbor_write_bytes(&w, s_proto[idx].ka_pub + 33, 32);
    if (!cbor_writer_ok(&w)) return FIDO_CTAP2_ERR_PROCESSING;
    *out_len = w.len;
    return FIDO_CTAP2_OK;
}

static uint8_t cp_set_pin(uint8_t proto, const clientpin_req_t *req,
                          uint8_t *out, size_t out_cap, size_t *out_len)
{
    (void)out; (void)out_cap;
    *out_len = 0;
    if (!req->have_key || !req->have_new_pin || !req->have_pin_auth)
        return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    if (s_set) return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
    if (s_storage_fault) return FIDO_CTAP2_ERR_PROCESSING;
    uint8_t shared[64];
    size_t shared_len = 0;
    uint8_t status = pin_decapsulate(proto, req->key_raw, req->key_len,
                                     shared, &shared_len);
    if (status != FIDO_CTAP2_OK) return status;
    if (!shared_auth_ok(proto, shared, shared_len,
                        req->new_pin, req->new_pin_len, NULL, 0,
                        req->pin_auth, req->pin_auth_len)) {
        crypto_wipe(shared, sizeof(shared));
        return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
    }
    uint8_t pin[FIDO_PIN_MAX_PIN_BLOCK];
    size_t pin_len = 0;
    status = decrypt_and_validate_new_pin(proto, shared, shared_len,
                                          req->new_pin, req->new_pin_len,
                                          pin, &pin_len);
    crypto_wipe(shared, sizeof(shared));
    if (status != FIDO_CTAP2_OK) {
        crypto_wipe(pin, sizeof(pin));
        return status;
    }
    uint8_t hash[16];
    bool ok = pin_hash16(pin, pin_len, hash);
    crypto_wipe(pin, sizeof(pin));
    if (!ok) return FIDO_CTAP2_ERR_PROCESSING;
    s_set = true;
    memcpy(s_hash, hash, sizeof(hash));
    s_retries = FIDO_PIN_MAX_RETRIES;
    s_force_change = false;
    s_mismatch = 0;
    s_auth_blocked = false;
    crypto_wipe(hash, sizeof(hash));
    if (!fido_pin_save()) {
        pin_state_clear_memory();
        s_storage_fault = true;
        return FIDO_CTAP2_ERR_PROCESSING;
    }
    s_storage_fault = false;
    tokens_reset_all();
    return FIDO_CTAP2_OK;
}

static uint8_t cp_change_pin(uint8_t proto, const clientpin_req_t *req,
                             uint8_t *out, size_t out_cap, size_t *out_len)
{
    (void)out; (void)out_cap;
    *out_len = 0;
    if (!req->have_key || !req->have_new_pin || !req->have_hash ||
        !req->have_pin_auth)
        return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    if (s_storage_fault) return FIDO_CTAP2_ERR_PROCESSING;
    if (!s_set) return FIDO_CTAP2_ERR_PIN_NOT_SET;
    if (s_retries == 0) return FIDO_CTAP2_ERR_PIN_BLOCKED;
    if (s_auth_blocked) return FIDO_CTAP2_ERR_PIN_AUTH_BLOCKED;
    uint8_t shared[64];
    size_t shared_len = 0;
    uint8_t status = pin_decapsulate(proto, req->key_raw, req->key_len,
                                     shared, &shared_len);
    if (status != FIDO_CTAP2_OK) return status;
    if (!shared_auth_ok(proto, shared, shared_len,
                        req->new_pin, req->new_pin_len,
                        req->pin_hash, req->pin_hash_len,
                        req->pin_auth, req->pin_auth_len)) {
        crypto_wipe(shared, sizeof(shared));
        return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
    }
    uint8_t old_hash[16];
    size_t plen = 0;
    bool decrypted = pin_decrypt(proto, shared, shared_len,
                                 req->pin_hash, req->pin_hash_len,
                                 old_hash, sizeof(old_hash), &plen) &&
                     plen == 16;
    if (!decrypted) memset(old_hash, 0, sizeof(old_hash));
    /* Verify old PIN hash (decrements/returns PIN_* on mismatch). */
    if (decrypted) {
        status = pin_verify_current_hash(old_hash);
    } else {
        /* Force a mismatch without comparing a zeroed hash by using a
         * guaranteed-different local copy path. */
        uint8_t wrong[16];
        memcpy(wrong, s_hash, sizeof(wrong));
        wrong[0] ^= 0xFF;
        status = pin_verify_current_hash(wrong);
        crypto_wipe(wrong, sizeof(wrong));
    }
    crypto_wipe(old_hash, sizeof(old_hash));
    if (status != FIDO_CTAP2_OK) {
        crypto_wipe(shared, sizeof(shared));
        return status;
    }
    uint8_t pin[FIDO_PIN_MAX_PIN_BLOCK];
    size_t pin_len = 0;
    status = decrypt_and_validate_new_pin(proto, shared, shared_len,
                                          req->new_pin, req->new_pin_len,
                                          pin, &pin_len);
    crypto_wipe(shared, sizeof(shared));
    if (status != FIDO_CTAP2_OK) {
        crypto_wipe(pin, sizeof(pin));
        return status;
    }
    uint8_t new_hash[16];
    if (!pin_hash16(pin, pin_len, new_hash)) {
        crypto_wipe(pin, sizeof(pin));
        return FIDO_CTAP2_ERR_PROCESSING;
    }
    crypto_wipe(pin, sizeof(pin));
    if (s_force_change && fido_bytes_equal(new_hash, s_hash, 16)) {
        crypto_wipe(new_hash, sizeof(new_hash));
        return FIDO_CTAP2_ERR_PIN_POLICY_VIOLATION;
    }
    uint8_t prev_hash[16];
    memcpy(prev_hash, s_hash, sizeof(prev_hash));
    bool prev_force = s_force_change;
    memcpy(s_hash, new_hash, sizeof(s_hash));
    crypto_wipe(new_hash, sizeof(new_hash));
    s_force_change = false;
    if (!fido_pin_save()) {
        memcpy(s_hash, prev_hash, sizeof(s_hash));
        s_force_change = prev_force;
        s_storage_fault = true;
        crypto_wipe(prev_hash, sizeof(prev_hash));
        return FIDO_CTAP2_ERR_PROCESSING;
    }
    s_storage_fault = false;
    crypto_wipe(prev_hash, sizeof(prev_hash));
    tokens_reset_all();
    return FIDO_CTAP2_OK;
}

static uint8_t cp_get_token(uint8_t proto, uint64_t sub,
                            const clientpin_req_t *req,
                            uint8_t *out, size_t out_cap, size_t *out_len)
{
    *out_len = 0;
    if (!req->have_key || !req->have_hash)
        return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    if (sub == 0x05) {
        if (req->have_perms || req->have_rpid)
            return FIDO_CTAP1_ERR_INVALID_PARAMETER;
    } else {
        if (!req->have_perms) return FIDO_CTAP2_ERR_MISSING_PARAMETER;
        if (req->perms == 0) return FIDO_CTAP1_ERR_INVALID_PARAMETER;
        if (req->perms & (FIDO_PIN_PERM_BE | FIDO_PIN_PERM_LBW |
                          FIDO_PIN_PERM_ACFG))
            return FIDO_CTAP2_ERR_UNAUTHORIZED_PERMISSION;
        uint64_t perms = req->perms & (FIDO_PIN_PERM_MC | FIDO_PIN_PERM_GA |
                                       FIDO_PIN_PERM_CM);
        if ((perms & (FIDO_PIN_PERM_MC | FIDO_PIN_PERM_GA)) &&
            !req->have_rpid)
            return FIDO_CTAP2_ERR_MISSING_PARAMETER;
        if (req->have_rpid && !validate_rpid_text(req->rpid, req->rpid_len))
            return FIDO_CTAP1_ERR_INVALID_PARAMETER;
    }
    if (s_storage_fault) return FIDO_CTAP2_ERR_PROCESSING;
    if (!s_set) return FIDO_CTAP2_ERR_PIN_NOT_SET;
    if (s_retries == 0) return FIDO_CTAP2_ERR_PIN_BLOCKED;
    if (s_auth_blocked) return FIDO_CTAP2_ERR_PIN_AUTH_BLOCKED;

    uint8_t shared[64];
    size_t shared_len = 0;
    uint8_t status = pin_decapsulate(proto, req->key_raw, req->key_len,
                                     shared, &shared_len);
    if (status != FIDO_CTAP2_OK) return status;

    uint8_t hash[16];
    size_t plen = 0;
    bool decrypted = pin_decrypt(proto, shared, shared_len,
                                 req->pin_hash, req->pin_hash_len,
                                 hash, sizeof(hash), &plen) && plen == 16;
    if (!decrypted) {
        uint8_t wrong[16];
        memcpy(wrong, s_hash, sizeof(wrong));
        wrong[0] ^= 0xFF;
        status = pin_verify_current_hash(wrong);
        crypto_wipe(wrong, sizeof(wrong));
    } else {
        status = pin_verify_current_hash(hash);
    }
    crypto_wipe(hash, sizeof(hash));
    if (status != FIDO_CTAP2_OK) {
        crypto_wipe(shared, sizeof(shared));
        return status;
    }
    if (s_force_change) {
        crypto_wipe(shared, sizeof(shared));
        return sub == 0x05 ? FIDO_CTAP2_ERR_PIN_INVALID
                           : FIDO_CTAP2_ERR_PIN_POLICY_VIOLATION;
    }

    tokens_reset_all();
    size_t idx = proto - 1;
    fido_pin_proto_state_t *st = &s_proto[idx];
    uint8_t perms = (sub == 0x05)
        ? (uint8_t)(FIDO_PIN_PERM_MC | FIDO_PIN_PERM_GA)
        : (uint8_t)(req->perms & (FIDO_PIN_PERM_MC | FIDO_PIN_PERM_GA |
                                  FIDO_PIN_PERM_CM));
    st->token_valid = true;
    st->token_in_use = true;
    st->legacy = (sub == 0x05);
    st->perms = perms;
    st->has_rp = false;
    if (sub != 0x05 && req->have_rpid) {
        if (!rpid_hash(req->rpid, req->rpid_len, st->rp_hash)) {
            crypto_wipe(shared, sizeof(shared));
            tokens_reset_all();
            return FIDO_CTAP1_ERR_INVALID_PARAMETER;
        }
        st->has_rp = true;
    }
    hal_random_bytes(st->token, sizeof(st->token));
    st->issued_ms = now_ms();
    st->used_ms = st->issued_ms;

    uint8_t enc[16 + 32];
    size_t enc_len = 0;
    bool enc_ok = pin_encrypt(proto, shared, shared_len,
                              st->token, sizeof(st->token),
                              enc, sizeof(enc), &enc_len);
    crypto_wipe(shared, sizeof(shared));
    if (!enc_ok) {
        tokens_reset_all();
        return FIDO_CTAP2_ERR_PROCESSING;
    }
    cbor_writer_t w;
    cbor_writer_init(&w, out, out_cap);
    cbor_write_map(&w, 1);
    cbor_write_uint(&w, 2);
    cbor_write_bytes(&w, enc, enc_len);
    crypto_wipe(enc, sizeof(enc));
    if (!cbor_writer_ok(&w)) {
        tokens_reset_all();
        return FIDO_CTAP2_ERR_PROCESSING;
    }
    *out_len = w.len;
    return FIDO_CTAP2_OK;
}

uint8_t fido_pin_handle_clientpin(const uint8_t *body, size_t body_len,
                                  uint8_t *out, size_t out_cap,
                                  size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (!body || !out || !out_len) return FIDO_CTAP2_ERR_INVALID_CBOR;
    clientpin_req_t req;
    uint8_t err = parse_clientpin_request(body, body_len, &req);
    if (err != FIDO_CTAP2_OK) return err;
    if (!req.have_sub) return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    uint64_t proto_val = req.have_proto ? req.proto : 1;
    if (proto_val > 0xFF || !fido_pin_protocol_supported((uint8_t)proto_val))
        return FIDO_CTAP1_ERR_INVALID_PARAMETER;
    uint8_t proto = (uint8_t)proto_val;

    switch (req.sub) {
    case 0x01: /* getPINRetries */
        return cp_get_retries(&req, out, out_cap, out_len);
    case 0x02: /* getKeyAgreement */
        return cp_get_key_agreement(proto, out, out_cap, out_len);
    default:
        if (s_storage_fault) return FIDO_CTAP2_ERR_PROCESSING;
        break;
    }
    switch (req.sub) {
    case 0x03: /* setPIN */
        return cp_set_pin(proto, &req, out, out_cap, out_len);
    case 0x04: /* changePIN */
        return cp_change_pin(proto, &req, out, out_cap, out_len);
    case 0x05: /* getPinToken (legacy) */
    case 0x09: /* getPinUvAuthTokenUsingPinWithPermissions */
        return cp_get_token(proto, req.sub, &req, out, out_cap, out_len);
    case 0x06: /* getPinUvAuthTokenUsingUvWithPermissions: no built-in UV */
    case 0x07: /* getUVRetries: no built-in UV */
        return FIDO_CTAP2_ERR_INVALID_SUBCOMMAND;
    default:
        return FIDO_CTAP2_ERR_INVALID_SUBCOMMAND;
    }
}

/* ---- token verification for authenticator commands ---- */

static bool token_time_ok(size_t idx)
{
    fido_pin_proto_state_t *st = &s_proto[idx];
    uint32_t now = now_ms();
    if ((uint32_t)(now - st->issued_ms) > FIDO_PIN_TOKEN_MAX_AGE_MS)
        return false;
    if ((uint32_t)(now - st->used_ms) > FIDO_PIN_TOKEN_INITIAL_MS)
        return false;
    return true;
}

uint8_t fido_pin_verify_param(uint8_t protocol,
                              const uint8_t *param, size_t param_len,
                              const uint8_t *msg, size_t msg_len,
                              uint8_t required_perm, bool require_no_rp,
                              const uint8_t *rp_hash, bool associate_rp,
                              bool preview)
{
    if (!fido_pin_protocol_supported(protocol))
        return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
    size_t idx = (size_t)protocol - 1;
    fido_pin_proto_state_t *st = &s_proto[idx];
    if (!st->token_valid || !st->token_in_use || !token_time_ok(idx)) {
        if (st->token_valid || st->token_in_use) {
            token_state_clear(st);
            s_token_gen++;
        }
        return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
    }
    if (!param || param_len == 0 || !msg)
        return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
    uint8_t mac[32];
    size_t mac_len = 0;
    bool ok = pin_auth_compute(protocol, st->token, sizeof(st->token),
                               msg, msg_len, mac, &mac_len) &&
              param_len == mac_len &&
              fido_bytes_equal(param, mac, mac_len);
    crypto_wipe(mac, sizeof(mac));
    if (!ok) return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
    if (!preview) {
        if ((st->perms & required_perm) == 0)
            return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
        if (require_no_rp && st->has_rp)
            return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
        if (rp_hash) {
            if (st->has_rp) {
                if (!fido_bytes_equal(st->rp_hash, rp_hash, 32))
                    return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
            } else if (associate_rp) {
                memcpy(st->rp_hash, rp_hash, 32);
                st->has_rp = true;
            }
        }
    } else if (!st->legacy) {
        /* Credential-management preview predates permissioned tokens; only a
         * legacy getPinToken token may use it, never a scoped 0x09 token. */
        return FIDO_CTAP2_ERR_UNAUTHORIZED_PERMISSION;
    }
    st->used_ms = now_ms();
    return FIDO_CTAP2_OK;
}

uint8_t fido_pin_check_token_rp(uint8_t protocol, const uint8_t *rp_hash)
{
    if (!fido_pin_protocol_supported(protocol) || !rp_hash)
        return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
    size_t idx = (size_t)protocol - 1;
    fido_pin_proto_state_t *st = &s_proto[idx];
    if (!st->token_valid || !st->token_in_use || !token_time_ok(idx))
        return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
    if (st->has_rp && !fido_bytes_equal(st->rp_hash, rp_hash, 32))
        return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
    return FIDO_CTAP2_OK;
}

void fido_pin_consume_token(void)
{
    bool changed = false;
    for (size_t i = 0; i < 2; i++) {
        if (s_proto[i].token_valid || s_proto[i].token_in_use) {
            token_state_clear(&s_proto[i]);
            changed = true;
        }
    }
    if (changed) s_token_gen++;
}

/* ---- on-device PIN management ---- */

static fido_pin_result_t map_pin_status(uint8_t status)
{
    switch (status) {
    case FIDO_CTAP2_OK: return FIDO_PIN_RESULT_OK;
    case FIDO_CTAP2_ERR_PIN_NOT_SET: return FIDO_PIN_RESULT_NOT_SET;
    case FIDO_CTAP2_ERR_PIN_INVALID: return FIDO_PIN_RESULT_WRONG;
    case FIDO_CTAP2_ERR_PIN_BLOCKED: return FIDO_PIN_RESULT_BLOCKED;
    case FIDO_CTAP2_ERR_PIN_AUTH_BLOCKED:
        return FIDO_PIN_RESULT_AUTH_BLOCKED;
    default: return FIDO_PIN_RESULT_STORAGE;
    }
}

fido_pin_result_t fido_pin_local_set(const char *pin)
{
    if (!secure_storage_vault_ready()) return FIDO_PIN_RESULT_LOCKED;
    if (s_storage_fault) return FIDO_PIN_RESULT_STORAGE;
    if (s_set) return FIDO_PIN_RESULT_ALREADY_SET;
    size_t len = pin ? strlen(pin) : 0;
    if (!fido_pin_validate((const uint8_t *)pin, len))
        return FIDO_PIN_RESULT_POLICY;
    uint8_t hash[16];
    if (!pin_hash16((const uint8_t *)pin, len, hash))
        return FIDO_PIN_RESULT_STORAGE;
    s_set = true;
    memcpy(s_hash, hash, sizeof(s_hash));
    crypto_wipe(hash, sizeof(hash));
    s_retries = FIDO_PIN_MAX_RETRIES;
    s_force_change = false;
    s_mismatch = 0;
    s_auth_blocked = false;
    if (!fido_pin_save()) {
        pin_state_clear_memory();
        s_storage_fault = true;
        return FIDO_PIN_RESULT_STORAGE;
    }
    s_storage_fault = false;
    tokens_reset_all();
    return FIDO_PIN_RESULT_OK;
}

fido_pin_result_t fido_pin_local_change(const char *current,
                                        const char *new_pin)
{
    if (!secure_storage_vault_ready()) return FIDO_PIN_RESULT_LOCKED;
    if (s_storage_fault) return FIDO_PIN_RESULT_STORAGE;
    if (!s_set) return FIDO_PIN_RESULT_NOT_SET;
    if (s_retries == 0) return FIDO_PIN_RESULT_BLOCKED;
    if (s_auth_blocked) return FIDO_PIN_RESULT_AUTH_BLOCKED;
    size_t nlen = new_pin ? strlen(new_pin) : 0;
    if (!fido_pin_validate((const uint8_t *)new_pin, nlen))
        return FIDO_PIN_RESULT_POLICY;
    size_t clen = current ? strlen(current) : 0;
    uint8_t cur_hash[16];
    if (!pin_hash16((const uint8_t *)current, clen, cur_hash))
        return FIDO_PIN_RESULT_STORAGE;
    uint8_t status = pin_verify_current_hash(cur_hash);
    crypto_wipe(cur_hash, sizeof(cur_hash));
    fido_pin_result_t res = map_pin_status(status);
    if (res != FIDO_PIN_RESULT_OK) return res;

    uint8_t new_hash[16];
    if (!pin_hash16((const uint8_t *)new_pin, nlen, new_hash))
        return FIDO_PIN_RESULT_STORAGE;
    if (s_force_change && fido_bytes_equal(new_hash, s_hash, 16)) {
        crypto_wipe(new_hash, sizeof(new_hash));
        return FIDO_PIN_RESULT_POLICY;
    }
    uint8_t prev[16];
    memcpy(prev, s_hash, sizeof(prev));
    bool prev_force = s_force_change;
    memcpy(s_hash, new_hash, sizeof(s_hash));
    crypto_wipe(new_hash, sizeof(new_hash));
    s_force_change = false;
    if (!fido_pin_save()) {
        memcpy(s_hash, prev, sizeof(s_hash));
        s_force_change = prev_force;
        s_storage_fault = true;
        crypto_wipe(prev, sizeof(prev));
        return FIDO_PIN_RESULT_STORAGE;
    }
    s_storage_fault = false;
    crypto_wipe(prev, sizeof(prev));
    tokens_reset_all();
    return FIDO_PIN_RESULT_OK;
}

bool fido_pin_reset_and_save(void)
{
    pin_state_clear_memory();
    s_storage_fault = false;
    s_mismatch = 0;
    s_auth_blocked = false;
    tokens_reset_all();
    bool ok = fido_pin_save();
    if (!ok) s_storage_fault = true;
    return ok;
}

#ifndef OSM_MCU_BUILD
void fido_pin_test_fail_next_save(void)
{
    s_test_fail_save_once = true;
}
#endif
