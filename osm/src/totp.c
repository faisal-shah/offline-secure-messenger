/* TOTP (RFC 6238 / RFC 4226), Base32 (RFC 4648), otpauth Key URI parsing and
 * authenticated provisioning payload crypto. Shared between the desktop
 * simulator and ESP32-S3 firmware. */
#include "totp.h"
#include "crypto.h"
#include "text_util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <mbedtls/version.h>
#include <mbedtls/cipher.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/sha256.h>

#define TOTP_KEY_PREFIX "OSM:TOTP-KEY-V1:"
#define TOTP_KEY_PREFIX_V2 "OSM:TOTP-KEY-V2:"
#define TOTP_MAX_CLEAN_B32 512

const char *totp_err_str(totp_err_t err)
{
    switch (err) {
    case TOTP_OK: return "OK";
    case TOTP_ERR_EMPTY: return "Enter an otpauth:// URI or Base32 secret";
    case TOTP_ERR_SCHEME: return "Not an otpauth:// URI";
    case TOTP_ERR_HOTP: return "HOTP is not supported; only TOTP";
    case TOTP_ERR_TYPE: return "Unsupported otpauth type (only totp)";
    case TOTP_ERR_LABEL: return "Missing account label in otpauth URI";
    case TOTP_ERR_ACCOUNT:
        return "Account must be 1-63 chars without control chars";
    case TOTP_ERR_ISSUER:
        return "Issuer must be 1-63 chars without control chars";
    case TOTP_ERR_ISSUER_MISMATCH:
        return "Issuer parameter does not match label issuer";
    case TOTP_ERR_SECRET_MISSING: return "Missing secret parameter";
    case TOTP_ERR_SECRET_INVALID:
        return "Secret is not valid Base32 (use A-Z and 2-7)";
    case TOTP_ERR_SECRET_LENGTH:
        return "Secret must decode to 10-64 bytes";
    case TOTP_ERR_ALGORITHM:
        return "Unsupported algorithm (use SHA1, SHA256 or SHA512)";
    case TOTP_ERR_DIGITS: return "Digits must be 6, 7 or 8";
    case TOTP_ERR_PERIOD: return "Period must be 1-300 seconds";
    case TOTP_ERR_PARAM: return "Unsupported or duplicate URI parameter";
    case TOTP_ERR_PERCENT: return "Invalid percent-encoding";
    case TOTP_ERR_TITLE:
        return "Title must be 1-47 visible chars, not only spaces";
    case TOTP_ERR_LENGTH: return "Value is too long";
    case TOTP_ERR_CRYPTO: return "Invalid encrypted provisioning payload";
    case TOTP_ERR_STORAGE: return "Could not save authenticated entry";
    case TOTP_ERR_FULL: return "Authenticator is full (16 entries)";
    case TOTP_ERR_DUPLICATE: return "Entry already exists";
    case TOTP_ERR_CLOCK: return "Device clock is not set";
    }
    return "Invalid authenticator entry";
}

const char *totp_algorithm_name(uint8_t algorithm)
{
    switch (algorithm) {
    case TOTP_ALG_SHA1: return "SHA1";
    case TOTP_ALG_SHA256: return "SHA256";
    case TOTP_ALG_SHA512: return "SHA512";
    default: return "SHA1";
    }
}

static bool str_eq_ci(const char *a, const char *b)
{
    if (!a || !b) return false;
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'a' && ca <= 'z') ca = (char)(ca - 'a' + 'A');
        if (cb >= 'a' && cb <= 'z') cb = (char)(cb - 'a' + 'A');
        if (ca != cb) return false;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

bool totp_algorithm_parse(const char *name, uint8_t *out)
{
    if (!name || !out) return false;
    if (str_eq_ci(name, "SHA1")) { *out = TOTP_ALG_SHA1; return true; }
    if (str_eq_ci(name, "SHA256")) { *out = TOTP_ALG_SHA256; return true; }
    if (str_eq_ci(name, "SHA512")) { *out = TOTP_ALG_SHA512; return true; }
    return false;
}

void totp_parsed_wipe(totp_parsed_t *p)
{
    if (!p) return;
    crypto_wipe(p, sizeof(*p));
}

/* ---- Text validation ---- */

static bool text_valid(const char *s, size_t max_len, bool allow_empty,
                       size_t *out_len)
{
    if (!s) return false;
    size_t len = strlen(s);
    if (len >= max_len) return false;
    if (len == 0) return allow_empty;
    if (!osm_utf8_valid(s, len)) return false;
    bool visible = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7F) return false;
        if (c != ' ') visible = true;
    }
    if (!visible) return false;
    if (out_len) *out_len = len;
    return true;
}

bool totp_valid_title(const char *title)
{
    return text_valid(title, TOTP_MAX_TITLE_LEN, false, NULL);
}

bool totp_valid_issuer(const char *issuer)
{
    if (!issuer) return false;
    if (issuer[0] == '\0') return true;
    return text_valid(issuer, TOTP_MAX_ISSUER_LEN, false, NULL);
}

bool totp_valid_account(const char *account)
{
    if (!account) return false;
    if (account[0] == '\0') return true;
    return text_valid(account, TOTP_MAX_ACCOUNT_LEN, false, NULL);
}

void totp_default_title(const char *issuer, const char *account, char *out,
                        size_t out_cap)
{
    if (!out || out_cap == 0) return;
    const char *iss = issuer ? issuer : "";
    const char *acc = account ? account : "";
    char full[TOTP_MAX_ISSUER_LEN + TOTP_MAX_ACCOUNT_LEN + 4];
    if (iss[0] && acc[0])
        snprintf(full, sizeof(full), "%s: %s", iss, acc);
    else if (acc[0])
        snprintf(full, sizeof(full), "%s", acc);
    else if (iss[0])
        snprintf(full, sizeof(full), "%s", iss);
    else
        snprintf(full, sizeof(full), "TOTP entry");
    osm_utf8_copy(out, out_cap, full);
    if (out[0] == '\0')
        osm_utf8_copy(out, out_cap, "TOTP entry");
    crypto_wipe(full, sizeof(full));
}

/* ---- UTF-8 / percent decoding ---- */

static bool utf8_valid(const char *s, size_t n)
{
    return osm_utf8_valid(s, n);
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool pct_decode(const char *src, size_t src_len, char *out,
                       size_t out_cap)
{
    if (!src || !out || out_cap == 0) return false;
    size_t j = 0;
    for (size_t i = 0; i < src_len; i++) {
        char c = src[i];
        if (c == '%') {
            if (i + 2 >= src_len) return false;
            int h = hex_val(src[i + 1]);
            int l = hex_val(src[i + 2]);
            if (h < 0 || l < 0) return false;
            c = (char)((h << 4) | l);
            i += 2;
        }
        if (c == '\0') return false;
        if (j + 1 >= out_cap) return false;
        out[j++] = c;
    }
    out[j] = '\0';
    return utf8_valid(out, j);
}

/* ---- Base32 ---- */

static int b32_val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '2' && c <= '7') return c - '2' + 26;
    return -1;
}

totp_err_t totp_decode_secret(const char *text, uint8_t *out, size_t cap,
                              size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (!text) return TOTP_ERR_SECRET_INVALID;
    size_t raw_len = strlen(text);
    if (raw_len > TOTP_MAX_CLEAN_B32) return TOTP_ERR_SECRET_INVALID;
    char clean[TOTP_MAX_CLEAN_B32 + 1];
    size_t n = 0;
    for (size_t i = 0; i < raw_len; i++) {
        char c = text[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-')
            continue;
        if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
        if (n >= TOTP_MAX_CLEAN_B32) {
            crypto_wipe(clean, sizeof(clean));
            return TOTP_ERR_SECRET_INVALID;
        }
        clean[n++] = c;
    }
    if (n == 0) {
        crypto_wipe(clean, sizeof(clean));
        return TOTP_ERR_SECRET_MISSING;
    }
    size_t pad = 0;
    while (n > 0 && clean[n - 1] == '=') {
        n--;
        pad++;
    }
    if (pad > 6) goto invalid;
    for (size_t i = 0; i < n; i++) {
        if (b32_val(clean[i]) < 0) goto invalid;
    }
    if (n == 0) goto invalid;
    size_t mod = n % 8;
    if (pad > 0) {
        if ((n + pad) % 8 != 0) goto invalid;
        if (mod != 2 && mod != 4 && mod != 5 && mod != 7) goto invalid;
    } else {
        if (mod == 1 || mod == 3 || mod == 6) goto invalid;
    }
    size_t need = (n * 5) / 8;
    if (need < TOTP_MIN_SECRET_BYTES || need > TOTP_MAX_SECRET_BYTES ||
        need > cap || !out)
        goto length_err;

    uint32_t acc = 0;
    int bits = 0;
    size_t j = 0;
    for (size_t i = 0; i < n; i++) {
        int v = b32_val(clean[i]);
        if (v < 0) goto invalid;
        acc = (acc << 5) | (uint32_t)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out[j++] = (uint8_t)((acc >> bits) & 0xFF);
        }
    }
    if (bits > 0 && (acc & ((1u << bits) - 1u)) != 0) goto invalid;
    crypto_wipe(clean, sizeof(clean));
    if (out_len) *out_len = j;
    return TOTP_OK;

invalid:
    crypto_wipe(clean, sizeof(clean));
    if (out && cap > 0) crypto_wipe(out, cap > TOTP_MAX_SECRET_BYTES
                                         ? TOTP_MAX_SECRET_BYTES : cap);
    return TOTP_ERR_SECRET_INVALID;

length_err:
    crypto_wipe(clean, sizeof(clean));
    if (out && cap > 0) crypto_wipe(out, cap > TOTP_MAX_SECRET_BYTES
                                         ? TOTP_MAX_SECRET_BYTES : cap);
    return TOTP_ERR_SECRET_LENGTH;
}

bool totp_base32_encode(const uint8_t *data, size_t len, char *out,
                        size_t out_cap)
{
    static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    if ((!data && len > 0) || !out) return false;
    size_t need = ((len * 8) + 4) / 5;
    if (out_cap < need + 1) return false;
    size_t pos = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < len; i++) {
        acc = (acc << 8) | data[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out[pos++] = table[(acc >> bits) & 0x1F];
        }
    }
    if (bits > 0)
        out[pos++] = table[(acc << (5 - bits)) & 0x1F];
    out[pos] = '\0';
    return true;
}

/* ---- otpauth Key URI ---- */

static bool parse_u32_strict(const char *s, uint32_t *out)
{
    if (!s || !s[0] || !out) return false;
    uint64_t v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return false;
        v = v * 10u + (uint64_t)(*p - '0');
        if (v > 1000000u) return false;
    }
    *out = (uint32_t)v;
    return true;
}

totp_err_t totp_parse_uri(const char *uri, totp_parsed_t *out)
{
    if (!out) return TOTP_ERR_EMPTY;
    memset(out, 0, sizeof(*out));
    out->algorithm = TOTP_ALG_SHA1;
    out->digits = TOTP_DEFAULT_DIGITS;
    out->period = TOTP_DEFAULT_PERIOD;
    if (!uri) return TOTP_ERR_EMPTY;

    const char *start = uri;
    while (*start == ' ' || *start == '\t' || *start == '\r' ||
           *start == '\n')
        start++;
    size_t len = strlen(start);
    while (len > 0 && (start[len - 1] == ' ' || start[len - 1] == '\t' ||
                       start[len - 1] == '\r' || start[len - 1] == '\n'))
        len--;
    if (len == 0) return TOTP_ERR_EMPTY;
    if (len > TOTP_MAX_URI_LEN) return TOTP_ERR_LENGTH;

    char buf[TOTP_MAX_URI_LEN + 1];
    memcpy(buf, start, len);
    buf[len] = '\0';

    totp_err_t err = TOTP_OK;
    char issuer_param[TOTP_MAX_ISSUER_LEN];
    memset(issuer_param, 0, sizeof(issuer_param));
    bool issuer_param_seen = false;
    char prefix_issuer[TOTP_MAX_ISSUER_LEN];
    memset(prefix_issuer, 0, sizeof(prefix_issuer));
    bool prefix_seen = false;
    char account[TOTP_MAX_ACCOUNT_LEN];
    memset(account, 0, sizeof(account));
    char secret_text[256];
    memset(secret_text, 0, sizeof(secret_text));
    bool secret_seen = false;
    uint32_t digits = TOTP_DEFAULT_DIGITS;
    uint32_t period = TOTP_DEFAULT_PERIOD;
    uint8_t algorithm = TOTP_ALG_SHA1;
    bool algo_seen = false, digits_seen = false, period_seen = false;

    static const char scheme[] = "otpauth://";
    if (len <= sizeof(scheme) - 1) {
        err = TOTP_ERR_SCHEME;
        goto done;
    }
    for (size_t i = 0; i < sizeof(scheme) - 1; i++) {
        char c = buf[i];
        if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
        char want = scheme[i];
        if (want >= 'a' && want <= 'z') want = (char)(want - 'a' + 'A');
        if (c != want) {
            err = TOTP_ERR_SCHEME;
            goto done;
        }
    }
    if (strchr(buf, '#')) { err = TOTP_ERR_PARAM; goto done; }

    const char *rest = buf + 10;
    const char *slash = strchr(rest, '/');
    const char *qmark = strchr(rest, '?');
    if (!slash || (qmark && qmark < slash)) {
        err = TOTP_ERR_LABEL;
        goto done;
    }
    size_t tlen = (size_t)(slash - rest);
    if (tlen == 0) { err = TOTP_ERR_TYPE; goto done; }
    char type[16];
    if (tlen >= sizeof(type)) { err = TOTP_ERR_TYPE; goto done; }
    memcpy(type, rest, tlen);
    type[tlen] = '\0';
    if (str_eq_ci(type, "hotp")) { err = TOTP_ERR_HOTP; goto done; }
    if (!str_eq_ci(type, "totp")) { err = TOTP_ERR_TYPE; goto done; }

    const char *label_start = slash + 1;
    const char *q = strchr(label_start, '?');
    const char *label_end = q ? q : buf + len;
    if (label_end <= label_start) { err = TOTP_ERR_LABEL; goto done; }
    if (!q) { err = TOTP_ERR_SECRET_MISSING; goto done; }

    /* Split raw label at the first colon (issuer prefix per Key URI spec)
     * before percent-decoding each half. */
    size_t label_len = (size_t)(label_end - label_start);
    const char *colon = memchr(label_start, ':', label_len);
    if (colon) {
        size_t plen = (size_t)(colon - label_start);
        size_t alen = label_len - plen - 1;
        if (plen == 0 || alen == 0) { err = TOTP_ERR_LABEL; goto done; }
        if (!pct_decode(label_start, plen, prefix_issuer,
                        sizeof(prefix_issuer))) {
            err = TOTP_ERR_PERCENT;
            goto done;
        }
        if (!totp_valid_issuer(prefix_issuer)) {
            err = TOTP_ERR_ISSUER;
            goto done;
        }
        prefix_seen = true;
        if (!pct_decode(colon + 1, alen, account, sizeof(account))) {
            err = TOTP_ERR_PERCENT;
            goto done;
        }
    } else {
        if (!pct_decode(label_start, label_len, account, sizeof(account))) {
            err = TOTP_ERR_PERCENT;
            goto done;
        }
    }
    if (!account[0] || !totp_valid_account(account)) {
        err = TOTP_ERR_ACCOUNT;
        goto done;
    }

    char dec[512];
    const char *query = q + 1;
    while (*query) {
        const char *amp = strchr(query, '&');
        size_t seg_len = amp ? (size_t)(amp - query) : strlen(query);
        if (seg_len == 0) { err = TOTP_ERR_PARAM; goto done; }
        const char *eq = memchr(query, '=', seg_len);
        if (!eq) { err = TOTP_ERR_PARAM; goto done; }
        size_t klen = (size_t)(eq - query);
        const char *val = eq + 1;
        size_t vlen = seg_len - klen - 1;
        char key[24];
        if (klen == 0 || klen >= sizeof(key)) {
            err = TOTP_ERR_PARAM;
            goto done;
        }
        memcpy(key, query, klen);
        key[klen] = '\0';

        if (klen > 256 || !pct_decode(val, vlen, dec, sizeof(dec))) {
            err = (klen > 256) ? TOTP_ERR_PARAM : TOTP_ERR_PERCENT;
            goto done;
        }
        if (strcmp(key, "secret") == 0) {
            if (secret_seen) { err = TOTP_ERR_PARAM; goto done; }
            if (strlen(dec) >= sizeof(secret_text)) {
                err = TOTP_ERR_LENGTH;
                goto done;
            }
            snprintf(secret_text, sizeof(secret_text), "%s", dec);
            secret_seen = true;
        } else if (strcmp(key, "issuer") == 0) {
            if (issuer_param_seen) { err = TOTP_ERR_PARAM; goto done; }
            if (!totp_valid_issuer(dec) || dec[0] == '\0') {
                err = TOTP_ERR_ISSUER;
                goto done;
            }
            if (strlen(dec) >= sizeof(issuer_param)) {
                err = TOTP_ERR_ISSUER;
                goto done;
            }
            snprintf(issuer_param, sizeof(issuer_param), "%s", dec);
            issuer_param_seen = true;
        } else if (strcmp(key, "algorithm") == 0) {
            if (algo_seen) { err = TOTP_ERR_PARAM; goto done; }
            if (!totp_algorithm_parse(dec, &algorithm)) {
                err = TOTP_ERR_ALGORITHM;
                goto done;
            }
            algo_seen = true;
        } else if (strcmp(key, "digits") == 0) {
            if (digits_seen) { err = TOTP_ERR_PARAM; goto done; }
            if (!parse_u32_strict(dec, &digits) ||
                (digits != 6 && digits != 7 && digits != 8)) {
                err = TOTP_ERR_DIGITS;
                goto done;
            }
            digits_seen = true;
        } else if (strcmp(key, "period") == 0) {
            if (period_seen) { err = TOTP_ERR_PARAM; goto done; }
            if (!parse_u32_strict(dec, &period) ||
                period < TOTP_PERIOD_MIN || period > TOTP_PERIOD_MAX) {
                err = TOTP_ERR_PERIOD;
                goto done;
            }
            period_seen = true;
        } else {
            err = TOTP_ERR_PARAM;
            goto done;
        }
        if (!amp) break;
        query = amp + 1;
        if (*query == '\0') { err = TOTP_ERR_PARAM; goto done; }
    }

    if (!secret_seen) { err = TOTP_ERR_SECRET_MISSING; goto done; }
    if (secret_text[0] == '\0') { err = TOTP_ERR_SECRET_MISSING; goto done; }
    size_t secret_len = 0;
    uint8_t secret[TOTP_MAX_SECRET_BYTES];
    memset(secret, 0, sizeof(secret));
    totp_err_t serr = totp_decode_secret(secret_text, secret, sizeof(secret),
                                         &secret_len);
    if (serr != TOTP_OK) {
        crypto_wipe(secret, sizeof(secret));
        err = serr;
        goto done;
    }

    if (issuer_param_seen && prefix_seen &&
        strcmp(issuer_param, prefix_issuer) != 0) {
        crypto_wipe(secret, sizeof(secret));
        err = TOTP_ERR_ISSUER_MISMATCH;
        goto done;
    }
    out->algorithm = algorithm;
    out->digits = (uint8_t)digits;
    out->period = (uint16_t)period;
    memcpy(out->secret, secret, secret_len);
    out->secret_len = (uint8_t)secret_len;
    crypto_wipe(secret, sizeof(secret));
    if (issuer_param_seen)
        snprintf(out->issuer, sizeof(out->issuer), "%s", issuer_param);
    else if (prefix_seen)
        snprintf(out->issuer, sizeof(out->issuer), "%s", prefix_issuer);
    snprintf(out->account, sizeof(out->account), "%s", account);

done:
    crypto_wipe(secret_text, sizeof(secret_text));
    crypto_wipe(account, sizeof(account));
    crypto_wipe(prefix_issuer, sizeof(prefix_issuer));
    crypto_wipe(issuer_param, sizeof(issuer_param));
    if (err != TOTP_OK) totp_parsed_wipe(out);
    return err;
}

/* ---- TOTP generation ---- */

static bool hmac_digest(uint8_t alg, const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len, uint8_t *out,
                        size_t *out_len)
{
    mbedtls_md_type_t md_type;
    switch (alg) {
    case TOTP_ALG_SHA1: md_type = MBEDTLS_MD_SHA1; *out_len = 20; break;
    case TOTP_ALG_SHA256: md_type = MBEDTLS_MD_SHA256; *out_len = 32; break;
    case TOTP_ALG_SHA512: md_type = MBEDTLS_MD_SHA512; *out_len = 64; break;
    default: return false;
    }
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(md_type);
    if (!info || !key || key_len == 0) return false;
    return mbedtls_md_hmac(info, key, key_len, msg, msg_len, out) == 0;
}

bool totp_generate_code(uint8_t algorithm, const uint8_t *secret,
                        size_t secret_len, uint8_t digits, uint16_t period,
                        uint64_t timestamp, uint32_t *out_code)
{
    if (!secret || secret_len == 0 || !out_code) return false;
    if (digits != 6 && digits != 7 && digits != 8) return false;
    if (period < TOTP_PERIOD_MIN || period > TOTP_PERIOD_MAX) return false;
    uint64_t counter = timestamp / (uint64_t)period;
    uint8_t msg[8];
    for (int i = 7; i >= 0; i--) {
        msg[i] = (uint8_t)(counter & 0xFF);
        counter >>= 8;
    }
    uint8_t mac[64];
    size_t mac_len = 0;
    if (!hmac_digest(algorithm, secret, secret_len, msg, sizeof(msg), mac,
                     &mac_len))
        return false;
    unsigned offset = mac[mac_len - 1] & 0x0F;
    if (offset + 4 > mac_len) {
        crypto_wipe(mac, sizeof(mac));
        return false;
    }
    uint32_t bin = ((uint32_t)mac[offset] << 24) |
                   ((uint32_t)mac[offset + 1] << 16) |
                   ((uint32_t)mac[offset + 2] << 8) |
                   (uint32_t)mac[offset + 3];
    bin &= 0x7FFFFFFFu;
    crypto_wipe(mac, sizeof(mac));
    uint32_t mod = 1;
    for (uint8_t i = 0; i < digits; i++) mod *= 10u;
    *out_code = bin % mod;
    return true;
}

void totp_code_format(uint32_t code, uint8_t digits, char *out,
                      size_t out_cap)
{
    if (!out || out_cap == 0) return;
    snprintf(out, out_cap, "%0*u", (int)digits, (unsigned)code);
}

uint32_t totp_remaining_seconds(uint64_t timestamp, uint16_t period)
{
    if (period < TOTP_PERIOD_MIN) period = TOTP_DEFAULT_PERIOD;
    uint32_t rem = (uint32_t)(timestamp % (uint64_t)period);
    uint32_t left = period - rem;
    return left == 0 ? period : left;
}

/* ---- Provisioning payload crypto ---- */

bool totp_provision_key(const char *token, uint8_t key[32])
{
    if (!token || !key || strlen(token) != 32) return false;
    static const char prefix[] = TOTP_KEY_PREFIX;
    unsigned char material[sizeof(prefix) - 1 + 32];
    memcpy(material, prefix, sizeof(prefix) - 1);
    memcpy(material + sizeof(prefix) - 1, token, 32);
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    bool ok = mbedtls_sha256(material, sizeof(material), key, 0) == 0;
#else
    mbedtls_sha256(material, sizeof(material), key, 0);
    bool ok = true;
#endif
    crypto_wipe(material, sizeof(material));
    if (!ok) crypto_wipe(key, 32);
    return ok;
}

bool totp_provision_key_v2(const char *totp_key, uint8_t key[32])
{
    if (!totp_key || !key || strlen(totp_key) != 64) return false;
    static const char prefix[] = TOTP_KEY_PREFIX_V2;
    unsigned char material[sizeof(prefix) - 1 + 64];
    memcpy(material, prefix, sizeof(prefix) - 1);
    memcpy(material + sizeof(prefix) - 1, totp_key, 64);
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    bool ok = mbedtls_sha256(material, sizeof(material), key, 0) == 0;
#else
    mbedtls_sha256(material, sizeof(material), key, 0);
    bool ok = true;
#endif
    crypto_wipe(material, sizeof(material));
    if (!ok) crypto_wipe(key, 32);
    return ok;
}

static bool provision_decrypt_common(const uint8_t key[32], unsigned version,
                                     const char *host_id, const char *device_id,
                                     const char *nonce_b64url,
                                     const char *ciphertext_b64url,
                                     char *plaintext, size_t plaintext_cap,
                                     size_t *out_len)
{
    if (out_len) *out_len = 0;
    uint8_t nonce[12];
    size_t nonce_len = 0;
    if (!crypto_b64url_decode(nonce_b64url, nonce, sizeof(nonce),
                              &nonce_len) ||
        nonce_len != sizeof(nonce))
        return false;
    uint8_t ct[1025];
    size_t ct_len = 0;
    if (!crypto_b64url_decode(ciphertext_b64url, ct, sizeof(ct), &ct_len) ||
        ct_len < 16 || ct_len > sizeof(ct))
        return false;
    size_t pt_len = ct_len - 16;
    if (pt_len + 1 > plaintext_cap) return false;

    char aad[192];
    int alen = snprintf(aad, sizeof(aad), "OSM:TOTP:%u:%s:%s", version,
                        host_id, device_id);
    if (alen <= 0 || (size_t)alen >= sizeof(aad)) return false;

    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0) {
        rc = mbedtls_gcm_auth_decrypt(&gcm, pt_len, nonce, sizeof(nonce),
                                      (const unsigned char *)aad,
                                      (size_t)alen, ct + pt_len, 16, ct,
                                      (unsigned char *)plaintext);
    }
    mbedtls_gcm_free(&gcm);
    crypto_wipe(ct, sizeof(ct));
    if (rc != 0) {
        crypto_wipe(plaintext, plaintext_cap);
        return false;
    }
    plaintext[pt_len] = '\0';
    *out_len = pt_len;
    return true;
}

bool totp_provision_decrypt(const char *token, const char *host_id,
                            const char *device_id, const char *nonce_b64url,
                            const char *ciphertext_b64url, char *plaintext,
                            size_t plaintext_cap, size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (!token || !host_id || !device_id || !nonce_b64url ||
        !ciphertext_b64url || !plaintext || plaintext_cap < 2 ||
        !out_len)
        return false;
    uint8_t key[32];
    if (!totp_provision_key(token, key)) return false;
    bool ok = provision_decrypt_common(key, 1, host_id, device_id,
                                       nonce_b64url, ciphertext_b64url,
                                       plaintext, plaintext_cap, out_len);
    crypto_wipe(key, sizeof(key));
    return ok;
}

bool totp_provision_decrypt_v2(const char *totp_key, const char *host_id,
                               const char *device_id, const char *nonce_b64url,
                               const char *ciphertext_b64url, char *plaintext,
                               size_t plaintext_cap, size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (!totp_key || !host_id || !device_id || !nonce_b64url ||
        !ciphertext_b64url || !plaintext || plaintext_cap < 2 ||
        !out_len)
        return false;
    uint8_t key[32];
    if (!totp_provision_key_v2(totp_key, key)) return false;
    bool ok = provision_decrypt_common(key, 2, host_id, device_id,
                                       nonce_b64url, ciphertext_b64url,
                                       plaintext, plaintext_cap, out_len);
    crypto_wipe(key, sizeof(key));
    return ok;
}

/* ---- Provisioning JSON parser ---- */

typedef struct {
    const char *p;
    const char *end;
} jp_t;

static void jp_ws(jp_t *j)
{
    while (j->p < j->end) {
        char c = *j->p;
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') break;
        j->p++;
    }
}

static bool jp_take(jp_t *j, char c)
{
    jp_ws(j);
    if (j->p >= j->end || *j->p != c) return false;
    j->p++;
    return true;
}

static bool jp_u32(jp_t *j, uint32_t *out)
{
    jp_ws(j);
    if (j->p >= j->end || *j->p < '0' || *j->p > '9') return false;
    uint64_t v = 0;
    int digits = 0;
    while (j->p < j->end && *j->p >= '0' && *j->p <= '9') {
        if (++digits > 6) return false;
        v = v * 10u + (uint64_t)(*j->p - '0');
        if (v > 1000000u) return false;
        j->p++;
    }
    *out = (uint32_t)v;
    return true;
}

static bool jp_hex4(jp_t *j, uint32_t *out)
{
    if (j->end - j->p < 4) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_val(j->p[i]);
        if (h < 0) return false;
        v = (v << 4) | (uint32_t)h;
    }
    j->p += 4;
    *out = v;
    return true;
}

static bool jp_string(jp_t *j, char *out, size_t cap)
{
    jp_ws(j);
    if (j->p >= j->end || *j->p != '"') return false;
    j->p++;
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
            case '"': c = '"'; break;
            case '\\': c = '\\'; break;
            case '/': c = '/'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'u': {
                uint32_t cp = 0;
                if (!jp_hex4(j, &cp)) return false;
                if (cp >= 0xD800 && cp <= 0xDFFF) return false;
                if (cp == 0 || cp < 0x20 || cp == 0x7F) return false;
                if (cp < 0x80) {
                    c = (unsigned char)cp;
                } else {
                    char utf[4];
                    size_t ulen;
                    if (cp < 0x800) {
                        utf[0] = (char)(0xC0 | (cp >> 6));
                        utf[1] = (char)(0x80 | (cp & 0x3F));
                        ulen = 2;
                    } else {
                        utf[0] = (char)(0xE0 | (cp >> 12));
                        utf[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
                        utf[2] = (char)(0x80 | (cp & 0x3F));
                        ulen = 3;
                    }
                    if (n + ulen >= cap) return false;
                    memcpy(out + n, utf, ulen);
                    n += ulen;
                    continue;
                }
                break;
            }
            default: return false;
            }
        }
        if (n + 1 >= cap) return false;
        out[n++] = (char)c;
    }
    return false;
}

totp_err_t totp_parse_provision_json(const char *buf, size_t len,
                                     char *title_out, size_t title_cap,
                                     totp_parsed_t *out)
{
    if (!buf || !out || !title_out || title_cap == 0) return TOTP_ERR_LENGTH;
    memset(out, 0, sizeof(*out));
    title_out[0] = '\0';
    jp_t j = { buf, buf + len };
    if (!jp_take(&j, '{')) return TOTP_ERR_LENGTH;

    unsigned seen = 0;
    uint32_t version = 0, digits = 0, period = 0;
    char title[TOTP_MAX_TITLE_LEN];
    char issuer[TOTP_MAX_ISSUER_LEN];
    char account[TOTP_MAX_ACCOUNT_LEN];
    char secret_text[256];
    char alg_text[16];
    memset(title, 0, sizeof(title));
    memset(issuer, 0, sizeof(issuer));
    memset(account, 0, sizeof(account));
    memset(secret_text, 0, sizeof(secret_text));
    memset(alg_text, 0, sizeof(alg_text));

    totp_err_t err = TOTP_OK;
    jp_ws(&j);
    if (j.p < j.end && *j.p == '}') {
        err = TOTP_ERR_LENGTH;
        goto done;
    }
    for (;;) {
        char key[24];
        if (!jp_string(&j, key, sizeof(key)) || !jp_take(&j, ':')) {
            err = TOTP_ERR_LENGTH;
            goto done;
        }
        if (strcmp(key, "v") == 0) {
            if (seen & 1u) { err = TOTP_ERR_PARAM; goto done; }
            if (!jp_u32(&j, &version)) { err = TOTP_ERR_LENGTH; goto done; }
            seen |= 1u;
        } else if (strcmp(key, "title") == 0) {
            if (seen & 2u) { err = TOTP_ERR_PARAM; goto done; }
            if (!jp_string(&j, title, sizeof(title))) {
                err = TOTP_ERR_TITLE;
                goto done;
            }
            seen |= 2u;
        } else if (strcmp(key, "issuer") == 0) {
            if (seen & 4u) { err = TOTP_ERR_PARAM; goto done; }
            if (!jp_string(&j, issuer, sizeof(issuer))) {
                err = TOTP_ERR_ISSUER;
                goto done;
            }
            seen |= 4u;
        } else if (strcmp(key, "account") == 0) {
            if (seen & 8u) { err = TOTP_ERR_PARAM; goto done; }
            if (!jp_string(&j, account, sizeof(account))) {
                err = TOTP_ERR_ACCOUNT;
                goto done;
            }
            seen |= 8u;
        } else if (strcmp(key, "secret") == 0) {
            if (seen & 16u) { err = TOTP_ERR_PARAM; goto done; }
            if (!jp_string(&j, secret_text, sizeof(secret_text))) {
                err = TOTP_ERR_SECRET_INVALID;
                goto done;
            }
            seen |= 16u;
        } else if (strcmp(key, "algorithm") == 0) {
            if (seen & 32u) { err = TOTP_ERR_PARAM; goto done; }
            if (!jp_string(&j, alg_text, sizeof(alg_text))) {
                err = TOTP_ERR_ALGORITHM;
                goto done;
            }
            seen |= 32u;
        } else if (strcmp(key, "digits") == 0) {
            if (seen & 64u) { err = TOTP_ERR_PARAM; goto done; }
            if (!jp_u32(&j, &digits)) { err = TOTP_ERR_DIGITS; goto done; }
            seen |= 64u;
        } else if (strcmp(key, "period") == 0) {
            if (seen & 128u) { err = TOTP_ERR_PARAM; goto done; }
            if (!jp_u32(&j, &period)) { err = TOTP_ERR_PERIOD; goto done; }
            seen |= 128u;
        } else {
            err = TOTP_ERR_PARAM;
            goto done;
        }
        jp_ws(&j);
        if (j.p < j.end && *j.p == ',') {
            j.p++;
            continue;
        }
        break;
    }
    if (!jp_take(&j, '}')) { err = TOTP_ERR_LENGTH; goto done; }
    jp_ws(&j);
    if (j.p != j.end) { err = TOTP_ERR_LENGTH; goto done; }
    if (seen != 255u) { err = TOTP_ERR_PARAM; goto done; }
    if (version != 1) { err = TOTP_ERR_PARAM; goto done; }
    if (!totp_valid_title(title)) { err = TOTP_ERR_TITLE; goto done; }
    if (!totp_valid_issuer(issuer)) { err = TOTP_ERR_ISSUER; goto done; }
    if (!totp_valid_account(account)) { err = TOTP_ERR_ACCOUNT; goto done; }
    if (digits != 6 && digits != 7 && digits != 8) {
        err = TOTP_ERR_DIGITS;
        goto done;
    }
    if (period < TOTP_PERIOD_MIN || period > TOTP_PERIOD_MAX) {
        err = TOTP_ERR_PERIOD;
        goto done;
    }
    if (!totp_algorithm_parse(alg_text, &out->algorithm)) {
        err = TOTP_ERR_ALGORITHM;
        goto done;
    }
    size_t slen = 0;
    err = totp_decode_secret(secret_text, out->secret, sizeof(out->secret),
                             &slen);
    if (err != TOTP_OK) goto done;
    out->secret_len = (uint8_t)slen;
    out->digits = (uint8_t)digits;
    out->period = (uint16_t)period;
    snprintf(out->issuer, sizeof(out->issuer), "%s", issuer);
    snprintf(out->account, sizeof(out->account), "%s", account);
    snprintf(title_out, title_cap, "%s", title);

done:
    crypto_wipe(secret_text, sizeof(secret_text));
    crypto_wipe(alg_text, sizeof(alg_text));
    crypto_wipe(issuer, sizeof(issuer));
    crypto_wipe(account, sizeof(account));
    crypto_wipe(title, sizeof(title));
    if (err != TOTP_OK) {
        totp_parsed_wipe(out);
        if (title_cap > 0) title_out[0] = '\0';
    }
    return err;
}
