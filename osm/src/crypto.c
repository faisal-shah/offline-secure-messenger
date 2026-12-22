#include "crypto.h"
#include "tweetnacl.h"
#include "hal/hal_rng.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* ---- randombytes (required by TweetNaCl) — delegates to HAL ---- */
void randombytes(unsigned char *buf, unsigned long long len)
{
    hal_random_bytes(buf, (size_t)len);
}

/* ---- Base64 ---- */
static const char b64_table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t crypto_b64_encode(const uint8_t *src, size_t src_len,
                         char *dst, size_t dst_len)
{
    size_t out_len = ((src_len + 2) / 3) * 4;
    if (dst_len < out_len + 1) return 0;

    size_t j = 0;
    for (size_t i = 0; i < src_len; i += 3) {
        uint32_t n = (uint32_t)src[i] << 16;
        if (i + 1 < src_len) n |= (uint32_t)src[i + 1] << 8;
        if (i + 2 < src_len) n |= (uint32_t)src[i + 2];

        dst[j++] = b64_table[(n >> 18) & 0x3F];
        dst[j++] = b64_table[(n >> 12) & 0x3F];
        dst[j++] = (i + 1 < src_len) ? b64_table[(n >> 6) & 0x3F] : '=';
        dst[j++] = (i + 2 < src_len) ? b64_table[n & 0x3F] : '=';
    }
    dst[j] = '\0';
    return j;
}

static int b64_val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool crypto_b64_decode(const char *src,
                       uint8_t *dst, size_t dst_len, size_t *out_len)
{
    size_t slen = strlen(src);
    while (slen > 0 && src[slen - 1] == '=') slen--;

    size_t max_out = (slen * 3) / 4;
    if (dst_len < max_out) return false;

    size_t j = 0;
    for (size_t i = 0; i < slen; i += 4) {
        int a = b64_val(src[i]);
        int b = (i + 1 < slen) ? b64_val(src[i + 1]) : 0;
        int c = (i + 2 < slen) ? b64_val(src[i + 2]) : 0;
        int d = (i + 3 < slen) ? b64_val(src[i + 3]) : 0;
        if (a < 0 || b < 0) return false;

        uint32_t n = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                     ((uint32_t)c << 6) | (uint32_t)d;
        dst[j++] = (uint8_t)(n >> 16);
        if (i + 2 < slen && c >= 0) dst[j++] = (uint8_t)(n >> 8);
        if (i + 3 < slen && d >= 0) dst[j++] = (uint8_t)n;
    }
    if (out_len) *out_len = j;
    return true;
}

void crypto_pubkey_to_b64(const uint8_t pubkey[CRYPTO_PUBKEY_BYTES],
                          char *out, size_t out_len)
{
    crypto_b64_encode(pubkey, CRYPTO_PUBKEY_BYTES, out, out_len);
}

bool crypto_b64_to_pubkey(const char *b64,
                          uint8_t pubkey[CRYPTO_PUBKEY_BYTES])
{
    size_t len = 0;
    if (!crypto_b64_decode(b64, pubkey, CRYPTO_PUBKEY_BYTES, &len))
        return false;
    return len == CRYPTO_PUBKEY_BYTES;
}

/* ---- Key generation ---- */
void crypto_generate_keypair(crypto_identity_t *id)
{
    crypto_box_keypair(id->pubkey, id->privkey);
    id->valid = true;
}

/* Max work buffer for encrypt/decrypt (1024 text + crypto_box overhead) */
#define CRYPTO_MAX_PADDED  (1024 + 64)  /* ~1088, covers ZEROBYTES padding */
#define CRYPTO_MAX_RAW     (CRYPTO_MAX_PADDED + CRYPTO_NONCE_BYTES)

/* ---- Encrypt ---- */
bool crypto_encrypt(const char *plaintext,
                    const uint8_t peer_pubkey[CRYPTO_PUBKEY_BYTES],
                    const uint8_t my_privkey[CRYPTO_PRIVKEY_BYTES],
                    char *out_b64, size_t out_b64_len)
{
    size_t pt_len = strlen(plaintext);
    size_t padded_len = pt_len + crypto_box_ZEROBYTES;

    if (padded_len > CRYPTO_MAX_PADDED) return false;

    /* Stack-allocated work buffers */
    uint8_t m[CRYPTO_MAX_PADDED];
    uint8_t c[CRYPTO_MAX_PADDED];
    memset(m, 0, padded_len);
    memset(c, 0, padded_len);

    memcpy(m + crypto_box_ZEROBYTES, plaintext, pt_len);

    /* Generate random nonce */
    uint8_t nonce[CRYPTO_NONCE_BYTES];
    randombytes(nonce, CRYPTO_NONCE_BYTES);

    /* Encrypt */
    if (crypto_box(c, m, padded_len, nonce, peer_pubkey, my_privkey) != 0) {
        memset(m, 0, padded_len);
        memset(c, 0, padded_len);
        return false;
    }

    /* Output: [nonce (24)][ciphertext without BOXZEROBYTES padding] */
    size_t ct_payload = padded_len - crypto_box_BOXZEROBYTES;
    size_t raw_len = CRYPTO_NONCE_BYTES + ct_payload;
    uint8_t raw[CRYPTO_MAX_RAW];

    memcpy(raw, nonce, CRYPTO_NONCE_BYTES);
    memcpy(raw + CRYPTO_NONCE_BYTES, c + crypto_box_BOXZEROBYTES, ct_payload);

    size_t encoded = crypto_b64_encode(raw, raw_len, out_b64, out_b64_len);

    /* Zero sensitive buffers */
    memset(m, 0, padded_len);
    memset(c, 0, padded_len);
    memset(raw, 0, raw_len);
    return encoded > 0;
}

/* ---- Decrypt ---- */
bool crypto_decrypt(const char *cipher_b64,
                    const uint8_t peer_pubkey[CRYPTO_PUBKEY_BYTES],
                    const uint8_t my_privkey[CRYPTO_PRIVKEY_BYTES],
                    char *plaintext, size_t pt_len)
{
    /* Decode base64 */
    size_t b64_len = strlen(cipher_b64);
    size_t max_raw = (b64_len * 3) / 4 + 4;
    if (max_raw > CRYPTO_MAX_RAW) return false;

    uint8_t raw[CRYPTO_MAX_RAW];
    size_t raw_len = 0;
    if (!crypto_b64_decode(cipher_b64, raw, max_raw, &raw_len) ||
        raw_len < CRYPTO_NONCE_BYTES + CRYPTO_MAC_BYTES + 1) {
        return false;
    }

    /* Extract nonce and ciphertext payload */
    uint8_t nonce[CRYPTO_NONCE_BYTES];
    memcpy(nonce, raw, CRYPTO_NONCE_BYTES);

    size_t ct_payload = raw_len - CRYPTO_NONCE_BYTES;
    size_t padded_len = ct_payload + crypto_box_BOXZEROBYTES;

    if (padded_len > CRYPTO_MAX_PADDED) return false;

    uint8_t c[CRYPTO_MAX_PADDED];
    uint8_t m[CRYPTO_MAX_PADDED];
    memset(c, 0, padded_len);
    memset(m, 0, padded_len);

    memcpy(c + crypto_box_BOXZEROBYTES, raw + CRYPTO_NONCE_BYTES, ct_payload);
    memset(raw, 0, raw_len);

    /* Decrypt and authenticate */
    if (crypto_box_open(m, c, padded_len, nonce, peer_pubkey, my_privkey) != 0) {
        memset(c, 0, padded_len);
        memset(m, 0, padded_len);
        return false;
    }

    /* Extract plaintext (after ZEROBYTES padding) */
    size_t actual_pt = padded_len - crypto_box_ZEROBYTES;
    if (actual_pt >= pt_len) actual_pt = pt_len - 1;
    memcpy(plaintext, m + crypto_box_ZEROBYTES, actual_pt);
    plaintext[actual_pt] = '\0';

    /* Zero sensitive buffers */
    memset(c, 0, padded_len);
    memset(m, 0, padded_len);
    return true;
}

/* ---- URL-safe Base64 (no padding) ---- */
static const char b64url_table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

size_t crypto_b64url_encode(const uint8_t *src, size_t src_len,
                            char *dst, size_t dst_len)
{
    size_t out_len = (src_len / 3) * 4;
    if (src_len % 3 == 1) out_len += 2;
    else if (src_len % 3 == 2) out_len += 3;
    if (dst_len < out_len + 1) return 0;

    size_t j = 0;
    for (size_t i = 0; i < src_len; i += 3) {
        uint32_t n = (uint32_t)src[i] << 16;
        if (i + 1 < src_len) n |= (uint32_t)src[i + 1] << 8;
        if (i + 2 < src_len) n |= (uint32_t)src[i + 2];

        dst[j++] = b64url_table[(n >> 18) & 0x3F];
        dst[j++] = b64url_table[(n >> 12) & 0x3F];
        if (i + 1 < src_len) dst[j++] = b64url_table[(n >> 6) & 0x3F];
        if (i + 2 < src_len) dst[j++] = b64url_table[n & 0x3F];
    }
    dst[j] = '\0';
    return j;
}

static int b64url_val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

bool crypto_b64url_decode(const char *src,
                          uint8_t *dst, size_t dst_len, size_t *out_len)
{
    size_t slen = strlen(src);
    if ((slen % 4) == 1) return false;
    size_t max_out = (slen / 4) * 3;
    if (slen % 4 == 2) max_out += 1;
    else if (slen % 4 == 3) max_out += 2;
    if (dst_len < max_out) return false;

    size_t j = 0;
    for (size_t i = 0; i < slen; i += 4) {
        int a = b64url_val(src[i]);
        int b = (i + 1 < slen) ? b64url_val(src[i + 1]) : -1;
        int c = (i + 2 < slen) ? b64url_val(src[i + 2]) : -1;
        int d = (i + 3 < slen) ? b64url_val(src[i + 3]) : -1;
        if (a < 0 || b < 0) return false;
        if (i + 2 < slen && c < 0) return false;
        if (i + 3 < slen && d < 0) return false;

        uint32_t n = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                     ((uint32_t)(c < 0 ? 0 : c) << 6) |
                     (uint32_t)(d < 0 ? 0 : d);
        dst[j++] = (uint8_t)(n >> 16);
        if (i + 2 < slen) dst[j++] = (uint8_t)(n >> 8);
        if (i + 3 < slen) dst[j++] = (uint8_t)n;
    }
    if (out_len) *out_len = j;
    return true;
}

/* ---- Secretbox convenience ---- */
bool crypto_sealedbox_seal(const uint8_t *msg, size_t msg_len,
                           const uint8_t key[32], const uint8_t nonce[24],
                           uint8_t *out)
{
    if (msg_len > 65536) return false;
    size_t padded = msg_len + 32;
    uint8_t *mpad = calloc(1, padded);
    uint8_t *cpad = malloc(padded);
    if (!mpad || !cpad) { free(mpad); free(cpad); return false; }
    memcpy(mpad + 32, msg, msg_len);
    bool ok = crypto_secretbox(cpad, mpad, (unsigned long long)padded,
                               nonce, key) == 0;
    if (ok) memcpy(out, cpad + 16, msg_len + 16);
    memset(mpad, 0, padded);
    memset(cpad, 0, padded);
    free(mpad);
    free(cpad);
    return ok;
}

bool crypto_sealedbox_open(const uint8_t *cipher, size_t cipher_len,
                           const uint8_t key[32], const uint8_t nonce[24],
                           uint8_t *out)
{
    if (cipher_len < 16 || cipher_len > 65536 + 16) return false;
    size_t msg_len = cipher_len - 16;
    size_t padded = msg_len + 32;
    uint8_t *cpad = calloc(1, padded);
    uint8_t *mpad = malloc(padded);
    if (!mpad || !cpad) { free(mpad); free(cpad); return false; }
    memcpy(cpad + 16, cipher, cipher_len);
    bool ok = crypto_secretbox_open(mpad, cpad, (unsigned long long)padded,
                                    nonce, key) == 0;
    if (ok) memcpy(out, mpad + 32, msg_len);
    memset(mpad, 0, padded);
    memset(cpad, 0, padded);
    free(mpad);
    free(cpad);
    return ok;
}

/* ---- PBKDF2-HMAC-SHA512 ---- */
static void hmac_sha512(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[64])
{
    uint8_t kpad[128];
    memset(kpad, 0, sizeof(kpad));
    if (key_len > 128) {
        crypto_hash_sha512(kpad, key, (unsigned long long)key_len);
    } else {
        memcpy(kpad, key, key_len);
    }
    uint8_t inner_in[128 + 128]; /* inner message is <= 128 bytes in PBKDF2 */
    uint8_t inner_hash[64];
    uint8_t ipad[128], opad[128];
    for (int i = 0; i < 128; i++) {
        ipad[i] = kpad[i] ^ 0x36;
        opad[i] = kpad[i] ^ 0x5c;
    }
    /* Inner hash: ipad || msg (msg length max 64+4 or 64 for U) */
    if (msg_len > 128) return;
    memcpy(inner_in, ipad, 128);
    memcpy(inner_in + 128, msg, msg_len);
    crypto_hash_sha512(inner_hash, inner_in,
                       (unsigned long long)(128 + msg_len));
    uint8_t outer_in[192];
    memcpy(outer_in, opad, 128);
    memcpy(outer_in + 128, inner_hash, 64);
    crypto_hash_sha512(out, outer_in, sizeof(outer_in));
    memset(kpad, 0, sizeof(kpad));
    memset(ipad, 0, sizeof(ipad));
    memset(opad, 0, sizeof(opad));
    memset(inner_in, 0, sizeof(inner_in));
    memset(outer_in, 0, sizeof(outer_in));
    memset(inner_hash, 0, sizeof(inner_hash));
}

bool crypto_pbkdf2_sha512(const char *password,
                          const uint8_t *salt, size_t salt_len,
                          uint32_t iterations, uint8_t out[32])
{
    if (!password || !salt || !out || iterations == 0) return false;
    uint8_t msg[64 + 4];
    if (salt_len > 64) return false;
    memcpy(msg, salt, salt_len);
    msg[salt_len + 0] = 0;
    msg[salt_len + 1] = 0;
    msg[salt_len + 2] = 0;
    msg[salt_len + 3] = 1;
    uint8_t u[64], t[64];
    hmac_sha512((const uint8_t *)password, strlen(password),
                msg, salt_len + 4, u);
    memcpy(t, u, 64);
    for (uint32_t i = 1; i < iterations; i++) {
        hmac_sha512((const uint8_t *)password, strlen(password), u, 64, u);
        for (int j = 0; j < 64; j++) t[j] ^= u[j];
    }
    memcpy(out, t, 32);
    memset(u, 0, sizeof(u));
    memset(t, 0, sizeof(t));
    memset(msg, 0, sizeof(msg));
    return true;
}
