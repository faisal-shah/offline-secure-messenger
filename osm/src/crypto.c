#include "crypto.h"
#include "tweetnacl.h"
#include "hal/hal_rng.h"
#include "hal/hal_coop.h"
#include <mbedtls/version.h>
#include <mbedtls/sha512.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef OSM_MCU_BUILD
#include "sdkconfig.h"
#if defined(CONFIG_MBEDTLS_HARDWARE_SHA)
#include <sha/sha_core.h>
#define CRYPTO_PBKDF2_HW_SHA512 1
#endif
#endif

/* ---- randombytes (required by TweetNaCl) — delegates to HAL ---- */
void randombytes(unsigned char *buf, unsigned long long len)
{
    hal_random_bytes(buf, (size_t)len);
}

void crypto_wipe(void *p, size_t n)
{
    if (!p || n == 0) return;
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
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
    if (out_len) *out_len = 0;
    if (!src || !dst) return false;
    size_t total = strlen(src);
    if (total == 0) return true;

    size_t pad = 0;
    while (total > 0 && src[total - 1] == '=') {
        total--;
        pad++;
    }
    if (pad > 2) return false;
    if (total % 4 == 1) return false;
    if (pad > 0 && ((total + pad) % 4) != 0) return false;

    size_t full_groups = total / 4;
    size_t rem = total % 4;
    size_t out_bytes = full_groups * 3 + (rem == 2 ? 1 : rem == 3 ? 2 : 0);
    if (out_bytes > dst_len) return false;

    size_t j = 0;
    for (size_t i = 0; i < total; i += 4) {
        size_t chunk = total - i;
        if (chunk > 4) chunk = 4;
        int vals[4] = { 0, 0, 0, 0 };
        for (size_t k = 0; k < chunk; k++) {
            vals[k] = b64_val(src[i + k]);
            if (vals[k] < 0) return false;
        }
        uint32_t n = ((uint32_t)vals[0] << 18) | ((uint32_t)vals[1] << 12) |
                     ((uint32_t)vals[2] << 6) | (uint32_t)vals[3];
        dst[j++] = (uint8_t)(n >> 16);
        if (chunk >= 3) dst[j++] = (uint8_t)(n >> 8);
        if (chunk >= 4) dst[j++] = (uint8_t)n;
    }
    if (out_len) *out_len = j;
    return true;
}

void crypto_pubkey_to_b64(const uint8_t pubkey[CRYPTO_PUBKEY_BYTES],
                          char *out, size_t out_len)
{
    crypto_b64_encode(pubkey, CRYPTO_PUBKEY_BYTES, out, out_len);
}

bool crypto_pubkey_valid(const uint8_t pubkey[CRYPTO_PUBKEY_BYTES])
{
    if (!pubkey) return false;
    static const uint8_t scalar[CRYPTO_PRIVKEY_BYTES] = { 0x42 };
    uint8_t shared[CRYPTO_PUBKEY_BYTES];
    crypto_scalarmult(shared, scalar, pubkey);
    uint8_t any = 0;
    for (size_t i = 0; i < sizeof(shared); i++) any |= shared[i];
    crypto_wipe(shared, sizeof(shared));
    return any != 0;
}

bool crypto_b64_to_pubkey(const char *b64,
                          uint8_t pubkey[CRYPTO_PUBKEY_BYTES])
{
    if (!b64 || !pubkey) return false;
    size_t len = 0;
    if (!crypto_b64_decode(b64, pubkey, CRYPTO_PUBKEY_BYTES, &len) ||
        len != CRYPTO_PUBKEY_BYTES ||
        !crypto_pubkey_valid(pubkey)) {
        crypto_wipe(pubkey, CRYPTO_PUBKEY_BYTES);
        return false;
    }
    return true;
}

/* Derive the XSalsa20-Poly1305 box key from a contributory X25519 shared
 * secret, rejecting low-order peer points whose shared secret is all-zero. */
static bool x25519_box_key(const uint8_t peer[CRYPTO_PUBKEY_BYTES],
                           const uint8_t priv[CRYPTO_PRIVKEY_BYTES],
                           uint8_t key[32])
{
    uint8_t shared[CRYPTO_PUBKEY_BYTES];
    crypto_scalarmult(shared, priv, peer);
    uint8_t any = 0;
    for (size_t i = 0; i < sizeof(shared); i++) any |= shared[i];
    if (!any) {
        crypto_wipe(shared, sizeof(shared));
        return false;
    }
    static const uint8_t zero[16] = { 0 };
    static const uint8_t sigma[16] = "expand 32-byte k";
    crypto_core_hsalsa20(key, zero, shared, sigma);
    crypto_wipe(shared, sizeof(shared));
    return true;
}

/* ---- Key generation ---- */
void crypto_generate_keypair(crypto_identity_t *id)
{
    crypto_box_keypair(id->pubkey, id->privkey);
    id->valid = true;
}

/* ---- Encrypt ---- */
bool crypto_encrypt(const char *plaintext,
                    const uint8_t peer_pubkey[CRYPTO_PUBKEY_BYTES],
                    const uint8_t my_privkey[CRYPTO_PRIVKEY_BYTES],
                    char *out_b64, size_t out_b64_len)
{
    if (!plaintext || !peer_pubkey || !my_privkey || !out_b64 || out_b64_len == 0)
        return false;
    size_t pt_len = strlen(plaintext);
    if (pt_len > CRYPTO_MAX_PADDED_SIZE - crypto_box_ZEROBYTES) return false;
    size_t padded_len = pt_len + crypto_box_ZEROBYTES;

    if (padded_len > CRYPTO_MAX_PADDED_SIZE) return false;

    /* Stack-allocated work buffers */
    uint8_t m[CRYPTO_MAX_PADDED_SIZE];
    uint8_t c[CRYPTO_MAX_PADDED_SIZE];
    memset(m, 0, padded_len);
    memset(c, 0, padded_len);

    memcpy(m + crypto_box_ZEROBYTES, plaintext, pt_len);

    /* Generate random nonce */
    uint8_t nonce[CRYPTO_NONCE_BYTES];
    randombytes(nonce, CRYPTO_NONCE_BYTES);

    /* Encrypt with a checked contributory shared secret. */
    uint8_t key[32];
    if (!x25519_box_key(peer_pubkey, my_privkey, key)) {
        crypto_wipe(m, padded_len);
        crypto_wipe(c, padded_len);
        return false;
    }
    int rc = crypto_box_afternm(c, m, padded_len, nonce, key);
    crypto_wipe(key, sizeof(key));
    if (rc != 0) {
        crypto_wipe(m, padded_len);
        crypto_wipe(c, padded_len);
        return false;
    }

    /* Output: [nonce (24)][ciphertext without BOXZEROBYTES padding] */
    size_t ct_payload = padded_len - crypto_box_BOXZEROBYTES;
    size_t raw_len = CRYPTO_NONCE_BYTES + ct_payload;
    uint8_t raw[CRYPTO_MAX_CIPHER_RAW_SIZE];

    memcpy(raw, nonce, CRYPTO_NONCE_BYTES);
    memcpy(raw + CRYPTO_NONCE_BYTES, c + crypto_box_BOXZEROBYTES, ct_payload);

    size_t encoded = crypto_b64_encode(raw, raw_len, out_b64, out_b64_len);

    /* Zero sensitive buffers */
    crypto_wipe(m, padded_len);
    crypto_wipe(c, padded_len);
    crypto_wipe(raw, raw_len);
    return encoded > 0;
}

/* ---- Decrypt ---- */
bool crypto_decrypt_raw(const uint8_t *raw, size_t raw_len,
                        const uint8_t peer_pubkey[CRYPTO_PUBKEY_BYTES],
                        const uint8_t my_privkey[CRYPTO_PRIVKEY_BYTES],
                        char *plaintext, size_t pt_len)
{
    if (!raw || !peer_pubkey || !my_privkey || !plaintext || pt_len == 0)
        return false;
    if (raw_len < CRYPTO_NONCE_BYTES + CRYPTO_MAC_BYTES ||
        raw_len > CRYPTO_MAX_CIPHER_RAW_SIZE) {
        crypto_wipe(plaintext, pt_len);
        return false;
    }

    /* Extract nonce and ciphertext payload */
    uint8_t nonce[CRYPTO_NONCE_BYTES];
    memcpy(nonce, raw, CRYPTO_NONCE_BYTES);

    size_t ct_payload = raw_len - CRYPTO_NONCE_BYTES;
    size_t padded_len = ct_payload + crypto_box_BOXZEROBYTES;
    if (padded_len > CRYPTO_MAX_PADDED_SIZE) {
        crypto_wipe(plaintext, pt_len);
        return false;
    }

    uint8_t c[CRYPTO_MAX_PADDED_SIZE];
    uint8_t m[CRYPTO_MAX_PADDED_SIZE];
    memset(c, 0, crypto_box_BOXZEROBYTES);
    memcpy(c + crypto_box_BOXZEROBYTES, raw + CRYPTO_NONCE_BYTES, ct_payload);

    /* Decrypt and authenticate with a checked contributory shared secret. */
    uint8_t key[32];
    if (!x25519_box_key(peer_pubkey, my_privkey, key)) {
        crypto_wipe(c, padded_len);
        crypto_wipe(m, padded_len);
        crypto_wipe(plaintext, pt_len);
        return false;
    }
    int rc = crypto_box_open_afternm(m, c, padded_len, nonce, key);
    crypto_wipe(key, sizeof(key));
    if (rc != 0) {
        crypto_wipe(c, padded_len);
        crypto_wipe(m, padded_len);
        crypto_wipe(plaintext, pt_len);
        return false;
    }

    /* Extract plaintext (after ZEROBYTES padding); reject if it cannot fit. */
    size_t actual_pt = padded_len - crypto_box_ZEROBYTES;
    if (actual_pt >= pt_len) {
        crypto_wipe(c, padded_len);
        crypto_wipe(m, padded_len);
        crypto_wipe(plaintext, pt_len);
        return false;
    }
    memcpy(plaintext, m + crypto_box_ZEROBYTES, actual_pt);
    plaintext[actual_pt] = '\0';

    /* Zero sensitive buffers */
    crypto_wipe(c, padded_len);
    crypto_wipe(m, padded_len);
    return true;
}

bool crypto_decrypt(const char *cipher_b64,
                    const uint8_t peer_pubkey[CRYPTO_PUBKEY_BYTES],
                    const uint8_t my_privkey[CRYPTO_PRIVKEY_BYTES],
                    char *plaintext, size_t pt_len)
{
    if (!cipher_b64 || !peer_pubkey || !my_privkey || !plaintext || pt_len == 0)
        return false;

    /* Decode base64 into a bounded fixed buffer (rejects malformed input). */
    uint8_t raw[CRYPTO_MAX_CIPHER_RAW_SIZE];
    size_t raw_len = 0;
    if (!crypto_b64_decode(cipher_b64, raw, sizeof(raw), &raw_len) ||
        raw_len < CRYPTO_NONCE_BYTES + CRYPTO_MAC_BYTES) {
        crypto_wipe(raw, sizeof(raw));
        crypto_wipe(plaintext, pt_len);
        return false;
    }
    bool ok = crypto_decrypt_raw(raw, raw_len, peer_pubkey, my_privkey,
                                 plaintext, pt_len);
    crypto_wipe(raw, sizeof(raw));
    return ok;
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

bool crypto_b64url_decode_n(const char *src, size_t src_len,
                          uint8_t *dst, size_t dst_len, size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (!src || !dst) return false;
    size_t slen = src_len;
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

bool crypto_b64url_decode(const char *src,
                          uint8_t *dst, size_t dst_len, size_t *out_len)
{
    if (!src) return false;
    return crypto_b64url_decode_n(src, strlen(src), dst, dst_len, out_len);
}

/* ---- Secretbox convenience ---- */
bool crypto_sealedbox_seal(const uint8_t *msg, size_t msg_len,
                           const uint8_t key[32], const uint8_t nonce[24],
                           uint8_t *out)
{
    if ((!msg && msg_len) || !key || !nonce || !out || msg_len > 65536) return false;
    size_t padded = msg_len + 32;
    /* One allocation holds both work buffers (mpad then cpad); only the
     * required zero prefix is cleared since secretbox overwrites cpad. */
    uint8_t *buf = malloc(padded * 2);
    if (!buf) return false;
    uint8_t *mpad = buf;
    uint8_t *cpad = buf + padded;
    memset(mpad, 0, 32);
    if (msg_len) memcpy(mpad + 32, msg, msg_len);
    bool ok = crypto_secretbox(cpad, mpad, (unsigned long long)padded,
                               nonce, key) == 0;
    if (ok) memcpy(out, cpad + 16, msg_len + 16);
    /* Plaintext only resides in mpad; cpad is the public sealed output. */
    crypto_wipe(mpad, padded);
    free(buf);
    return ok;
}

bool crypto_sealedbox_open(const uint8_t *cipher, size_t cipher_len,
                           const uint8_t key[32], const uint8_t nonce[24],
                           uint8_t *out)
{
    if (!cipher || !key || !nonce || !out ||
        cipher_len < 16 || cipher_len > 65536 + 16) return false;
    size_t msg_len = cipher_len - 16;
    size_t padded = msg_len + 32;
    uint8_t *buf = malloc(padded * 2);
    if (!buf) return false;
    uint8_t *cpad = buf;
    uint8_t *mpad = buf + padded;
    /* secretbox_open expects a zero BOXZEROBYTES prefix on the ciphertext
     * buffer; the rest is overwritten by the input copy. */
    memset(cpad, 0, 16);
    memcpy(cpad + 16, cipher, cipher_len);
    bool ok = crypto_secretbox_open(mpad, cpad, (unsigned long long)padded,
                                    nonce, key) == 0;
    if (ok) memcpy(out, mpad + 32, msg_len);
    /* Wipe recovered plaintext (or the output scratch) before releasing. */
    crypto_wipe(mpad, padded);
    free(buf);
    return ok;
}

/* ---- PBKDF2-HMAC-SHA512 ---- */
/* Precomputing the HMAC inner/outer pad states once keeps each PBKDF2
 * iteration to two SHA-512 compression blocks. On the ESP32-S3 firmware the
 * blocks run directly on the SHA accelerator with one hardware lock per
 * batch; desktop and QEMU builds use the same pad reuse through mbedTLS. */
#ifdef CRYPTO_PBKDF2_HW_SHA512
typedef struct {
    uint64_t inner[8];
    uint64_t outer[8];
} hmac_sha512_state_t;

static void hmac_sha512_begin(void)
{
    esp_sha_acquire_hardware();
    esp_sha_set_mode(SHA2_512);
}

static void hmac_sha512_end(void)
{
    esp_sha_release_hardware();
}

static void hmac_sha512_cleanup(hmac_sha512_state_t *st)
{
    crypto_wipe(st, sizeof(*st));
}

static bool hmac_sha512_init(hmac_sha512_state_t *st,
                             const uint8_t *key, size_t key_len)
{
    uint8_t kpad[128];
    uint8_t pad[128] __attribute__((aligned(8)));
    memset(kpad, 0, sizeof(kpad));
    if (key_len > sizeof(kpad)) {
        crypto_hash_sha512(kpad, key, (unsigned long long)key_len);
    } else if (key_len > 0) {
        memcpy(kpad, key, key_len);
    }
    hmac_sha512_begin();
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = kpad[i] ^ 0x36;
    esp_sha_block(SHA2_512, pad, true);
    esp_sha_read_digest_state(SHA2_512, st->inner);
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = kpad[i] ^ 0x5c;
    esp_sha_block(SHA2_512, pad, true);
    esp_sha_read_digest_state(SHA2_512, st->outer);
    hmac_sha512_end();
    crypto_wipe(kpad, sizeof(kpad));
    crypto_wipe(pad, sizeof(pad));
    return true;
}

/* Must be called between hmac_sha512_begin()/hmac_sha512_end(). The message
 * must fit with SHA-512 padding in one block after the preabsorbed pad
 * block (at most 111 bytes). */
static bool hmac_sha512_mac(const hmac_sha512_state_t *st,
                            const uint8_t *msg, size_t msg_len,
                            uint8_t out[64])
{
    if (msg_len > 111) return false;
    uint64_t block_words[16] __attribute__((aligned(8)));
    uint8_t *block = (uint8_t *)block_words;
    uint64_t state[8];

    memset(block, 0, 128);
    memcpy(block, msg, msg_len);
    block[msg_len] = 0x80;
    uint64_t bits = (uint64_t)(128 + msg_len) * 8;
    for (int i = 0; i < 8; i++)
        block[127 - i] = (uint8_t)(bits >> (i * 8));
    memcpy(state, st->inner, sizeof(state));
    esp_sha_write_digest_state(SHA2_512, state);
    esp_sha_block(SHA2_512, block, false);
    esp_sha_read_digest_state(SHA2_512, state);

    memset(block, 0, 128);
    memcpy(block, state, 64);
    block[64] = 0x80;
    block[126] = 0x06; /* (128 + 64) * 8 bits = 1536 = 0x0600 */
    memcpy(state, st->outer, sizeof(state));
    esp_sha_write_digest_state(SHA2_512, state);
    esp_sha_block(SHA2_512, block, false);
    esp_sha_read_digest_state(SHA2_512, state);
    memcpy(out, state, 64);

    crypto_wipe(block_words, sizeof(block_words));
    crypto_wipe(state, sizeof(state));
    return true;
}
#else
typedef struct {
    mbedtls_sha512_context inner;
    mbedtls_sha512_context outer;
} hmac_sha512_state_t;

/* mbedTLS 2.x provides the non-deprecated _ret APIs and void deprecated
 * wrappers; mbedTLS 3.x returns int from the unsuffixed calls. Normalize
 * both APIs so desktop/QEMU builds work against distro 2.28 and 3.x. */
static bool sha512_starts_ok(mbedtls_sha512_context *ctx, int is384)
{
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    return mbedtls_sha512_starts(ctx, is384) == 0;
#elif MBEDTLS_VERSION_NUMBER >= 0x02070000
    return mbedtls_sha512_starts_ret(ctx, is384) == 0;
#else
    mbedtls_sha512_starts(ctx, is384);
    return true;
#endif
}

static bool sha512_update_ok(mbedtls_sha512_context *ctx,
                             const unsigned char *input, size_t ilen)
{
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    return mbedtls_sha512_update(ctx, input, ilen) == 0;
#elif MBEDTLS_VERSION_NUMBER >= 0x02070000
    return mbedtls_sha512_update_ret(ctx, input, ilen) == 0;
#else
    mbedtls_sha512_update(ctx, input, ilen);
    return true;
#endif
}

static bool sha512_finish_ok(mbedtls_sha512_context *ctx,
                             unsigned char output[64])
{
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    return mbedtls_sha512_finish(ctx, output) == 0;
#elif MBEDTLS_VERSION_NUMBER >= 0x02070000
    return mbedtls_sha512_finish_ret(ctx, output) == 0;
#else
    mbedtls_sha512_finish(ctx, output);
    return true;
#endif
}

static void hmac_sha512_begin(void) {}
static void hmac_sha512_end(void) {}

static void hmac_sha512_cleanup(hmac_sha512_state_t *st)
{
    mbedtls_sha512_free(&st->inner);
    mbedtls_sha512_free(&st->outer);
    crypto_wipe(st, sizeof(*st));
}

static bool hmac_sha512_init(hmac_sha512_state_t *st,
                             const uint8_t *key, size_t key_len)
{
    uint8_t kpad[128];
    uint8_t pad[128];
    memset(kpad, 0, sizeof(kpad));
    if (key_len > sizeof(kpad)) {
        crypto_hash_sha512(kpad, key, (unsigned long long)key_len);
    } else if (key_len > 0) {
        memcpy(kpad, key, key_len);
    }
    mbedtls_sha512_init(&st->inner);
    mbedtls_sha512_init(&st->outer);
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = kpad[i] ^ 0x36;
    bool ok = sha512_starts_ok(&st->inner, 0) &&
              sha512_update_ok(&st->inner, pad, sizeof(pad));
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = kpad[i] ^ 0x5c;
    ok = ok && sha512_starts_ok(&st->outer, 0) &&
         sha512_update_ok(&st->outer, pad, sizeof(pad));
    crypto_wipe(kpad, sizeof(kpad));
    crypto_wipe(pad, sizeof(pad));
    return ok;
}

static bool hmac_sha512_mac(const hmac_sha512_state_t *st,
                            const uint8_t *msg, size_t msg_len,
                            uint8_t out[64])
{
    uint8_t inner_hash[64];
    mbedtls_sha512_context ctx;
    mbedtls_sha512_init(&ctx);
    mbedtls_sha512_clone(&ctx, &st->inner);
    bool ok = sha512_update_ok(&ctx, msg, msg_len) &&
              sha512_finish_ok(&ctx, inner_hash);
    mbedtls_sha512_free(&ctx);
    if (ok) {
        mbedtls_sha512_init(&ctx);
        mbedtls_sha512_clone(&ctx, &st->outer);
        ok = sha512_update_ok(&ctx, inner_hash, sizeof(inner_hash)) &&
             sha512_finish_ok(&ctx, out);
        mbedtls_sha512_free(&ctx);
    }
    crypto_wipe(&ctx, sizeof(ctx));
    crypto_wipe(inner_hash, sizeof(inner_hash));
    return ok;
}
#endif

bool crypto_pbkdf2_sha512_ex(const char *password,
                             const uint8_t *salt, size_t salt_len,
                             uint32_t iterations, uint8_t out[32],
                             crypto_pbkdf2_progress_t progress, void *ctx)
{
    if (!password || !salt || !out || iterations == 0) return false;
    if (salt_len > 64) return false;
    size_t password_len = strlen(password);
    uint8_t msg[64 + 4];
    memcpy(msg, salt, salt_len);
    msg[salt_len + 0] = 0;
    msg[salt_len + 1] = 0;
    msg[salt_len + 2] = 0;
    msg[salt_len + 3] = 1;
    hmac_sha512_state_t hm;
    uint8_t u[64], t[64];
    bool ok = hmac_sha512_init(&hm, (const uint8_t *)password, password_len);
    if (ok) {
        hmac_sha512_begin();
        ok = hmac_sha512_mac(&hm, msg, salt_len + 4, u);
        hmac_sha512_end();
    }
    if (ok) {
        memcpy(t, u, 64);
        uint32_t i = 1;
        const uint32_t step = 128;
        while (ok && i < iterations) {
            uint32_t remaining = iterations - i;
            uint32_t count = remaining < step ? remaining : step;
            uint32_t end = i + count;
            hmac_sha512_begin();
            for (; i < end; i++) {
                if (!hmac_sha512_mac(&hm, u, sizeof(u), u)) {
                    ok = false;
                    break;
                }
                for (int j = 0; j < 64; j++) t[j] ^= u[j];
            }
            hmac_sha512_end();
            /* Feed/yield between blocks so unlock/setup/change-PIN cannot
             * starve the idle/task watchdogs. */
            hal_cooperate();
            if (ok && progress) progress(i, iterations, ctx);
        }
        if (ok) memcpy(out, t, 32);
    }
    hmac_sha512_cleanup(&hm);
    crypto_wipe(u, sizeof(u));
    crypto_wipe(t, sizeof(t));
    crypto_wipe(msg, sizeof(msg));
    return ok;
}

bool crypto_pbkdf2_sha512(const char *password,
                          const uint8_t *salt, size_t salt_len,
                          uint32_t iterations, uint8_t out[32])
{
    return crypto_pbkdf2_sha512_ex(password, salt, salt_len, iterations, out,
                                   NULL, NULL);
}

/* ---- Streaming SHA-512 (FIPS 180-4) ---- */
static const uint64_t k_sha512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL,
    0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL,
    0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL, 0x2de92c6f592b0275ULL,
    0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL,
    0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL,
    0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL,
    0x92722c851482353bULL, 0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL,
    0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL,
    0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL,
    0xc67178f2e372532bULL, 0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL,
    0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

static inline uint64_t rotr64(uint64_t x, unsigned n)
{
    return (x >> n) | (x << (64 - n));
}

static void sha512_block(uint64_t state[8], const uint8_t block[128])
{
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        uint64_t v = 0;
        for (int j = 0; j < 8; j++)
            v = (v << 8) | block[i * 8 + j];
        w[i] = v;
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^
                      (w[i - 15] >> 7);
        uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^
                      (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint64_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + k_sha512[i] + w[i];
        uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void crypto_sha512_init(crypto_sha512_ctx_t *ctx)
{
    static const uint64_t init[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
    };
    for (int i = 0; i < 8; i++) ctx->state[i] = init[i];
    ctx->len_lo = 0;
    ctx->len_hi = 0;
    ctx->buf_len = 0;
}

void crypto_sha512_update(crypto_sha512_ctx_t *ctx,
                          const void *data, size_t len)
{
    if (!ctx || (!data && len)) return;
    const uint8_t *p = (const uint8_t *)data;
    uint64_t add = (uint64_t)len;
    ctx->len_lo += add << 3;
    if (ctx->len_lo < (add << 3)) ctx->len_hi++;
    ctx->len_hi += add >> 61;
    if (ctx->buf_len) {
        size_t take = 128 - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, p, take);
        ctx->buf_len += take;
        p += take;
        len -= take;
        if (ctx->buf_len == 128) {
            sha512_block(ctx->state, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (len >= 128) {
        sha512_block(ctx->state, p);
        p += 128;
        len -= 128;
    }
    if (len) {
        memcpy(ctx->buf, p, len);
        ctx->buf_len = len;
    }
}

void crypto_sha512_final(crypto_sha512_ctx_t *ctx, uint8_t out[64])
{
    if (!ctx || !out) return;
    uint64_t bit_lo = ctx->len_lo;
    uint64_t bit_hi = ctx->len_hi;
    uint8_t pad[256];
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    size_t pad_len = (ctx->buf_len < 112)
                         ? (112 - ctx->buf_len)
                         : (240 - ctx->buf_len);
    uint8_t lenbuf[16];
    for (int i = 0; i < 8; i++)
        lenbuf[7 - i] = (uint8_t)(bit_hi >> (i * 8));
    for (int i = 0; i < 8; i++)
        lenbuf[15 - i] = (uint8_t)(bit_lo >> (i * 8));
    crypto_sha512_update(ctx, pad, pad_len);
    /* len_lo/len_hi were mutated by padding, so feed raw length directly. */
    ctx->len_lo = bit_lo;
    ctx->len_hi = bit_hi;
    if (ctx->buf_len) {
        /* Padding always leaves 112 bytes in buffer before the length. */
    }
    /* Append length without counting it into the running total. */
    size_t need = 128 - ctx->buf_len;
    if (need == 16) {
        memcpy(ctx->buf + ctx->buf_len, lenbuf, 16);
        sha512_block(ctx->state, ctx->buf);
        ctx->buf_len = 0;
    } else {
        /* Should not happen with the pad length above; handle defensively. */
        memcpy(ctx->buf + ctx->buf_len, lenbuf, 16);
        ctx->buf_len += 16;
    }
    for (int i = 0; i < 8; i++) {
        uint64_t v = ctx->state[i];
        for (int j = 0; j < 8; j++)
            out[i * 8 + j] = (uint8_t)(v >> (56 - j * 8));
    }
    memset(ctx, 0, sizeof(*ctx));
}
