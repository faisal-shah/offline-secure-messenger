#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#define CRYPTO_PUBKEY_BYTES   32
#define CRYPTO_PRIVKEY_BYTES  32
#define CRYPTO_NONCE_BYTES    24
#define CRYPTO_MAC_BYTES      16
#define CRYPTO_PUBKEY_B64_SIZE 45  /* ceil(32/3)*4 + NUL */
/* Bounds shared by the encrypt/decrypt engine and predecoded callers. */
#define CRYPTO_MAX_PADDED_SIZE (1024 + 64)
#define CRYPTO_MAX_CIPHER_RAW_SIZE (CRYPTO_MAX_PADDED_SIZE + CRYPTO_NONCE_BYTES)

typedef struct {
    uint8_t pubkey[CRYPTO_PUBKEY_BYTES];
    uint8_t privkey[CRYPTO_PRIVKEY_BYTES];
    bool    valid;
} crypto_identity_t;

/* Volatile wipe for key/plaintext buffers (cannot be optimized away). */
void crypto_wipe(void *p, size_t n);

/* Generate X25519 keypair */
void crypto_generate_keypair(crypto_identity_t *id);

/**
 * Encrypt plaintext for a peer.
 * Output is base64([24-byte nonce][ciphertext+MAC]).
 * Returns true on success.
 */
bool crypto_encrypt(const char *plaintext,
                    const uint8_t peer_pubkey[CRYPTO_PUBKEY_BYTES],
                    const uint8_t my_privkey[CRYPTO_PRIVKEY_BYTES],
                    char *out_b64, size_t out_b64_len);

/**
 * Decrypt base64-encoded ciphertext from a peer.
 * Returns true on success (authentication passed).
 */
bool crypto_decrypt(const char *cipher_b64,
                    const uint8_t peer_pubkey[CRYPTO_PUBKEY_BYTES],
                    const uint8_t my_privkey[CRYPTO_PRIVKEY_BYTES],
                    char *plaintext, size_t pt_len);

/**
 * Decrypt predecoded raw ciphertext ([24-byte nonce][ct+MAC]) from a peer.
 * Callers that try multiple contact keys decode base64 once and reuse `raw`.
 */
bool crypto_decrypt_raw(const uint8_t *raw, size_t raw_len,
                        const uint8_t peer_pubkey[CRYPTO_PUBKEY_BYTES],
                        const uint8_t my_privkey[CRYPTO_PRIVKEY_BYTES],
                        char *plaintext, size_t pt_len);

/* Base64 encode/decode */
size_t crypto_b64_encode(const uint8_t *src, size_t src_len,
                         char *dst, size_t dst_len);
bool   crypto_b64_decode(const char *src,
                         uint8_t *dst, size_t dst_len, size_t *out_len);

/* URL-safe base64 without padding (for short metadata fields in envelopes). */
size_t crypto_b64url_encode(const uint8_t *src, size_t src_len,
                            char *dst, size_t dst_len);
bool   crypto_b64url_decode(const char *src,
                            uint8_t *dst, size_t dst_len, size_t *out_len);
/* Length-aware base64url decode for slices of a larger protocol buffer. */
bool   crypto_b64url_decode_n(const char *src, size_t src_len,
                            uint8_t *dst, size_t dst_len, size_t *out_len);

/* Reject all-zero and low-order X25519 public keys (zero shared secret). */
bool crypto_pubkey_valid(const uint8_t pubkey[CRYPTO_PUBKEY_BYTES]);

/* Pubkey ↔ base64 convenience */
void crypto_pubkey_to_b64(const uint8_t pubkey[CRYPTO_PUBKEY_BYTES],
                          char *out, size_t out_len);
bool crypto_b64_to_pubkey(const char *b64,
                          uint8_t pubkey[CRYPTO_PUBKEY_BYTES]);

/* Secret-key authenticated encryption (XSalsa20-Poly1305).
 * Sealed output is MAC(16) || ciphertext(mlen); opened output is mlen bytes. */
bool crypto_sealedbox_seal(const uint8_t *msg, size_t msg_len,
                           const uint8_t key[32], const uint8_t nonce[24],
                           uint8_t *out);
bool crypto_sealedbox_open(const uint8_t *cipher, size_t cipher_len,
                           const uint8_t key[32], const uint8_t nonce[24],
                           uint8_t *out);

/* PBKDF2-HMAC-SHA512 (single 32-byte output block).
 * The _ex variant invokes progress(done, total, ctx) after chunks of
 * iterations so UI callers can render cooperative progress feedback. */
typedef void (*crypto_pbkdf2_progress_t)(uint32_t done, uint32_t total,
                                         void *ctx);
bool crypto_pbkdf2_sha512_ex(const char *password,
                             const uint8_t *salt, size_t salt_len,
                             uint32_t iterations, uint8_t out[32],
                             crypto_pbkdf2_progress_t progress, void *ctx);
bool crypto_pbkdf2_sha512(const char *password,
                          const uint8_t *salt, size_t salt_len,
                          uint32_t iterations, uint8_t out[32]);


/* Streaming SHA-512 (used for signed firmware images and integrity checks).
 * Matches crypto_hash_sha512 / FIPS 180-4. */
typedef struct {
    uint64_t state[8];
    uint64_t len_lo;
    uint64_t len_hi;
    uint8_t  buf[128];
    size_t   buf_len;
} crypto_sha512_ctx_t;

void crypto_sha512_init(crypto_sha512_ctx_t *ctx);
void crypto_sha512_update(crypto_sha512_ctx_t *ctx,
                          const void *data, size_t len);
void crypto_sha512_final(crypto_sha512_ctx_t *ctx, uint8_t out[64]);

#endif /* CRYPTO_H */
