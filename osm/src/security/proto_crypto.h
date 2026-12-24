#ifndef PROTO_CRYPTO_H
#define PROTO_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Transport protocol v2 crypto helpers (P-256 ECDH, HMAC-SHA256, AES-256-GCM)
 * shared by simulator and firmware. Used for encrypted host pairing responses,
 * reconnect challenge authentication and TOTP key grants. */

#define PROTO_P256_PUB_LEN 65
#define PROTO_P256_PRIV_LEN 32
#define PROTO_AES_KEY_LEN 32
#define PROTO_GCM_NONCE_LEN 12
#define PROTO_GCM_TAG_LEN 16

bool proto_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
bool proto_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *data, size_t len, uint8_t out[32]);
bool proto_p256_pub_valid(const uint8_t pub[PROTO_P256_PUB_LEN]);
bool proto_p256_keygen(uint8_t pub[PROTO_P256_PUB_LEN],
                       uint8_t priv[PROTO_P256_PRIV_LEN]);
bool proto_p256_shared(const uint8_t priv[PROTO_P256_PRIV_LEN],
                       const uint8_t peer_pub[PROTO_P256_PUB_LEN],
                       uint8_t out[32]);
/* Seal produces ciphertext||tag (pt_len + 16 bytes). Open expects that. */
bool proto_aes_gcm_seal(const uint8_t key[PROTO_AES_KEY_LEN],
                        const uint8_t nonce[PROTO_GCM_NONCE_LEN],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *pt, size_t pt_len,
                        uint8_t *out, size_t out_cap, size_t *out_len);
bool proto_aes_gcm_open(const uint8_t key[PROTO_AES_KEY_LEN],
                        const uint8_t nonce[PROTO_GCM_NONCE_LEN],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *cipher, size_t cipher_len,
                        uint8_t *out, size_t out_cap, size_t *out_len);
bool proto_hex_decode_exact(const char *hex, uint8_t *out, size_t out_len);
void proto_hex_encode(const uint8_t *data, size_t len, char *out, size_t out_cap);
bool proto_bytes_equal(const uint8_t *a, const uint8_t *b, size_t len);

#endif /* PROTO_CRYPTO_H */
