#ifndef FIDO_CRYPTO_H
#define FIDO_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ES256 (ECDSA P-256 with SHA-256) helpers for the FIDO2/U2F prototype.
 *
 * Backed by mbedTLS ECP/ECDSA/SHA-256 on both the simulator (host
 * libmbedcrypto) and ESP32-S3 firmware (ESP-IDF mbedtls component). All
 * outputs are standard formats: 32-byte big-endian private scalar, 32-byte
 * X/Y coordinates, and ASN.1 DER ECDSA signatures. */

#define FIDO_P256_COORD_SIZE 32
#define FIDO_P256_PRIV_SIZE  32
#define FIDO_P256_PUB_SIZE   65  /* 0x04 || X || Y */
#define FIDO_ECDSA_DER_MAX   72

bool fido_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* Generate a fresh P-256 keypair. */
bool fido_es256_keygen(uint8_t priv[32], uint8_t x[32], uint8_t y[32]);

/* Derive the uncompressed public point coordinates from a private scalar. */
bool fido_es256_pub_from_priv(const uint8_t priv[32],
                              uint8_t x[32], uint8_t y[32]);

/* Validate that (x, y) is a point on P-256. */
bool fido_es256_pubkey_valid(const uint8_t x[32], const uint8_t y[32]);

/* ECDSA-SHA256 sign msg with the private scalar; output is DER
 * SEQUENCE { r INTEGER, s INTEGER }. */
bool fido_es256_sign(const uint8_t priv[32],
                     const uint8_t *msg, size_t msg_len,
                     uint8_t *der_sig, size_t der_cap, size_t *der_len);

/* Constant-time byte comparison (for non-secret or fixed identifiers). */
bool fido_bytes_equal(const uint8_t *a, const uint8_t *b, size_t n);

#endif /* FIDO_CRYPTO_H */
