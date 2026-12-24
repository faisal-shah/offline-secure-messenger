#ifndef FIDO_X509_H
#define FIDO_X509_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Build a minimal self-signed X.509 v3 attestation certificate for the U2F
 * CTAP1 registration response. This is self-attestation: the subject key is
 * the credential's P-256 public key and the certificate is signed by the same
 * credential key. It is deliberately not a vendor/batch attestation CA. */
bool fido_build_self_signed_cert(const uint8_t priv[32],
                                 const uint8_t x[32], const uint8_t y[32],
                                 const uint8_t serial[8],
                                 uint8_t *out, size_t out_cap,
                                 size_t *out_len);

#endif /* FIDO_X509_H */
