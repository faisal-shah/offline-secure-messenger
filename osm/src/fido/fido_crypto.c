#include "fido_crypto.h"
#include "../crypto.h"
#include "../hal/hal_rng.h"

#include <string.h>
#include <mbedtls/version.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/sha256.h>

static int fido_rng_cb(void *ctx, unsigned char *out, size_t len)
{
    (void)ctx;
    hal_random_bytes(out, len);
    return 0;
}

bool fido_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    if (!out || (!data && len > 0)) return false;
    const unsigned char *in = data ? (const unsigned char *)data
                                   : (const unsigned char *)"";
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    return mbedtls_sha256(in, len, out, 0) == 0;
#else
    mbedtls_sha256(in, len, out, 0);
    return true;
#endif
}

bool fido_es256_keygen(uint8_t priv[32], uint8_t x[32], uint8_t y[32])
{
    if (!priv || !x || !y) return false;
    mbedtls_ecdsa_context ctx;
    mbedtls_ecdsa_init(&ctx);
    bool ok = false;
    uint8_t uncomp[FIDO_P256_PUB_SIZE];
    if (mbedtls_ecdsa_genkey(&ctx, MBEDTLS_ECP_DP_SECP256R1,
                             fido_rng_cb, NULL) == 0) {
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
        size_t olen = 0;
        if (mbedtls_ecp_write_key_ext(&ctx, &olen, priv, 32) == 0 &&
            olen == 32) {
            size_t plen = 0;
            if (mbedtls_ecp_write_public_key(&ctx, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                             &plen, uncomp, sizeof(uncomp)) == 0 &&
                plen == sizeof(uncomp) && uncomp[0] == 0x04) {
                memcpy(x, uncomp + 1, 32);
                memcpy(y, uncomp + 33, 32);
                ok = true;
            }
        }
#else
        size_t plen = 0;
        if (mbedtls_ecp_write_key(&ctx, priv, 32) == 0 &&
            mbedtls_ecp_point_write_binary(&ctx.grp, &ctx.Q,
                                           MBEDTLS_ECP_PF_UNCOMPRESSED,
                                           &plen, uncomp, sizeof(uncomp)) == 0 &&
            plen == sizeof(uncomp) && uncomp[0] == 0x04) {
            memcpy(x, uncomp + 1, 32);
            memcpy(y, uncomp + 33, 32);
            ok = true;
        }
#endif
    }
    crypto_wipe(uncomp, sizeof(uncomp));
    mbedtls_ecdsa_free(&ctx);
    if (!ok) {
        crypto_wipe(priv, 32);
        crypto_wipe(x, 32);
        crypto_wipe(y, 32);
    }
    return ok;
}

bool fido_es256_pub_from_priv(const uint8_t priv[32],
                              uint8_t x[32], uint8_t y[32])
{
    if (!priv || !x || !y) return false;
    mbedtls_ecp_keypair key;
    mbedtls_ecp_keypair_init(&key);
    bool ok = false;
    if (mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, &key, priv, 32) == 0) {
        uint8_t uncomp[FIDO_P256_PUB_SIZE];
        size_t plen = 0;
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
        bool have_pub =
            mbedtls_ecp_keypair_calc_public(&key, fido_rng_cb, NULL) == 0 &&
            mbedtls_ecp_write_public_key(&key, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                         &plen, uncomp, sizeof(uncomp)) == 0;
#else
        bool have_pub =
            mbedtls_ecp_mul(&key.grp, &key.Q, &key.d, &key.grp.G,
                            fido_rng_cb, NULL) == 0 &&
            mbedtls_ecp_point_write_binary(&key.grp, &key.Q,
                                           MBEDTLS_ECP_PF_UNCOMPRESSED,
                                           &plen, uncomp, sizeof(uncomp)) == 0;
#endif
        if (have_pub && plen == sizeof(uncomp) && uncomp[0] == 0x04) {
            memcpy(x, uncomp + 1, 32);
            memcpy(y, uncomp + 33, 32);
            ok = true;
        }
        crypto_wipe(uncomp, sizeof(uncomp));
    }
    mbedtls_ecp_keypair_free(&key);
    return ok;
}

bool fido_es256_pubkey_valid(const uint8_t x[32], const uint8_t y[32])
{
    if (!x || !y) return false;
    mbedtls_ecp_group grp;
    mbedtls_ecp_point pt;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&pt);
    bool ok = false;
    uint8_t uncomp[FIDO_P256_PUB_SIZE];
    uncomp[0] = 0x04;
    memcpy(uncomp + 1, x, 32);
    memcpy(uncomp + 33, y, 32);
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
        mbedtls_ecp_point_read_binary(&grp, &pt, uncomp, sizeof(uncomp)) == 0 &&
        mbedtls_ecp_check_pubkey(&grp, &pt) == 0) {
        ok = true;
    }
    crypto_wipe(uncomp, sizeof(uncomp));
    mbedtls_ecp_point_free(&pt);
    mbedtls_ecp_group_free(&grp);
    return ok;
}

bool fido_es256_sign(const uint8_t priv[32],
                     const uint8_t *msg, size_t msg_len,
                     uint8_t *der_sig, size_t der_cap, size_t *der_len)
{
    if (!priv || (!msg && msg_len > 0) || !der_sig || !der_len) return false;
    *der_len = 0;
    uint8_t hash[32];
    if (!fido_sha256(msg, msg_len, hash)) return false;

    mbedtls_ecdsa_context key;
    mbedtls_ecdsa_init(&key);
    bool ok = false;
    if (mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, &key, priv, 32) == 0) {
        size_t slen = 0;
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
        int rc = mbedtls_ecdsa_write_signature(&key, MBEDTLS_MD_SHA256,
                                                hash, sizeof(hash),
                                                der_sig, der_cap, &slen,
                                                fido_rng_cb, NULL);
#else
        int rc = mbedtls_ecdsa_write_signature(&key, MBEDTLS_MD_SHA256,
                                                hash, sizeof(hash),
                                                der_sig, &slen,
                                                fido_rng_cb, NULL);
#endif
        if (rc == 0 && slen > 0) {
            *der_len = slen;
            ok = true;
        }
    }
    mbedtls_ecdsa_free(&key);
    crypto_wipe(hash, sizeof(hash));
    return ok;
}

bool fido_bytes_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    if (!a || !b) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}
