/* Protocol v2 crypto primitives: mbedTLS P-256 ECDH, HMAC-SHA256 and
 * AES-256-GCM. All byte encodings match WebCrypto in the Companion App:
 * P-256 public keys are uncompressed X9.62 (0x04 || X || Y), shared secrets
 * are the 32-byte big-endian X coordinate, and AES-GCM output is
 * ciphertext||tag. */
#include "proto_crypto.h"
#include "../crypto.h"
#include "../hal/hal_rng.h"

#include <string.h>
#include <mbedtls/version.h>
#include <mbedtls/bignum.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ecp.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/sha256.h>

static int proto_rng(void *ctx, unsigned char *out, size_t len)
{
    (void)ctx;
    hal_random_bytes(out, len);
    return 0;
}

bool proto_sha256(const uint8_t *data, size_t len, uint8_t out[32])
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

bool proto_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *data, size_t len, uint8_t out[32])
{
    if (!key || !out || (!data && len > 0)) return false;
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!info) return false;
    return mbedtls_md_hmac(info, key, key_len,
                           data ? data : (const uint8_t *)"", len, out) == 0;
}

bool proto_p256_pub_valid(const uint8_t pub[PROTO_P256_PUB_LEN])
{
    if (!pub || pub[0] != 0x04) return false;
    mbedtls_ecp_group grp;
    mbedtls_ecp_point pt;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&pt);
    bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
              mbedtls_ecp_point_read_binary(&grp, &pt, pub,
                                            PROTO_P256_PUB_LEN) == 0 &&
              mbedtls_ecp_check_pubkey(&grp, &pt) == 0;
    mbedtls_ecp_point_free(&pt);
    mbedtls_ecp_group_free(&grp);
    return ok;
}

bool proto_p256_keygen(uint8_t pub[PROTO_P256_PUB_LEN],
                       uint8_t priv[PROTO_P256_PRIV_LEN])
{
    if (!pub || !priv) return false;
    mbedtls_ecp_keypair key;
    mbedtls_ecp_keypair_init(&key);
    bool ok = false;
    if (mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, &key,
                            proto_rng, NULL) == 0) {
        uint8_t pubbuf[PROTO_P256_PUB_LEN];
        size_t plen = 0;
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
        size_t dlen = 0;
        if (mbedtls_ecp_write_key_ext(&key, &dlen, priv,
                                      PROTO_P256_PRIV_LEN) == 0 &&
            dlen == PROTO_P256_PRIV_LEN &&
            mbedtls_ecp_write_public_key(&key, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                         &plen, pubbuf, sizeof(pubbuf)) == 0 &&
            plen == PROTO_P256_PUB_LEN && pubbuf[0] == 0x04) {
            memcpy(pub, pubbuf, PROTO_P256_PUB_LEN);
            ok = true;
        }
#else
        if (mbedtls_ecp_write_key(&key, priv, PROTO_P256_PRIV_LEN) == 0 &&
            mbedtls_ecp_point_write_binary(&key.grp, &key.Q,
                                           MBEDTLS_ECP_PF_UNCOMPRESSED,
                                           &plen, pubbuf, sizeof(pubbuf)) == 0 &&
            plen == PROTO_P256_PUB_LEN && pubbuf[0] == 0x04) {
            memcpy(pub, pubbuf, PROTO_P256_PUB_LEN);
            ok = true;
        }
#endif
        crypto_wipe(pubbuf, sizeof(pubbuf));
    }
    mbedtls_ecp_keypair_free(&key);
    if (!ok) {
        crypto_wipe(priv, PROTO_P256_PRIV_LEN);
        crypto_wipe(pub, PROTO_P256_PUB_LEN);
    }
    return ok;
}

bool proto_p256_shared(const uint8_t priv[PROTO_P256_PRIV_LEN],
                       const uint8_t peer_pub[PROTO_P256_PUB_LEN],
                       uint8_t out[32])
{
    if (!priv || !peer_pub || !out) return false;
    mbedtls_ecp_group grp;
    mbedtls_ecp_point Q;
    mbedtls_mpi d, z;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    bool ok = false;
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
        mbedtls_mpi_read_binary(&d, priv, PROTO_P256_PRIV_LEN) == 0 &&
        mbedtls_ecp_point_read_binary(&grp, &Q, peer_pub,
                                      PROTO_P256_PUB_LEN) == 0 &&
        mbedtls_ecp_check_pubkey(&grp, &Q) == 0 &&
        mbedtls_ecdh_compute_shared(&grp, &z, &Q, &d,
                                    proto_rng, NULL) == 0 &&
        mbedtls_mpi_write_binary(&z, out, 32) == 0) {
        ok = true;
    }
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&Q);
    mbedtls_ecp_group_free(&grp);
    if (!ok) crypto_wipe(out, 32);
    return ok;
}

bool proto_aes_gcm_seal(const uint8_t key[PROTO_AES_KEY_LEN],
                        const uint8_t nonce[PROTO_GCM_NONCE_LEN],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *pt, size_t pt_len,
                        uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (!key || !nonce || !out || !out_len || (!pt && pt_len > 0) ||
        (!aad && aad_len > 0) || out_cap < pt_len + PROTO_GCM_TAG_LEN)
        return false;
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0) {
        rc = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT,
                                       pt_len, nonce, PROTO_GCM_NONCE_LEN,
                                       aad, aad_len,
                                       pt ? pt : (const uint8_t *)"",
                                       out, PROTO_GCM_TAG_LEN,
                                       out + pt_len);
    }
    mbedtls_gcm_free(&gcm);
    if (rc != 0) {
        crypto_wipe(out, pt_len + PROTO_GCM_TAG_LEN);
        return false;
    }
    *out_len = pt_len + PROTO_GCM_TAG_LEN;
    return true;
}

bool proto_aes_gcm_open(const uint8_t key[PROTO_AES_KEY_LEN],
                        const uint8_t nonce[PROTO_GCM_NONCE_LEN],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *cipher, size_t cipher_len,
                        uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (!key || !nonce || !cipher || !out || !out_len ||
        cipher_len < PROTO_GCM_TAG_LEN ||
        (!aad && aad_len > 0))
        return false;
    size_t pt_len = cipher_len - PROTO_GCM_TAG_LEN;
    if (out_cap < pt_len) return false;
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0) {
        rc = mbedtls_gcm_auth_decrypt(&gcm, pt_len, nonce,
                                      PROTO_GCM_NONCE_LEN, aad, aad_len,
                                      cipher + pt_len, PROTO_GCM_TAG_LEN,
                                      cipher, out);
    }
    mbedtls_gcm_free(&gcm);
    if (rc != 0) {
        if (pt_len) crypto_wipe(out, pt_len);
        return false;
    }
    *out_len = pt_len;
    return true;
}

bool proto_hex_decode_exact(const char *hex, uint8_t *out, size_t out_len)
{
    if (!hex || !out) return false;
    if (strlen(hex) != out_len * 2) return false;
    for (size_t i = 0; i < out_len; i++) {
        int hi = -1, lo = -1;
        char a = hex[i * 2], b = hex[i * 2 + 1];
        if (a >= '0' && a <= '9') hi = a - '0';
        else if (a >= 'a' && a <= 'f') hi = a - 'a' + 10;
        else if (a >= 'A' && a <= 'F') hi = a - 'A' + 10;
        if (b >= '0' && b <= '9') lo = b - '0';
        else if (b >= 'a' && b <= 'f') lo = b - 'a' + 10;
        else if (b >= 'A' && b <= 'F') lo = b - 'A' + 10;
        if (hi < 0 || lo < 0) {
            crypto_wipe(out, out_len);
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

void proto_hex_encode(const uint8_t *data, size_t len, char *out,
                      size_t out_cap)
{
    static const char digits[] = "0123456789abcdef";
    if (!out || out_cap == 0) return;
    size_t pos = 0;
    if (data) {
        for (size_t i = 0; i < len && pos + 2 < out_cap; i++) {
            out[pos++] = digits[(data[i] >> 4) & 0x0F];
            out[pos++] = digits[data[i] & 0x0F];
        }
    }
    out[pos] = '\0';
}

bool proto_bytes_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    if (!a || !b) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}
