#include "fido_x509.h"
#include "fido_crypto.h"
#include "../crypto.h"

#include <string.h>

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    bool ok;
} der_writer_t;

static void der_byte(der_writer_t *w, uint8_t v)
{
    if (!w->ok) return;
    if (w->len + 1 > w->cap) {
        w->ok = false;
        return;
    }
    w->buf[w->len++] = v;
}

static void der_bytes(der_writer_t *w, const uint8_t *p, size_t n)
{
    if (!w->ok) return;
    if (n > w->cap - w->len) {
        w->ok = false;
        return;
    }
    if (n) memcpy(w->buf + w->len, p, n);
    w->len += n;
}

static void der_len(der_writer_t *w, size_t n)
{
    if (n < 0x80) {
        der_byte(w, (uint8_t)n);
    } else if (n <= 0xFF) {
        der_byte(w, 0x81);
        der_byte(w, (uint8_t)n);
    } else if (n <= 0xFFFF) {
        der_byte(w, 0x82);
        der_byte(w, (uint8_t)(n >> 8));
        der_byte(w, (uint8_t)n);
    } else {
        w->ok = false;
    }
}

static void der_tlv(der_writer_t *w, uint8_t tag,
                    const uint8_t *content, size_t len)
{
    der_byte(w, tag);
    der_len(w, len);
    der_bytes(w, content, len);
}

static void der_oid(der_writer_t *w, const uint8_t *oid, size_t len)
{
    der_tlv(w, 0x06, oid, len);
}

static bool build_name(uint8_t *out, size_t cap, size_t *out_len)
{
    static const uint8_t oid_cn[] = { 0x55, 0x04, 0x03 }; /* 2.5.4.3 */
    static const char cn[] = "OSM FIDO2 Prototype";
    uint8_t seq_content[64];
    der_writer_t inner = { seq_content, sizeof(seq_content), 0, true };
    der_oid(&inner, oid_cn, sizeof(oid_cn));
    der_tlv(&inner, 0x0C, (const uint8_t *)cn, sizeof(cn) - 1);
    if (!inner.ok) return false;
    uint8_t atv[64];
    der_writer_t atvw = { atv, sizeof(atv), 0, true };
    der_tlv(&atvw, 0x30, seq_content, inner.len);
    if (!atvw.ok) return false;
    uint8_t rdn[80];
    der_writer_t rdnw = { rdn, sizeof(rdn), 0, true };
    der_tlv(&rdnw, 0x31, atv, atvw.len);
    if (!rdnw.ok) return false;
    der_writer_t w = { out, cap, 0, true };
    der_tlv(&w, 0x30, rdn, rdnw.len);
    if (!w.ok) return false;
    *out_len = w.len;
    return true;
}

static bool build_spki(const uint8_t x[32], const uint8_t y[32],
                       uint8_t *out, size_t cap, size_t *out_len)
{
    static const uint8_t oid_ec_pubkey[] =
        { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 }; /* 1.2.840.10045.2.1 */
    static const uint8_t oid_prime256v1[] =
        { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 }; /* 1.2.840.10045.3.1.7 */
    uint8_t alg_content[32];
    der_writer_t algw = { alg_content, sizeof(alg_content), 0, true };
    der_oid(&algw, oid_ec_pubkey, sizeof(oid_ec_pubkey));
    der_oid(&algw, oid_prime256v1, sizeof(oid_prime256v1));
    if (!algw.ok) return false;
    uint8_t alg[40];
    der_writer_t alg_tlv = { alg, sizeof(alg), 0, true };
    der_tlv(&alg_tlv, 0x30, alg_content, algw.len);
    if (!alg_tlv.ok) return false;

    uint8_t bitstr[70];
    bitstr[0] = 0x00; /* unused bits */
    bitstr[1] = 0x04; /* uncompressed point */
    memcpy(bitstr + 2, x, 32);
    memcpy(bitstr + 34, y, 32);
    uint8_t bitstr_tlv[72];
    der_writer_t bw = { bitstr_tlv, sizeof(bitstr_tlv), 0, true };
    der_tlv(&bw, 0x03, bitstr, 66);
    if (!bw.ok) return false;

    uint8_t spki_content[128];
    der_writer_t cw = { spki_content, sizeof(spki_content), 0, true };
    der_bytes(&cw, alg, alg_tlv.len);
    der_bytes(&cw, bitstr_tlv, bw.len);
    if (!cw.ok) return false;
    der_writer_t w = { out, cap, 0, true };
    der_tlv(&w, 0x30, spki_content, cw.len);
    if (!w.ok) return false;
    *out_len = w.len;
    return true;
}

bool fido_build_self_signed_cert(const uint8_t priv[32],
                                 const uint8_t x[32], const uint8_t y[32],
                                 const uint8_t serial[8],
                                 uint8_t *out, size_t out_cap,
                                 size_t *out_len)
{
    if (!priv || !x || !y || !out || !out_len) return false;
    *out_len = 0;

    static const uint8_t oid_ecdsa_sha256[] =
        { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
    uint8_t sig_alg_content[16];
    der_writer_t saw = { sig_alg_content, sizeof(sig_alg_content), 0, true };
    der_oid(&saw, oid_ecdsa_sha256, sizeof(oid_ecdsa_sha256));
    if (!saw.ok) return false;
    uint8_t sig_alg[20];
    der_writer_t saw_tlv = { sig_alg, sizeof(sig_alg), 0, true };
    der_tlv(&saw_tlv, 0x30, sig_alg_content, saw.len);
    if (!saw_tlv.ok) return false;

    uint8_t name[64];
    size_t name_len = 0;
    if (!build_name(name, sizeof(name), &name_len)) return false;

    uint8_t spki[128];
    size_t spki_len = 0;
    if (!build_spki(x, y, spki, sizeof(spki), &spki_len)) return false;

    /* Validity: 2020-01-01 to 2049-12-31 UTC. */
    static const char not_before[] = "200101000000Z";
    static const char not_after[]  = "491231235959Z";
    uint8_t validity_content[40];
    der_writer_t vw = { validity_content, sizeof(validity_content), 0, true };
    der_tlv(&vw, 0x17, (const uint8_t *)not_before, 13);
    der_tlv(&vw, 0x17, (const uint8_t *)not_after, 13);
    if (!vw.ok) return false;
    uint8_t validity[44];
    der_writer_t vt = { validity, sizeof(validity), 0, true };
    der_tlv(&vt, 0x30, validity_content, vw.len);
    if (!vt.ok) return false;

    uint8_t serial_content[10];
    bool nonzero = false;
    for (int i = 0; i < 8; i++) nonzero |= serial && serial[i] != 0;
    size_t serial_len = 0;
    if (nonzero && serial) {
        size_t off = 0;
        if (serial[0] & 0x80) serial_content[off++] = 0x00;
        memcpy(serial_content + off, serial, 8);
        serial_len = off + 8;
    } else {
        serial_content[0] = 1;
        serial_len = 1;
    }
    uint8_t serial_tlv[16];
    der_writer_t sw = { serial_tlv, sizeof(serial_tlv), 0, true };
    der_tlv(&sw, 0x02, serial_content, serial_len);
    if (!sw.ok) return false;

    uint8_t version[8];
    der_writer_t ver = { version, sizeof(version), 0, true };
    {
        static const uint8_t v2[] = { 0x02, 0x01, 0x02 };
        der_tlv(&ver, 0xA0, v2, sizeof(v2)); /* [0] EXPLICIT INTEGER 2 */
    }
    if (!ver.ok) return false;

    uint8_t tbs_content[384];
    der_writer_t tw = { tbs_content, sizeof(tbs_content), 0, true };
    der_bytes(&tw, version, ver.len);
    der_bytes(&tw, serial_tlv, sw.len);
    der_bytes(&tw, sig_alg, saw_tlv.len);
    der_bytes(&tw, name, name_len);
    der_bytes(&tw, validity, vt.len);
    der_bytes(&tw, name, name_len);
    der_bytes(&tw, spki, spki_len);
    if (!tw.ok) return false;

    uint8_t tbs[400];
    der_writer_t tbs_w = { tbs, sizeof(tbs), 0, true };
    der_tlv(&tbs_w, 0x30, tbs_content, tw.len);
    if (!tbs_w.ok) return false;

    uint8_t sig[FIDO_ECDSA_DER_MAX];
    size_t sig_len = 0;
    if (!fido_es256_sign(priv, tbs, tbs_w.len, sig, sizeof(sig), &sig_len)) {
        crypto_wipe(tbs_content, sizeof(tbs_content));
        crypto_wipe(tbs, sizeof(tbs));
        return false;
    }

    uint8_t sig_bits[FIDO_ECDSA_DER_MAX + 2];
    sig_bits[0] = 0x00;
    memcpy(sig_bits + 1, sig, sig_len);
    uint8_t sig_tlv[FIDO_ECDSA_DER_MAX + 6];
    der_writer_t sigw = { sig_tlv, sizeof(sig_tlv), 0, true };
    der_tlv(&sigw, 0x03, sig_bits, sig_len + 1);
    if (!sigw.ok) {
        crypto_wipe(sig, sizeof(sig));
        crypto_wipe(tbs, sizeof(tbs));
        crypto_wipe(tbs_content, sizeof(tbs_content));
        return false;
    }

    uint8_t cert_content[512];
    der_writer_t cw = { cert_content, sizeof(cert_content), 0, true };
    der_bytes(&cw, tbs, tbs_w.len);
    der_bytes(&cw, sig_alg, saw_tlv.len);
    der_bytes(&cw, sig_tlv, sigw.len);
    bool ok = cw.ok;
    if (ok) {
        der_writer_t fw = { out, out_cap, 0, true };
        der_tlv(&fw, 0x30, cert_content, cw.len);
        ok = fw.ok;
        if (ok) *out_len = fw.len;
    }
    crypto_wipe(cert_content, sizeof(cert_content));
    crypto_wipe(sig_bits, sizeof(sig_bits));
    crypto_wipe(sig, sizeof(sig));
    crypto_wipe(tbs, sizeof(tbs));
    crypto_wipe(tbs_content, sizeof(tbs_content));
    return ok;
}
