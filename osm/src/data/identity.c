#include "identity.h"
#include "../app.h"
#include "../security/secure_storage.h"
#include "../json_flat.h"
#include "../tweetnacl.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>

#define IDENTITY_FILE "data_identity.json"

typedef struct {
    char pub[CRYPTO_PUBKEY_B64_SIZE];
    char priv[CRYPTO_PUBKEY_B64_SIZE];
    bool have_pub;
    bool have_priv;
} identity_parse_ctx_t;

static bool identity_parse_cb(void *ctx, const json_flat_field_t *fields,
                              size_t field_count)
{
    identity_parse_ctx_t *pctx = (identity_parse_ctx_t *)ctx;
    if (!pctx || field_count != 2) return false;
    for (size_t i = 0; i < field_count; i++) {
        const json_flat_field_t *f = &fields[i];
        if (f->key_len == 6 && memcmp(f->key, "pubkey", 6) == 0) {
            if (pctx->have_pub || f->type != JSON_FLAT_STRING ||
                f->value_len == 0 || f->value_len >= sizeof(pctx->pub))
                return false;
            memcpy(pctx->pub, f->value, f->value_len);
            pctx->pub[f->value_len] = '\0';
            pctx->have_pub = true;
        } else if (f->key_len == 7 && memcmp(f->key, "privkey", 7) == 0) {
            if (pctx->have_priv || f->type != JSON_FLAT_STRING ||
                f->value_len == 0 || f->value_len >= sizeof(pctx->priv))
                return false;
            memcpy(pctx->priv, f->value, f->value_len);
            pctx->priv[f->value_len] = '\0';
            pctx->have_priv = true;
        } else {
            return false;
        }
    }
    return pctx->have_pub && pctx->have_priv;
}

bool identity_load(crypto_identity_t *id)
{
    crypto_wipe(id, sizeof(*id));
    id->valid = false;

    size_t n = 0;
    char *buf = secure_storage_read(SEC_TIER_VAULT, IDENTITY_FILE, &n);
    if (!buf) return false;

    identity_parse_ctx_t parsed;
    memset(&parsed, 0, sizeof(parsed));
    bool doc_ok = json_flat_parse_object(buf, n, identity_parse_cb, &parsed);
    secure_storage_free(buf, n);
    if (!doc_ok) {
        crypto_wipe(&parsed, sizeof(parsed));
        return false;
    }

    size_t pub_len = 0, priv_len = 0;
    bool ok = crypto_b64_decode(parsed.pub, id->pubkey,
                                CRYPTO_PUBKEY_BYTES, &pub_len) &&
              pub_len == CRYPTO_PUBKEY_BYTES &&
              crypto_b64_decode(parsed.priv, id->privkey,
                                CRYPTO_PRIVKEY_BYTES, &priv_len) &&
              priv_len == CRYPTO_PRIVKEY_BYTES;
    if (ok) {
        uint8_t derived[CRYPTO_PUBKEY_BYTES];
        ok = crypto_scalarmult_base(derived, id->privkey) == 0 &&
             memcmp(derived, id->pubkey, CRYPTO_PUBKEY_BYTES) == 0;
        crypto_wipe(derived, sizeof(derived));
    }
    crypto_wipe(&parsed, sizeof(parsed));
    if (!ok) {
        crypto_wipe(id, sizeof(*id));
        return false;
    }
    id->valid = true;
    return true;
}

bool identity_save(const crypto_identity_t *id)
{
    if (!id) return false;
    char pubkey_b64[CRYPTO_PUBKEY_B64_SIZE];
    char privkey_b64[CRYPTO_PUBKEY_B64_SIZE];
    crypto_pubkey_to_b64(id->pubkey, pubkey_b64, sizeof(pubkey_b64));
    crypto_b64_encode(id->privkey, CRYPTO_PRIVKEY_BYTES,
                      privkey_b64, sizeof(privkey_b64));

    char buf[256];
    int len = snprintf(buf, sizeof(buf),
            "{\n  \"pubkey\": \"%s\",\n  \"privkey\": \"%s\"\n}\n",
            pubkey_b64, privkey_b64);
    bool ok = secure_storage_write(SEC_TIER_VAULT, IDENTITY_FILE, buf,
                                   (size_t)len);
    if (!ok) g_app.storage_error = true;

    /* Zero b64/JSON buffers that held key material */
    volatile unsigned char *vb = (volatile unsigned char *)buf;
    for (size_t i = 0; i < sizeof(buf); i++) vb[i] = 0;
    volatile unsigned char *vp = (volatile unsigned char *)pubkey_b64;
    for (size_t i = 0; i < sizeof(pubkey_b64); i++) vp[i] = 0;
    volatile unsigned char *vk = (volatile unsigned char *)privkey_b64;
    for (size_t i = 0; i < sizeof(privkey_b64); i++) vk[i] = 0;
    return ok;
}
