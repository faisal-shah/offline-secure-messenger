#include "fido.h"
#include "fido_cbor.h"
#include "fido_crypto.h"
#include "fido_x509.h"
#include "fido_extram.h"
#include "../crypto.h"
#include "../hal/hal_rng.h"
#include "../hal/hal_time.h"
#include "../text_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t id[64];
    uint8_t len;
} fido_desc_t;

typedef enum {
    FIDO_OP_NONE = 0,
    FIDO_OP_MAKE_CREDENTIAL,
    FIDO_OP_GET_ASSERTION,
    FIDO_OP_RESET,
    FIDO_OP_U2F_REGISTER,
    FIDO_OP_U2F_AUTH,
} fido_op_t;

typedef struct {
    bool active;
    bool is_ctap2;
    fido_op_t op;
    fido_sink_t sink;
    uint32_t start_ms;
    uint32_t last_keepalive_ms;
    uint32_t timeout_ms;

    uint8_t client_data_hash[32];
    uint8_t rp_hash[32];
    char rp_id[FIDO_RP_ID_MAX];
    char rp_name[FIDO_RP_NAME_MAX];
    uint8_t user_id[FIDO_USER_ID_MAX];
    uint8_t user_id_len;
    char user_name[FIDO_USER_NAME_MAX];
    char user_display[FIDO_USER_DISPLAY_MAX];
    bool resident;
    bool uv;

    int32_t cred_index;
    uint8_t ga_order[FIDO_MAX_CREDENTIALS];
    uint8_t ga_count;
    uint8_t ga_pos;
    bool ga_allow_list;
    bool ga_picker;
    bool ga_user_selected;
} fido_pending_t;

typedef struct {
    bool valid;
    uint32_t last_ms;
    uint8_t rp_hash[32];
    uint8_t client_data_hash[32];
    uint8_t order[FIDO_MAX_CREDENTIALS];
    uint8_t count;
    uint8_t next;
    bool uv;
    const void *origin;
    uint32_t channel;
} fido_ga_next_t;

typedef struct {
    bool valid;
    uint32_t last_ms;
    uint32_t token_gen;
    const void *origin;
    uint32_t channel;
    uint8_t mode; /* 1 = RPs, 2 = credentials for one RP */
    uint8_t list[FIDO_MAX_CREDENTIALS];
    uint8_t count;
    uint8_t pos;
} fido_cm_state_t;

static FIDO_EXT_RAM_BSS fido_pending_t s_pending;
static uint32_t s_prompt_gen;
static fido_ga_next_t s_ga_next;
static fido_cm_state_t s_cm;
static bool s_unlocked;
static bool s_storage_error;
static uint32_t s_up_timeout_ms = FIDO_UP_TIMEOUT_DEFAULT_MS;
static fido_ui_show_fn s_show_ui;
static fido_ui_hide_fn s_hide_ui;
static fido_ui_refresh_fn s_refresh_ui;

static void notify_ui_refresh(void)
{
    if (s_refresh_ui) s_refresh_ui();
}

/* Single-threaded app/UI task owns all FIDO state. */
static FIDO_EXT_RAM_BSS uint8_t s_tx[FIDO_MAX_RESPONSE + 2];
static FIDO_EXT_RAM_BSS uint8_t s_msg[FIDO_MAX_RESPONSE];

static const uint8_t s_aaguid[FIDO_AAGUID_LEN] = {
    'O', 'S', 'M', '-', 'F', 'I', 'D', 'O',
    '2', '-', 'T', 'O', 'K', '1', 0, 0
};

/* ---- small helpers ---- */

static uint32_t now_ms(void)
{
    return hal_get_ms();
}

static void put_be32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)(v >> 24);
    out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8);
    out[3] = (uint8_t)v;
}

static void pending_wipe(void)
{
    crypto_wipe(&s_pending, sizeof(s_pending));
}

static void ga_next_clear(void)
{
    crypto_wipe(&s_ga_next, sizeof(s_ga_next));
}

static void cm_clear(void)
{
    crypto_wipe(&s_cm, sizeof(s_cm));
}

static bool text_copy(const uint8_t *data, size_t len, char *out, size_t cap,
                      bool allow_empty);

static bool cm_state_owned_by(const fido_sink_t *sink, uint8_t mode)
{
    return s_cm.valid && s_cm.mode == mode && sink &&
           s_cm.origin == sink->origin && s_cm.channel == sink->channel;
}

static bool cm_state_valid(const fido_sink_t *sink, uint8_t mode)
{
    if (!cm_state_owned_by(sink, mode)) return false;
    if (s_cm.token_gen != fido_pin_token_generation() ||
        !fido_pin_token_active()) {
        cm_clear();
        return false;
    }
    if ((uint32_t)(now_ms() - s_cm.last_ms) > 30000u) {
        cm_clear();
        return false;
    }
    return true;
}

static void storage_flag(bool ok)
{
    s_storage_error = !ok;
}

static uint8_t reset_all_state(void)
{
    fido_store_clear_ram();
    ga_next_clear();
    cm_clear();
    /* Clear credentials before the PIN: if the credential write fails, the
     * PIN/retry protection remains intact and the reload restores both. If
     * the later PIN write fails, the old PIN stays in force with empty
     * credentials, never credentials left usable without a PIN. */
    bool cred_ok = fido_store_save();
    bool pin_ok = cred_ok && fido_pin_reset_and_save();
    if (cred_ok && pin_ok) {
        storage_flag(true);
        notify_ui_refresh();
        return FIDO_CTAP2_OK;
    }
    storage_flag(false);
    fido_store_load_result_t sres = fido_store_load();
    fido_pin_load_result_t pres = fido_pin_load();
    if (sres == FIDO_STORE_LOAD_CORRUPT ||
        pres == FIDO_PIN_LOAD_CORRUPT) {
        fido_store_clear_ram();
        fido_pin_wipe_vault_state();
        s_unlocked = false;
        s_storage_error = true;
    }
    notify_ui_refresh();
    return FIDO_CTAP2_ERR_PROCESSING;
}

static bool display_cp_forbidden(uint32_t cp)
{
    if (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F)) return true;
    if (cp == 0x061C) return true;
    if (cp >= 0x200B && cp <= 0x200F) return true;
    if (cp >= 0x202A && cp <= 0x202E) return true;
    if (cp >= 0x2060 && cp <= 0x206F) return true;
    if (cp == 0xFEFF) return true;
    return false;
}

static bool text_copy(const uint8_t *data, size_t len, char *out, size_t cap,
                      bool allow_empty)
{
    if (!data || !out || cap == 0) return false;
    if (len >= cap) return false;
    if (!allow_empty && len == 0) return false;
    if (len && data[0] == 0) return false;
    for (size_t i = 0; i < len; i++)
        if (data[i] == 0) return false;
    if (!osm_utf8_valid((const char *)data, len)) return false;
    size_t i = 0;
    while (i < len) {
        uint32_t cp;
        size_t n;
        unsigned char c = data[i];
        if (c < 0x80) { cp = c; n = 1; }
        else if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; n = 2; }
        else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; n = 3; }
        else { cp = c & 0x07; n = 4; }
        for (size_t k = 1; k < n; k++)
            cp = (cp << 6) | (uint32_t)(data[i + k] & 0x3F);
        if (display_cp_forbidden(cp)) return false;
        i += n;
    }
    if (len) memcpy(out, data, len);
    out[len] = '\0';
    return true;
}

static void ctap2_error(const fido_sink_t *sink, uint8_t status)
{
    if (!sink || !sink->send) return;
    s_tx[0] = status;
    sink->send(sink->ctx, s_tx, 1);
}

static void ctap2_send_body(const fido_sink_t *sink, uint8_t status,
                            size_t cbor_len)
{
    if (!sink || !sink->send) return;
    s_tx[0] = status;
    sink->send(sink->ctx, s_tx, 1 + cbor_len);
}

static void u2f_send(const fido_sink_t *sink, uint16_t sw, size_t data_len)
{
    if (!sink || !sink->send) return;
    if (data_len + 2 > sizeof(s_tx)) data_len = 0;
    s_tx[data_len] = (uint8_t)(sw >> 8);
    s_tx[data_len + 1] = (uint8_t)sw;
    sink->send(sink->ctx, s_tx, data_len + 2);
}

/* ---- CBOR request parsing helpers ---- */

static bool skip_map_entry(cbor_reader_t *r, const cbor_item_t *key)
{
    return cbor_skip_item(r, key) && cbor_skip(r);
}

static uint8_t parse_rp(cbor_reader_t *r, char *rp_id, size_t rp_id_cap,
                        char *rp_name, size_t rp_name_cap, bool *have_id)
{
    size_t count = 0;
    if (!cbor_read_map(r, &count)) return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    if (count > 32) return FIDO_CTAP2_ERR_LIMIT_EXCEEDED;
    *have_id = false;
    rp_name[0] = '\0';
    for (size_t i = 0; i < count; i++) {
        cbor_item_t k;
        if (!cbor_read_item(r, &k)) return FIDO_CTAP2_ERR_INVALID_CBOR;
        if (k.type == CBOR_TYPE_TEXT && k.size == 2 &&
            memcmp(k.data, "id", 2) == 0) {
            const uint8_t *txt = NULL; size_t tlen = 0;
            if (!cbor_read_text(r, &txt, &tlen))
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            /* "u2f:<b64url(appIdHash)>" is the store's synthetic namespace
             * for U2F credentials. A CTAP2 RP ID in that namespace would be
             * rejected by store load, so refuse it before prompting. */
            if (tlen >= 4 && memcmp(txt, "u2f:", 4) == 0)
                return FIDO_CTAP1_ERR_INVALID_PARAMETER;
            if (!text_copy(txt, tlen, rp_id, rp_id_cap, false))
                return FIDO_CTAP1_ERR_INVALID_PARAMETER;
            *have_id = true;
        } else if (k.type == CBOR_TYPE_TEXT && k.size == 4 &&
                   memcmp(k.data, "name", 4) == 0) {
            const uint8_t *txt = NULL; size_t tlen = 0;
            if (!cbor_read_text(r, &txt, &tlen))
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            if (!text_copy(txt, tlen, rp_name, rp_name_cap, true))
                return FIDO_CTAP1_ERR_INVALID_PARAMETER;
        } else {
            if (!skip_map_entry(r, &k)) return FIDO_CTAP2_ERR_INVALID_CBOR;
        }
    }
    if (!*have_id) return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    return FIDO_CTAP2_OK;
}

static uint8_t parse_user(cbor_reader_t *r, uint8_t *user_id,
                          uint8_t *user_id_len, size_t user_id_cap,
                          char *user_name, size_t user_name_cap,
                          char *user_display, size_t user_display_cap,
                          bool *have_id)
{
    size_t count = 0;
    if (!cbor_read_map(r, &count)) return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    if (count > 32) return FIDO_CTAP2_ERR_LIMIT_EXCEEDED;
    *have_id = false;
    *user_id_len = 0;
    user_name[0] = '\0';
    user_display[0] = '\0';
    for (size_t i = 0; i < count; i++) {
        cbor_item_t k;
        if (!cbor_read_item(r, &k)) return FIDO_CTAP2_ERR_INVALID_CBOR;
        if (k.type == CBOR_TYPE_TEXT && k.size == 2 &&
            memcmp(k.data, "id", 2) == 0) {
            const uint8_t *b = NULL; size_t blen = 0;
            if (!cbor_read_bytes(r, &b, &blen))
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            if (blen > user_id_cap || blen > 255)
                return FIDO_CTAP1_ERR_INVALID_PARAMETER;
            if (blen) memcpy(user_id, b, blen);
            *user_id_len = (uint8_t)blen;
            *have_id = true;
        } else if (k.type == CBOR_TYPE_TEXT && k.size == 4 &&
                   memcmp(k.data, "name", 4) == 0) {
            const uint8_t *txt = NULL; size_t tlen = 0;
            if (!cbor_read_text(r, &txt, &tlen))
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            if (!text_copy(txt, tlen, user_name, user_name_cap, true))
                return FIDO_CTAP1_ERR_INVALID_PARAMETER;
        } else if (k.type == CBOR_TYPE_TEXT && k.size == 11 &&
                   memcmp(k.data, "displayName", 11) == 0) {
            const uint8_t *txt = NULL; size_t tlen = 0;
            if (!cbor_read_text(r, &txt, &tlen))
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            if (!text_copy(txt, tlen, user_display, user_display_cap, true))
                return FIDO_CTAP1_ERR_INVALID_PARAMETER;
        } else {
            if (!skip_map_entry(r, &k)) return FIDO_CTAP2_ERR_INVALID_CBOR;
        }
    }
    if (!*have_id) return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    return FIDO_CTAP2_OK;
}

static uint8_t parse_pubkey_params(cbor_reader_t *r, bool *es256)
{
    size_t count = 0;
    *es256 = false;
    if (!cbor_read_array(r, &count))
        return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    if (count == 0) return FIDO_CTAP1_ERR_INVALID_PARAMETER;
    if (count > 64) return FIDO_CTAP2_ERR_LIMIT_EXCEEDED;
    for (size_t i = 0; i < count; i++) {
        size_t map_n = 0;
        if (!cbor_read_map(r, &map_n))
            return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
        if (map_n > 8) return FIDO_CTAP2_ERR_LIMIT_EXCEEDED;
        bool have_type = false, have_alg = false, type_pubkey = false;
        int64_t alg = 0;
        for (size_t j = 0; j < map_n; j++) {
            cbor_item_t k;
            if (!cbor_read_item(r, &k)) return FIDO_CTAP2_ERR_INVALID_CBOR;
            if (k.type == CBOR_TYPE_TEXT && k.size == 4 &&
                memcmp(k.data, "type", 4) == 0) {
                const uint8_t *txt = NULL; size_t tlen = 0;
                if (!cbor_read_text(r, &txt, &tlen))
                    return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
                have_type = true;
                type_pubkey = (tlen == 10 && memcmp(txt, "public-key", 10) == 0);
            } else if (k.type == CBOR_TYPE_TEXT && k.size == 3 &&
                       memcmp(k.data, "alg", 3) == 0) {
                if (!cbor_read_int(r, &alg))
                    return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
                have_alg = true;
            } else {
                if (!skip_map_entry(r, &k))
                    return FIDO_CTAP2_ERR_INVALID_CBOR;
            }
        }
        if (!have_type || !have_alg)
            return FIDO_CTAP2_ERR_MISSING_PARAMETER;
        if (type_pubkey && alg == -7) *es256 = true;
    }
    return FIDO_CTAP2_OK;
}

static uint8_t parse_descriptor_list(cbor_reader_t *r, fido_desc_t *list,
                                     size_t *list_len)
{
    size_t count = 0;
    *list_len = 0;
    if (!cbor_read_array(r, &count))
        return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    if (count > FIDO_MAX_CREDENTIALS) return FIDO_CTAP2_ERR_LIMIT_EXCEEDED;
    for (size_t i = 0; i < count; i++) {
        size_t map_n = 0;
        if (!cbor_read_map(r, &map_n))
            return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
        if (map_n > 8) return FIDO_CTAP2_ERR_LIMIT_EXCEEDED;
        bool have_type = false, have_id = false, type_pubkey = false;
        uint8_t id[64];
        size_t id_len = 0;
        for (size_t j = 0; j < map_n; j++) {
            cbor_item_t k;
            if (!cbor_read_item(r, &k)) return FIDO_CTAP2_ERR_INVALID_CBOR;
            if (k.type == CBOR_TYPE_TEXT && k.size == 4 &&
                memcmp(k.data, "type", 4) == 0) {
                const uint8_t *txt = NULL; size_t tlen = 0;
                if (!cbor_read_text(r, &txt, &tlen))
                    return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
                have_type = true;
                type_pubkey = (tlen == 10 && memcmp(txt, "public-key", 10) == 0);
            } else if (k.type == CBOR_TYPE_TEXT && k.size == 2 &&
                       memcmp(k.data, "id", 2) == 0) {
                const uint8_t *b = NULL; size_t blen = 0;
                if (!cbor_read_bytes(r, &b, &blen))
                    return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
                if (blen == 0 || blen > sizeof(id))
                    return FIDO_CTAP1_ERR_INVALID_PARAMETER;
                memcpy(id, b, blen);
                id_len = blen;
                have_id = true;
            } else {
                if (!skip_map_entry(r, &k))
                    return FIDO_CTAP2_ERR_INVALID_CBOR;
            }
        }
        if (!have_type || !have_id) return FIDO_CTAP2_ERR_MISSING_PARAMETER;
        if (type_pubkey && *list_len < FIDO_MAX_CREDENTIALS) {
            fido_desc_t *d = &list[(*list_len)++];
            memset(d, 0, sizeof(*d));
            memcpy(d->id, id, id_len);
            d->len = (uint8_t)id_len;
        }
    }
    return FIDO_CTAP2_OK;
}

static uint8_t parse_options(cbor_reader_t *r, bool *rk, bool *up, bool *uv)
{
    size_t count = 0;
    if (!cbor_read_map(r, &count))
        return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    if (count > 16) return FIDO_CTAP2_ERR_LIMIT_EXCEEDED;
    for (size_t i = 0; i < count; i++) {
        cbor_item_t k;
        if (!cbor_read_item(r, &k)) return FIDO_CTAP2_ERR_INVALID_CBOR;
        if (k.type == CBOR_TYPE_TEXT && k.size == 2) {
            bool is_rk = memcmp(k.data, "rk", 2) == 0;
            bool is_up = memcmp(k.data, "up", 2) == 0;
            bool is_uv = memcmp(k.data, "uv", 2) == 0;
            if (is_rk || is_up || is_uv) {
                bool v = false;
                if (!cbor_read_bool(r, &v))
                    return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
                if (is_rk) *rk = v;
                else if (is_up) *up = v;
                else *uv = v;
            } else if (!skip_map_entry(r, &k)) {
                return FIDO_CTAP2_ERR_INVALID_CBOR;
            }
        } else if (!skip_map_entry(r, &k)) {
            return FIDO_CTAP2_ERR_INVALID_CBOR;
        }
    }
    return FIDO_CTAP2_OK;
}

/* ---- Response builders ---- */

static void write_cose_es256(cbor_writer_t *w, const uint8_t x[32],
                             const uint8_t y[32])
{
    cbor_write_map(w, 5);
    cbor_write_uint(w, 1); cbor_write_uint(w, 2);       /* kty: EC2 */
    cbor_write_uint(w, 3); cbor_write_negint(w, -7);    /* alg: ES256 */
    cbor_write_negint(w, -1); cbor_write_uint(w, 1);    /* crv: P-256 */
    cbor_write_negint(w, -2); cbor_write_bytes(w, x, 32);
    cbor_write_negint(w, -3); cbor_write_bytes(w, y, 32);
}

static size_t encode_cose_es256(const uint8_t x[32], const uint8_t y[32],
                                uint8_t *out, size_t cap)
{
    cbor_writer_t w;
    cbor_writer_init(&w, out, cap);
    write_cose_es256(&w, x, y);
    return cbor_writer_ok(&w) ? w.len : 0;
}

static uint8_t build_make_credential_body(const fido_pending_t *p,
                                          size_t *out_len)
{
    *out_len = 0;
    fido_credential_t *c = fido_store_alloc();
    if (!c) return FIDO_CTAP2_ERR_KEY_STORE_FULL;
    memset(c, 0, sizeof(*c));

    for (int attempt = 0; attempt < 8; attempt++) {
        hal_random_bytes(c->cred_id, FIDO_CRED_ID_LEN);
        if (!fido_store_find_by_id(c->cred_id, FIDO_CRED_ID_LEN)) break;
        if (attempt == 7) {
            crypto_wipe(c, sizeof(*c));
            return FIDO_CTAP2_ERR_PROCESSING;
        }
    }
    if (!fido_es256_keygen(c->priv, c->pub_x, c->pub_y)) {
        crypto_wipe(c, sizeof(*c));
        return FIDO_CTAP2_ERR_PROCESSING;
    }
    memcpy(c->rp_id_hash, p->rp_hash, 32);
    snprintf(c->rp_id, sizeof(c->rp_id), "%s", p->rp_id);
    snprintf(c->rp_name, sizeof(c->rp_name), "%s", p->rp_name);
    memcpy(c->user_id, p->user_id, p->user_id_len);
    c->user_id_len = p->user_id_len;
    snprintf(c->user_name, sizeof(c->user_name), "%s", p->user_name);
    snprintf(c->user_display, sizeof(c->user_display), "%s", p->user_display);
    c->resident = p->resident;
    c->sign_count = 0;
    time_t now = hal_time_now();
    c->created_at = (now > 0) ? (uint32_t)now : 0;
    c->used = true;

    uint8_t auth[200];
    size_t pos = 0;
    memcpy(auth + pos, c->rp_id_hash, 32); pos += 32;
    auth[pos++] = (uint8_t)(0x41 | (p->uv ? 0x04 : 0x00)); /* UP|AT(+UV) */
    auth[pos++] = 0; auth[pos++] = 0; auth[pos++] = 0; auth[pos++] = 0;
    memcpy(auth + pos, s_aaguid, FIDO_AAGUID_LEN); pos += FIDO_AAGUID_LEN;
    auth[pos++] = 0; auth[pos++] = FIDO_CRED_ID_LEN;
    memcpy(auth + pos, c->cred_id, FIDO_CRED_ID_LEN); pos += FIDO_CRED_ID_LEN;
    size_t cose_len = encode_cose_es256(c->pub_x, c->pub_y,
                                        auth + pos, sizeof(auth) - pos);
    if (cose_len == 0) {
        crypto_wipe(c, sizeof(*c));
        return FIDO_CTAP2_ERR_PROCESSING;
    }
    pos += cose_len;
    size_t auth_len = pos;

    memcpy(s_msg, auth, auth_len);
    memcpy(s_msg + auth_len, p->client_data_hash, 32);
    uint8_t sig[FIDO_ECDSA_DER_MAX];
    size_t sig_len = 0;
    bool sig_ok = fido_es256_sign(c->priv, s_msg, auth_len + 32,
                                  sig, sizeof(sig), &sig_len);
    if (!sig_ok) {
        crypto_wipe(c, sizeof(*c));
        crypto_wipe(auth, sizeof(auth));
        return FIDO_CTAP2_ERR_PROCESSING;
    }

    if (!fido_store_save()) {
        storage_flag(false);
        crypto_wipe(c, sizeof(*c));
        crypto_wipe(auth, sizeof(auth));
        crypto_wipe(sig, sizeof(sig));
        return FIDO_CTAP2_ERR_PROCESSING;
    }
    storage_flag(true);
    notify_ui_refresh();

    cbor_writer_t w;
    cbor_writer_init(&w, s_tx + 1, FIDO_MAX_RESPONSE - 1);
    cbor_write_map(&w, 3);
    cbor_write_uint(&w, 1); cbor_write_text(&w, "packed");
    cbor_write_uint(&w, 2); cbor_write_bytes(&w, auth, auth_len);
    cbor_write_uint(&w, 3);
    cbor_write_map(&w, 2);
    cbor_write_text(&w, "alg"); cbor_write_negint(&w, -7);
    cbor_write_text(&w, "sig"); cbor_write_bytes(&w, sig, sig_len);

    crypto_wipe(auth, sizeof(auth));
    crypto_wipe(sig, sizeof(sig));
    if (!cbor_writer_ok(&w)) return FIDO_CTAP2_ERR_PROCESSING;
    *out_len = w.len;
    return FIDO_CTAP2_OK;
}

static uint8_t build_assertion_body(int cred_index,
                                    const uint8_t rp_hash[32],
                                    const uint8_t client_data_hash[32],
                                    bool up, bool uv, bool user_selected,
                                    bool include_number,
                                    uint32_t number, size_t *out_len)
{
    *out_len = 0;
    fido_credential_t *c = (cred_index >= 0) ?
        fido_store_get((uint32_t)cred_index) : NULL;
    if (!c || !c->used) return FIDO_CTAP2_ERR_NO_CREDENTIALS;

    uint32_t old_count = c->sign_count;
    if (c->sign_count == 0xFFFFFFFFu) return FIDO_CTAP2_ERR_PROCESSING;
    c->sign_count++;

    uint8_t auth[37];
    memcpy(auth, rp_hash, 32);
    auth[32] = (uint8_t)((up ? 0x01 : 0x00) | (uv ? 0x04 : 0x00));
    put_be32(auth + 33, c->sign_count);

    memcpy(s_msg, auth, 37);
    memcpy(s_msg + 37, client_data_hash, 32);
    uint8_t sig[FIDO_ECDSA_DER_MAX];
    size_t sig_len = 0;
    if (!fido_es256_sign(c->priv, s_msg, 37 + 32, sig, sizeof(sig), &sig_len)) {
        c->sign_count = old_count;
        return FIDO_CTAP2_ERR_PROCESSING;
    }
    /* Only the small counter file is rewritten for an assertion; the full
     * credential store is untouched. */
    if (!fido_store_save_counters()) {
        c->sign_count = old_count;
        storage_flag(false);
        crypto_wipe(sig, sizeof(sig));
        return FIDO_CTAP2_ERR_PROCESSING;
    }
    storage_flag(true);

    bool has_user = c->resident && c->user_id_len > 0;
    bool full_user = has_user && uv;
    size_t user_fields = 1;
    if (full_user && c->user_name[0]) user_fields++;
    if (full_user && c->user_display[0]) user_fields++;
    bool has_number = include_number && number > 1;
    size_t map_count = 3 + (has_user ? 1 : 0) + (has_number ? 1 : 0) +
                       (user_selected ? 1 : 0);
    cbor_writer_t w;
    cbor_writer_init(&w, s_tx + 1, FIDO_MAX_RESPONSE - 1);
    cbor_write_map(&w, map_count);
    cbor_write_uint(&w, 1);
    cbor_write_map(&w, 2);
    cbor_write_text(&w, "id"); cbor_write_bytes(&w, c->cred_id, FIDO_CRED_ID_LEN);
    cbor_write_text(&w, "type"); cbor_write_text(&w, "public-key");
    cbor_write_uint(&w, 2); cbor_write_bytes(&w, auth, 37);
    cbor_write_uint(&w, 3); cbor_write_bytes(&w, sig, sig_len);
    if (has_user) {
        cbor_write_uint(&w, 4);
        cbor_write_map(&w, user_fields);
        cbor_write_text(&w, "id");
        cbor_write_bytes(&w, c->user_id, c->user_id_len);
        if (full_user && c->user_name[0]) {
            cbor_write_text(&w, "name");
            cbor_write_text(&w, c->user_name);
        }
        if (full_user && c->user_display[0]) {
            cbor_write_text(&w, "displayName");
            cbor_write_text(&w, c->user_display);
        }
    }
    if (has_number) {
        cbor_write_uint(&w, 5);
        cbor_write_uint(&w, number);
    }
    if (user_selected) {
        cbor_write_uint(&w, 6);
        cbor_write_bool(&w, true);
    }
    crypto_wipe(sig, sizeof(sig));
    if (!cbor_writer_ok(&w)) return FIDO_CTAP2_ERR_PROCESSING;
    *out_len = w.len;
    return FIDO_CTAP2_OK;
}

static uint16_t build_u2f_register_response(const fido_pending_t *p,
                                            size_t *out_len)
{
    *out_len = 0;
    fido_credential_t *c = fido_store_alloc();
    if (!c) return FIDO_SW_WRONG_DATA;
    memset(c, 0, sizeof(*c));
    for (int attempt = 0; attempt < 8; attempt++) {
        hal_random_bytes(c->cred_id, FIDO_CRED_ID_LEN);
        if (!fido_store_find_by_id(c->cred_id, FIDO_CRED_ID_LEN)) break;
        if (attempt == 7) {
            crypto_wipe(c, sizeof(*c));
            return FIDO_SW_OTHER;
        }
    }
    if (!fido_es256_keygen(c->priv, c->pub_x, c->pub_y)) {
        crypto_wipe(c, sizeof(*c));
        return FIDO_SW_OTHER;
    }
    memcpy(c->rp_id_hash, p->rp_hash, 32);
    fido_store_u2f_rp_id(p->rp_hash, c->rp_id);
    c->resident = false;
    c->sign_count = 0;
    time_t now = hal_time_now();
    c->created_at = (now > 0) ? (uint32_t)now : 0;
    c->used = true;

    uint8_t cert[400];
    size_t cert_len = 0;
    if (!fido_build_self_signed_cert(c->priv, c->pub_x, c->pub_y,
                                     c->cred_id, cert, sizeof(cert),
                                     &cert_len)) {
        crypto_wipe(c, sizeof(*c));
        return FIDO_SW_OTHER;
    }

    size_t pos = 0;
    s_tx[pos++] = 0x05; /* legacy reserved byte */
    s_tx[pos++] = 0x04;
    memcpy(s_tx + pos, c->pub_x, 32); pos += 32;
    memcpy(s_tx + pos, c->pub_y, 32); pos += 32;
    s_tx[pos++] = FIDO_CRED_ID_LEN;
    memcpy(s_tx + pos, c->cred_id, FIDO_CRED_ID_LEN);
    pos += FIDO_CRED_ID_LEN;
    memcpy(s_tx + pos, cert, cert_len);
    pos += cert_len;
    size_t signed_pos = pos;

    size_t mpos = 0;
    s_msg[mpos++] = 0x00;
    memcpy(s_msg + mpos, p->rp_hash, 32); mpos += 32;
    memcpy(s_msg + mpos, p->client_data_hash, 32); mpos += 32;
    memcpy(s_msg + mpos, c->cred_id, FIDO_CRED_ID_LEN);
    mpos += FIDO_CRED_ID_LEN;
    s_msg[mpos++] = 0x04;
    memcpy(s_msg + mpos, c->pub_x, 32); mpos += 32;
    memcpy(s_msg + mpos, c->pub_y, 32); mpos += 32;

    uint8_t sig[FIDO_ECDSA_DER_MAX];
    size_t sig_len = 0;
    bool sig_ok = fido_es256_sign(c->priv, s_msg, mpos, sig, sizeof(sig),
                                  &sig_len);
    crypto_wipe(cert, sizeof(cert));
    if (!sig_ok || pos + sig_len > sizeof(s_tx)) {
        crypto_wipe(c, sizeof(*c));
        crypto_wipe(sig, sizeof(sig));
        return FIDO_SW_OTHER;
    }
    memcpy(s_tx + signed_pos, sig, sig_len);
    pos = signed_pos + sig_len;
    crypto_wipe(sig, sizeof(sig));

    if (!fido_store_save()) {
        storage_flag(false);
        crypto_wipe(c, sizeof(*c));
        crypto_wipe(s_tx, sizeof(s_tx));
        return FIDO_SW_OTHER;
    }
    storage_flag(true);
    *out_len = pos;
    return FIDO_SW_NO_ERROR;
}

static uint16_t build_u2f_auth_response(int cred_index,
                                        const uint8_t app_param[32],
                                        const uint8_t challenge[32],
                                        bool up, size_t *out_len)
{
    *out_len = 0;
    fido_credential_t *c = (cred_index >= 0) ?
        fido_store_get((uint32_t)cred_index) : NULL;
    if (!c || !c->used) return FIDO_SW_WRONG_DATA;
    if (!fido_bytes_equal(c->rp_id_hash, app_param, 32))
        return FIDO_SW_WRONG_DATA;
    uint32_t old_count = c->sign_count;
    if (c->sign_count == 0xFFFFFFFFu) return FIDO_SW_OTHER;
    c->sign_count++;

    uint8_t up_byte = up ? 0x01 : 0x00;
    size_t mpos = 0;
    memcpy(s_msg + mpos, app_param, 32); mpos += 32;
    s_msg[mpos++] = up_byte;
    put_be32(s_msg + mpos, c->sign_count); mpos += 4;
    memcpy(s_msg + mpos, challenge, 32); mpos += 32;

    uint8_t sig[FIDO_ECDSA_DER_MAX];
    size_t sig_len = 0;
    if (!fido_es256_sign(c->priv, s_msg, mpos, sig, sizeof(sig), &sig_len)) {
        c->sign_count = old_count;
        return FIDO_SW_OTHER;
    }
    if (!fido_store_save_counters()) {
        c->sign_count = old_count;
        storage_flag(false);
        crypto_wipe(sig, sizeof(sig));
        return FIDO_SW_OTHER;
    }
    storage_flag(true);

    s_tx[0] = up_byte;
    put_be32(s_tx + 1, c->sign_count);
    memcpy(s_tx + 5, sig, sig_len);
    crypto_wipe(sig, sizeof(sig));
    *out_len = 5 + sig_len;
    return FIDO_SW_NO_ERROR;
}

/* ---- UI hooks / pending lifecycle ---- */

static void pending_begin(bool is_ctap2, fido_op_t op, const fido_sink_t *sink)
{
    pending_wipe();
    s_pending.active = true;
    s_pending.is_ctap2 = is_ctap2;
    s_pending.op = op;
    s_pending.sink = *sink;
    s_pending.start_ms = now_ms();
    s_pending.last_keepalive_ms = s_pending.start_ms;
    s_pending.timeout_ms = s_up_timeout_ms;
}

static uint32_t next_prompt_gen(void)
{
    s_prompt_gen++;
    if (s_prompt_gen == 0) s_prompt_gen = 1;
    return s_prompt_gen;
}

static void prompt_show(const char *action, const char *rp, const char *account)
{
    next_prompt_gen();
    if (s_show_ui) s_show_ui(action, rp, account);
}

static void prompt_hide(void)
{
    next_prompt_gen();
    if (s_hide_ui) s_hide_ui();
}

static void pending_finish_with_denied(bool timed_out)
{
    if (!s_pending.active) return;
    fido_sink_t sink = s_pending.sink;
    fido_op_t op = s_pending.op;
    bool is_ctap2 = s_pending.is_ctap2;
    prompt_hide();
    if (is_ctap2) {
        uint8_t status = timed_out ? FIDO_CTAP2_ERR_USER_ACTION_TIMEOUT
                                   : FIDO_CTAP2_ERR_OPERATION_DENIED;
        (void)op;
        ctap2_error(&sink, status);
    } else {
        u2f_send(&sink, FIDO_SW_CONDITIONS_NOT_SATISFIED, 0);
    }
    pending_wipe();
}

static void pending_finish_approved(void)
{
    if (!s_pending.active) return;
    fido_sink_t sink = s_pending.sink;
    fido_op_t op = s_pending.op;
    bool is_ctap2 = s_pending.is_ctap2;
    prompt_hide();

    if (op == FIDO_OP_MAKE_CREDENTIAL) {
        size_t cbor_len = 0;
        uint8_t st = build_make_credential_body(&s_pending, &cbor_len);
        if (st == FIDO_CTAP2_OK) {
            ctap2_send_body(&sink, FIDO_CTAP2_OK, cbor_len);
            if (s_pending.uv) fido_pin_consume_token();
        } else {
            ctap2_error(&sink, st);
        }
    } else if (op == FIDO_OP_GET_ASSERTION) {
        size_t cbor_len = 0;
        uint8_t st = FIDO_CTAP2_ERR_NO_CREDENTIALS;
        if (s_pending.ga_pos < s_pending.ga_count) {
            int idx = (int)s_pending.ga_order[s_pending.ga_pos];
            st = build_assertion_body(idx, s_pending.rp_hash,
                                      s_pending.client_data_hash, true,
                                      s_pending.uv,
                                      s_pending.ga_picker &&
                                          s_pending.ga_user_selected,
                                      !s_pending.ga_allow_list &&
                                          !s_pending.ga_picker,
                                      s_pending.ga_count, &cbor_len);
        }
        if (st == FIDO_CTAP2_OK) {
            ctap2_send_body(&sink, FIDO_CTAP2_OK, cbor_len);
            if (s_pending.uv) fido_pin_consume_token();
            if (!s_pending.ga_allow_list && !s_pending.ga_picker &&
                s_pending.ga_count > 1) {
                s_ga_next.valid = true;
                s_ga_next.last_ms = now_ms();
                memcpy(s_ga_next.rp_hash, s_pending.rp_hash, 32);
                memcpy(s_ga_next.client_data_hash,
                       s_pending.client_data_hash, 32);
                memcpy(s_ga_next.order, s_pending.ga_order,
                       s_pending.ga_count);
                s_ga_next.count = s_pending.ga_count;
                s_ga_next.next = 1;
                s_ga_next.uv = s_pending.uv;
                s_ga_next.origin = s_pending.sink.origin;
                s_ga_next.channel = s_pending.sink.channel;
            } else {
                ga_next_clear();
            }
        } else {
            ga_next_clear();
            ctap2_error(&sink, st);
        }
    } else if (op == FIDO_OP_RESET) {
        uint8_t st = reset_all_state();
        ctap2_error(&sink, st);
    } else if (op == FIDO_OP_U2F_REGISTER) {
        size_t len = 0;
        uint16_t sw = build_u2f_register_response(&s_pending, &len);
        u2f_send(&sink, sw, sw == FIDO_SW_NO_ERROR ? len : 0);
    } else if (op == FIDO_OP_U2F_AUTH) {
        size_t len = 0;
        uint16_t sw = build_u2f_auth_response((int)s_pending.cred_index,
                                              s_pending.rp_hash,
                                              s_pending.client_data_hash,
                                              true, &len);
        u2f_send(&sink, sw, sw == FIDO_SW_NO_ERROR ? len : 0);
    } else {
        if (is_ctap2) ctap2_error(&sink, FIDO_CTAP2_ERR_OPERATION_DENIED);
        else u2f_send(&sink, FIDO_SW_CONDITIONS_NOT_SATISFIED, 0);
    }
    pending_wipe();
    notify_ui_refresh();
}

/* ---- CTAP2 command handlers ---- */

static void handle_get_info(const fido_sink_t *sink, size_t body_len)
{
    if (body_len != 0) {
        ctap2_error(sink, FIDO_CTAP1_ERR_INVALID_PARAMETER);
        return;
    }
    uint32_t used = fido_store_count();
    uint32_t remaining = used < FIDO_MAX_CREDENTIALS
        ? FIDO_MAX_CREDENTIALS - used : 0;
    cbor_writer_t w;
    cbor_writer_init(&w, s_tx + 1, FIDO_MAX_RESPONSE - 1);
    cbor_write_map(&w, 10);
    cbor_write_uint(&w, 1);
    cbor_write_array(&w, 2);
    cbor_write_text(&w, "FIDO_2_0");
    cbor_write_text(&w, "U2F_V2");
    cbor_write_uint(&w, 3);
    cbor_write_bytes(&w, s_aaguid, FIDO_AAGUID_LEN);
    cbor_write_uint(&w, 4);
    cbor_write_map(&w, 6);
    cbor_write_text(&w, "rk"); cbor_write_bool(&w, true);
    cbor_write_text(&w, "up"); cbor_write_bool(&w, true);
    cbor_write_text(&w, "plat"); cbor_write_bool(&w, false);
    cbor_write_text(&w, "credMgmt"); cbor_write_bool(&w, true);
    cbor_write_text(&w, "clientPin"); cbor_write_bool(&w, fido_pin_is_set());
    cbor_write_text(&w, "pinUvAuthToken"); cbor_write_bool(&w, true);
    cbor_write_uint(&w, 5);
    cbor_write_uint(&w, FIDO_CTAP2_MAX_MSG_SIZE);
    cbor_write_uint(&w, 6);
    cbor_write_array(&w, 2);
    cbor_write_uint(&w, 2);
    cbor_write_uint(&w, 1);
    cbor_write_uint(&w, 7);
    cbor_write_uint(&w, FIDO_MAX_CREDENTIALS);
    cbor_write_uint(&w, 8);
    cbor_write_uint(&w, FIDO_CRED_ID_LEN);
    cbor_write_uint(&w, 12);
    cbor_write_bool(&w, fido_pin_force_change());
    cbor_write_uint(&w, 13);
    cbor_write_uint(&w, FIDO_PIN_MIN_CODE_POINTS);
    cbor_write_uint(&w, 20);
    cbor_write_uint(&w, remaining);
    if (!cbor_writer_ok(&w)) {
        ctap2_error(sink, FIDO_CTAP2_ERR_PROCESSING);
        return;
    }
    ctap2_send_body(sink, FIDO_CTAP2_OK, w.len);
}

static void handle_make_credential(const fido_sink_t *sink,
                                   const uint8_t *body, size_t body_len)
{
    if (!s_unlocked) {
        ctap2_error(sink, FIDO_CTAP2_ERR_OPERATION_DENIED);
        return;
    }
    if (!cbor_validate(body, body_len)) {
        ctap2_error(sink, FIDO_CTAP2_ERR_INVALID_CBOR);
        return;
    }
    cbor_reader_t r;
    cbor_reader_init(&r, body, body_len);
    size_t map_n = 0;
    if (!cbor_read_map(&r, &map_n)) {
        ctap2_error(sink, FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
        return;
    }
    if (map_n > 32) {
        ctap2_error(sink, FIDO_CTAP2_ERR_LIMIT_EXCEEDED);
        return;
    }

    uint8_t cdh[32]; bool have_cd = false;
    char rp_id[FIDO_RP_ID_MAX] = {0};
    char rp_name[FIDO_RP_NAME_MAX] = {0};
    bool have_rp = false;
    uint8_t user_id[FIDO_USER_ID_MAX] = {0};
    uint8_t user_id_len = 0;
    char user_name[FIDO_USER_NAME_MAX] = {0};
    char user_display[FIDO_USER_DISPLAY_MAX] = {0};
    bool have_user = false;
    bool have_params = false, es256 = false;
    fido_desc_t exclude[FIDO_MAX_CREDENTIALS];
    size_t exclude_n = 0;
    bool have_exclude = false;
    bool rk = false, up = true, uv = false;
    bool has_pin_param = false;
    const uint8_t *pin_param = NULL;
    size_t pin_param_len = 0;
    bool has_pin_proto = false;
    uint64_t pin_proto = 1;
    uint8_t err = FIDO_CTAP2_OK;

    for (size_t i = 0; i < map_n && err == FIDO_CTAP2_OK; i++) {
        cbor_item_t k;
        if (!cbor_read_item(&r, &k)) { err = FIDO_CTAP2_ERR_INVALID_CBOR; break; }
        if (k.type != CBOR_TYPE_UINT) {
            if (!skip_map_entry(&r, &k)) err = FIDO_CTAP2_ERR_INVALID_CBOR;
            continue;
        }
        switch (k.u) {
        case 1: {
            const uint8_t *b = NULL; size_t blen = 0;
            if (!cbor_read_bytes(&r, &b, &blen))
                err = FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            else if (blen != 32)
                err = FIDO_CTAP1_ERR_INVALID_LENGTH;
            else {
                memcpy(cdh, b, 32);
                have_cd = true;
            }
            break;
        }
        case 2: {
            bool have_id = false;
            err = parse_rp(&r, rp_id, sizeof(rp_id), rp_name,
                           sizeof(rp_name), &have_id);
            if (err == FIDO_CTAP2_OK) have_rp = have_id;
            break;
        }
        case 3: {
            bool have_id = false;
            err = parse_user(&r, user_id, &user_id_len, sizeof(user_id),
                             user_name, sizeof(user_name),
                             user_display, sizeof(user_display), &have_id);
            if (err == FIDO_CTAP2_OK) have_user = have_id;
            break;
        }
        case 4:
            err = parse_pubkey_params(&r, &es256);
            if (err == FIDO_CTAP2_OK) have_params = true;
            break;
        case 5:
            err = parse_descriptor_list(&r, exclude, &exclude_n);
            if (err == FIDO_CTAP2_OK) have_exclude = true;
            break;
        case 6:
            if (!cbor_skip(&r)) err = FIDO_CTAP2_ERR_INVALID_CBOR;
            break;
        case 7:
            err = parse_options(&r, &rk, &up, &uv);
            break;
        case 8: {
            const uint8_t *b = NULL; size_t blen = 0;
            if (!cbor_read_bytes(&r, &b, &blen))
                err = FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            else {
                pin_param = b;
                pin_param_len = blen;
                has_pin_param = true;
            }
            break;
        }
        case 9:
            if (!cbor_read_uint(&r, &pin_proto))
                err = FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            else
                has_pin_proto = true;
            break;
        case 10: {
            cbor_item_t v;
            if (!cbor_read_item(&r, &v)) err = FIDO_CTAP2_ERR_INVALID_CBOR;
            else if (v.type != CBOR_TYPE_UINT)
                err = FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            else err = FIDO_CTAP1_ERR_INVALID_PARAMETER;
            break;
        }
        default:
            if (!cbor_skip(&r)) err = FIDO_CTAP2_ERR_INVALID_CBOR;
            break;
        }
    }
    if (err == FIDO_CTAP2_OK && !cbor_reader_at_end(&r))
        err = FIDO_CTAP2_ERR_INVALID_CBOR;
    if (err == FIDO_CTAP2_OK &&
        (!have_cd || !have_rp || !have_user || !have_params))
        err = FIDO_CTAP2_ERR_MISSING_PARAMETER;
    if (err == FIDO_CTAP2_OK && !up)
        err = FIDO_CTAP2_ERR_INVALID_OPTION;
    if (err == FIDO_CTAP2_OK && !es256)
        err = FIDO_CTAP2_ERR_UNSUPPORTED_ALGORITHM;
    if (err != FIDO_CTAP2_OK) {
        ctap2_error(sink, err);
        crypto_wipe(cdh, sizeof(cdh));
        return;
    }

    uint8_t rp_hash[32];
    if (!fido_sha256((const uint8_t *)rp_id, strlen(rp_id), rp_hash)) {
        ctap2_error(sink, FIDO_CTAP2_ERR_PROCESSING);
        crypto_wipe(cdh, sizeof(cdh));
        return;
    }
    bool uv_done = false;
    if (has_pin_param) {
        if (pin_param_len == 0) {
            err = fido_pin_is_set() ? FIDO_CTAP2_ERR_PIN_INVALID
                                    : FIDO_CTAP2_ERR_PIN_NOT_SET;
        } else if (!has_pin_proto) {
            err = FIDO_CTAP2_ERR_MISSING_PARAMETER;
        } else if (pin_proto > 0xFF ||
                   !fido_pin_protocol_supported((uint8_t)pin_proto)) {
            err = FIDO_CTAP1_ERR_INVALID_PARAMETER;
        } else if (!fido_pin_is_set()) {
            err = FIDO_CTAP2_ERR_PIN_NOT_SET;
        } else {
            err = fido_pin_verify_param((uint8_t)pin_proto,
                                        pin_param, pin_param_len,
                                        cdh, 32, FIDO_PIN_PERM_MC,
                                        false, rp_hash, true);
            if (err == FIDO_CTAP2_OK) uv_done = true;
        }
    } else if (uv) {
        /* The uv option requires built-in UV; this authenticator only has
         * clientPIN (pinUvAuthParam). */
        err = FIDO_CTAP2_ERR_INVALID_OPTION;
    } else if (fido_pin_is_set()) {
        /* FIDO_2_0 makeCredential requires some form of UV when clientPin is
         * configured (makeCredUvNotRqd absent). */
        err = FIDO_CTAP2_ERR_PUAT_REQUIRED;
    }
    if (err != FIDO_CTAP2_OK) {
        ctap2_error(sink, err);
        crypto_wipe(cdh, sizeof(cdh));
        crypto_wipe(rp_hash, sizeof(rp_hash));
        return;
    }
    if (have_exclude) {
        for (size_t i = 0; i < exclude_n; i++) {
            if (fido_store_find_by_id_rp(exclude[i].id, exclude[i].len,
                                         rp_hash)) {
                ctap2_error(sink, FIDO_CTAP2_ERR_CREDENTIAL_EXCLUDED);
                crypto_wipe(cdh, sizeof(cdh));
                crypto_wipe(rp_hash, sizeof(rp_hash));
                return;
            }
        }
    }
    if (fido_store_count() >= FIDO_MAX_CREDENTIALS) {
        ctap2_error(sink, FIDO_CTAP2_ERR_KEY_STORE_FULL);
        crypto_wipe(cdh, sizeof(cdh));
        crypto_wipe(rp_hash, sizeof(rp_hash));
        return;
    }

    ga_next_clear();
    pending_begin(true, FIDO_OP_MAKE_CREDENTIAL, sink);
    memcpy(s_pending.client_data_hash, cdh, 32);
    memcpy(s_pending.rp_hash, rp_hash, 32);
    snprintf(s_pending.rp_id, sizeof(s_pending.rp_id), "%s", rp_id);
    snprintf(s_pending.rp_name, sizeof(s_pending.rp_name), "%s", rp_name);
    memcpy(s_pending.user_id, user_id, user_id_len);
    s_pending.user_id_len = user_id_len;
    snprintf(s_pending.user_name, sizeof(s_pending.user_name), "%s", user_name);
    snprintf(s_pending.user_display, sizeof(s_pending.user_display), "%s",
             user_display);
    s_pending.resident = rk;
    s_pending.uv = uv_done;
    const char *account = user_name[0] ? user_name :
                          (user_display[0] ? user_display : "New account");
    crypto_wipe(cdh, sizeof(cdh));
    crypto_wipe(rp_hash, sizeof(rp_hash));
    prompt_show("Create passkey", s_pending.rp_id, account);
}

static int compare_cred_order(const void *a, const void *b)
{
    uint8_t ia = *(const uint8_t *)a;
    uint8_t ib = *(const uint8_t *)b;
    fido_credential_t *ca = fido_store_get(ia);
    fido_credential_t *cb = fido_store_get(ib);
    uint32_t ta = ca ? ca->created_at : 0;
    uint32_t tb = cb ? cb->created_at : 0;
    if (ta < tb) return 1;
    if (ta > tb) return -1;
    if (ia < ib) return 1;
    if (ia > ib) return -1;
    return 0;
}

static void handle_get_assertion(const fido_sink_t *sink,
                                 const uint8_t *body, size_t body_len)
{
    if (!s_unlocked) {
        ctap2_error(sink, FIDO_CTAP2_ERR_OPERATION_DENIED);
        return;
    }
    if (!cbor_validate(body, body_len)) {
        ctap2_error(sink, FIDO_CTAP2_ERR_INVALID_CBOR);
        return;
    }
    cbor_reader_t r;
    cbor_reader_init(&r, body, body_len);
    size_t map_n = 0;
    if (!cbor_read_map(&r, &map_n)) {
        ctap2_error(sink, FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
        return;
    }
    if (map_n > 32) {
        ctap2_error(sink, FIDO_CTAP2_ERR_LIMIT_EXCEEDED);
        return;
    }

    char rp_id[FIDO_RP_ID_MAX] = {0};
    bool have_rp = false;
    uint8_t cdh[32]; bool have_cd = false;
    fido_desc_t allow[FIDO_MAX_CREDENTIALS];
    size_t allow_n = 0;
    bool have_allow = false;
    bool up = true, rk_unused = false, uv = false;
    bool has_pin_param = false;
    const uint8_t *pin_param = NULL;
    size_t pin_param_len = 0;
    bool has_pin_proto = false;
    uint64_t pin_proto = 1;
    uint8_t err = FIDO_CTAP2_OK;

    for (size_t i = 0; i < map_n && err == FIDO_CTAP2_OK; i++) {
        cbor_item_t k;
        if (!cbor_read_item(&r, &k)) { err = FIDO_CTAP2_ERR_INVALID_CBOR; break; }
        if (k.type != CBOR_TYPE_UINT) {
            if (!skip_map_entry(&r, &k)) err = FIDO_CTAP2_ERR_INVALID_CBOR;
            continue;
        }
        switch (k.u) {
        case 1: {
            const uint8_t *txt = NULL; size_t tlen = 0;
            if (!cbor_read_text(&r, &txt, &tlen))
                err = FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            else if (tlen >= 4 && memcmp(txt, "u2f:", 4) == 0)
                err = FIDO_CTAP1_ERR_INVALID_PARAMETER;
            else if (!text_copy(txt, tlen, rp_id, sizeof(rp_id), false))
                err = FIDO_CTAP1_ERR_INVALID_PARAMETER;
            else have_rp = true;
            break;
        }
        case 2: {
            const uint8_t *b = NULL; size_t blen = 0;
            if (!cbor_read_bytes(&r, &b, &blen))
                err = FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            else if (blen != 32)
                err = FIDO_CTAP1_ERR_INVALID_LENGTH;
            else {
                memcpy(cdh, b, 32);
                have_cd = true;
            }
            break;
        }
        case 3:
            err = parse_descriptor_list(&r, allow, &allow_n);
            if (err == FIDO_CTAP2_OK) have_allow = true;
            break;
        case 4:
            if (!cbor_skip(&r)) err = FIDO_CTAP2_ERR_INVALID_CBOR;
            break;
        case 5:
            err = parse_options(&r, &rk_unused, &up, &uv);
            break;
        case 6: {
            const uint8_t *b = NULL; size_t blen = 0;
            if (!cbor_read_bytes(&r, &b, &blen))
                err = FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            else {
                pin_param = b;
                pin_param_len = blen;
                has_pin_param = true;
            }
            break;
        }
        case 7:
            if (!cbor_read_uint(&r, &pin_proto))
                err = FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            else
                has_pin_proto = true;
            break;
        default:
            if (!cbor_skip(&r)) err = FIDO_CTAP2_ERR_INVALID_CBOR;
            break;
        }
    }
    if (err == FIDO_CTAP2_OK && !cbor_reader_at_end(&r))
        err = FIDO_CTAP2_ERR_INVALID_CBOR;
    if (err == FIDO_CTAP2_OK && (!have_rp || !have_cd))
        err = FIDO_CTAP2_ERR_MISSING_PARAMETER;
    if (err != FIDO_CTAP2_OK) {
        ctap2_error(sink, err);
        crypto_wipe(cdh, sizeof(cdh));
        return;
    }
    if (!up && !have_allow) {
        /* CTAP2.1 silent authentication (up=false) is only a preflight for
         * an explicit allowList; resident discovery without user presence
         * would otherwise emit a signed assertion with no UP and no PIN. */
        ctap2_error(sink, FIDO_CTAP2_ERR_INVALID_OPTION);
        crypto_wipe(cdh, sizeof(cdh));
        return;
    }

    uint8_t rp_hash[32];
    if (!fido_sha256((const uint8_t *)rp_id, strlen(rp_id), rp_hash)) {
        ctap2_error(sink, FIDO_CTAP2_ERR_PROCESSING);
        crypto_wipe(cdh, sizeof(cdh));
        return;
    }
    bool uv_done = false;
    if (has_pin_param) {
        if (pin_param_len == 0) {
            err = fido_pin_is_set() ? FIDO_CTAP2_ERR_PIN_INVALID
                                    : FIDO_CTAP2_ERR_PIN_NOT_SET;
        } else if (!has_pin_proto) {
            err = FIDO_CTAP2_ERR_MISSING_PARAMETER;
        } else if (pin_proto > 0xFF ||
                   !fido_pin_protocol_supported((uint8_t)pin_proto)) {
            err = FIDO_CTAP1_ERR_INVALID_PARAMETER;
        } else if (!fido_pin_is_set()) {
            err = FIDO_CTAP2_ERR_PIN_NOT_SET;
        } else {
            err = fido_pin_verify_param((uint8_t)pin_proto,
                                        pin_param, pin_param_len,
                                        cdh, 32, FIDO_PIN_PERM_GA,
                                        false, rp_hash, true);
            if (err == FIDO_CTAP2_OK) uv_done = true;
        }
    } else if (uv) {
        err = FIDO_CTAP2_ERR_INVALID_OPTION;
    }
    if (err != FIDO_CTAP2_OK) {
        ctap2_error(sink, err);
        crypto_wipe(cdh, sizeof(cdh));
        crypto_wipe(rp_hash, sizeof(rp_hash));
        return;
    }

    uint8_t order[FIDO_MAX_CREDENTIALS];
    uint8_t count = 0;
    if (have_allow) {
        for (size_t i = 0; i < allow_n; i++) {
            fido_credential_t *c = fido_store_find_by_id_rp(allow[i].id,
                                                            allow[i].len,
                                                            rp_hash);
            if (!c) continue;
            int idx = fido_store_index_of(c);
            if (idx < 0) continue;
            bool dup = false;
            for (uint8_t j = 0; j < count; j++)
                if (order[j] == (uint8_t)idx) dup = true;
            if (!dup && count < FIDO_MAX_CREDENTIALS)
                order[count++] = (uint8_t)idx;
        }
    } else {
        for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS; i++) {
            fido_credential_t *c = fido_store_get(i);
            if (!c || !c->used || !c->resident) continue;
            if (!fido_bytes_equal(c->rp_id_hash, rp_hash, 32)) continue;
            if (count < FIDO_MAX_CREDENTIALS) order[count++] = (uint8_t)i;
        }
        if (count > 1)
            qsort(order, count, 1, compare_cred_order);
    }
    if (count == 0) {
        ctap2_error(sink, FIDO_CTAP2_ERR_NO_CREDENTIALS);
        crypto_wipe(cdh, sizeof(cdh));
        crypto_wipe(rp_hash, sizeof(rp_hash));
        return;
    }

    ga_next_clear();
    cm_clear();
    if (!up) {
        size_t cbor_len = 0;
        uint8_t st = build_assertion_body(order[0], rp_hash, cdh, false,
                                          uv_done, false, false, 0,
                                          &cbor_len);
        if (st == FIDO_CTAP2_OK) ctap2_send_body(sink, FIDO_CTAP2_OK, cbor_len);
        else ctap2_error(sink, st);
        crypto_wipe(cdh, sizeof(cdh));
        crypto_wipe(rp_hash, sizeof(rp_hash));
        return;
    }

    pending_begin(true, FIDO_OP_GET_ASSERTION, sink);
    memcpy(s_pending.client_data_hash, cdh, 32);
    memcpy(s_pending.rp_hash, rp_hash, 32);
    snprintf(s_pending.rp_id, sizeof(s_pending.rp_id), "%s", rp_id);
    memcpy(s_pending.ga_order, order, count);
    s_pending.ga_count = count;
    s_pending.ga_pos = 0;
    s_pending.ga_allow_list = have_allow;
    s_pending.uv = uv_done;
    s_pending.ga_picker = (!have_allow && count > 1 && fido_pin_is_set());
    s_pending.ga_user_selected = false;
    fido_credential_t *sel = fido_store_get(order[0]);
    const char *account = "Passkey";
    if (sel) {
        if (sel->user_name[0]) account = sel->user_name;
        else if (sel->user_display[0]) account = sel->user_display;
        else if (sel->resident) account = "Passkey";
        else account = "Existing credential";
    }
    crypto_wipe(cdh, sizeof(cdh));
    crypto_wipe(rp_hash, sizeof(rp_hash));
    if (s_pending.ga_picker)
        prompt_show("Select account", s_pending.rp_id, "");
    else
        prompt_show("Sign in", s_pending.rp_id, account);
}

static void handle_get_next_assertion(const fido_sink_t *sink,
                                      size_t body_len)
{
    if (!s_unlocked) {
        ctap2_error(sink, FIDO_CTAP2_ERR_OPERATION_DENIED);
        return;
    }
    if (body_len != 0) {
        ctap2_error(sink, FIDO_CTAP1_ERR_INVALID_PARAMETER);
        return;
    }
    if (!s_ga_next.valid || s_ga_next.next >= s_ga_next.count) {
        ga_next_clear();
        ctap2_error(sink, FIDO_CTAP2_ERR_NOT_ALLOWED);
        return;
    }
    if (s_ga_next.origin != sink->origin ||
        s_ga_next.channel != sink->channel) {
        ctap2_error(sink, FIDO_CTAP2_ERR_NOT_ALLOWED);
        return;
    }
    uint32_t now = now_ms();
    if ((uint32_t)(now - s_ga_next.last_ms) > 30000u) {
        ga_next_clear();
        ctap2_error(sink, FIDO_CTAP2_ERR_NOT_ALLOWED);
        return;
    }
    int idx = (int)s_ga_next.order[s_ga_next.next];
    size_t cbor_len = 0;
    uint8_t st = build_assertion_body(idx, s_ga_next.rp_hash,
                                      s_ga_next.client_data_hash, true,
                                      s_ga_next.uv, false, false, 0,
                                      &cbor_len);
    if (st != FIDO_CTAP2_OK) {
        ctap2_error(sink, st);
        return;
    }
    s_ga_next.last_ms = now;
    s_ga_next.next++;
    bool done = (s_ga_next.next >= s_ga_next.count);
    ctap2_send_body(sink, FIDO_CTAP2_OK, cbor_len);
    if (done) ga_next_clear();
}

static void handle_reset(const fido_sink_t *sink, size_t body_len)
{
    if (!s_unlocked) {
        ctap2_error(sink, FIDO_CTAP2_ERR_OPERATION_DENIED);
        return;
    }
    if (body_len != 0) {
        ctap2_error(sink, FIDO_CTAP1_ERR_INVALID_PARAMETER);
        return;
    }
    char account[64];
    snprintf(account, sizeof(account),
             "Erases %u credentials and FIDO PIN",
             (unsigned)fido_store_count());
    ga_next_clear();
    cm_clear();
    pending_begin(true, FIDO_OP_RESET, sink);
    prompt_show("Reset security key", "All FIDO credentials", account);
}

/* ---- clientPIN (0x06) ---- */

static void handle_client_pin(const fido_sink_t *sink,
                              const uint8_t *body, size_t body_len)
{
    if (!s_unlocked) {
        ctap2_error(sink, FIDO_CTAP2_ERR_OPERATION_DENIED);
        return;
    }
    size_t out_len = 0;
    uint8_t status = fido_pin_handle_clientpin(body, body_len,
                                               s_tx + 1,
                                               FIDO_MAX_RESPONSE - 1,
                                               &out_len);
    if (status == FIDO_CTAP2_OK)
        ctap2_send_body(sink, FIDO_CTAP2_OK, out_len);
    else
        ctap2_error(sink, status);
    notify_ui_refresh();
}

/* ---- credential management (0x0A) ---- */

typedef struct {
    bool have_sub;
    uint64_t sub;
    bool have_params;
    const uint8_t *params_raw;
    size_t params_len;
    bool have_proto;
    uint64_t proto;
    bool have_auth;
    const uint8_t *auth;
    size_t auth_len;
} cm_req_t;

static uint8_t read_raw_cbor(cbor_reader_t *r, cbor_type_t want,
                             const uint8_t **raw, size_t *raw_len)
{
    size_t start = r->pos;
    cbor_item_t item;
    if (!cbor_read_item(r, &item)) return FIDO_CTAP2_ERR_INVALID_CBOR;
    if (item.type != want) {
        if (!cbor_skip_item(r, &item)) return FIDO_CTAP2_ERR_INVALID_CBOR;
        return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    }
    if (!cbor_skip_item(r, &item)) return FIDO_CTAP2_ERR_INVALID_CBOR;
    *raw = r->buf + start;
    *raw_len = r->pos - start;
    return FIDO_CTAP2_OK;
}

static uint8_t parse_cm_request(const uint8_t *body, size_t body_len,
                                cm_req_t *req)
{
    memset(req, 0, sizeof(*req));
    if (!cbor_validate(body, body_len)) return FIDO_CTAP2_ERR_INVALID_CBOR;
    cbor_reader_t r;
    cbor_reader_init(&r, body, body_len);
    size_t map_n = 0;
    if (!cbor_read_map(&r, &map_n))
        return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    if (map_n > 16) return FIDO_CTAP2_ERR_LIMIT_EXCEEDED;
    uint8_t err = FIDO_CTAP2_OK;
    for (size_t i = 0; i < map_n && err == FIDO_CTAP2_OK; i++) {
        cbor_item_t k;
        if (!cbor_read_item(&r, &k)) {
            err = FIDO_CTAP2_ERR_INVALID_CBOR;
            break;
        }
        if (k.type != CBOR_TYPE_UINT) {
            if (!cbor_skip_item(&r, &k)) err = FIDO_CTAP2_ERR_INVALID_CBOR;
            continue;
        }
        switch (k.u) {
        case 1:
            if (!cbor_read_uint(&r, &req->sub))
                err = FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            else
                req->have_sub = true;
            break;
        case 2:
            err = read_raw_cbor(&r, CBOR_TYPE_MAP,
                                &req->params_raw, &req->params_len);
            if (err == FIDO_CTAP2_OK) req->have_params = true;
            break;
        case 3:
            if (!cbor_read_uint(&r, &req->proto))
                err = FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            else
                req->have_proto = true;
            break;
        case 4: {
            const uint8_t *b = NULL; size_t blen = 0;
            if (!cbor_read_bytes(&r, &b, &blen))
                err = FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            else {
                req->auth = b;
                req->auth_len = blen;
                req->have_auth = true;
            }
            break;
        }
        default:
            if (!cbor_skip(&r)) err = FIDO_CTAP2_ERR_INVALID_CBOR;
            break;
        }
    }
    if (err == FIDO_CTAP2_OK && !cbor_reader_at_end(&r))
        err = FIDO_CTAP2_ERR_INVALID_CBOR;
    return err;
}

static uint8_t cm_authenticate(const cm_req_t *req,
                               uint8_t sub, uint8_t perm,
                               bool require_no_rp, const uint8_t *rp_hash,
                               uint8_t *proto_out)
{
    if (!req->have_auth) return FIDO_CTAP2_ERR_PUAT_REQUIRED;
    uint64_t proto_val = req->have_proto ? req->proto : 1;
    if (proto_val > 0xFF ||
        !fido_pin_protocol_supported((uint8_t)proto_val))
        return FIDO_CTAP1_ERR_INVALID_PARAMETER;
    if (proto_out) *proto_out = (uint8_t)proto_val;
    size_t params_len = req->have_params ? req->params_len : 0;
    if (!req->have_params && sub == 0x04)
        return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    if (params_len + 1 > sizeof(s_msg))
        return FIDO_CTAP2_ERR_REQUEST_TOO_LARGE;
    s_msg[0] = sub;
    if (params_len) memcpy(s_msg + 1, req->params_raw, params_len);
    return fido_pin_verify_param((uint8_t)proto_val,
                                 req->auth, req->auth_len,
                                 s_msg, 1 + params_len,
                                 perm, require_no_rp, rp_hash,
                                 false);
}

static void write_rp_entity(cbor_writer_t *w, const fido_credential_t *c)
{
    size_t n = 1 + (c->rp_name[0] ? 1 : 0);
    cbor_write_map(w, n);
    cbor_write_text(w, "id");
    cbor_write_text(w, c->rp_id);
    if (c->rp_name[0]) {
        cbor_write_text(w, "name");
        cbor_write_text(w, c->rp_name);
    }
}

static void write_user_entity(cbor_writer_t *w, const fido_credential_t *c)
{
    size_t n = 1 + (c->user_name[0] ? 1 : 0) +
               (c->user_display[0] ? 1 : 0);
    cbor_write_map(w, n);
    cbor_write_text(w, "id");
    cbor_write_bytes(w, c->user_id, c->user_id_len);
    if (c->user_name[0]) {
        cbor_write_text(w, "name");
        cbor_write_text(w, c->user_name);
    }
    if (c->user_display[0]) {
        cbor_write_text(w, "displayName");
        cbor_write_text(w, c->user_display);
    }
}

static void write_credential_descriptor(cbor_writer_t *w,
                                        const fido_credential_t *c)
{
    cbor_write_map(w, 2);
    cbor_write_text(w, "id");
    cbor_write_bytes(w, c->cred_id, FIDO_CRED_ID_LEN);
    cbor_write_text(w, "type");
    cbor_write_text(w, "public-key");
}

static uint8_t parse_credential_descriptor(cbor_reader_t *r,
                                          uint8_t id[64], size_t *id_len)
{
    size_t map_n = 0;
    *id_len = 0;
    bool have_type = false, have_id = false, type_pubkey = false;
    if (!cbor_read_map(r, &map_n))
        return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    if (map_n > 8) return FIDO_CTAP2_ERR_LIMIT_EXCEEDED;
    for (size_t i = 0; i < map_n; i++) {
        cbor_item_t k;
        if (!cbor_read_item(r, &k)) return FIDO_CTAP2_ERR_INVALID_CBOR;
        if (k.type == CBOR_TYPE_TEXT && k.size == 4 &&
            memcmp(k.data, "type", 4) == 0) {
            const uint8_t *txt = NULL; size_t tlen = 0;
            if (!cbor_read_text(r, &txt, &tlen))
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            have_type = true;
            type_pubkey = (tlen == 10 && memcmp(txt, "public-key", 10) == 0);
        } else if (k.type == CBOR_TYPE_TEXT && k.size == 2 &&
                   memcmp(k.data, "id", 2) == 0) {
            const uint8_t *b = NULL; size_t blen = 0;
            if (!cbor_read_bytes(r, &b, &blen))
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            if (blen == 0 || blen > 64)
                return FIDO_CTAP1_ERR_INVALID_PARAMETER;
            memcpy(id, b, blen);
            *id_len = blen;
            have_id = true;
        } else if (!skip_map_entry(r, &k)) {
            return FIDO_CTAP2_ERR_INVALID_CBOR;
        }
    }
    if (!have_id || !have_type) return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    if (!type_pubkey) return FIDO_CTAP1_ERR_INVALID_PARAMETER;
    return FIDO_CTAP2_OK;
}

static bool store_delete_credential(uint32_t idx)
{
    fido_credential_t *c = fido_store_get(idx);
    if (!c || !c->used) return false;
    fido_credential_t backup = *c;
    crypto_wipe(c, sizeof(*c));
    if (!fido_store_save()) {
        *c = backup;
        crypto_wipe(&backup, sizeof(backup));
        storage_flag(false);
        return false;
    }
    crypto_wipe(&backup, sizeof(backup));
    storage_flag(true);
    ga_next_clear();
    cm_clear();
    notify_ui_refresh();
    return true;
}

static uint8_t cm_sub_metadata(const fido_sink_t *sink, const cm_req_t *req,
                               size_t *out_len)
{
    (void)sink;
    uint8_t st = cm_authenticate(req, 0x01, FIDO_PIN_PERM_CM,
                                 true, NULL, NULL);
    if (st != FIDO_CTAP2_OK) return st;
    uint32_t used = fido_store_count();
    uint32_t remain = used < FIDO_MAX_CREDENTIALS
        ? FIDO_MAX_CREDENTIALS - used : 0;
    cbor_writer_t w;
    cbor_writer_init(&w, s_tx + 1, FIDO_MAX_RESPONSE - 1);
    cbor_write_map(&w, 2);
    cbor_write_uint(&w, 1);
    cbor_write_uint(&w, fido_store_resident_count());
    cbor_write_uint(&w, 2);
    cbor_write_uint(&w, remain);
    if (!cbor_writer_ok(&w)) return FIDO_CTAP2_ERR_PROCESSING;
    *out_len = w.len;
    return FIDO_CTAP2_OK;
}

static uint8_t cm_sub_enum_rps_begin(const fido_sink_t *sink,
                                     const cm_req_t *req,
                                     size_t *out_len)
{
    uint8_t st = cm_authenticate(req, 0x02, FIDO_PIN_PERM_CM,
                                 true, NULL, NULL);
    if (st != FIDO_CTAP2_OK) return st;
    uint8_t list[FIDO_MAX_CREDENTIALS];
    uint8_t count = 0;
    for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS; i++) {
        fido_credential_t *c = fido_store_get(i);
        if (!c || !c->used || !c->resident) continue;
        bool seen = false;
        for (uint8_t j = 0; j < count; j++) {
            fido_credential_t *prev = fido_store_get(list[j]);
            if (prev && fido_bytes_equal(prev->rp_id_hash,
                                         c->rp_id_hash, 32)) {
                seen = true;
                break;
            }
        }
        if (!seen && count < FIDO_MAX_CREDENTIALS)
            list[count++] = (uint8_t)i;
    }
    if (count == 0) return FIDO_CTAP2_ERR_NO_CREDENTIALS;
    fido_credential_t *c = fido_store_get(list[0]);
    cbor_writer_t w;
    cbor_writer_init(&w, s_tx + 1, FIDO_MAX_RESPONSE - 1);
    cbor_write_map(&w, 3);
    cbor_write_uint(&w, 3); write_rp_entity(&w, c);
    cbor_write_uint(&w, 4); cbor_write_bytes(&w, c->rp_id_hash, 32);
    cbor_write_uint(&w, 5); cbor_write_uint(&w, count);
    if (!cbor_writer_ok(&w)) return FIDO_CTAP2_ERR_PROCESSING;
    cm_clear();
    s_cm.valid = true;
    s_cm.last_ms = now_ms();
    s_cm.token_gen = fido_pin_token_generation();
    s_cm.origin = sink->origin;
    s_cm.channel = sink->channel;
    s_cm.mode = 1;
    memcpy(s_cm.list, list, count);
    s_cm.count = count;
    s_cm.pos = 1;
    *out_len = w.len;
    return FIDO_CTAP2_OK;
}

static uint8_t cm_sub_enum_rps_next(const fido_sink_t *sink,
                                    size_t *out_len)
{
    if (!cm_state_owned_by(sink, 1))
        return FIDO_CTAP2_ERR_NOT_ALLOWED;
    if (!cm_state_valid(sink, 1) || s_cm.pos >= s_cm.count) {
        cm_clear();
        return FIDO_CTAP2_ERR_NOT_ALLOWED;
    }
    fido_credential_t *c = fido_store_get(s_cm.list[s_cm.pos]);
    if (!c || !c->used) {
        cm_clear();
        return FIDO_CTAP2_ERR_NO_CREDENTIALS;
    }
    cbor_writer_t w;
    cbor_writer_init(&w, s_tx + 1, FIDO_MAX_RESPONSE - 1);
    cbor_write_map(&w, 2);
    cbor_write_uint(&w, 3); write_rp_entity(&w, c);
    cbor_write_uint(&w, 4); cbor_write_bytes(&w, c->rp_id_hash, 32);
    if (!cbor_writer_ok(&w)) return FIDO_CTAP2_ERR_PROCESSING;
    s_cm.pos++;
    s_cm.last_ms = now_ms();
    bool done = s_cm.pos >= s_cm.count;
    *out_len = w.len;
    if (done) cm_clear();
    return FIDO_CTAP2_OK;
}

static uint8_t write_cm_credential_entry(cbor_writer_t *w,
                                         const fido_credential_t *c,
                                         bool include_total,
                                         uint8_t total)
{
    cbor_write_map(w, include_total ? 4 : 3);
    cbor_write_uint(w, 6); write_user_entity(w, c);
    cbor_write_uint(w, 7); write_credential_descriptor(w, c);
    cbor_write_uint(w, 8); write_cose_es256(w, c->pub_x, c->pub_y);
    if (include_total) {
        cbor_write_uint(w, 9);
        cbor_write_uint(w, total);
    }
    return cbor_writer_ok(w) ? FIDO_CTAP2_OK : FIDO_CTAP2_ERR_PROCESSING;
}

static uint8_t cm_sub_enum_creds_begin(const fido_sink_t *sink,
                                       const cm_req_t *req,
                                       size_t *out_len)
{
    if (!req->have_params) return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    cbor_reader_t pr;
    cbor_reader_init(&pr, req->params_raw, req->params_len);
    size_t map_n = 0;
    if (!cbor_read_map(&pr, &map_n))
        return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    if (map_n > 8) return FIDO_CTAP2_ERR_LIMIT_EXCEEDED;
    uint8_t rp_hash[32];
    bool have_hash = false;
    uint8_t err = FIDO_CTAP2_OK;
    for (size_t i = 0; i < map_n && err == FIDO_CTAP2_OK; i++) {
        cbor_item_t k;
        if (!cbor_read_item(&pr, &k)) { err = FIDO_CTAP2_ERR_INVALID_CBOR; break; }
        if (k.type == CBOR_TYPE_UINT && k.u == 1) {
            const uint8_t *b = NULL; size_t blen = 0;
            if (!cbor_read_bytes(&pr, &b, &blen))
                err = FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            else if (blen != 32)
                err = FIDO_CTAP1_ERR_INVALID_PARAMETER;
            else {
                memcpy(rp_hash, b, 32);
                have_hash = true;
            }
        } else if (!skip_map_entry(&pr, &k)) {
            err = FIDO_CTAP2_ERR_INVALID_CBOR;
        }
    }
    if (err == FIDO_CTAP2_OK && !cbor_reader_at_end(&pr))
        err = FIDO_CTAP2_ERR_INVALID_CBOR;
    if (err != FIDO_CTAP2_OK) return err;
    if (!have_hash) return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    err = cm_authenticate(req, 0x04, FIDO_PIN_PERM_CM,
                          false, rp_hash, NULL);
    if (err != FIDO_CTAP2_OK) return err;
    uint8_t list[FIDO_MAX_CREDENTIALS];
    uint8_t count = 0;
    for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS; i++) {
        fido_credential_t *c = fido_store_get(i);
        if (!c || !c->used || !c->resident) continue;
        if (!fido_bytes_equal(c->rp_id_hash, rp_hash, 32)) continue;
        if (count < FIDO_MAX_CREDENTIALS) list[count++] = (uint8_t)i;
    }
    if (count == 0) return FIDO_CTAP2_ERR_NO_CREDENTIALS;
    fido_credential_t *first = fido_store_get(list[0]);
    cbor_writer_t w;
    cbor_writer_init(&w, s_tx + 1, FIDO_MAX_RESPONSE - 1);
    uint8_t st = write_cm_credential_entry(&w, first, true, count);
    if (st != FIDO_CTAP2_OK) return st;
    cm_clear();
    s_cm.valid = true;
    s_cm.last_ms = now_ms();
    s_cm.token_gen = fido_pin_token_generation();
    s_cm.origin = sink->origin;
    s_cm.channel = sink->channel;
    s_cm.mode = 2;
    memcpy(s_cm.list, list, count);
    s_cm.count = count;
    s_cm.pos = 1;
    *out_len = w.len;
    return FIDO_CTAP2_OK;
}

static uint8_t cm_sub_enum_creds_next(const fido_sink_t *sink,
                                      size_t *out_len)
{
    if (!cm_state_owned_by(sink, 2))
        return FIDO_CTAP2_ERR_NOT_ALLOWED;
    if (!cm_state_valid(sink, 2) || s_cm.pos >= s_cm.count) {
        cm_clear();
        return FIDO_CTAP2_ERR_NOT_ALLOWED;
    }
    fido_credential_t *c = fido_store_get(s_cm.list[s_cm.pos]);
    if (!c || !c->used) {
        cm_clear();
        return FIDO_CTAP2_ERR_NO_CREDENTIALS;
    }
    cbor_writer_t w;
    cbor_writer_init(&w, s_tx + 1, FIDO_MAX_RESPONSE - 1);
    uint8_t st = write_cm_credential_entry(&w, c, false, 0);
    if (st != FIDO_CTAP2_OK) return st;
    s_cm.pos++;
    s_cm.last_ms = now_ms();
    bool done = s_cm.pos >= s_cm.count;
    *out_len = w.len;
    if (done) cm_clear();
    return FIDO_CTAP2_OK;
}

static uint8_t cm_sub_delete_credential(const cm_req_t *req)
{
    if (!req->have_params) return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    cbor_reader_t pr;
    cbor_reader_init(&pr, req->params_raw, req->params_len);
    size_t map_n = 0;
    if (!cbor_read_map(&pr, &map_n))
        return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    if (map_n > 8) return FIDO_CTAP2_ERR_LIMIT_EXCEEDED;
    uint8_t id[64];
    size_t id_len = 0;
    bool have_cred = false;
    uint8_t err = FIDO_CTAP2_OK;
    for (size_t i = 0; i < map_n && err == FIDO_CTAP2_OK; i++) {
        cbor_item_t k;
        if (!cbor_read_item(&pr, &k)) { err = FIDO_CTAP2_ERR_INVALID_CBOR; break; }
        if (k.type == CBOR_TYPE_UINT && k.u == 2) {
            err = parse_credential_descriptor(&pr, id, &id_len);
            if (err == FIDO_CTAP2_OK) have_cred = true;
        } else if (!skip_map_entry(&pr, &k)) {
            err = FIDO_CTAP2_ERR_INVALID_CBOR;
        }
    }
    if (err == FIDO_CTAP2_OK && !cbor_reader_at_end(&pr))
        err = FIDO_CTAP2_ERR_INVALID_CBOR;
    if (err != FIDO_CTAP2_OK) return err;
    if (!have_cred) return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    uint8_t proto = 1;
    err = cm_authenticate(req, 0x06, FIDO_PIN_PERM_CM,
                          false, NULL, &proto);
    if (err != FIDO_CTAP2_OK) return err;
    fido_credential_t *c = fido_store_find_by_id(id, id_len);
    if (!c || !c->used || !c->resident)
        return FIDO_CTAP2_ERR_NO_CREDENTIALS;
    err = fido_pin_check_token_rp(proto, c->rp_id_hash);
    if (err != FIDO_CTAP2_OK) return err;
    int idx = fido_store_index_of(c);
    if (idx < 0) return FIDO_CTAP2_ERR_NO_CREDENTIALS;
    if (!store_delete_credential((uint32_t)idx))
        return FIDO_CTAP2_ERR_PROCESSING;
    return FIDO_CTAP2_OK;
}

static uint8_t cm_sub_update_user(const cm_req_t *req)
{
    if (!req->have_params) return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    cbor_reader_t pr;
    cbor_reader_init(&pr, req->params_raw, req->params_len);
    size_t map_n = 0;
    if (!cbor_read_map(&pr, &map_n))
        return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    if (map_n > 8) return FIDO_CTAP2_ERR_LIMIT_EXCEEDED;
    uint8_t id[64];
    size_t id_len = 0;
    uint8_t new_uid[FIDO_USER_ID_MAX];
    uint8_t new_uid_len = 0;
    char new_name[FIDO_USER_NAME_MAX];
    char new_display[FIDO_USER_DISPLAY_MAX];
    bool have_cred = false, have_user = false;
    uint8_t err = FIDO_CTAP2_OK;
    for (size_t i = 0; i < map_n && err == FIDO_CTAP2_OK; i++) {
        cbor_item_t k;
        if (!cbor_read_item(&pr, &k)) { err = FIDO_CTAP2_ERR_INVALID_CBOR; break; }
        if (k.type == CBOR_TYPE_UINT && k.u == 2) {
            err = parse_credential_descriptor(&pr, id, &id_len);
            if (err == FIDO_CTAP2_OK) have_cred = true;
        } else if (k.type == CBOR_TYPE_UINT && k.u == 3) {
            bool have_uid = false;
            err = parse_user(&pr, new_uid, &new_uid_len, sizeof(new_uid),
                             new_name, sizeof(new_name),
                             new_display, sizeof(new_display), &have_uid);
            if (err == FIDO_CTAP2_OK) have_user = have_uid;
        } else if (!skip_map_entry(&pr, &k)) {
            err = FIDO_CTAP2_ERR_INVALID_CBOR;
        }
    }
    if (err == FIDO_CTAP2_OK && !cbor_reader_at_end(&pr))
        err = FIDO_CTAP2_ERR_INVALID_CBOR;
    if (err != FIDO_CTAP2_OK) return err;
    if (!have_cred || !have_user) return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    uint8_t proto = 1;
    err = cm_authenticate(req, 0x07, FIDO_PIN_PERM_CM,
                          false, NULL, &proto);
    if (err != FIDO_CTAP2_OK) return err;
    fido_credential_t *c = fido_store_find_by_id(id, id_len);
    if (!c || !c->used || !c->resident)
        return FIDO_CTAP2_ERR_NO_CREDENTIALS;
    err = fido_pin_check_token_rp(proto, c->rp_id_hash);
    if (err != FIDO_CTAP2_OK) return err;
    if (new_uid_len != c->user_id_len ||
        !fido_bytes_equal(new_uid, c->user_id, new_uid_len))
        return FIDO_CTAP1_ERR_INVALID_PARAMETER;
    char old_name[FIDO_USER_NAME_MAX];
    char old_display[FIDO_USER_DISPLAY_MAX];
    memcpy(old_name, c->user_name, sizeof(old_name));
    memcpy(old_display, c->user_display, sizeof(old_display));
    snprintf(c->user_name, sizeof(c->user_name), "%s", new_name);
    snprintf(c->user_display, sizeof(c->user_display), "%s", new_display);
    if (!fido_store_save()) {
        memcpy(c->user_name, old_name, sizeof(old_name));
        memcpy(c->user_display, old_display, sizeof(old_display));
        storage_flag(false);
        return FIDO_CTAP2_ERR_PROCESSING;
    }
    storage_flag(true);
    notify_ui_refresh();
    return FIDO_CTAP2_OK;
}

static void handle_credential_mgmt(const fido_sink_t *sink,
                                   const uint8_t *body, size_t body_len)
{
    if (!s_unlocked) {
        ctap2_error(sink, FIDO_CTAP2_ERR_OPERATION_DENIED);
        return;
    }
    cm_req_t req;
    uint8_t err = parse_cm_request(body, body_len, &req);
    if (err != FIDO_CTAP2_OK) {
        ctap2_error(sink, err);
        return;
    }
    if (!req.have_sub) {
        ctap2_error(sink, FIDO_CTAP2_ERR_MISSING_PARAMETER);
        return;
    }
    size_t out_len = 0;
    switch (req.sub) {
    case 0x01:
        err = cm_sub_metadata(sink, &req, &out_len);
        break;
    case 0x02:
        err = cm_sub_enum_rps_begin(sink, &req, &out_len);
        break;
    case 0x03:
        err = cm_sub_enum_rps_next(sink, &out_len);
        break;
    case 0x04:
        err = cm_sub_enum_creds_begin(sink, &req, &out_len);
        break;
    case 0x05:
        err = cm_sub_enum_creds_next(sink, &out_len);
        break;
    case 0x06:
        err = cm_sub_delete_credential(&req);
        break;
    case 0x07:
        err = cm_sub_update_user(&req);
        break;
    default:
        err = FIDO_CTAP2_ERR_INVALID_SUBCOMMAND;
        break;
    }
    if (err == FIDO_CTAP2_OK)
        ctap2_send_body(sink, FIDO_CTAP2_OK, out_len);
    else
        ctap2_error(sink, err);
}

/* ---- public core API ---- */

void fido_init(void)
{
    pending_wipe();
    ga_next_clear();
    cm_clear();
    fido_store_clear_ram();
    fido_pin_init();
    s_unlocked = false;
    s_storage_error = false;
    s_up_timeout_ms = FIDO_UP_TIMEOUT_DEFAULT_MS;
    s_show_ui = NULL;
    s_hide_ui = NULL;
    crypto_wipe(s_tx, sizeof(s_tx));
    crypto_wipe(s_msg, sizeof(s_msg));
}

void fido_set_up_timeout_ms(uint32_t ms)
{
    if (ms < 50) ms = 50;
    if (ms > 120000) ms = 120000;
    s_up_timeout_ms = ms;
}

uint32_t fido_up_timeout_ms(void)
{
    return s_up_timeout_ms;
}

void fido_set_ui_hooks(fido_ui_show_fn show, fido_ui_hide_fn hide,
                       fido_ui_refresh_fn refresh)
{
    s_show_ui = show;
    s_hide_ui = hide;
    s_refresh_ui = refresh;
}

void fido_on_transport_reset(const void *origin)
{
    if (!origin) return;
    if (s_ga_next.valid && s_ga_next.origin == origin) ga_next_clear();
    if (s_cm.valid && s_cm.origin == origin) cm_clear();
    if (s_pending.active && s_pending.sink.origin == origin) {
        prompt_hide();
        pending_wipe();
    }
}

static void cancel_pending_for_reset(void)
{
    if (!s_pending.active) return;
    fido_sink_t sink = s_pending.sink;
    prompt_hide();
    if (s_pending.is_ctap2)
        ctap2_error(&sink, FIDO_CTAP2_ERR_KEEPALIVE_CANCEL);
    else
        u2f_send(&sink, FIDO_SW_CONDITIONS_NOT_SATISFIED, 0);
    pending_wipe();
}

fido_store_load_result_t fido_load(void)
{
    cancel_pending_for_reset();
    pending_wipe();
    ga_next_clear();
    cm_clear();
    prompt_hide();
    crypto_wipe(s_tx, sizeof(s_tx));
    crypto_wipe(s_msg, sizeof(s_msg));
    fido_store_load_result_t res = fido_store_load();
    if (res == FIDO_STORE_LOAD_CORRUPT) {
        fido_pin_wipe_vault_state();
        fido_store_clear_ram();
        s_unlocked = false;
        s_storage_error = true;
        return res;
    }
    fido_pin_load_result_t pres = fido_pin_load();
    if (pres == FIDO_PIN_LOAD_CORRUPT) {
        fido_store_clear_ram();
        fido_pin_wipe_vault_state();
        s_unlocked = false;
        s_storage_error = true;
        return FIDO_STORE_LOAD_CORRUPT;
    }
    s_unlocked = true;
    s_storage_error = false;
    return res;
}

void fido_wipe(void)
{
    cancel_pending_for_reset();
    pending_wipe();
    ga_next_clear();
    cm_clear();
    prompt_hide();
    crypto_wipe(s_tx, sizeof(s_tx));
    crypto_wipe(s_msg, sizeof(s_msg));
    fido_store_clear_ram();
    fido_pin_wipe_vault_state();
    s_unlocked = false;
    s_storage_error = false;
}

bool fido_handle_ctap2(const uint8_t *data, size_t len,
                       const fido_sink_t *sink)
{
    if (!data || len == 0 || !sink || !sink->send) return false;
    if (s_pending.active) return false;
    uint8_t cmd = data[0];
    if (cmd != 0x08) ga_next_clear();
    if (cmd != 0x0A) cm_clear();
    const uint8_t *body = data + 1;
    size_t body_len = len - 1;
    switch (cmd) {
    case 0x01: handle_make_credential(sink, body, body_len); return true;
    case 0x02: handle_get_assertion(sink, body, body_len); return true;
    case 0x04: handle_get_info(sink, body_len); return true;
    case 0x06: handle_client_pin(sink, body, body_len); return true;
    case 0x07: handle_reset(sink, body_len); return true;
    case 0x08: handle_get_next_assertion(sink, body_len); return true;
    case 0x0A: handle_credential_mgmt(sink, body, body_len); return true;
    default:
        ctap2_error(sink, FIDO_CTAP1_ERR_INVALID_COMMAND);
        return true;
    }
}

/* Parse a U2F ISO 7816-4 short or extended APDU. Returns 0 on success or an
 * error status word. */
static uint16_t parse_apdu(const uint8_t *apdu, size_t len,
                           uint8_t *cla, uint8_t *ins, uint8_t *p1,
                           uint8_t *p2, const uint8_t **data,
                           size_t *data_len)
{
    *data = NULL;
    *data_len = 0;
    if (!apdu || len < 4) return FIDO_SW_WRONG_LENGTH;
    *cla = apdu[0];
    *ins = apdu[1];
    *p1 = apdu[2];
    *p2 = apdu[3];
    if (len == 4) return 0;          /* Case 1S */
    if (len == 5) return 0;          /* Case 2S: Le byte, no input data */
    if (apdu[4] == 0x00 && len >= 7) {
        /* Extended case 2E (7 bytes: 00 Le1 Le2) or case 3E/4E. */
        if (len == 7) return 0;
        size_t lc = ((size_t)apdu[5] << 8) | apdu[6];
        size_t pos = 7;
        if (lc > len - pos) return FIDO_SW_WRONG_LENGTH;
        *data = apdu + pos;
        *data_len = lc;
        pos += lc;
        size_t rem = len - pos;
        if (rem != 0 && rem != 2) return FIDO_SW_WRONG_LENGTH;
        return 0;
    }
    size_t lc = apdu[4];
    size_t pos = 5;
    if (lc > len - pos) return FIDO_SW_WRONG_LENGTH;
    *data = apdu + pos;
    *data_len = lc;
    pos += lc;
    size_t rem = len - pos;
    if (rem > 1) return FIDO_SW_WRONG_LENGTH;
    return 0;
}

static void format_u2f_app_display(const uint8_t app[32],
                                   char out[FIDO_RP_ID_MAX])
{
    snprintf(out, FIDO_RP_ID_MAX, "U2F app %02x%02x%02x%02x",
             app[0], app[1], app[2], app[3]);
}

bool fido_handle_u2f_apdu(const uint8_t *data, size_t len,
                          const fido_sink_t *sink)
{
    if (!data || len == 0 || !sink || !sink->send) return false;
    if (s_pending.active) return false;
    ga_next_clear();

    uint8_t cla = 0, ins = 0, p1 = 0, p2 = 0;
    const uint8_t *body = NULL;
    size_t body_len = 0;
    uint16_t sw = parse_apdu(data, len, &cla, &ins, &p1, &p2,
                             &body, &body_len);
    if (sw != 0) {
        u2f_send(sink, sw, 0);
        return true;
    }
    if (cla != 0x00) {
        u2f_send(sink, FIDO_SW_CLA_NOT_SUPPORTED, 0);
        return true;
    }
    if (ins == 0x03) { /* U2F_VERSION */
        if (p1 != 0 || p2 != 0 || body_len != 0) {
            u2f_send(sink, FIDO_SW_WRONG_DATA, 0);
            return true;
        }
        memcpy(s_tx, "U2F_V2", 6);
        u2f_send(sink, FIDO_SW_NO_ERROR, 6);
        return true;
    }
    if (ins == 0x01) { /* U2F_REGISTER */
        if (p1 != 0 || p2 != 0) {
            u2f_send(sink, FIDO_SW_WRONG_DATA, 0);
            return true;
        }
        if (body_len != 64) {
            u2f_send(sink, FIDO_SW_WRONG_LENGTH, 0);
            return true;
        }
        if (!s_unlocked) {
            u2f_send(sink, FIDO_SW_COMMAND_NOT_ALLOWED, 0);
            return true;
        }
        if (fido_store_count() >= FIDO_MAX_CREDENTIALS) {
            u2f_send(sink, FIDO_SW_WRONG_DATA, 0);
            return true;
        }
        ga_next_clear();
        pending_begin(false, FIDO_OP_U2F_REGISTER, sink);
        memcpy(s_pending.client_data_hash, body, 32);
        memcpy(s_pending.rp_hash, body + 32, 32);
        char disp[FIDO_RP_ID_MAX];
        format_u2f_app_display(s_pending.rp_hash, disp);
        prompt_show("Register U2F key", disp, "This device");
        return true;
    }
    if (ins == 0x02) { /* U2F_AUTHENTICATE */
        if (p2 != 0) {
            u2f_send(sink, FIDO_SW_WRONG_DATA, 0);
            return true;
        }
        if (p1 != 0x03 && p1 != 0x07 && p1 != 0x08) {
            u2f_send(sink, FIDO_SW_WRONG_DATA, 0);
            return true;
        }
        if (body_len < 65) {
            u2f_send(sink, FIDO_SW_WRONG_LENGTH, 0);
            return true;
        }
        uint8_t kh_len = body[64];
        if (body_len != 65u + kh_len) {
            u2f_send(sink, FIDO_SW_WRONG_LENGTH, 0);
            return true;
        }
        if (!s_unlocked) {
            u2f_send(sink, FIDO_SW_COMMAND_NOT_ALLOWED, 0);
            return true;
        }
        const uint8_t *challenge = body;
        const uint8_t *app_param = body + 32;
        const uint8_t *kh = body + 65;
        fido_credential_t *c = fido_store_find_by_id_rp(kh, kh_len,
                                                        app_param);
        if (!c) {
            u2f_send(sink, FIDO_SW_WRONG_DATA, 0);
            return true;
        }
        int idx = fido_store_index_of(c);
        if (idx < 0) {
            u2f_send(sink, FIDO_SW_WRONG_DATA, 0);
            return true;
        }
        if (p1 == 0x07) { /* check-only */
            u2f_send(sink, FIDO_SW_CONDITIONS_NOT_SATISFIED, 0);
            return true;
        }
        if (p1 == 0x08) { /* sign without user presence */
            size_t out_len = 0;
            uint16_t rsw = build_u2f_auth_response(idx, app_param, challenge,
                                                   false, &out_len);
            u2f_send(sink, rsw, rsw == FIDO_SW_NO_ERROR ? out_len : 0);
            return true;
        }
        ga_next_clear();
        pending_begin(false, FIDO_OP_U2F_AUTH, sink);
        s_pending.cred_index = idx;
        memcpy(s_pending.client_data_hash, challenge, 32);
        memcpy(s_pending.rp_hash, app_param, 32);
        char disp[FIDO_RP_ID_MAX];
        format_u2f_app_display(app_param, disp);
        prompt_show("Sign in (U2F)", disp, "U2F credential");
        return true;
    }
    u2f_send(sink, FIDO_SW_INS_NOT_SUPPORTED, 0);
    return true;
}

bool fido_handle_message(const uint8_t *data, size_t len,
                         const fido_sink_t *sink)
{
    if (!data || len == 0) return false;
    if (data[0] == 0x00)
        return fido_handle_u2f_apdu(data, len, sink);
    return fido_handle_ctap2(data, len, sink);
}

bool fido_request_pending(void)
{
    return s_pending.active;
}

bool fido_has_active_session(void)
{
    return s_pending.active || s_ga_next.valid || s_cm.valid;
}

bool fido_user_presence_pending(void)
{
    return s_pending.active;
}

uint32_t fido_prompt_generation(void)
{
    return s_prompt_gen;
}

bool fido_user_presence_approve_seq(uint32_t gen)
{
    if (gen == 0 || gen != s_prompt_gen) return false;
    return fido_user_presence_approve();
}

bool fido_user_presence_deny_seq(uint32_t gen)
{
    if (gen == 0 || gen != s_prompt_gen) return false;
    return fido_user_presence_deny();
}

bool fido_user_presence_approve(void)
{
    if (!s_pending.active) return false;
    if (s_pending.ga_picker)
        return fido_picker_select(0);
    pending_finish_approved();
    return true;
}

bool fido_user_presence_deny(void)
{
    if (!s_pending.active) return false;
    pending_finish_with_denied(false);
    return true;
}

bool fido_cancel_request(void)
{
    if (!s_pending.active) return false;
    fido_sink_t sink = s_pending.sink;
    bool is_ctap2 = s_pending.is_ctap2;
    prompt_hide();
    if (is_ctap2) {
        ctap2_error(&sink, FIDO_CTAP2_ERR_KEEPALIVE_CANCEL);
    } else {
        u2f_send(&sink, FIDO_SW_CONDITIONS_NOT_SATISFIED, 0);
    }
    pending_wipe();
    return true;
}

void fido_tick(uint32_t now)
{
    /* Expire idle multi-assertion / credential-management session state even
     * when no UP prompt is active so BLE ownership and stale enumeration do
     * not linger indefinitely. */
    if (s_ga_next.valid && (uint32_t)(now - s_ga_next.last_ms) > 30000u)
        ga_next_clear();
    if (s_cm.valid &&
        ((uint32_t)(now - s_cm.last_ms) > 30000u ||
         s_cm.token_gen != fido_pin_token_generation() ||
         !fido_pin_token_active()))
        cm_clear();
    if (!s_pending.active) return;
    uint32_t elapsed = now - s_pending.start_ms;
    if (elapsed >= s_pending.timeout_ms) {
        pending_finish_with_denied(true);
        return;
    }
    if ((uint32_t)(now - s_pending.last_keepalive_ms) >=
        FIDO_KEEPALIVE_INTERVAL_MS) {
        s_pending.last_keepalive_ms = now;
        if (s_pending.sink.keepalive)
            s_pending.sink.keepalive(s_pending.sink.ctx,
                                     FIDO_KEEPALIVE_UP_NEEDED);
    }
}

uint32_t fido_user_presence_elapsed_ms(void)
{
    if (!s_pending.active) return 0;
    return now_ms() - s_pending.start_ms;
}

bool fido_picker_pending(void)
{
    return s_pending.active && s_pending.op == FIDO_OP_GET_ASSERTION &&
           s_pending.ga_picker;
}

uint8_t fido_picker_count(void)
{
    return fido_picker_pending() ? s_pending.ga_count : 0;
}

bool fido_picker_label(uint8_t index, char *out, size_t cap)
{
    if (!out || cap == 0) return false;
    out[0] = '\0';
    if (!fido_picker_pending() || index >= s_pending.ga_count) return false;
    fido_credential_t *c = fido_store_get(s_pending.ga_order[index]);
    if (!c || !c->used) return false;
    if (c->user_name[0] && c->user_display[0] &&
        strcmp(c->user_name, c->user_display) != 0) {
        size_t need = strlen(c->user_name) + strlen(c->user_display) + 4;
        if (need <= cap) {
            snprintf(out, cap, "%s (%s)", c->user_name, c->user_display);
            return true;
        }
        /* Never cut a UTF-8 character while fitting a long pair. */
        snprintf(out, cap, "%s", c->user_name);
        if (out[0]) return true;
    }
    if (c->user_name[0]) {
        snprintf(out, cap, "%s", c->user_name);
    } else if (c->user_display[0]) {
        snprintf(out, cap, "%s", c->user_display);
    } else if (c->user_id_len > 0) {
        snprintf(out, cap, "User %02x%02x%02x%02x",
                 c->user_id[0],
                 c->user_id_len > 1 ? c->user_id[1] : 0,
                 c->user_id_len > 2 ? c->user_id[2] : 0,
                 c->user_id_len > 3 ? c->user_id[3] : 0);
    } else {
        snprintf(out, cap, "Passkey");
    }
    return true;
}

bool fido_picker_select_seq(uint32_t gen, uint8_t index)
{
    if (gen == 0 || gen != s_prompt_gen) return false;
    return fido_picker_select(index);
}

bool fido_picker_cancel_seq(uint32_t gen)
{
    if (gen == 0 || gen != s_prompt_gen) return false;
    return fido_picker_cancel();
}

bool fido_picker_select(uint8_t index)
{
    if (!fido_picker_pending() || index >= s_pending.ga_count) return false;
    s_pending.ga_pos = index;
    s_pending.ga_user_selected = true;
    pending_finish_approved();
    return true;
}

bool fido_picker_cancel(void)
{
    if (!fido_picker_pending()) return false;
    return fido_user_presence_deny();
}

fido_pin_result_t fido_set_pin_local(const char *pin)
{
    if (!s_unlocked) return FIDO_PIN_RESULT_LOCKED;
    if (s_pending.active) return FIDO_PIN_RESULT_LOCKED;
    return fido_pin_local_set(pin);
}

fido_pin_result_t fido_change_pin_local(const char *current,
                                        const char *new_pin)
{
    if (!s_unlocked) return FIDO_PIN_RESULT_LOCKED;
    if (s_pending.active) return FIDO_PIN_RESULT_LOCKED;
    return fido_pin_local_change(current, new_pin);
}

bool fido_delete_credential(uint32_t index)
{
    if (!s_unlocked || s_pending.active) return false;
    fido_credential_t *c = fido_store_get(index);
    if (!c || !c->used) return false;
    return store_delete_credential(index);
}

bool fido_reset_local(void)
{
    if (!s_unlocked || s_pending.active) return false;
    return reset_all_state() == FIDO_CTAP2_OK;
}

void fido_get_state(fido_state_t *st)
{
    if (!st) return;
    memset(st, 0, sizeof(*st));
    st->loaded = s_unlocked;
    st->pending = s_pending.active;
    st->storage_error = s_storage_error;
    st->cred_count = fido_store_count();
    st->resident_count = fido_store_resident_count();
    fido_store_get_write_stats(&st->cred_writes, &st->counter_writes);
    st->pin_set = fido_pin_is_set();
    st->pin_retries = fido_pin_retries_remaining();
    st->pin_blocked = fido_pin_blocked();
    st->pin_power_cycle = fido_pin_power_cycle_required();
    st->pin_storage_error = fido_pin_storage_fault();
}
