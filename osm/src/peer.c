/* Direct device-to-device nearby contact exchange core state machine.
 *
 * Wire payloads are fixed-size peer_wire_t messages exchanged over a dedicated
 * GATT characteristic (firmware NimBLE) or simulated by desktop test hooks.
 * The core runs on the app/LVGL task; firmware BLE callbacks queue events to
 * the app task before invoking peer_on_* callbacks. */
#include "peer.h"
#ifdef OSM_MCU_BUILD
#include "sdkconfig.h"
#endif
#include "app.h"
#include "data/contacts.h"
#include "screens/scr_nearby.h"
#include "screens/scr_contacts.h"
#include "screens/scr_assign_key.h"
#include "screens/scr_update.h"
#include "screens/ui_common.h"
#include "fw_update.h"
#include "hal/hal_log.h"
#include "hal/hal_rng.h"
#include "hal/hal_time.h"

#include <stdio.h>
#include <string.h>
#include <ctype.h>
#ifndef OSM_MCU_BUILD
#include <stdlib.h>
#endif

#define PEER_SCAN_DURATION_MS    30000u
#define PEER_CONNECT_TIMEOUT_MS  14000u
#define PEER_DISCOVER_TIMEOUT_MS 9000u
#define PEER_WRITE_TIMEOUT_MS    5000u
#define PEER_RESPONSE_TIMEOUT_MS 36000u
#define PEER_PROMPT_TIMEOUT_MS   30000u
#define PEER_RESULT_MS           10000u
#define PEER_READ_POLL_MS        250u

_Static_assert(sizeof(peer_wire_t) == PEER_WIRE_SIZE,
               "peer_wire_t must stay a fixed 104-byte wire frame");

#ifndef OSM_MCU_BUILD
static uint32_t peer_env_ms(const char *name, uint32_t fallback)
{
    const char *v = getenv(name);
    if (!v || !v[0]) return fallback;
    char *end = NULL;
    long ms = strtol(v, &end, 10);
    if (!end || *end || ms < 100 || ms > 600000) return fallback;
    return (uint32_t)ms;
}
#else
static uint32_t peer_env_ms(const char *name, uint32_t fallback)
{
    (void)name;
    return fallback;
}
#endif

typedef enum {
    COMMIT_OK = 0,
    COMMIT_ALREADY,
    COMMIT_FULL,
    COMMIT_STORAGE,
    COMMIT_BAD
} peer_commit_result_t;

static peer_state_t s_state = PEER_STATE_IDLE;
static bool s_scanning;
static char s_error[64];
static char s_result_name[MAX_NAME_LEN];
static uint32_t s_generation;
static uint32_t s_scan_deadline;
static uint32_t s_state_deadline;
static uint32_t s_next_read_ms;

static peer_candidate_t s_candidates[PEER_MAX_CANDIDATES];
static uint32_t s_candidate_count;
static uint32_t s_selected_index;

static peer_wire_t s_request;
static bool s_request_valid;

static char s_result_id[PEER_WIRE_ID_FIELD];
static char s_result_code[8];
static bool s_result_matched_existing;
static bool s_result_matched_added;
static bool s_result_cleanup_failed;

static peer_prompt_state_t s_prompt_state = PEER_PROMPT_NONE;
static uint8_t s_prompt_status;
static char s_prompt_name[PEER_WIRE_NAME_FIELD];
static char s_prompt_id[PEER_WIRE_ID_FIELD];
static char s_prompt_result[MAX_NAME_LEN];
static char s_prompt_code[8];
static bool s_prompt_name_conflict;
static bool s_prompt_cleanup_failed;
static uint8_t s_prompt_key[CRYPTO_PUBKEY_BYTES];
static uint8_t s_prompt_nonce[8];
static uint32_t s_prompt_deadline;
static uint32_t s_prompt_sequence;

static void peer_bump_generation(void)
{
    s_generation++;
}

static bool peer_id_valid(const char *id)
{
    if (!id) return false;
    size_t len = strlen(id);
    if (len == 0 || len >= PEER_WIRE_ID_FIELD) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        if (c < 0x21 || c > 0x7E || c == '"' || c == '\\') return false;
    }
    return true;
}

static bool peer_pubkey_valid(const uint8_t key[CRYPTO_PUBKEY_BYTES])
{
    return crypto_pubkey_valid(key);
}

static bool peer_is_own_identity(const char *id,
                                 const uint8_t key[CRYPTO_PUBKEY_BYTES])
{
    if (id && g_app.device_id[0] && strcmp(id, g_app.device_id) == 0)
        return true;
    if (key && g_app.identity.valid &&
        memcmp(key, g_app.identity.pubkey, CRYPTO_PUBKEY_BYTES) == 0)
        return true;
    return false;
}

static bool peer_parse_wire(const peer_wire_t *w, peer_wire_type_t expect_type,
                            char *out_name, size_t name_cap,
                            char *out_id, size_t id_cap,
                            bool reject_self)
{
    if (!w) return false;
    if (w->magic[0] != PEER_WIRE_MAGIC0 || w->magic[1] != PEER_WIRE_MAGIC1)
        return false;
    if (w->version != PEER_WIRE_VERSION || w->type != (uint8_t)expect_type)
        return false;
    if (w->reserved != 0) return false;
    if (w->name_len == 0 || w->name_len >= PEER_WIRE_NAME_FIELD) return false;
    if (w->id_len == 0 || w->id_len >= PEER_WIRE_ID_FIELD) return false;
    if (memchr(w->name, '\0', w->name_len)) return false;
    if (memchr(w->device_id, '\0', w->id_len)) return false;
    /* Fixed-size fields are zero-padded; reject nonzero trailing bytes. */
    for (uint32_t i = w->name_len; i < PEER_WIRE_NAME_FIELD; i++)
        if (w->name[i] != '\0') return false;
    for (uint32_t i = w->id_len; i < PEER_WIRE_ID_FIELD; i++)
        if (w->device_id[i] != '\0') return false;
    if (!peer_pubkey_valid(w->pubkey)) return false;

    char name[PEER_WIRE_NAME_FIELD];
    char id[PEER_WIRE_ID_FIELD];
    memcpy(name, w->name, w->name_len);
    name[w->name_len] = '\0';
    memcpy(id, w->device_id, w->id_len);
    id[w->id_len] = '\0';
    if (!contact_valid_name(name) || !peer_id_valid(id)) return false;
    if (reject_self && peer_is_own_identity(id, w->pubkey)) return false;
    if (out_name && name_cap) snprintf(out_name, name_cap, "%s", name);
    if (out_id && id_cap) snprintf(out_id, id_cap, "%s", id);
    return true;
}

static bool peer_fill_wire(peer_wire_t *w, uint8_t type, uint8_t status,
                           const uint8_t nonce[8],
                           const uint8_t pubkey[CRYPTO_PUBKEY_BYTES],
                           const char *name, const char *device_id)
{
    if (!w || !pubkey || !name || !device_id) return false;
    size_t nlen = strlen(name);
    size_t ilen = strlen(device_id);
    if (nlen == 0 || nlen >= PEER_WIRE_NAME_FIELD) return false;
    if (ilen == 0 || ilen >= PEER_WIRE_ID_FIELD) return false;
    memset(w, 0, sizeof(*w));
    w->magic[0] = PEER_WIRE_MAGIC0;
    w->magic[1] = PEER_WIRE_MAGIC1;
    w->version = PEER_WIRE_VERSION;
    w->type = type;
    w->status = status;
    w->name_len = (uint8_t)nlen;
    w->id_len = (uint8_t)ilen;
    if (nonce) memcpy(w->nonce, nonce, 8);
    memcpy(w->pubkey, pubkey, CRYPTO_PUBKEY_BYTES);
    memcpy(w->name, name, nlen);
    memcpy(w->device_id, device_id, ilen);
    return true;
}

static bool peer_build_own_wire(peer_wire_t *w, uint8_t type, uint8_t status,
                                const uint8_t nonce[8])
{
    if (!g_app.identity.valid) return false;
    if (!contact_valid_name(g_app.device_name)) return false;
    if (!peer_id_valid(g_app.device_id)) return false;
    return peer_fill_wire(w, type, status, nonce, g_app.identity.pubkey,
                          g_app.device_name, g_app.device_id);
}

void peer_fill_response_wire(peer_wire_t *resp, uint8_t status,
                             const uint8_t nonce[8])
{
    if (!resp) return;
    memset(resp, 0, sizeof(*resp));
    resp->magic[0] = PEER_WIRE_MAGIC0;
    resp->magic[1] = PEER_WIRE_MAGIC1;
    resp->version = PEER_WIRE_VERSION;
    resp->type = PEER_TYPE_RESPONSE;
    resp->status = status;
    if (nonce) memcpy(resp->nonce, nonce, 8);
}

/* Six-digit code derived from both public keys (order-independent); shown on
 * both screens after the exchange so users can compare them out of band. */
static void peer_make_safety_code(const uint8_t a[CRYPTO_PUBKEY_BYTES],
                                  const uint8_t b[CRYPTO_PUBKEY_BYTES],
                                  char out[8])
{
    if (!out) return;
    out[0] = '\0';
    if (!a || !b) return;
    uint8_t both[CRYPTO_PUBKEY_BYTES * 2];
    if (memcmp(a, b, CRYPTO_PUBKEY_BYTES) <= 0) {
        memcpy(both, a, CRYPTO_PUBKEY_BYTES);
        memcpy(both + CRYPTO_PUBKEY_BYTES, b, CRYPTO_PUBKEY_BYTES);
    } else {
        memcpy(both, b, CRYPTO_PUBKEY_BYTES);
        memcpy(both + CRYPTO_PUBKEY_BYTES, a, CRYPTO_PUBKEY_BYTES);
    }
    crypto_sha512_ctx_t ctx;
    uint8_t digest[64];
    crypto_sha512_init(&ctx);
    crypto_sha512_update(&ctx, both, sizeof(both));
    crypto_sha512_final(&ctx, digest);
    uint32_t v = ((uint32_t)digest[0] << 24) |
                 ((uint32_t)digest[1] << 16) |
                 ((uint32_t)digest[2] << 8) | digest[3];
    v %= 1000000u;
    snprintf(out, 8, "%03u %03u", (unsigned)(v / 1000u),
             (unsigned)(v % 1000u));
    crypto_wipe(digest, sizeof(digest));
    memset(both, 0, sizeof(both));
}

static contact_t *peer_find_contact_by_key(const uint8_t key[CRYPTO_PUBKEY_BYTES])
{
    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        uint8_t existing[CRYPTO_PUBKEY_BYTES];
        if (crypto_b64_to_pubkey(g_app.contacts[i].public_key, existing) &&
            memcmp(existing, key, CRYPTO_PUBKEY_BYTES) == 0)
            return &g_app.contacts[i];
    }
    return NULL;
}

static void peer_refresh_contacts_ui(void)
{
    if (g_app.current_screen == SCR_CONTACTS)
        scr_contacts_refresh();
    scr_assign_key_refresh_if_active();
    ui_status_bar_refresh_all();
}

typedef enum {
    PEER_UNDO_NONE = 0,
    PEER_UNDO_NEW,
    PEER_UNDO_UPGRADE
} peer_undo_kind_t;

typedef struct {
    peer_undo_kind_t kind;
    uint32_t contact_id;
    contact_status_t prev_status;
    bool restore_key;
    char prev_public_key[MAX_KEY_LEN];
} peer_commit_undo_t;

static bool peer_is_own_placeholder_key(const char *key_b64)
{
    if (!key_b64 || !key_b64[0] || !g_app.identity.valid) return false;
    uint8_t raw[CRYPTO_PUBKEY_BYTES];
    return crypto_b64_to_pubkey(key_b64, raw) &&
           memcmp(raw, g_app.identity.pubkey, CRYPTO_PUBKEY_BYTES) == 0;
}

static peer_commit_result_t peer_commit_contact(
    const char *peer_name, const uint8_t pubkey[CRYPTO_PUBKEY_BYTES],
    char *out_name, size_t out_name_len, peer_commit_undo_t *undo)
{
    if (undo) memset(undo, 0, sizeof(*undo));
    char key_b64[CRYPTO_PUBKEY_B64_SIZE];
    crypto_pubkey_to_b64(pubkey, key_b64, sizeof(key_b64));
    if (!contact_valid_name(peer_name)) return COMMIT_BAD;

    contact_t *existing = peer_find_contact_by_key(pubkey);
    if (existing) {
        bool changed = false;
        if (existing->status != CONTACT_ESTABLISHED) {
            contact_status_t old = existing->status;
            existing->status = CONTACT_ESTABLISHED;
            if (!contacts_save()) {
                existing->status = old;
                return COMMIT_STORAGE;
            }
            changed = true;
            if (undo) {
                undo->kind = PEER_UNDO_UPGRADE;
                undo->contact_id = existing->id;
                undo->prev_status = old;
            }
        }
        if (out_name && out_name_len)
            snprintf(out_name, out_name_len, "%s", existing->name);
        if (changed) peer_refresh_contacts_ui();
        return COMMIT_ALREADY;
    }

    /* A manual pending contact for this same name stores our own pubkey as a
     * placeholder and has queued a key envelope. A confirmed nearby exchange
     * replaces that placeholder with the peer's real key in place instead of
     * leaving a duplicate "Name (2)" row plus stale pending/outbox state. */
    contact_t *same_pending = contacts_find_by_name(peer_name);
    if (same_pending && same_pending->status == CONTACT_PENDING_SENT &&
        peer_is_own_placeholder_key(same_pending->public_key)) {
        contact_status_t old_status = same_pending->status;
        char old_key[MAX_KEY_LEN];
        snprintf(old_key, sizeof(old_key), "%s", same_pending->public_key);
        snprintf(same_pending->public_key, sizeof(same_pending->public_key),
                 "%s", key_b64);
        same_pending->status = CONTACT_ESTABLISHED;
        if (!contacts_save()) {
            same_pending->status = old_status;
            snprintf(same_pending->public_key,
                     sizeof(same_pending->public_key), "%s", old_key);
            return COMMIT_STORAGE;
        }
        if (undo) {
            undo->kind = PEER_UNDO_UPGRADE;
            undo->contact_id = same_pending->id;
            undo->prev_status = old_status;
            undo->restore_key = true;
            snprintf(undo->prev_public_key, sizeof(undo->prev_public_key),
                     "%s", old_key);
        }
        if (out_name && out_name_len)
            snprintf(out_name, out_name_len, "%s", same_pending->name);
        peer_refresh_contacts_ui();
        return COMMIT_ALREADY;
    }

    if (g_app.contact_count >= MAX_CONTACTS) return COMMIT_FULL;

    char unique[MAX_NAME_LEN];
    bool found = false;
    for (int n = 1; n <= 99 && !found; n++) {
        if (n == 1) {
            snprintf(unique, sizeof(unique), "%s", peer_name);
        } else {
            char suffix[16];
            snprintf(suffix, sizeof(suffix), " (%d)", n);
            size_t slen = strlen(suffix);
            size_t base = strlen(peer_name);
            size_t keep = base;
            if (keep + slen >= sizeof(unique))
                keep = sizeof(unique) - 1 - slen;
            /* Never split a UTF-8 code point when truncating for the suffix. */
            while (keep > 0 &&
                   ((unsigned char)peer_name[keep] & 0xC0u) == 0x80u)
                keep--;
            while (keep > 0 &&
                   (peer_name[keep - 1] == ' ' || peer_name[keep - 1] == '('))
                keep--;
            memcpy(unique, peer_name, keep);
            memcpy(unique + keep, suffix, slen);
            unique[keep + slen] = '\0';
        }
        if (!contact_valid_name(unique)) continue;
        if (!contacts_find_by_name(unique)) found = true;
    }
    if (!found) return COMMIT_FULL;

    contact_t *c = contacts_add(unique);
    if (!c) return (g_app.contact_count >= MAX_CONTACTS) ? COMMIT_FULL
                                                        : COMMIT_BAD;
    uint32_t id = c->id;
    snprintf(c->public_key, sizeof(c->public_key), "%s", key_b64);
    c->status = CONTACT_ESTABLISHED;
    if (!contacts_save()) {
        contacts_delete(id);
        return COMMIT_STORAGE;
    }
    if (undo) {
        undo->kind = PEER_UNDO_NEW;
        undo->contact_id = id;
    }
    if (out_name && out_name_len)
        snprintf(out_name, out_name_len, "%s", c->name);
    peer_refresh_contacts_ui();
    return COMMIT_OK;
}

/* Undo a successful responder commit when the final OK response could not be
 * published back to the still-original requester slot. Returns true when the
 * in-memory/on-disk state is restored (or nothing had changed). */
static bool peer_undo_commit(const peer_commit_undo_t *undo)
{
    if (!undo || undo->kind == PEER_UNDO_NONE) return true;
    if (undo->kind == PEER_UNDO_NEW) {
        if (!contacts_delete(undo->contact_id)) return true;
        if (!contacts_save()) {
            if (!contacts_load()) {
                app_vault_fail_closed(
                    "Nearby rollback reload failed; locking fail-closed");
                return false;
            }
            peer_refresh_contacts_ui();
            return false;
        }
        peer_refresh_contacts_ui();
        return true;
    }
    if (undo->kind == PEER_UNDO_UPGRADE) {
        contact_t *c = contacts_find_by_id(undo->contact_id);
        if (!c) return true;
        contact_status_t cur = c->status;
        char cur_key[MAX_KEY_LEN];
        snprintf(cur_key, sizeof(cur_key), "%s", c->public_key);
        c->status = undo->prev_status;
        if (undo->restore_key)
            snprintf(c->public_key, sizeof(c->public_key), "%s",
                     undo->prev_public_key);
        if (!contacts_save()) {
            c->status = cur;
            snprintf(c->public_key, sizeof(c->public_key), "%s", cur_key);
            return false;
        }
        peer_refresh_contacts_ui();
        return true;
    }
    return true;
}

static const char *peer_status_message(int status)
{
    switch (status) {
    case PEER_STATUS_OK: return "Contact added";
    case PEER_STATUS_DENIED: return "Request denied";
    case PEER_STATUS_BUSY: return "Other device is busy";
    case PEER_STATUS_FULL: return "Other device's contacts are full";
    case PEER_STATUS_STORAGE: return "Other device could not save contact";
    case PEER_STATUS_TIMEOUT: return "Request timed out";
    case PEER_STATUS_BAD: return "Invalid exchange";
    case PEER_STATUS_PENDING: return "Waiting for approval";
    case PEER_STATUS_EXISTS: return "Contact already exists";
    default: return "Exchange failed";
    }
}

static void peer_fail(const char *msg, bool disconnect)
{
    if (disconnect) peer_platform_disconnect();
    if (s_scanning) {
        peer_platform_stop_scan();
        s_scanning = false;
    }
    s_state = PEER_STATE_FAILED;
    snprintf(s_error, sizeof(s_error), "%s", msg ? msg : "Exchange failed");
    s_result_name[0] = '\0';
    s_result_id[0] = '\0';
    s_result_code[0] = '\0';
    s_result_matched_existing = false;
    s_result_matched_added = false;
    s_result_cleanup_failed = false;
    peer_bump_generation();
}

/* Publish a response frame into the still-pending request slot. Returns
 * true only when the frame actually reached a live pending slot. */
static bool peer_send_response_status(uint8_t status,
                                      const uint8_t nonce[8])
{
    peer_wire_t resp;
    /* Only an approved OK / established-duplicate EXISTS response carries our
     * stable name/ID/public key; PENDING and all rejections are status+nonce
     * only. Never publish an identity-less OK/EXISTS frame. */
    if (status == PEER_STATUS_OK || status == PEER_STATUS_EXISTS) {
        if (!peer_build_own_wire(&resp, PEER_TYPE_RESPONSE, status, nonce)) {
            app_log("Peer", "Own identity unavailable for peer response");
            return false;
        }
        return peer_platform_set_response((const uint8_t *)&resp,
                                          sizeof(resp));
    }
    peer_fill_response_wire(&resp, status, nonce);
    return peer_platform_set_response((const uint8_t *)&resp, sizeof(resp));
}

static void peer_prompt_clear(bool bump)
{
    s_prompt_sequence++;
    s_prompt_state = PEER_PROMPT_NONE;
    s_prompt_status = 0;
    s_prompt_name[0] = '\0';
    s_prompt_id[0] = '\0';
    s_prompt_result[0] = '\0';
    s_prompt_code[0] = '\0';
    s_prompt_name_conflict = false;
    s_prompt_cleanup_failed = false;
    memset(s_prompt_key, 0, sizeof(s_prompt_key));
    memset(s_prompt_nonce, 0, sizeof(s_prompt_nonce));
    s_prompt_deadline = 0;
    scr_nearby_prompt_hide();
    if (bump) peer_bump_generation();
}

static bool peer_initiator_active(void)
{
    return s_state == PEER_STATE_CONNECTING ||
           s_state == PEER_STATE_DISCOVERING ||
           s_state == PEER_STATE_SENDING ||
           s_state == PEER_STATE_WAITING;
}

void peer_on_scan_result(const uint8_t addr[6], uint8_t addr_type,
                         const char *name, int rssi, bool name_complete)
{
    if (s_state != PEER_STATE_SCANNING || !addr) return;
    if (rssi < -127) rssi = -127;
    else if (rssi > 20) rssi = 20;
    char clean[PEER_WIRE_NAME_FIELD];
    clean[0] = '\0';
    if (name && contact_valid_name(name))
        snprintf(clean, sizeof(clean), "%s", name);

    uint32_t idx = s_candidate_count;
    for (uint32_t i = 0; i < s_candidate_count; i++) {
        if (memcmp(s_candidates[i].addr, addr, 6) == 0 &&
            s_candidates[i].addr_type == addr_type) {
            idx = i;
            break;
        }
    }
    bool added = false;
    if (idx == s_candidate_count) {
        if (s_candidate_count >= PEER_MAX_CANDIDATES) return;
        s_candidate_count++;
        memset(&s_candidates[idx], 0, sizeof(s_candidates[idx]));
        memcpy(s_candidates[idx].addr, addr, 6);
        s_candidates[idx].addr_type = addr_type;
        s_candidates[idx].rssi = -127;
        added = true;
    }
    bool changed = added;
    if (clean[0]) {
        peer_candidate_t *c = &s_candidates[idx];
        bool have = c->name[0] != '\0';
        bool take = false;
        uint8_t new_complete = name_complete ? 1 : 0;
        if (!have) {
            take = true;
        } else if (name_complete) {
            take = !c->name_complete || strcmp(c->name, clean) != 0;
        } else if (!c->name_complete) {
            /* Neither report was complete; keep the longer fragment. */
            size_t old_len = strlen(c->name);
            size_t new_len = strlen(clean);
            take = new_len > old_len ||
                   (new_len == old_len && strcmp(c->name, clean) != 0 &&
                    new_len > 0);
        }
        if (take) {
            snprintf(c->name, sizeof(c->name), "%s", clean);
            c->name_complete = new_complete;
            changed = true;
        }
    }
    if ((int8_t)rssi != s_candidates[idx].rssi) {
        s_candidates[idx].rssi = (int8_t)rssi;
        changed = true;
    }
    if (changed) peer_bump_generation();
}

void peer_on_scan_complete(void)
{
    if (s_state == PEER_STATE_SCANNING) {
        s_scanning = false;
        s_state = PEER_STATE_SCAN_DONE;
        peer_bump_generation();
    }
}

void peer_on_connected(bool ok)
{
    if (s_state != PEER_STATE_CONNECTING) return;
    if (!ok) {
        const char *perr = peer_platform_last_error();
        peer_fail(perr && perr[0] ? perr : "Could not connect to device",
                  false);
        return;
    }
    s_state = PEER_STATE_DISCOVERING;
    s_state_deadline = hal_get_ms() + PEER_DISCOVER_TIMEOUT_MS;
    peer_bump_generation();
}

void peer_on_service_ready(bool ok)
{
    if (s_state != PEER_STATE_DISCOVERING) return;
    if (!ok) {
        peer_fail("Device does not support nearby exchange", true);
        return;
    }
    if (s_selected_index >= s_candidate_count) {
        peer_fail("Device is no longer available", true);
        return;
    }
    if (g_app.locked || !g_app.identity.valid || fw_update_is_active() ||
        app_peer_ui_busy()) {
        peer_fail("Device busy - try again", true);
        return;
    }
    if (g_app.contact_count >= MAX_CONTACTS) {
        peer_fail("Contacts full - delete one first", true);
        return;
    }
    peer_wire_t req;
    uint8_t nonce[8];
    hal_random_bytes(nonce, sizeof(nonce));
    if (!peer_build_own_wire(&req, PEER_TYPE_REQUEST, 0, nonce)) {
        peer_fail("Identity unavailable", true);
        return;
    }
    s_request = req;
    s_request_valid = true;
    s_state = PEER_STATE_SENDING;
    s_state_deadline = hal_get_ms() + PEER_WRITE_TIMEOUT_MS;
    peer_bump_generation();
    if (!peer_platform_write((const uint8_t *)&req, sizeof(req))) {
        peer_fail("Could not send request", true);
    }
}

void peer_on_write_done(bool ok, bool busy)
{
    if (s_state != PEER_STATE_SENDING) return;
    if (!ok) {
        peer_fail(busy ? "Other device is busy - try again"
                       : "Could not send request", true);
        return;
    }
    s_state = PEER_STATE_WAITING;
    s_state_deadline = hal_get_ms() +
        peer_env_ms("OSM_PEER_RESPONSE_TIMEOUT_MS",
                    PEER_RESPONSE_TIMEOUT_MS);
    s_next_read_ms = hal_get_ms() + 200u;
    peer_bump_generation();
}

void peer_on_read_result(int status, const uint8_t *data, size_t len)
{
    if (s_state != PEER_STATE_WAITING) return;
    if (status != 0 || !data || len != sizeof(peer_wire_t)) return;
    peer_wire_t resp;
    memcpy(&resp, data, sizeof(resp));
    if (resp.magic[0] != PEER_WIRE_MAGIC0 ||
        resp.magic[1] != PEER_WIRE_MAGIC1 ||
        resp.version != PEER_WIRE_VERSION ||
        resp.type != PEER_TYPE_RESPONSE || resp.reserved != 0)
        return;
    if (!s_request_valid ||
        memcmp(resp.nonce, s_request.nonce, 8) != 0)
        return;
    if (resp.status == PEER_STATUS_PENDING) return;

    if (resp.status == PEER_STATUS_OK || resp.status == PEER_STATUS_EXISTS) {
        bool exists_reply = resp.status == PEER_STATUS_EXISTS;
        char name[PEER_WIRE_NAME_FIELD];
        char id[PEER_WIRE_ID_FIELD];
        if (!peer_parse_wire(&resp, PEER_TYPE_RESPONSE, name, sizeof(name),
                             id, sizeof(id), true)) {
            peer_fail("Invalid response from device", true);
            return;
        }
        /* The responder may already have committed this identity. Do not
         * reject an otherwise valid OK/EXISTS because a transient local
         * prompt (for example a FIDO user-presence modal) opened while this
         * exchange was in flight; commit in the background so both sides stay
         * consistent. Lock, corruption, and firmware updates still abort. */
        if (g_app.locked || !g_app.identity.valid || fw_update_is_active() ||
            scr_update_is_active()) {
            peer_fail("Device busy - try again", true);
            return;
        }
        char added[MAX_NAME_LEN];
        added[0] = '\0';
        peer_commit_result_t cr = peer_commit_contact(
            name, resp.pubkey, added, sizeof(added), NULL);
        if (cr == COMMIT_FULL) {
            peer_fail("Contacts full - delete one first", true);
            return;
        }
        if (cr == COMMIT_STORAGE) {
            peer_fail("Could not save contact - other device may have added you",
                      true);
            return;
        }
        if (cr == COMMIT_BAD) {
            peer_fail("Invalid peer contact", true);
            return;
        }
        snprintf(s_result_name, sizeof(s_result_name), "%s",
                 added[0] ? added : name);
        snprintf(s_result_id, sizeof(s_result_id), "%s", id);
        s_result_cleanup_failed =
            !app_nearby_reconcile_contact(s_result_name, resp.pubkey);
        s_result_matched_existing = exists_reply;
        s_result_matched_added = exists_reply && cr == COMMIT_OK;
        if (exists_reply) {
            /* The responder already had this contact and showed no prompt or
             * code; tell the user the identity matched an existing entry
             * instead of asking for a comparison that cannot happen. */
            s_result_code[0] = '\0';
        } else {
            peer_make_safety_code(g_app.identity.pubkey, resp.pubkey,
                                  s_result_code);
        }
        s_error[0] = '\0';
        s_state = PEER_STATE_SUCCESS;
        peer_platform_disconnect();
        peer_bump_generation();
        char logmsg[160];
        if (exists_reply)
            snprintf(logmsg, sizeof(logmsg),
                     "Nearby existing contact matched: %s", s_result_name);
        else
            snprintf(logmsg, sizeof(logmsg), "Nearby contact %s%s",
                     cr == COMMIT_ALREADY ? "already exists: " : "added: ",
                     s_result_name);
        app_log("Peer", logmsg);
        return;
    }

    peer_fail(peer_status_message(resp.status), true);
}

void peer_on_disconnected(void)
{
    if (s_state == PEER_STATE_CONNECTING ||
        s_state == PEER_STATE_DISCOVERING ||
        s_state == PEER_STATE_SENDING ||
        s_state == PEER_STATE_WAITING) {
        peer_fail("Bluetooth disconnected", false);
    }
}

void peer_on_scan_failed(const char *msg)
{
    if (s_state != PEER_STATE_SCANNING && s_state != PEER_STATE_SCAN_DONE)
        return;
    s_scanning = false;
    s_state = PEER_STATE_FAILED;
    s_candidate_count = 0;
    s_selected_index = 0;
    snprintf(s_error, sizeof(s_error), "%s",
             msg && msg[0] ? msg : "Could not start Bluetooth scan");
    s_result_name[0] = '\0';
    s_result_id[0] = '\0';
    s_result_code[0] = '\0';
    s_result_matched_existing = false;
    s_result_matched_added = false;
    s_result_cleanup_failed = false;
    peer_bump_generation();
}

void peer_on_link_lost(void)
{
    /* Host reset tears down the radio/scan without completing the normal
     * disconnect callback; do not leave the screen scanning/viewing stale
     * results against a scan that no longer exists. */
    if (s_state == PEER_STATE_SCANNING || s_state == PEER_STATE_SCAN_DONE) {
        peer_on_scan_failed("Bluetooth reset - try again");
        app_log("Peer", "Nearby scan failed: Bluetooth reset");
        return;
    }
    if (peer_initiator_active()) {
        peer_fail("Bluetooth reset - try again", false);
        app_log("Peer", "Nearby exchange failed: Bluetooth reset");
    }
}

void peer_on_remote_request(const uint8_t *data, size_t len)
{
    peer_wire_t req;
    memset(&req, 0, sizeof(req));
    if (data && len >= 16) {
        size_t copy = len < sizeof(req) ? len : sizeof(req);
        memcpy(&req, data, copy);
    }
    if (!data || len != sizeof(peer_wire_t)) {
        peer_send_response_status(PEER_STATUS_BAD,
                                  len >= 16 ? req.nonce : NULL);
        return;
    }
    char name[PEER_WIRE_NAME_FIELD];
    char id[PEER_WIRE_ID_FIELD];
    if (!peer_parse_wire(&req, PEER_TYPE_REQUEST, name, sizeof(name),
                         id, sizeof(id), true) || req.status != 0) {
        peer_send_response_status(PEER_STATUS_BAD, req.nonce);
        return;
    }
    /* A queued request whose requester vanished before the app task could
     * process it must not open a ghost prompt (its slot was already
     * cleared by the disconnect callback). */
    if (!peer_platform_requester_connected(req.nonce)) {
        app_log("Peer", "Nearby request requester disconnected");
        return;
    }
    if (g_app.locked || !g_app.identity.valid || fw_update_is_active() ||
        app_peer_ui_busy() || s_prompt_state != PEER_PROMPT_NONE ||
        peer_initiator_active()) {
        peer_send_response_status(PEER_STATUS_BUSY, req.nonce);
        return;
    }

    contact_t *existing = peer_find_contact_by_key(req.pubkey);
    if (existing && existing->status == CONTACT_ESTABLISHED) {
        /* Identity-bearing EXISTS tells the initiator this was an established
         * duplicate on this side (no prompt/result/code was shown here). */
        (void)peer_send_response_status(PEER_STATUS_EXISTS, req.nonce);
        if (!app_nearby_reconcile_contact(existing->name, req.pubkey))
            app_log("Peer", "Nearby key cleanup not persisted");
        app_log("Peer", "Nearby contact already exists");
        peer_bump_generation();
        return;
    }
    /* A same-name PENDING_SENT contact holding our own-key placeholder is
     * upgraded in place without consuming a contact slot. */
    contact_t *same_name = existing ? NULL : contacts_find_by_name(name);
    bool upgrade_pending = same_name &&
                           same_name->status == CONTACT_PENDING_SENT &&
                           peer_is_own_placeholder_key(same_name->public_key);
    if (!existing && !upgrade_pending && g_app.contact_count >= MAX_CONTACTS) {
        peer_send_response_status(PEER_STATUS_FULL, req.nonce);
        return;
    }

    s_prompt_sequence++;
    s_prompt_state = PEER_PROMPT_PENDING;
    s_prompt_status = PEER_STATUS_PENDING;
    snprintf(s_prompt_name, sizeof(s_prompt_name), "%s", name);
    snprintf(s_prompt_id, sizeof(s_prompt_id), "%s", id);
    memcpy(s_prompt_key, req.pubkey, CRYPTO_PUBKEY_BYTES);
    memcpy(s_prompt_nonce, req.nonce, 8);
    s_prompt_result[0] = '\0';
    s_prompt_code[0] = '\0';
    s_prompt_name_conflict = same_name != NULL && !upgrade_pending;
    s_prompt_cleanup_failed = false;
    s_prompt_deadline = hal_get_ms() +
        peer_env_ms("OSM_PEER_PROMPT_TIMEOUT_MS", PEER_PROMPT_TIMEOUT_MS);
    peer_send_response_status(PEER_STATUS_PENDING, req.nonce);
    app_screen_wake_passive();
    app_log("Peer", "Nearby contact request");
    peer_bump_generation();
}

void peer_on_requester_disconnected(void)
{
    /* Keep a visible success/failure result for the local user to dismiss;
     * only cancel an unanswered prompt if its requester went away. */
    if (s_prompt_state == PEER_PROMPT_PENDING) {
        peer_prompt_clear(true);
        app_log("Peer", "Requester disconnected");
    }
}

bool app_peer_prompt_pending(void)
{
    return s_prompt_state == PEER_PROMPT_PENDING;
}

peer_prompt_state_t app_peer_prompt_state(void)
{
    return s_prompt_state;
}

uint32_t app_peer_prompt_sequence(void)
{
    return s_prompt_sequence;
}

const char *app_peer_prompt_name(void)
{
    return s_prompt_name;
}

const char *app_peer_prompt_id(void)
{
    return s_prompt_id;
}

const char *app_peer_prompt_result_name(void)
{
    return s_prompt_result;
}

const char *app_peer_prompt_code(void)
{
    return s_prompt_code;
}

bool app_peer_prompt_name_conflict(void)
{
    return s_prompt_name_conflict;
}

bool app_peer_prompt_cleanup_failed(void)
{
    return s_prompt_cleanup_failed;
}

int app_peer_prompt_status(void)
{
    return (int)s_prompt_status;
}

static void peer_prompt_set_result(uint8_t status, const char *detail,
                                   bool send_response)
{
    if (send_response)
        (void)peer_send_response_status(status, s_prompt_nonce);
    s_prompt_sequence++;
    s_prompt_status = status;
    snprintf(s_prompt_result, sizeof(s_prompt_result), "%s",
             detail ? detail : "");
    s_prompt_state = PEER_PROMPT_RESULT;
    /* Success carries a comparison code the user must be able to read; keep
     * it until explicit OK (or lock). Failures auto-dismiss. */
    s_prompt_deadline = (status == PEER_STATUS_OK)
                            ? 0 : hal_get_ms() +
                                peer_env_ms("OSM_PEER_RESULT_MS",
                                            PEER_RESULT_MS);
    peer_bump_generation();
}

bool app_peer_prompt_approve(void)
{
    if (s_prompt_state != PEER_PROMPT_PENDING) return false;
    uint32_t now = hal_get_ms();
    if ((int32_t)(now - s_prompt_deadline) >= 0) {
        peer_prompt_set_result(PEER_STATUS_TIMEOUT, "Request timed out", true);
        app_log("Peer", "Nearby request approval expired");
        return false;
    }
    if (g_app.locked || fw_update_is_active() || app_peer_ui_busy()) {
        peer_prompt_set_result(PEER_STATUS_BUSY, "Device busy - try again", true);
        app_log("Peer", "Nearby request aborted: device busy");
        return false;
    }
    if (!peer_platform_requester_connected(s_prompt_nonce)) {
        peer_prompt_set_result(PEER_STATUS_TIMEOUT, "Requester disconnected",
                               false);
        app_log("Peer", "Nearby request aborted: requester disconnected");
        return false;
    }
    char added[MAX_NAME_LEN];
    added[0] = '\0';
    peer_commit_undo_t undo;
    peer_commit_result_t cr = peer_commit_contact(s_prompt_name,
                                                  s_prompt_key,
                                                  added, sizeof(added),
                                                  &undo);
    if (cr == COMMIT_OK || cr == COMMIT_ALREADY) {
        const char *saved = added[0] ? added : s_prompt_name;
        peer_make_safety_code(g_app.identity.pubkey, s_prompt_key,
                              s_prompt_code);
        /* Only report success if the OK frame actually landed in the live
         * pending requester slot; if the link dropped during the save, undo
         * the local commit (or report local-only if rollback failed). */
        if (peer_send_response_status(PEER_STATUS_OK, s_prompt_nonce)) {
            s_prompt_cleanup_failed =
                !app_nearby_reconcile_contact(saved, s_prompt_key);
            if (g_app.locked || g_app.storage_corrupt) {
                app_log("Peer",
                        "Nearby cleanup failed closed; device locked");
                return false;
            }
            peer_prompt_set_result(PEER_STATUS_OK, saved, false);
            char logmsg[96];
            snprintf(logmsg, sizeof(logmsg),
                     "Nearby request approved: %s", saved);
            app_log("Peer", logmsg);
            return true;
        }
        s_prompt_code[0] = '\0';
        if (peer_undo_commit(&undo)) {
            peer_prompt_set_result(PEER_STATUS_TIMEOUT,
                                   "Requester disconnected", false);
            app_log("Peer",
                    "Nearby approval aborted: requester disconnected");
            return false;
        }
        if (g_app.locked || g_app.storage_corrupt) {
            app_log("Peer",
                    "Nearby rollback failed; device locked fail-closed");
            return false;
        }
        s_prompt_cleanup_failed =
            !app_nearby_reconcile_contact(saved, s_prompt_key);
        peer_prompt_set_result(PEER_STATUS_OK, saved, false);
        app_log("Peer",
                "Nearby approval saved locally only (rollback save failed)");
        return true;
    }
    s_prompt_code[0] = '\0';
    uint8_t status = PEER_STATUS_OK;
    const char *detail = NULL;
    switch (cr) {
    case COMMIT_FULL:
        status = PEER_STATUS_FULL;
        detail = "Contacts full - delete one first";
        break;
    case COMMIT_STORAGE:
        status = PEER_STATUS_STORAGE;
        detail = "Could not save contact";
        break;
    default:
        status = PEER_STATUS_BAD;
        detail = "Invalid exchange";
        break;
    }
    (void)peer_send_response_status(status, s_prompt_nonce);
    peer_prompt_set_result(status, detail, false);
    char logmsg[96];
    snprintf(logmsg, sizeof(logmsg), "Nearby request failed: %s", detail);
    app_log("Peer", logmsg);
    return false;
}

void app_peer_prompt_deny(void)
{
    if (s_prompt_state != PEER_PROMPT_PENDING) return;
    peer_send_response_status(PEER_STATUS_DENIED, s_prompt_nonce);
    peer_prompt_clear(true);
    app_log("Peer", "Nearby request denied");
}

void app_peer_prompt_dismiss(void)
{
    if (s_prompt_state == PEER_PROMPT_RESULT)
        peer_prompt_clear(true);
}

const char *app_peer_result_id(void)
{
    return s_result_id;
}

const char *app_peer_result_code(void)
{
    return s_result_code;
}

bool app_peer_result_matched_existing(void)
{
    return s_result_matched_existing;
}

bool app_peer_result_matched_added(void)
{
    return s_result_matched_added;
}

bool app_peer_result_cleanup_failed(void)
{
    return s_result_cleanup_failed;
}

bool app_peer_start_scan(void)
{
    if (g_app.locked || !g_app.identity.valid) return false;
    if (fw_update_is_active()) {
        peer_fail("Firmware update in progress", false);
        return false;
    }
    if (app_peer_ui_busy()) {
        peer_fail("Close other prompts first", false);
        return false;
    }
    if (!peer_platform_available()) {
        peer_fail("Bluetooth unavailable", false);
        return false;
    }
    peer_platform_stop_scan();
    peer_platform_disconnect();
    s_state = PEER_STATE_SCANNING;
    s_scanning = true;
    s_error[0] = '\0';
    s_result_name[0] = '\0';
    s_result_id[0] = '\0';
    s_result_code[0] = '\0';
    s_result_matched_existing = false;
    s_result_matched_added = false;
    s_result_cleanup_failed = false;
    s_candidate_count = 0;
    s_selected_index = 0;
    s_scan_deadline = hal_get_ms() +
        peer_env_ms("OSM_PEER_SCAN_MS", PEER_SCAN_DURATION_MS);
    peer_bump_generation();
    if (!peer_platform_start_scan()) {
        const char *perr = peer_platform_last_error();
        peer_fail(perr && perr[0] ? perr : "Could not start Bluetooth scan",
                  false);
        return false;
    }
    return true;
}

void app_peer_stop_scan(void)
{
    if (s_state == PEER_STATE_SCANNING) {
        peer_platform_stop_scan();
        s_scanning = false;
        s_state = PEER_STATE_SCAN_DONE;
        peer_bump_generation();
    }
}

bool app_peer_scanning(void)
{
    return s_state == PEER_STATE_SCANNING;
}

peer_state_t app_peer_state(void)
{
    return s_state;
}

const char *app_peer_error(void)
{
    return s_error;
}

const char *app_peer_result_name(void)
{
    return s_result_name;
}

uint32_t app_peer_candidate_count(void)
{
    return s_candidate_count;
}

const peer_candidate_t *app_peer_candidate(uint32_t index)
{
    if (index >= s_candidate_count) return NULL;
    return &s_candidates[index];
}

bool app_peer_connect_candidate(uint32_t index)
{
    if (s_state != PEER_STATE_SCANNING && s_state != PEER_STATE_SCAN_DONE)
        return false;
    if (index >= s_candidate_count) return false;
    if (s_scanning) {
        /* Stop discovery before any early rejection so an aborted connect
         * never leaves the BLE scanner running behind a FAILED state. */
        peer_platform_stop_scan();
        s_scanning = false;
    }
    if (g_app.locked || !g_app.identity.valid) return false;
    if (fw_update_is_active()) {
        peer_fail("Firmware update in progress", false);
        return false;
    }
    if (app_peer_ui_busy()) {
        peer_fail("Device busy - close other prompts first", false);
        return false;
    }
    if (g_app.contact_count >= MAX_CONTACTS) {
        peer_fail("Contacts full - delete one first", false);
        return false;
    }
    if (!peer_platform_available()) {
        peer_fail("Bluetooth unavailable", false);
        return false;
    }
    s_selected_index = index;
    s_state = PEER_STATE_CONNECTING;
    s_error[0] = '\0';
    s_result_id[0] = '\0';
    s_result_code[0] = '\0';
    s_result_matched_existing = false;
    s_result_matched_added = false;
    s_result_cleanup_failed = false;
    snprintf(s_result_name, sizeof(s_result_name), "%s",
             s_candidates[index].name[0] ? s_candidates[index].name
                                          : "OSM device");
    s_state_deadline = hal_get_ms() + PEER_CONNECT_TIMEOUT_MS;
    peer_bump_generation();
    if (!peer_platform_connect(s_candidates[index].addr,
                               s_candidates[index].addr_type)) {
        const char *perr = peer_platform_last_error();
        peer_fail(perr && perr[0] ? perr : "Could not connect to device",
                  false);
        return false;
    }
    return true;
}

void app_peer_cancel_initiator(void)
{
    if (s_scanning) peer_platform_stop_scan();
    peer_platform_disconnect();
    s_scanning = false;
    s_state = PEER_STATE_IDLE;
    s_error[0] = '\0';
    s_result_name[0] = '\0';
    s_result_id[0] = '\0';
    s_result_code[0] = '\0';
    s_result_matched_existing = false;
    s_result_matched_added = false;
    s_result_cleanup_failed = false;
    peer_bump_generation();
}

bool peer_is_busy(void)
{
    return s_prompt_state != PEER_PROMPT_NONE ||
           s_state == PEER_STATE_SCANNING ||
           s_state == PEER_STATE_CONNECTING ||
           s_state == PEER_STATE_DISCOVERING ||
           s_state == PEER_STATE_SENDING ||
           s_state == PEER_STATE_WAITING;
}

uint32_t peer_generation(void)
{
    return s_generation;
}

void peer_on_lock(void)
{
    if (s_scanning) peer_platform_stop_scan();
    peer_platform_disconnect();
    s_scanning = false;
    s_state = PEER_STATE_IDLE;
    s_error[0] = '\0';
    s_result_name[0] = '\0';
    s_result_id[0] = '\0';
    s_result_code[0] = '\0';
    s_result_matched_existing = false;
    s_result_matched_added = false;
    s_result_cleanup_failed = false;
    s_candidate_count = 0;
    s_selected_index = 0;
    s_request_valid = false;
    memset(&s_request, 0, sizeof(s_request));
    peer_prompt_clear(false);
    peer_bump_generation();
}

void peer_poll(void)
{
    uint32_t now = hal_get_ms();
    if (g_app.locked) {
        if (s_state != PEER_STATE_IDLE ||
            s_prompt_state != PEER_PROMPT_NONE)
            peer_on_lock();
        return;
    }

    /* Apply firmware-update/cancel policy before draining platform events so
     * a queued final response cannot commit a contact in the same tick an
     * update became active. */
    if (fw_update_is_active()) {
        if (s_prompt_state == PEER_PROMPT_PENDING) {
            peer_send_response_status(PEER_STATUS_BUSY, s_prompt_nonce);
            peer_prompt_clear(true);
            app_log("Peer", "Nearby request aborted: firmware update");
        }
        if (s_state == PEER_STATE_SCANNING ||
            s_state == PEER_STATE_SCAN_DONE) {
            app_peer_cancel_initiator();
        } else if (peer_initiator_active()) {
            peer_fail("Firmware update in progress", true);
        }
    }

    peer_platform_poll();
    now = hal_get_ms();

    if (s_prompt_state == PEER_PROMPT_PENDING &&
        (int32_t)(now - s_prompt_deadline) >= 0) {
        peer_send_response_status(PEER_STATUS_TIMEOUT, s_prompt_nonce);
        peer_prompt_clear(true);
        app_log("Peer", "Nearby request timed out");
    } else if (s_prompt_state == PEER_PROMPT_RESULT &&
               s_prompt_deadline != 0 &&
               (int32_t)(now - s_prompt_deadline) >= 0) {
        peer_prompt_clear(true);
    }

    switch (s_state) {
    case PEER_STATE_SCANNING:
        if ((int32_t)(now - s_scan_deadline) >= 0) {
            peer_platform_stop_scan();
            s_scanning = false;
            s_state = PEER_STATE_SCAN_DONE;
            peer_bump_generation();
        }
        break;
    case PEER_STATE_CONNECTING:
    case PEER_STATE_DISCOVERING:
    case PEER_STATE_SENDING:
        if ((int32_t)(now - s_state_deadline) >= 0) {
            peer_fail(s_state == PEER_STATE_CONNECTING
                          ? "Connection timed out"
                          : (s_state == PEER_STATE_DISCOVERING
                                 ? "Could not reach device"
                                 : "Could not send request"),
                      true);
        }
        break;
    case PEER_STATE_WAITING:
        if ((int32_t)(now - s_state_deadline) >= 0) {
            peer_fail("Request timed out", true);
        } else if ((int32_t)(now - s_next_read_ms) >= 0) {
            s_next_read_ms = now + PEER_READ_POLL_MS;
            (void)peer_platform_read();
        }
        break;
    default:
        break;
    }
}

/* ---- Desktop simulator platform stub and test hooks ---- */
#ifndef OSM_MCU_BUILD
static bool s_sim_scanning;
static bool s_sim_connect_pending;
static bool s_sim_ready_pending;
static bool s_sim_write_pending;
static bool s_sim_response_due_active;
static uint32_t s_sim_response_due;
static bool s_sim_fail_connect;
static bool s_sim_fail_ready;
static bool s_sim_peer_configured;
static uint8_t s_sim_peer_status;
static char s_sim_peer_name[PEER_WIRE_NAME_FIELD];
static char s_sim_peer_id[PEER_WIRE_ID_FIELD];
static uint8_t s_sim_peer_key[CRYPTO_PUBKEY_BYTES];
static peer_wire_t s_sim_last_req;
static peer_wire_t s_sim_last_resp;
static size_t s_sim_last_resp_len;
static bool s_sim_req_connected;
static bool s_sim_resp_fail;
static bool s_sim_slot_pending;
static uint8_t s_sim_slot_nonce[8];

bool peer_platform_available(void)
{
    return !g_app.locked;
}

bool peer_platform_start_scan(void)
{
    s_sim_scanning = true;
    return true;
}

void peer_platform_stop_scan(void)
{
    s_sim_scanning = false;
}

bool peer_platform_connect(const uint8_t addr[6], uint8_t addr_type)
{
    (void)addr;
    (void)addr_type;
    s_sim_connect_pending = true;
    s_sim_ready_pending = false;
    s_sim_write_pending = false;
    s_sim_response_due_active = false;
    return true;
}

const char *peer_platform_last_error(void)
{
    return NULL;
}

bool peer_platform_requester_connected(const uint8_t nonce[8])
{
    return nonce && s_sim_req_connected && s_sim_slot_pending &&
           memcmp(nonce, s_sim_slot_nonce, 8) == 0;
}

void peer_platform_disconnect(void)
{
    s_sim_connect_pending = false;
    s_sim_ready_pending = false;
    s_sim_write_pending = false;
    s_sim_response_due_active = false;
}

bool peer_platform_write(const uint8_t *data, size_t len)
{
    if (!data || len != sizeof(peer_wire_t)) return false;
    memcpy(&s_sim_last_req, data, sizeof(peer_wire_t));
    s_sim_write_pending = true;
    return true;
}

bool peer_platform_read(void)
{
    return false;
}

bool peer_platform_set_response(const uint8_t *data, size_t len)
{
    if (!data || len != sizeof(peer_wire_t)) {
        s_sim_last_resp_len = 0;
        return false;
    }
    peer_wire_t wire;
    memcpy(&wire, data, sizeof(wire));
    if (s_sim_resp_fail || !s_sim_req_connected) {
        s_sim_slot_pending = false;
        return false;
    }
    if (!s_sim_slot_pending ||
        memcmp(wire.nonce, s_sim_slot_nonce, 8) != 0)
        return false;
    memcpy(&s_sim_last_resp, data, sizeof(peer_wire_t));
    s_sim_last_resp_len = len;
    if (wire.status != PEER_STATUS_PENDING)
        s_sim_slot_pending = false;
    return true;
}

void peer_platform_poll(void)
{
    uint32_t now = hal_get_ms();
    if (s_sim_connect_pending) {
        s_sim_connect_pending = false;
        if (s_sim_fail_connect) peer_on_connected(false);
        else {
            peer_on_connected(true);
            s_sim_ready_pending = true;
        }
    }
    if (s_sim_ready_pending) {
        s_sim_ready_pending = false;
        if (s_sim_fail_ready) peer_on_service_ready(false);
        else peer_on_service_ready(true);
    }
    if (s_sim_write_pending) {
        s_sim_write_pending = false;
        peer_on_write_done(true, false);
        if (s_sim_peer_configured) {
            s_sim_response_due = now + 80u;
            s_sim_response_due_active = true;
        }
    }
    if (s_sim_response_due_active &&
        (int32_t)(now - s_sim_response_due) >= 0) {
        s_sim_response_due_active = false;
        peer_wire_t resp;
        memset(&resp, 0, sizeof(resp));
        if ((s_sim_peer_status == PEER_STATUS_OK ||
             s_sim_peer_status == PEER_STATUS_EXISTS) &&
            peer_fill_wire(&resp, PEER_TYPE_RESPONSE, s_sim_peer_status,
                           s_sim_last_req.nonce, s_sim_peer_key,
                           s_sim_peer_name, s_sim_peer_id)) {
            peer_on_read_result(0, (const uint8_t *)&resp, sizeof(resp));
        } else if (s_sim_peer_status != PEER_STATUS_OK &&
                   s_sim_peer_status != PEER_STATUS_EXISTS) {
            peer_fill_response_wire(&resp, s_sim_peer_status,
                                    s_sim_last_req.nonce);
            peer_on_read_result(0, (const uint8_t *)&resp, sizeof(resp));
        } else {
            peer_on_read_result(-1, NULL, 0);
        }
    }
}

void peer_sim_found(const char *name, int rssi, bool name_complete)
{
    static uint8_t next_addr = 1;
    uint8_t addr[6] = { 0xC0, 0xDE, 0x00, 0x00, 0x00, next_addr++ };
    peer_on_scan_result(addr, 0, name, rssi, name_complete);
}

void peer_sim_scan_complete(void)
{
    peer_on_scan_complete();
}

void peer_sim_set_response_fail(bool fail)
{
    s_sim_resp_fail = fail;
}

bool peer_sim_set_peer(int status, const char *name, const char *id,
                       const char *pubkey_b64)
{
    uint8_t key[CRYPTO_PUBKEY_BYTES];
    if (!name || !id || !pubkey_b64 ||
        !contact_valid_name(name) || !peer_id_valid(id) ||
        !crypto_b64_to_pubkey(pubkey_b64, key) ||
        strlen(name) >= sizeof(s_sim_peer_name) ||
        strlen(id) >= sizeof(s_sim_peer_id) ||
        status < PEER_STATUS_OK || status > PEER_STATUS_EXISTS) {
        s_sim_peer_configured = false;
        return false;
    }
    s_sim_peer_status = (uint8_t)status;
    snprintf(s_sim_peer_name, sizeof(s_sim_peer_name), "%s", name);
    snprintf(s_sim_peer_id, sizeof(s_sim_peer_id), "%s", id);
    memcpy(s_sim_peer_key, key, sizeof(key));
    s_sim_peer_configured = true;
    return true;
}

void peer_sim_set_fail(bool connect_fail, bool ready_fail)
{
    s_sim_fail_connect = connect_fail;
    s_sim_fail_ready = ready_fail;
}

void peer_sim_set_requester_connected(bool connected)
{
    s_sim_req_connected = connected;
    if (!connected) s_sim_slot_pending = false;
}

void peer_sim_remote_request(const char *name, const char *id,
                             const char *pubkey_b64)
{
    uint8_t key[CRYPTO_PUBKEY_BYTES];
    peer_wire_t req;
    uint8_t nonce[8];
    memset(nonce, 0, sizeof(nonce));
    bool valid = name && id && pubkey_b64 &&
                 crypto_b64_to_pubkey(pubkey_b64, key);
    if (valid) {
        hal_random_bytes(nonce, sizeof(nonce));
        if (!peer_fill_wire(&req, PEER_TYPE_REQUEST, 0, nonce, key,
                            name, id))
            valid = false;
    }
    /* A request arriving on an already-pending responder slot is rejected at
     * the ATT layer in firmware; report BUSY without disturbing the live
     * prompt slot. */
    if (s_sim_slot_pending) {
        peer_fill_response_wire(&s_sim_last_resp, PEER_STATUS_BUSY, nonce);
        s_sim_last_resp_len = sizeof(peer_wire_t);
        return;
    }
    memcpy(s_sim_slot_nonce, nonce, 8);
    s_sim_slot_pending = true;
    s_sim_req_connected = true;
    if (!valid) {
        uint8_t bad[16] = { 0 };
        peer_on_remote_request(bad, sizeof(bad));
        return;
    }
    peer_on_remote_request((const uint8_t *)&req, sizeof(req));
}

bool peer_sim_get_response(int *status, char *name, size_t name_len,
                           char *id, size_t id_len, bool *own_key)
{
    if (s_sim_last_resp_len != sizeof(peer_wire_t)) return false;
    if (status) *status = s_sim_last_resp.status;
    if (name && name_len) {
        size_t n = s_sim_last_resp.name_len;
        if (n >= name_len) n = name_len - 1;
        if (n > PEER_WIRE_NAME_FIELD) n = PEER_WIRE_NAME_FIELD;
        memcpy(name, s_sim_last_resp.name, n);
        name[n] = '\0';
    }
    if (id && id_len) {
        size_t n = s_sim_last_resp.id_len;
        if (n >= id_len) n = id_len - 1;
        if (n > PEER_WIRE_ID_FIELD) n = PEER_WIRE_ID_FIELD;
        memcpy(id, s_sim_last_resp.device_id, n);
        id[n] = '\0';
    }
    if (own_key)
        *own_key = g_app.identity.valid &&
                   memcmp(s_sim_last_resp.pubkey, g_app.identity.pubkey,
                          CRYPTO_PUBKEY_BYTES) == 0;
    return true;
}

void peer_sim_disconnect(bool requester)
{
    if (requester) {
        s_sim_req_connected = false;
        s_sim_slot_pending = false;
        peer_on_requester_disconnected();
    } else {
        peer_on_disconnected();
    }
}

void peer_sim_link_lost(void)
{
    s_sim_req_connected = false;
    s_sim_slot_pending = false;
    peer_on_requester_disconnected();
    peer_on_link_lost();
}
#elif defined(CONFIG_OSM_QEMU_TEST)
/* QEMU uses the virtual transport backend; direct peer BLE is unavailable. */
bool peer_platform_available(void) { return false; }
bool peer_platform_start_scan(void) { return false; }
void peer_platform_stop_scan(void) {}
bool peer_platform_connect(const uint8_t addr[6], uint8_t addr_type)
{ (void)addr; (void)addr_type; return false; }
const char *peer_platform_last_error(void) { return NULL; }
bool peer_platform_requester_connected(const uint8_t nonce[8])
{ (void)nonce; return false; }
void peer_platform_disconnect(void) {}
bool peer_platform_write(const uint8_t *data, size_t len)
{ (void)data; (void)len; return false; }
bool peer_platform_read(void) { return false; }
bool peer_platform_set_response(const uint8_t *data, size_t len)
{ (void)data; (void)len; return false; }
void peer_platform_poll(void) {}
#endif /* !OSM_MCU_BUILD */
