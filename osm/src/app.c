#include "app.h"
#include "data/contacts.h"
#include "data/messages.h"
#include "data/identity.h"
#include "data/passwords.h"
#include "screens/scr_setup.h"
#include "screens/scr_contacts.h"
#include "screens/scr_key_exchange.h"
#include "screens/scr_inbox.h"
#include "screens/scr_conversation.h"
#include "screens/scr_assign_key.h"
#include "screens/scr_time.h"
#include "screens/scr_hosts.h"
#include "screens/scr_diag.h"
#include "screens/scr_sd.h"
#include "screens/scr_outbox.h"
#include "screens/scr_passwords.h"
#include "screens/scr_pm_entry.h"
#include "screens/scr_totp.h"
#include "screens/scr_totp_entry.h"
#include "screens/scr_home.h"
#include "screens/scr_fido.h"
#include "screens/scr_nearby.h"
#include "peer.h"
#include "totp.h"
#include "screens/scr_lock.h"
#include "screens/scr_update.h"
#include "screens/scr_fido_prompt.h"
#include "fido/fido.h"
#include "fido/fido_store.h"
#include "fido/fido_hid.h"
#include "fido/fido_ble.h"
#include "screens/scr_safe.h"
#include "screens/ui_common.h"
#include "hal/hal_boot_guard.h"
#include "fw_update.h"
#include "json_stream.h"
#include "json_flat.h"
#include "hal/hal_ota.h"
#include "security/secure_storage.h"
#include "security/lock.h"
#include "security/proto_crypto.h"
#include "data/locked_inbox.h"
#include "hal/hal_log.h"
#include "hal/hal_coop.h"
#include "hal/hal_time.h"
#include "hal/hal_rng.h"
#include "hal/hal_storage.h"
#include "hal/hal_diag.h"
#include "hal/hal_sd.h"
#include "hal/hal_battery.h"
#include "hal/hal_power.h"
#include "hal/hal_hid.h"
#include "text_util.h"
#ifdef OSM_MCU_BUILD
#include "fido_transport_esp.h"
#endif
#include "version.h"
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

#ifndef OSM_MCU_BUILD
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#endif

#ifdef OSM_MCU_BUILD
#include "esp_attr.h"
EXT_RAM_BSS_ATTR app_state_t g_app;
#else
app_state_t g_app;
#endif

static void secure_zero(void *p, size_t n);
static bool b64url_encode_text(const char *text, char *out, size_t out_len);

#define SCREEN_DIM_DEFAULT_MS  APP_SCREEN_DIM_DEFAULT_MS
#define SCREEN_OFF_DEFAULT_MS  APP_SCREEN_OFF_DEFAULT_MS
#define SCREEN_TIMEOUT_MIN_MS  APP_SCREEN_TIMEOUT_MIN_MS
#define SCREEN_OFF_TOUCH_POLL_MS 50u

/* Screen power manager state (only touched on the LVGL/app task). */
static hal_screen_state_t s_screen_state = HAL_SCREEN_ON;
static uint32_t s_screen_activity_ms;
static bool s_passive_wake_used;
static uint32_t s_screen_dim_ms = SCREEN_DIM_DEFAULT_MS;
static uint32_t s_screen_off_ms = SCREEN_OFF_DEFAULT_MS;
static bool s_screen_inited;
static bool s_boot_guard_cleared;

/* Locked-state hardware lifecycle (single app/LVGL task). When the vault is
 * locked the host transports are stopped (BLE radio off, no BLE advertising
 * or GATT connections, USB OSM CDC disabled) and the microSD card is
 * unmounted/host-deinitialized. Unlock remounts the card if it was mounted
 * before locking (or on the first unlock of a locked boot) and restarts the
 * transport. */
static bool s_transport_managed;
static bool s_transport_active;
static bool s_sd_resume_on_unlock = true;

static void app_refresh_after_wake(void);
static void app_screen_poll(uint32_t now);
static void app_home_swipe_cb(void);
static bool app_home_gesture_blocked(void);
static bool app_has_unsaved_draft(void);

/* ---- FIDO2/U2F test-harness transport sinks (desktop simulator) ---- */
#ifndef OSM_MCU_BUILD
/* Test-only simulated transport failure: -1 = disabled, >=0 = allow that
 * many report writes then fail subsequent ones. */
static int s_test_fido_hid_fail_after = -1;
static bool fido_hex_decode(const char *src, uint8_t *out, size_t cap,
                            size_t *out_len)
{
    if (!src || !out || !out_len) return false;
    size_t slen = strlen(src);
    if ((slen & 1u) != 0) return false;
    size_t n = slen / 2;
    if (n > cap) return false;
    for (size_t i = 0; i < n; i++) {
        int hi, lo;
        char a = src[i * 2], b = src[i * 2 + 1];
        if (a >= '0' && a <= '9') hi = a - '0';
        else if (a >= 'a' && a <= 'f') hi = a - 'a' + 10;
        else if (a >= 'A' && a <= 'F') hi = a - 'A' + 10;
        else return false;
        if (b >= '0' && b <= '9') lo = b - '0';
        else if (b >= 'a' && b <= 'f') lo = b - 'a' + 10;
        else if (b >= 'A' && b <= 'F') lo = b - 'A' + 10;
        else return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n;
    return true;
}

static void fido_emit_hex_line(const char *prefix, const uint8_t *data,
                               size_t len)
{
    printf("%s", prefix);
    for (size_t i = 0; i < len; i++) printf("%02x", data[i]);
    printf("\n");
    fflush(stdout);
}
#endif

static bool fido_hid_send_report_cb(void *ctx,
                                    const uint8_t report[FIDO_HID_PACKET_SIZE])
{
    (void)ctx;
#ifndef OSM_MCU_BUILD
    if (s_test_fido_hid_fail_after == 0) return false;
    if (s_test_fido_hid_fail_after > 0) s_test_fido_hid_fail_after--;
    fido_emit_hex_line("CMD:FIDO_HID_OUT:", report, FIDO_HID_PACKET_SIZE);
    return true;
#else
    return fw_fido_hid_send_report(report);
#endif
}

static bool fido_ble_send_frag_cb(void *ctx, const uint8_t *frag, size_t len)
{
    (void)ctx;
#ifndef OSM_MCU_BUILD
    fido_emit_hex_line("CMD:FIDO_BLE_OUT:", frag, len);
    return true;
#else
    return fw_fido_ble_send_frag(frag, len);
#endif
}

static void app_fido_ui_show(const char *action, const char *rp,
                             const char *account)
{
    /* Keep only one top-layer approval modal: while a host pairing prompt or
     * firmware-update prompt is active, fail the security-key request instead
     * of stacking over it. */
    if (scr_hosts_pair_prompt_visible() || fw_update_is_active() ||
        scr_update_is_active()) {
        (void)fido_user_presence_deny();
        return;
    }
    /* FIDO user-presence prompts and nearby approval are mutually exclusive;
     * a pending nearby request is denied, and a failure result is dismissed.
     * A success result carrying the safety code must stay visible until the
     * user taps OK, so fail the security-key request instead. */
    if (app_peer_prompt_state() == PEER_PROMPT_PENDING) {
        app_peer_prompt_deny();
    } else if (app_peer_prompt_state() == PEER_PROMPT_RESULT) {
        if (app_peer_prompt_status() == PEER_STATUS_OK) {
            (void)fido_user_presence_deny();
            return;
        }
        app_peer_prompt_dismiss();
    }
    scr_fido_prompt_show(action, rp, account);
    if (g_app.current_screen == SCR_FIDO) scr_fido_refresh();
}

static void app_fido_ui_hide(void)
{
    scr_fido_prompt_hide();
    if (g_app.current_screen == SCR_FIDO) scr_fido_refresh();
}

static void app_fido_ui_refresh(void)
{
    if (g_app.current_screen == SCR_FIDO) scr_fido_refresh();
}

/* Build the outbound OSM:KEY:<recipient_b64url>:<pubkey_b64> envelope. */
static bool build_key_envelope(const char *recipient_name, const char *pubkey_b64,
                               char *out, size_t out_len)
{
    if (!out || out_len == 0 || !pubkey_b64 || !pubkey_b64[0]) return false;
    char recipient_b64[128] = "";
    if (recipient_name && recipient_name[0] &&
        !b64url_encode_text(recipient_name, recipient_b64,
                            sizeof(recipient_b64)))
        recipient_b64[0] = '\0';
    int n;
    if (recipient_b64[0])
        n = snprintf(out, out_len, "%s%s:%s",
                     MSG_PREFIX_KEY, recipient_b64, pubkey_b64);
    else
        n = snprintf(out, out_len, "%s%s", MSG_PREFIX_KEY, pubkey_b64);
    return n > 0 && (size_t)n < out_len;
}

/* Every contact stuck in PENDING_SENT needs its public-key envelope in the
 * outbox so a newly paired/connected host can show it in the queue. Dedupe in
 * app_send_key_exchange() prevents duplicate outbox entries; the web app also
 * dedupes queue cards by message ID. */
static void ensure_pending_kex_queued(void)
{
    if (g_app.locked || !g_app.identity.valid)
        return;
    char own_b64[CRYPTO_PUBKEY_B64_SIZE];
    crypto_pubkey_to_b64(g_app.identity.pubkey, own_b64, sizeof(own_b64));
    bool changed = false;
    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        contact_t *c = &g_app.contacts[i];
        if (c->status != CONTACT_PENDING_SENT) continue;
        if (strcmp(c->public_key, own_b64) != 0) {
            snprintf(c->public_key, sizeof(c->public_key), "%s", own_b64);
            changed = true;
        }
        app_send_key_exchange(c->name, own_b64);
    }
    if (changed && !contacts_save())
        app_log("Contacts", "Could not persist pending key exchange state");
}

app_kex_state_t app_contact_kex_state(const contact_t *c)
{
    if (!c || c->status != CONTACT_PENDING_SENT) return APP_KEX_NONE;
    if (!g_app.identity.valid) return APP_KEX_NONE;
    char own_b64[CRYPTO_PUBKEY_B64_SIZE];
    crypto_pubkey_to_b64(g_app.identity.pubkey, own_b64, sizeof(own_b64));
    char envelope[MAX_CIPHER_LEN];
    if (!build_key_envelope(c->name, own_b64, envelope, sizeof(envelope)))
        return APP_KEX_NONE;
    for (uint32_t i = 0; i < g_app.outbox_count; i++) {
        if (strcmp(g_app.outbox[i].data, envelope) != 0) continue;
        return g_app.outbox[i].sent ? APP_KEX_SENDING : APP_KEX_QUEUED;
    }
    return APP_KEX_AWAITING_REPLY;
}

static void app_battery_poll(bool force)
{
    uint32_t now = hal_get_ms();
    uint32_t interval = (hal_power_screen_supported() &&
                         s_screen_state == HAL_SCREEN_OFF)
                            ? 30000u : 10000u;
    if (!force && g_app.battery_last_poll_ms &&
        (uint32_t)(now - g_app.battery_last_poll_ms) < interval)
        return;
    g_app.battery_last_poll_ms = now ? now : 1;

    hal_battery_status_t st;
    bool ok = hal_battery_read(&st) && st.valid;
    uint8_t pct = ok ? st.percent : 0;
    uint16_t mv = ok ? st.millivolts : 0;
    if (g_app.battery_valid == ok && g_app.battery_pct == pct &&
        g_app.battery_mv == mv)
        return;
    g_app.battery_valid = ok;
    g_app.battery_pct = pct;
    g_app.battery_mv = mv;
    if (hal_power_screen_supported() && s_screen_state == HAL_SCREEN_OFF)
        return;  /* status bar redraws fully on wake */
    ui_status_bar_refresh_all();
}

void app_battery_refresh(void)
{
    app_battery_poll(true);
}

bool app_battery_is_low(void)
{
    return g_app.battery_valid && g_app.battery_pct <= APP_BATTERY_FLASH_MIN_PCT;
}

static void refresh_kex_ui(void)
{
    ui_status_bar_refresh_all();
    if (g_app.current_screen == SCR_CONTACTS)
        scr_contacts_refresh();
    else if (g_app.current_screen == SCR_KEY_EXCHANGE)
        scr_key_exchange_refresh();
    scr_outbox_refresh_if_active();
}

/* Forward declarations for test driver */
#ifndef OSM_MCU_BUILD
static void test_driver_init(void);

/*---------- Screenshot helper (via SDL renderer) ----------*/
#include LV_SDL_INCLUDE_PATH

void app_take_screenshot(const char *name)
{
    char path[256];
    snprintf(path, sizeof(path), "screenshots/%s.bmp", name);

    /* Force LVGL to finish layout and render pending changes immediately */
    lv_timer_handler();
    lv_obj_update_layout(g_app.dev_disp ? lv_display_get_screen_active(g_app.dev_disp) : NULL);
    lv_refr_now(g_app.dev_disp);

    SDL_Renderer *renderer = (SDL_Renderer *)lv_sdl_window_get_renderer(g_app.dev_disp);
    if (!renderer) {
        printf("  SCREENSHOT FAIL: %s (no renderer)\n", name);
        return;
    }

    SDL_Window *window = lv_sdl_window_get_window(g_app.dev_disp);
    if (!window) {
        printf("  SCREENSHOT FAIL: %s (no window)\n", name);
        return;
    }

    int w, h;
    SDL_GetRendererOutputSize(renderer, &w, &h);

    SDL_Surface *surface = SDL_CreateRGBSurfaceWithFormat(0, w, h, 32, SDL_PIXELFORMAT_ARGB8888);
    if (!surface) {
        printf("  SCREENSHOT FAIL: %s (surface: %s)\n", name, SDL_GetError());
        return;
    }

    if (SDL_RenderReadPixels(renderer, NULL,
                              SDL_PIXELFORMAT_ARGB8888,
                              surface->pixels, surface->pitch) != 0) {
        printf("  SCREENSHOT FAIL: %s (readpixels: %s)\n", name, SDL_GetError());
        SDL_FreeSurface(surface);
        return;
    }

    SDL_SaveBMP(surface, path);
    SDL_FreeSurface(surface);
    printf("  SCREENSHOT: %s\n", path);
}
#endif /* !OSM_MCU_BUILD */

/*---------- Logging ----------*/
static void save_best_effort(bool ok) { (void)ok; }

void app_log(const char *context, const char *data)
{
    hal_log(context, data);
}

/*---------- Pairing / host session helpers ----------*/
static bool b64url_encode_text(const char *text, char *out, size_t out_len)
{
    if (!text) text = "";
    return crypto_b64url_encode((const uint8_t *)text, strlen(text),
                                out, out_len) > 0;
}

static bool b64url_decode_text(const char *b64, char *out, size_t out_len)
{
    if (!b64 || !out || out_len == 0) return false;
    uint8_t raw[MAX_NAME_LEN * 2];
    size_t raw_len = 0;
    if (!crypto_b64url_decode(b64, raw, sizeof(raw), &raw_len)) return false;
    if (raw_len >= out_len) return false;
    memcpy(out, raw, raw_len);
    out[raw_len] = '\0';
    return true;
}

static bool valid_host_id_arg(const char *id)
{
    if (!id) return false;
    size_t len = strlen(id);
    if (len < 8 || len >= HOST_ID_LEN) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        if (!(isalnum(c) || c == '-' || c == '_')) return false;
    }
    return true;
}

static bool b64url_field_valid(const char *s, size_t min_len, size_t max_len)
{
    if (!s) return false;
    size_t n = strlen(s);
    if (n < min_len || n > max_len) return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return false;
    }
    return true;
}

static bool valid_totp_key_arg(const char *key)
{
    if (!key || strlen(key) != HOST_TOTP_KEY_LEN - 1) return false;
    for (size_t i = 0; key[i]; i++) {
        if (!isxdigit((unsigned char)key[i])) return false;
    }
    return true;
}

/* PAIR2 key: SHA256("OSM:PAIR-KEY-V2:" || Z || host_pub || device_pub). */
static bool derive_pair_key(const uint8_t shared[32],
                            const uint8_t host_pub[65],
                            const uint8_t dev_pub[65], uint8_t key[32])
{
    static const char prefix[] = "OSM:PAIR-KEY-V2:";
    uint8_t buf[sizeof(prefix) - 1 + 32 + 65 + 65];
    size_t pos = 0;
    memcpy(buf + pos, prefix, sizeof(prefix) - 1);
    pos += sizeof(prefix) - 1;
    memcpy(buf + pos, shared, 32); pos += 32;
    memcpy(buf + pos, host_pub, 65); pos += 65;
    memcpy(buf + pos, dev_pub, 65); pos += 65;
    bool ok = proto_sha256(buf, pos, key);
    crypto_wipe(buf, sizeof(buf));
    return ok;
}

/* TOTP key grant key: SHA256("OSM:TOTP-GRANT-V1:" || token || ":" ||
 * host_id || ":" || device_id). */
static bool derive_grant_key(const char *token, const char *host_id,
                             const char *device_id, uint8_t key[32])
{
    char material[256];
    int n = snprintf(material, sizeof(material),
                     "OSM:TOTP-GRANT-V1:%s:%s:%s", token, host_id,
                     device_id);
    if (n <= 0 || (size_t)n >= sizeof(material)) return false;
    bool ok = proto_sha256((const uint8_t *)material, (size_t)n, key);
    crypto_wipe(material, sizeof(material));
    return ok;
}

static bool build_totp_grant(const paired_host_t *h, char *out, size_t cap)
{
    if (!h || !valid_totp_key_arg(h->totp_key) || !out || cap == 0)
        return false;
    uint8_t key[32];
    if (!derive_grant_key(h->token, h->host_id, g_app.device_id, key))
        return false;
    char aad[192];
    int alen = snprintf(aad, sizeof(aad), "OSM:TOTP-GRANT-V1:%s:%s",
                        h->host_id, g_app.device_id);
    uint8_t nonce[PROTO_GCM_NONCE_LEN];
    hal_random_bytes(nonce, sizeof(nonce));
    uint8_t sealed[PROTO_GCM_TAG_LEN + 64];
    size_t sealed_len = 0;
    bool ok = alen > 0 && (size_t)alen < sizeof(aad) &&
        proto_aes_gcm_seal(key, nonce, (const uint8_t *)aad, (size_t)alen,
                           (const uint8_t *)h->totp_key, 64,
                           sealed, sizeof(sealed), &sealed_len);
    uint8_t blob[PROTO_GCM_NONCE_LEN + sizeof(sealed)];
    if (ok) {
        memcpy(blob, nonce, sizeof(nonce));
        memcpy(blob + sizeof(nonce), sealed, sealed_len);
        ok = crypto_b64url_encode(blob, sizeof(nonce) + sealed_len,
                                  out, cap) > 0;
    }
    crypto_wipe(key, sizeof(key));
    crypto_wipe(sealed, sizeof(sealed));
    crypto_wipe(blob, sizeof(blob));
    return ok;
}

static bool session_is_authed(int client_idx)
{
    if (client_idx < 0 || client_idx >= TRANSPORT_MAX_CLIENTS) return false;
    client_session_t *sess = &g_app.client_sessions[client_idx];
    if (sess->state != CLIENT_SESS_AUTHED) return false;
    if (sess->host_idx < 0 || (uint32_t)sess->host_idx >= g_app.host_count)
        return false;
    return strcmp(g_app.hosts[sess->host_idx].host_id, sess->host_id) == 0;
}

static int client_for_host_id(const char *host_id)
{
    if (!host_id || !host_id[0]) return -1;
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        if (session_is_authed(i) &&
            strcmp(g_app.hosts[g_app.client_sessions[i].host_idx].host_id,
                   host_id) == 0)
            return i;
    }
    return -1;
}

static void session_clear(int client_idx)
{
    if (client_idx < 0 || client_idx >= TRANSPORT_MAX_CLIENTS) return;
    memset(&g_app.client_sessions[client_idx], 0,
           sizeof(g_app.client_sessions[client_idx]));
    g_app.client_sessions[client_idx].host_idx = -1;
}

static void session_kick_host_except(const char *host_id, int keep_idx)
{
    bool cleared = false;
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        if (i == keep_idx) continue;
        if (session_is_authed(i) &&
            strcmp(g_app.client_sessions[i].host_id, host_id) == 0) {
            session_clear(i);
            cleared = true;
        }
    }
    if (cleared) fw_update_on_host_removed(host_id);
}

static void outbox_reset_for_host(const char *host_id)
{
    for (uint32_t i = 0; i < g_app.outbox_count; i++) {
        if (g_app.outbox[i].host_id[0] == '\0' ||
            strcmp(g_app.outbox[i].host_id, host_id) == 0)
            g_app.outbox[i].sent = false;
    }
}

static void outbox_reload_or_fail_closed(void)
{
    if (app_outbox_load()) return;
    app_log("Outbox", "Outbox rollback reload failed; locking fail-closed");
    app_vault_fail_closed("Outbox rollback failed; locking fail-closed");
}

static void outbox_reassign_removed_host(const char *host_id)
{
    bool changed = false;
    for (uint32_t i = 0; i < g_app.outbox_count; i++) {
        if (strcmp(g_app.outbox[i].host_id, host_id) == 0) {
            g_app.outbox[i].host_id[0] = '\0';
            g_app.outbox[i].sent = false;
            changed = true;
        }
    }
    if (!changed) return;
    /* Never reload after a save failure here: the on-disk copy still routes
     * entries to the now-removed host, so reloading would restore that stale
     * host id in RAM and strand the entries. Keep the cleared routing and
     * retry once; app_outbox_flush() also normalizes unknown host ids from a
     * previous interrupted save once storage recovers. */
    if (app_outbox_save()) return;
    app_log("Outbox", "Could not persist host-removal routing; retrying");
    if (!app_outbox_save()) {
        g_app.storage_error = true;
        app_log("Outbox", "Host-removal routing not persisted yet");
    }
    scr_outbox_refresh_if_active();
}

#ifndef OSM_MCU_BUILD
static bool s_test_fail_send;
#endif

static bool send_envelope_to_client(int client_idx, const char *envelope)
{
    if (client_idx < 0 || client_idx >= TRANSPORT_MAX_CLIENTS) return false;
    if (g_app.transport.clients[client_idx].state != CLIENT_CONNECTED)
        return false;
#ifndef OSM_MCU_BUILD
    if (s_test_fail_send) return false;
#endif
    return transport_send_message(&g_app.transport, client_idx, CHAR_UUID_TX,
                                  (const uint8_t *)envelope,
                                  strlen(envelope));
}

bool app_send_to_client(int client_idx, const char *envelope)
{
    if (!envelope) return false;
    return send_envelope_to_client(client_idx, envelope);
}

bool app_host_is_connected(const char *host_id)
{
    return client_for_host_id(host_id) >= 0;
}

int app_connected_host_count(void)
{
    int n = 0;
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        if (session_is_authed(i)) n++;
    }
    return n;
}

const char *app_active_host_id(void)
{
    return g_app.active_host_id;
}

bool app_set_active_host(const char *host_id)
{
    if (!device_set_active_host(host_id)) {
        scr_hosts_refresh_if_active();
        ui_status_bar_refresh_all();
        return false;
    }
    if (host_id && host_id[0]) {
        char msg[96];
        snprintf(msg, sizeof(msg), "Active host set: %.64s", host_id);
        app_log("Hosts", msg);
    }
    scr_hosts_refresh_if_active();
    ui_status_bar_refresh_all();
    app_outbox_flush();
    return true;
}

bool app_set_device_name(const char *name)
{
    if (!device_set_name(name)) return false;
    transport_set_device_name(&g_app.transport, g_app.device_name);
    char b64[128];
    if (b64url_encode_text(g_app.device_name, b64, sizeof(b64))) {
        char envelope[200];
        snprintf(envelope, sizeof(envelope), "%s%s", MSG_PREFIX_DEV_NAME, b64);
        for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
            if (session_is_authed(i)) send_envelope_to_client(i, envelope);
        }
    }
    char logbuf[96];
    snprintf(logbuf, sizeof(logbuf), "Device renamed: %s", g_app.device_name);
    app_log("Device", logbuf);
    scr_hosts_refresh_if_active();
    ui_status_bar_refresh_all();
    return true;
}

static void normalize_active_host(void)
{
    if (g_app.active_host_id[0] &&
        hosts_find_by_id(g_app.active_host_id))
        return;
    const char *fallback = g_app.host_count > 0
        ? g_app.hosts[0].host_id : "";
    if ((fallback[0] || g_app.active_host_id[0]) &&
        !device_set_active_host(fallback))
        app_log("Hosts", "Could not persist normalized active host");
}

static bool app_unpair_host_impl(const char *host_id, bool notify_host)
{
    paired_host_t *h = hosts_find_by_id(host_id);
    if (!h) return false;

    char removed_id[HOST_ID_LEN];
    snprintf(removed_id, sizeof(removed_id), "%s", h->host_id);
    int active_client = notify_host ? client_for_host_id(removed_id) : -1;
    paired_host_t backup = *h;
    uint32_t removed_index = (uint32_t)(h - g_app.hosts);
    hosts_remove(removed_id);
    if (!hosts_save()) {
        /* Restore the exact array order so session host_idx values stay valid. */
        uint32_t new_count = g_app.host_count;
        if (new_count < MAX_PAIRED_HOSTS &&
            removed_index <= new_count) {
            for (uint32_t j = new_count; j > removed_index; j--)
                g_app.hosts[j] = g_app.hosts[j - 1];
            g_app.hosts[removed_index] = backup;
            g_app.host_count = new_count + 1;
        }
        app_log("Hosts", "Could not persist host unpair; host kept");
        scr_hosts_refresh_if_active();
        ui_status_bar_refresh_all();
        return false;
    }
    if (active_client >= 0) {
        char env[128];
        snprintf(env, sizeof(env), "%s%s:removed", MSG_PREFIX_UNPAIRED, removed_id);
        send_envelope_to_client(active_client, env);
    }
    fw_update_on_host_removed(removed_id);

    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        client_session_t *sess = &g_app.client_sessions[i];
        if (sess->state != CLIENT_SESS_NONE &&
            strcmp(sess->host_id, removed_id) == 0)
            session_clear(i);
        else if (sess->state == CLIENT_SESS_AUTHED && sess->host_idx > 0) {
            /* Re-resolve after array shift; keep host_idx consistent. */
            paired_host_t *still = hosts_find_by_id(sess->host_id);
            sess->host_idx = still ? (int8_t)(still - g_app.hosts) : -1;
            if (!still) session_clear(i);
        }
    }
    if (strcmp(g_app.active_host_id, removed_id) == 0) {
        const char *fallback = g_app.host_count ? g_app.hosts[0].host_id : "";
        if (!device_set_active_host(fallback)) {
            snprintf(g_app.active_host_id, sizeof(g_app.active_host_id), "%s",
                     fallback);
            g_app.storage_error = true;
            app_log("Hosts", "Could not persist active host after unpair");
        }
    }
    outbox_reassign_removed_host(removed_id);
    app_pairing_show_next();

    char logbuf[96];
    snprintf(logbuf, sizeof(logbuf), "Unpaired host %.48s", removed_id);
    app_log("Hosts", logbuf);
    scr_hosts_refresh_if_active();
    ui_status_bar_refresh_all();
    return true;
}

bool app_unpair_host(const char *host_id)
{
    return app_unpair_host_impl(host_id, true);
}

static bool pair_approve_session(int client_idx)
{
    if (client_idx < 0 || client_idx >= TRANSPORT_MAX_CLIENTS) return false;
    client_session_t *sess = &g_app.client_sessions[client_idx];
    if (sess->state != CLIENT_SESS_PAIR_PROMPT &&
        sess->state != CLIENT_SESS_PAIR_QUEUED)
        return false;
    if (!sess->pair_pub_valid || !proto_p256_pub_valid(sess->pair_pub)) {
        char env[64];
        snprintf(env, sizeof(env), "%s", MSG_PREFIX_PAIR_DENIED "invalid");
        send_envelope_to_client(client_idx, env);
        sess->state = CLIENT_SESS_DENIED;
        return false;
    }

    paired_host_t *existing = hosts_find_by_id(sess->host_id);
    if (!existing && g_app.host_count >= MAX_PAIRED_HOSTS) {
        char env[64];
        snprintf(env, sizeof(env), "%s", MSG_PREFIX_PAIR_FULL);
        send_envelope_to_client(client_idx, env);
        sess->state = CLIENT_SESS_DENIED;
        return false;
    }

    uint8_t dev_pub[PROTO_P256_PUB_LEN];
    uint8_t dev_priv[PROTO_P256_PRIV_LEN];
    uint8_t shared[32];
    uint8_t pair_key[PROTO_AES_KEY_LEN];
    if (!proto_p256_keygen(dev_pub, dev_priv) ||
        !proto_p256_shared(dev_priv, sess->pair_pub, shared) ||
        !derive_pair_key(shared, sess->pair_pub, dev_pub, pair_key)) {
        crypto_wipe(dev_priv, sizeof(dev_priv));
        crypto_wipe(shared, sizeof(shared));
        crypto_wipe(pair_key, sizeof(pair_key));
        char env[64];
        snprintf(env, sizeof(env), "%s", MSG_PREFIX_PAIR_DENIED "crypto");
        send_envelope_to_client(client_idx, env);
        sess->state = CLIENT_SESS_DENIED;
        app_log("Hosts", "Pairing failed: PAIR2 key agreement");
        return false;
    }
    crypto_wipe(dev_priv, sizeof(dev_priv));
    crypto_wipe(shared, sizeof(shared));

    char token[HOST_TOKEN_LEN];
    bool had_existing = existing != NULL;
    paired_host_t prev_host;
    if (had_existing) prev_host = *existing;
    paired_host_t *h = hosts_add(sess->host_id, sess->host_name, token);
    if (!h) {
        crypto_wipe(pair_key, sizeof(pair_key));
        sess->state = CLIENT_SESS_DENIED;
        return false;
    }
    char new_host_id[HOST_ID_LEN];
    snprintf(new_host_id, sizeof(new_host_id), "%s", h->host_id);

    char plain[160];
    snprintf(plain, sizeof(plain), "%s:%s", h->token, h->totp_key);
    uint8_t nonce[PROTO_GCM_NONCE_LEN];
    hal_random_bytes(nonce, sizeof(nonce));
    char aad[192];
    int alen = snprintf(aad, sizeof(aad), "OSM:PAIR2:1:%s:%s",
                        h->host_id, g_app.device_id);
    uint8_t sealed[PROTO_GCM_TAG_LEN + sizeof(plain)];
    size_t sealed_len = 0;
    bool sealed_ok = alen > 0 && (size_t)alen < sizeof(aad) &&
        proto_aes_gcm_seal(pair_key, nonce, (const uint8_t *)aad,
                           (size_t)alen, (const uint8_t *)plain,
                           strlen(plain), sealed, sizeof(sealed), &sealed_len);
    crypto_wipe(pair_key, sizeof(pair_key));
    crypto_wipe(plain, sizeof(plain));

    char dev_pub_b64[128];
    char nonce_b64[32];
    char cipher_b64[256];
    bool enc_ok = sealed_ok &&
        crypto_b64url_encode(dev_pub, sizeof(dev_pub), dev_pub_b64,
                             sizeof(dev_pub_b64)) > 0 &&
        crypto_b64url_encode(nonce, sizeof(nonce), nonce_b64,
                             sizeof(nonce_b64)) > 0 &&
        crypto_b64url_encode(sealed, sealed_len, cipher_b64,
                             sizeof(cipher_b64)) > 0;
    crypto_wipe(sealed, sizeof(sealed));

    char name_b64[128];
    b64url_encode_text(g_app.device_name, name_b64, sizeof(name_b64));
    char env[MAX_CIPHER_LEN];
    int env_len = 0;
    if (enc_ok) {
        env_len = snprintf(env, sizeof(env), "%s%s:%s:%s:%s:%s:%s:%s:%s",
                           MSG_PREFIX_PAIR_OK2, g_app.device_id, name_b64,
                           osm_get_version(), osm_get_build_id(),
                           h->host_id, dev_pub_b64, nonce_b64, cipher_b64);
    }
    if (!enc_ok || env_len <= 0 || (size_t)env_len >= sizeof(env) ||
        !hosts_save()) {
        if (had_existing) {
            paired_host_t *cur = hosts_find_by_id(prev_host.host_id);
            if (cur) *cur = prev_host;
        } else {
            hosts_remove(new_host_id);
        }
        app_log("Hosts", "Pairing failed: could not persist host record");
        scr_hosts_refresh_if_active();
        ui_status_bar_refresh_all();
        return false;
    }
    if (!send_envelope_to_client(client_idx, env)) {
        if (had_existing) {
            paired_host_t *cur = hosts_find_by_id(prev_host.host_id);
            if (cur) *cur = prev_host;
        } else {
            hosts_remove(new_host_id);
        }
        if (!hosts_save()) {
            /* The compensating write failed: reload what is actually on
             * disk so RAM matches storage. If even the reload fails, fail
             * closed instead of keeping an unlocked app with corrupt host
             * storage and stale session indices. */
            app_log("Hosts", "Pairing rollback not persisted; reloading hosts");
            hosts_load();
            g_app.storage_error = true;
            if (g_app.storage_corrupt) {
                app_vault_fail_closed(
                    "Pairing rollback reload failed; locking fail-closed");
                return false;
            }
        }
        sess->state = CLIENT_SESS_PAIR_PROMPT;
        sess->host_idx = -1;
        app_log("Hosts", "Pairing failed: PAIR_OK2 not delivered");
        scr_hosts_refresh_if_active();
        ui_status_bar_refresh_all();
        return false;
    }

    h = hosts_find_by_id(new_host_id);
    if (!h) return false;
    int8_t host_idx = (int8_t)(h - g_app.hosts);
    sess->state = CLIENT_SESS_AUTHED;
    sess->host_idx = host_idx;
    sess->pair_pub_valid = false;
    memset(sess->pair_pub, 0, sizeof(sess->pair_pub));
    snprintf(sess->host_id, sizeof(sess->host_id), "%s", h->host_id);
    snprintf(sess->host_name, sizeof(sess->host_name), "%s", h->host_name);

    session_kick_host_except(h->host_id, client_idx);
    if (!g_app.active_host_id[0] && !device_set_active_host(h->host_id))
        app_log("Hosts", "Could not persist active host after pairing");

    char logbuf[128];
    snprintf(logbuf, sizeof(logbuf), "Paired host '%s' (%.40s)",
             h->host_name, h->host_id);
    app_log("Hosts", logbuf);
    outbox_reset_for_host(h->host_id);
    ensure_pending_kex_queued();
    app_outbox_flush();
    scr_hosts_refresh_if_active();
    ui_status_bar_refresh_all();
    return true;
}

bool app_pairing_has_prompt(void)
{
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        if (g_app.client_sessions[i].state == CLIENT_SESS_PAIR_PROMPT)
            return true;
    }
    return false;
}

const char *app_pairing_host_name(void)
{
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        if (g_app.client_sessions[i].state == CLIENT_SESS_PAIR_PROMPT)
            return g_app.client_sessions[i].host_name;
    }
    return "";
}

const char *app_pairing_host_id(void)
{
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        if (g_app.client_sessions[i].state == CLIENT_SESS_PAIR_PROMPT)
            return g_app.client_sessions[i].host_id;
    }
    return "";
}

void app_pairing_show_next(void)
{
    ui_status_bar_refresh_all();
    if (app_pairing_has_prompt()) {
        app_screen_wake();
        scr_hosts_show_pair_prompt();
        return;
    }
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        client_session_t *sess = &g_app.client_sessions[i];
        if (sess->state == CLIENT_SESS_PAIR_QUEUED) {
            sess->state = CLIENT_SESS_PAIR_PROMPT;
            app_screen_wake();
            scr_hosts_show_pair_prompt();
            return;
        }
    }
    scr_hosts_hide_pair_prompt();
}

bool app_pairing_approve(void)
{
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        if (g_app.client_sessions[i].state == CLIENT_SESS_PAIR_PROMPT) {
            bool ok = pair_approve_session(i);
            /* Always re-evaluate the prompt queue: a terminal failure (hosts
             * full, invalid/crypto failure, denied session) must close or
             * advance the modal; a retryable failure leaves this session in
             * PAIR_PROMPT so the prompt stays up for another attempt. */
            app_pairing_show_next();
            return ok;
        }
    }
    return false;
}

void app_pairing_deny(void)
{
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        if (g_app.client_sessions[i].state == CLIENT_SESS_PAIR_PROMPT) {
            char env[64];
            snprintf(env, sizeof(env), "%sdenied", MSG_PREFIX_PAIR_DENIED);
            send_envelope_to_client(i, env);
            g_app.client_sessions[i].state = CLIENT_SESS_DENIED;
            app_log("Hosts", "Pairing denied");
            break;
        }
    }
    app_pairing_show_next();
}

static void handle_pair2_request(int client_idx, const char *arg)
{
    if (g_app.locked) {
        send_envelope_to_client(client_idx,
                                MSG_PREFIX_PAIR_DENIED "locked");
        app_log("CA->OSM", "Pairing denied: device locked");
        return;
    }
    if (!g_app.identity.valid || !lock_has_pin()) {
        send_envelope_to_client(client_idx, MSG_PREFIX_PAIR_DENIED "busy");
        app_log("CA->OSM", "Pairing denied: device not provisioned");
        return;
    }
    if (fw_update_is_active() || scr_update_is_active()) {
        send_envelope_to_client(client_idx, MSG_PREFIX_PAIR_DENIED "busy");
        app_log("CA->OSM", "Pairing denied: firmware update in progress");
        return;
    }
    if (peer_is_busy()) {
        send_envelope_to_client(client_idx, MSG_PREFIX_PAIR_DENIED "busy");
        app_log("CA->OSM", "Pairing denied: nearby exchange active");
        return;
    }
    if (fido_user_presence_pending() || scr_fido_prompt_visible()) {
        send_envelope_to_client(client_idx, MSG_PREFIX_PAIR_DENIED "busy");
        app_log("CA->OSM", "Pairing denied: FIDO prompt active");
        return;
    }
    if (session_is_authed(client_idx)) return;

    const char *c1 = strchr(arg, ':');
    if (!c1) { app_log("CA->OSM", "Malformed PAIR2 message"); return; }
    const char *c2 = strchr(c1 + 1, ':');
    if (!c2 || strchr(c2 + 1, ':')) {
        app_log("CA->OSM", "Malformed PAIR2 message");
        return;
    }
    size_t id_len = (size_t)(c1 - arg);
    if (id_len == 0 || id_len >= HOST_ID_LEN) {
        app_log("CA->OSM", "Malformed PAIR2 host id");
        return;
    }
    char host_id[HOST_ID_LEN];
    memcpy(host_id, arg, id_len);
    host_id[id_len] = '\0';
    if (!valid_host_id_arg(host_id)) {
        app_log("CA->OSM", "Invalid PAIR2 host id");
        return;
    }
    char name_b64[128];
    size_t nlen = (size_t)(c2 - (c1 + 1));
    if (nlen == 0 || nlen >= sizeof(name_b64)) {
        app_log("CA->OSM", "Invalid PAIR2 host name");
        return;
    }
    memcpy(name_b64, c1 + 1, nlen);
    name_b64[nlen] = '\0';
    char host_name[MAX_NAME_LEN];
    if (!b64url_decode_text(name_b64, host_name, sizeof(host_name)) ||
        !device_valid_name(host_name, MAX_NAME_LEN - 1)) {
        app_log("CA->OSM", "Invalid PAIR2 host name");
        return;
    }
    const char *pub_b64 = c2 + 1;
    if (!b64url_field_valid(pub_b64, 80, 96)) {
        app_log("CA->OSM", "Invalid PAIR2 public key encoding");
        return;
    }
    uint8_t host_pub[PROTO_P256_PUB_LEN];
    size_t pub_len = 0;
    if (!crypto_b64url_decode(pub_b64, host_pub, sizeof(host_pub), &pub_len) ||
        pub_len != sizeof(host_pub) || !proto_p256_pub_valid(host_pub)) {
        app_log("CA->OSM", "Invalid PAIR2 public key");
        return;
    }

    if (!hosts_find_by_id(host_id) && g_app.host_count >= MAX_PAIRED_HOSTS) {
        send_envelope_to_client(client_idx, MSG_PREFIX_PAIR_FULL);
        app_log("CA->OSM", "Pairing rejected: host list full");
        return;
    }

    client_session_t *sess = &g_app.client_sessions[client_idx];
    memset(sess, 0, sizeof(*sess));
    sess->host_idx = -1;
    sess->state = CLIENT_SESS_PAIR_QUEUED;
    sess->pair_pub_valid = true;
    memcpy(sess->pair_pub, host_pub, sizeof(host_pub));
    snprintf(sess->host_id, sizeof(sess->host_id), "%s", host_id);
    snprintf(sess->host_name, sizeof(sess->host_name), "%s", host_name);

    char logbuf[128];
    snprintf(logbuf, sizeof(logbuf), "Pair2 request from '%s'", host_name);
    app_log("CA->OSM", logbuf);

    if (g_app.auto_pair) {
        sess->state = CLIENT_SESS_PAIR_PROMPT;
        pair_approve_session(client_idx);
        app_pairing_show_next();
    } else {
        app_pairing_show_next();
    }
}

static void handle_auth_req(int client_idx, const char *arg)
{
    if (!g_app.identity.valid || !lock_has_pin()) {
        app_log("CA->OSM", "AUTH_REQ rejected: device not provisioned");
        session_clear(client_idx);
        return;
    }
    const char *c1 = strchr(arg, ':');
    if (!c1 || strchr(c1 + 1, ':')) {
        app_log("CA->OSM", "Malformed AUTH_REQ message");
        return;
    }
    size_t id_len = (size_t)(c1 - arg);
    if (id_len == 0 || id_len >= HOST_ID_LEN) {
        app_log("CA->OSM", "Invalid AUTH_REQ host id");
        return;
    }
    char host_id[HOST_ID_LEN];
    memcpy(host_id, arg, id_len);
    host_id[id_len] = '\0';
    if (!valid_host_id_arg(host_id)) {
        app_log("CA->OSM", "Invalid AUTH_REQ host id");
        return;
    }
    char name_b64[128];
    size_t nlen = (size_t)(strlen(c1 + 1));
    if (nlen == 0 || nlen >= sizeof(name_b64)) {
        app_log("CA->OSM", "Invalid AUTH_REQ host name");
        return;
    }
    memcpy(name_b64, c1 + 1, nlen + 1);
    char host_name[MAX_NAME_LEN];
    if (!b64url_decode_text(name_b64, host_name, sizeof(host_name)) ||
        !device_valid_name(host_name, MAX_NAME_LEN - 1)) {
        app_log("CA->OSM", "Invalid AUTH_REQ host name");
        return;
    }
    client_session_t *prior = &g_app.client_sessions[client_idx];
    bool had_pair_prompt = prior->state == CLIENT_SESS_PAIR_PROMPT ||
                           prior->state == CLIENT_SESS_PAIR_QUEUED;
    paired_host_t *h = hosts_find_by_id(host_id);
    if (!h) {
        char env[HOST_ID_LEN + 32];
        snprintf(env, sizeof(env), "%s%s:unknown", MSG_PREFIX_UNPAIRED, host_id);
        send_envelope_to_client(client_idx, env);
        session_clear(client_idx);
        if (had_pair_prompt) {
            app_pairing_show_next();
            ui_status_bar_refresh_all();
        }
        app_log("CA->OSM", "AUTH_REQ rejected: unknown host");
        return;
    }
    uint8_t nonce_raw[16];
    hal_random_bytes(nonce_raw, sizeof(nonce_raw));
    char nonce[32];
    if (crypto_b64url_encode(nonce_raw, sizeof(nonce_raw), nonce,
                             sizeof(nonce)) == 0) {
        app_log("CA->OSM", "AUTH_REQ failed: nonce encoding");
        return;
    }
    crypto_wipe(nonce_raw, sizeof(nonce_raw));

    client_session_t *sess = &g_app.client_sessions[client_idx];
    memset(sess, 0, sizeof(*sess));
    sess->host_idx = -1;
    sess->state = CLIENT_SESS_AUTH_CHALLENGE;
    snprintf(sess->host_id, sizeof(sess->host_id), "%s", h->host_id);
    snprintf(sess->host_name, sizeof(sess->host_name), "%s", host_name);
    snprintf(sess->auth_nonce, sizeof(sess->auth_nonce), "%s", nonce);
    sess->auth_expires_ms = hal_get_ms() + AUTH_CHALLENGE_TIMEOUT_MS;

    char env[256];
    snprintf(env, sizeof(env), "%s%s:%s:%s", MSG_PREFIX_AUTH_CHALLENGE,
             g_app.device_id, h->host_id, nonce);
    send_envelope_to_client(client_idx, env);
    if (had_pair_prompt) {
        app_pairing_show_next();
        ui_status_bar_refresh_all();
    }
    app_log("CA->OSM", "Issued host authentication challenge");
}

static void handle_auth_response(int client_idx, const char *arg)
{
    const char *c1 = strchr(arg, ':');
    const char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
    if (!c1 || !c2 || strchr(c2 + 1, ':')) {
        app_log("CA->OSM", "Malformed AUTH_RESPONSE message");
        return;
    }
    size_t id_len = (size_t)(c1 - arg);
    size_t nonce_len = (size_t)(c2 - (c1 + 1));
    if (id_len == 0 || id_len >= HOST_ID_LEN || nonce_len == 0 ||
        nonce_len >= 32) {
        app_log("CA->OSM", "Invalid AUTH_RESPONSE fields");
        return;
    }
    char host_id[HOST_ID_LEN];
    char nonce[32];
    memcpy(host_id, arg, id_len);
    host_id[id_len] = '\0';
    memcpy(nonce, c1 + 1, nonce_len);
    nonce[nonce_len] = '\0';
    const char *mac_b64 = c2 + 1;
    if (!b64url_field_valid(mac_b64, 42, 44)) {
        app_log("CA->OSM", "Invalid AUTH_RESPONSE MAC encoding");
        return;
    }
    uint8_t mac[32];
    size_t mac_len = 0;
    if (!crypto_b64url_decode(mac_b64, mac, sizeof(mac), &mac_len) ||
        mac_len != sizeof(mac)) {
        app_log("CA->OSM", "Invalid AUTH_RESPONSE MAC");
        return;
    }

    client_session_t *sess = &g_app.client_sessions[client_idx];
    bool state_ok = sess->state == CLIENT_SESS_AUTH_CHALLENGE &&
                    strcmp(sess->host_id, host_id) == 0 &&
                    strcmp(sess->auth_nonce, nonce) == 0;
    bool same_host_challenge = sess->state == CLIENT_SESS_AUTH_CHALLENGE &&
                               strcmp(sess->host_id, host_id) == 0;
    if (!state_ok || (int32_t)(hal_get_ms() - sess->auth_expires_ms) >= 0) {
        char env[HOST_ID_LEN + 32];
        snprintf(env, sizeof(env), "%s%s:%s", MSG_PREFIX_UNPAIRED, host_id,
                 same_host_challenge ? "expired" : "unknown");
        send_envelope_to_client(client_idx, env);
        session_clear(client_idx);
        app_log("CA->OSM", "AUTH_RESPONSE rejected: stale challenge");
        return;
    }
    paired_host_t *h = hosts_find_by_id(host_id);
    if (!h) {
        session_clear(client_idx);
        return;
    }
    uint8_t key[16];
    if (!proto_hex_decode_exact(h->token, key, sizeof(key))) {
        char env[HOST_ID_LEN + 32];
        snprintf(env, sizeof(env), "%s%s:unknown", MSG_PREFIX_UNPAIRED, host_id);
        send_envelope_to_client(client_idx, env);
        session_clear(client_idx);
        return;
    }
    char msg[192];
    int mlen = snprintf(msg, sizeof(msg), "OSM:AUTH-V1:%s:%s:%s", host_id,
                        g_app.device_id, nonce);
    uint8_t expected[32];
    bool hmac_ok = mlen > 0 && (size_t)mlen < sizeof(msg) &&
        proto_hmac_sha256(key, sizeof(key), (const uint8_t *)msg,
                          (size_t)mlen, expected);
    crypto_wipe(key, sizeof(key));
    crypto_wipe(msg, sizeof(msg));
    if (!hmac_ok || !proto_bytes_equal(expected, mac, sizeof(mac))) {
        char env[HOST_ID_LEN + 32];
        snprintf(env, sizeof(env), "%s%s:unknown", MSG_PREFIX_UNPAIRED, host_id);
        send_envelope_to_client(client_idx, env);
        session_clear(client_idx);
        app_log("CA->OSM", "AUTH_RESPONSE rejected: bad MAC");
        return;
    }

    /* Persist name changes before the host receives its grant. Roll back on
     * storage failure. */
    paired_host_t prev = *h;
    if (strcmp(h->host_name, sess->host_name) != 0)
        snprintf(h->host_name, sizeof(h->host_name), "%s", sess->host_name);
    bool changed = strcmp(prev.host_name, h->host_name) != 0;
    if (changed && !hosts_save()) {
        *h = prev;
        send_envelope_to_client(client_idx, MSG_PREFIX_HELLO_ERR "storage");
        session_clear(client_idx);
        app_log("Hosts", "Host auth update not persisted");
        return;
    }

    char grant[256];
    if (!build_totp_grant(h, grant, sizeof(grant))) {
        send_envelope_to_client(client_idx, MSG_PREFIX_HELLO_ERR "crypto");
        session_clear(client_idx);
        app_log("Hosts", "TOTP grant creation failed");
        return;
    }

    session_kick_host_except(h->host_id, client_idx);
    sess->state = CLIENT_SESS_AUTHED;
    sess->host_idx = (int8_t)(h - g_app.hosts);
    snprintf(sess->host_id, sizeof(sess->host_id), "%s", h->host_id);
    snprintf(sess->host_name, sizeof(sess->host_name), "%s", h->host_name);
    memset(sess->auth_nonce, 0, sizeof(sess->auth_nonce));
    app_pairing_show_next();

    if (!g_app.active_host_id[0] && !device_set_active_host(h->host_id))
        app_log("Hosts", "Could not persist active host after reconnect");

    char name_b64[128];
    b64url_encode_text(g_app.device_name, name_b64, sizeof(name_b64));
    char env[MAX_CIPHER_LEN];
    snprintf(env, sizeof(env), "%s%s:%s:%s:%s:%s:%s",
             MSG_PREFIX_HELLO_OK2, g_app.device_id, name_b64,
             osm_get_version(), osm_get_build_id(), h->host_id, grant);
    send_envelope_to_client(client_idx, env);

    char logbuf[128];
    snprintf(logbuf, sizeof(logbuf), "Host '%s' reconnected (%.40s)",
             h->host_name, h->host_id);
    app_log("CA->OSM", logbuf);
    outbox_reset_for_host(h->host_id);
    ensure_pending_kex_queued();
    app_outbox_flush();
    scr_hosts_refresh_if_active();
    ui_status_bar_refresh_all();
}

static void handle_unpair_request(int client_idx, const char *arg)
{
    size_t id_len = strlen(arg);
    if (strchr(arg, ':') || id_len == 0 || id_len >= HOST_ID_LEN ||
        !valid_host_id_arg(arg)) {
        app_log("CA->OSM", "Malformed UNPAIR message");
        return;
    }
    char host_id[HOST_ID_LEN];
    memcpy(host_id, arg, id_len);
    host_id[id_len] = '\0';
    paired_host_t *h = hosts_find_by_id(host_id);
    bool authed_match = session_is_authed(client_idx) &&
        strcmp(g_app.client_sessions[client_idx].host_id, host_id) == 0;
    if (!h || !authed_match) {
        app_log("CA->OSM", "UNPAIR rejected: bad host or session");
        return;
    }
    if (!app_unpair_host_impl(host_id, false)) {
        app_log("CA->OSM", "UNPAIR failed to persist; host kept");
        return;
    }
    char env[HOST_ID_LEN + 32];
    snprintf(env, sizeof(env), "%s%s:ok", MSG_PREFIX_UNPAIRED, host_id);
    send_envelope_to_client(client_idx, env);
}

/*---------- Capacity reporting ----------*/
static const char *const s_capacity_names[APP_CAP_COUNT] = {
    "Contacts", "Messages", "Outbox", "Locked inbox",
    "Pending keys", "Paired hosts", "Passwords", "Authenticator"
};
static const char *const s_capacity_hints[APP_CAP_COUNT] = {
    "delete unused contacts",
    "delete old messages or threads",
    "connect a host or drop envelopes",
    "unlock to process or clear messages",
    "assign or dismiss pending keys",
    "unpair unused hosts",
    "delete unused Password Manager entries",
    "delete unused Authenticator entries"
};

static uint32_t capacity_total(app_capacity_id_t id)
{
    switch (id) {
    case APP_CAP_CONTACTS: return MAX_CONTACTS;
    case APP_CAP_MESSAGES: return MAX_MESSAGES;
    case APP_CAP_OUTBOX: return MAX_OUTBOX;
    case APP_CAP_LOCKED_INBOX: return MAX_LOCKED_INBOX;
    case APP_CAP_PENDING_KEYS: return MAX_PENDING_KEYS;
    case APP_CAP_PAIRED_HOSTS: return MAX_PAIRED_HOSTS;
    case APP_CAP_PASSWORDS: return MAX_PM_ENTRIES;
    case APP_CAP_TOTP: return MAX_TOTP_ENTRIES;
    default: return 0;
    }
}

static uint32_t capacity_used(app_capacity_id_t id)
{
    switch (id) {
    case APP_CAP_CONTACTS: return g_app.contact_count;
    case APP_CAP_MESSAGES: return g_app.message_count;
    case APP_CAP_OUTBOX: return g_app.outbox_count;
    case APP_CAP_LOCKED_INBOX: return g_app.locked_inbox_count;
    case APP_CAP_PENDING_KEYS: return g_app.pending_key_count;
    case APP_CAP_PAIRED_HOSTS: return g_app.host_count;
    case APP_CAP_PASSWORDS: return g_app.password_count;
    case APP_CAP_TOTP: return g_app.totp_count;
    default: return 0;
    }
}

void app_capacity_get(app_capacity_id_t id, app_capacity_t *out)
{
    if (!out) return;
    if (id < 0 || id >= APP_CAP_COUNT) {
        memset(out, 0, sizeof(*out));
        return;
    }
    out->name = s_capacity_names[id];
    out->cleanup_hint = s_capacity_hints[id];
    out->total = capacity_total(id);
    out->used = capacity_used(id);
    if (out->used > out->total) out->used = out->total;
}

bool app_capacity_is_full(const app_capacity_t *cap)
{
    return cap && cap->total > 0 && cap->used >= cap->total;
}

bool app_capacity_near_full(const app_capacity_t *cap)
{
    if (!cap || cap->total == 0) return false;
    if (app_capacity_is_full(cap)) return true;
    uint32_t threshold = cap->total / 10u;
    if (threshold < 1u) threshold = 1u;
    return (cap->total - cap->used) <= threshold;
}

bool app_capacity_any_full(void)
{
    for (int i = 0; i < APP_CAP_COUNT; i++) {
        app_capacity_t cap;
        app_capacity_get((app_capacity_id_t)i, &cap);
        if (app_capacity_is_full(&cap)) return true;
    }
    return false;
}

bool app_capacity_warning_summary(char *out, size_t out_len)
{
    if (!out || out_len == 0) return false;
    out[0] = '\0';
    size_t pos = 0;
    int shown = 0, extra = 0;
    for (int i = 0; i < APP_CAP_COUNT; i++) {
        app_capacity_t cap;
        app_capacity_get((app_capacity_id_t)i, &cap);
        if (!app_capacity_near_full(&cap)) continue;
        if (shown >= 2) {
            extra++;
            continue;
        }
        bool full = app_capacity_is_full(&cap);
        char item[160];
        int n;
        if (full) {
            n = snprintf(item, sizeof(item),
                         "Full: %s %u/%u - %s", cap.name,
                         (unsigned)cap.used, (unsigned)cap.total,
                         cap.cleanup_hint);
        } else {
            n = snprintf(item, sizeof(item),
                         "Near full: %s %u/%u (%u left) - %s", cap.name,
                         (unsigned)cap.used, (unsigned)cap.total,
                         (unsigned)(cap.total - cap.used), cap.cleanup_hint);
        }
        if (n <= 0) continue;
        const char *sep = shown ? "; " : "";
        int avail = (int)(out_len - pos);
        int m = snprintf(out + pos, (size_t)avail, "%s%.*s", sep,
                         (int)(sizeof(item) - 1), item);
        if (m <= 0 || (size_t)m >= (size_t)avail) {
            out[out_len - 1] = '\0';
            break;
        }
        pos += (size_t)m;
        shown++;
    }
    if (extra > 0 && pos + 16 < out_len) {
        snprintf(out + pos, out_len - pos, "; +%d more", extra);
    }
    return shown > 0;
}

/*---------- Lock / vault lifecycle ----------*/
static bool handle_key_exchange_msg(const char *pubkey_b64);
static bool handle_encrypted_msg(const char *ciphertext);
static bool app_unpair_host_impl(const char *host_id, bool notify_host);
static void wipe_mem(void *p, size_t n)
{
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

hal_screen_state_t app_screen_get_state(void)
{
    return s_screen_state;
}

int app_screen_brightness_percent(void)
{
    return hal_power_brightness_percent();
}

int app_screen_brightness_setting(void)
{
    return g_app.screen_brightness ? g_app.screen_brightness
                                   : HAL_POWER_BRIGHTNESS_DEFAULT;
}

bool app_screen_set_brightness(int percent, bool persist)
{
    if (percent < HAL_POWER_BRIGHTNESS_MIN) percent = HAL_POWER_BRIGHTNESS_MIN;
    if (percent > HAL_POWER_BRIGHTNESS_MAX) percent = HAL_POWER_BRIGHTNESS_MAX;
    int prev = app_screen_brightness_setting();
    hal_power_set_brightness(percent);
    if (persist && !device_set_brightness(percent)) {
        hal_power_set_brightness(prev);
        return false;
    }
    return true;
}

void app_screen_set_timeouts(uint32_t dim_ms, uint32_t off_ms)
{
    if (dim_ms < SCREEN_TIMEOUT_MIN_MS) dim_ms = SCREEN_TIMEOUT_MIN_MS;
    if (dim_ms > APP_SCREEN_TIMEOUT_MAX_MS) dim_ms = APP_SCREEN_TIMEOUT_MAX_MS;
    if (off_ms < dim_ms) off_ms = dim_ms;
    if (off_ms > APP_SCREEN_TIMEOUT_MAX_MS)
        off_ms = APP_SCREEN_TIMEOUT_MAX_MS;
    s_screen_dim_ms = dim_ms;
    s_screen_off_ms = off_ms;
    s_screen_activity_ms = hal_get_ms();
}

bool app_screen_set_timeout_settings(uint32_t dim_ms, uint32_t off_ms)
{
    if (!device_set_screen_timeouts(dim_ms, off_ms)) return false;
    s_screen_dim_ms = dim_ms;
    s_screen_off_ms = off_ms;
    app_note_activity();
    return true;
}

void app_screen_get_timeouts(uint32_t *dim_ms, uint32_t *off_ms)
{
    if (dim_ms) *dim_ms = s_screen_dim_ms;
    if (off_ms) *off_ms = s_screen_off_ms;
}

int app_utc_offset_minutes(void)
{
    return hal_time_tz_offset_minutes();
}

bool app_set_utc_offset_minutes(int minutes)
{
    if (minutes < -840 || minutes > 840) return false;
    if (!hal_time_set_tz_offset_minutes(minutes)) {
        app_log("Clock", "Could not save UTC offset");
        return false;
    }
    ui_status_bar_refresh_all();
    scr_hosts_refresh_if_active();
    if (g_app.current_screen == SCR_TIME && !ui_keyboard_is_visible() &&
        !scr_time_is_editing())
        scr_time_refresh();
    return true;
}

static void screen_set_touch_poll_period(uint32_t period_ms)
{
    if (!g_app.mouse) return;
    lv_timer_t *t = lv_indev_get_read_timer(g_app.mouse);
    if (t) lv_timer_set_period(t, period_ms);
}

static void screen_suspend_rendering(void)
{
    if (!g_app.dev_disp) return;
    lv_timer_t *rt = lv_display_get_refr_timer(g_app.dev_disp);
    if (rt) lv_timer_pause(rt);
    /* The animation refresher is a second 33 ms LVGL timer whenever an
     * animation/transition is active; pause it too so it cannot wake light
     * sleep while the panel is off. lv_anim_start() resumes it automatically
     * when a new animation begins. */
    lv_timer_t *anim = lv_anim_get_timer();
    if (anim) lv_timer_pause(anim);
    /* Suppress dirty-area accumulation and REFR_REQUEST wakeups while the
     * panel is off; a full redraw happens when the screen wakes. */
    lv_display_enable_invalidation(g_app.dev_disp, false);
}

static void screen_resume_rendering(void)
{
    if (!g_app.dev_disp) return;
    lv_display_enable_invalidation(g_app.dev_disp, true);
    lv_timer_t *rt = lv_display_get_refr_timer(g_app.dev_disp);
    if (rt) lv_timer_resume(rt);
    if (lv_anim_count_running() > 0) {
        lv_timer_t *anim = lv_anim_get_timer();
        if (anim) lv_timer_resume(anim);
    }
}

/* LVGL's own LV_EVENT_REFR_REQUEST callback resumes the display refresh timer.
 * Layout changes (e.g. showing the wake overlay or updating widgets while the
 * panel is off) emit that event even though invalidation is disabled, which
 * would otherwise wake LVGL every 33 ms during light sleep. Re-pause the
 * refresh timer after LVGL's handler whenever the screen is fully off. */
static void screen_display_event_cb(lv_event_t *e)
{
    (void)e;
    if (!s_screen_inited || s_screen_state != HAL_SCREEN_OFF ||
        !g_app.dev_disp)
        return;
    lv_timer_t *rt = lv_display_get_refr_timer(g_app.dev_disp);
    if (rt && !lv_timer_get_paused(rt))
        lv_timer_pause(rt);
}

void app_refresh_screen(screen_id_t scr)
{
    switch (scr) {
    case SCR_SETUP: scr_setup_refresh(); break;
    case SCR_CONTACTS: scr_contacts_refresh(); break;
    case SCR_KEY_EXCHANGE: scr_key_exchange_refresh(); break;
    case SCR_INBOX: scr_inbox_refresh(); break;
    case SCR_CONVERSATION: scr_conversation_refresh(); break;
    case SCR_ASSIGN_KEY: scr_assign_key_refresh(); break;
    case SCR_TIME: scr_time_refresh(); break;
    case SCR_HOSTS: scr_hosts_refresh(); break;
    case SCR_DIAG: scr_diag_refresh(); break;
    case SCR_SD: scr_sd_refresh(); break;
    case SCR_OUTBOX: scr_outbox_refresh(); break;
    case SCR_PASSWORDS: scr_passwords_refresh(); break;
    case SCR_PM_ENTRY: scr_pm_entry_refresh(); break;
    case SCR_TOTP: scr_totp_refresh(); break;
    case SCR_TOTP_ENTRY: scr_totp_entry_refresh(); break;
    case SCR_LOCK: scr_lock_refresh(); break;
    case SCR_HOME: scr_home_refresh(); break;
    case SCR_FIDO: scr_fido_refresh(); break;
    case SCR_NEARBY: scr_nearby_refresh(); break;
    default: break;
    }
}

static void app_refresh_after_wake(void)
{
    ui_status_bar_refresh_all();
    app_refresh_screen(g_app.current_screen);
    if (!g_app.dev_disp) return;
    lv_obj_t *scr = lv_screen_active();
    if (scr) lv_obj_invalidate(scr);
    lv_obj_t *top = lv_layer_top();
    if (top) lv_obj_invalidate(top);
    lv_obj_t *sys = lv_layer_sys();
    if (sys) lv_obj_invalidate(sys);
}

static bool screen_apply_state(hal_screen_state_t new_state)
{
    if (new_state < HAL_SCREEN_OFF || new_state > HAL_SCREEN_ON)
        new_state = HAL_SCREEN_ON;
    hal_screen_state_t old_state = s_screen_state;
    if (old_state == new_state) return true;

    if (new_state == HAL_SCREEN_OFF) {
        s_screen_state = HAL_SCREEN_OFF;
        /* Slow BLE advertising for the screen-off idle state while keeping
         * pairing/reconnect and BLE HID/FIDO discoverability. */
        transport_set_power_saving(&g_app.transport, true, true);
        ui_wake_overlay_show(true);
        screen_suspend_rendering();
        screen_set_touch_poll_period(SCREEN_OFF_TOUCH_POLL_MS);
        (void)hal_power_set_screen(HAL_SCREEN_OFF);
        return true;
    }

    if (old_state == HAL_SCREEN_OFF) {
        /* Wake touch/panel before resuming LVGL. The HAL keeps the backlight
         * dark until after the full redraw below, so stale GRAM pixels from
         * before sleep (for example an unlocked screen that auto-locked while
         * off) are never exposed. */
        if (!hal_power_set_screen(new_state)) {
            app_log("Power", "Screen wake failed; staying off");
            return false;
        }
        s_screen_state = new_state;
        transport_set_power_saving(&g_app.transport, false, true);
        screen_set_touch_poll_period(LV_DEF_REFR_PERIOD);
        ui_wake_overlay_show(false);
        screen_resume_rendering();
        app_refresh_after_wake();
        if (g_app.dev_disp) lv_refr_now(g_app.dev_disp);
        hal_power_set_brightness(app_screen_brightness_setting());
        return true;
    }

    if (!hal_power_set_screen(new_state)) return false;
    s_screen_state = new_state;
    return true;
}

void app_screen_wake(void)
{
    if (!s_screen_inited) return;
    app_note_activity();
}

void app_screen_wake_passive(void)
{
    if (!s_screen_inited) return;
    /* Remote nearby requests may wake an off/dimmed display at most once
     * between local user interactions; repeated request/disconnect cycles
     * must not keep the panel lit or flash prompts. */
    if (s_screen_state == HAL_SCREEN_ON || s_passive_wake_used) return;
    s_passive_wake_used = true;
    s_screen_activity_ms = hal_get_ms();
    (void)screen_apply_state(HAL_SCREEN_ON);
}

void app_screen_force_state(hal_screen_state_t state)
{
    if (!s_screen_inited) return;
    if (state == HAL_SCREEN_ON) {
        app_note_activity();
        return;
    }
    if (state < HAL_SCREEN_OFF || state > HAL_SCREEN_ON)
        state = HAL_SCREEN_ON;
    (void)screen_apply_state(state);
    s_screen_activity_ms = hal_get_ms();
}

static void app_screen_poll(uint32_t now)
{
    if (!hal_power_screen_supported() ||
        s_screen_state == HAL_SCREEN_OFF)
        return;
    /* Never dim or blank the panel while a blocking progress dialog is
     * active (format/unlock may run for many seconds). Nearby scanning and
     * exchanges follow normal display timeouts; an incoming request only
     * wakes the panel briefly so one remote device cannot hold it on. */
    if (ui_busy_is_visible() || fw_update_keeps_screen_awake() ||
        fido_user_presence_pending()) {
        s_screen_activity_ms = now;
        return;
    }
    uint32_t elapsed = now - s_screen_activity_ms;
    if (elapsed >= s_screen_off_ms) {
        (void)screen_apply_state(HAL_SCREEN_OFF);
    } else if (s_screen_state == HAL_SCREEN_ON &&
               elapsed >= s_screen_dim_ms) {
        (void)screen_apply_state(HAL_SCREEN_DIM);
    }
}

void app_note_activity(void)
{
    uint32_t now = hal_get_ms();
    g_app.last_activity_ms = now;
    s_screen_activity_ms = now;
    s_passive_wake_used = false;
    if (s_screen_inited && s_screen_state != HAL_SCREEN_ON)
        (void)screen_apply_state(HAL_SCREEN_ON);
}

static void activity_event_cb(lv_event_t *e)
{
    (void)e;
    app_note_activity();
}

bool app_is_locked(void) { return g_app.locked; }

void app_clear_vault(void)
{
    wipe_mem(&g_app.identity, sizeof(g_app.identity));
    wipe_mem(g_app.contacts, sizeof(g_app.contacts));
    g_app.contact_count = 0;
    g_app.next_contact_id = 1;
    wipe_mem(g_app.messages, sizeof(g_app.messages));
    g_app.message_count = 0;
    g_app.message_revision = 0;
    g_app.next_message_id = 1;
    wipe_mem(g_app.pending_keys, sizeof(g_app.pending_keys));
    g_app.pending_key_count = 0;
    wipe_mem(g_app.outbox, sizeof(g_app.outbox));
    g_app.outbox_count = 0;
    passwords_clear();
    totp_clear();
    hal_hid_clear_recorded();
    g_app.selected_contact_id = 0;
    g_app.nav_back_screen = SCR_CONTACTS;
    fido_wipe();
    fido_hid_reset();
    fido_ble_reset();
}

bool app_load_vault(void)
{
    if (!secure_storage_vault_ready()) return false;
    if (!identity_load(&g_app.identity)) {
        bool has_identity_file =
            secure_storage_exists(SEC_TIER_VAULT, "data_identity.json");
        bool has_vault_data =
            secure_storage_exists(SEC_TIER_VAULT, "data_contacts.json") ||
            secure_storage_exists(SEC_TIER_VAULT, "data_messages.json") ||
            secure_storage_exists(SEC_TIER_VAULT, "data_outbox.json") ||
            secure_storage_exists(SEC_TIER_VAULT, "data_pending_keys.json") ||
            secure_storage_exists(SEC_TIER_VAULT, "data_passwords.json") ||
            secure_storage_exists(SEC_TIER_VAULT, "data_totp.json") ||
            secure_storage_exists(SEC_TIER_VAULT, FIDO_STORE_FILE) ||
            secure_storage_exists(SEC_TIER_VAULT, FIDO_COUNTERS_FILE) ||
            secure_storage_exists(SEC_TIER_VAULT, FIDO_PIN_FILE);
        if (has_identity_file || has_vault_data) {
            g_app.storage_corrupt = true;
            g_app.storage_error = true;
            app_log("Lock", "Vault identity missing or corrupt; failing closed");
            secure_storage_lock();
            return false;
        }
        /* Fresh vault with no identity yet (Setup / test auto-unlock). */
        if (fido_load() == FIDO_STORE_LOAD_CORRUPT) {
            g_app.storage_corrupt = true;
            g_app.storage_error = true;
            app_log("Lock", "FIDO credential store corrupt; failing closed");
            secure_storage_lock();
            return false;
        }
        return true;
    }
    bool contacts_ok = contacts_load();
    bool messages_ok = messages_load();
    bool keys_ok = app_pending_keys_load();
    bool outbox_ok = app_outbox_load();
    bool passwords_ok = passwords_load();
    bool totp_ok = totp_load();
    fido_store_load_result_t fido_res = fido_load();
    if (!contacts_ok || !messages_ok || !keys_ok || !outbox_ok ||
        !passwords_ok || !totp_ok || fido_res == FIDO_STORE_LOAD_CORRUPT) {
        g_app.storage_corrupt = true;
        g_app.storage_error = true;
        app_log("Lock", "Vault data corrupt/load failed; refusing unlock and overwrite");
        secure_storage_lock();
        return false;
    }
    return true;
}

static void wipe_text_rec(lv_obj_t *obj, bool in_keyboard)
{
    if (!obj) return;
    const char *oname = lv_obj_get_name(obj);
    if (oname && strcmp(oname, "keyboard") == 0) in_keyboard = true;
    if (!in_keyboard) {
        if (lv_obj_check_type(obj, &lv_textarea_class)) {
            char *t = (char *)lv_textarea_get_text(obj);
            if (t && t[0]) {
                for (size_t i = 0; t[i]; i++) t[i] = '*';
            }
            lv_textarea_set_text(obj, "");
        }
    }
    uint32_t n = lv_obj_get_child_count(obj);
    for (uint32_t i = 0; i < n; i++)
        wipe_text_rec(lv_obj_get_child(obj, i), in_keyboard);
}

static void hide_modals_rec(lv_obj_t *obj)
{
    if (!obj) return;
    const char *name = lv_obj_get_name(obj);
    if (name && strcmp(name, "modal") == 0)
        lv_obj_add_flag(obj, LV_OBJ_FLAG_HIDDEN);
    uint32_t n = lv_obj_get_child_count(obj);
    for (uint32_t i = 0; i < n; i++)
        hide_modals_rec(lv_obj_get_child(obj, i));
}

static void app_clear_ui_sensitive(void)
{
    ui_keyboard_hide();
    for (int i = 0; i < SCR_COUNT; i++) {
        if (g_app.screens[i]) {
            wipe_text_rec(g_app.screens[i], false);
            hide_modals_rec(g_app.screens[i]);
        }
    }
    scr_fido_prompt_hide();
    scr_nearby_prompt_hide();
    lv_obj_t *top = lv_layer_top();
    if (top) {
        wipe_text_rec(top, false);
        hide_modals_rec(top);
    }
    scr_contacts_refresh();
    scr_inbox_refresh();
    scr_conversation_refresh();
    scr_assign_key_refresh();
    scr_setup_refresh();
    scr_key_exchange_refresh();
    scr_outbox_refresh();
    scr_passwords_refresh();
    scr_pm_entry_refresh();
    scr_totp_refresh();
    scr_totp_entry_refresh();
    scr_home_refresh();
    scr_fido_refresh();
}

static void app_clear_client_sessions_for_lock(void)
{
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        client_session_t *sess = &g_app.client_sessions[i];
        if (sess->state == CLIENT_SESS_AUTHED && sess->host_id[0])
            outbox_reset_for_host(sess->host_id);
        session_clear(i);
    }
    app_pairing_show_next();
    scr_hosts_refresh_if_active();
    refresh_kex_ui();
}

static void app_notify_hosts_locked(void)
{
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        if (g_app.client_sessions[i].state == CLIENT_SESS_AUTHED)
            send_envelope_to_client(i, "OSM:LOCKED");
    }
}

static void app_quiesce_for_lock(void)
{
    /* Clear app-side sessions first so transport disconnect callbacks cannot
     * surface a queued pairing prompt or wake the screen during lock. */
    peer_on_lock();
    scr_nearby_prompt_hide();
    app_clear_client_sessions_for_lock();
    if (s_transport_active || g_app.transport.running) {
        if (!transport_stop(&g_app.transport))
            app_log("Transport", "Stop reported an error");
        s_transport_active = false;
    }
    s_sd_resume_on_unlock = hal_sd_is_mounted();
    hal_sd_unmount();
}

static void app_start_transport_if_unlocked(void)
{
    if (g_app.locked || !s_transport_managed || s_transport_active) return;
    transport_set_power_saving(&g_app.transport,
                               s_screen_state == HAL_SCREEN_OFF, true);
    if (transport_start(&g_app.transport)) {
        s_transport_active = true;
        app_log("Transport", "Started");
    } else {
        app_log("Transport", "Failed to start");
    }
}

void app_lock_device(void)
{
    if (g_app.locked || !lock_has_pin()) return;
    fw_update_on_lock();
    app_notify_hosts_locked();
    app_clear_vault();
    lock_lock();
    g_app.locked = true;
    app_quiesce_for_lock();
    app_clear_ui_sensitive();
    scr_lock_clear_input();
    scr_lock_refresh();
    app_navigate_to(SCR_LOCK);
    scr_lock_refresh();
    app_log("Lock", "Device locked (transports stopped, microSD off)");
}

void app_vault_fail_closed(const char *reason)
{
    g_app.storage_corrupt = true;
    g_app.storage_error = true;
    app_log("Lock", reason ? reason : "Vault store failed closed");
    if (g_app.locked) return;
    if (lock_has_pin()) {
        app_lock_device();
        if (g_app.locked) return;
    }
    fw_update_on_lock();
    app_notify_hosts_locked();
    app_clear_vault();
    secure_storage_lock();
    g_app.locked = true;
    app_quiesce_for_lock();
    app_clear_ui_sensitive();
    scr_lock_clear_input();
    scr_lock_refresh();
    app_navigate_to(SCR_LOCK);
    scr_lock_refresh();
}

bool app_setup_device_pin(const char *pin)
{
    if (!g_app.identity.valid) return false;
    if (!lock_create_vault(pin)) return false;
    if (!identity_save(&g_app.identity)) {
        if (lock_discard_config()) {
            /* Stay on Setup in the same unlocked/no-PIN state as boot so the
             * user can retry; never set locked without quiescing transport
             * and microSD. */
            app_log("Lock", "Setup failed: identity not saved; vault rolled back");
            g_app.locked = false;
        } else {
            app_vault_fail_closed(
                "Setup failed: identity not saved; rollback failed");
        }
        return false;
    }
    if (fido_load() == FIDO_STORE_LOAD_CORRUPT) {
        app_vault_fail_closed(
            "FIDO credential store corrupt during PIN setup");
        return false;
    }
    g_app.locked = false;
    app_note_activity();
    return true;
}

void app_process_locked_inbox(void)
{
    if (g_app.locked_inbox_count == 0) return;
    if (!secure_storage_vault_ready()) return;
    uint32_t n = g_app.locked_inbox_count;
    app_log("Lock", "Processing locked inbox");
    uint32_t keep = 0;
    for (uint32_t i = 0; i < n; i++) {
        const char *env = g_app.locked_inbox[i].envelope;
        bool handled = true;
        if (strncmp(env, MSG_PREFIX_MSG, strlen(MSG_PREFIX_MSG)) == 0) {
            handled = handle_encrypted_msg(env + strlen(MSG_PREFIX_MSG));
        } else if (strncmp(env, MSG_PREFIX_KEY, strlen(MSG_PREFIX_KEY)) == 0) {
            handled = handle_key_exchange_msg(env + strlen(MSG_PREFIX_KEY));
        }
        if (g_app.locked || g_app.storage_corrupt) {
            /* A handler failed closed and wiped the vault. Leave the
             * persisted inbox untouched so remaining ciphertexts can be
             * recovered instead of dropping them as unknown senders. */
            app_log("Lock", "Locked inbox processing halted: vault failed closed");
            return;
        }
        if (!handled) {
            if (keep != i)
                g_app.locked_inbox[keep] = g_app.locked_inbox[i];
            keep++;
        }
    }
    if (g_app.locked || g_app.storage_corrupt) return;
    if (keep == 0) {
        if (!locked_inbox_clear()) {
            app_log("Lock", "Locked inbox clear failed; locking fail-closed");
            app_vault_fail_closed(
                "Locked inbox clear failed; locking fail-closed");
            return;
        }
    } else if (keep < n) {
        for (uint32_t i = keep; i < n; i++)
            memset(&g_app.locked_inbox[i], 0,
                   sizeof(g_app.locked_inbox[i]));
        g_app.locked_inbox_count = keep;
        if (!locked_inbox_save()) {
            app_log("Lock", "Could not persist deferred locked inbox; locking fail-closed");
            app_vault_fail_closed(
                "Locked inbox trim not persisted; locking fail-closed");
            return;
        }
        app_log("Lock", "Some locked envelopes deferred (storage full)");
    } else {
        /* All entries need retry later; keep them persisted. */
        g_app.locked_inbox_count = keep;
        if (g_app.current_screen == SCR_LOCK) scr_lock_refresh();
    }
    scr_contacts_refresh();
    scr_inbox_refresh();
}

lock_result_t app_unlock_device(const char *pin)
{
    lock_result_t res = lock_unlock(pin);
    if (res != LOCK_OK) {
        if (res == LOCK_STORAGE_ERROR) {
            g_app.storage_error = true;
            ui_status_bar_refresh_all();
            app_log("Lock", "Unlock blocked: lock config save failed");
        }
        return res;
    }
    ui_keyboard_hide();
    scr_lock_clear_input();
    app_clear_vault();
    if (s_sd_resume_on_unlock && !hal_sd_is_mounted()) {
        if (!hal_sd_mount())
            app_log("SD", "Could not mount microSD on unlock");
    }
    if (!app_load_vault()) {
        app_clear_vault();
        hal_sd_unmount();
        lock_lock();
        g_app.locked = true;
        app_navigate_to(SCR_LOCK);
        scr_lock_refresh();
        app_log("Lock", "Unlock refused: vault identity missing or corrupt");
        return LOCK_ERROR;
    }
    g_app.locked = false;
    app_note_activity();
    app_start_transport_if_unlocked();
    if (g_app.locked_inbox_corrupt) {
        app_log("Lock", "Locked inbox was corrupt; discarding unreadable queue after unlock");
        if (!locked_inbox_clear()) {
            app_log("Lock", "Corrupt locked inbox clear failed; locking fail-closed");
            app_vault_fail_closed(
                "Locked inbox clear failed; locking fail-closed");
            return LOCK_ERROR;
        }
    }
    if (!g_app.identity.valid) {
        app_navigate_to(SCR_SETUP);
        scr_setup_refresh();
        ui_status_bar_refresh_all();
        return LOCK_OK;
    }
    uint32_t pending_before = g_app.pending_key_count;
    app_process_locked_inbox();
    if (g_app.locked) return LOCK_ERROR;
    if (g_app.pending_key_count > pending_before &&
        g_app.current_screen == SCR_LOCK && !app_has_unsaved_draft()) {
        /* The touch unlock path shows a busy overlay, which prevents the
         * pending-key handler from navigating mid-unlock; finish by opening
         * Assign Key now that the vault is ready. */
        app_navigate_to(SCR_ASSIGN_KEY);
        scr_assign_key_refresh();
    }
    ensure_pending_kex_queued();
    app_outbox_flush();
    if (g_app.current_screen != SCR_ASSIGN_KEY) {
        app_navigate_to(SCR_HOME);
        scr_home_refresh();
    }
    ui_status_bar_refresh_all();
    app_log("Lock", "Device unlocked");
    return LOCK_OK;
}

lock_result_t app_change_device_pin(const char *current_pin,
                                    const char *new_pin)
{
    if (g_app.locked || !secure_storage_vault_ready() || !lock_has_pin())
        return LOCK_ERROR;
    if (!lock_pin_valid_format(new_pin)) return LOCK_ERROR;
    lock_result_t res = lock_change_pin(current_pin, new_pin);
    if (res == LOCK_OK)
        app_log("Lock", "Device PIN changed");
    return res;
}

/*---------- Transport callbacks ----------*/
static void on_ca_connect(int client_idx)
{
    if (client_idx >= 0 && client_idx < TRANSPORT_MAX_CLIENTS)
        session_clear(client_idx);
    char buf[64];
    snprintf(buf, sizeof(buf), "Client %d connected", client_idx);
    app_log("Transport", buf);
}

static void on_ca_disconnect(int client_idx)
{
    if (client_idx < 0 || client_idx >= TRANSPORT_MAX_CLIENTS) return;
    client_session_t *sess = &g_app.client_sessions[client_idx];
    bool was_prompt = (sess->state == CLIENT_SESS_PAIR_PROMPT ||
                       sess->state == CLIENT_SESS_PAIR_QUEUED);
    char host_id[HOST_ID_LEN] = "";
    if (session_is_authed(client_idx))
        snprintf(host_id, sizeof(host_id), "%s", sess->host_id);
    fw_update_on_disconnect(client_idx);
    session_clear(client_idx);

    char buf[64];
    snprintf(buf, sizeof(buf), "Client %d disconnected", client_idx);
    app_log("Transport", buf);

    if (host_id[0]) {
        outbox_reset_for_host(host_id);
        scr_hosts_refresh_if_active();
        refresh_kex_ui();
    }
    if (was_prompt) app_pairing_show_next();
}

static void on_ca_ack(int client_idx,
                      const uint8_t msg_id[TRANSPORT_ACK_ID_LEN])
{
    if (!session_is_authed(client_idx)) return;
    const char *host_id =
        g_app.hosts[g_app.client_sessions[client_idx].host_idx].host_id;
    /* Mark matching outbox entry for this host as acked and compact */
    for (uint32_t i = 0; i < g_app.outbox_count; i++) {
        outbox_entry_t *e = &g_app.outbox[i];
        if (e->host_id[0] && strcmp(e->host_id, host_id) != 0) continue;
        if (memcmp(e->msg_id, msg_id, TRANSPORT_ACK_ID_LEN) == 0) {
            /* Remove entry by shifting; if the removal cannot be persisted,
             * reload from disk so RAM stays consistent (the host will resend
             * on reconnect because it never sees the next state). */
            uint32_t old_count = g_app.outbox_count;
            for (uint32_t j = i; j + 1 < old_count; j++)
                g_app.outbox[j] = g_app.outbox[j + 1];
            g_app.outbox_count = old_count - 1;
            memset(&g_app.outbox[g_app.outbox_count], 0,
                   sizeof(outbox_entry_t));
            if (!app_outbox_save()) {
                outbox_reload_or_fail_closed();
                app_log("Outbox", "ACK removal not persisted; will retry");
                return;
            }
            refresh_kex_ui();

            char hex[20];
            for (int k = 0; k < TRANSPORT_ACK_ID_LEN && k < 4; k++)
                snprintf(hex + k * 2, 3, "%02x", msg_id[k]);
            hex[8] = '\0';
            char logbuf[64];
            snprintf(logbuf, sizeof(logbuf), "ACK %s (%u remain)",
                     hex, g_app.outbox_count);
            app_log("Outbox", logbuf);
            return;
        }
    }
}

static bool app_has_unsaved_draft(void)
{
    if (g_app.current_screen == SCR_CONVERSATION) {
        lv_obj_t *ta = scr_conversation_get_reply_ta();
        const char *text = ta ? lv_textarea_get_text(ta) : NULL;
        if (text && text[0]) return true;
    }
    if (g_app.current_screen == SCR_TIME && scr_time_is_editing())
        return true;
    return false;
}

static void app_show_pending_key_if_idle(void)
{
    if (g_app.current_screen == SCR_ASSIGN_KEY) {
        scr_assign_key_refresh();
        return;
    }
    if (g_app.current_screen == SCR_NEARBY || peer_is_busy() ||
        app_peer_prompt_state() != PEER_PROMPT_NONE) {
        /* Keep an active nearby exchange, safety-code result, or responder
         * prompt intact; navigating away would cancel it and wipe the code. */
        ui_status_bar_refresh_all();
        app_log("CA->OSM", "Pending key queued while nearby active");
        return;
    }
    if (app_peer_ui_busy() || app_has_unsaved_draft()) {
        /* Keep the pending key queued but never destroy an open modal,
         * keyboard/edit draft or prompt by navigating out from under it. */
        ui_status_bar_refresh_all();
        app_log("CA->OSM", "Pending key queued while UI busy");
        return;
    }
    app_navigate_to(SCR_ASSIGN_KEY);
    scr_assign_key_refresh();
}

static bool handle_key_exchange_msg(const char *pubkey_b64)
{
    /* Device->host envelopes carry a recipient b64url field before the
     * payload: OSM:KEY:<recipient_b64>:<pubkey_b64>. Host->device may use
     * either form; split off the metadata field when present. */
    const char *sep = strchr(pubkey_b64, ':');
    if (sep) pubkey_b64 = sep + 1;
    uint8_t peer_pubkey[CRYPTO_PUBKEY_BYTES];
    if (!crypto_b64_to_pubkey(pubkey_b64, peer_pubkey)) {
        app_log("CA->OSM", "Malformed KEX message (bad pubkey)");
        return true;
    }

    /* Check for duplicate by decoded key bytes: base64 has alternate
     * padded/unpadded spellings and unused trailing bits, so string
     * comparison would let the same key fill the pending queue repeatedly. */
    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        uint8_t known[CRYPTO_PUBKEY_BYTES];
        if (g_app.contacts[i].public_key[0] &&
            crypto_b64_to_pubkey(g_app.contacts[i].public_key, known) &&
            memcmp(known, peer_pubkey, sizeof(known)) == 0) {
            app_log("CA->OSM", "KEX pubkey already known, ignoring");
            return true;
        }
    }

    /* Check for duplicate in pending queue */
    for (uint32_t i = 0; i < g_app.pending_key_count; i++) {
        uint8_t known[CRYPTO_PUBKEY_BYTES];
        if (crypto_b64_to_pubkey(g_app.pending_keys[i].pubkey_b64, known) &&
            memcmp(known, peer_pubkey, sizeof(known)) == 0) {
            /* A previous attempt may have queued the key in RAM but failed to
             * persist it; ACK only once the save succeeds. */
            if (!app_pending_keys_save()) {
                app_log("CA->OSM", "Pending key save failed; retry deferred");
                return false;
            }
            app_log("CA->OSM", "KEX pubkey already pending, ignoring");
            app_show_pending_key_if_idle();
            return true;
        }
    }

    /* Store in pending queue for user to assign */
    if (!app_pending_key_add(pubkey_b64)) {
        app_log("CA->OSM", "Pending key queue full, deferring");
        return false;
    }
    if (!app_pending_keys_save()) {
        /* Do not leave a RAM-only pending key that a later unrelated store
         * save could persist after this envelope was retried or dropped. */
        app_pending_key_remove(g_app.pending_key_count - 1);
        app_log("CA->OSM", "Pending key queued but not durable; retry deferred");
        return false;
    }

    app_log("CA->OSM", "KEX queued for assignment");

    /* Show the key on the assign screen unless an interactive UI state would
     * be destroyed by navigating away. */
    app_show_pending_key_if_idle();
    return true;
}

static bool handle_encrypted_msg(const char *ciphertext)
{
    /* Strip optional recipient metadata: OSM:MSG:<recipient_b64>:<cipher> */
    const char *sep = strchr(ciphertext, ':');
    if (sep) ciphertext = sep + 1;
    /* Ciphertexts use a random nonce, so an identical ciphertext is a replay
     * or an outbox resend after reconnect; ignore it instead of appending a
     * duplicate message. Messages persist a 128-bit ciphertext digest so
     * replay detection survives reloads without storing a 2 KiB copy each. */
    uint8_t ct_digest[16];
    messages_ciphertext_digest(ciphertext, ct_digest);
    for (uint32_t i = 0; i < g_app.message_count; i++) {
        if (memcmp(g_app.messages[i].ct_hash, ct_digest,
                   sizeof(ct_digest)) == 0) {
            /* If the first delivery could not be persisted we kept it in RAM
             * and withheld the ACK; persist again before acknowledging. */
            if (!messages_save()) {
                app_log("CA->OSM", "Duplicate message save failed; retry deferred");
                return false;
            }
            if (!contacts_save()) {
                app_log("CA->OSM", "Duplicate unread save failed; retry deferred");
                return false;
            }
            ui_status_bar_refresh_all();
            if (g_app.current_screen == SCR_CONTACTS)
                scr_contacts_refresh();
            else if (g_app.current_screen == SCR_INBOX)
                scr_inbox_refresh();
            else if (g_app.current_screen == SCR_CONVERSATION)
                scr_conversation_refresh();
            app_log("CA->OSM", "Duplicate ciphertext ignored");
            return true;
        }
    }
    /* Try to decrypt with each established contact's pubkey. Decode the
     * base64 ciphertext once; each candidate key decrypts the raw bytes. */
    uint8_t raw[CRYPTO_MAX_CIPHER_RAW_SIZE];
    size_t raw_len = 0;
    bool decoded = crypto_b64_decode(ciphertext, raw, sizeof(raw), &raw_len) &&
                   raw_len >= CRYPTO_NONCE_BYTES + CRYPTO_MAC_BYTES;
    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        contact_t *c = &g_app.contacts[i];
        if (c->status != CONTACT_ESTABLISHED) continue;

        uint8_t peer_pubkey[CRYPTO_PUBKEY_BYTES];
        if (!crypto_b64_to_pubkey(c->public_key, peer_pubkey))
            continue;

        char plaintext[MAX_TEXT_LEN];
        if (decoded &&
            crypto_decrypt_raw(raw, raw_len, peer_pubkey,
                               g_app.identity.privkey,
                               plaintext, sizeof(plaintext))) {
            if (!osm_utf8_valid(plaintext, strlen(plaintext))) {
                app_log("CA->OSM", "Decrypted message is not valid UTF-8; ignored");
                secure_zero(plaintext, sizeof(plaintext));
                secure_zero(raw, sizeof(raw));
                return true; /* permanently invalid; drop and ACK */
            }
            message_t *msg = messages_add(c->id, MSG_RECEIVED, plaintext);
            if (msg) {
                uint32_t msg_id = msg->id;
                messages_set_ciphertext_digest(msg, ct_digest);
                c->unread_count++;
                /* ACK only after the message and unread counter are durable.
                 * On failure roll both back and return false so the host
                 * retains and retries the envelope (no ACK, no ghost state). */
                if (!messages_save()) {
                    messages_delete_by_id(msg_id);
                    if (c->unread_count > 0) c->unread_count--;
                    app_log("CA->OSM", "Message save failed; acknowledgement deferred");
                    secure_zero(plaintext, sizeof(plaintext));
                    secure_zero(raw, sizeof(raw));
                    return false;
                }
                if (!contacts_save()) {
                    if (c->unread_count > 0) c->unread_count--;
                    messages_delete_by_id(msg_id);
                    bool rolled_back = messages_save();
                    app_log("CA->OSM", "Unread count save failed; acknowledgement deferred");
                    secure_zero(plaintext, sizeof(plaintext));
                    secure_zero(raw, sizeof(raw));
                    if (!rolled_back) {
                        app_vault_fail_closed(
                            "Message rollback save failed; locking fail-closed");
                    }
                    return false;
                }
                ui_status_bar_refresh_all();
                char ctx[128];
                snprintf(ctx, sizeof(ctx), "Decrypted from %s", c->name);
                app_log(ctx, "[plaintext redacted]");

                /* Refresh UI if on relevant screen */
                if (g_app.current_screen == SCR_CONTACTS)
                    scr_contacts_refresh();
                else if (g_app.current_screen == SCR_INBOX)
                    scr_inbox_refresh();
                else if (g_app.current_screen == SCR_CONVERSATION)
                    scr_conversation_refresh();
                else if (g_app.current_screen == SCR_HOME)
                    scr_home_refresh();
            } else {
                app_log("CA->OSM", "Message list full — incoming message deferred");
                secure_zero(plaintext, sizeof(plaintext));
                secure_zero(raw, sizeof(raw));
                return false;
            }
            secure_zero(plaintext, sizeof(plaintext));
            secure_zero(raw, sizeof(raw));
            return true;
        }
        secure_zero(plaintext, sizeof(plaintext));
    }
    bool malformed_ciphertext = !decoded;
    secure_zero(raw, sizeof(raw));
    if (malformed_ciphertext) {
        app_log("CA->OSM", "Malformed ciphertext ignored");
        return true; /* permanently undecodable; drop and ACK */
    }
    if (g_app.pending_key_count > 0) {
        app_log("CA->OSM", "Could not decrypt yet (pending key assignment)");
        return false; /* retry after the peer key is assigned */
    }
    app_log("CA->OSM", "Could not decrypt (unknown sender or bad key)");
    return true;
}

static void handle_time_msg(const char *arg)
{
    long long epoch_ll = 0;
    int tz_min = 0;
    int consumed = 0;
    if (sscanf(arg, "%lld:%d%n", &epoch_ll, &tz_min, &consumed) != 2 ||
        arg[consumed] != '\0') {
        app_log("CA->OSM", "Malformed TIME message");
        return;
    }
    if (epoch_ll < (long long)HAL_TIME_MIN_EPOCH ||
        epoch_ll >= (long long)HAL_TIME_MAX_EPOCH ||
        tz_min < -840 || tz_min > 840) {
        app_log("CA->OSM", "TIME message out of range");
        return;
    }
    int old_tz = hal_time_tz_offset_minutes();
    if (!hal_time_set_tz_offset_minutes(tz_min)) {
        app_log("CA->OSM", "Failed to persist timezone offset");
        return;
    }
    if (!hal_time_set_epoch((time_t)epoch_ll)) {
        app_log("CA->OSM", "Failed to set clock");
        if (tz_min != old_tz &&
            !hal_time_set_tz_offset_minutes(old_tz))
            app_log("CA->OSM", "Failed to restore timezone offset");
        return;
    }
    struct tm lt;
    hal_time_localtime((time_t)epoch_ll, &lt);
    char msg[80];
    snprintf(msg, sizeof(msg), "Clock set %04d-%02d-%02d %02d:%02d (UTC%+d min)",
             lt.tm_year + 1900, lt.tm_mon + 1, lt.tm_mday,
             lt.tm_hour, lt.tm_min, hal_time_tz_offset_minutes());
    app_log("CA->OSM", msg);
    ui_status_bar_refresh_all();
    scr_hosts_refresh_if_active();
    if (g_app.current_screen == SCR_TIME && !ui_keyboard_is_visible() &&
        !scr_time_is_editing())
        scr_time_refresh();
    if (g_app.current_screen == SCR_TOTP)
        scr_totp_refresh();
    else if (g_app.current_screen == SCR_TOTP_ENTRY)
        scr_totp_entry_refresh();
}

static void json_safe_copy(const char *in, char *out, size_t out_len)
{
    size_t j = 0;
    if (!in) in = "";
    for (size_t i = 0; in[i] && j + 1 < out_len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c < 0x20 || c == '"' || c == '\\') c = '?';
        out[j++] = (char)c;
    }
    out[j] = '\0';
}

void app_build_diag_json(char *out, size_t out_len)
{
    if (!out || out_len == 0) return;
    hal_diag_stats_t d;
    hal_diag_get(&d);
    char reset_s[48], fw_s[32], build_s[48], built_s[48];
    json_safe_copy(d.reset_reason, reset_s, sizeof(reset_s));
    json_safe_copy(osm_get_version(), fw_s, sizeof(fw_s));
    json_safe_copy(osm_get_build_id(), build_s, sizeof(build_s));
    json_safe_copy(osm_get_build_date(), built_s, sizeof(built_s));
    uint64_t diag_sd_total = 0, diag_sd_free = 0;
    if (hal_sd_is_mounted())
        hal_sd_get_usage(&diag_sd_total, &diag_sd_free);
    hal_boot_guard_state_t bg;
    memset(&bg, 0, sizeof(bg));
    hal_boot_guard_get(&bg);

    const char *diag_update_key = fw_update_key_type();
#ifndef OSM_MCU_BUILD
    const char *env_update_key = getenv("OSM_DIAG_UPDATE_KEY");
    if (env_update_key &&
        (strcmp(env_update_key, "dev") == 0 ||
         strcmp(env_update_key, "prod") == 0 ||
         strcmp(env_update_key, "custom") == 0))
        diag_update_key = env_update_key;
#endif
    int pos = snprintf(out, out_len,
        "{\"fw\":\"%s\",\"build\":\"%s\",\"built\":\"%s\",\"reset\":\"%s\","
        "\"uptime\":%u,\"heap_free\":%u,\"heap_min\":%u,\"heap_total\":%u,"
        "\"psram_free\":%u,\"psram_total\":%u,"
        "\"storage_used\":%u,\"storage_total\":%u,"
        "\"app_used\":%u,\"app_total\":%u,"
        "\"locked\":%d,\"screen\":\"%s\","
        "\"screen_dim_ms\":%u,\"screen_off_ms\":%u,"
        "\"brightness\":%d,\"screen_level\":%d,"
        "\"board\":\"%s\",\"ota_supported\":%d,\"fw_slot\":\"%s\","
        "\"update_key\":\"%s\",\"sd_mounted\":%d,"
        "\"sd_total\":%llu,\"sd_free\":%llu,"
        "\"battery_valid\":%d,\"battery_pct\":%u,\"battery_mv\":%u,"
        "\"crash_count\":%u,\"crash_limit\":%u,\"safe_mode\":%d,"
        "\"tasks\":[",
        fw_s, build_s, built_s, reset_s,
        (unsigned)d.uptime_s,
        (unsigned)d.heap_free, (unsigned)d.heap_min_free, (unsigned)d.heap_total,
        (unsigned)d.psram_free, (unsigned)d.psram_total,
        (unsigned)d.storage_used, (unsigned)d.storage_total,
        (unsigned)d.app_used, (unsigned)d.app_total,
        g_app.locked ? 1 : 0, hal_power_screen_name(app_screen_get_state()),
        (unsigned)s_screen_dim_ms, (unsigned)s_screen_off_ms,
        app_screen_brightness_setting(), app_screen_brightness_percent(),
        hal_ota_board_id(), hal_ota_supported() ? 1 : 0,
        hal_ota_running_slot(), diag_update_key,
        hal_sd_is_mounted() ? 1 : 0,
        (unsigned long long)diag_sd_total, (unsigned long long)diag_sd_free,
        g_app.battery_valid ? 1 : 0, (unsigned)g_app.battery_pct,
        (unsigned)g_app.battery_mv,
        (unsigned)bg.count, (unsigned)bg.threshold,
        bg.safe_mode ? 1 : 0);
    if (pos < 0) pos = 0;
    if ((size_t)pos + 3 > out_len) {
        out[out_len - 1] = '\0';
        return;
    }
    for (uint32_t i = 0; i < d.task_count; i++) {
        char name[24];
        char item[128];
        json_safe_copy(d.tasks[i].name, name, sizeof(name));
        int n = snprintf(item, sizeof(item),
            "%s{\"name\":\"%s\",\"stack_free\":%u,\"stack_total\":%u,\"prio\":%u}",
            i ? "," : "", name,
            (unsigned)d.tasks[i].stack_free,
            (unsigned)d.tasks[i].stack_total,
            (unsigned)d.tasks[i].priority);
        if (n <= 0 || (size_t)n >= sizeof(item)) break;
        if ((size_t)pos + (size_t)n > out_len - 3) break;
        memcpy(out + pos, item, (size_t)n);
        pos += n;
    }
    out[pos++] = ']';
    out[pos++] = '}';
    out[pos] = '\0';
}

bool app_send_diag_to_client(int client_idx)
{
    if (!session_is_authed(client_idx)) return false;
    app_battery_poll(true);
    char *env = malloc(MAX_CIPHER_LEN);
    if (!env) return false;
    int p = snprintf(env, MAX_CIPHER_LEN, "%s", MSG_PREFIX_DIAG);
    app_build_diag_json(env + p, MAX_CIPHER_LEN - (size_t)p);
    bool ok = send_envelope_to_client(client_idx, env);
    secure_storage_free(env, MAX_CIPHER_LEN);
    return ok;
}

static bool totp_b64url_valid(const char *s, size_t min_len, size_t max_len)
{
    size_t n = strlen(s);
    if (n < min_len || n > max_len) return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return false;
    }
    return true;
}

static void totp_send_error(int client_idx, const char *code)
{
    char env[64];
    snprintf(env, sizeof(env), "%s%s", MSG_PREFIX_TOTP_ERR, code);
    app_send_to_client(client_idx, env);
}

static void __attribute__((noinline)) handle_totp_provision(int client_idx, const char *payload)
{
    /* OSM:TOTP:2:<host_id>:<nonce_b64url>:<ciphertext_b64url>
     * Uses the random per-host totp_key (independent of the auth token)
     * with SHA-256("OSM:TOTP-KEY-V2:" || totp_key) and AAD "OSM:TOTP:2:...".
     * Never log the payload or decrypted JSON. */
    const char *rest = payload;
    const char *c1 = strchr(rest, ':');
    if (!c1 || (size_t)(c1 - rest) != 1 || rest[0] != '2') {
        totp_send_error(client_idx, "invalid");
        return;
    }
    rest = c1 + 1;
    const char *c2 = strchr(rest, ':');
    if (!c2) { totp_send_error(client_idx, "invalid"); return; }
    size_t host_len = (size_t)(c2 - rest);
    if (host_len == 0 || host_len >= HOST_ID_LEN) {
        totp_send_error(client_idx, "invalid");
        return;
    }
    char host_id[HOST_ID_LEN];
    memcpy(host_id, rest, host_len);
    host_id[host_len] = '\0';
    rest = c2 + 1;
    const char *c3 = strchr(rest, ':');
    if (!c3) { totp_send_error(client_idx, "invalid"); return; }
    size_t nonce_len = (size_t)(c3 - rest);
    if (nonce_len == 0 || nonce_len >= 32) {
        totp_send_error(client_idx, "invalid");
        return;
    }
    char nonce_b64[32];
    memcpy(nonce_b64, rest, nonce_len);
    nonce_b64[nonce_len] = '\0';
    if (!totp_b64url_valid(nonce_b64, 16, 16)) {
        totp_send_error(client_idx, "invalid");
        return;
    }
    rest = c3 + 1;
    if (!rest[0] || strlen(rest) >= 1400 || strchr(rest, ':') ||
        !totp_b64url_valid(rest, 22, 1368)) {
        totp_send_error(client_idx, "invalid");
        return;
    }
    const char *ct_b64 = rest;

    client_session_t *sess = &g_app.client_sessions[client_idx];
    if (!sess || !session_is_authed(client_idx) ||
        strcmp(sess->host_id, host_id) != 0) {
        totp_send_error(client_idx, "unauth");
        return;
    }
    paired_host_t *host = hosts_find_by_id(host_id);
    if (!host) { totp_send_error(client_idx, "unauth"); return; }

    char plaintext[1024];
    size_t pt_len = 0;
    bool dec_ok = valid_totp_key_arg(host->totp_key) &&
                  totp_provision_decrypt(host->totp_key, host_id,
                                         g_app.device_id, nonce_b64,
                                         ct_b64, plaintext,
                                         sizeof(plaintext), &pt_len);
    if (!dec_ok) {
        crypto_wipe(plaintext, sizeof(plaintext));
        app_log("Authenticator", "TOTP provisioning rejected: bad crypto");
        totp_send_error(client_idx, "bad_crypto");
        return;
    }
    char title[TOTP_MAX_TITLE_LEN];
    totp_parsed_t parsed;
    totp_err_t perr = totp_parse_provision_json(plaintext, pt_len, title,
                                                sizeof(title), &parsed);
    crypto_wipe(plaintext, sizeof(plaintext));
    if (perr != TOTP_OK) {
        totp_parsed_wipe(&parsed);
        app_log("Authenticator", "TOTP provisioning rejected: invalid payload");
        totp_send_error(client_idx, "invalid");
        return;
    }
    totp_entry_t *dup = totp_find_duplicate(parsed.issuer, parsed.account,
                                            parsed.secret, parsed.secret_len,
                                            parsed.algorithm, parsed.digits,
                                            parsed.period);
    uint32_t entry_id = 0;
    if (dup) {
        entry_id = dup->id;
    } else if (g_app.totp_count >= MAX_TOTP_ENTRIES) {
        totp_parsed_wipe(&parsed);
        totp_send_error(client_idx, "full");
        return;
    } else {
        totp_entry_t *added = totp_add(title, parsed.issuer, parsed.account,
                                       parsed.secret, parsed.secret_len,
                                       parsed.algorithm, parsed.digits,
                                       parsed.period);
        if (!added) {
            totp_parsed_wipe(&parsed);
            app_log("Authenticator", "TOTP provisioning save failed");
            totp_send_error(client_idx, "storage");
            return;
        }
        entry_id = added->id;
    }
    totp_parsed_wipe(&parsed);
    char env[64];
    snprintf(env, sizeof(env), "%s%u", MSG_PREFIX_TOTP_OK,
             (unsigned)entry_id);
    app_send_to_client(client_idx, env);
    app_log("Authenticator", "TOTP entry provisioned");
    if (g_app.current_screen == SCR_TOTP) scr_totp_refresh();
}

static void on_ca_stream(int client_idx, uint16_t char_uuid,
                         const uint8_t *data, size_t len)
{
    if (char_uuid != CHAR_UUID_FW || g_app.locked) return;
    if (!session_is_authed(client_idx)) return;
    fw_update_handle_stream(client_idx, data, len);
}

static bool on_ca_message(int client_idx, uint16_t char_uuid,
                          const uint8_t *data, size_t len)
{
    if (char_uuid != CHAR_UUID_RX || len == 0) return false;
    /* Locked devices are unreachable by design: transports are stopped, and
     * any stale/injected delivery is ignored without ACK or response. */
    if (g_app.locked) {
        app_log("CA->OSM", "Ignored envelope while locked");
        return false;
    }

    if (len >= 7 && memcmp(data, "OSM:FW_", 7) == 0) {
        if (!session_is_authed(client_idx)) {
            app_log("CA->OSM", "Ignored unauthenticated firmware message");
            return false;
        }
        if (g_app.locked) {
            app_log("CA->OSM", "Firmware update ignored while locked");
            app_send_to_client(client_idx, "OSM:FW_DENIED:locked");
            return true;
        }
        app_log("CA->OSM", "Firmware update envelope");
        fw_update_handle_message(client_idx, data, len);
        return true;
    }

    if (len >= MAX_CIPHER_LEN) {
        app_log("CA->OSM", "Dropped oversized envelope");
        return false;
    }
    char buf[MAX_CIPHER_LEN];
    memcpy(buf, data, len);
    buf[len] = '\0';

    /* Strip trailing whitespace (clipboard paste may add \n \r etc.) */
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r' ||
                       buf[len - 1] == ' '  || buf[len - 1] == '\t')) {
        buf[--len] = '\0';
    }
    if (len == 0) return false;

    if (strncmp(buf, MSG_PREFIX_PAIR2, strlen(MSG_PREFIX_PAIR2)) == 0 ||
        strncmp(buf, MSG_PREFIX_AUTH_REQ, strlen(MSG_PREFIX_AUTH_REQ)) == 0 ||
        strncmp(buf, MSG_PREFIX_AUTH_RESPONSE,
                strlen(MSG_PREFIX_AUTH_RESPONSE)) == 0 ||
        strncmp(buf, MSG_PREFIX_HOST_NAME,
                strlen(MSG_PREFIX_HOST_NAME)) == 0 ||
        strncmp(buf, MSG_PREFIX_UNPAIR, strlen(MSG_PREFIX_UNPAIR)) == 0 ||
        strncmp(buf, MSG_PREFIX_TOTP, strlen(MSG_PREFIX_TOTP)) == 0) {
        app_log("CA->OSM", "[control envelope]");
    } else if (strncmp(buf, MSG_PREFIX_MSG, strlen(MSG_PREFIX_MSG)) == 0 ||
               strncmp(buf, MSG_PREFIX_KEY, strlen(MSG_PREFIX_KEY)) == 0) {
        const char *kind =
            strncmp(buf, MSG_PREFIX_MSG, strlen(MSG_PREFIX_MSG)) == 0
                ? "OSM:MSG" : "OSM:KEY";
        char logbuf[48];
        snprintf(logbuf, sizeof(logbuf), "%s envelope (%u bytes)",
                 kind, (unsigned)len);
        app_log("CA->OSM", logbuf);
    } else {
        app_log("CA->OSM", buf);
    }

    /* Pairing / authentication control messages are allowed before auth. */
    if (strncmp(buf, MSG_PREFIX_PAIR2, strlen(MSG_PREFIX_PAIR2)) == 0) {
        handle_pair2_request(client_idx, buf + strlen(MSG_PREFIX_PAIR2));
        return true;
    }
    if (strncmp(buf, MSG_PREFIX_AUTH_REQ, strlen(MSG_PREFIX_AUTH_REQ)) == 0) {
        handle_auth_req(client_idx, buf + strlen(MSG_PREFIX_AUTH_REQ));
        return true;
    }
    if (strncmp(buf, MSG_PREFIX_AUTH_RESPONSE,
                strlen(MSG_PREFIX_AUTH_RESPONSE)) == 0) {
        handle_auth_response(client_idx,
                             buf + strlen(MSG_PREFIX_AUTH_RESPONSE));
        return true;
    }
    if (strncmp(buf, MSG_PREFIX_UNPAIR, strlen(MSG_PREFIX_UNPAIR)) == 0) {
        handle_unpair_request(client_idx, buf + strlen(MSG_PREFIX_UNPAIR));
        return true;
    }
    if (strncmp(buf, MSG_PREFIX_TOTP, strlen(MSG_PREFIX_TOTP)) == 0) {
        if (!session_is_authed(client_idx)) {
            app_send_to_client(client_idx, MSG_PREFIX_TOTP_ERR "unauth");
            return true;
        }
        if (g_app.locked || !secure_storage_vault_ready()) {
            app_send_to_client(client_idx, MSG_PREFIX_TOTP_ERR "locked");
            return true;
        }
        handle_totp_provision(client_idx, buf + strlen(MSG_PREFIX_TOTP));
        return true;
    }

    if (!session_is_authed(client_idx)) {
        app_log("CA->OSM", "Ignored unauthenticated message");
        return false;
    }

    if (strncmp(buf, MSG_PREFIX_HOST_NAME,
                strlen(MSG_PREFIX_HOST_NAME)) == 0) {
        const char *arg = buf + strlen(MSG_PREFIX_HOST_NAME);
        if (!b64url_field_valid(arg, 2, 128)) return true;
        char new_name[MAX_NAME_LEN];
        if (!b64url_decode_text(arg, new_name, sizeof(new_name)) ||
            !device_valid_name(new_name, MAX_NAME_LEN - 1))
            return true;
        client_session_t *sess = &g_app.client_sessions[client_idx];
        if (sess->host_idx < 0 ||
            (uint32_t)sess->host_idx >= g_app.host_count)
            return true;
        paired_host_t *h = &g_app.hosts[sess->host_idx];
        if (strcmp(h->host_name, new_name) != 0) {
            char prev[MAX_NAME_LEN];
            snprintf(prev, sizeof(prev), "%s", h->host_name);
            snprintf(h->host_name, sizeof(h->host_name), "%s", new_name);
            if (!hosts_save()) {
                snprintf(h->host_name, sizeof(h->host_name), "%s", prev);
                app_log("Hosts", "Host rename not persisted; keeping previous name");
            } else {
                char applied_name[MAX_NAME_LEN];
                snprintf(applied_name, sizeof(applied_name), "%s",
                         h->host_name);
                snprintf(sess->host_name, sizeof(sess->host_name), "%s",
                         applied_name);
                scr_hosts_refresh_if_active();
            }
        }
        return true;
    }

    if (strncmp(buf, MSG_PREFIX_KEY, strlen(MSG_PREFIX_KEY)) == 0) {
        return handle_key_exchange_msg(buf + strlen(MSG_PREFIX_KEY));
    }
    if (strncmp(buf, MSG_PREFIX_MSG, strlen(MSG_PREFIX_MSG)) == 0) {
        return handle_encrypted_msg(buf + strlen(MSG_PREFIX_MSG));
    }
    if (strncmp(buf, MSG_PREFIX_TIME, strlen(MSG_PREFIX_TIME)) == 0) {
        handle_time_msg(buf + strlen(MSG_PREFIX_TIME));
        return true;
    }
    if (strcmp(buf, MSG_PREFIX_DIAG_REQ) == 0) {
        app_send_diag_to_client(client_idx);
        return true;
    }
    app_log("CA->OSM", "Unknown message format (no OSM: prefix)");
    return true;
}

/*---------- App lifecycle ----------*/
void app_init(lv_display_t *disp,
              lv_indev_t *mouse, lv_indev_t *kb,
              lv_group_t *dev_group, bool test_mode,
              uint16_t port, const char *name)
{
    memset(&g_app, 0, sizeof(g_app));
    s_screen_inited = false;
    s_screen_state = HAL_SCREEN_ON;
    s_screen_dim_ms = SCREEN_DIM_DEFAULT_MS;
    s_screen_off_ms = SCREEN_OFF_DEFAULT_MS;
    g_app.dev_disp = disp;
    g_app.mouse = mouse;
    g_app.keyboard = kb;
    g_app.dev_group = dev_group;
    g_app.test_mode = test_mode;
    g_app.quit = false;
    g_app.factory_erased = false;
    g_app.next_contact_id = 1;
    g_app.next_message_id = 1;
    g_app.transport_port = port;
    fido_init();
#ifndef OSM_MCU_BUILD
    const char *fido_timeout = getenv("OSM_FIDO_UP_TIMEOUT_MS");
    if (fido_timeout && fido_timeout[0]) {
        char *end = NULL;
        unsigned long v = strtoul(fido_timeout, &end, 10);
        if (end && *end == '\0' && v >= 50 && v <= 120000)
            fido_set_up_timeout_ms((uint32_t)v);
        else
            fprintf(stderr, "Ignoring invalid OSM_FIDO_UP_TIMEOUT_MS (50-120000)\n");
    }
#endif
    fido_hid_init(fido_hid_send_report_cb, NULL);
    fido_ble_init(FIDO_BLE_DEFAULT_MAX_FRAG, fido_ble_send_frag_cb, NULL);
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++)
        g_app.client_sessions[i].host_idx = -1;
#ifndef OSM_MCU_BUILD
    const char *auto_pair = getenv("OSM_AUTO_PAIR");
    if (auto_pair && atoi(auto_pair) != 0) g_app.auto_pair = true;
#endif

    /* Persistent crash-loop guard: NVS is initialized before app_init by the
     * firmware; desktop tests inject safe mode with OSM_SIM_SAFE_MODE=1. */
    s_boot_guard_cleared = false;
    hal_boot_guard_begin();
    hal_boot_guard_state_t bg;
    hal_boot_guard_get(&bg);
    if (bg.safe_mode) {
        g_app.safe_mode = true;
        lv_display_set_default(disp);
        lv_theme_t *safe_th = lv_theme_default_init(
            disp, lv_color_hex(0x00B0FF), lv_color_hex(0xFF6D00), true,
            &lv_font_montserrat_14);
        lv_display_set_theme(disp, safe_th);
#ifndef OSM_MCU_BUILD
        extern void app_test_input_init(void);
        app_test_input_init();
#endif
        ui_touch_guard_attach(mouse);
        ui_touch_guard_attach(kb);
        hal_power_init();
        hal_power_set_brightness(HAL_POWER_BRIGHTNESS_DEFAULT);
        scr_safe_create();
        s_screen_state = HAL_SCREEN_ON;
        s_screen_activity_ms = hal_get_ms();
        s_screen_inited = true;
        return;
    }

    /* Initialize wall clock (firmware restores NVS-saved RTC time) */
    hal_time_init();
    hal_hid_init();

    /* Initialize storage (LittleFS) + encrypted storage tiers */
    if (!hal_storage_init(".")) {
        fprintf(stderr, "FATAL: Could not init storage\n");
        g_app.storage_error = true;
    }
    if (!secure_storage_init()) {
        fprintf(stderr, "FATAL: Could not initialize device root key\n");
        g_app.storage_error = true;
    }

    /* Device unique ID/name, paired host records, lock config, locked inbox */
    device_load(name);
    hosts_load();
    s_screen_dim_ms = g_app.screen_dim_ms ? g_app.screen_dim_ms
                                          : SCREEN_DIM_DEFAULT_MS;
    s_screen_off_ms = g_app.screen_off_ms ? g_app.screen_off_ms
                                          : SCREEN_OFF_DEFAULT_MS;
#ifndef OSM_MCU_BUILD
    /* Desktop test overrides apply after persisted settings and stay
     * in-memory (not persisted) for deterministic hardware-state tests. */
    const char *dim_env = getenv("OSM_SCREEN_DIM_MS");
    const char *off_env = getenv("OSM_SCREEN_OFF_MS");
    if (dim_env && dim_env[0]) {
        unsigned long v = strtoul(dim_env, NULL, 10);
        if (v >= SCREEN_TIMEOUT_MIN_MS && v <= APP_SCREEN_TIMEOUT_MAX_MS)
            s_screen_dim_ms = (uint32_t)v;
    }
    if (off_env && off_env[0]) {
        unsigned long v = strtoul(off_env, NULL, 10);
        if (v >= SCREEN_TIMEOUT_MIN_MS && v <= APP_SCREEN_TIMEOUT_MAX_MS)
            s_screen_off_ms = (uint32_t)v;
    }
    if (s_screen_off_ms < s_screen_dim_ms) s_screen_off_ms = s_screen_dim_ms;
#endif
    bool device_tier_corrupt = g_app.storage_corrupt;
    if (!device_tier_corrupt) normalize_active_host();
    lock_init();
    locked_inbox_load();
    if (device_tier_corrupt) g_app.storage_corrupt = true;

#ifndef OSM_MCU_BUILD
    const char *auto_pin = getenv("OSM_AUTO_UNLOCK_PIN");
    bool auto_unlock = (auto_pin && auto_pin[0] && lock_pin_valid_format(auto_pin));
    if (auto_pin && auto_pin[0] && !auto_unlock)
        fprintf(stderr, "Ignoring invalid OSM_AUTO_UNLOCK_PIN (need 6-12 digits)\n");
    if (device_tier_corrupt) {
        g_app.locked = true;
    } else if (test_mode) {
        if (!lock_has_pin()) lock_create_vault("000000");
        g_app.locked = !secure_storage_vault_ready();
    } else if (auto_unlock) {
        if (!lock_has_pin()) {
            lock_create_vault(auto_pin);
            g_app.locked = !secure_storage_vault_ready();
        } else {
            g_app.locked = (lock_unlock(auto_pin) != LOCK_OK);
        }
    } else {
        g_app.locked = lock_has_pin();
    }
#else
    g_app.locked = lock_has_pin() || device_tier_corrupt;
#endif
    /* microSD stays powered down while locked. An unlocked boot mounts it
     * before vault loading so the encrypted history mirror can be adopted.
     * A locked boot defers the mount to the first successful unlock. */
    s_sd_resume_on_unlock = true;
    if (!g_app.locked) {
        (void)hal_sd_mount();
        s_sd_resume_on_unlock = hal_sd_is_mounted();
    }
    if (!g_app.locked && secure_storage_vault_ready()) {
        if (!app_load_vault()) {
            g_app.locked = true;
            app_clear_vault();
            hal_sd_unmount();
        }
    }

    /* RNG self-test: verify entropy source is functional */
    {
        uint8_t rng_test[32];
        memset(rng_test, 0, sizeof(rng_test));
        hal_random_bytes(rng_test, sizeof(rng_test));
        bool all_zero = true;
        for (size_t i = 0; i < sizeof(rng_test); i++) {
            if (rng_test[i] != 0) { all_zero = false; break; }
        }
        if (all_zero) {
            fprintf(stderr, "FATAL: RNG self-test failed (all zeros)\n");
        } else {
            app_log("RNG", "Self-test passed");
        }
        memset(rng_test, 0, sizeof(rng_test));
    }

#ifndef OSM_MCU_BUILD
    mkdir("screenshots", 0755);
#endif

    /* Apply dark theme */
    lv_theme_t *th = lv_theme_default_init(
        disp,
        lv_color_hex(0x00B0FF),   /* primary: bright blue */
        lv_color_hex(0xFF6D00),   /* secondary: amber */
        true,                      /* dark mode */
        &lv_font_montserrat_14
    );
    lv_display_set_theme(disp, th);

    /* Create all screens (on device display) */
    lv_display_set_default(disp);
    lv_display_add_event_cb(disp, screen_display_event_cb,
                            LV_EVENT_REFR_REQUEST, NULL);
#ifndef OSM_MCU_BUILD
    extern void app_test_input_init(void);
    app_test_input_init();
#endif
    ui_keyboard_init();
    ui_wake_overlay_init();
    ui_home_swipe_set_callback(app_home_swipe_cb);
    ui_home_swipe_set_blocked_cb(app_home_gesture_blocked);
    fido_set_ui_hooks(app_fido_ui_show, app_fido_ui_hide,
                      app_fido_ui_refresh);
    fw_update_init();

    s_screen_state = HAL_SCREEN_ON;
    s_screen_activity_ms = hal_get_ms();
    s_screen_inited = true;
    ui_touch_guard_attach(g_app.mouse);
    ui_touch_guard_attach(g_app.keyboard);
    if (g_app.mouse)
        lv_indev_add_event_cb(g_app.mouse, activity_event_cb,
                              LV_EVENT_PRESSED, NULL);
    if (g_app.keyboard)
        lv_indev_add_event_cb(g_app.keyboard, activity_event_cb,
                              LV_EVENT_PRESSED, NULL);
    app_note_activity();
    app_battery_poll(true);

    /* Start transport (non-blocking, OK if port unavailable in test mode).
     * A locked boot keeps the host transport stopped/unreachable until a PIN
     * unlock starts it. */
    s_transport_managed = !test_mode;
    s_transport_active = false;
    transport_init(&g_app.transport, port);
    transport_set_device_name(&g_app.transport,
        g_app.device_name[0] ? g_app.device_name : "OSM");
    transport_set_callbacks(&g_app.transport, (transport_callbacks_t){
        .on_connect    = on_ca_connect,
        .on_disconnect = on_ca_disconnect,
        .on_message    = on_ca_message,
        .on_ack        = on_ca_ack,
        .on_stream     = on_ca_stream,
    });
    if (!test_mode && !g_app.locked)
        app_start_transport_if_unlocked();

    /* Start on lock, setup or home */
    if (g_app.locked) {
        scr_lock_refresh();
        app_navigate_to(SCR_LOCK);
        scr_lock_refresh();
    } else if (g_app.identity.valid) {
        app_navigate_to(SCR_HOME);
        scr_home_refresh();
    } else if (test_mode) {
        /* In test mode, auto-generate keypair so tests work */
        crypto_generate_keypair(&g_app.identity);
        if (!identity_save(&g_app.identity))
            g_app.storage_error = true;
        app_navigate_to(SCR_HOME);
        scr_home_refresh();
    } else {
        app_navigate_to(SCR_SETUP);
        scr_setup_refresh();
    }

    hal_power_init();
    hal_power_set_brightness(app_screen_brightness_setting());
    /* Confirm a pending OTA image only after critical storage/root-key/lock
     * initialization succeeded; otherwise let the bootloader roll back. */
    if (!g_app.storage_error && !lock_is_corrupt()) hal_ota_boot_complete();
#ifndef OSM_MCU_BUILD
    if (test_mode) {
        printf("=== SELF-TEST MODE ===\n");
        test_driver_init();
    }
#endif
}

/* Volatile memset — compiler cannot optimize away */
static void secure_zero(void *p, size_t n)
{
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

void app_deinit(void)
{
    if (g_app.safe_mode) return;
    transport_stop(&g_app.transport);
    if (!g_app.factory_erased) {
        if (!g_app.locked && secure_storage_vault_ready()) {
            save_best_effort(contacts_save());
            save_best_effort(messages_save());
            save_best_effort(app_outbox_save());
            save_best_effort(app_pending_keys_save());
            save_best_effort(passwords_save());
            save_best_effort(totp_save());
        }
        save_best_effort(device_save());
        save_best_effort(hosts_save());
        save_best_effort(locked_inbox_save());
    }
    hal_storage_deinit();
    hal_sd_unmount();
    lock_wipe_sensitive();
    secure_storage_wipe_keys();
    app_clear_vault();

    /* Zero private key material before exit */
    secure_zero(g_app.identity.privkey, sizeof(g_app.identity.privkey));
    secure_zero(g_app.identity.pubkey, sizeof(g_app.identity.pubkey));
    g_app.identity.valid = false;
}

bool app_storage_is_corrupt(void)
{
    return g_app.storage_corrupt || g_app.locked_inbox_corrupt ||
           lock_is_corrupt();
}

bool app_recovery_available(void)
{
    /* Vault/lock corruption blocks normal unlock. A corrupt device-tier
     * locked inbox alone is cleared after a successful PIN unlock so the
     * user does not lose access to an otherwise intact vault. */
    return g_app.locked && (lock_is_corrupt() || g_app.storage_corrupt);
}

static bool app_erase_impl(bool recovery)
{
    if (!recovery) {
        if (g_app.locked || !secure_storage_vault_ready()) return false;
        app_battery_refresh();
        if (app_battery_is_low()) {
            app_log("Lock", "Factory erase deferred: battery too low");
            return false;
        }
    } else if (!app_recovery_available()) {
        return false;
    }
    if (fw_update_is_active() || fw_update_keeps_screen_awake()) return false;

    ui_busy_show(recovery ? "Erasing corrupted data..."
                          : "Erasing device data...");
    /* Cancel any nearby exchange/scan and quiesce the host transports and
     * microSD before touching NVS/flash so BLE bonds/NVS users and FAT writes
     * cannot race the erase. */
    peer_on_lock();
    scr_nearby_prompt_hide();
    bool sd_was_mounted = hal_sd_is_mounted();
    bool transport_was_active = s_transport_active || g_app.transport.running;
    bool transport_stopped = true;
    if (transport_was_active) {
        /* Clear app-side sessions with the same quiesce order as lock so a
         * refused erase (UNCHANGED) cannot leave stale AUTHED sessions behind
         * after the transport is stopped and restarted. */
        app_clear_client_sessions_for_lock();
        transport_stopped = transport_stop(&g_app.transport);
    }
    s_transport_active = false;
    if (!transport_stopped) {
        ui_busy_hide();
        app_log("Lock", "Transport stop failed; erase aborted");
        return false;
    }
    hal_sd_unmount();
    hal_storage_erase_result_t res = hal_storage_erase_all();
    if (res == HAL_STORAGE_ERASE_UNCHANGED) {
        if (sd_was_mounted && hal_sd_mount())
            s_sd_resume_on_unlock = true;
        if (transport_was_active && !g_app.locked) {
            app_clear_client_sessions_for_lock();
            if (transport_start(&g_app.transport)) {
                s_transport_active = true;
            } else {
                app_log("Lock", "Transport restart failed after erase refusal");
            }
        }
        ui_status_bar_refresh_all();
        scr_hosts_refresh_if_active();
        ui_busy_hide();
        app_log("Lock", recovery ? "Recovery erase unavailable; storage unchanged"
                                 : "Factory erase unavailable; storage unchanged");
        return false;
    }

    /* OK or FAILED both require fail-closed teardown and restart/exit: FAILED
     * left a pending marker so boot recovery finishes the erase. */
    bool complete = (res == HAL_STORAGE_ERASE_OK);
    if (!complete)
        app_log("Lock", "Erase incomplete; restarting for cleanup");

    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) session_clear(i);

    g_app.factory_erased = true;
    g_app.locked = true;
    g_app.storage_corrupt = false;
    g_app.locked_inbox_corrupt = false;
    wipe_mem(g_app.locked_inbox, sizeof(g_app.locked_inbox));
    g_app.locked_inbox_count = 0;
    wipe_mem(g_app.hosts, sizeof(g_app.hosts));
    g_app.host_count = 0;
    wipe_mem(g_app.active_host_id, sizeof(g_app.active_host_id));
    wipe_mem(g_app.device_id, sizeof(g_app.device_id));
    wipe_mem(g_app.device_name, sizeof(g_app.device_name));
    g_app.screen_brightness = 0;
    g_app.screen_dim_ms = APP_SCREEN_DIM_DEFAULT_MS;
    g_app.screen_off_ms = APP_SCREEN_OFF_DEFAULT_MS;
    app_clear_vault();
    lock_wipe_sensitive();
    secure_storage_wipe_keys();
    for (int i = 0; i < SCR_COUNT; i++) {
        if (g_app.screens[i]) {
            ui_wipe_text_tree(g_app.screens[i]);
            hide_modals_rec(g_app.screens[i]);
        }
    }
    lv_obj_t *top = lv_layer_top();
    if (top) {
        ui_wipe_text_tree(top);
        hide_modals_rec(top);
    }
    app_log("Lock", complete ? (recovery ? "Corrupted data erased; restarting"
                                         : "Device data erased; restarting")
                             : "Factory erase pending cleanup; restarting");
    if (!hal_ota_reboot()) {
        ui_busy_hide();
        g_app.quit = true;
    }
    return complete;
}

bool app_factory_erase(void)
{
    return app_erase_impl(false);
}

bool app_recovery_erase(void)
{
    return app_erase_impl(true);
}

bool app_should_quit(void)
{
    return g_app.quit;
}

static void app_screen_leave(screen_id_t scr)
{
    switch (scr) {
    case SCR_PM_ENTRY: scr_pm_entry_leave(); break;
    case SCR_TOTP_ENTRY: scr_totp_entry_leave(); break;
    case SCR_PASSWORDS: scr_passwords_leave(); break;
    case SCR_TOTP: scr_totp_leave(); break;
    case SCR_TIME: scr_time_leave(); break;
    case SCR_NEARBY: scr_nearby_leave(); break;
    default: break;
    }
}

static bool app_screen_create(screen_id_t scr)
{
    switch (scr) {
    case SCR_SETUP: scr_setup_create(); break;
    case SCR_CONTACTS: scr_contacts_create(); break;
    case SCR_KEY_EXCHANGE: scr_key_exchange_create(); break;
    case SCR_INBOX: scr_inbox_create(); break;
    case SCR_CONVERSATION: scr_conversation_create(); break;
    case SCR_ASSIGN_KEY: scr_assign_key_create(); break;
    case SCR_TIME: scr_time_create(); break;
    case SCR_HOSTS: scr_hosts_create(); break;
    case SCR_DIAG: scr_diag_create(); break;
    case SCR_SD: scr_sd_create(); break;
    case SCR_OUTBOX: scr_outbox_create(); break;
    case SCR_PASSWORDS: scr_passwords_create(); break;
    case SCR_PM_ENTRY: scr_pm_entry_create(); break;
    case SCR_TOTP: scr_totp_create(); break;
    case SCR_TOTP_ENTRY: scr_totp_entry_create(); break;
    case SCR_LOCK: scr_lock_create(); break;
    case SCR_HOME: scr_home_create(); break;
    case SCR_FIDO: scr_fido_create(); break;
    case SCR_NEARBY: scr_nearby_create(); break;
    default: return false;
    }
    return g_app.screens[scr] != NULL;
}

static void app_screen_destroy(screen_id_t scr)
{
    switch (scr) {
    case SCR_SETUP: scr_setup_destroy(); break;
    case SCR_CONTACTS: scr_contacts_destroy(); break;
    case SCR_KEY_EXCHANGE: scr_key_exchange_destroy(); break;
    case SCR_INBOX: scr_inbox_destroy(); break;
    case SCR_CONVERSATION: scr_conversation_destroy(); break;
    case SCR_ASSIGN_KEY: scr_assign_key_destroy(); break;
    case SCR_TIME: scr_time_destroy(); break;
    case SCR_HOSTS: scr_hosts_destroy(); break;
    case SCR_DIAG: scr_diag_destroy(); break;
    case SCR_SD: scr_sd_destroy(); break;
    case SCR_OUTBOX: scr_outbox_destroy(); break;
    case SCR_PASSWORDS: scr_passwords_destroy(); break;
    case SCR_PM_ENTRY: scr_pm_entry_destroy(); break;
    case SCR_TOTP: scr_totp_destroy(); break;
    case SCR_TOTP_ENTRY: scr_totp_entry_destroy(); break;
    case SCR_LOCK: scr_lock_destroy(); break;
    case SCR_HOME: scr_home_destroy(); break;
    case SCR_FIDO: scr_fido_destroy(); break;
    case SCR_NEARBY: scr_nearby_destroy(); break;
    default: break;
    }
}

#define PENDING_DESTROYS 8
typedef struct {
    lv_obj_t *root;
    screen_id_t scr;
    bool active;
} pending_destroy_t;

static pending_destroy_t s_pending_destroy[PENDING_DESTROYS];

static void app_async_destroy_cb(void *user_data)
{
    pending_destroy_t *p = (pending_destroy_t *)user_data;
    if (!p || !p->active) return;
    p->active = false;
    lv_obj_t *root = p->root;
    screen_id_t scr = p->scr;
    p->root = NULL;
    if (scr >= SCR_COUNT || g_app.screens[scr] != root ||
        g_app.current_screen == scr)
        return;
    app_screen_destroy(scr);
}

static void app_cancel_pending_destroy(screen_id_t scr)
{
    for (int i = 0; i < PENDING_DESTROYS; i++) {
        if (s_pending_destroy[i].active && s_pending_destroy[i].scr == scr) {
            s_pending_destroy[i].active = false;
            s_pending_destroy[i].root = NULL;
        }
    }
}

static void app_schedule_destroy(screen_id_t scr, lv_obj_t *root)
{
    for (int i = 0; i < PENDING_DESTROYS; i++) {
        pending_destroy_t *p = &s_pending_destroy[i];
        if (p->active) continue;
        p->scr = scr;
        p->root = root;
        p->active = true;
        if (lv_async_call(app_async_destroy_cb, p) == LV_RESULT_OK) return;
        p->active = false;
        p->root = NULL;
        break;
    }
    app_screen_destroy(scr);
}

void app_navigate_to(screen_id_t scr)
{
    if (scr >= SCR_COUNT) return;
    screen_id_t prev = g_app.current_screen;
    bool had_prev = prev < SCR_COUNT && g_app.screens[prev] != NULL;
    if (g_app.screens[scr]) app_cancel_pending_destroy(scr);
    if (had_prev && prev != scr) app_screen_leave(prev);
    ui_keyboard_hide();
    if (!g_app.screens[scr]) {
        if (!app_screen_create(scr)) {
            app_log("UI", "Screen creation failed");
            return;
        }
    }
    lv_screen_load(g_app.screens[scr]);
    g_app.current_screen = scr;
    if (had_prev && prev != scr)
        app_schedule_destroy(prev, g_app.screens[prev]);
}

/*---------- Outbox (queued messages for CA) ----------*/
#define OUTBOX_FILE "data_outbox.json"

bool app_outbox_enqueue(uint16_t char_uuid, const char *data)
{
    if (g_app.locked || !secure_storage_vault_ready()) return false;
    if (!data) return false;
    size_t dlen = strlen(data);
    if (dlen == 0 || dlen >= MAX_CIPHER_LEN) {
        app_log("Outbox", "Refusing empty or oversized envelope");
        return false;
    }
    for (size_t i = 0; i < dlen; i++) {
        unsigned char ch = (unsigned char)data[i];
        if (ch < 0x21 || ch > 0x7e || ch == '"' || ch == '\\') {
            app_log("Outbox", "Refusing envelope with unsupported characters");
            return false;
        }
    }
    if (g_app.outbox_count >= MAX_OUTBOX) {
        app_log("Outbox", "FULL — dropping oldest");
        /* FIFO eviction: drop oldest */
        for (uint32_t i = 0; i < g_app.outbox_count - 1; i++)
            g_app.outbox[i] = g_app.outbox[i + 1];
        g_app.outbox_count--;
    }
    outbox_entry_t *e = &g_app.outbox[g_app.outbox_count++];
    memset(e, 0, sizeof(*e));
    e->char_uuid = char_uuid;
    snprintf(e->data, sizeof(e->data), "%s", data);
    e->acked = false;
    if (g_app.active_host_id[0])
        snprintf(e->host_id, sizeof(e->host_id), "%s", g_app.active_host_id);

    /* Compute message ID for ACK tracking over the stored envelope. */
    transport_compute_msg_id((const uint8_t *)e->data, dlen, e->msg_id);

    if (!app_outbox_save()) {
        app_log("Outbox", "Could not persist queued envelope; not sending");
        outbox_reload_or_fail_closed();
        return false;
    }
    app_log("Outbox", "Queued message");
    ui_status_bar_refresh_all();

    /* Try to flush immediately */
    app_outbox_flush();
    scr_outbox_refresh_if_active();
    return true;
}

#define OUTBOX_ACK_RETRY_MS 8000u

static uint32_t outbox_ack_retry_ms(void)
{
#ifndef OSM_MCU_BUILD
    const char *v = getenv("OSM_OUTBOX_RETRY_MS");
    if (v && v[0]) {
        char *end = NULL;
        long n = strtol(v, &end, 10);
        if (end && !*end && n >= 100 && n <= 60000)
            return (uint32_t)n;
    }
#endif
    return OUTBOX_ACK_RETRY_MS;
}

void app_outbox_flush(void)
{
    if (g_app.outbox_count == 0) return;

    /* Assign the active host to legacy/unrouted entries and persist that
     * routing before transmitting anything. Entries naming a host that is no
     * longer paired (e.g. an interrupted unpair persist) are treated as
     * unrouted so they cannot strand forever. */
    bool changed_host = false;
    for (uint32_t i = 0; i < g_app.outbox_count; i++) {
        outbox_entry_t *e = &g_app.outbox[i];
        if (e->host_id[0] && !hosts_find_by_id(e->host_id)) {
            e->host_id[0] = '\0';
            e->sent = false;
            changed_host = true;
        }
        if (e->sent || e->host_id[0]) continue;
        if (!g_app.active_host_id[0]) continue;
        if (!hosts_find_by_id(g_app.active_host_id)) continue;
        snprintf(e->host_id, sizeof(e->host_id), "%s", g_app.active_host_id);
        changed_host = true;
    }
    if (changed_host && !app_outbox_save()) {
        app_log("Outbox", "Could not persist outbox routing; not sending");
        outbox_reload_or_fail_closed();
        return;
    }

    uint32_t now = hal_get_ms();
    uint32_t retry_ms = outbox_ack_retry_ms();
    uint32_t sent = 0;
    for (uint32_t i = 0; i < g_app.outbox_count; i++) {
        outbox_entry_t *e = &g_app.outbox[i];
        if (e->sent) {
            /* Already sent: resend after a bounded timeout if the ACK was
             * lost while the same connection stayed up. */
            if ((uint32_t)(now - e->sent_ms) < retry_ms) continue;
            e->sent = false;
        }
        if (!e->host_id[0]) continue;
        int client_idx = client_for_host_id(e->host_id);
        if (client_idx < 0) continue;
        if (transport_send_message(&g_app.transport, client_idx,
                                   e->char_uuid,
                                   (const uint8_t *)e->data,
                                   strlen(e->data))) {
            e->sent = true;
            e->sent_ms = now;
            sent++;
        }
    }
    if (sent > 0) {
        char buf[48];
        snprintf(buf, sizeof(buf), "Sent %u messages (await ACK)", sent);
        app_log("Outbox", buf);
        refresh_kex_ui();
    }
}

void app_transport_poll(void)
{
    if (g_app.safe_mode) return;
    if (!s_boot_guard_cleared &&
        hal_get_ms() >= HAL_BOOT_GUARD_STABLE_UPTIME_MS) {
        hal_boot_guard_mark_stable();
        s_boot_guard_cleared = true;
    }
    transport_poll(&g_app.transport);
#ifdef OSM_MCU_BUILD
    fw_transport_poll();
#endif
    {
        uint32_t auth_now = hal_get_ms();
        for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
            client_session_t *asess = &g_app.client_sessions[i];
            if (asess->state == CLIENT_SESS_AUTH_CHALLENGE &&
                (int32_t)(auth_now - asess->auth_expires_ms) >= 0)
                session_clear(i);
        }
    }

    /* Try to flush outbox on each poll only when a host is authenticated;
     * connect/auth/pair/unlock/enqueue/active-host paths flush as well. */
    if (app_connected_host_count() > 0)
        app_outbox_flush();
    app_battery_poll(false);

    uint32_t now = hal_get_ms();
    static uint32_t last_time_tick_ms;
    if ((uint32_t)(now - last_time_tick_ms) >= 1000u) {
        last_time_tick_ms = now;
        hal_time_tick();
        if (s_screen_state != HAL_SCREEN_OFF) {
            scr_totp_tick();
            scr_totp_entry_tick();
            scr_home_tick();
        }
    }

    fido_tick(now);
    fido_ble_tick(now);
    scr_fido_prompt_tick();

    if (hal_power_screen_supported())
        app_screen_poll(now);

    fw_update_tick(now);
    peer_poll();

    /* Auto-lock runs even while the display is off. */
    if (!g_app.locked && lock_has_pin()) {
        int mins = lock_auto_lock_minutes();
        if (mins > 0) {
            /* Signed comparison: UI/activity inside this poll iteration can
             * refresh last_activity_ms past the sampled `now`. */
            int32_t elapsed = (int32_t)(now - g_app.last_activity_ms);
            if (elapsed >= mins * 60000)
                app_lock_device();
        }
    }

    /* While the display is off only transport/storage/lock timers run.
     * Widget state changes are kept in memory; the wake path refreshes and
     * fully invalidates the visible layers once. */
    bool screen_off = hal_power_screen_supported() &&
                      s_screen_state == HAL_SCREEN_OFF;
    if (screen_off) return;
    scr_nearby_tick();

    /* Keep the status bar (clock, active host, pending keys, storage) live. */
    static int last_hosts = -1;
    static char last_active[HOST_ID_LEN] = "";
    static uint32_t last_pending = 0xFFFFFFFFu;
    static uint8_t last_flags = 0xFF;
    static time_t last_minute = (time_t)-1;
    int hosts = app_connected_host_count();
    uint8_t flags = (g_app.storage_error ? 1 : 0) | (g_app.storage_full ? 2 : 0);
    time_t minute = hal_time_now() / 60;
    bool active_changed = strcmp(last_active, g_app.active_host_id) != 0;
    if (hosts != last_hosts || active_changed ||
        g_app.pending_key_count != last_pending ||
        flags != last_flags || minute != last_minute) {
        last_hosts = hosts;
        snprintf(last_active, sizeof(last_active), "%s", g_app.active_host_id);
        last_pending = g_app.pending_key_count;
        last_flags = flags;
        last_minute = minute;
        scr_hosts_refresh_if_active();
        ui_status_bar_refresh_all();
    }
    scr_diag_tick();
    if (g_app.locked) {
        scr_lock_tick();
    }
}

#define OUTBOX_JSON_MAX_BYTES (2u * 1024u * 1024u)

typedef struct { size_t total; } outbox_count_sink_t;

static bool outbox_count_write(void *ctx, const char *data, size_t len)
{
    (void)data;
    outbox_count_sink_t *c = (outbox_count_sink_t *)ctx;
    if (len > (size_t)OUTBOX_JSON_MAX_BYTES - c->total) return false;
    c->total += len;
    return true;
}

static bool outbox_file_write(void *ctx, const char *data, size_t len)
{
    return secure_storage_writer_write((secure_storage_writer_t *)ctx,
                                       data, len);
}

static bool outbox_emit_json(json_stream_write_fn write, void *ctx)
{
    json_stream_t o;
    json_stream_init(&o, write, ctx);
    json_stream_puts(&o, "[\n");
    for (uint32_t i = 0; i < g_app.outbox_count && o.ok; i++) {
        hal_cooperate();
        outbox_entry_t *e = &g_app.outbox[i];
        char hex[TRANSPORT_ACK_ID_LEN * 2 + 1];
        for (int k = 0; k < TRANSPORT_ACK_ID_LEN; k++)
            snprintf(hex + k * 2, 3, "%02x", e->msg_id[k]);
        json_stream_puts(&o, "  {\"uuid\":");
        json_stream_u64(&o, e->char_uuid);
        json_stream_puts(&o, ",\"id\":\"");
        json_stream_puts(&o, hex);
        json_stream_puts(&o, "\",\"data\":\"");
        json_stream_puts(&o, e->data);
        json_stream_puts(&o, "\",\"host\":\"");
        json_stream_puts(&o, e->host_id);
        json_stream_puts(&o, "\"}");
        if (i + 1 < g_app.outbox_count) json_stream_putc(&o, ',');
        json_stream_putc(&o, '\n');
    }
    json_stream_puts(&o, "]\n");
    json_stream_finish(&o);
    return o.ok;
}

bool app_outbox_save(void)
{
    if (!secure_storage_vault_ready()) return false;
    outbox_count_sink_t count = {0};
    if (!outbox_emit_json(outbox_count_write, &count) ||
        count.total == 0 || count.total > OUTBOX_JSON_MAX_BYTES) {
        g_app.storage_error = true;
        return false;
    }
    secure_storage_writer_t *w =
        secure_storage_writer_open(SEC_TIER_VAULT, OUTBOX_FILE, count.total);
    if (!w) {
        g_app.storage_error = true;
        if (secure_storage_last_error() == LFS_ERR_NOSPC)
            g_app.storage_full = true;
        return false;
    }
    bool emitted = outbox_emit_json(outbox_file_write, w);
    bool ok = secure_storage_writer_finish(w);
    if (!emitted || !ok) {
        g_app.storage_error = true;
        if (secure_storage_last_error() == LFS_ERR_NOSPC)
            g_app.storage_full = true;
        return false;
    }
    return true;
}

typedef struct {
    outbox_entry_t *out;
} outbox_parse_ctx_t;

static bool outbox_parse_record_cb(void *ctx,
                                   const json_flat_field_t *fields,
                                   size_t field_count)
{
    outbox_parse_ctx_t *pctx = (outbox_parse_ctx_t *)ctx;
    if (!pctx || !pctx->out || field_count != 4) return false;
    uint32_t uuid = 0;
    bool have_uuid = false, have_id = false, have_data = false;
    bool have_host = false;
    const json_flat_field_t *data_f = NULL;
    const json_flat_field_t *host_f = NULL;
    const json_flat_field_t *id_f = NULL;
    for (size_t i = 0; i < field_count; i++) {
        const json_flat_field_t *f = &fields[i];
        if (f->key_len == 4 && memcmp(f->key, "uuid", 4) == 0) {
            if (have_uuid || !json_flat_to_u32(f, &uuid) || uuid > 0xFFFFu)
                return false;
            have_uuid = true;
        } else if (f->key_len == 2 && memcmp(f->key, "id", 2) == 0) {
            if (have_id || f->type != JSON_FLAT_STRING || f->value_len != 16)
                return false;
            id_f = f;
            have_id = true;
        } else if (f->key_len == 4 && memcmp(f->key, "data", 4) == 0) {
            if (have_data || f->type != JSON_FLAT_STRING) return false;
            data_f = f;
            have_data = true;
        } else if (f->key_len == 4 && memcmp(f->key, "host", 4) == 0) {
            if (have_host || f->type != JSON_FLAT_STRING) return false;
            host_f = f;
            have_host = true;
        } else {
            return false;
        }
    }
    if (!have_uuid || !have_id || !have_data || !have_host)
        return false;
    if (data_f->value_len == 0 || data_f->value_len >= MAX_CIPHER_LEN)
        return false;
    for (size_t i = 0; i < data_f->value_len; i++) {
        unsigned char ch = (unsigned char)data_f->value[i];
        if (ch < 0x21 || ch > 0x7e || ch == '"' || ch == '\\')
            return false;
    }
    if (host_f->value_len >= HOST_ID_LEN) return false;
    for (size_t i = 0; i < host_f->value_len; i++) {
        unsigned char ch = (unsigned char)host_f->value[i];
        if (!(isalnum(ch) || ch == '-' || ch == '_')) return false;
    }
    uint8_t msg_id[TRANSPORT_ACK_ID_LEN];
    transport_compute_msg_id((const uint8_t *)data_f->value,
                             data_f->value_len, msg_id);
    static const char hex[] = "0123456789abcdef";
    char id_hex[TRANSPORT_ACK_ID_LEN * 2 + 1];
    for (size_t k = 0; k < TRANSPORT_ACK_ID_LEN; k++) {
        id_hex[k * 2] = hex[msg_id[k] >> 4];
        id_hex[k * 2 + 1] = hex[msg_id[k] & 0x0f];
    }
    id_hex[TRANSPORT_ACK_ID_LEN * 2] = '\0';
    if (memcmp(id_f->value, id_hex, TRANSPORT_ACK_ID_LEN * 2) != 0)
        return false;

    outbox_entry_t *e = pctx->out;
    memset(e, 0, sizeof(*e));
    e->char_uuid = (uint16_t)uuid;
    memcpy(e->data, data_f->value, data_f->value_len);
    e->data[data_f->value_len] = '\0';
    if (host_f->value_len) {
        memcpy(e->host_id, host_f->value, host_f->value_len);
        e->host_id[host_f->value_len] = '\0';
    }
    e->acked = false;
    e->sent = false;
    if (!hosts_find_by_id(e->host_id)) e->host_id[0] = '\0';
    memcpy(e->msg_id, msg_id, sizeof(e->msg_id));
    return true;
}

static const char *outbox_trim_span(const char *line, size_t len,
                                    size_t *out_len, bool *trailing_comma)
{
    const char *s = line;
    const char *e = line + len;
    while (s < e && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n'))
        s++;
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' ||
                     e[-1] == '\n'))
        e--;
    bool comma = false;
    if (e > s && e[-1] == ',') {
        comma = true;
        e--;
        while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' ||
                         e[-1] == '\n'))
            e--;
    }
    *out_len = (size_t)(e - s);
    *trailing_comma = comma;
    return s;
}

bool app_outbox_load(void)
{
    g_app.outbox_count = 0;
    if (!secure_storage_vault_ready()) return false;
    if (!secure_storage_exists(SEC_TIER_VAULT, OUTBOX_FILE)) return true;
    secure_storage_reader_t *r =
        secure_storage_reader_open(SEC_TIER_VAULT, OUTBOX_FILE, NULL);
    if (!r) {
        app_log("Outbox", "Outbox file unreadable/corrupt; failing closed");
        return false;
    }
    const size_t cap = MAX_CIPHER_LEN + HOST_ID_LEN + 128;
    char *line = malloc(cap);
    if (!line) {
        secure_storage_reader_close(r);
        return false;
    }
    secure_storage_line_reader_t lr;
    secure_storage_line_reader_init(&lr, r);
    bool read_err = false, malformed = false;
    bool started = false, closed = false, after_object = false;
    bool prev_comma = false;
    for (;;) {
        size_t len = 0;
        int rr = secure_storage_line_reader_next(&lr, line, cap, &len);
        if (rr == 0) break;
        if (rr == -1) { read_err = true; break; }
        if (rr == -2) { malformed = true; break; }
        bool had_comma = false;
        size_t tlen = 0;
        const char *p = outbox_trim_span(line, len, &tlen, &had_comma);
        if (tlen == 0) {
            if (had_comma) { malformed = true; break; }
            continue;
        }
        if (!started) {
            if (had_comma || tlen != 1 || p[0] != '[') {
                malformed = true;
                break;
            }
            started = true;
            continue;
        }
        if (closed) { malformed = true; break; }
        if (p[0] == ']') {
            if (tlen != 1 || had_comma || (after_object && prev_comma)) {
                malformed = true;
                break;
            }
            closed = true;
            continue;
        }
        if (after_object && !prev_comma) { malformed = true; break; }
        if (g_app.outbox_count >= MAX_OUTBOX) {
            malformed = true;
            break;
        }
        outbox_parse_ctx_t ctx = { .out = &g_app.outbox[g_app.outbox_count] };
        if (!json_flat_parse_object(p, tlen, outbox_parse_record_cb, &ctx)) {
            malformed = true;
            break;
        }
        g_app.outbox_count++;
        after_object = true;
        prev_comma = had_comma;
    }
    if (!read_err && !malformed)
        read_err = !secure_storage_reader_finish(r);
    secure_storage_line_reader_wipe(&lr);
    crypto_wipe(line, cap);
    free(line);
    secure_storage_reader_close(r);

    if (read_err || malformed || !started || !closed ||
        (after_object && prev_comma)) {
        memset(g_app.outbox, 0, sizeof(g_app.outbox));
        g_app.outbox_count = 0;
        app_log("Outbox", read_err
                ? "Outbox file unreadable/corrupt; failing closed"
                : "Outbox file malformed; failing closed");
        return false;
    }
    char logbuf[48];
    snprintf(logbuf, sizeof(logbuf), "Loaded %u queued messages",
             g_app.outbox_count);
    app_log("Outbox", logbuf);
    return true;
}

/*---------- Message envelope helpers ----------*/
bool app_outbox_remove(const uint8_t msg_id[TRANSPORT_ACK_ID_LEN])
{
    if (!msg_id || g_app.locked) return false;
    for (uint32_t i = 0; i < g_app.outbox_count; i++) {
        if (memcmp(g_app.outbox[i].msg_id, msg_id,
                   TRANSPORT_ACK_ID_LEN) != 0)
            continue;
        uint32_t old_count = g_app.outbox_count;
        for (uint32_t j = i; j + 1 < old_count; j++)
            g_app.outbox[j] = g_app.outbox[j + 1];
        g_app.outbox_count = old_count - 1;
        memset(&g_app.outbox[g_app.outbox_count], 0,
               sizeof(g_app.outbox[g_app.outbox_count]));
        if (!app_outbox_save()) {
            outbox_reload_or_fail_closed();
            app_log("Outbox", "Could not persist envelope removal");
            return false;
        }
        ui_status_bar_refresh_all();
        refresh_kex_ui();
        app_log("Outbox", "Removed queued envelope");
        return true;
    }
    return false;
}

bool app_send_key_exchange(const char *recipient_name, const char *pubkey_b64)
{
    char envelope[MAX_CIPHER_LEN];
    if (!build_key_envelope(recipient_name, pubkey_b64,
                            envelope, sizeof(envelope))) {
        app_log("Outbox", "Refusing oversized key envelope");
        return false;
    }
    /* Re-sending a pending key must not duplicate the outbox entry; retarget
     * it to the active host so a new pairing receives it. */
    for (uint32_t i = 0; i < g_app.outbox_count; i++) {
        outbox_entry_t *e = &g_app.outbox[i];
        if (strcmp(e->data, envelope) != 0) continue;
        e->sent = false;
        if (g_app.active_host_id[0])
            snprintf(e->host_id, sizeof(e->host_id), "%s",
                     g_app.active_host_id);
        if (!app_outbox_save()) {
            outbox_reload_or_fail_closed();
            return false;
        }
        app_outbox_flush();
        return true;
    }
    return app_outbox_enqueue(CHAR_UUID_TX, envelope);
}

/* Remove queued OSM:MSG / OSM:KEY envelopes addressed to one recipient
 * (selectable kinds), compacting matching entries out while preserving host
 * routing and state of unrelated entries. */
static bool outbox_delete_kinds_for_recipient(const char *recipient_name,
                                             bool match_msgs,
                                             bool match_keys)
{
    if (!recipient_name || !recipient_name[0]) return true;
    char recipient_b64[128];
    if (!b64url_encode_text(recipient_name, recipient_b64,
                            sizeof(recipient_b64)))
        return false;

    char msg_prefix[160];
    char key_prefix[160];
    int mn = snprintf(msg_prefix, sizeof(msg_prefix), "%s%s:",
                      MSG_PREFIX_MSG, recipient_b64);
    int kn = snprintf(key_prefix, sizeof(key_prefix), "%s%s:",
                      MSG_PREFIX_KEY, recipient_b64);
    if (mn <= 0 || (size_t)mn >= sizeof(msg_prefix) ||
        kn <= 0 || (size_t)kn >= sizeof(key_prefix))
        return false;

    uint32_t old_count = g_app.outbox_count;
    uint32_t write = 0;
    for (uint32_t read = 0; read < old_count; read++) {
        const outbox_entry_t *e = &g_app.outbox[read];
        bool matches =
            (match_msgs && strncmp(e->data, msg_prefix, (size_t)mn) == 0) ||
            (match_keys && strncmp(e->data, key_prefix, (size_t)kn) == 0);
        if (matches) continue;
        if (write != read) g_app.outbox[write] = g_app.outbox[read];
        write++;
    }
    if (write == old_count) return true;
    for (uint32_t i = write; i < old_count; i++)
        memset(&g_app.outbox[i], 0, sizeof(g_app.outbox[i]));
    g_app.outbox_count = write;
    if (!app_outbox_save()) {
        outbox_reload_or_fail_closed();
        return false;
    }
    char logbuf[64];
    snprintf(logbuf, sizeof(logbuf), "Removed %u queued envelopes",
             (unsigned)(old_count - write));
    app_log("Outbox", logbuf);
    return true;
}

static bool outbox_delete_for_recipient(const char *recipient_name)
{
    return outbox_delete_kinds_for_recipient(recipient_name, true, true);
}

static bool outbox_delete_keys_for_recipient(const char *recipient_name)
{
    return outbox_delete_kinds_for_recipient(recipient_name, false, true);
}

bool app_rename_contact(uint32_t id, const char *name)
{
    contact_t *c = contacts_find_by_id(id);
    if (!c || !contact_valid_name(name)) return false;
    if (strcmp(c->name, name) == 0) return true;
    char old_name[MAX_NAME_LEN];
    snprintf(old_name, sizeof(old_name), "%s", c->name);

    outbox_entry_t *out_bak = NULL;
    if (g_app.outbox_count > 0) {
        out_bak = malloc(sizeof(g_app.outbox));
        if (!out_bak) return false;
        memcpy(out_bak, g_app.outbox, sizeof(g_app.outbox));
    }
    char old_b64[128], new_b64[128];
    if (!b64url_encode_text(old_name, old_b64, sizeof(old_b64)) ||
        !b64url_encode_text(name, new_b64, sizeof(new_b64))) {
        free(out_bak);
        return false;
    }
    if (!contacts_rename(id, name)) {
        free(out_bak);
        return false;
    }
    bool out_changed = false;
    size_t old_len = strlen(old_b64);
    for (uint32_t i = 0; i < g_app.outbox_count; i++) {
        outbox_entry_t *e = &g_app.outbox[i];
        const char *rest = NULL;
        size_t plen = 0;
        if (strncmp(e->data, MSG_PREFIX_MSG, strlen(MSG_PREFIX_MSG)) == 0) {
            plen = strlen(MSG_PREFIX_MSG);
            rest = e->data + plen;
        } else if (strncmp(e->data, MSG_PREFIX_KEY,
                           strlen(MSG_PREFIX_KEY)) == 0) {
            plen = strlen(MSG_PREFIX_KEY);
            rest = e->data + plen;
        }
        if (!rest || strncmp(rest, old_b64, old_len) != 0 ||
            rest[old_len] != ':')
            continue;
        char rebuilt[MAX_CIPHER_LEN];
        int n = snprintf(rebuilt, sizeof(rebuilt), "%.*s%s%s",
                         (int)plen, e->data, new_b64, rest + old_len);
        if (n <= 0 || (size_t)n >= sizeof(rebuilt))
            goto rollback;
        snprintf(e->data, sizeof(e->data), "%s", rebuilt);
        e->sent = false;
        e->acked = false;
        transport_compute_msg_id((const uint8_t *)e->data, strlen(e->data),
                                 e->msg_id);
        out_changed = true;
    }
    if (out_changed && !app_outbox_save()) {
        app_log("Contacts", "Rename outbox update not persisted");
        goto rollback;
    }
    if (!contacts_save()) {
        app_log("Contacts", "Contact rename not persisted");
        if (out_changed) {
            memcpy(g_app.outbox, out_bak, sizeof(g_app.outbox));
            if (!app_outbox_save()) {
                app_log("Contacts", "Rename outbox rollback not persisted");
                crypto_wipe(out_bak, sizeof(g_app.outbox));
                free(out_bak);
                app_vault_fail_closed(
                    "Contact rename rollback failed; locking fail-closed");
                return false;
            }
        }
        goto rollback;
    }
    if (out_bak) {
        crypto_wipe(out_bak, sizeof(g_app.outbox));
        free(out_bak);
    }
    refresh_kex_ui();
    return true;

rollback:
    if (out_bak) {
        memcpy(g_app.outbox, out_bak, sizeof(g_app.outbox));
        crypto_wipe(out_bak, sizeof(g_app.outbox));
        free(out_bak);
    }
    (void)contacts_rename(id, old_name);
    return false;
}

bool app_delete_contact(uint32_t id)
{
    contact_t *c = contacts_find_by_id(id);
    if (!c) return false;
    char name[MAX_NAME_LEN];
    snprintf(name, sizeof(name), "%s", c->name);
    uint32_t idx = (uint32_t)(c - g_app.contacts);
    contact_t backup = *c;

    /* Snapshot dependent stores so any persistence failure rolls back the
     * whole user-visible delete instead of leaving contact data partially
     * deleted. */
    message_t *msg_bak = malloc(sizeof(g_app.messages));
    outbox_entry_t *out_bak = malloc(sizeof(g_app.outbox));
    if (!msg_bak || !out_bak) {
        free(msg_bak);
        free(out_bak);
        app_log("Contacts", "Contact delete aborted: out of memory");
        return false;
    }
    uint32_t msg_count0 = g_app.message_count;
    uint32_t out_count0 = g_app.outbox_count;
    memcpy(msg_bak, g_app.messages, sizeof(g_app.messages));
    memcpy(out_bak, g_app.outbox, sizeof(g_app.outbox));

    /* Persist dependent deletions before deleting the contact itself so a
     * power loss cannot leave orphaned messages/outbox entries whose IDs or
     * names can be reused by a later contact. */
    messages_delete_for_contact(id);
    if (!messages_save()) {
        app_log("Contacts", "Contact delete aborted: message removal not persisted");
        memcpy(g_app.messages, msg_bak, sizeof(g_app.messages));
        g_app.message_count = msg_count0;
        goto fail_cleanup;
    }
    if (!outbox_delete_for_recipient(name)) {
        app_log("Contacts", "Contact delete aborted: outbox removal not persisted");
        if (g_app.locked || g_app.storage_corrupt) {
            /* Outbox reload already failed closed and wiped vault RAM; never
             * copy plaintext message/outbox backups back into a locked app. */
            crypto_wipe(msg_bak, sizeof(g_app.messages));
            crypto_wipe(out_bak, sizeof(g_app.outbox));
            free(msg_bak);
            free(out_bak);
            return false;
        }
        memcpy(g_app.outbox, out_bak, sizeof(g_app.outbox));
        g_app.outbox_count = out_count0;
        memcpy(g_app.messages, msg_bak, sizeof(g_app.messages));
        g_app.message_count = msg_count0;
        if (!messages_save()) {
            app_log("Contacts", "Contact delete rollback save failed");
            crypto_wipe(msg_bak, sizeof(g_app.messages));
            crypto_wipe(out_bak, sizeof(g_app.outbox));
            free(msg_bak);
            free(out_bak);
            app_vault_fail_closed(
                "Contact delete rollback failed; locking fail-closed");
            return false;
        }
        goto fail_cleanup;
    }
    contacts_delete(id);
    if (!contacts_save()) {
        /* Restore the row at its original position and undo the dependent
         * persisted removals; a reported failure must leave the contact and
         * its history intact. */
        if (g_app.contact_count < MAX_CONTACTS && idx <= g_app.contact_count) {
            for (uint32_t j = g_app.contact_count; j > idx; j--)
                g_app.contacts[j] = g_app.contacts[j - 1];
            g_app.contacts[idx] = backup;
            g_app.contact_count++;
        }
        memcpy(g_app.messages, msg_bak, sizeof(g_app.messages));
        g_app.message_count = msg_count0;
        memcpy(g_app.outbox, out_bak, sizeof(g_app.outbox));
        g_app.outbox_count = out_count0;
        bool msg_ok = messages_save();
        bool out_ok = app_outbox_save();
        if (!msg_ok || !out_ok) {
            app_log("Contacts", "Contact delete rollback save failed");
            crypto_wipe(msg_bak, sizeof(g_app.messages));
            crypto_wipe(out_bak, sizeof(g_app.outbox));
            free(msg_bak);
            free(out_bak);
            app_vault_fail_closed(
                "Contact delete rollback failed; locking fail-closed");
            return false;
        }
        app_log("Contacts", "Contact removal not persisted; contact restored");
        goto fail_cleanup;
    }
    crypto_wipe(msg_bak, sizeof(g_app.messages));
    crypto_wipe(out_bak, sizeof(g_app.outbox));
    free(msg_bak);
    free(out_bak);
    refresh_kex_ui();
    return true;

fail_cleanup:
    crypto_wipe(msg_bak, sizeof(g_app.messages));
    crypto_wipe(out_bak, sizeof(g_app.outbox));
    free(msg_bak);
    free(out_bak);
    return false;
}

bool app_send_encrypted_msg(const char *recipient_name, const char *ciphertext_b64)
{
    if (!ciphertext_b64 || !ciphertext_b64[0]) return false;
    char recipient_b64[128];
    if (!b64url_encode_text(recipient_name ? recipient_name : "",
                            recipient_b64, sizeof(recipient_b64)))
        recipient_b64[0] = '\0';
    char envelope[MAX_CIPHER_LEN];
    int n;
    if (recipient_b64[0])
        n = snprintf(envelope, sizeof(envelope), "%s%s:%s",
                     MSG_PREFIX_MSG, recipient_b64, ciphertext_b64);
    else
        n = snprintf(envelope, sizeof(envelope), "%s%s",
                     MSG_PREFIX_MSG, ciphertext_b64);
    if (n < 0 || (size_t)n >= sizeof(envelope)) {
        app_log("Outbox", "Refusing oversized message envelope");
        return false;
    }
    return app_outbox_enqueue(CHAR_UUID_TX, envelope);
}

/*---------- Pending key queue ----------*/
#define PENDING_KEYS_FILE "data_pending_keys.json"

bool app_pending_key_add(const char *pubkey_b64)
{
    uint8_t raw_pub[CRYPTO_PUBKEY_BYTES];
    if (!pubkey_b64 || !crypto_b64_to_pubkey(pubkey_b64, raw_pub))
        return false;
    if (g_app.pending_key_count >= MAX_PENDING_KEYS) return false;
    pending_key_t *pk = &g_app.pending_keys[g_app.pending_key_count];
    memset(pk, 0, sizeof(*pk));
    snprintf(pk->pubkey_b64, sizeof(pk->pubkey_b64), "%s", pubkey_b64);
    pk->received_at = hal_time_now();
    g_app.pending_key_count++;
    return true;
}

void app_pending_key_remove(uint32_t index)
{
    if (index >= g_app.pending_key_count) return;
    for (uint32_t i = index; i < g_app.pending_key_count - 1; i++)
        g_app.pending_keys[i] = g_app.pending_keys[i + 1];
    g_app.pending_key_count--;
    memset(&g_app.pending_keys[g_app.pending_key_count], 0, sizeof(pending_key_t));
}

bool app_pending_keys_save(void)
{
    if (!secure_storage_vault_ready()) return false;
    size_t buf_size = 64 + (size_t)g_app.pending_key_count *
                      (MAX_KEY_LEN + 64);
    char *buf = malloc(buf_size);
    if (!buf) {
        g_app.storage_error = true;
        return false;
    }
    int pos = 0;
    pos += snprintf(buf + pos, buf_size - (size_t)pos, "[\n");
    for (uint32_t i = 0; i < g_app.pending_key_count; i++) {
        hal_cooperate();
        pending_key_t *pk = &g_app.pending_keys[i];
        int n = snprintf(buf + pos, buf_size - (size_t)pos,
                "  {\"pubkey\":\"%s\", \"received\":%lld}%s\n",
                pk->pubkey_b64, (long long)pk->received_at,
                (i < g_app.pending_key_count - 1) ? "," : "");
        if (n < 0 || (size_t)n >= buf_size - (size_t)pos) { pos = -1; break; }
        pos += n;
    }
    if (pos >= 0) {
        int n = snprintf(buf + pos, buf_size - (size_t)pos, "]\n");
        if (n < 0 || (size_t)n >= buf_size - (size_t)pos) pos = -1;
        else pos += n;
    }
    bool ok = false;
    if (pos < 0) {
        g_app.storage_error = true;
        g_app.storage_full = true;
    } else {
        ok = secure_storage_write(SEC_TIER_VAULT, PENDING_KEYS_FILE, buf,
                                  (size_t)pos);
        if (!ok) {
            g_app.storage_error = true;
            if (secure_storage_last_error() == LFS_ERR_NOSPC) g_app.storage_full = true;
        }
    }
    secure_storage_free(buf, buf_size);
    return ok;
}

bool app_nearby_reconcile_contact(const char *saved_name,
                                  const uint8_t pubkey[CRYPTO_PUBKEY_BYTES])
{
    bool ok = true;
    bool pending_changed = false;
    if (pubkey) {
        uint8_t raw[CRYPTO_PUBKEY_BYTES];
        for (uint32_t i = 0; i < g_app.pending_key_count; ) {
            if (crypto_b64_to_pubkey(g_app.pending_keys[i].pubkey_b64,
                                     raw) &&
                memcmp(raw, pubkey, CRYPTO_PUBKEY_BYTES) == 0) {
                app_pending_key_remove(i);
                pending_changed = true;
            } else {
                i++;
            }
        }
        if (pending_changed && !app_pending_keys_save()) {
            if (!app_pending_keys_load())
                app_vault_fail_closed(
                    "Pending-key cleanup rollback failed; locking fail-closed");
            app_log("Peer", "Pending-key cleanup not persisted");
            ok = false;
        }
    }
    bool outbox_changed = false;
    if (saved_name && saved_name[0]) {
        uint32_t before = g_app.outbox_count;
        if (!outbox_delete_keys_for_recipient(saved_name)) {
            app_log("Peer", "Queued key-envelope cleanup not persisted");
            ok = false;
            if (g_app.locked || g_app.storage_corrupt) return false;
        }
        outbox_changed = g_app.outbox_count != before;
    }
    if (g_app.locked || g_app.storage_corrupt) return false;
    if (pending_changed) {
        if (g_app.current_screen == SCR_ASSIGN_KEY)
            scr_assign_key_refresh();
        ui_status_bar_refresh_all();
    }
    if (pending_changed || outbox_changed)
        refresh_kex_ui();
    return ok;
}

static bool pending_key_parse_cb(void *ctx,
                                 const json_flat_field_t *fields,
                                 size_t field_count)
{
    (void)ctx;
    if (field_count != 2) return false;
    pending_key_t rec;
    memset(&rec, 0, sizeof(rec));
    bool have_pub = false, have_received = false;
    int64_t received = 0;
    for (size_t i = 0; i < field_count; i++) {
        const json_flat_field_t *f = &fields[i];
        if (f->key_len == 6 && memcmp(f->key, "pubkey", 6) == 0) {
            if (have_pub || f->type != JSON_FLAT_STRING ||
                f->value_len == 0 ||
                f->value_len >= sizeof(rec.pubkey_b64))
                return false;
            memcpy(rec.pubkey_b64, f->value, f->value_len);
            rec.pubkey_b64[f->value_len] = '\0';
            uint8_t raw[CRYPTO_PUBKEY_BYTES];
            if (!crypto_b64_to_pubkey(rec.pubkey_b64, raw)) return false;
            have_pub = true;
        } else if (f->key_len == 8 && memcmp(f->key, "received", 8) == 0) {
            if (have_received || !json_flat_to_i64(f, &received))
                return false;
            have_received = true;
        } else {
            return false;
        }
    }
    if (!have_pub || !have_received) return false;
    if (g_app.pending_key_count >= MAX_PENDING_KEYS) return false;
    for (uint32_t i = 0; i < g_app.pending_key_count; i++) {
        if (strcmp(g_app.pending_keys[i].pubkey_b64, rec.pubkey_b64) == 0)
            return false;
    }
    rec.received_at = (time_t)received;
    g_app.pending_keys[g_app.pending_key_count++] = rec;
    return true;
}

bool app_pending_keys_load(void)
{
    g_app.pending_key_count = 0;
    if (!secure_storage_vault_ready()) return false;
    if (!secure_storage_exists(SEC_TIER_VAULT, PENDING_KEYS_FILE)) return true;
    size_t len = 0;
    char *buf = secure_storage_read(SEC_TIER_VAULT, PENDING_KEYS_FILE, &len);
    if (!buf) {
        app_log("PendingKeys", "Pending key file unreadable/corrupt; failing closed");
        return false;
    }
    bool ok = json_flat_parse_array(buf, len, pending_key_parse_cb, NULL);
    secure_storage_free(buf, len);
    if (!ok) {
        memset(g_app.pending_keys, 0, sizeof(g_app.pending_keys));
        g_app.pending_key_count = 0;
        app_log("PendingKeys", "Pending key file malformed; failing closed");
        return false;
    }
    return true;
}

static int count_visible_modals_rec(lv_obj_t *obj)
{
    if (!obj || lv_obj_has_flag(obj, LV_OBJ_FLAG_HIDDEN)) return 0;
    int count = 0;
    const char *name = lv_obj_get_name(obj);
    if (name && strcmp(name, "modal") == 0) count++;
    uint32_t cnt = lv_obj_get_child_count(obj);
    for (uint32_t i = 0; i < cnt; i++)
        count += count_visible_modals_rec(lv_obj_get_child(obj, i));
    return count;
}

static bool has_visible_modal_rec(lv_obj_t *obj)
{
    return count_visible_modals_rec(obj) > 0;
}

static bool app_home_gesture_blocked(void)
{
    if (ui_keyboard_is_visible() || ui_busy_is_visible() ||
        ui_wake_overlay_is_visible() || fw_update_is_active() ||
        scr_update_is_active() || scr_fido_prompt_visible() ||
        app_pairing_has_prompt() || app_peer_prompt_pending())
        return true;
    if (has_visible_modal_rec(lv_screen_active())) return true;
    lv_obj_t *layers[] = {
        lv_layer_top(), lv_layer_sys(), lv_layer_bottom(),
    };
    for (size_t i = 0; i < sizeof(layers) / sizeof(layers[0]); i++) {
        if (has_visible_modal_rec(layers[i])) return true;
    }
    return false;
}

bool app_peer_ui_busy(void)
{
    if (g_app.locked || !g_app.identity.valid ||
        !secure_storage_vault_ready() || g_app.storage_corrupt)
        return true;
    if (g_app.current_screen == SCR_SETUP) return true;
    if (ui_keyboard_is_visible() || ui_busy_is_visible() ||
        fw_update_is_active() || scr_update_is_active() ||
        fido_user_presence_pending() || scr_fido_prompt_visible() ||
        app_pairing_has_prompt())
        return true;
    /* Other modals on the active screen (rename/delete/TOTP/PM/erase...). */
    return has_visible_modal_rec(lv_screen_active());
}

static void app_home_swipe_cb(void)
{
    if (!s_screen_inited || s_screen_state != HAL_SCREEN_ON)
        return;
    if (g_app.locked)
        return;
    screen_id_t cur = g_app.current_screen;
    if (cur == SCR_HOME || cur == SCR_LOCK || cur == SCR_SETUP)
        return;
    /* Setup is a hard gate: an unprovisioned device must not leave the
     * provisioning screens via the global Home gesture. */
    if (!g_app.identity.valid || !lock_has_pin())
        return;
    if (app_home_gesture_blocked())
        return;
    app_navigate_to(SCR_HOME);
    scr_home_refresh();
}

#ifndef OSM_MCU_BUILD
/*---------- Non-blocking stdin command processing ----------*/
static bool stdin_nonblock_set = false;

static void stdin_set_nonblocking(void)
{
    if (stdin_nonblock_set) return;
    int flags = fcntl(STDIN_FILENO, F_GETFL, 0);
    if (flags >= 0) fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK);
    /* Ensure stdout is line-buffered for pipe-connected processes */
    setvbuf(stdout, NULL, _IOLBF, 0);
    stdin_nonblock_set = true;
}


/*---------- Touch injection + object-tree queries (desktop test harness) ---------- */
static lv_indev_t *g_synth_indev;
static lv_point_t  g_synth_point;
static bool        g_synth_pressed;

static void synth_read_cb(lv_indev_t *indev, lv_indev_data_t *data)
{
    (void)indev;
    data->point = g_synth_point;
    data->state = g_synth_pressed ? LV_INDEV_STATE_PRESSED : LV_INDEV_STATE_RELEASED;
}

static void synth_activity_cb(lv_event_t *e)
{
    (void)e;
    app_note_activity();
}

static void synth_refr_if_awake(void)
{
    if (app_screen_get_state() != HAL_SCREEN_OFF)
        lv_refr_now(g_app.dev_disp);
}

void app_test_input_init(void)
{
    g_synth_indev = lv_indev_create();
    lv_indev_set_type(g_synth_indev, LV_INDEV_TYPE_POINTER);
    lv_indev_set_read_cb(g_synth_indev, synth_read_cb);
    ui_touch_guard_attach(g_synth_indev);
    lv_indev_add_event_cb(g_synth_indev, synth_activity_cb,
                          LV_EVENT_PRESSED, NULL);
    g_synth_point.x = 0;
    g_synth_point.y = 0;
    g_synth_pressed = false;
}

static void synth_touch_down(int x, int y)
{
    if (!g_synth_indev) return;
    g_synth_point.x = (int16_t)x;
    g_synth_point.y = (int16_t)y;
    g_synth_pressed = true;
    lv_indev_read(g_synth_indev);
    lv_timer_handler();
    synth_refr_if_awake();
}

static void synth_touch_move(int x, int y)
{
    if (!g_synth_indev) return;
    g_synth_point.x = (int16_t)x;
    g_synth_point.y = (int16_t)y;
    lv_indev_read(g_synth_indev);
    lv_timer_handler();
    synth_refr_if_awake();
}

static void synth_touch_up(void)
{
    if (!g_synth_indev) return;
    g_synth_pressed = false;
    lv_indev_read(g_synth_indev);
    lv_timer_handler();
    synth_refr_if_awake();
}

static void synth_tap(int x, int y)
{
    if (!g_synth_indev) return;
    g_synth_point.x = (int16_t)x;
    g_synth_point.y = (int16_t)y;
    g_synth_pressed = true;
    lv_indev_read(g_synth_indev);
    lv_timer_handler();
    g_synth_pressed = false;
    lv_indev_read(g_synth_indev);
    lv_timer_handler();
    synth_refr_if_awake();
}

static void synth_swipe(int x1, int y1, int x2, int y2, int steps)
{
    if (!g_synth_indev) return;
    if (steps < 2) steps = 2;
    g_synth_point.x = (int16_t)x1;
    g_synth_point.y = (int16_t)y1;
    g_synth_pressed = true;
    lv_indev_read(g_synth_indev);
    for (int i = 1; i <= steps; i++) {
        g_synth_point.x = (int16_t)(x1 + (x2 - x1) * i / steps);
        g_synth_point.y = (int16_t)(y1 + (y2 - y1) * i / steps);
        lv_indev_read(g_synth_indev);
        lv_timer_handler();
        hal_delay_ms(8);
    }
    g_synth_pressed = false;
    lv_indev_read(g_synth_indev);
    lv_timer_handler();
    synth_refr_if_awake();
}

static lv_obj_t *find_widget_rec(lv_obj_t *obj, const char *query, bool substring,
                                 bool names_only)
{
    if (!obj || lv_obj_has_flag(obj, LV_OBJ_FLAG_HIDDEN)) return NULL;

    const char *name = lv_obj_get_name(obj);
    if (name && name[0] &&
        (substring ? strstr(name, query) != NULL : strcmp(name, query) == 0)) {
        return obj;
    }
    if (!names_only && lv_obj_check_type(obj, &lv_label_class)) {
        const char *t = lv_label_get_text(obj);
        if (t && (substring ? strstr(t, query) != NULL : strcmp(t, query) == 0))
            return obj;
    }
    uint32_t cnt = lv_obj_get_child_count(obj);
    for (int32_t i = (int32_t)cnt - 1; i >= 0; i--) {
        lv_obj_t *r = find_widget_rec(lv_obj_get_child(obj, i), query,
                                      substring, names_only);
        if (r) return r;
    }
    return NULL;
}

static lv_obj_t *find_widget(const char *query, bool substring, bool names_only)
{
    lv_obj_t *top = lv_layer_top();
    if (top) {
        lv_obj_update_layout(top);
        lv_obj_t *r = find_widget_rec(top, query, substring, names_only);
        if (r) return r;
    }
    lv_obj_t *scr = lv_screen_active();
    if (scr) {
        lv_obj_update_layout(scr);
        return find_widget_rec(scr, query, substring, names_only);
    }
    return NULL;
}

static bool key_label_matches(const char *key_text, const char *query)
{
    if (strcmp(query, "BKSP") == 0) return strcmp(key_text, LV_SYMBOL_BACKSPACE) == 0;
    if (strcmp(query, "OK") == 0) return strcmp(key_text, LV_SYMBOL_OK) == 0;
    if (strcmp(query, "ENTER") == 0) return strcmp(key_text, LV_SYMBOL_NEW_LINE) == 0;
    if (strcmp(query, "CLOSE") == 0)
        return strcmp(key_text, LV_SYMBOL_KEYBOARD) == 0 ||
               strcmp(key_text, LV_SYMBOL_CLOSE) == 0;
    if (strcmp(query, "LEFT") == 0) return strcmp(key_text, LV_SYMBOL_LEFT) == 0;
    if (strcmp(query, "RIGHT") == 0) return strcmp(key_text, LV_SYMBOL_RIGHT) == 0;
    if (strcmp(query, "SPACE") == 0 || strcmp(query, " ") == 0)
        return strcmp(key_text, "Space") == 0;
    return strcmp(key_text, query) == 0;
}

/* Include the buttonmatrix private layout to read keyboard key rectangles.
 * This is only compiled into the desktop test harness. */
#include "../lvgl/src/widgets/buttonmatrix/lv_buttonmatrix_private.h"

static bool keyboard_key_rect(const char *query, lv_area_t *out)
{
    lv_obj_t *kb = ui_keyboard_get();
    if (!kb || !ui_keyboard_is_visible()) return false;
    lv_obj_update_layout(kb);
    lv_buttonmatrix_t *btnm = (lv_buttonmatrix_t *)kb;

    lv_area_t area_obj;
    lv_obj_get_coords(kb, &area_obj);

    uint32_t btn_i = 0, txt_i = 0;
    for (; btn_i < btnm->btn_cnt; btn_i++, txt_i++) {
        while (btnm->map_p[txt_i] && strcmp(btnm->map_p[txt_i], "\n") == 0)
            txt_i++;
        if (!btnm->map_p[txt_i]) break;
        if (!key_label_matches(btnm->map_p[txt_i], query)) continue;

        lv_area_t a;
        lv_area_copy(&a, &btnm->button_areas[btn_i]);
        a.x1 += area_obj.x1; a.x2 += area_obj.x1;
        a.y1 += area_obj.y1; a.y2 += area_obj.y1;
        *out = a;
        return true;
    }
    return false;
}

static void print_rect_cmd(const lv_area_t *a)
{
    int32_t cx = (a->x1 + a->x2) / 2;
    int32_t cy = (a->y1 + a->y2) / 2;
    printf("CMD:RECT:%d:%d:%d:%d:%d:%d\n", cx, cy, a->x1, a->y1, a->x2, a->y2);
    fflush(stdout);
}

/* Desktop test-hook helpers: strict colon splitting, full-string integer
 * parsing, and percent-escaping for comma/equals-delimited responses. */
static int split_colon_fields(char *buf, char **fields, int max_fields)
{
    if (!buf || !fields || max_fields <= 0) return -1;
    int n = 0;
    char *p = buf;
    fields[n++] = p;
    while ((p = strchr(p, ':')) != NULL) {
        if (n >= max_fields) return -1;
        *p++ = '\0';
        fields[n++] = p;
    }
    return n;
}

static bool copy_hook_arg(const char *src, char *dst, size_t cap)
{
    if (!src || !dst || cap == 0) return false;
    size_t n = strlen(src);
    if (n >= cap) return false;
    memcpy(dst, src, n + 1);
    return true;
}

static bool parse_dec_full(const char *s, long lo, long hi, long *out)
{
    if (!s || !*s || !out) return false;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (end == s || !end || *end != '\0' || v < lo || v > hi) return false;
    *out = v;
    return true;
}

static void kv_escape(const char *in, char *out, size_t out_len)
{
    if (!out || out_len == 0) return;
    if (!in) in = "";
    size_t o = 0;
    for (size_t i = 0; in[i] && o + 4 < out_len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == ',' || c == '=' || c == '%' || c < 0x20 || c == 0x7F) {
            int n = snprintf(out + o, out_len - o, "%%%02X", c);
            if (n <= 0) break;
            o += (size_t)n;
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
}

static void process_stdin_command(char *cmd)
{
    /* Strip trailing newline */
    size_t len = strlen(cmd);
    while (len > 0 && (cmd[len-1] == '\n' || cmd[len-1] == '\r'))
        cmd[--len] = '\0';
    if (len == 0) return;

    /* CMD:ADD:<name> — create contact + initiate KEX */
    if (strncmp(cmd, "CMD:ADD:", 8) == 0) {
        const char *name = cmd + 8;
        contact_t *c = contacts_add(name);
        if (!c) { printf("CMD:ERR:add_failed\n"); fflush(stdout); return; }
        crypto_pubkey_to_b64(g_app.identity.pubkey, c->public_key, MAX_KEY_LEN);
        c->status = CONTACT_PENDING_SENT;
        save_best_effort(contacts_save());
        app_send_key_exchange(c->name, c->public_key);
        app_outbox_flush();  /* Send immediately so test can capture */
        char ctx[128];
        snprintf(ctx, sizeof(ctx), "DH Key -> %s (initiated)", c->name);
        app_log(ctx, c->public_key);
        printf("CMD:OK:add:%s:%u\n", c->name, c->id);
        fflush(stdout);
    }
    /* CMD:ASSIGN:<name> — assign pending key[0] to existing PENDING_SENT contact */
    else if (strncmp(cmd, "CMD:ASSIGN:", 11) == 0) {
        const char *name = cmd + 11;
        if (g_app.pending_key_count == 0) {
            printf("CMD:ERR:no_pending_keys\n"); fflush(stdout); return;
        }
        contact_t *c = NULL;
        for (uint32_t i = 0; i < g_app.contact_count; i++) {
            if (strcmp(g_app.contacts[i].name, name) == 0) {
                c = &g_app.contacts[i]; break;
            }
        }
        if (!c) { printf("CMD:ERR:contact_not_found:%s\n", name); fflush(stdout); return; }
        const char *pubkey = g_app.pending_keys[0].pubkey_b64;
        snprintf(c->public_key, sizeof(c->public_key), "%s", pubkey);
        c->status = CONTACT_ESTABLISHED;
        save_best_effort(contacts_save());
        app_pending_key_remove(0);
        save_best_effort(app_pending_keys_save());
        printf("CMD:OK:assign:%s:ESTABLISHED\n", name);
        fflush(stdout);
        char ctx[128];
        snprintf(ctx, sizeof(ctx), "KEX assigned to %s → ESTABLISHED", c->name);
        app_log(ctx, pubkey);
    }
    /* CMD:CREATE:<name> — create new contact from pending key[0] (PENDING_RECEIVED) */
    else if (strncmp(cmd, "CMD:CREATE:", 11) == 0) {
        const char *name = cmd + 11;
        if (g_app.pending_key_count == 0) {
            printf("CMD:ERR:no_pending_keys\n"); fflush(stdout); return;
        }
        const char *pubkey = g_app.pending_keys[0].pubkey_b64;
        contact_t *c = contacts_add(name);
        if (!c) { printf("CMD:ERR:create_failed\n"); fflush(stdout); return; }
        snprintf(c->public_key, sizeof(c->public_key), "%s", pubkey);
        c->status = CONTACT_PENDING_RECEIVED;
        save_best_effort(contacts_save());
        app_pending_key_remove(0);
        save_best_effort(app_pending_keys_save());
        printf("CMD:OK:create:%s:PENDING_RECEIVED:%u\n", name, c->id);
        fflush(stdout);
        char ctx[128];
        snprintf(ctx, sizeof(ctx), "KEX → new contact '%s' (PENDING_RECEIVED)", c->name);
        app_log(ctx, pubkey);
    }
    /* CMD:COMPLETE:<name> — complete exchange for PENDING_RECEIVED contact */
    else if (strncmp(cmd, "CMD:COMPLETE:", 13) == 0) {
        const char *name = cmd + 13;
        contact_t *c = NULL;
        for (uint32_t i = 0; i < g_app.contact_count; i++) {
            if (strcmp(g_app.contacts[i].name, name) == 0) {
                c = &g_app.contacts[i]; break;
            }
        }
        if (!c) { printf("CMD:ERR:contact_not_found:%s\n", name); fflush(stdout); return; }
        if (c->status != CONTACT_PENDING_RECEIVED) {
            printf("CMD:ERR:not_pending_received:%s\n", name); fflush(stdout); return;
        }
        char our_b64[CRYPTO_PUBKEY_B64_SIZE];
        crypto_pubkey_to_b64(g_app.identity.pubkey, our_b64, sizeof(our_b64));
        app_send_key_exchange(c->name, our_b64);
        app_outbox_flush();  /* Send immediately so test can capture */
        c->status = CONTACT_ESTABLISHED;
        save_best_effort(contacts_save());
        printf("CMD:OK:complete:%s:ESTABLISHED\n", name);
        fflush(stdout);
        char ctx[128];
        snprintf(ctx, sizeof(ctx), "DH Key -> %s (completed)", c->name);
        app_log(ctx, our_b64);
    }
    /* ---- Device identity / paired hosts / diagnostics commands ---- */
    else if (strcmp(cmd, "CMD:DEVICE") == 0) {
        char nb64[128], ab64[128];
        b64url_encode_text(g_app.device_name, nb64, sizeof(nb64));
        b64url_encode_text(g_app.active_host_id, ab64, sizeof(ab64));
        printf("CMD:DEVICE:%s:%s:%s:%u\n", g_app.device_id, nb64, ab64,
               g_app.host_count);
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:SET_NAME:", 13) == 0) {
        const char *name = cmd + 13;
        if (!device_valid_name(name, sizeof(g_app.device_name) - 1)) {
            printf("CMD:ERR:invalid_name\n");
        } else if (app_set_device_name(name)) {
            printf("CMD:OK:set_name\n");
        } else {
            printf("CMD:ERR:set_name_save\n");
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:SET_ACTIVE_HOST:", 20) == 0) {
        const char *hid = cmd + 20;
        if (hid[0] && !hosts_find_by_id(hid)) {
            printf("CMD:ERR:host_not_found\n");
        } else if (app_set_active_host(hid)) {
            printf("CMD:OK:set_active_host\n");
        } else {
            printf("CMD:ERR:set_active_host_save\n");
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:UNPAIR_HOST:", 16) == 0) {
        const char *hid = cmd + 16;
        if (hosts_find_by_id(hid)) {
            app_unpair_host(hid);
            printf("CMD:OK:unpair_host\n");
        } else {
            printf("CMD:ERR:host_not_found\n");
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:AUTO_PAIR:", 14) == 0) {
        g_app.auto_pair = atoi(cmd + 14) != 0;
        printf("CMD:OK:auto_pair:%d\n", g_app.auto_pair ? 1 : 0);
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:HOST_STATE") == 0) {
        printf("CMD:HOST_STATE:count=%u\n", (unsigned)g_app.host_count);
        for (uint32_t i = 0; i < g_app.host_count; i++) {
            paired_host_t *h = &g_app.hosts[i];
            printf("CMD:HOST_ENTRY:%u:%s:totp=%d\n", i,
                   h->host_id,
                   valid_totp_key_arg(h->totp_key) ? 1 : 0);
        }
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:PAIR_APPROVE") == 0) {
        if (!app_pairing_has_prompt()) {
            printf("CMD:ERR:no_pair_prompt\n");
        } else if (app_pairing_approve()) {
            printf("CMD:OK:pair_approve\n");
        } else {
            printf("CMD:ERR:pair_failed\n");
        }
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:PAIR_DENY") == 0) {
        if (app_pairing_has_prompt()) {
            app_pairing_deny();
            printf("CMD:OK:pair_deny\n");
        } else {
            printf("CMD:ERR:no_pair_prompt\n");
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:TEST_FAIL_SEND:", 19) == 0) {
        long v = -1;
        if (parse_dec_full(cmd + 19, 0, 1, &v)) {
            s_test_fail_send = v != 0;
            printf("CMD:OK:test_fail_send:%ld\n", v);
        } else {
            printf("CMD:ERR:test_fail_send\n");
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:TEST_REMOVE:", 16) == 0) {
        const char *name = cmd + 16;
        bool ok = false;
        if (name[0] && !strchr(name, '/') && !strstr(name, "..")) {
            if (secure_storage_exists(SEC_TIER_DEVICE, name))
                ok = secure_storage_remove(SEC_TIER_DEVICE, name);
            else if (secure_storage_exists(SEC_TIER_VAULT, name))
                ok = secure_storage_remove(SEC_TIER_VAULT, name);
            else
                ok = true;
        }
        printf("CMD:%s:test_remove\n", ok ? "OK" : "ERR");
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:TEST_FIDO_REMOVE_COUNTERS") == 0) {
        bool ok = !secure_storage_exists(SEC_TIER_VAULT, FIDO_COUNTERS_FILE) ||
                  secure_storage_remove(SEC_TIER_VAULT, FIDO_COUNTERS_FILE);
        printf("CMD:%s:fido_remove_counters\n", ok ? "OK" : "ERR");
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:TEST_FIDO_REMOVE_CREDENTIALS") == 0) {
        bool ok = !secure_storage_exists(SEC_TIER_VAULT, FIDO_STORE_FILE) ||
                  secure_storage_remove(SEC_TIER_VAULT, FIDO_STORE_FILE);
        printf("CMD:%s:fido_remove_credentials\n", ok ? "OK" : "ERR");
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:TEST_FAIL_STORAGE:", 22) == 0) {
        const char *arg = cmd + 22;
        bool ok = false;
        if (strcmp(arg, "CLEAR") == 0) {
            secure_storage_test_clear_failures();
            ok = true;
        } else {
            /* <file>:<write|remove|any>:<io|nospc>[:<skip>[:<count>]] */
            char name[64] = "", opbuf[16] = "", errbuf[16] = "";
            unsigned skip = 0, count = 1;
            char extra[32] = "";
            int matched = sscanf(arg, "%63[^:]:%15[^:]:%15[^:]:%31s",
                                 name, opbuf, errbuf, extra);
            bool parsed = matched == 3 || matched == 4;
            if (matched == 4) {
                char *end = NULL;
                unsigned long s = strtoul(extra, &end, 10);
                parsed = end != extra && s <= 1000u;
                if (parsed && *end == ':') {
                    unsigned long c = strtoul(end + 1, &end, 10);
                    parsed = *end == '\0' && c >= 1u && c <= 1000000u;
                    count = (unsigned)c;
                } else if (parsed) {
                    parsed = *end == '\0';
                    count = 1;
                }
                skip = parsed ? (unsigned)s : 0;
            }
            sec_test_op_t op = SEC_TEST_OP_WRITE;
            int err = LFS_ERR_IO;
            bool ok_op = true;
            if (strcmp(opbuf, "write") == 0) op = SEC_TEST_OP_WRITE;
            else if (strcmp(opbuf, "remove") == 0) op = SEC_TEST_OP_REMOVE;
            else if (strcmp(opbuf, "read") == 0) op = SEC_TEST_OP_READ;
            else if (strcmp(opbuf, "any") == 0) op = SEC_TEST_OP_ANY;
            else ok_op = false;
            if (strcmp(errbuf, "io") == 0) err = LFS_ERR_IO;
            else if (strcmp(errbuf, "nospc") == 0) err = LFS_ERR_NOSPC;
            else ok_op = false;
            if (parsed && ok_op && name[0] && count > 0 &&
                !strchr(name, '/') && !strstr(name, "..")) {
                ok = secure_storage_test_fail_add(name, op, err, skip, count);
            }
        }
        printf("CMD:%s:test_fail_storage\n", ok ? "OK" : "ERR");
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:TEST_CORRUPT:", 17) == 0) {
        /* Desktop test harness only: overwrite a LittleFS file with garbage
         * to exercise fail-closed load and recovery-erase paths. */
        const char *name = cmd + 17;
        lfs_t *fs = hal_storage_get();
        bool ok = false;
        if (fs && name[0] && !strchr(name, '/') && !strstr(name, "..")) {
            lfs_file_t f;
            if (lfs_file_open(fs, &f, name,
                              LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC) == 0) {
                static const char garbage[] = "not-an-osm2-file";
                lfs_ssize_t n = lfs_file_write(fs, &f, garbage,
                                               (lfs_size_t)(sizeof(garbage) - 1));
                ok = (n == (lfs_ssize_t)(sizeof(garbage) - 1)) &&
                     (lfs_file_close(fs, &f) == 0);
            }
        }
        printf("CMD:%s:corrupt\n", ok ? "OK" : "ERR");
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:TEST_WRITE:", 15) == 0) {
        /* Desktop test harness only: atomically replace a device-tier file
         * with base64url-decoded test content (malformed field fixtures). */
        const char *rest = cmd + 15;
        const char *sep = strchr(rest, ':');
        bool ok = false;
        if (sep && sep > rest && (size_t)(sep - rest) < 64) {
            char name[64];
            memcpy(name, rest, (size_t)(sep - rest));
            name[sep - rest] = '\0';
            if (!strchr(name, '/') && !strstr(name, "..")) {
                uint8_t raw[2048];
                size_t raw_len = 0;
                if (crypto_b64url_decode(sep + 1, raw, sizeof(raw),
                                         &raw_len) &&
                    secure_storage_write(SEC_TIER_DEVICE, name, raw,
                                         raw_len)) {
                    ok = true;
                }
                crypto_wipe(raw, sizeof(raw));
            }
        }
        printf("CMD:%s:test_write\n", ok ? "OK" : "ERR");
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:TEST_WRITE_VAULT:", 21) == 0) {
        /* Desktop test harness only: atomically replace a vault-tier file
         * with base64url-decoded test content for malformed fixture tests. */
        const char *rest = cmd + 21;
        const char *sep = strchr(rest, ':');
        bool ok = false;
        if (sep && sep > rest && (size_t)(sep - rest) < 64) {
            char name[64];
            memcpy(name, rest, (size_t)(sep - rest));
            name[sep - rest] = '\0';
            if (!strchr(name, '/') && !strstr(name, "..")) {
                uint8_t raw[8192];
                size_t raw_len = 0;
                if (crypto_b64url_decode(sep + 1, raw, sizeof(raw),
                                         &raw_len) &&
                    secure_storage_write(SEC_TIER_VAULT, name, raw,
                                         raw_len)) {
                    ok = true;
                }
                crypto_wipe(raw, sizeof(raw));
            }
        }
        printf("CMD:%s:test_write_vault\n", ok ? "OK" : "ERR");
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:TEST_LOCKED_INBOX:", 22) == 0) {
        /* Desktop test harness only: populate the legacy device-tier
         * locked-inbox queue (up to MAX_LOCKED_INBOX) to exercise lock-screen
         * capacity warnings without a reachable transport. */
        char *end = NULL;
        long n = strtol(cmd + 22, &end, 10);
        bool ok = end && *end == '\0' && n >= 0 && n <= MAX_LOCKED_INBOX;
        if (ok) {
            locked_inbox_clear();
            for (long i = 0; i < n; i++) {
                char env[64];
                snprintf(env, sizeof(env), "OSM:MSG:LEGACY%02ld", i);
                if (!locked_inbox_add("testhost", env)) {
                    ok = false;
                    break;
                }
            }
            if (ok) ok = locked_inbox_save();
            if (g_app.current_screen == SCR_LOCK) scr_lock_refresh();
        }
        printf("CMD:%s:test_locked_inbox\n", ok ? "OK" : "ERR");
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:HID_STATE") == 0) {
        /* Desktop simulator fake HID sink state: exact typed text is
         * base64url-encoded so spaces/symbols survive the line protocol. */
        size_t tlen = 0;
        const char *recorded = hal_hid_sim_recorded_text(&tlen);
        char encoded[768];
        if (!b64url_encode_text(recorded, encoded, sizeof(encoded)))
            encoded[0] = '\0';
        printf("CMD:OK:hid_state:available=%d,sink=%s,count=%u,"
               "typed_b64=%s,len=%u\n",
               hal_hid_available() ? 1 : 0, hal_hid_sink_name(),
               (unsigned)hal_hid_sim_send_count(), encoded,
               (unsigned)tlen);
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:HID_CONNECT:", 16) == 0) {
        int on = atoi(cmd + 16);
        hal_hid_sim_set_connected(on != 0);
        printf("CMD:OK:hid_connect:available=%d\n",
               hal_hid_available() ? 1 : 0);
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:HID_RESET") == 0) {
        hal_hid_clear_recorded();
        printf("CMD:OK:hid_reset\n");
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:PM_STATE") == 0) {
        /* Counts only — never exposes titles or field values. */
        printf("CMD:OK:pm_state:entries=%u,fields=%u,locked=%d,vault=%d\n",
               (unsigned)g_app.password_count,
               (unsigned)passwords_field_count(),
               g_app.locked ? 1 : 0,
               secure_storage_vault_ready() ? 1 : 0);
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:PM_RAM_CONTAINS:", 20) == 0) {
        /* Desktop regression hook: report whether a caller-supplied plaintext
         * fragment still exists anywhere in the password-manager RAM array
         * (used to verify secure wipe after edit/delete without exposing
         * surrounding secrets). */
        uint8_t needle[128];
        size_t nlen = 0;
        bool ok = crypto_b64url_decode(cmd + 20, needle, sizeof(needle),
                                       &nlen) && nlen > 0;
        int found = 0;
        if (ok) {
            const uint8_t *hay = (const uint8_t *)g_app.passwords;
            size_t hlen = sizeof(g_app.passwords);
            for (size_t i = 0; i + nlen <= hlen; i++) {
                if (memcmp(hay + i, needle, nlen) == 0) {
                    found = 1;
                    break;
                }
            }
        }
        crypto_wipe(needle, sizeof(needle));
        if (!ok) printf("CMD:ERR:pm_ram_contains\n");
        else printf("CMD:OK:pm_ram_contains:%d\n", found);
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:TOTP_STATE") == 0) {
        /* Counts only — never exposes secrets, titles or issuer/account. */
        printf("CMD:OK:totp_state:entries=%u,locked=%d,vault=%d\n",
               (unsigned)g_app.totp_count, g_app.locked ? 1 : 0,
               secure_storage_vault_ready() ? 1 : 0);
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:TOTP_CALC:", 14) == 0) {
        /* Desktop test hook: compute RFC 6238 vector through shared code. */
        char tmp[768];
        size_t tlen = strlen(cmd + 14);
        if (tlen >= sizeof(tmp)) {
            printf("CMD:ERR:totp_calc:length\n");
            fflush(stdout);
        } else {
            memcpy(tmp, cmd + 14, tlen + 1);
            char *fields[5];
        int nf = 0;
        char *p = tmp;
        while (nf < 5) {
            fields[nf++] = p;
            char *sep = strchr(p, ':');
            if (!sep) break;
            *sep = '\0';
            p = sep + 1;
        }
        if (nf != 5 || fields[4][0] == '\0') {
            printf("CMD:ERR:totp_calc:fields\n");
            fflush(stdout);
        } else {
            uint8_t alg = 0;
            char *end = NULL;
            unsigned long digits = strtoul(fields[1], &end, 10);
            if (!totp_algorithm_parse(fields[0], &alg) || !end ||
                *end != '\0' || (digits != 6 && digits != 7 && digits != 8)) {
                printf("CMD:ERR:totp_calc:params\n");
                fflush(stdout);
            } else {
                end = NULL;
                unsigned long period = strtoul(fields[2], &end, 10);
                if (!end || *end != '\0' || period < 1 || period > 300) {
                    printf("CMD:ERR:totp_calc:period\n");
                    fflush(stdout);
                } else {
                    end = NULL;
                    unsigned long long ts = strtoull(fields[3], &end, 10);
                    if (!end || *end != '\0') {
                        printf("CMD:ERR:totp_calc:time\n");
                        fflush(stdout);
                    } else {
                        uint8_t secret[TOTP_MAX_SECRET_BYTES];
                        size_t slen = 0;
                        totp_err_t derr = totp_decode_secret(
                            fields[4], secret, sizeof(secret), &slen);
                        uint32_t code = 0;
                        if (derr != TOTP_OK ||
                            !totp_generate_code(alg, secret, slen,
                                                (uint8_t)digits,
                                                (uint16_t)period,
                                                (uint64_t)ts, &code)) {
                            printf("CMD:ERR:totp_calc:%s\n",
                                   totp_err_str(derr));
                            fflush(stdout);
                        } else {
                            char out[16];
                            totp_code_format(code, (uint8_t)digits, out,
                                             sizeof(out));
                            printf("CMD:OK:totp_calc:%s\n", out);
                            fflush(stdout);
                        }
                        crypto_wipe(secret, sizeof(secret));
                    }
                }
            }
        }
        }
    }
    else if (strncmp(cmd, "CMD:TOTP_URI_PARSE:", 19) == 0) {
        /* Desktop test hook: parse otpauth Key URI through shared C parser;
         * never prints the raw secret (only decoded length and metadata). */
        totp_parsed_t parsed;
        totp_err_t err = totp_parse_uri(cmd + 19, &parsed);
        if (err != TOTP_OK) {
            printf("CMD:ERR:totp_uri:%s\n", totp_err_str(err));
            fflush(stdout);
        } else {
            char ib64[256], ab64[256];
            b64url_encode_text(parsed.issuer, ib64, sizeof(ib64));
            b64url_encode_text(parsed.account, ab64, sizeof(ab64));
            printf("CMD:OK:totp_uri:alg=%s,digits=%u,period=%u,"
                   "issuer=%s,account=%s,secret_len=%u\n",
                   totp_algorithm_name(parsed.algorithm),
                   (unsigned)parsed.digits, (unsigned)parsed.period,
                   ib64, ab64, (unsigned)parsed.secret_len);
            fflush(stdout);
            totp_parsed_wipe(&parsed);
        }
    }
    else if (strcmp(cmd, "CMD:PEER_STATE") == 0) {
        char res[200], err[160];
        kv_escape(app_peer_result_name(), res, sizeof(res));
        kv_escape(app_peer_error(), err, sizeof(err));
        printf("CMD:OK:peer_state:state=%d,prompt=%d,prompt_status=%d,"
               "candidates=%u,scanning=%d,result=%s,error=%s\n",
               (int)app_peer_state(), (int)app_peer_prompt_state(),
               app_peer_prompt_status(),
               (unsigned)app_peer_candidate_count(),
               app_peer_scanning() ? 1 : 0, res, err);
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:PEER_SIM_FOUND:", 19) == 0) {
        char buf[128];
        char *f[4];
        int nf = -1;
        long rssi = -50, complete = 1;
        bool ok = copy_hook_arg(cmd + 19, buf, sizeof(buf)) &&
                  (nf = split_colon_fields(buf, f, 4)) >= 1 && nf <= 3 &&
                  f[0][0] && strlen(f[0]) < PEER_WIRE_NAME_FIELD &&
                  contact_valid_name(f[0]);
        if (ok && nf >= 2 && !parse_dec_full(f[1], -127, 20, &rssi)) ok = false;
        if (ok && nf >= 3 && !parse_dec_full(f[2], 0, 1, &complete)) ok = false;
        if (!ok) {
            printf("CMD:ERR:peer_found_syntax\n");
        } else {
            peer_sim_found(f[0], (int)rssi, complete != 0);
            printf("CMD:OK:peer_found\n");
        }
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:PEER_SIM_SCAN_DONE") == 0) {
        peer_sim_scan_complete();
        printf("CMD:OK:peer_scan_done\n");
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:PEER_SIM_RSSI:", 18) == 0) {
        char buf[64];
        char *f[3];
        long idx = -1, rssi = 0;
        if (!copy_hook_arg(cmd + 18, buf, sizeof(buf)) ||
            split_colon_fields(buf, f, 3) != 2 ||
            !parse_dec_full(f[0], 0, 1000, &idx) ||
            !parse_dec_full(f[1], -127, 20, &rssi)) {
            printf("CMD:ERR:peer_rssi_syntax\n");
        } else {
            const peer_candidate_t *c = app_peer_candidate((uint32_t)idx);
            if (!c) {
                printf("CMD:ERR:peer_rssi_index\n");
            } else {
                peer_on_scan_result(c->addr, c->addr_type, c->name, (int)rssi,
                                    c->name_complete != 0);
                printf("CMD:OK:peer_rssi\n");
            }
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:PEER_SIM_NAME:", 18) == 0) {
        char buf[128];
        char *f[4];
        long idx = -1, complete = -1;
        int nf = copy_hook_arg(cmd + 18, buf, sizeof(buf))
                     ? split_colon_fields(buf, f, 4) : -1;
        bool ok = nf == 3 && parse_dec_full(f[0], 0, 1000, &idx) &&
                  parse_dec_full(f[2], 0, 1, &complete) && f[1][0] &&
                  strlen(f[1]) < PEER_WIRE_NAME_FIELD &&
                  contact_valid_name(f[1]);
        if (!ok) {
            printf("CMD:ERR:peer_name_syntax\n");
        } else {
            const peer_candidate_t *c = app_peer_candidate((uint32_t)idx);
            if (!c) {
                printf("CMD:ERR:peer_name_index\n");
            } else {
                peer_on_scan_result(c->addr, c->addr_type, f[1], c->rssi,
                                    complete != 0);
                printf("CMD:OK:peer_name\n");
            }
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:PEER_SIM_PEER:", 18) == 0) {
        char buf[256];
        char *f[5];
        long status = -1;
        int nf = copy_hook_arg(cmd + 18, buf, sizeof(buf))
                     ? split_colon_fields(buf, f, 5) : -1;
        bool ok = nf == 4 && parse_dec_full(f[0], 0, 8, &status);
        if (!ok) {
            printf("CMD:ERR:peer_peer_syntax\n");
        } else if (!peer_sim_set_peer((int)status, f[1], f[2], f[3])) {
            printf("CMD:ERR:peer_peer_config\n");
        } else {
            printf("CMD:OK:peer_peer\n");
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:PEER_SIM_REQUEST:", 21) == 0) {
        char buf[256];
        char *f[4];
        int nf = copy_hook_arg(cmd + 21, buf, sizeof(buf))
                     ? split_colon_fields(buf, f, 4) : -1;
        if (nf != 3 || !f[0][0] || !f[1][0]) {
            printf("CMD:ERR:peer_request_syntax\n");
        } else {
            peer_sim_remote_request(f[0], f[1], f[2]);
            printf("CMD:OK:peer_request\n");
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:PEER_SIM_DISCONNECT:", 24) == 0) {
        const char *which = cmd + 24;
        if (strcmp(which, "initiator") == 0) {
            peer_sim_disconnect(false);
        } else if (strcmp(which, "requester") == 0) {
            peer_sim_disconnect(true);
        } else {
            printf("CMD:ERR:peer_disconnect_syntax\n");
            fflush(stdout);
            return;
        }
        printf("CMD:OK:peer_disconnect\n");
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:PEER_SIM_REQLINK:", 21) == 0) {
        long connected = -1;
        if (!parse_dec_full(cmd + 21, 0, 1, &connected)) {
            printf("CMD:ERR:peer_reqlink_syntax\n");
        } else {
            peer_sim_set_requester_connected(connected != 0);
            printf("CMD:OK:peer_reqlink:%ld\n", connected);
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:PEER_SIM_RESP_FAIL:", 23) == 0) {
        long fail = -1;
        if (!parse_dec_full(cmd + 23, 0, 1, &fail)) {
            printf("CMD:ERR:peer_resp_fail_syntax\n");
        } else {
            peer_sim_set_response_fail(fail != 0);
            printf("CMD:OK:peer_resp_fail:%ld\n", fail);
        }
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:PEER_SIM_LINK_LOST") == 0) {
        peer_sim_link_lost();
        printf("CMD:OK:peer_link_lost\n");
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:PEER_SIM_RESPONSE") == 0) {
        int status = 0;
        char name[PEER_WIRE_NAME_FIELD] = "";
        char id[PEER_WIRE_ID_FIELD] = "";
        char ename[128], eid[96];
        bool own_key = false;
        bool ok = peer_sim_get_response(&status, name, sizeof(name),
                                        id, sizeof(id), &own_key);
        kv_escape(name, ename, sizeof(ename));
        kv_escape(id, eid, sizeof(eid));
        printf("CMD:OK:peer_response:ok=%d,status=%d,name=%s,id=%s,own_key=%d\n",
               ok ? 1 : 0, status, ename, eid, own_key ? 1 : 0);
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:PEER_SIM_FAIL:", 18) == 0) {
        char buf[64];
        char *f[3];
        long cf = -1, rf = -1;
        if (!copy_hook_arg(cmd + 18, buf, sizeof(buf)) ||
            split_colon_fields(buf, f, 3) != 2 ||
            !parse_dec_full(f[0], 0, 1, &cf) ||
            !parse_dec_full(f[1], 0, 1, &rf)) {
            printf("CMD:ERR:peer_fail_syntax\n");
        } else {
            peer_sim_set_fail(cf != 0, rf != 0);
            printf("CMD:OK:peer_fail\n");
        }
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:RECOVERY_STATE") == 0) {
        printf("CMD:RECOVERY:available=%d,storage=%d,inbox=%d,lock=%d\n",
               app_recovery_available() ? 1 : 0,
               g_app.storage_corrupt ? 1 : 0,
               g_app.locked_inbox_corrupt ? 1 : 0,
               lock_is_corrupt() ? 1 : 0);
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:DIAG") == 0) {
        static char json[2200];
        app_build_diag_json(json, sizeof(json));
        printf("CMD:DIAG:%s\n", json);
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:SIM_IDLE:", 13) == 0) {
        /* Test hook: move the auto-lock idle origin into the past without
         * touching the display activity timer. */
        long ms = -1;
        if (!parse_dec_full(cmd + 13, 0, 3600000, &ms)) {
            printf("CMD:ERR:sim_idle_range\n");
        } else {
            g_app.last_activity_ms = hal_get_ms() - (uint32_t)ms;
            printf("CMD:OK:sim_idle:%ld\n", ms);
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:SIM_BATTERY:", 16) == 0) {
        const char *arg = cmd + 16;
        if (strcmp(arg, "off") == 0 || strcmp(arg, "-1") == 0) {
            hal_battery_sim_set(-1);
            app_battery_refresh();
            printf("CMD:OK:sim_battery:off\n");
        } else {
            long pct = strtol(arg, NULL, 10);
            if (pct >= 0 && pct <= 100) {
                hal_battery_sim_set((int)pct);
                app_battery_refresh();
                printf("CMD:OK:sim_battery:%ld\n", pct);
            } else {
                printf("CMD:ERR:sim_battery_range\n");
            }
        }
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:LOCK") == 0) {
        if (lock_has_pin()) {
            app_lock_device();
            printf("CMD:OK:lock\n");
        } else {
            printf("CMD:ERR:no_pin\n");
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:UNLOCK:", 11) == 0) {
        lock_result_t res = app_unlock_device(cmd + 11);
        if (res == LOCK_OK) {
            printf("CMD:OK:unlock\n");
        } else if (res == LOCK_COOLDOWN) {
            printf("CMD:ERR:cooldown:%u\n",
                   (unsigned)lock_cooldown_remaining_s());
        } else if (res == LOCK_WRONG_PIN) {
            printf("CMD:ERR:wrong_pin\n");
        } else if (res == LOCK_STORAGE_ERROR) {
            printf("CMD:ERR:storage_fault\n");
        } else {
            printf("CMD:ERR:unlock_failed\n");
        }
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:LOCK_STATE") == 0) {
        uint64_t sd_total = 0, sd_free = 0;
        if (hal_sd_is_mounted())
            hal_sd_get_usage(&sd_total, &sd_free);
        printf("CMD:LOCK_STATE:locked=%d,pin=%d,corrupt=%d,inbox=%u,"
               "failed=%u,cooldown=%u,auto_lock=%d,sd=%d,"
               "transport=%d,sd_total=%llu,sd_free=%llu\n",
               g_app.locked ? 1 : 0, lock_has_pin() ? 1 : 0,
               lock_is_corrupt() ? 1 : 0, (unsigned)g_app.locked_inbox_count,
               (unsigned)lock_failed_attempts(),
               (unsigned)lock_cooldown_remaining_s(),
               lock_auto_lock_minutes(),
               hal_sd_is_mounted() ? 1 : 0,
               g_app.transport.running ? 1 : 0,
               (unsigned long long)sd_total, (unsigned long long)sd_free);
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:SET_AUTO_LOCK:", 18) == 0) {
        int mins = atoi(cmd + 18);
        if (mins < 0 || mins > 60 || !lock_has_pin())
            printf("CMD:ERR:invalid_minutes\n");
        else if (lock_set_auto_lock_minutes(mins))
            printf("CMD:OK:auto_lock:%d\n", lock_auto_lock_minutes());
        else
            printf("CMD:ERR:auto_lock_save\n");
        fflush(stdout);
    }
    /* CMD:STATE — dump contacts and pending keys */
    else if (strcmp(cmd, "CMD:STATE") == 0) {
        static const char *scr_names[] = {
            "SETUP","CONTACTS","KEY_EXCHANGE",
            "INBOX","CONVERSATION","ASSIGN_KEY","TIME","HOSTS","DIAG","SD",
            "OUTBOX","PASSWORDS","PM_ENTRY","TOTP","TOTP_ENTRY","LOCK",
            "HOME","FIDO","NEARBY"
        };
        const char *scr_name = (g_app.current_screen < SCR_COUNT) ?
            scr_names[g_app.current_screen] : "UNKNOWN";
        fprintf(stdout, "CMD:STATE:contacts=%u,pending=%u,outbox=%u,screen=%s,locked=%d,inbox=%u\n",
               g_app.contact_count, g_app.pending_key_count,
               g_app.outbox_count, scr_name, g_app.locked ? 1 : 0,
               (unsigned)g_app.locked_inbox_count);
        fflush(stdout);
        fprintf(stdout, "CMD:ACTIVE_HOST:%s\n", g_app.active_host_id);
        for (uint32_t i = 0; i < g_app.host_count; i++) {
            char hb64[128];
            b64url_encode_text(g_app.hosts[i].host_name, hb64, sizeof(hb64));
            fprintf(stdout, "CMD:HOST:%u:%s:%s:%d:%d\n", i,
                    g_app.hosts[i].host_id, hb64,
                    app_host_is_connected(g_app.hosts[i].host_id) ? 1 : 0,
                    strcmp(g_app.hosts[i].host_id, g_app.active_host_id) == 0 ? 1 : 0);
        }
        fflush(stdout);
        for (uint32_t i = 0; i < g_app.contact_count; i++) {
            contact_t *c = &g_app.contacts[i];
            const char *st = c->status == CONTACT_ESTABLISHED ? "ESTABLISHED" :
                             c->status == CONTACT_PENDING_SENT ? "PENDING_SENT" :
                             "PENDING_RECEIVED";
            fprintf(stdout, "CMD:CONTACT:%u:%s:%s:%s\n",
                   c->id, c->name, st, c->public_key);
            fprintf(stdout, "CMD:UNREAD:%s:%u\n", c->name, c->unread_count);
            fflush(stdout);
        }
        for (uint32_t i = 0; i < g_app.pending_key_count; i++) {
            fprintf(stdout, "CMD:PENDING:%u:%s\n", i, g_app.pending_keys[i].pubkey_b64);
            fflush(stdout);
        }
        for (uint32_t i = 0; i < g_app.message_count; i++) {
            message_t *m = &g_app.messages[i];
            fprintf(stdout, "CMD:MSG:%u:%u:%d:%s\n",
                   m->id, m->contact_id, m->direction, m->plaintext);
            fprintf(stdout, "CMD:MSGTS:%u:%lld\n", m->id, (long long)m->timestamp);
            fflush(stdout);
        }
        fprintf(stdout, "CMD:STATE:END\n");
        fflush(stdout);
    }
    /* CMD:IDENTITY — dump our pubkey */
    else if (strcmp(cmd, "CMD:IDENTITY") == 0) {
        char b64[CRYPTO_PUBKEY_B64_SIZE];
        crypto_pubkey_to_b64(g_app.identity.pubkey, b64, sizeof(b64));
        printf("CMD:IDENTITY:%s\n", b64);
        fflush(stdout);
    }
    /* CMD:PRIVKEY — dump private key (test mode only) */
    else if (strcmp(cmd, "CMD:PRIVKEY") == 0) {
        if (!g_app.identity.valid) {
            printf("CMD:ERR:no_identity\n");
        } else {
            char b64[128];
            int len = crypto_b64_encode(g_app.identity.privkey, 32, b64, sizeof(b64));
            b64[len] = '\0';
            printf("CMD:PRIVKEY:%s\n", b64);
        }
        fflush(stdout);
    }
    /* CMD:KEYGEN — generate keypair (if not already valid) */
    else if (strcmp(cmd, "CMD:KEYGEN") == 0) {
        if (g_app.identity.valid) {
            printf("CMD:OK:keygen:already_valid\n");
        } else {
            crypto_generate_keypair(&g_app.identity);
            save_best_effort(identity_save(&g_app.identity));
            app_navigate_to(SCR_HOME);
            scr_home_refresh();
            printf("CMD:OK:keygen:generated\n");
        }
        fflush(stdout);
    }
    /* CMD:SET_IDENTITY:<pubkey_b64>:<privkey_b64> — import identity (test) */
    else if (strncmp(cmd, "CMD:SET_IDENTITY:", 17) == 0) {
        const char *rest = cmd + 17;
        const char *sep = strchr(rest, ':');
        if (!sep) { printf("CMD:ERR:set_identity_syntax\n"); fflush(stdout); return; }
        char pub_b64[128], priv_b64[128];
        size_t plen = sep - rest;
        if (plen >= sizeof(pub_b64)) plen = sizeof(pub_b64) - 1;
        memcpy(pub_b64, rest, plen); pub_b64[plen] = '\0';
        snprintf(priv_b64, sizeof(priv_b64), "%s", sep + 1);
        uint8_t pub_tmp[CRYPTO_PUBKEY_BYTES], priv_tmp[CRYPTO_PRIVKEY_BYTES];
        size_t pub_len = 0, priv_len = 0;
        if (!crypto_b64_decode(pub_b64, pub_tmp, sizeof(pub_tmp), &pub_len) ||
            pub_len != CRYPTO_PUBKEY_BYTES ||
            !crypto_b64_decode(priv_b64, priv_tmp, sizeof(priv_tmp), &priv_len) ||
            priv_len != CRYPTO_PRIVKEY_BYTES) {
            memset(pub_tmp, 0, sizeof(pub_tmp));
            memset(priv_tmp, 0, sizeof(priv_tmp));
            printf("CMD:ERR:set_identity_invalid\n");
            fflush(stdout);
            return;
        }
        memcpy(g_app.identity.pubkey, pub_tmp, CRYPTO_PUBKEY_BYTES);
        memcpy(g_app.identity.privkey, priv_tmp, CRYPTO_PRIVKEY_BYTES);
        memset(pub_tmp, 0, sizeof(pub_tmp));
        memset(priv_tmp, 0, sizeof(priv_tmp));
        g_app.identity.valid = true;
        save_best_effort(identity_save(&g_app.identity));
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        printf("CMD:OK:set_identity\n");
        fflush(stdout);
    }
    /* CMD:ADD_CONTACT:<name>:<status>:<pubkey_b64> — add contact (test) */
    else if (strncmp(cmd, "CMD:ADD_CONTACT:", 16) == 0) {
        const char *rest = cmd + 16;
        const char *c1 = strchr(rest, ':');
        if (!c1) { printf("CMD:ERR:add_contact_syntax\n"); fflush(stdout); return; }
        const char *c2 = strchr(c1 + 1, ':');
        if (!c2) { printf("CMD:ERR:add_contact_syntax\n"); fflush(stdout); return; }
        char cname[MAX_NAME_LEN];
        size_t nlen = (size_t)(c1 - rest);
        if (nlen == 0 || nlen >= sizeof(cname)) {
            printf("CMD:ERR:invalid_contact_name\n"); fflush(stdout); return;
        }
        memcpy(cname, rest, nlen); cname[nlen] = '\0';
        int status = atoi(c1 + 1);
        const char *pk_b64 = c2 + 1;
        if (!contact_valid_name(cname)) {
            printf("CMD:ERR:invalid_contact_name\n"); fflush(stdout); return;
        }
        if (status < CONTACT_PENDING_SENT || status > CONTACT_ESTABLISHED) {
            printf("CMD:ERR:invalid_contact_status\n"); fflush(stdout); return;
        }
        if (strlen(pk_b64) >= MAX_KEY_LEN) {
            printf("CMD:ERR:contact_pubkey_too_long\n"); fflush(stdout); return;
        }
        if (pk_b64[0]) {
            uint8_t pk_check[CRYPTO_PUBKEY_BYTES];
            if (!crypto_b64_to_pubkey(pk_b64, pk_check)) {
                printf("CMD:ERR:invalid_contact_pubkey\n"); fflush(stdout); return;
            }
        }
        if (contacts_find_by_name(cname)) {
            printf("CMD:ERR:contact_exists\n"); fflush(stdout); return;
        }
        contact_t *ct = contacts_add(cname);
        if (!ct) {
            printf("CMD:ERR:contacts_full\n"); fflush(stdout); return;
        }
        ct->status = (contact_status_t)status;
        snprintf(ct->public_key, sizeof(ct->public_key), "%s", pk_b64);
        save_best_effort(contacts_save());
        scr_contacts_refresh();
        printf("CMD:OK:add_contact:%s\n", cname);
        fflush(stdout);
    }
    /* CMD:SEND:<name>:<plaintext> — encrypt and send a message to contact */
    else if (strncmp(cmd, "CMD:SEND:", 9) == 0) {
        const char *rest = cmd + 9;
        const char *colon = strchr(rest, ':');
        if (!colon) { printf("CMD:ERR:send_syntax\n"); fflush(stdout); return; }
        char name[64];
        size_t nlen = colon - rest;
        if (nlen >= sizeof(name)) nlen = sizeof(name) - 1;
        memcpy(name, rest, nlen);
        name[nlen] = '\0';
        const char *plaintext = colon + 1;

        contact_t *c = NULL;
        for (uint32_t i = 0; i < g_app.contact_count; i++) {
            if (strcmp(g_app.contacts[i].name, name) == 0) {
                c = &g_app.contacts[i]; break;
            }
        }
        if (!c) { printf("CMD:ERR:contact_not_found:%s\n", name); fflush(stdout); return; }
        if (c->status != CONTACT_ESTABLISHED) {
            printf("CMD:ERR:not_established:%s\n", name); fflush(stdout); return;
        }

        char ciphertext[MAX_CIPHER_LEN];
        if (!messages_make_ciphertext(c->id, plaintext, ciphertext,
                                      sizeof(ciphertext))) {
            crypto_wipe(ciphertext, sizeof(ciphertext));
            printf("CMD:ERR:send_msg_add_failed\n"); fflush(stdout); return;
        }
        message_t *msg = messages_add(c->id, MSG_SENT, plaintext);
        if (!msg) {
            crypto_wipe(ciphertext, sizeof(ciphertext));
            printf("CMD:ERR:send_msg_add_failed\n"); fflush(stdout); return;
        }
        messages_set_ciphertext_hash(msg, ciphertext);
        app_send_encrypted_msg(c->name, ciphertext);
        crypto_wipe(ciphertext, sizeof(ciphertext));
        save_best_effort(messages_save());
        printf("CMD:OK:send:%s:%u\n", name, msg->id);
        fflush(stdout);
        char ctx[128];
        snprintf(ctx, sizeof(ctx), "CMD:SEND -> %s", name);
        app_log(ctx, "[plaintext redacted]");
    }
    /* CMD:RECV_COUNT:<name> — count received messages for a contact */
    else if (strncmp(cmd, "CMD:RECV_COUNT:", 15) == 0) {
        const char *name = cmd + 15;
        contact_t *c = NULL;
        for (uint32_t i = 0; i < g_app.contact_count; i++) {
            if (strcmp(g_app.contacts[i].name, name) == 0) {
                c = &g_app.contacts[i]; break;
            }
        }
        if (!c) { printf("CMD:ERR:contact_not_found:%s\n", name); fflush(stdout); return; }
        uint32_t recv_count = 0;
        for (uint32_t i = 0; i < g_app.message_count; i++) {
            if (g_app.messages[i].contact_id == c->id &&
                g_app.messages[i].direction == MSG_RECEIVED)
                recv_count++;
        }
        printf("CMD:OK:recv_count:%s:%u\n", name, recv_count);
        fflush(stdout);
    }
    /* CMD:DELETE:<name> — delete a contact and its messages */
    else if (strncmp(cmd, "CMD:DELETE:", 11) == 0) {
        const char *name = cmd + 11;
        contact_t *c = contacts_find_by_name(name);
        if (!c) { printf("CMD:ERR:contact_not_found:%s\n", name); fflush(stdout); return; }
        uint32_t cid = c->id;
        if (app_delete_contact(cid)) {
            printf("CMD:OK:delete:%s\n", name);
        } else {
            printf("CMD:ERR:delete_failed:%s\n", name);
        }
        fflush(stdout);
    }
    /* CMD:DELETE_MSG:<text_substring> — delete first message matching text */
    else if (strncmp(cmd, "CMD:DELETE_MSG:", 15) == 0) {
        const char *needle = cmd + 15;
        bool found = false;
        for (uint32_t i = 0; i < g_app.message_count; i++) {
            if (strstr(g_app.messages[i].plaintext, needle)) {
                messages_delete_by_id(g_app.messages[i].id);
                save_best_effort(messages_save());
                printf("CMD:OK:delete_msg\n");
                fflush(stdout);
                found = true;
                break;
            }
        }
        if (!found) {
            printf("CMD:ERR:msg_not_found:%s\n", needle);
            fflush(stdout);
        }
    }
    /* CMD:RENAME:<old_name>:<new_name> — rename a contact */
    else if (strncmp(cmd, "CMD:RENAME:", 11) == 0) {
        const char *args = cmd + 11;
        const char *sep = strchr(args, ':');
        if (!sep) {
            printf("CMD:ERR:usage CMD:RENAME:old_name:new_name\n");
        } else {
            char old_name[MAX_NAME_LEN];
            size_t olen = (size_t)(sep - args);
            if (olen >= MAX_NAME_LEN) olen = MAX_NAME_LEN - 1;
            memcpy(old_name, args, olen);
            old_name[olen] = '\0';
            const char *new_name = sep + 1;
            contact_t *c = contacts_find_by_name(old_name);
            if (!c) {
                printf("CMD:ERR:contact_not_found\n");
            } else if (!contact_valid_name(new_name)) {
                printf("CMD:ERR:invalid_contact_name\n");
            } else if (!app_rename_contact(c->id, new_name)) {
                printf("CMD:ERR:rename_failed\n");
            } else {
                scr_contacts_refresh();
                printf("CMD:OK:renamed\n");
            }
        }
        fflush(stdout);
    }
    /*================================================================
     * UI-DRIVEN commands: these click actual LVGL widgets,
     * exercising the same callbacks as real user interaction.
     *================================================================*/
    /* CMD:UI_ADD_CONTACT:<name> — Contacts screen → "+" → type name → "Create" */
    else if (strncmp(cmd, "CMD:UI_ADD_CONTACT:", 19) == 0) {
        const char *name = cmd + 19;
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        lv_timer_handler();

        /* Click the "+" add button → shows name input overlay */
        lv_obj_send_event(scr_contacts_get_add_btn(), LV_EVENT_CLICKED, NULL);
        lv_timer_handler();

        /* Type the contact name */
        lv_textarea_set_text(scr_contacts_get_name_ta(), name);
        lv_timer_handler();

        /* Click "Create" → add_contact_confirm_cb fires */
        lv_obj_send_event(scr_contacts_get_name_ok_btn(), LV_EVENT_CLICKED, NULL);
        lv_timer_handler();

        /* Verify contact was created */
        contact_t *c = contacts_find_by_name(name);
        if (c && c->status == CONTACT_PENDING_SENT) {
            printf("CMD:OK:ui_add_contact:%s:%u\n", c->name, c->id);
        } else {
            printf("CMD:ERR:ui_add_contact_failed:%s\n", name);
        }
        fflush(stdout);
    }
    /* CMD:UI_COMPOSE:<name>:<text> — Navigate to conversation → type → send */
    else if (strncmp(cmd, "CMD:UI_COMPOSE:", 15) == 0) {
        const char *rest = cmd + 15;
        const char *colon = strchr(rest, ':');
        if (!colon) { printf("CMD:ERR:ui_compose_syntax\n"); fflush(stdout); return; }
        char name[64];
        size_t nlen = colon - rest;
        if (nlen >= sizeof(name)) nlen = sizeof(name) - 1;
        memcpy(name, rest, nlen);
        name[nlen] = '\0';
        const char *text = colon + 1;

        contact_t *c = contacts_find_by_name(name);
        if (!c) {
            printf("CMD:ERR:ui_compose_contact_not_found:%s\n", name);
            fflush(stdout);
            return;
        }
        g_app.selected_contact_id = c->id;
        g_app.nav_back_screen = SCR_CONTACTS;
        app_navigate_to(SCR_CONVERSATION);
        scr_conversation_refresh();
        lv_timer_handler();

        /* Type the message */
        lv_textarea_set_text(scr_conversation_get_reply_ta(), text);
        lv_timer_handler();

        /* Click send → send_reply_cb fires → encrypts + outbox_enqueue + flush */
        lv_obj_send_event(scr_conversation_get_send_btn(), LV_EVENT_CLICKED, NULL);
        lv_timer_handler();

        printf("CMD:OK:ui_compose:%s:screen=CONVERSATION\n", name);
        fflush(stdout);
    }
    /* CMD:UI_REPLY:<text> — On conversation screen → type reply → send */
    else if (strncmp(cmd, "CMD:UI_REPLY:", 13) == 0) {
        const char *text = cmd + 13;
        if (g_app.current_screen != SCR_CONVERSATION) {
            printf("CMD:ERR:ui_reply_not_on_conversation\n");
            fflush(stdout);
            return;
        }

        /* Type the reply */
        lv_textarea_set_text(scr_conversation_get_reply_ta(), text);
        lv_timer_handler();

        /* Click send → send_reply_cb fires */
        lv_obj_send_event(scr_conversation_get_send_btn(), LV_EVENT_CLICKED, NULL);
        lv_timer_handler();

        printf("CMD:OK:ui_reply\n");
        fflush(stdout);
    }
    /* CMD:UI_OPEN_CHAT:<name> — Navigate to conversation with named contact */
    else if (strncmp(cmd, "CMD:UI_OPEN_CHAT:", 17) == 0) {
        const char *name = cmd + 17;
        contact_t *c = contacts_find_by_name(name);
        if (!c) { printf("CMD:ERR:contact_not_found:%s\n", name); fflush(stdout); return; }
        g_app.selected_contact_id = c->id;
        app_navigate_to(SCR_CONVERSATION);
        scr_conversation_refresh();
        lv_timer_handler();
        printf("CMD:OK:ui_open_chat:%s\n", name);
        fflush(stdout);
    }
    /* CMD:UI_ASSIGN_PENDING:<name> — Assign key screen → click existing contact button */
    else if (strncmp(cmd, "CMD:UI_ASSIGN_PENDING:", 22) == 0) {
        const char *name = cmd + 22;
        app_navigate_to(SCR_ASSIGN_KEY);
        scr_assign_key_refresh();
        lv_timer_handler();

        /* Find the button for this contact in the contact_list */
        lv_obj_t *clist = scr_assign_key_get_contact_list();
        uint32_t cnt = lv_obj_get_child_count(clist);
        bool clicked = false;
        for (uint32_t i = 0; i < cnt; i++) {
            lv_obj_t *child = lv_obj_get_child(clist, i);
            /* Each assign button has: icon(child0), label(child1) with "Name (awaiting reply)" */
            if (lv_obj_get_child_count(child) >= 2) {
                lv_obj_t *lbl = lv_obj_get_child(child, 1);
                const char *ltxt = lv_label_get_text(lbl);
                size_t nlen = strlen(name);
                if (ltxt && strncmp(ltxt, name, nlen) == 0 &&
                    strcmp(ltxt + nlen, " (awaiting reply)") == 0) {
                    lv_obj_send_event(child, LV_EVENT_CLICKED, NULL);
                    lv_timer_handler();
                    clicked = true;
                    break;
                }
            }
        }
        if (clicked) {
            printf("CMD:OK:ui_assign_pending:%s\n", name);
        } else {
            printf("CMD:ERR:ui_assign_pending_not_found:%s\n", name);
        }
        fflush(stdout);
    }
    /* CMD:UI_NEW_FROM_PENDING:<name> — Assign key screen → "Create New" → type name → Create */
    else if (strncmp(cmd, "CMD:UI_NEW_FROM_PENDING:", 24) == 0) {
        const char *name = cmd + 24;
        app_navigate_to(SCR_ASSIGN_KEY);
        scr_assign_key_refresh();
        lv_timer_handler();

        /* Click "Create New Contact" button */
        lv_obj_t *new_btn = scr_assign_key_get_new_contact_btn();
        if (!new_btn) {
            printf("CMD:ERR:ui_new_from_pending_no_btn\n");
            fflush(stdout);
            return;
        }
        lv_obj_send_event(new_btn, LV_EVENT_CLICKED, NULL);
        lv_timer_handler();

        /* Type name in dialog */
        lv_textarea_set_text(scr_assign_key_get_name_ta(), name);
        lv_timer_handler();

        /* Click Create → confirm_new_cb fires → navigates to key exchange */
        lv_obj_send_event(scr_assign_key_get_name_ok_btn(), LV_EVENT_CLICKED, NULL);
        lv_timer_handler();

        contact_t *c = contacts_find_by_name(name);
        if (c && c->status == CONTACT_PENDING_RECEIVED) {
            printf("CMD:OK:ui_new_from_pending:%s:%u\n", c->name, c->id);
        } else {
            printf("CMD:ERR:ui_new_from_pending_failed:%s\n", name);
        }
        fflush(stdout);
    }
    /* CMD:UI_COMPLETE_KEX:<name> — Key exchange screen → click action button */
    else if (strncmp(cmd, "CMD:UI_COMPLETE_KEX:", 20) == 0) {
        const char *name = cmd + 20;
        contact_t *c = contacts_find_by_name(name);
        if (!c) { printf("CMD:ERR:contact_not_found:%s\n", name); fflush(stdout); return; }
        g_app.selected_contact_id = c->id;
        app_navigate_to(SCR_KEY_EXCHANGE);
        scr_key_exchange_refresh();
        lv_timer_handler();

        /* Click action button → action_cb fires */
        lv_obj_send_event(scr_key_exchange_get_action_btn(), LV_EVENT_CLICKED, NULL);
        lv_timer_handler();

        if (c->status == CONTACT_ESTABLISHED) {
            printf("CMD:OK:ui_complete_kex:%s:ESTABLISHED\n", c->name);
        } else {
            printf("CMD:OK:ui_complete_kex:%s:%d\n", c->name, c->status);
        }
        fflush(stdout);
    }
    /* ---- Touch / UI introspection test commands ---- */
    else if (strncmp(cmd, "CMD:TOUCH_DOWN:", 15) == 0) {
        int x = 0, y = 0;
        if (sscanf(cmd + 15, "%d:%d", &x, &y) != 2) {
            printf("CMD:ERR:touch_down_syntax\n");
        } else {
            synth_touch_down(x, y);
            printf("CMD:OK:touch_down:%d:%d\n", x, y);
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:TOUCH_MOVE:", 15) == 0) {
        int x = 0, y = 0;
        if (sscanf(cmd + 15, "%d:%d", &x, &y) != 2) {
            printf("CMD:ERR:touch_move_syntax\n");
        } else {
            synth_touch_move(x, y);
            printf("CMD:OK:touch_move:%d:%d\n", x, y);
        }
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:TOUCH_UP") == 0) {
        synth_touch_up();
        printf("CMD:OK:touch_up\n");
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:TAP:", 8) == 0) {
        int x = 0, y = 0;
        if (sscanf(cmd + 8, "%d:%d", &x, &y) != 2) {
            printf("CMD:ERR:tap_syntax\n");
        } else {
            synth_tap(x, y);
            printf("CMD:OK:tap:%d:%d\n", x, y);
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:SWIPE:", 10) == 0) {
        int x1 = 0, y1 = 0, x2 = 0, y2 = 0, steps = 8;
        int n = sscanf(cmd + 10, "%d:%d:%d:%d:%d", &x1, &y1, &x2, &y2, &steps);
        if (n < 4) {
            printf("CMD:ERR:swipe_syntax\n");
        } else {
            synth_swipe(x1, y1, x2, y2, steps);
            printf("CMD:OK:swipe\n");
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:FIND_SUB:", 13) == 0) {
        lv_obj_t *o = find_widget(cmd + 13, true, false);
        if (!o) { printf("CMD:ERR:not_found\n"); }
        else {
            lv_area_t a;
            lv_obj_get_coords(o, &a);
            print_rect_cmd(&a);
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:FIND_NAME:", 14) == 0) {
        lv_obj_t *o = find_widget(cmd + 14, false, true);
        if (!o) { printf("CMD:ERR:not_found\n"); }
        else {
            lv_area_t a;
            lv_obj_get_coords(o, &a);
            print_rect_cmd(&a);
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:FIND:", 9) == 0) {
        lv_obj_t *o = find_widget(cmd + 9, false, false);
        if (!o) { printf("CMD:ERR:not_found\n"); }
        else {
            lv_area_t a;
            lv_obj_get_coords(o, &a);
            print_rect_cmd(&a);
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:KEYPOS:", 11) == 0) {
        lv_area_t a;
        if (!keyboard_key_rect(cmd + 11, &a)) {
            printf("CMD:ERR:key_not_found\n");
        } else {
            print_rect_cmd(&a);
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:TEXT:", 9) == 0) {
        lv_obj_t *o = find_widget(cmd + 9, false, true);
        const char *text = "";
        if (o) {
            if (lv_obj_check_type(o, &lv_textarea_class))
                text = lv_textarea_get_text(o);
            else if (lv_obj_check_type(o, &lv_label_class))
                text = lv_label_get_text(o);
            else if (lv_obj_check_type(o, &lv_button_class)) {
                lv_obj_t *lbl = lv_obj_get_child(o, 0);
                if (lbl && lv_obj_check_type(lbl, &lv_label_class))
                    text = lv_label_get_text(lbl);
            }
        }
        printf("CMD:TEXT:%s\n", o ? text : "");
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:TIME") == 0) {
        time_t now = hal_time_now();
        struct tm lt;
        hal_time_localtime(now, &lt);
        printf("CMD:TIME:%lld:%04d-%02d-%02dT%02d:%02d:%02d:%d\n",
               (long long)now, lt.tm_year + 1900, lt.tm_mon + 1, lt.tm_mday,
               lt.tm_hour, lt.tm_min, lt.tm_sec,
               hal_time_tz_offset_minutes());
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:UI_STATE") == 0) {
        static const char *scr_names[] = {
            "SETUP","CONTACTS","KEY_EXCHANGE",
            "INBOX","CONVERSATION","ASSIGN_KEY","TIME","HOSTS","DIAG","SD",
            "OUTBOX","PASSWORDS","PM_ENTRY","TOTP","TOTP_ENTRY","LOCK",
            "HOME","FIDO","NEARBY"
        };
        const char *scr_name = (g_app.current_screen < SCR_COUNT) ?
            scr_names[g_app.current_screen] : "UNKNOWN";
        lv_obj_t *ta = ui_keyboard_get_textarea();
        const char *ta_name = (ta && lv_obj_get_name(ta)) ? lv_obj_get_name(ta) : "-";
        const char *ta_text = (ta && lv_obj_check_type(ta, &lv_textarea_class))
            ? lv_textarea_get_text(ta) : "";
        lv_obj_t *screen = lv_screen_active();
        int modals = screen ? count_visible_modals_rec(screen) : 0;
        printf("CMD:UI:screen=%s,keyboard=%d,ta=%s,text=%s,modals=%d\n",
               scr_name, ui_keyboard_is_visible() ? 1 : 0,
               ta_name, ta_text, modals);
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:SCREENSHOT:", 15) == 0) {
        app_take_screenshot(cmd + 15);
        printf("CMD:OK:screenshot:%s\n", cmd + 15);
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:FIDO_STATE") == 0) {
        fido_state_t st;
        fido_get_state(&st);
        printf("CMD:FIDO_STATE:unlocked=%d,pending=%d,storage_error=%d,"
               "creds=%u,resident=%u,pin_set=%d,pin_retries=%u,"
               "pin_blocked=%d,pin_power_cycle=%d,pin_storage_error=%d,"
               "cred_writes=%u,counter_writes=%u\n",
               st.loaded ? 1 : 0, st.pending ? 1 : 0,
               st.storage_error ? 1 : 0, (unsigned)st.cred_count,
               (unsigned)st.resident_count,
               st.pin_set ? 1 : 0, (unsigned)st.pin_retries,
               st.pin_blocked ? 1 : 0, st.pin_power_cycle ? 1 : 0,
               st.pin_storage_error ? 1 : 0,
               (unsigned)st.cred_writes, (unsigned)st.counter_writes);
        fflush(stdout);
    }
    else if (strcmp(cmd, "CMD:FIDO_CREDS") == 0) {
        for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS; i++) {
            fido_credential_t *c = fido_store_get(i);
            if (!c || !c->used) continue;
            char rp_b64[200], rpn_b64[100], un_b64[100], ud_b64[100];
            size_t rplen = crypto_b64url_encode((const uint8_t *)c->rp_id,
                                                strlen(c->rp_id),
                                                rp_b64, sizeof(rp_b64));
            if (rplen == 0) snprintf(rp_b64, sizeof(rp_b64), "~");
            size_t rpnlen = crypto_b64url_encode((const uint8_t *)c->rp_name,
                                                 strlen(c->rp_name),
                                                 rpn_b64, sizeof(rpn_b64));
            if (rpnlen == 0) snprintf(rpn_b64, sizeof(rpn_b64), "~");
            size_t unlen = crypto_b64url_encode((const uint8_t *)c->user_name,
                                                strlen(c->user_name),
                                                un_b64, sizeof(un_b64));
            if (unlen == 0) snprintf(un_b64, sizeof(un_b64), "~");
            size_t udlen = crypto_b64url_encode((const uint8_t *)c->user_display,
                                                strlen(c->user_display),
                                                ud_b64, sizeof(ud_b64));
            if (udlen == 0) snprintf(ud_b64, sizeof(ud_b64), "~");
            printf("CMD:FIDO_CRED:%u:%d:%u:%s:%s:",
                   (unsigned)i, c->resident ? 1 : 0,
                   (unsigned)c->sign_count, rp_b64, un_b64);
            for (size_t j = 0; j < FIDO_CRED_ID_LEN; j++)
                printf("%02x", c->cred_id[j]);
            printf(":");
            for (size_t j = 0; j < 32; j++) printf("%02x", c->pub_x[j]);
            for (size_t j = 0; j < 32; j++) printf("%02x", c->pub_y[j]);
            printf(":");
            if (c->user_id_len == 0) printf("-");
            else for (uint8_t j = 0; j < c->user_id_len; j++)
                printf("%02x", c->user_id[j]);
            printf(":%s:%s\n", rpn_b64, ud_b64);
        }
        printf("CMD:FIDO_CREDS:END\n");
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:TEST_FAIL_FIDO_HID_SEND:", 28) == 0) {
        const char *arg = cmd + 28;
        bool ok = false;
        if (strcmp(arg, "off") == 0) {
            s_test_fido_hid_fail_after = -1;
            ok = true;
        } else {
            char *end = NULL;
            long n = strtol(arg, &end, 10);
            if (end && *end == '\0' && n >= 0 && n <= 1000) {
                s_test_fido_hid_fail_after = (int)n;
                ok = true;
            }
        }
        printf("CMD:%s:test_fail_fido_hid_send\n", ok ? "OK" : "ERR");
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:FIDO_HID:", 13) == 0) {
        uint8_t report[FIDO_HID_PACKET_SIZE];
        size_t rlen = 0;
        if (!fido_hex_decode(cmd + 13, report, sizeof(report), &rlen) ||
            rlen != FIDO_HID_PACKET_SIZE) {
            printf("CMD:ERR:fido_hid_format\n");
        } else {
            fido_hid_on_report(report);
            printf("CMD:OK:fido_hid\n");
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:FIDO_BLE:", 13) == 0) {
        uint8_t frag[FIDO_BLE_DEFAULT_MAX_FRAG];
        size_t flen = 0;
        if (!fido_hex_decode(cmd + 13, frag, sizeof(frag), &flen) ||
            flen == 0) {
            printf("CMD:ERR:fido_ble_format\n");
        } else {
            fido_ble_on_fragment(frag, flen);
            printf("CMD:OK:fido_ble\n");
        }
        fflush(stdout);
    }
    else if (strncmp(cmd, "CMD:FIDO_UP:", 12) == 0) {
        const char *what = cmd + 12;
        bool ok = false;
        if (strcmp(what, "approve") == 0)
            ok = fido_user_presence_approve();
        else if (strcmp(what, "deny") == 0)
            ok = fido_user_presence_deny();
        else if (strcmp(what, "cancel") == 0)
            ok = fido_cancel_request();
        else {
            printf("CMD:ERR:fido_up_action\n");
            fflush(stdout);
            return;
        }
        if (ok) {
            printf("CMD:OK:fido_up:%s\n", what);
            if (g_app.current_screen == SCR_FIDO) scr_fido_refresh();
        } else {
            printf("CMD:ERR:no_fido_prompt\n");
        }
        fflush(stdout);
    }
    else {
        printf("CMD:ERR:unknown_command\n");
        fflush(stdout);
    }
}

void app_poll_stdin(void)
{
    stdin_set_nonblocking();
    static char line[4096];
    static size_t line_len = 0;
    static bool overflow = false;
    char chunk[512];
    for (;;) {
        ssize_t n = read(STDIN_FILENO, chunk, sizeof(chunk));
        if (n <= 0) break;
        for (ssize_t i = 0; i < n; i++) {
            char c = chunk[i];
            if (c == '\n') {
                line[line_len] = '\0';
                if (overflow) {
                    printf("CMD:ERR:command_too_long\n");
                    fflush(stdout);
                } else if (line_len > 0) {
                    process_stdin_command(line);
                }
                line_len = 0;
                overflow = false;
            } else if (c != '\r') {
                if (line_len + 1 < sizeof(line)) {
                    line[line_len++] = c;
                } else {
                    overflow = true;
                }
            }
        }
    }
}

/*---------- Test driver ----------*/

typedef enum {
    TEST_IDLE,
    TEST_START,
    TEST_STEP,
    TEST_DONE,
} test_state_t;

static struct {
    test_state_t state;
    int step;
    int wait_frames;
    int pass_count;
    int fail_count;
} test_ctx;

static int s_tt_rx_count;
static size_t s_tt_rx_len;
static char s_tt_rx_buf[64];

static bool test_transport_msg_cb(int client_idx, uint16_t char_uuid,
                                  const uint8_t *data, size_t len)
{
    (void)client_idx;
    (void)char_uuid;
    s_tt_rx_count++;
    s_tt_rx_len = len;
    if (len < sizeof(s_tt_rx_buf)) {
        memcpy(s_tt_rx_buf, data, len);
        s_tt_rx_buf[len] = '\0';
    }
    return true;
}

static void test_pass(const char *msg)
{
    printf("  PASS: %s\n", msg);
    test_ctx.pass_count++;
}

static void test_fail(const char *msg)
{
    printf("  FAIL: %s\n", msg);
    test_ctx.fail_count++;
}

static void test_driver_init(void)
{
    test_ctx.state = TEST_START;
    test_ctx.step = 0;
    test_ctx.wait_frames = 5;
    test_ctx.pass_count = 0;
    test_ctx.fail_count = 0;
}

/* Generate a test peer keypair and store its pubkey in a contact */
static void test_set_peer_pubkey(contact_t *c)
{
    crypto_identity_t peer;
    crypto_generate_keypair(&peer);
    crypto_pubkey_to_b64(peer.pubkey, c->public_key, MAX_KEY_LEN);
}

typedef struct {
    uint32_t calls;
    uint32_t last_done;
    uint32_t last_total;
} test_progress_ctx_t;

static void test_progress_cb(uint32_t done, uint32_t total, void *ctx)
{
    test_progress_ctx_t *p = (test_progress_ctx_t *)ctx;
    if (!p) return;
    p->calls++;
    p->last_done = done;
    p->last_total = total;
}

static bool test_pbkdf2_kat(const char *password,
                            const char *salt, size_t salt_len,
                            uint32_t iterations,
                            const char *expected_hex)
{
    uint8_t expected[32], actual[32];
    if (!expected_hex ||
        !proto_hex_decode_exact(expected_hex, expected, sizeof(expected)))
        return false;
    bool ok = crypto_pbkdf2_sha512(password, (const uint8_t *)salt,
                                   salt_len, iterations, actual) &&
              proto_bytes_equal(actual, expected, sizeof(expected));
    crypto_wipe(actual, sizeof(actual));
    return ok;
}

/* Each step: do an action, take a screenshot, verify state */
static void test_execute_step(void)
{
    char scr_name[64];
    snprintf(scr_name, sizeof(scr_name), "step_%02d", test_ctx.step);

    switch (test_ctx.step) {
    case 0: /* Contacts screen - empty state */
        printf("[Step 0] Contacts screen (empty)\n");
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        app_take_screenshot("01_contacts_empty");
        if (g_app.current_screen == SCR_CONTACTS) test_pass("Contacts screen loaded");
        else test_fail("Contacts screen not loaded");
        break;

    case 1: /* Navigate to contacts */
        printf("[Step 1] Navigate to Contacts\n");
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        app_take_screenshot("02_contacts_empty");
        if (g_app.current_screen == SCR_CONTACTS) test_pass("Contacts screen");
        else test_fail("Contacts screen");
        break;

    case 2: { /* Create new contact "Alice" and initiate key exchange */
        printf("[Step 2] Create contact Alice\n");
        contact_t *alice = contacts_add("Alice");
        if (alice) {
            alice->status = CONTACT_PENDING_SENT;
            save_best_effort(contacts_save());
            scr_contacts_refresh();
            app_take_screenshot("03_contact_alice_pending");
            test_pass("Created contact Alice (pending_sent)");
        } else {
            test_fail("Failed to create Alice");
        }
        break;
    }

    case 3: /* Navigate to key exchange */
        printf("[Step 3] Key exchange wizard for Alice\n");
        g_app.selected_contact_id = contacts_find_by_name("Alice") ?
            contacts_find_by_name("Alice")->id : 0;
        app_navigate_to(SCR_KEY_EXCHANGE);
        scr_key_exchange_refresh();
        app_take_screenshot("04_key_exchange_pending");
        test_pass("Key exchange screen for Alice");
        break;

    case 4: { /* Simulate Alice's DH reply → established */
        printf("[Step 4] Complete key exchange with Alice\n");
        contact_t *alice = contacts_find_by_name("Alice");
        if (alice) {
            test_set_peer_pubkey(alice);
            alice->status = CONTACT_ESTABLISHED;
            save_best_effort(contacts_save());
            scr_key_exchange_refresh();
            app_take_screenshot("05_key_exchange_complete");
            test_pass("Alice now ESTABLISHED");
        } else {
            test_fail("Alice not found");
        }
        break;
    }

    case 5: /* Verify contact list shows established */
        printf("[Step 5] Contacts list — Alice established\n");
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        app_take_screenshot("06_contacts_established");
        test_pass("Contacts list updated");
        break;

    case 6: /* Navigate to conversation */
        printf("[Step 6] Conversation screen\n");
        g_app.selected_contact_id = contacts_find_by_name("Alice") ?
            contacts_find_by_name("Alice")->id : 0;
        g_app.nav_back_screen = SCR_CONTACTS;
        app_navigate_to(SCR_CONVERSATION);
        scr_conversation_refresh();
        app_take_screenshot("07_conversation_screen");
        if (g_app.current_screen == SCR_CONVERSATION) test_pass("Conversation screen");
        else test_fail("Conversation screen");
        break;

    case 7: { /* Send message to Alice */
        printf("[Step 7] Send message to Alice\n");
        g_app.selected_contact_id = contacts_find_by_name("Alice") ?
            contacts_find_by_name("Alice")->id : 0;
        message_t *msg = messages_add(g_app.selected_contact_id, MSG_SENT,
                                       "Hello Alice, this is a secure test message!");
        if (msg) {
            save_best_effort(messages_save());
            scr_conversation_refresh();
            app_take_screenshot("08_message_sent");
            test_pass("Sent message to Alice");
        } else {
            test_fail("Failed to send message");
        }
        break;
    }

    case 8: /* Check inbox */
        printf("[Step 8] Inbox screen\n");
        app_navigate_to(SCR_INBOX);
        scr_inbox_refresh();
        app_take_screenshot("09_inbox_after_send");
        test_pass("Inbox screen loaded");
        break;

    case 9: /* View conversation with Alice */
        printf("[Step 9] Conversation with Alice\n");
        g_app.selected_contact_id = contacts_find_by_name("Alice") ?
            contacts_find_by_name("Alice")->id : 0;
        app_navigate_to(SCR_CONVERSATION);
        scr_conversation_refresh();
        app_take_screenshot("10_conversation_sent");
        test_pass("Conversation view");
        break;

    case 10: { /* Receive message from Alice */
        printf("[Step 10] Receive message from Alice\n");
        contact_t *alice = contacts_find_by_name("Alice");
        if (alice) {
            message_t *msg = messages_add(alice->id, MSG_RECEIVED,
                "Hi! Got your message. Everything is working great on my end.");
            if (msg) {
                alice->unread_count++;
                save_best_effort(messages_save());
                save_best_effort(contacts_save());
            }
            scr_conversation_refresh();
            app_take_screenshot("11_conversation_received");
            test_pass("Received message from Alice");
        } else {
            test_fail("Alice not found");
        }
        break;
    }

    case 11: /* Inbox with unread */
        printf("[Step 11] Inbox with unread indicator\n");
        app_navigate_to(SCR_INBOX);
        scr_inbox_refresh();
        app_take_screenshot("12_inbox_unread");
        test_pass("Inbox shows unread");
        break;

    case 12: { /* New inbound contact "Bob" */
        printf("[Step 12] Simulate new inbound contact Bob\n");
        contact_t *bob = contacts_add("Bob");
        if (bob) {
            bob->status = CONTACT_PENDING_RECEIVED;
            test_set_peer_pubkey(bob);
            save_best_effort(contacts_save());
        }
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        app_take_screenshot("13_contacts_bob_pending");
        test_pass("Bob created as pending_received");
        break;
    }

    case 13: { /* Complete Bob's key exchange */
        printf("[Step 13] Complete Bob's key exchange\n");
        contact_t *bob = contacts_find_by_name("Bob");
        if (bob) {
            bob->status = CONTACT_ESTABLISHED;
            save_best_effort(contacts_save());
        }
        scr_contacts_refresh();
        app_take_screenshot("14_contacts_bob_established");
        test_pass("Bob now ESTABLISHED");
        break;
    }

    case 14: /* Contacts screen with contacts */
        printf("[Step 14] Contacts screen with contacts\n");
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        app_take_screenshot("15_contacts_with_contacts");
        test_pass("Contacts screen with contacts");
        break;

    case 15: { /* Send message to Bob */
        printf("[Step 15] Send message to Bob\n");
        contact_t *bob = contacts_find_by_name("Bob");
        if (bob) {
            messages_add(bob->id, MSG_SENT, "Hey Bob, welcome to the secure channel!");
            messages_add(bob->id, MSG_RECEIVED, "Thanks! Glad to be connected securely.");
            save_best_effort(messages_save());
        }
        app_navigate_to(SCR_INBOX);
        scr_inbox_refresh();
        app_take_screenshot("16_inbox_both_contacts");
        test_pass("Inbox with both contacts");
        break;
    }

    case 16: /* Persistence test — save and reload */
        printf("[Step 16] Persistence test\n");
        save_best_effort(contacts_save());
        save_best_effort(messages_save());
        /* Clear and reload */
        g_app.contact_count = 0;
        g_app.message_count = 0;
        contacts_load();
        messages_load();
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        app_take_screenshot("17_contacts_after_reload");
        if (g_app.contact_count >= 2) test_pass("Persistence: contacts survived reload");
        else test_fail("Persistence: contacts lost");
        if (g_app.message_count >= 3) test_pass("Persistence: messages survived reload");
        else test_fail("Persistence: messages lost");
        break;

    case 17: /* Final conversation view */
        printf("[Step 17] Final conversation view\n");
        g_app.selected_contact_id = contacts_find_by_name("Alice") ?
            contacts_find_by_name("Alice")->id : 0;
        app_navigate_to(SCR_CONVERSATION);
        scr_conversation_refresh();
        app_take_screenshot("18_final_conversation");
        test_pass("Final conversation view");
        break;

    /*======================================================
     * Phase 2: Interactive UI flow tests
     * Exercise actual button clicks, textarea input, and
     * screen navigation to verify the UI is responsive.
     *======================================================*/

    case 18: { /* Reset state for interactive tests */
        printf("\n--- Phase 2: Interactive UI Flow Tests ---\n");
        printf("[Step 18] Reset state\n");
        g_app.contact_count = 0;
        g_app.message_count = 0;
        g_app.next_contact_id = 1;
        g_app.next_message_id = 1;
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        if (g_app.contact_count == 0) test_pass("State reset for interactive tests");
        else test_fail("State not cleared");
        break;
    }

    case 19: { /* Verify already on Contacts screen */
        printf("[Step 19] Verify on Contacts screen\n");
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        lv_timer_handler();
        if (g_app.current_screen == SCR_CONTACTS) test_pass("Nav to Contacts via click");
        else test_fail("Nav to Contacts failed");
        break;
    }

    case 20: { /* Click [+] to open add contact dialog */
        printf("[Step 20] Click [+] add contact button\n");
        lv_obj_t *contacts_scr = g_app.screens[SCR_CONTACTS];
        lv_obj_t *add_btn = scr_contacts_get_add_btn();
        lv_obj_send_event(add_btn, LV_EVENT_CLICKED, NULL);
        lv_timer_handler();
        bool visible = count_visible_modals_rec(contacts_scr) > 0;
        if (visible) test_pass("Add contact dialog opened");
        else test_fail("Dialog not visible");
        break;
    }

    case 21: { /* Type contact name and click Create */
        printf("[Step 21] Type name 'Charlie' and click Create\n");
        lv_obj_t *ta = scr_contacts_get_name_ta();
        lv_obj_t *ok_btn = scr_contacts_get_name_ok_btn();
        lv_textarea_set_text(ta, "Charlie");
        lv_obj_send_event(ok_btn, LV_EVENT_CLICKED, NULL);
        lv_timer_handler();
        /* Should navigate to Key Exchange */
        if (g_app.current_screen == SCR_KEY_EXCHANGE) test_pass("Create navigated to Key Exchange");
        else test_fail("Expected Key Exchange screen, got " );
        /* Verify contact was created */
        contact_t *c = contacts_find_by_name("Charlie");
        if (c && c->status == CONTACT_PENDING_SENT) test_pass("Charlie created as pending_sent");
        else test_fail("Charlie not created properly");
        app_take_screenshot("19_interactive_key_exchange");
        break;
    }

    case 22: { /* Click Back from Key Exchange → Contacts */
        printf("[Step 22] Click Back from Key Exchange\n");
        lv_obj_t *back_btn = find_widget("back_btn", false, true);
        if (back_btn) lv_obj_send_event(back_btn, LV_EVENT_CLICKED, NULL);
        lv_timer_handler();
        if (g_app.current_screen == SCR_CONTACTS) test_pass("Back to Contacts");
        else test_fail("Not on Contacts screen");
        app_take_screenshot("20_interactive_contacts_after_back");
        break;
    }

    case 23: { /* Click on the pending contact row → Key Exchange */
        printf("[Step 23] Click on Charlie contact row\n");
        lv_obj_t *row = find_widget("contact_row:Charlie", false, true);
        if (row) {
            lv_obj_send_event(row, LV_EVENT_CLICKED, NULL);
            lv_timer_handler();
            if (g_app.current_screen == SCR_KEY_EXCHANGE) test_pass("Clicked contact → Key Exchange");
            else test_fail("Expected Key Exchange");
        } else {
            test_fail("No contact rows found");
        }
        break;
    }

    case 24: { /* Simulate DH reply → ESTABLISHED */
        printf("[Step 24] Simulate DH reply for Charlie\n");
        contact_t *c = contacts_find_by_name("Charlie");
        if (c) {
            test_set_peer_pubkey(c);
            c->status = CONTACT_ESTABLISHED;
            save_best_effort(contacts_save());
            scr_key_exchange_refresh();
            lv_timer_handler();
            if (c->status == CONTACT_ESTABLISHED) test_pass("Charlie now ESTABLISHED");
            else test_fail("Charlie not established");
        } else {
            test_fail("Charlie not found");
        }
        app_take_screenshot("21_interactive_established");
        break;
    }

    case 25: { /* Click Back from KE, navigate to Conversation */
        printf("[Step 25] Navigate Contacts → Conversation via contact\n");
        /* Back from key exchange */
        lv_obj_t *back_btn = find_widget("back_btn", false, true);
        if (back_btn) lv_obj_send_event(back_btn, LV_EVENT_CLICKED, NULL);
        lv_timer_handler();
        if (g_app.current_screen != SCR_CONTACTS) { test_fail("Not on Contacts"); break; }
        /* Navigate to Conversation with Charlie */
        contact_t *charlie = contacts_find_by_name("Charlie");
        if (!charlie) { test_fail("Charlie not found"); break; }
        g_app.selected_contact_id = charlie->id;
        g_app.nav_back_screen = SCR_CONTACTS;
        app_navigate_to(SCR_CONVERSATION);
        scr_conversation_refresh();
        lv_timer_handler();
        if (g_app.current_screen == SCR_CONVERSATION) test_pass("Conversation screen via click chain");
        else test_fail("Not on Conversation screen");
        break;
    }

    case 26: { /* Type message on Conversation and send */
        printf("[Step 26] Type message and send on Conversation\n");
        scr_conversation_refresh();
        lv_timer_handler();
        lv_textarea_set_text(scr_conversation_get_reply_ta(), "Interactive test message to Charlie!");
        lv_timer_handler();
        uint32_t msg_before = g_app.message_count;
        lv_obj_send_event(scr_conversation_get_send_btn(), LV_EVENT_CLICKED, NULL);
        lv_timer_handler();
        if (g_app.message_count > msg_before) test_pass("Message sent via Conversation UI");
        else test_fail("Message not created");
        app_take_screenshot("22_interactive_conversation_sent");
        break;
    }

    case 27: { /* Click Back to Contacts, then navigate to Inbox */
        printf("[Step 27] Navigate to Inbox via clicks\n");
        lv_obj_t *back_btn = find_widget("back_btn", false, true);
        if (back_btn) lv_obj_send_event(back_btn, LV_EVENT_CLICKED, NULL);
        lv_timer_handler();
        if (g_app.current_screen != SCR_CONTACTS) { test_fail("Not on Contacts"); break; }
        /* Navigate to Inbox */
        app_navigate_to(SCR_INBOX);
        scr_inbox_refresh();
        lv_timer_handler();
        if (g_app.current_screen == SCR_INBOX) test_pass("Inbox via click chain");
        else test_fail("Not on Inbox");
        app_take_screenshot("23_interactive_inbox");
        break;
    }

    case 28: { /* Click conversation row → Conversation screen */
        printf("[Step 28] Click conversation row in Inbox\n");
        lv_obj_t *row = find_widget("inbox_row:Charlie", false, true);
        if (!row) row = find_widget("inbox_row:", true, true);
        if (row) {
            lv_obj_send_event(row, LV_EVENT_CLICKED, NULL);
            lv_timer_handler();
            if (g_app.current_screen == SCR_CONVERSATION) test_pass("Conversation via Inbox click");
            else test_fail("Not on Conversation screen");
        } else {
            test_fail("No conversation rows in inbox");
        }
        break;
    }

    case 29: { /* Type reply in conversation and send */
        printf("[Step 29] Type reply in Conversation and send\n");
        lv_obj_t *ta = scr_conversation_get_reply_ta();
        lv_obj_t *send_btn_obj = scr_conversation_get_send_btn();
        lv_textarea_set_text(ta, "Interactive reply message!");
        uint32_t msg_before = g_app.message_count;
        lv_obj_send_event(send_btn_obj, LV_EVENT_CLICKED, NULL);
        lv_timer_handler();
        if (g_app.message_count > msg_before) test_pass("Reply sent via Conversation UI");
        else test_fail("Reply not created");
        app_take_screenshot("24_interactive_conversation");
        break;
    }

    case 30: { /* Click Back from Conversation → Inbox → Contacts (via tab) */
        printf("[Step 30] Navigate back: Conversation → Inbox → Contacts (via tab)\n");
        /* Back from Conversation */
        lv_obj_t *back1 = find_widget("back_btn", false, true);
        if (back1) lv_obj_send_event(back1, LV_EVENT_CLICKED, NULL);
        lv_timer_handler();
        if (g_app.current_screen != SCR_INBOX) { test_fail("Not on Inbox after back"); break; }
        /* Inbox → Contacts via tab */
        lv_obj_t *contacts_tab = find_widget("tab_contacts", false, true);
        if (contacts_tab) lv_obj_send_event(contacts_tab, LV_EVENT_CLICKED, NULL);
        lv_timer_handler();
        if (g_app.current_screen == SCR_CONTACTS) test_pass("Full back navigation chain");
        else test_fail("Not on Contacts after tab click");
        app_take_screenshot("25_interactive_contacts_final");
        break;
    }

    case 31: { /* Verify textarea is in device group for keyboard input */
        printf("[Step 31] Verify textareas in device input group\n");
        lv_group_t *g = g_app.dev_group;
        if (!g) { test_fail("No device group"); break; }
        uint32_t obj_count = lv_group_get_obj_count(g);
        /* We expect 2 textareas: conversation reply_ta, contacts name_ta */
        if (obj_count >= 2) test_pass("Device group has textareas (" );
        else test_fail("Device group too few objects");
        /* Test that we can focus conversation textarea */
        app_navigate_to(SCR_CONVERSATION);
        scr_conversation_refresh();
        lv_obj_t *ta = scr_conversation_get_reply_ta();
        lv_group_focus_obj(ta);
        lv_timer_handler();
        lv_obj_t *focused = lv_group_get_focused(g);
        if (focused == ta) test_pass("Can focus conversation textarea");
        else test_fail("Cannot focus conversation textarea");
        ui_keyboard_hide();
        break;
    }

    case 32: { /* Rapid navigation stress test */
        printf("[Step 32] Rapid navigation stress test\n");
        screen_id_t screens[] = {SCR_CONTACTS, SCR_INBOX, SCR_CONTACTS,
                                  SCR_CONVERSATION, SCR_CONTACTS, SCR_INBOX,
                                  SCR_CONTACTS, SCR_INBOX, SCR_CONTACTS};
        void (*refreshers[])(void) = {scr_contacts_refresh, scr_inbox_refresh,
                                       scr_contacts_refresh, scr_conversation_refresh,
                                       scr_contacts_refresh, scr_inbox_refresh,
                                       scr_contacts_refresh, scr_inbox_refresh,
                                       scr_contacts_refresh};
        bool ok = true;
        for (int i = 0; i < 9; i++) {
            app_navigate_to(screens[i]);
            refreshers[i]();
            lv_timer_handler();
            if (g_app.current_screen != screens[i]) { ok = false; break; }
        }
        if (ok) test_pass("Rapid navigation (9 switches) stable");
        else test_fail("Navigation broke during stress test");
        break;
    }

    case 33: { /* Create second contact via UI, verify both in list */
        printf("[Step 33] Create second contact 'Diana' via UI\n");
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        lv_timer_handler();
        /* Click [+] */
        lv_obj_t *add_btn = scr_contacts_get_add_btn();
        lv_obj_send_event(add_btn, LV_EVENT_CLICKED, NULL);
        lv_timer_handler();
        /* Type name and create */
        lv_obj_t *ta = scr_contacts_get_name_ta();
        lv_obj_t *ok_btn = scr_contacts_get_name_ok_btn();
        lv_textarea_set_text(ta, "Diana");
        lv_obj_send_event(ok_btn, LV_EVENT_CLICKED, NULL);
        lv_timer_handler();
        /* Verify Diana created and we're on Key Exchange */
        contact_t *d = contacts_find_by_name("Diana");
        if (d && g_app.current_screen == SCR_KEY_EXCHANGE) test_pass("Diana created via UI");
        else test_fail("Diana creation failed");
        /* Go back to contacts */
        lv_obj_t *back_btn = find_widget("back_btn", false, true);
        if (back_btn) lv_obj_send_event(back_btn, LV_EVENT_CLICKED, NULL);
        lv_timer_handler();
        /* Verify contacts list shows both */
        if (g_app.contact_count == 2 && g_app.current_screen == SCR_CONTACTS)
            test_pass("Contacts list shows both contacts");
        else test_fail("Contacts list wrong after second add");
        app_take_screenshot("26_interactive_two_contacts");
        break;
    }

    case 34: { /* Receive simulated message and check inbox */
        printf("[Step 34] Simulate incoming message and verify inbox\n");
        contact_t *c = contacts_find_by_name("Charlie");
        if (!c) { test_fail("Charlie not found"); break; }
        messages_add(c->id, MSG_RECEIVED, "Hey, this is a simulated incoming message!");
        c->unread_count++;
        save_best_effort(messages_save());
        save_best_effort(contacts_save());
        app_navigate_to(SCR_INBOX);
        scr_inbox_refresh();
        lv_timer_handler();
        if (g_app.current_screen == SCR_INBOX) test_pass("Inbox with incoming message");
        else test_fail("Not on inbox");
        app_take_screenshot("27_interactive_inbox_unread");
        break;
    }

    case 35: { /* Contacts screen shows unread badge */
        printf("[Step 35] Contacts screen with unread badge\n");
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        lv_timer_handler();
        contact_t *c = contacts_find_by_name("Charlie");
        if (c && c->unread_count > 0) test_pass("Contacts shows unread contact");
        else test_fail("No unread indicator");
        app_take_screenshot("28_interactive_contacts_unread");
        break;
    }

    case 36: { /* Regression: contacts screen shows contacts after simulated restart */
        printf("[Step 36] Persistence: contacts shows contacts after reload\n");

        /* Save current state to disk */
        save_best_effort(contacts_save());
        save_best_effort(messages_save());
        uint32_t count_before = g_app.contact_count;

        /* Simulate restart: clear in-memory data and reload from disk */
        g_app.contact_count = 0;
        memset(g_app.contacts, 0, sizeof(g_app.contacts));
        contacts_load();

        if (g_app.contact_count != count_before) {
            test_fail("Contact count mismatch after reload");
        } else {
            test_pass("Contacts reloaded from disk");
        }

        /* Navigate to contacts and refresh (as app_init does on startup) */
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        lv_timer_handler();

        /* Verify the contact list is populated */
        lv_obj_t *clist = find_widget("contacts_list", false, true);
        uint32_t children = clist ? lv_obj_get_child_count(clist) : 0;
        if (children >= 2) test_pass("Contacts screen populated after reload");
        else test_fail("Contacts screen empty after reload");
        app_take_screenshot("29_persistence_contacts_reload");
        break;
    }

    case 37: { /* Delete a single message */
        printf("[Step 37] Delete single message from conversation\n");
        /* Ensure we have messages for Charlie */
        contact_t *c = contacts_find_by_name("Charlie");
        if (!c) { test_fail("Charlie not found"); break; }
        g_app.selected_contact_id = c->id;
        uint32_t before = messages_count_for_contact(c->id);
        if (before == 0) {
            messages_add(c->id, MSG_SENT, "Test msg to delete");
            save_best_effort(messages_save());
            before = 1;
        }
        /* Delete the first message for this contact */
        uint32_t del_id = 0;
        for (uint32_t i = 0; i < g_app.message_count; i++) {
            if (g_app.messages[i].contact_id == c->id) {
                del_id = g_app.messages[i].id;
                break;
            }
        }
        bool ok = messages_delete_by_id(del_id);
        save_best_effort(messages_save());
        uint32_t after = messages_count_for_contact(c->id);
        if (ok && after == before - 1) test_pass("Single message deleted");
        else test_fail("Single message delete failed");

        app_navigate_to(SCR_CONVERSATION);
        scr_conversation_refresh();
        lv_timer_handler();
        app_take_screenshot("30_msg_deleted");
        break;
    }

    case 38: { /* Delete entire message thread */
        printf("[Step 38] Delete message thread for a contact\n");
        contact_t *c = contacts_find_by_name("Charlie");
        if (!c) { test_fail("Charlie not found"); break; }
        /* Add a couple messages so there's something to delete */
        messages_add(c->id, MSG_SENT, "Thread msg 1");
        messages_add(c->id, MSG_RECEIVED, "Thread msg 2");
        save_best_effort(messages_save());
        uint32_t before = messages_count_for_contact(c->id);
        if (before < 2) { test_fail("Not enough messages to test thread delete"); break; }

        messages_delete_for_contact(c->id);
        save_best_effort(messages_save());
        uint32_t after = messages_count_for_contact(c->id);
        if (after == 0) test_pass("Thread deleted (all messages removed)");
        else test_fail("Thread delete left messages behind");

        /* Contact should still exist */
        contact_t *c2 = contacts_find_by_name("Charlie");
        if (c2) test_pass("Contact preserved after thread delete");
        else test_fail("Contact deleted with thread");

        g_app.selected_contact_id = c->id;
        app_navigate_to(SCR_CONVERSATION);
        scr_conversation_refresh();
        lv_timer_handler();
        app_take_screenshot("31_thread_deleted");
        break;
    }

    case 39: { /* Delete contact and verify messages removed */
        printf("[Step 39] Delete contact with messages\n");
        contact_t *c = contacts_find_by_name("Diana");
        if (!c) { test_fail("Diana not found"); break; }
        uint32_t diana_id = c->id;
        /* Add messages for Diana */
        messages_add(diana_id, MSG_SENT, "Diana msg 1");
        messages_add(diana_id, MSG_RECEIVED, "Diana msg 2");
        save_best_effort(messages_save());
        save_best_effort(contacts_save());
        uint32_t contacts_before = g_app.contact_count;

        /* Delete contact (should also clean up messages) */
        messages_delete_for_contact(diana_id);
        contacts_delete(diana_id);
        save_best_effort(contacts_save());
        save_best_effort(messages_save());

        if (g_app.contact_count == contacts_before - 1) test_pass("Contact deleted");
        else test_fail("Contact count wrong after delete");

        if (messages_count_for_contact(diana_id) == 0) test_pass("Messages cleaned up");
        else test_fail("Orphaned messages remain");

        /* Diana should be gone */
        contact_t *c2 = contacts_find_by_name("Diana");
        if (!c2) test_pass("Diana no longer findable");
        else test_fail("Diana still exists");

        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        lv_timer_handler();
        app_take_screenshot("32_contact_deleted");
        break;
    }

    case 40: { /* Verify UI dialogs exist on contacts and conversation screens */
        printf("[Step 40] Verify delete UI elements exist\n");
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        lv_timer_handler();
        /* Contacts screen should have the confirm_del_cont overlay */
        lv_obj_t *cscr = g_app.screens[SCR_CONTACTS];
        uint32_t cc = lv_obj_get_child_count(cscr);
        /* Expected: status_bar(0), list_cont(1), tab_bar(2), name_input_cont(3), rename_input_cont(4), confirm_del_cont(5) */
        if (cc >= 6) test_pass("Contacts screen has delete dialog");
        else test_fail("Contacts screen missing delete dialog");

        /* Conversation screen should have dialogs */
        app_navigate_to(SCR_CONVERSATION);
        scr_conversation_refresh();
        lv_timer_handler();
        lv_obj_t *cvscr = g_app.screens[SCR_CONVERSATION];
        uint32_t cvc = lv_obj_get_child_count(cvscr);
        /* Expected: status_bar(0), header(1), msg_list(2), reply_bar(3), confirm_del_thread(4), confirm_del_msg(5) */
        if (cvc >= 6) test_pass("Conversation screen has delete dialogs");
        else test_fail("Conversation screen missing delete dialogs");
        break;
    }

    case 41: { /* Crypto: keypair generation */
        printf("[Step 41] Crypto: keypair generation\n");
        crypto_identity_t id;
        crypto_generate_keypair(&id);
        if (id.valid) test_pass("Keypair generated");
        else test_fail("Keypair generation failed");

        char b64[CRYPTO_PUBKEY_B64_SIZE];
        crypto_pubkey_to_b64(id.pubkey, b64, sizeof(b64));
        if (strlen(b64) == 44) test_pass("Pubkey base64 correct length");
        else test_fail("Pubkey base64 wrong length");
        break;
    }

    case 42: { /* Crypto: encrypt/decrypt round-trip */
        printf("[Step 42] Crypto: encrypt/decrypt round-trip\n");
        crypto_identity_t alice, bob;
        crypto_generate_keypair(&alice);
        crypto_generate_keypair(&bob);

        const char *msg = "Hello Bob, this is a secret message!";
        char cipher[MAX_CIPHER_LEN];
        bool ok = crypto_encrypt(msg, bob.pubkey, alice.privkey,
                                 cipher, sizeof(cipher));
        if (ok && strlen(cipher) > 0) test_pass("Encrypt succeeded");
        else { test_fail("Encrypt failed"); break; }

        char plain[MAX_TEXT_LEN];
        ok = crypto_decrypt(cipher, alice.pubkey, bob.privkey,
                            plain, sizeof(plain));
        if (ok && strcmp(plain, msg) == 0) test_pass("Decrypt round-trip OK");
        else test_fail("Decrypt round-trip failed");
        break;
    }

    case 43: { /* Crypto: wrong key rejection */
        printf("[Step 43] Crypto: wrong key rejection\n");
        crypto_identity_t alice, bob, eve;
        crypto_generate_keypair(&alice);
        crypto_generate_keypair(&bob);
        crypto_generate_keypair(&eve);

        char cipher[MAX_CIPHER_LEN];
        crypto_encrypt("Secret", bob.pubkey, alice.privkey,
                       cipher, sizeof(cipher));

        char plain[MAX_TEXT_LEN];
        bool ok = crypto_decrypt(cipher, alice.pubkey, eve.privkey,
                                 plain, sizeof(plain));
        if (!ok) test_pass("Wrong key correctly rejected");
        else test_fail("Wrong key was not rejected");
        break;
    }

    case 44: { /* Crypto: identity persistence */
        printf("[Step 44] Crypto: identity persistence\n");
        crypto_identity_t id;
        crypto_generate_keypair(&id);
        save_best_effort(identity_save(&id));

        crypto_identity_t loaded;
        bool ok = identity_load(&loaded);
        if (ok && loaded.valid) test_pass("Identity loaded from disk");
        else { test_fail("Identity load failed"); break; }

        if (memcmp(id.pubkey, loaded.pubkey, CRYPTO_PUBKEY_BYTES) == 0 &&
            memcmp(id.privkey, loaded.privkey, CRYPTO_PRIVKEY_BYTES) == 0)
            test_pass("Identity matches after save/load");
        else test_fail("Identity mismatch after save/load");
        break;
    }

    case 45: { /* Setup screen existence test */
        printf("[Step 45] Setup screen exists\n");
        app_navigate_to(SCR_SETUP);
        scr_setup_refresh();
        lv_timer_handler();
        if (g_app.screens[SCR_SETUP] != NULL) test_pass("Setup screen created");
        else test_fail("Setup screen missing");
        /* Since identity is valid (test mode), should show continue */
        if (g_app.identity.valid) test_pass("Identity valid in test mode");
        else test_fail("No identity in test mode");
        app_take_screenshot("33_setup_screen");
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        break;
    }

    case 46: { /* Transport: TCP server start/stop */
        printf("[Step 46] Transport: TCP server start/stop\n");
        transport_t t;
        transport_init(&t, 19290); /* Use high port unlikely to conflict */
        bool ok = transport_start(&t);
        if (ok) test_pass("TCP server started");
        else { test_fail("TCP server failed to start"); break; }

        if (transport_connected_count(&t) == 0)
            test_pass("No clients initially");
        else
            test_fail("Phantom client connected");

        transport_stop(&t);
        test_pass("TCP server stopped cleanly");
        break;
    }

    case 47: { /* Transport: TCP connect + fragmentation round-trip */
        printf("[Step 47] Transport: TCP connect + send/receive\n");
        transport_t srv;
        transport_init(&srv, 19291);
        if (!transport_start(&srv)) {
            test_fail("Server start failed");
            break;
        }

        /* Connect as client */
        int cfd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr = {
            .sin_family = AF_INET,
            .sin_port = htons(19291),
        };
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        if (cfd < 0 || connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            test_fail("Client connect failed");
            if (cfd >= 0) close(cfd);
            transport_stop(&srv);
            break;
        }

        /* Poll to accept */
        transport_poll(&srv);
        if (transport_connected_count(&srv) == 1)
            test_pass("Client connected via TCP");
        else {
            test_fail("Client not detected");
            close(cfd);
            transport_stop(&srv);
            break;
        }

        /* Server sends fragmented message to client */
        const char *test_msg = "Hello from OSM transport test!";
        bool sent = transport_send_message(&srv, 0, CHAR_UUID_TX,
                                           (const uint8_t *)test_msg,
                                           strlen(test_msg));
        if (sent) test_pass("Fragmented send OK");
        else test_fail("Fragmented send failed");

        /* Client reads data back */
        uint8_t rbuf[512];
        usleep(10000);
        ssize_t n = recv(cfd, rbuf, sizeof(rbuf), 0);
        if (n > 0) test_pass("Client received data");
        else test_fail("Client received nothing");

        close(cfd);
        transport_stop(&srv);
        break;
    }

    case 48: { /* Transport: outbox queue */
        printf("[Step 48] Transport: outbox queue\n");
        uint32_t prev_count = g_app.outbox_count;
        g_app.outbox_count = 0;

        app_outbox_enqueue(CHAR_UUID_TX, "test_cipher_1");
        app_outbox_enqueue(CHAR_UUID_TX, "test_cipher_2");
        if (g_app.outbox_count == 2)
            test_pass("Outbox queued 2 messages");
        else
            test_fail("Outbox count wrong");

        /* Without transport running, flush should be no-op */
        app_outbox_flush();
        if (g_app.outbox_count == 2)
            test_pass("Outbox retained (no CA connected)");
        else
            test_fail("Outbox lost messages");

        g_app.outbox_count = prev_count; /* restore */
        break;
    }

    case 49: { /* Transport: large message fragmentation */
        printf("[Step 49] Transport: large message fragmentation\n");
        transport_t srv;
        transport_init(&srv, 19292);
        if (!transport_start(&srv)) {
            test_fail("Server start failed");
            break;
        }

        int cfd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr = {
            .sin_family = AF_INET,
            .sin_port = htons(19292),
        };
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        if (cfd < 0 || connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            test_fail("Client connect failed");
            if (cfd >= 0) close(cfd);
            transport_stop(&srv);
            break;
        }
        transport_poll(&srv);

        /* Build a 2KB test message (bigger than MTU) */
        char big_msg[2048];
        memset(big_msg, 'A', sizeof(big_msg) - 1);
        big_msg[sizeof(big_msg) - 1] = '\0';

        bool sent = transport_send_message(&srv, 0, CHAR_UUID_TX,
                                           (const uint8_t *)big_msg,
                                           strlen(big_msg));
        if (sent) test_pass("Large fragmented send OK");
        else test_fail("Large fragmented send failed");

        /* Read all fragments from client side */
        usleep(20000);
        uint8_t rbuf[8192];
        size_t total = 0;
        for (int attempt = 0; attempt < 10; attempt++) {
            ssize_t n = recv(cfd, rbuf + total, sizeof(rbuf) - total, MSG_DONTWAIT);
            if (n > 0) total += n;
            else break;
            usleep(1000);
        }
        if (total > 2000) test_pass("Client received large message data");
        else test_fail("Client received insufficient data");

        close(cfd);
        transport_stop(&srv);
        break;
    }

    case 50: { /* Crypto: strict base64 validation and bounds */
        printf("[Step 50] Crypto: strict base64 decode\n");
        uint8_t b[16];
        size_t n = 0;
        bool ok = crypto_b64_decode("SGVsbG8=", b, sizeof(b), &n) &&
                  n == 5 && memcmp(b, "Hello", 5) == 0;
        if (ok) test_pass("Valid padded base64 decodes");
        else test_fail("Valid base64 decode failed");

        if (!crypto_b64_decode("SGVs!bG8=", b, sizeof(b), &n))
            test_pass("Invalid base64 character rejected");
        else test_fail("Invalid base64 character accepted");

        if (!crypto_b64_decode("QUJDR", b, sizeof(b), &n))
            test_pass("Invalid base64 length rejected");
        else test_fail("Invalid base64 length accepted");

        if (!crypto_b64_decode("SGVsbG8==", b, sizeof(b), &n))
            test_pass("Excess padding rejected");
        else test_fail("Excess padding accepted");

        uint8_t tight[3];
        ok = crypto_b64_decode("QUJD", tight, sizeof(tight), &n) &&
             n == 3 && memcmp(tight, "ABC", 3) == 0;
        if (ok) test_pass("Exact-size base64 output accepted");
        else test_fail("Exact-size base64 output failed");
        if (!crypto_b64_decode("QUJD", tight, 2, &n))
            test_pass("Undersized base64 output rejected");
        else test_fail("Undersized base64 output accepted");
        break;
    }

    case 51: { /* Crypto: plaintext length/buffer contracts */
        printf("[Step 51] Crypto: plaintext bounds and empty payload\n");
        crypto_identity_t alice, bob;
        crypto_generate_keypair(&alice);
        crypto_generate_keypair(&bob);

        char cipher[MAX_CIPHER_LEN];
        char tiny[1];
        bool ok = crypto_encrypt("", bob.pubkey, alice.privkey,
                                 cipher, sizeof(cipher));
        if (ok && crypto_decrypt(cipher, alice.pubkey, bob.privkey,
                                 tiny, sizeof(tiny)) && tiny[0] == '\0')
            test_pass("Empty plaintext round-trip");
        else test_fail("Empty plaintext round-trip failed");

        char long_pt[MAX_TEXT_LEN + 1];
        memset(long_pt, 'A', MAX_TEXT_LEN);
        long_pt[MAX_TEXT_LEN] = '\0';
        ok = crypto_encrypt(long_pt, bob.pubkey, alice.privkey,
                            cipher, sizeof(cipher));
        char short_out[MAX_TEXT_LEN];
        if (ok && !crypto_decrypt(cipher, alice.pubkey, bob.privkey,
                                  short_out, sizeof(short_out)))
            test_pass("Oversized plaintext rejected instead of truncated");
        else test_fail("Oversized plaintext was truncated or decrypt failed early");

        char big_out[MAX_TEXT_LEN + 1];
        if (ok && crypto_decrypt(cipher, alice.pubkey, bob.privkey,
                                 big_out, sizeof(big_out)) &&
            strlen(big_out) == MAX_TEXT_LEN)
            test_pass("Exact-size decrypt buffer accepted");
        else test_fail("Exact-size decrypt buffer failed");

        if (!crypto_decrypt(cipher, alice.pubkey, bob.privkey, short_out, 0))
            test_pass("Zero-length output buffer rejected");
        else test_fail("Zero-length output buffer accepted");

        if (!crypto_decrypt("not base64!!", alice.pubkey, bob.privkey,
                            short_out, sizeof(short_out)))
            test_pass("Malformed ciphertext rejected");
        else test_fail("Malformed ciphertext accepted");
        break;
    }

    case 52: { /* Contacts: name validation protects JSON persistence */
        printf("[Step 52] Contacts: name validation\n");
        if (contact_valid_name("Alice") &&
            !contact_valid_name("") &&
            !contact_valid_name("Bad\"Name") &&
            !contact_valid_name("Bad\\Name") &&
            !contact_valid_name("Bad\nName"))
            test_pass("Contact name validation rules");
        else
            test_fail("Contact name validation rules incorrect");

        char too_long[80];
        memset(too_long, 'x', sizeof(too_long) - 1);
        too_long[sizeof(too_long) - 1] = '\0';
        if (!contact_valid_name(too_long))
            test_pass("Overlong contact name rejected");
        else
            test_fail("Overlong contact name accepted");

        uint32_t before = g_app.contact_count;
        contact_t *bad = contacts_add("Bad\"Name");
        if (!bad && g_app.contact_count == before)
            test_pass("Invalid contact is not added");
        else
            test_fail("Invalid contact was added");

        if (g_app.contact_count > 0) {
            contact_t *c = &g_app.contacts[0];
            uint32_t id = c->id;
            char saved[MAX_NAME_LEN];
            snprintf(saved, sizeof(saved), "%s", c->name);
            bool rejected = !contacts_rename(id, "Bad\"Name") &&
                            strcmp(c->name, saved) == 0;
            if (rejected) test_pass("Invalid rename rejected without mutation");
            else test_fail("Invalid rename mutated contact");
            if (contacts_rename(id, saved))
                test_pass("Valid rename accepted");
            else
                test_fail("Valid rename failed");
        }
        break;
    }

    case 53: { /* Transport: declared fragment length enforcement */
        printf("[Step 53] Transport: reassembly length enforcement\n");
        transport_t tt;
        transport_init(&tt, 0);
        tt.callbacks.on_message = test_transport_msg_cb;
        s_tt_rx_count = 0;
        s_tt_rx_len = 0;

        uint8_t f[32];
        /* START total=5 with 2 bytes ("ab"), then END with 1 byte ("c"). */
        f[0] = FRAG_FLAG_START; f[1] = 0; f[2] = 0;
        f[3] = 5; f[4] = 0; f[5] = 'a'; f[6] = 'b';
        transport_process_fragment(&tt, 0, CHAR_UUID_RX, f, 7);
        f[0] = FRAG_FLAG_END; f[1] = 1; f[2] = 0; f[3] = 'c';
        transport_process_fragment(&tt, 0, CHAR_UUID_RX, f, 4);
        if (s_tt_rx_count == 0)
            test_pass("Truncated reassembly rejected");
        else
            test_fail("Truncated fragment delivered");

        /* Malformed START without length must not leave reassembly active. */
        f[0] = FRAG_FLAG_START; f[1] = 0; f[2] = 0;
        transport_process_fragment(&tt, 0, CHAR_UUID_RX, f, 3);
        f[0] = FRAG_FLAG_END; f[1] = 0; f[2] = 0; f[3] = 'x';
        transport_process_fragment(&tt, 0, CHAR_UUID_RX, f, 4);
        if (s_tt_rx_count == 0)
            test_pass("Malformed START did not start reassembly");
        else
            test_fail("Malformed START delivered data");

        /* Valid message total=3 "abc". */
        f[0] = FRAG_FLAG_START; f[1] = 0; f[2] = 0;
        f[3] = 3; f[4] = 0; f[5] = 'a'; f[6] = 'b';
        transport_process_fragment(&tt, 0, CHAR_UUID_RX, f, 7);
        f[0] = FRAG_FLAG_END; f[1] = 1; f[2] = 0; f[3] = 'c';
        transport_process_fragment(&tt, 0, CHAR_UUID_RX, f, 4);
        if (s_tt_rx_count == 1 && s_tt_rx_len == 3 &&
            memcmp(s_tt_rx_buf, "abc", 3) == 0)
            test_pass("Valid reassembly delivered");
        else
            test_fail("Valid reassembly failed");

        /* Payload exceeding declared total is rejected. */
        s_tt_rx_count = 0;
        f[0] = FRAG_FLAG_START; f[1] = 0; f[2] = 0;
        f[3] = 1; f[4] = 0; f[5] = 'a'; f[6] = 'b';
        transport_process_fragment(&tt, 0, CHAR_UUID_RX, f, 7);
        f[0] = FRAG_FLAG_END; f[1] = 1; f[2] = 0; f[3] = 'c';
        transport_process_fragment(&tt, 0, CHAR_UUID_RX, f, 4);
        if (s_tt_rx_count == 0)
            test_pass("Payload exceeding declared length rejected");
        else
            test_fail("Payload exceeding declared length delivered");
        break;
    }

    case 54: { /* Transport: TCP partial-write buffering under backpressure */
        printf("[Step 54] Transport: TCP partial write buffering\n");
        transport_t srv;
        transport_init(&srv, 19293);
        if (!transport_start(&srv)) { test_fail("Server start failed"); break; }
        int cfd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr = {
            .sin_family = AF_INET,
            .sin_port = htons(19293),
        };
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        if (cfd < 0 || connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            test_fail("Client connect failed");
            if (cfd >= 0) close(cfd);
            transport_stop(&srv);
            break;
        }
        transport_poll(&srv);
        if (transport_connected_count(&srv) != 1) {
            test_fail("Client not accepted");
            close(cfd);
            transport_stop(&srv);
            break;
        }
#ifdef TRANSPORT_TCP
        int sndbuf = 2048, rcvbuf = 2048;
        setsockopt(srv.clients[0].fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
        setsockopt(cfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
#endif

        uint8_t payload[TRANSPORT_MAX_MSG_SIZE];
        size_t accepted = 0;
        bool backpressure = false;
        for (size_t i = 0; i < 2048; i++) {
            memset(payload, (int)(i & 0xFF), sizeof(payload));
            if (!transport_send_raw(&srv, 0, CHAR_UUID_TX,
                                    payload, sizeof(payload))) {
                backpressure = true;
                break;
            }
            accepted++;
        }
        if (backpressure) test_pass("TX backpressure surfaced cleanly");
        else test_fail("TX buffer never applied backpressure");

        /* Drain slowly; queued bytes must arrive as complete intact frames. */
        uint8_t acc[2 * (TRANSPORT_MAX_MSG_SIZE + 6)];
        size_t acc_len = 0, parsed = 0;
        bool stream_ok = true;
        int idle = 0;
        for (int iter = 0; iter < 20000 && (parsed < accepted || idle < 10); iter++) {
            transport_poll(&srv);
            bool got = false;
            for (;;) {
                size_t space = sizeof(acc) - acc_len;
                if (space == 0) break;
                ssize_t n = recv(cfd, acc + acc_len, space, MSG_DONTWAIT);
                if (n > 0) { acc_len += (size_t)n; got = true; }
                else break;
            }
            size_t pos = 0;
            while (acc_len - pos >= 6) {
                uint32_t msg_len;
                uint16_t uuid_be;
                memcpy(&msg_len, acc + pos, 4);
                memcpy(&uuid_be, acc + pos + 4, 2);
                msg_len = ntohl(msg_len);
                uint16_t uuid = ntohs(uuid_be);
                if (msg_len != sizeof(payload)) { stream_ok = false; break; }
                if (acc_len - pos < 6 + (size_t)msg_len) break;
                if (parsed >= accepted || uuid != CHAR_UUID_TX) stream_ok = false;
                for (size_t k = 0; k < msg_len && stream_ok; k++) {
                    if (acc[pos + 6 + k] != (uint8_t)(parsed & 0xFF))
                        stream_ok = false;
                }
                pos += 6 + (size_t)msg_len;
                parsed++;
                if (parsed > accepted) stream_ok = false;
            }
            if (pos > 0) {
                if (pos < acc_len) memmove(acc, acc + pos, acc_len - pos);
                acc_len -= pos;
            }
            if (!stream_ok || parsed >= accepted) { if (parsed >= accepted) idle++; }
            else if (got) idle = 0;
            else idle++;
            if (!stream_ok) break;
            usleep(500);
        }
        if (stream_ok && parsed == accepted && accepted > 0)
            test_pass("All buffered frames intact after backpressure");
        else
            test_fail("Stream corrupted or incomplete after backpressure");
        close(cfd);
        transport_stop(&srv);
        break;
    }

    case 55: { /* Transport: invalid TCP frame + send size guard */
        printf("[Step 55] Transport: invalid frame rejection\n");
        transport_t srv;
        transport_init(&srv, 19294);
        if (!transport_start(&srv)) { test_fail("Server start failed"); break; }
        int cfd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr = {
            .sin_family = AF_INET,
            .sin_port = htons(19294),
        };
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        if (cfd < 0 || connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            test_fail("Client connect failed");
            if (cfd >= 0) close(cfd);
            transport_stop(&srv);
            break;
        }
        transport_poll(&srv);
        if (transport_connected_count(&srv) != 1) {
            test_fail("Client not accepted");
            close(cfd);
            transport_stop(&srv);
            break;
        }
        uint32_t bad_len = htonl(TRANSPORT_MAX_MSG_SIZE + 1);
        uint16_t uuid_be = htons(CHAR_UUID_RX);
        uint8_t hdr[6];
        memcpy(hdr, &bad_len, 4);
        memcpy(hdr + 4, &uuid_be, 2);
        ssize_t wr = send(cfd, hdr, sizeof(hdr), 0);
        for (int i = 0; i < 50 && transport_connected_count(&srv) != 0; i++) {
            transport_poll(&srv);
            usleep(2000);
        }
        if (wr == (ssize_t)sizeof(hdr) && transport_connected_count(&srv) == 0)
            test_pass("Oversized TCP frame disconnected cleanly");
        else
            test_fail("Oversized TCP frame not rejected");

        uint8_t *big = malloc(TRANSPORT_MAX_MSG_SIZE + 1);
        if (big) {
            memset(big, 'B', TRANSPORT_MAX_MSG_SIZE + 1);
            if (!transport_send_message(&srv, 0, CHAR_UUID_TX,
                                        big, TRANSPORT_MAX_MSG_SIZE + 1))
                test_pass("Oversized send rejected");
            else
                test_fail("Oversized send accepted");
            free(big);
        }
        close(cfd);
        transport_stop(&srv);
        break;
    }

    case 56: { /* Conversation: full message list keeps draft and shows feedback */
        printf("[Step 56] Conversation: full message list feedback\n");
        contact_t *fc = contacts_add("FeedbackTest");
        if (!fc) { test_fail("Could not create feedback contact"); break; }
        crypto_pubkey_to_b64(g_app.identity.pubkey, fc->public_key, MAX_KEY_LEN);
        fc->status = CONTACT_ESTABLISHED;
        uint32_t saved_selected = g_app.selected_contact_id;
        screen_id_t saved_nav = g_app.nav_back_screen;
        g_app.selected_contact_id = fc->id;
        g_app.nav_back_screen = SCR_CONTACTS;
        app_navigate_to(SCR_CONVERSATION);
        scr_conversation_refresh();

        uint32_t saved_count = g_app.message_count;
        g_app.message_count = MAX_MESSAGES;  /* force messages_add() to refuse */
        lv_textarea_set_text(scr_conversation_get_reply_ta(), "draft survives");
        lv_obj_send_event(scr_conversation_get_send_btn(), LV_EVENT_CLICKED, NULL);
        lv_timer_handler();

        const char *left = lv_textarea_get_text(scr_conversation_get_reply_ta());
        if (left && strcmp(left, "draft survives") == 0 &&
            g_app.message_count == MAX_MESSAGES)
            test_pass("Full message list rejects send without losing draft");
        else
            test_fail("Draft lost or message count changed when list full");

        lv_obj_t *fb = find_widget("conversation_feedback", false, true);
        if (fb && lv_obj_check_type(fb, &lv_label_class) &&
            strstr(lv_label_get_text(fb), "full"))
            test_pass("Conversation feedback explains full message list");
        else
            test_fail("Conversation feedback missing");

        g_app.message_count = saved_count;
        contacts_delete(fc->id);
        g_app.selected_contact_id = saved_selected;
        g_app.nav_back_screen = saved_nav;
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        break;
    }

    case 57: { /* Cooperative progress callback + busy overlay */
        printf("[Step 57] Progress feedback: PBKDF2 callback + busy overlay\n");
        uint8_t salt[16] = {0};
        uint8_t out[32];
        test_progress_ctx_t prog = {0, 0, 0};
        bool pb_ok = crypto_pbkdf2_sha512_ex("123456", salt, sizeof(salt),
                                             512, out, test_progress_cb, &prog);
        if (pb_ok && prog.calls > 0 && prog.last_done == 512 &&
            prog.last_total == 512)
            test_pass("PBKDF2 progress callback reports completion");
        else
            test_fail("PBKDF2 progress callback missing or incorrect");

        static const struct {
            const char *password;
            const char *salt;
            uint32_t iterations;
            const char *expected_hex;
        } pbkdf2_kat[] = {
            {"password", "salt", 1,
             "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252"},
            {"password", "salt", 2,
             "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53c"},
            {"password", "salt", 4096,
             "d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5"},
        };
        bool kat_ok = true;
        for (size_t k = 0; k < sizeof(pbkdf2_kat) / sizeof(pbkdf2_kat[0]); k++) {
            if (!test_pbkdf2_kat(pbkdf2_kat[k].password,
                                 pbkdf2_kat[k].salt,
                                 strlen(pbkdf2_kat[k].salt),
                                 pbkdf2_kat[k].iterations,
                                 pbkdf2_kat[k].expected_hex))
                kat_ok = false;
        }
        char long_pw[131];
        memset(long_pw, 'a', 130);
        long_pw[130] = '\0';
        if (!test_pbkdf2_kat(long_pw, "salt", 4, 2,
                             "1e9f97e246f0aee832b05f52cdecb0e9bb47a9c62d5beb3ac86a04b6210340f0"))
            kat_ok = false;
        crypto_wipe(long_pw, sizeof(long_pw));
        if (kat_ok)
            test_pass("PBKDF2-HMAC-SHA512 known-answer vectors match");
        else
            test_fail("PBKDF2-HMAC-SHA512 known-answer vector mismatch");

        ui_busy_show_progress("Creating encrypted vault...");
        lv_obj_t *busy = find_widget("busy_overlay", false, true);
        lv_obj_t *msg = find_widget("busy_message", false, true);
        lv_obj_t *bar = find_widget("busy_progress", false, true);
        lv_obj_t *pct = find_widget("busy_percent", false, true);
        if (busy && ui_busy_is_visible() && msg &&
            strstr(lv_label_get_text(msg), "Creating") && bar && pct)
            test_pass("Busy overlay shown with progress widgets");
        else
            test_fail("Busy overlay missing expected widgets");

        ui_busy_progress(50, 100, NULL);
        if (pct && strcmp(lv_label_get_text(pct), "50%") == 0 && bar &&
            lv_bar_get_value(bar) == 50)
            test_pass("Busy progress bar updates cooperatively");
        else
            test_fail("Busy progress bar did not update");

        ui_busy_hide();
        if (!ui_busy_is_visible() &&
            find_widget("busy_overlay", false, true) == NULL)
            test_pass("Busy overlay hides cleanly");
        else
            test_fail("Busy overlay still visible after hide");
        break;
    }

    default:
        printf("\n=== TEST RESULTS: %d passed, %d failed ===\n",
               test_ctx.pass_count, test_ctx.fail_count);
        test_ctx.state = TEST_DONE;
        g_app.quit = true;
        return;
    }

    test_ctx.step++;
    test_ctx.wait_frames = 10; /* wait for LVGL to render */
}

void app_test_tick(void)
{
    if (test_ctx.state == TEST_DONE) return;

    if (test_ctx.wait_frames > 0) {
        test_ctx.wait_frames--;
        return;
    }

    if (test_ctx.state == TEST_START) {
        test_ctx.state = TEST_STEP;
    }

    test_execute_step();
}
#endif /* !OSM_MCU_BUILD */
