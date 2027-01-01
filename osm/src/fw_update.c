/* Secure firmware update engine (shared desktop/firmware).
 *
 * Control plane (small authenticated text envelopes):
 *   host -> device  OSM:FW_BEGIN:<header_b64url>
 *   device UI       confirmation prompt (version/build/size/board)
 *   device -> host  OSM:FW_READY:2:<max_frame>:<window>:<image_size>
 *   device -> host  OSM:FW_ACK:<processed>    (cumulative durable offset)
 *   device -> host  OSM:FW_ERROR:<code> / OSM:FW_INSTALLED:<version>:<build>
 *
 * Data plane (dedicated binary stream characteristic/UUID, no base64):
 *   host -> device  [u32 LE absolute image offset][raw image bytes]
 *   Frames are accepted in order into a bounded window ring buffer and
 *   written sequentially to the inactive OTA slot while streaming SHA-512.
 *   The window is advertised in bytes; the host may have at most that many
 *   bytes beyond the last cumulative FW_ACK in flight.  A receive pump in the
 *   app loop drains the ring into flash in <=4 KiB slices (up to 16 KiB per
 *   tick) and ACKs durable progress so the host stays within the window
 *   without per-frame waits.
 *
 * Verification/install remains unchanged: verify image SHA-512, Ed25519
 * signature, board/version/descriptor, validate the slot with esp_ota_end,
 * select the boot partition and reboot after 1.5 s. Any failure, disconnect,
 * lock or timeout frees the ring and aborts the inactive slot without
 * touching boot selection. No microSD card is required. */
#include "app.h"
#include "fw_update.h"
#include "fw_update_pubkey.h"
#include "crypto.h"
#include "tweetnacl.h"
#include "hal/hal_ota.h"
#include "hal/hal_time.h"
#include "hal/hal_log.h"
#include "screens/scr_update.h"
#include "screens/scr_hosts.h"
#include "screens/scr_fido_prompt.h"
#include "fido/fido.h"
#include "peer.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FW_HDR_VERSION 1u
#define FW_HDR_OFF_MAGIC 0
#define FW_HDR_OFF_VERSION 8
#define FW_HDR_OFF_IMAGE_SIZE 12
#define FW_HDR_OFF_SECURE_VERSION 16
#define FW_HDR_OFF_FLAGS 20
#define FW_HDR_OFF_BOARD 24
#define FW_HDR_OFF_VERSION_STR 56
#define FW_HDR_OFF_BUILD_STR 88
#define FW_HDR_OFF_IMAGE_HASH 120
#define FW_HDR_OFF_RESERVED 184
#define FW_HDR_OFF_SIG 192
#define FW_PROMPT_TIMEOUT_MS 120000u
#define FW_RECEIVE_TIMEOUT_MS 30000u
#define FW_TRANSFER_TIMEOUT_MS 900000u
#define FW_REBOOT_DELAY_MS 1500u
#define FW_MIN_IMAGE_SIZE 512u
#define FW_IMAGE_HEAD_SIZE 288u /* ESP image header + app descriptor */
#define FW_BATTERY_CHECK_MS 2000u

/* Binary data-plane protocol. */
#define FW_STREAM_PROTO 2u
#define FW_FRAME_HEADER_SIZE 4u /* u32 LE image offset */
#define FW_RX_WINDOW_MAX 32768u
#define FW_ACK_STEP_BYTES 4096u
#define FW_ACK_INTERVAL_MS 100u
#define FW_WRITE_SLICE_BYTES 4096u
#define FW_PUMP_BYTES_PER_TICK 16384u
#define FW_PREPARE_DEFER_MS 40u

typedef enum {
    FW_ST_IDLE = 0,
    FW_ST_PROMPT,
    FW_ST_RECEIVING,
    FW_ST_VERIFYING,
    FW_ST_INSTALLING,
    FW_ST_INSTALLED,
    FW_ST_ERROR,
    FW_ST_PREPARING,
} fw_state_t;

static struct {
    fw_state_t state;
    int client_idx;
    char client_host_id[HOST_ID_LEN];
    char host_name[MAX_NAME_LEN];
    uint8_t header[FW_UPDATE_HEADER_SIZE];
    uint32_t image_size;
    uint32_t secure_version;
    char version[33];
    char build[33];
    char board[33];
    crypto_sha512_ctx_t hash;
    crypto_sha512_ctx_t image_hash;
    uint8_t image_head[FW_IMAGE_HEAD_SIZE];
    uint32_t image_head_len;
    uint32_t received;        /* durable bytes written to flash + hashed */
    uint32_t rx_next;         /* next byte offset accepted into ring */
    uint32_t window;          /* ring capacity / advertised send window */
    uint32_t max_frame;       /* max binary frame bytes incl. 4-byte header */
    uint32_t ack_sent;        /* last durable offset acknowledged to host */
    uint32_t last_ack_ms;
    uint8_t *ring;
    uint32_t last_battery_ms;
    uint32_t last_activity_ms;
    uint32_t last_ui_ms;
    int last_ui_pct;
    uint32_t reboot_at_ms;
    uint32_t prompt_timeout_ms;
    uint32_t recv_timeout_ms;
    uint32_t transfer_timeout_ms;
    uint32_t transfer_deadline_ms;
    char error_code[32];
    char error_message[160];
} s_fw;
static uint32_t s_prompt_seq;
static uint32_t s_result_seq;
static void next_seq(uint32_t *seq) { (*seq)++; if (*seq == 0) *seq = 1; }

#ifndef OSM_MCU_BUILD
static uint32_t env_timeout_ms(const char *name, uint32_t fallback)
{
    const char *v = getenv(name);
    if (v && v[0]) {
        unsigned long n = strtoul(v, NULL, 10);
        if (n >= 50ul && n <= 600000ul) return (uint32_t)n;
    }
    return fallback;
}
#endif

static uint32_t rd_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t floor_pow2_u32(uint32_t v)
{
    if (v == 0) return 0;
    uint32_t p = 1;
    while (p <= v / 2u) p <<= 1;
    return p;
}

static void fmt_size(size_t bytes, char *out, size_t out_len)
{
    if (bytes >= 1024u) {
        size_t kb = bytes / 1024u + ((bytes % 1024u) >= 512u ? 1u : 0u);
        snprintf(out, out_len, "%u KB", (unsigned)kb);
    } else {
        snprintf(out, out_len, "%u B", (unsigned)bytes);
    }
}

static bool field_string(const uint8_t *field, size_t field_len,
                         char *out, size_t out_len)
{
    if (!out || out_len == 0 || !field || field_len == 0) return false;
    const uint8_t *nul = memchr(field, 0, field_len);
    if (!nul) return false;
    size_t len = (size_t)(nul - field);
    if (len == 0 || len >= out_len || len > 31) return false;
    for (size_t i = 0; i < len; i++) {
        if (field[i] < 0x20 || field[i] > 0x7e) return false;
    }
    for (size_t i = len; i < field_len; i++) {
        if (field[i] != 0) return false;
    }
    memcpy(out, field, len);
    out[len] = '\0';
    return true;
}

static bool session_valid(int client_idx)
{
    if (client_idx < 0 || client_idx >= TRANSPORT_MAX_CLIENTS) return false;
    client_session_t *sess = &g_app.client_sessions[client_idx];
    if (sess->state != CLIENT_SESS_AUTHED) return false;
    if (s_fw.client_host_id[0] &&
        strcmp(sess->host_id, s_fw.client_host_id) != 0)
        return false;
    if (g_app.transport.clients[client_idx].state != CLIENT_CONNECTED)
        return false;
    return true;
}

static bool send_client(const char *fmt, ...)
{
    if (!session_valid(s_fw.client_idx)) return false;
    char env[192];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(env, sizeof(env), fmt, ap);
    va_end(ap);
    return app_send_to_client(s_fw.client_idx, env);
}

static void release_ring(void)
{
    if (s_fw.ring) {
        free(s_fw.ring);
        s_fw.ring = NULL;
    }
    s_fw.rx_next = s_fw.received;
    s_fw.window = 0;
    s_fw.max_frame = 0;
}

static void clear_session(void)
{
    transport_set_fast_link(&g_app.transport, s_fw.client_idx, false);
    hal_ota_abort();
    release_ring();
    s_fw.state = FW_ST_IDLE;
    s_fw.client_idx = -1;
    s_fw.client_host_id[0] = '\0';
    s_fw.host_name[0] = '\0';
    s_fw.image_size = 0;
    s_fw.secure_version = 0;
    s_fw.version[0] = '\0';
    s_fw.build[0] = '\0';
    s_fw.board[0] = '\0';
    s_fw.image_head_len = 0;
    s_fw.received = 0;
    s_fw.rx_next = 0;
    s_fw.ack_sent = 0;
    s_fw.last_ack_ms = 0;
    s_fw.last_ui_ms = 0;
    s_fw.last_ui_pct = -1;
    s_fw.reboot_at_ms = 0;
    s_fw.transfer_deadline_ms = 0;
    s_fw.error_code[0] = '\0';
    s_fw.error_message[0] = '\0';
    memset(s_fw.header, 0, sizeof(s_fw.header));
    memset(s_fw.image_head, 0, sizeof(s_fw.image_head));
    memset(&s_fw.hash, 0, sizeof(s_fw.hash));
    memset(&s_fw.image_hash, 0, sizeof(s_fw.image_hash));
}

static void fail_update(const char *code, const char *fmt, ...)
{
    char msg[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt ? fmt : "Update failed", ap);
    va_end(ap);

    int notify_idx = s_fw.client_idx;
    bool can_notify = notify_idx >= 0 && notify_idx < TRANSPORT_MAX_CLIENTS &&
                      g_app.transport.clients[notify_idx].state == CLIENT_CONNECTED;
    if (notify_idx >= 0)
        transport_set_fast_link(&g_app.transport, notify_idx, false);
    hal_ota_abort();
    release_ring();
    s_fw.state = FW_ST_ERROR;
    next_seq(&s_result_seq);
    s_fw.reboot_at_ms = 0;
    snprintf(s_fw.error_code, sizeof(s_fw.error_code), "%s", code ? code : "failed");
    snprintf(s_fw.error_message, sizeof(s_fw.error_message), "%s", msg);
    s_fw.last_activity_ms = hal_get_ms();
    scr_update_show_error(msg);
    if (can_notify) {
        char env[128];
        snprintf(env, sizeof(env), "OSM:FW_ERROR:%s",
                 s_fw.error_code[0] ? s_fw.error_code : "failed");
        app_send_to_client(notify_idx, env);
    }
    app_log("Update", msg);
}

static bool validate_header(const uint8_t raw[FW_UPDATE_HEADER_SIZE],
                            char *err_code, size_t err_code_len,
                            char *err_msg, size_t err_msg_len)
{
#define HDR_FAIL(code, msg) do { \
    if (err_code) snprintf(err_code, err_code_len, "%s", code); \
    if (err_msg) snprintf(err_msg, err_msg_len, "%s", msg); \
    return false; \
} while (0)
    static const uint8_t magic[8] = {
        'O', 'S', 'M', 'F', 'W', '1', 0, 0
    };
    if (memcmp(raw + FW_HDR_OFF_MAGIC, magic, 8) != 0)
        HDR_FAIL("format", "Update file is not an OSM firmware package.");
    if (rd_u32(raw + FW_HDR_OFF_VERSION) != FW_HDR_VERSION)
        HDR_FAIL("format", "Unsupported update package version.");
    if (rd_u32(raw + FW_HDR_OFF_FLAGS) != 0)
        HDR_FAIL("format", "Unsupported update package flags.");
    for (size_t i = 0; i < 8; i++) {
        if (raw[FW_HDR_OFF_RESERVED + i] != 0)
            HDR_FAIL("format", "Invalid update package header.");
    }
    char board[33], version[33], build[33];
    if (!field_string(raw + FW_HDR_OFF_BOARD, 32, board, sizeof(board)) ||
        !field_string(raw + FW_HDR_OFF_VERSION_STR, 32, version, sizeof(version)) ||
        !field_string(raw + FW_HDR_OFF_BUILD_STR, 32, build, sizeof(build)))
        HDR_FAIL("format", "Invalid update package metadata.");
    if (strcmp(board, hal_ota_board_id()) != 0)
        HDR_FAIL("board", "This update is for a different board.");
    uint32_t image_size = rd_u32(raw + FW_HDR_OFF_IMAGE_SIZE);
    if (image_size < FW_MIN_IMAGE_SIZE)
        HDR_FAIL("size", "Update image is too small.");
    if (!hal_ota_supported() || image_size > hal_ota_slot_size())
        HDR_FAIL("size", "Update image is too large for the OTA slot.");
    uint32_t sec = rd_u32(raw + FW_HDR_OFF_SECURE_VERSION);
    if (sec < OSM_APP_SECURE_VERSION)
        HDR_FAIL("security", "This update has a lower security version.");
    memcpy(s_fw.version, version, sizeof(version));
    memcpy(s_fw.build, build, sizeof(build));
    memcpy(s_fw.board, board, sizeof(board));
    s_fw.image_size = image_size;
    s_fw.secure_version = sec;
    return true;
#undef HDR_FAIL
}

static void handle_begin(int client_idx, const char *b64, size_t b64_len)
{
    if (s_fw.state != FW_ST_IDLE) {
        app_send_to_client(client_idx, "OSM:FW_DENIED:busy");
        return;
    }
    if (!hal_ota_supported()) {
        app_send_to_client(client_idx, "OSM:FW_DENIED:unsupported");
        return;
    }
    if (scr_hosts_pair_prompt_visible() || fido_user_presence_pending() ||
        scr_fido_prompt_visible() ||
        app_peer_prompt_state() == PEER_PROMPT_RESULT) {
        app_send_to_client(client_idx, "OSM:FW_DENIED:busy");
        return;
    }
    uint8_t raw[FW_UPDATE_HEADER_SIZE];
    size_t raw_len = 0;
    if (!b64 || !crypto_b64url_decode_n(b64, b64_len, raw, sizeof(raw),
                                        &raw_len) ||
        raw_len != sizeof(raw)) {
        app_send_to_client(client_idx, "OSM:FW_DENIED:format");
        return;
    }
    clear_session();
    char err_code[24] = "", err_msg[96] = "";
    memcpy(s_fw.header, raw, sizeof(raw));
    if (!validate_header(raw, err_code, sizeof(err_code), err_msg, sizeof(err_msg))) {
        clear_session();
        char env[64];
        snprintf(env, sizeof(env), "OSM:FW_DENIED:%s",
                 err_code[0] ? err_code : "format");
        app_send_to_client(client_idx, env);
        return;
    }
    client_session_t *sess = &g_app.client_sessions[client_idx];
    s_fw.client_idx = client_idx;
    snprintf(s_fw.client_host_id, sizeof(s_fw.client_host_id), "%s", sess->host_id);
    snprintf(s_fw.host_name, sizeof(s_fw.host_name), "%s",
             sess->host_name[0] ? sess->host_name : sess->host_id);
    s_fw.state = FW_ST_PROMPT;
    s_fw.last_activity_ms = hal_get_ms();
    next_seq(&s_prompt_seq);
    char size_text[24];
    fmt_size(s_fw.image_size, size_text, sizeof(size_text));
    scr_update_show_prompt(s_fw.host_name, s_fw.version, s_fw.build,
                           size_text, s_fw.board);
    send_client("OSM:FW_STATUS:prompt");
    app_log("Update", "Firmware update approval requested");
}

static bool verify_signature(const uint8_t digest[64],
                             char *matched_label, size_t label_len)
{
    uint8_t signed_msg[128];
    /* TweetNaCl crypto_sign_open writes the full signed input (signature ||
     * message = 128 bytes) into out before stripping the 64-byte signature. */
    uint8_t out[128];
    for (size_t i = 0; i < OSM_FW_UPDATE_KEY_COUNT; i++) {
        memcpy(signed_msg, s_fw.header + FW_HDR_OFF_SIG, 64);
        memcpy(signed_msg + 64, digest, 64);
        unsigned long long out_len = 0;
        if (crypto_sign_open(out, &out_len, signed_msg, sizeof(signed_msg),
                             OSM_FW_UPDATE_KEYS[i].key) == 0 &&
            out_len == 64 && memcmp(out, digest, 64) == 0) {
            if (matched_label && label_len)
                snprintf(matched_label, label_len, "%s",
                         OSM_FW_UPDATE_KEYS[i].label);
            return true;
        }
    }
    return false;
}

static void handle_receiving_complete(void)
{
    release_ring();
    s_fw.state = FW_ST_VERIFYING;
    s_fw.last_activity_ms = hal_get_ms();
    scr_update_show_progress("Verifying update...",
                             "Checking image hash and signature", 100);
    send_client("OSM:FW_STATUS:verifying");

    uint8_t image_digest[64];
    crypto_sha512_final(&s_fw.image_hash, image_digest);
    if (memcmp(image_digest, s_fw.header + FW_HDR_OFF_IMAGE_HASH, 64) != 0) {
        fail_update("hash_mismatch",
                    "Update verification failed: image hash mismatch.");
        return;
    }
    if (s_fw.image_head_len < FW_IMAGE_HEAD_SIZE) {
        fail_update("bad_image", "The update image is incomplete.");
        return;
    }
    uint8_t digest[64];
    crypto_sha512_final(&s_fw.hash, digest);
    char key_label[16] = "";
    if (!verify_signature(digest, key_label, sizeof(key_label))) {
        fail_update("bad_signature",
                    "Update verification failed: invalid signature.");
        return;
    }
    char logbuf[64];
    snprintf(logbuf, sizeof(logbuf), "Verified with update key %s",
             key_label[0] ? key_label : "?");
    app_log("Update", logbuf);

    /* Basic ESP application image + descriptor consistency checks. The
     * platform OTA layer performs full ESP image validation before commit. */
    const uint8_t *img = s_fw.image_head;
    if (img[0] != 0xE9) {
        fail_update("bad_image", "The update image is not a firmware image.");
        return;
    }
    const uint8_t *desc = img + 32;
    uint32_t desc_magic = rd_u32(desc);
    if (desc_magic != 0xABCD5432u) {
        fail_update("bad_image", "The update image has no application descriptor.");
        return;
    }
    char desc_ver[33] = "";
    const uint8_t *ver_field = desc + 16;
    const uint8_t *nul = memchr(ver_field, 0, 32);
    size_t vlen = nul ? (size_t)(nul - ver_field) : 32;
    if (vlen >= sizeof(desc_ver)) vlen = sizeof(desc_ver) - 1;
    memcpy(desc_ver, ver_field, vlen);
    desc_ver[vlen] = '\0';
    char project[33] = "";
    const uint8_t *proj_field = desc + 48;
    nul = memchr(proj_field, 0, 32);
    size_t plen = nul ? (size_t)(nul - proj_field) : 32;
    if (plen >= sizeof(project)) plen = sizeof(project) - 1;
    memcpy(project, proj_field, plen);
    project[plen] = '\0';
    uint32_t desc_sec = rd_u32(desc + 4);
#ifdef OSM_FW_USE_PROD_KEY
    /* Production bootloader anti-rollback requires the exact descriptor
     * security version; development builds have no anti-rollback eFuse and
     * emit descriptor secure_version 0. */
    if (desc_sec != s_fw.secure_version) {
        fail_update("bad_image",
                    "The update security version does not match the image.");
        return;
    }
#else
    if (desc_sec != 0 && desc_sec != s_fw.secure_version) {
        fail_update("bad_image",
                    "The update security version does not match the image.");
        return;
    }
#endif
    if (strcmp(desc_ver, s_fw.version) != 0 ||
        strcmp(project, "osm_firmware") != 0) {
        fail_update("bad_image",
                    "The update version does not match the image.");
        return;
    }

    s_fw.state = FW_ST_INSTALLING;
    s_fw.last_activity_ms = hal_get_ms();
    scr_update_show_progress("Installing update...",
                             "Validating image and selecting new slot.\nDo not power off.",
                             100);
    send_client("OSM:FW_STATUS:installing:100");
    app_note_activity();

    char err[96] = "";
    if (!hal_ota_finish(err, sizeof(err))) {
        fail_update("ota_failed", "Could not validate update image: %s",
                    err[0] ? err : "flash validation failed");
        return;
    }
    if (!hal_ota_commit(err, sizeof(err))) {
        fail_update("ota_failed", "Could not select update slot: %s",
                    err[0] ? err : "flash commit failed");
        return;
    }

    s_fw.state = FW_ST_INSTALLED;
    next_seq(&s_result_seq);
    s_fw.reboot_at_ms = hal_get_ms() + FW_REBOOT_DELAY_MS;
    s_fw.last_activity_ms = hal_get_ms();
    char inst_detail[128];
    snprintf(inst_detail, sizeof(inst_detail), "v%s · build %s\nRestarting...",
             s_fw.version, s_fw.build);
    scr_update_show_installed(inst_detail);
    char env[128];
    snprintf(env, sizeof(env), "OSM:FW_INSTALLED:%s:%s",
             s_fw.version, s_fw.build);
    send_client("%s", env);
    app_log("Update", "Firmware installed; restarting into new slot");
}

static void update_progress_ui(uint32_t now, bool force)
{
    uint32_t pct = (uint32_t)(((uint64_t)s_fw.received * 100u) /
                              s_fw.image_size);
    if (pct > 100) pct = 100;
    if (!force && (int)pct == s_fw.last_ui_pct &&
        (uint32_t)(now - s_fw.last_ui_ms) < 100u)
        return;
    s_fw.last_ui_pct = (int)pct;
    s_fw.last_ui_ms = now;
    char done_s[24], total_s[24], detail[96];
    fmt_size(s_fw.received, done_s, sizeof(done_s));
    fmt_size(s_fw.image_size, total_s, sizeof(total_s));
    snprintf(detail, sizeof(detail),
             "%s of %s\nDo not power off.", done_s, total_s);
    scr_update_set_progress("Receiving update...", detail, (int)pct);
}

static bool check_battery(uint32_t now)
{
    if ((uint32_t)(now - s_fw.last_battery_ms) < FW_BATTERY_CHECK_MS)
        return true;
    s_fw.last_battery_ms = now;
    app_battery_refresh();
    if (!app_battery_is_low()) return true;
    fail_update("low_battery",
                "Battery too low (%u%%). Connect power and retry.",
                (unsigned)g_app.battery_pct);
    return false;
}

static void pump_received(uint32_t now)
{
    if (s_fw.state != FW_ST_RECEIVING || !s_fw.ring || s_fw.window == 0)
        return;
    uint32_t budget = FW_PUMP_BYTES_PER_TICK;
    while (budget > 0 && s_fw.rx_next != s_fw.received) {
        uint32_t pending = s_fw.rx_next - s_fw.received;
        size_t pos = s_fw.received & (s_fw.window - 1u);
        size_t contiguous = s_fw.window - pos;
        size_t take = pending;
        if (take > contiguous) take = contiguous;
        if (take > budget) take = budget;
        if (take > FW_WRITE_SLICE_BYTES) take = FW_WRITE_SLICE_BYTES;
        if (!check_battery(now)) return;
        const uint8_t *src = s_fw.ring + pos;
        char err[96] = "";
        if (!hal_ota_write(src, take, err, sizeof(err))) {
            fail_update("ota_failed", "Could not write update to flash: %s",
                        err[0] ? err : "flash write failed");
            return;
        }
        if (s_fw.image_head_len < FW_IMAGE_HEAD_SIZE) {
            size_t room = FW_IMAGE_HEAD_SIZE - s_fw.image_head_len;
            size_t copy = take < room ? take : room;
            memcpy(s_fw.image_head + s_fw.image_head_len, src, copy);
            s_fw.image_head_len += (uint32_t)copy;
        }
        crypto_sha512_update(&s_fw.hash, src, take);
        crypto_sha512_update(&s_fw.image_hash, src, take);
        s_fw.received += (uint32_t)take;
        budget -= (uint32_t)take;
        app_note_activity();
        now = hal_get_ms();
        /* Draining a queued window is still receive activity: do not let the
         * receive-inactivity timeout fire while durable writes are keeping
         * up with already-received bytes. */
        s_fw.last_activity_ms = now;
        update_progress_ui(now, s_fw.received == s_fw.image_size);
    }

    if (s_fw.state != FW_ST_RECEIVING) return;
    now = hal_get_ms();
    bool due = s_fw.received != s_fw.ack_sent &&
               (s_fw.received - s_fw.ack_sent >= FW_ACK_STEP_BYTES ||
                (uint32_t)(now - s_fw.last_ack_ms) >= FW_ACK_INTERVAL_MS ||
                s_fw.received == s_fw.image_size);
    if (due && send_client("OSM:FW_ACK:%u", (unsigned)s_fw.received)) {
        s_fw.ack_sent = s_fw.received;
        s_fw.last_ack_ms = now;
    }
    if (s_fw.received == s_fw.image_size &&
        s_fw.rx_next == s_fw.image_size && s_fw.ack_sent == s_fw.received)
        handle_receiving_complete();
}

void fw_update_handle_stream(int client_idx, const uint8_t *data, size_t len)
{
    if (!data || len == 0) return;
    if (s_fw.state != FW_ST_RECEIVING) {
        if (session_valid(client_idx))
            app_send_to_client(client_idx, "OSM:FW_ERROR:not_receiving");
        return;
    }
    if (client_idx != s_fw.client_idx || !session_valid(s_fw.client_idx))
        return;
    if (g_app.locked) {
        fail_update("locked", "Unlock the device before updating.");
        return;
    }
    if (len <= FW_FRAME_HEADER_SIZE || len > s_fw.max_frame) {
        fail_update("bad_frame", "Firmware data frame rejected.");
        return;
    }
    uint32_t off = rd_u32(data);
    uint32_t dlen = (uint32_t)(len - FW_FRAME_HEADER_SIZE);
    uint32_t queued = s_fw.rx_next - s_fw.received;
    if (off != s_fw.rx_next || off > s_fw.image_size ||
        dlen > s_fw.image_size - off ||
        queued + dlen > s_fw.window) {
        fail_update("bad_frame", "Firmware data frame rejected.");
        return;
    }
    if (!s_fw.ring || (s_fw.window & (s_fw.window - 1u)) != 0) {
        fail_update("ota_failed", "Firmware receive buffer unavailable.");
        return;
    }
    size_t pos = s_fw.rx_next & (s_fw.window - 1u);
    size_t first = s_fw.window - pos;
    if (first > dlen) first = dlen;
    memcpy(s_fw.ring + pos, data + FW_FRAME_HEADER_SIZE, first);
    if (dlen > first)
        memcpy(s_fw.ring, data + FW_FRAME_HEADER_SIZE + first, dlen - first);
    s_fw.rx_next += dlen;
    uint32_t now = hal_get_ms();
    s_fw.last_activity_ms = now;
    app_note_activity();
}

static bool fw_prefix(const char *msg, size_t len, const char *prefix,
                      size_t *out_plen)
{
    size_t plen = strlen(prefix);
    if (out_plen) *out_plen = plen;
    return len >= plen && memcmp(msg, prefix, plen) == 0;
}

void fw_update_handle_message(int client_idx, const uint8_t *data, size_t len)
{
    if (!data || len == 0 || len > TRANSPORT_MAX_MSG_SIZE) return;
    while (len > 0 && (data[len - 1] == '\n' || data[len - 1] == '\r' ||
                       data[len - 1] == ' ')) {
        len--;
    }
    const char *msg = (const char *)data;
    size_t plen = 0;
    if (fw_prefix(msg, len, MSG_PREFIX_FW_BEGIN, &plen)) {
        if (!session_valid(client_idx)) return;
        handle_begin(client_idx, msg + plen, len - plen);
    } else if (fw_prefix(msg, len, MSG_PREFIX_FW_ABORT, &plen) &&
               len == plen) {
        if ((s_fw.state == FW_ST_PROMPT ||
             s_fw.state == FW_ST_PREPARING) &&
            client_idx == s_fw.client_idx) {
            send_client("OSM:FW_DENIED:cancelled");
            clear_session();
            scr_update_hide();
        } else if (s_fw.state == FW_ST_RECEIVING &&
                   client_idx == s_fw.client_idx) {
            fail_update("aborted", "Update cancelled by the companion app.");
        }
    } else if (session_valid(client_idx)) {
        app_send_to_client(client_idx, "OSM:FW_ERROR:unknown");
    }
}

uint32_t fw_update_prompt_seq(void)
{
    return s_prompt_seq;
}

uint32_t fw_update_result_seq(void)
{
    return s_result_seq;
}

bool fw_update_user_approve_seq(uint32_t seq)
{
    if (seq == 0 || seq != s_prompt_seq) return false;
    if (s_fw.state != FW_ST_PROMPT) return false;
    fw_update_user_approve();
    return true;
}

bool fw_update_user_deny_seq(uint32_t seq)
{
    if (seq == 0 || seq != s_prompt_seq) return false;
    if (s_fw.state != FW_ST_PROMPT) return false;
    fw_update_user_deny();
    return true;
}

bool fw_update_user_dismiss_seq(uint32_t seq)
{
    if (seq == 0 || seq != s_result_seq) return false;
    if (s_fw.state != FW_ST_ERROR && s_fw.state != FW_ST_INSTALLED)
        return false;
    fw_update_user_dismiss();
    return true;
}

void fw_update_user_approve(void)
{
    if (s_fw.state != FW_ST_PROMPT) return;
    if (g_app.locked) {
        fail_update("locked", "Unlock the device before updating.");
        return;
    }
    app_battery_refresh();
    if (app_battery_is_low()) {
        fail_update("low_battery",
                    "Battery too low (%u%%). Connect power before updating.",
                    (unsigned)g_app.battery_pct);
        return;
    }
    if (!session_valid(s_fw.client_idx)) {
        fail_update("disconnected", "Update cancelled: connection lost.");
        return;
    }
    /* Return to the LVGL loop after showing the preparing state so the screen
     * can render it and the touch/debug response is not blocked by the
     * image-sized inactive-slot erase performed on the next app tick. */
    s_fw.state = FW_ST_PREPARING;
    s_fw.last_activity_ms = hal_get_ms();
    scr_update_show_progress("Preparing update...",
                             "Preparing the inactive firmware slot.\nDo not power off.",
                             0);
    send_client("OSM:FW_STATUS:preparing");
    app_note_activity();
}

static void start_prepared_transfer(uint32_t now)
{
    if (s_fw.state != FW_ST_PREPARING) return;
    if (!session_valid(s_fw.client_idx)) {
        fail_update("disconnected", "Update cancelled: connection lost.");
        return;
    }
    char err[96] = "";
    if (!hal_ota_begin(s_fw.image_size, err, sizeof(err))) {
        fail_update("ota_failed", "Could not prepare update: %s",
                    err[0] ? err : "flash unavailable");
        return;
    }
    transport_client_t *tc = &g_app.transport.clients[s_fw.client_idx];
    uint32_t max_frame = (uint32_t)tc->stream_max_frame;
    uint32_t window = (uint32_t)tc->stream_window;
    if (max_frame < 64u) max_frame = 200u;
    if (max_frame > TRANSPORT_MAX_MSG_SIZE) max_frame = TRANSPORT_MAX_MSG_SIZE;
    if (window == 0u) window = 4096u;
    if (window > FW_RX_WINDOW_MAX) window = FW_RX_WINDOW_MAX;
    window = floor_pow2_u32(window);
    if (window < 2048u) window = 4096u;
    /* max_frame includes the 4-byte stream header; leave room for at least
     * one complete frame in the ring. */
    if (max_frame > window) max_frame = window;
    uint8_t *ring = malloc(window);
    if (!ring) {
        fail_update("ota_failed", "Could not allocate update buffer.");
        return;
    }
    s_fw.ring = ring;
    s_fw.window = window;
    s_fw.max_frame = max_frame;
    transport_set_fast_link(&g_app.transport, s_fw.client_idx, true);
    crypto_sha512_init(&s_fw.hash);
    crypto_sha512_update(&s_fw.hash, s_fw.header, FW_UPDATE_PREFIX_SIZE);
    crypto_sha512_init(&s_fw.image_hash);
    s_fw.image_head_len = 0;
    s_fw.received = 0;
    s_fw.rx_next = 0;
    s_fw.ack_sent = 0;
    s_fw.last_ack_ms = hal_get_ms();
    s_fw.state = FW_ST_RECEIVING;
    s_fw.last_activity_ms = s_fw.last_ack_ms;
    s_fw.last_battery_ms = s_fw.last_activity_ms;
    s_fw.transfer_deadline_ms =
        s_fw.last_activity_ms + s_fw.transfer_timeout_ms;
    s_fw.last_ui_ms = 0;
    s_fw.last_ui_pct = -1;
    char total_s[24], detail[96];
    fmt_size(s_fw.image_size, total_s, sizeof(total_s));
    snprintf(detail, sizeof(detail), "0 %s of %s\nDo not power off.",
             s_fw.image_size >= 1024u ? "KB" : "B", total_s);
    scr_update_show_progress("Receiving update...", detail, 0);
    char env[96];
    snprintf(env, sizeof(env), "OSM:FW_READY:%u:%u:%u:%u",
             (unsigned)FW_STREAM_PROTO, (unsigned)max_frame,
             (unsigned)window, (unsigned)s_fw.image_size);
    if (!app_send_to_client(s_fw.client_idx, env)) {
        fail_update("disconnected", "Update cancelled: connection lost.");
        return;
    }
    app_log("Update", "Update approved; receiving image into inactive slot");
    (void)now;
}

void fw_update_user_deny(void)
{
    if (s_fw.state != FW_ST_PROMPT) return;
    send_client("OSM:FW_DENIED:user");
    clear_session();
    scr_update_hide();
    app_log("Update", "Firmware update denied by user");
}

void fw_update_user_dismiss(void)
{
    if (s_fw.state == FW_ST_INSTALLED) {
        /* The new slot is already committed; dismissing the result modal
         * must not cancel the scheduled restart. Finish it now. */
        scr_update_hide();
        if (!hal_ota_reboot()) {
            s_fw.reboot_at_ms = 0;
            clear_session();
        }
        return;
    }
    if (s_fw.state == FW_ST_ERROR) {
        clear_session();
        scr_update_hide();
    }
}

void fw_update_on_disconnect(int client_idx)
{
    if (client_idx != s_fw.client_idx) return;
    if (s_fw.state == FW_ST_PROMPT || s_fw.state == FW_ST_PREPARING ||
        s_fw.state == FW_ST_RECEIVING) {
        /* Show error so the user knows why the prompt/progress disappeared. */
        fail_update("disconnected", "Update cancelled: connection lost.");
    }
}

void fw_update_on_host_removed(const char *host_id)
{
    if (!host_id || !host_id[0] || s_fw.state == FW_ST_IDLE) return;
    if (strcmp(s_fw.client_host_id, host_id) != 0) return;
    if (s_fw.state == FW_ST_INSTALLED) {
        /* The new slot is committed; dismissing its result must not cancel a
         * scheduled restart into the verified image. */
        scr_update_hide();
        if (s_fw.reboot_at_ms != 0) return;
        clear_session();
        return;
    }
    if (s_fw.state == FW_ST_PROMPT || s_fw.state == FW_ST_PREPARING ||
        s_fw.state == FW_ST_RECEIVING) {
        /* Preserve the disconnect notification to a still-connected peer,
         * then clear the result so a blocking error modal cannot keep the
         * screen awake or reject new pairings after the host is gone. */
        fail_update("disconnected", "Update cancelled: connection lost.");
    }
    clear_session();
    scr_update_hide();
}

void fw_update_on_lock(void)
{
    if (s_fw.state == FW_ST_IDLE) return;
    if (s_fw.state == FW_ST_INSTALLED) {
        scr_update_hide();
        if (s_fw.reboot_at_ms != 0) {
            /* The new slot is committed and a reboot is scheduled; let the
             * timer restart into the verified image. */
            return;
        }
        /* Reboot already failed (e.g. simulator) and the result was hidden by
         * locking; clear the session so it cannot wedge screen/erase/update. */
        clear_session();
        return;
    }
    if (s_fw.state == FW_ST_PROMPT || s_fw.state == FW_ST_PREPARING ||
        s_fw.state == FW_ST_RECEIVING) {
        bool client_ok = session_valid(s_fw.client_idx);
        int cidx = s_fw.client_idx;
        clear_session();
        scr_update_hide();
        if (client_ok && cidx >= 0)
            app_send_to_client(cidx, "OSM:FW_ERROR:locked");
    } else {
        clear_session();
        scr_update_hide();
    }
}

void fw_update_tick(uint32_t now)
{
    if (s_fw.state == FW_ST_PREPARING) {
        /* Let the Preparing screen render before the blocking block-erase. */
        if ((int32_t)(now - s_fw.last_activity_ms) <
            (int32_t)FW_PREPARE_DEFER_MS)
            return;
        start_prepared_transfer(now);
        return;
    }
    if (s_fw.state == FW_ST_PROMPT) {
        if (!session_valid(s_fw.client_idx)) {
            fail_update("disconnected", "Update cancelled: connection lost.");
            return;
        }
        if ((uint32_t)(now - s_fw.last_activity_ms) >= s_fw.prompt_timeout_ms)
            fail_update("timeout", "Update request timed out.");
    } else if (s_fw.state == FW_ST_RECEIVING) {
        if (!session_valid(s_fw.client_idx)) {
            fail_update("disconnected", "Update cancelled: connection lost.");
            return;
        }
        if (s_fw.transfer_deadline_ms != 0 &&
            (int32_t)(now - s_fw.transfer_deadline_ms) >= 0) {
            fail_update("timeout", "Update timed out (transfer limit).");
            return;
        }
        pump_received(now);
        if (s_fw.state != FW_ST_RECEIVING) return;
        now = hal_get_ms();
        if ((uint32_t)(now - s_fw.last_activity_ms) >= s_fw.recv_timeout_ms)
            fail_update("timeout", "Update timed out waiting for data.");
    } else if (s_fw.state == FW_ST_INSTALLED && s_fw.reboot_at_ms != 0 &&
               (int32_t)(now - s_fw.reboot_at_ms) >= 0) {
        s_fw.reboot_at_ms = 0;
        if (!hal_ota_reboot()) {
            if (g_app.locked || !scr_update_is_active()) {
                clear_session();
                scr_update_hide();
            } else {
                char detail[128];
                snprintf(detail, sizeof(detail),
                         "v%s · build %s\nRestart the device to finish.",
                         s_fw.version, s_fw.build);
                scr_update_set_installed_detail(detail);
            }
        }
    }
}

bool fw_update_keeps_screen_awake(void)
{
    return s_fw.state != FW_ST_IDLE;
}

bool fw_update_is_active(void)
{
    /* Blocks pairing only while an update is actually being requested,
     * transferred, verified or installed. ERROR/INSTALLED keep the result
     * modal on screen (and block a new FW_BEGIN) without blocking pairing. */
    return s_fw.state == FW_ST_PROMPT || s_fw.state == FW_ST_PREPARING ||
           s_fw.state == FW_ST_RECEIVING ||
           s_fw.state == FW_ST_VERIFYING || s_fw.state == FW_ST_INSTALLING;
}

const char *fw_update_key_type(void)
{
#if defined(OSM_FW_UPDATE_KEYS_CUSTOM)
    return OSM_FW_UPDATE_KEYS_LABEL;
#elif defined(OSM_FW_USE_PROD_KEY)
    return "prod";
#else
    return "dev";
#endif
}

bool fw_update_debug_state(char *out, size_t out_len)
{
    if (!out || out_len == 0) return false;
    uint32_t queued = s_fw.rx_next >= s_fw.received
        ? s_fw.rx_next - s_fw.received : 0u;
    int n = snprintf(out, out_len,
                     "state=%d,received=%u,queued=%u,size=%u,window=%u,"
                     "max_frame=%u,version=%s,build=%s,error=%s",
                     (int)s_fw.state, (unsigned)s_fw.received,
                     (unsigned)queued, (unsigned)s_fw.image_size,
                     (unsigned)s_fw.window, (unsigned)s_fw.max_frame,
                     s_fw.version, s_fw.build, s_fw.error_code);
    return n > 0 && (size_t)n < out_len;
}

void fw_update_init(void)
{
    clear_session();
    s_fw.prompt_timeout_ms = FW_PROMPT_TIMEOUT_MS;
    s_fw.recv_timeout_ms = FW_RECEIVE_TIMEOUT_MS;
    s_fw.transfer_timeout_ms = FW_TRANSFER_TIMEOUT_MS;
#ifndef OSM_MCU_BUILD
    s_fw.prompt_timeout_ms = env_timeout_ms("OSM_FW_PROMPT_TIMEOUT_MS",
                                            s_fw.prompt_timeout_ms);
    s_fw.recv_timeout_ms = env_timeout_ms("OSM_FW_RECV_TIMEOUT_MS",
                                          s_fw.recv_timeout_ms);
    s_fw.transfer_timeout_ms = env_timeout_ms("OSM_FW_TRANSFER_TIMEOUT_MS",
                                              s_fw.transfer_timeout_ms);
#endif
}
