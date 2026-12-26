/*
 * Headless ESP32-S3 QEMU firmware test suite.
 *
 * Runs on real ESP-IDF with the production LittleFS partition backend, NVS
 * root key fallback, shared app/UI/crypto/lock code and an in-memory transport
 * harness. Phase 1 tests setup/crypto/pairing/messaging and reboots via
 * esp_restart(); phase 2 verifies lock-at-boot, locked inbox, PIN unlock,
 * persistence across reboot and encrypted-at-rest storage, then runs the
 * app factory erase and reboots; phase 3 verifies fresh Setup, wiped storage
 * and regenerated dev root after that real erase/reboot cycle.
 *
 * Keep large test buffers static: the ESP-IDF main task stack is only 8 KB.
 */
#include "qemu_test.h"

#include "app.h"
#include "crypto.h"
#include "data/contacts.h"
#include "data/identity.h"
#include "data/locked_inbox.h"
#include "data/messages.h"
#include "hal/hal_diag.h"
#include "hal/hal_rng.h"
#include "hal/hal_ota.h"
#include "hal/hal_storage.h"
#include "hal/hal_time.h"
#include "security/lock.h"
#include "security/proto_crypto.h"
#include "security/secure_storage.h"
#include "screens/ui_common.h"
#include "transport_qemu.h"
#include "version.h"

#include "esp_attr.h"
#include "esp_image_format.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_system.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "sdkconfig.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int s_pass;
static int s_fail;

/* Large test scratch buffers live in BSS, not on the 8 KB main task stack. */
static char s_env[512];
static char s_tx[TRANSPORT_MAX_MSG_SIZE + 1];
static char s_name_b64[64];
static char s_token[HOST_TOKEN_LEN];
static char s_host_id[HOST_ID_LEN];
static char s_recipient_b64[96];
static char s_peer_b64[MAX_KEY_LEN];
static char s_ct[MAX_CIPHER_LEN];
static char s_tampered[MAX_CIPHER_LEN];
static char s_pt[MAX_TEXT_LEN];
static char s_locked_ct[MAX_CIPHER_LEN];
static char s_locked_env[MAX_LOCKED_ENVELOPE_LEN];
static uint8_t s_ota_buf[4096];

static const char *const TEST_HOST_ID =
    "11111111-2222-3333-4444-555555555555";

/* Retained across the software reset at the end of phase 2 so the firmware
 * verifies that the in-app factory erase really boots into fresh Setup. */
#define QEMU_RTC_MAGIC 0x4f534d33u
RTC_NOINIT_ATTR static uint32_t s_rtc_magic;
RTC_NOINIT_ATTR static uint32_t s_rtc_phase;
RTC_NOINIT_ATTR static uint32_t s_rtc_pass_total;
RTC_NOINIT_ATTR static uint32_t s_rtc_fail_total;
RTC_NOINIT_ATTR static char s_rtc_device_id[32];

static void qemu_pass(const char *msg)
{
    s_pass++;
    s_rtc_pass_total++;
    printf("OSM_QEMU_TEST:PASS:%s\n", msg);
    fflush(stdout);
}

static void qemu_fail(const char *msg)
{
    s_fail++;
    s_rtc_fail_total++;
    printf("OSM_QEMU_TEST:FAIL:%s\n", msg);
    fflush(stdout);
}

static bool qemu_check(bool cond, const char *msg)
{
    if (cond) qemu_pass(msg);
    else qemu_fail(msg);
    return cond;
}

static void qemu_persist(bool ok, const char *msg)
{
    if (!ok) qemu_fail(msg);
}

static bool b64url_text(const char *text, char *out, size_t out_len)
{
    if (!text || !out || out_len < 2) return false;
    size_t n = crypto_b64url_encode((const uint8_t *)text, strlen(text),
                                    out, out_len);
    if (n == 0 || n >= out_len) return false;
    out[n] = '\0';
    return true;
}

/* Drive protocol-v2 host authentication: AUTH_REQ -> challenge -> HMAC
 * response. Returns true after injecting the response (the resulting
 * HELLO_OK2/error envelope remains queued for the caller to check). */
static bool qemu_auth_request(int client_idx, const char *host_id,
                              const char *host_name, const char *token)
{
    char name_b64[64];
    if (!b64url_text(host_name, name_b64, sizeof(name_b64))) return false;
    snprintf(s_env, sizeof(s_env), "OSM:AUTH_REQ:%s:%s",
             host_id, name_b64);
    qemu_transport_test_inject(&g_app.transport, client_idx, s_env);
    if (!qemu_transport_test_pop_tx(&g_app.transport, client_idx,
                                    s_tx, sizeof(s_tx)) ||
        strncmp(s_tx, "OSM:AUTH_CHALLENGE:", strlen("OSM:AUTH_CHALLENGE:")) != 0)
        return false;
    const char *p = s_tx + strlen("OSM:AUTH_CHALLENGE:");
    const char *c1 = strchr(p, ':');
    if (!c1) return false;
    const char *c2 = strchr(c1 + 1, ':');
    if (!c2 || strchr(c2 + 1, ':')) return false;
    static char device_id[DEVICE_ID_LEN];
    static char got_host[HOST_ID_LEN];
    static char nonce[32];
    size_t dl = (size_t)(c1 - p);
    size_t hl = (size_t)(c2 - (c1 + 1));
    size_t nl = strlen(c2 + 1);
    if (dl == 0 || dl >= sizeof(device_id) || hl == 0 ||
        hl >= sizeof(got_host) || nl == 0 || nl >= sizeof(nonce))
        return false;
    memcpy(device_id, p, dl); device_id[dl] = '\0';
    memcpy(got_host, c1 + 1, hl); got_host[hl] = '\0';
    memcpy(nonce, c2 + 1, nl + 1);
    if (strcmp(got_host, host_id) != 0) return false;

    uint8_t key[16];
    if (!proto_hex_decode_exact(token, key, sizeof(key))) return false;
    static char mac_msg[192];
    int mlen = snprintf(mac_msg, sizeof(mac_msg), "OSM:AUTH-V1:%s:%s:%s",
                        host_id, device_id, nonce);
    uint8_t mac[32];
    bool hmac_ok = mlen > 0 && (size_t)mlen < sizeof(mac_msg) &&
        proto_hmac_sha256(key, sizeof(key), (const uint8_t *)mac_msg,
                          (size_t)mlen, mac);
    crypto_wipe(key, sizeof(key));
    crypto_wipe(mac_msg, sizeof(mac_msg));
    if (!hmac_ok) return false;
    static char mac_b64[64];
    size_t mn = crypto_b64url_encode(mac, sizeof(mac), mac_b64,
                                     sizeof(mac_b64));
    crypto_wipe(mac, sizeof(mac));
    if (mn == 0 || mn >= sizeof(mac_b64)) return false;
    mac_b64[mn] = '\0';
    snprintf(s_env, sizeof(s_env), "OSM:AUTH_RESPONSE:%s:%s:%s",
             host_id, nonce, mac_b64);
    qemu_transport_test_inject(&g_app.transport, client_idx, s_env);
    return true;
}

static bool partition_all_ff(const char *label)
{
    static uint8_t scan[4096];
    const esp_partition_t *part = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, label);
    if (!part || !label || !label[0]) return false;
    for (size_t off = 0; off < part->size;) {
        size_t chunk = part->size - off;
        if (chunk > sizeof(scan)) chunk = sizeof(scan);
        if (esp_partition_read(part, off, scan, chunk) != ESP_OK) return false;
        for (size_t i = 0; i < chunk; i++) {
            if (scan[i] != 0xFF) return false;
        }
        off += chunk;
    }
    return true;
}

static bool storage_partition_contains(const char *needle)
{
    static uint8_t scan[4096];
    const esp_partition_t *part = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, "storage");
    if (!part || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    if (nlen > sizeof(scan)) return false;
    size_t step = sizeof(scan) - nlen + 1;
    for (size_t off = 0; off < part->size;) {
        size_t chunk = part->size - off;
        if (chunk > sizeof(scan)) chunk = sizeof(scan);
        if (esp_partition_read(part, off, scan, chunk) != ESP_OK)
            return true; /* fail closed in tests if raw read fails */
        for (size_t i = 0; i + nlen <= chunk; i++) {
            if (memcmp(scan + i, needle, nlen) == 0)
                return true;
        }
        if (chunk < sizeof(scan)) break;
        off += step;
    }
    return false;
}

static void print_result(void)
{
    printf("OSM_QEMU_TEST:RESULT:%s pass=%u fail=%u\n",
           s_rtc_fail_total == 0 ? "PASS" : "FAIL",
           (unsigned)s_rtc_pass_total, (unsigned)s_rtc_fail_total);
    fflush(stdout);
}

static bool qemu_ota_copy_running(const char *from_label,
                                  const char *to_label)
{
    const esp_partition_t *run = esp_ota_get_running_partition();
    char expect[64];
    snprintf(expect, sizeof(expect), "OTA source slot is %s", from_label);
    qemu_check(run && strcmp(run->label, from_label) == 0, expect);
    qemu_check(hal_ota_supported() && hal_ota_slot_size() >= 0x200000u,
               "inactive OTA slot available");

    esp_image_metadata_t meta;
    memset(&meta, 0, sizeof(meta));
    esp_partition_pos_t pos = {
        .offset = run ? run->address : 0,
        .size = run ? run->size : 0,
    };
    bool meta_ok = run && esp_image_get_metadata(&pos, &meta) == ESP_OK &&
                   meta.image_len > 0 && meta.image_len <= hal_ota_slot_size();
    qemu_check(meta_ok, "running app image metadata valid for OTA");

    char err[128] = "";
    bool ota_ok = meta_ok && hal_ota_begin(meta.image_len, err, sizeof(err));
    for (size_t off = 0; ota_ok && off < meta.image_len;) {
        size_t n = meta.image_len - off;
        if (n > sizeof(s_ota_buf)) n = sizeof(s_ota_buf);
        if (esp_partition_read(run, off, s_ota_buf, n) != ESP_OK ||
            !hal_ota_write(s_ota_buf, n, err, sizeof(err))) {
            ota_ok = false;
            break;
        }
        off += n;
    }
    if (ota_ok) ota_ok = hal_ota_finish(err, sizeof(err));
    qemu_check(ota_ok, "image streamed and validated in inactive OTA slot");

    const esp_partition_t *boot_before = esp_ota_get_boot_partition();
    qemu_check(boot_before && strcmp(boot_before->label, from_label) == 0,
               "boot slot unchanged before OTA commit");
    bool committed = ota_ok && hal_ota_commit(err, sizeof(err));
    qemu_check(committed, "hal_ota_commit selected inactive slot");
    const esp_partition_t *boot_after = esp_ota_get_boot_partition();
    snprintf(expect, sizeof(expect), "boot slot set to %s", to_label);
    qemu_check(boot_after && strcmp(boot_after->label, to_label) == 0, expect);
    return committed;
}

static bool phase1(void)
{
    printf("OSM_QEMU_TEST:PHASE1_BEGIN\n");
    fflush(stdout);
    /* Exercise LVGL timer/rendering with the headless display. */
    for (int i = 0; i < 4; i++) lv_timer_handler();

    qemu_check(!lock_has_pin(), "fresh boot has no PIN configured");
    qemu_check(g_app.current_screen == SCR_SETUP,
               "fresh boot lands on Setup screen");
    qemu_check(strlen(g_app.device_id) == 16 &&
               strncmp(g_app.device_id, "OSM-", 4) == 0,
               "device ID derived from ESP32-S3 identity");

    hal_diag_stats_t diag;
    memset(&diag, 0, sizeof(diag));
    hal_diag_get(&diag);
    qemu_check(diag.psram_total >= 4u * 1024u * 1024u,
               "ESP-IDF PSRAM allocator available (>=4MB)");
    qemu_check(diag.storage_total == 2u * 1024u * 1024u,
               "LittleFS mounted on 2MB flash storage partition");
    qemu_check(diag.task_count > 0, "task stack diagnostics available");

    uint8_t rnd1[32], rnd2[32];
    memset(rnd1, 0, sizeof(rnd1));
    memset(rnd2, 0, sizeof(rnd2));
    hal_random_bytes(rnd1, sizeof(rnd1));
    hal_random_bytes(rnd2, sizeof(rnd2));
    bool nonzero = false;
    for (size_t i = 0; i < sizeof(rnd1); i++)
        if (rnd1[i] || rnd2[i]) nonzero = true;
    qemu_check(nonzero && memcmp(rnd1, rnd2, sizeof(rnd1)) != 0,
               "hardware RNG returns distinct random bytes");

    crypto_identity_t self, peer;
    crypto_generate_keypair(&self);
    crypto_generate_keypair(&peer);
    qemu_check(self.valid && peer.valid, "X25519 keypairs generated");
    const char *secret = "QEMU_SECRET_MSG42";
    memset(s_ct, 0, sizeof(s_ct));
    bool encrypted = crypto_encrypt(secret, peer.pubkey, self.privkey,
                                    s_ct, sizeof(s_ct));
    qemu_check(encrypted && s_ct[0] && strstr(s_ct, secret) == NULL,
               "crypto_encrypt produces ciphertext");
    memset(s_pt, 0, sizeof(s_pt));
    qemu_check(encrypted &&
               crypto_decrypt(s_ct, self.pubkey, peer.privkey,
                              s_pt, sizeof(s_pt)) &&
               strcmp(s_pt, secret) == 0,
               "crypto_decrypt recovers plaintext");
    if (s_ct[0]) {
        snprintf(s_tampered, sizeof(s_tampered), "%s", s_ct);
        s_tampered[0] = (s_tampered[0] == 'A') ? 'B' : 'A';
        memset(s_pt, 0, sizeof(s_pt));
        qemu_check(!crypto_decrypt(s_tampered, self.pubkey, peer.privkey,
                                   s_pt, sizeof(s_pt)),
                   "crypto_decrypt rejects tampered ciphertext");
    }
    {
        static const uint8_t pbkdf2_expected[32] = {
            0xe1, 0xd9, 0xc1, 0x6a, 0xa6, 0x81, 0x70, 0x8a,
            0x45, 0xf5, 0xc7, 0xc4, 0xe2, 0x15, 0xce, 0xb6,
            0x6e, 0x01, 0x1a, 0x2e, 0x9f, 0x00, 0x40, 0x71,
            0x3f, 0x18, 0xae, 0xfd, 0xb8, 0x66, 0xd5, 0x3c,
        };
        uint8_t pbkdf2_out[32];
        const uint8_t pbkdf2_salt[4] = {'s', 'a', 'l', 't'};
        bool pbkdf2_ok = crypto_pbkdf2_sha512(
                            "password", pbkdf2_salt, sizeof(pbkdf2_salt),
                            2, pbkdf2_out) &&
                        memcmp(pbkdf2_out, pbkdf2_expected,
                               sizeof(pbkdf2_expected)) == 0;
        crypto_wipe(pbkdf2_out, sizeof(pbkdf2_out));
        qemu_check(pbkdf2_ok,
                   "PBKDF2-HMAC-SHA512 known-answer vector");
    }

    g_app.identity = self;
    /* Drive the same cooperative busy overlay path the Setup modal uses. */
    ui_busy_show_progress("Creating encrypted vault...");
    lock_set_progress_callback(ui_busy_progress, NULL);
    bool busy_visible = ui_busy_is_visible();
    bool pin_created = app_setup_device_pin("123456");
    lock_set_progress_callback(NULL, NULL);
    ui_busy_hide();
    qemu_check(busy_visible && pin_created && !ui_busy_is_visible(),
               "PIN vault created with busy progress overlay");
    qemu_check(lock_has_pin() && !g_app.locked && secure_storage_vault_ready(),
               "vault key active after PIN setup");
    qemu_check(secure_storage_exists(SEC_TIER_VAULT, "data_identity.json"),
               "identity persisted in encrypted vault tier");

    qemu_check(!contacts_add("   "), "whitespace contact name rejected");
    qemu_check(!contacts_add("bad\"name"), "unsafe contact name rejected");
    contact_t *c = contacts_add("QEMU_Peer_Name");
    qemu_check(c != NULL, "contact created");
    if (!c) {
        print_result();
        return false;
    }
    crypto_pubkey_to_b64(peer.pubkey, c->public_key, MAX_KEY_LEN);
    c->status = CONTACT_ESTABLISHED;
    qemu_persist(contacts_save(), "phase1 contact save");
    qemu_check(g_app.contact_count == 1 && c->public_key[0],
               "contact with peer key saved");

    bool enc1 = messages_make_ciphertext(c->id, "QEMU_MESSAGE_ONE",
                                         s_ct, sizeof(s_ct));
    qemu_check(enc1 && s_ct[0] &&
               strstr(s_ct, "QEMU_MESSAGE_ONE") == NULL,
               "message ciphertext contains no plaintext");
    message_t *m1 = messages_add(c->id, MSG_SENT, "QEMU_MESSAGE_ONE");
    qemu_check(m1 != NULL, "sent message stored");
    if (m1 && enc1) messages_set_ciphertext_hash(m1, s_ct);
    crypto_wipe(s_ct, sizeof(s_ct));
    uint32_t rev_before = g_app.message_revision;
    qemu_persist(messages_save(), "phase1 message save");
    qemu_check(g_app.message_revision == rev_before + 1,
               "message save increments authenticated revision");

    crypto_pubkey_to_b64(peer.pubkey, s_peer_b64, sizeof(s_peer_b64));
    qemu_check(app_pending_key_add(s_peer_b64), "pending peer key queued");
    qemu_persist(app_pending_keys_save(), "phase1 pending-key save");

    b64url_text("QEMU Browser", s_name_b64, sizeof(s_name_b64));
    static uint8_t host_pub[PROTO_P256_PUB_LEN];
    static uint8_t host_priv[PROTO_P256_PRIV_LEN];
    static char host_pub_b64[128];
    bool key_ok = proto_p256_keygen(host_pub, host_priv);
    crypto_wipe(host_priv, sizeof(host_priv));
    size_t pub_b64_len = key_ok ? crypto_b64url_encode(
        host_pub, sizeof(host_pub), host_pub_b64, sizeof(host_pub_b64)) : 0;
    if (pub_b64_len > 0 && pub_b64_len < sizeof(host_pub_b64))
        host_pub_b64[pub_b64_len] = '\0';
    else
        host_pub_b64[0] = '\0';
    snprintf(s_env, sizeof(s_env), "OSM:PAIR2:%s:%s:%s",
             TEST_HOST_ID, s_name_b64, host_pub_b64);
    qemu_transport_test_connect(&g_app.transport, 0);
    qemu_transport_test_inject(&g_app.transport, 0, s_env);
    qemu_check(app_pairing_has_prompt(),
               "pair request opens device approval prompt");
    app_pairing_approve();
    qemu_check(g_app.host_count == 1 &&
               g_app.client_sessions[0].state == CLIENT_SESS_AUTHED,
               "pairing approved and host session authenticated");
    bool got = qemu_transport_test_pop_tx(&g_app.transport, 0,
                                          s_tx, sizeof(s_tx));
    qemu_check(got && strncmp(s_tx, "OSM:PAIR_OK2:", 13) == 0,
               "PAIR_OK2 envelope transmitted to host");

    if (g_app.host_count > 0)
        snprintf(s_token, sizeof(s_token), "%s", g_app.hosts[0].token);
    else
        s_token[0] = '\0';
    qemu_transport_test_disconnect(&g_app.transport, 0);
    qemu_check(g_app.client_sessions[0].state == CLIENT_SESS_NONE,
               "disconnect clears client session");
    qemu_transport_test_connect(&g_app.transport, 0);
    bool auth_sent = qemu_auth_request(0, TEST_HOST_ID, "QEMU Browser",
                                       s_token);
    qemu_check(auth_sent &&
               g_app.client_sessions[0].state == CLIENT_SESS_AUTHED,
               "HELLO re-authenticates with persisted token");
    got = qemu_transport_test_pop_tx(&g_app.transport, 0, s_tx, sizeof(s_tx));
    qemu_check(got && strncmp(s_tx, "OSM:HELLO_OK2:", 14) == 0,
               "HELLO_OK transmitted");

    qemu_transport_test_inject(&g_app.transport, 0, "OSM:DIAG_REQ");
    got = qemu_transport_test_pop_tx(&g_app.transport, 0, s_tx, sizeof(s_tx));
    static char fw_needle[48];
    snprintf(fw_needle, sizeof(fw_needle), "\"fw\":\"%s\"", osm_get_version());
    qemu_check(got && strncmp(s_tx, "OSM:DIAG:", 9) == 0 &&
               strstr(s_tx, "\"psram_total\":") &&
               strstr(s_tx, "\"storage_total\":2097152") &&
               strstr(s_tx, "\"locked\":0") &&
               strstr(s_tx, fw_needle) &&
               strstr(s_tx, "\"crash_limit\":3") &&
               strstr(s_tx, "\"safe_mode\":0"),
               "DIAG JSON reports firmware, PSRAM, storage, lock and crash guard");

    qemu_check(app_set_device_name("QEMU Device"), "device rename accepted");
    got = qemu_transport_test_pop_tx(&g_app.transport, 0, s_tx, sizeof(s_tx));
    qemu_check(got && strncmp(s_tx, "OSM:DEV_NAME:", 13) == 0,
               "device rename broadcast to authenticated host");

    const long long epoch1 = 1790000000LL;
    snprintf(s_env, sizeof(s_env), "OSM:TIME:%lld:-360", epoch1);
    qemu_transport_test_inject(&g_app.transport, 0, s_env);
    long long now = (long long)hal_time_now();
    qemu_check(now >= epoch1 && now <= epoch1 + 5 &&
               hal_time_tz_offset_minutes() == -360,
               "TIME envelope sets clock and timezone");

    bool enc2 = messages_make_ciphertext(c->id, "QEMU_OUTBOX_TEXT",
                                         s_ct, sizeof(s_ct));
    message_t *m2 = messages_add(c->id, MSG_SENT, "QEMU_OUTBOX_TEXT");
    qemu_check(m2 != NULL && enc2 && s_ct[0], "second message encrypted");
    if (m2 && enc2) {
        messages_set_ciphertext_hash(m2, s_ct);
        app_send_encrypted_msg(c->name, s_ct);
        qemu_persist(messages_save(), "phase1 outbox message save");
    }
    crypto_wipe(s_ct, sizeof(s_ct));
    qemu_check(g_app.outbox_count == 1,
               "outbound envelope queued to active host");
    got = qemu_transport_test_pop_tx(&g_app.transport, 0, s_tx, sizeof(s_tx));
    qemu_check(got && strncmp(s_tx, "OSM:MSG:", 8) == 0,
               "fragmented OSM:MSG reassembled by host harness");
    if (got) {
        /* Keep a copy of the ciphertext for re-encryption pre-stage below;
         * ACK consumes only the outbox entry. */
        qemu_transport_test_ack(&g_app.transport, 0, s_tx);
        qemu_check(g_app.outbox_count == 0, "host ACK clears outbox entry");
    }

    /* Stage a ciphertext for delivery after reboot while the vault is locked. */
    bool preenc = crypto_encrypt("QEMU_LOCKED_SECRET", g_app.identity.pubkey,
                                 peer.privkey, s_locked_ct, sizeof(s_locked_ct));
    qemu_check(preenc, "pre-encrypt message for locked inbox");
    b64url_text(c->name, s_recipient_b64, sizeof(s_recipient_b64));
    snprintf(s_locked_env, sizeof(s_locked_env), "OSM:MSG:%s:%s",
             s_recipient_b64, s_locked_ct);
    nvs_handle_t h;
    bool nvs_ok = nvs_open("qemu_test", NVS_READWRITE, &h) == ESP_OK;
    if (nvs_ok) {
        qemu_check(nvs_set_str(h, "locked_env", s_locked_env) == ESP_OK &&
                   nvs_commit(h) == ESP_OK,
                   "locked-inbox envelope staged in NVS for reboot");
        nvs_close(h);
    } else {
        qemu_fail("could not open NVS staging namespace");
    }

    qemu_persist(contacts_save(), "phase1 contacts checkpoint save");
    qemu_persist(messages_save(), "phase1 messages checkpoint save");
    qemu_persist(app_pending_keys_save(), "phase1 pending keys checkpoint save");
    qemu_persist(app_outbox_save(), "phase1 outbox checkpoint save");
    qemu_persist(device_save(), "phase1 device checkpoint save");
    qemu_persist(hosts_save(), "phase1 hosts checkpoint save");
    qemu_check(!g_app.storage_error, "no storage errors during phase 1");

    /* Real ESP-IDF A/B OTA: copy the running factory image to ota_0 and
     * commit it; phase 2 verifies rebooting from ota_0 with data intact. */
    if (s_fail == 0)
        qemu_ota_copy_running("factory", "ota_0");

    if (s_fail != 0) {
        print_result();
        return false;
    }
    printf("OSM_QEMU_TEST:PHASE1_PASS pass=%d fail=%d\n", s_pass, s_fail);
    fflush(stdout);
    s_rtc_phase = 2;
    s_rtc_magic = QEMU_RTC_MAGIC;
    hal_storage_deinit();
    esp_restart();
    return true;
}

#if CONFIG_OSM_QEMU_TEST
extern void hal_storage_test_fail_erase(bool partition_fail, bool nvs_fail);
#endif

static bool phase2(void)
{
    printf("OSM_QEMU_TEST:PHASE2_BEGIN\n");
    fflush(stdout);
    for (int i = 0; i < 4; i++) lv_timer_handler();

    qemu_check(lock_has_pin(), "PIN config persisted across reboot");
    qemu_check(g_app.locked, "device boots locked");
    qemu_check(!app_factory_erase(),
               "factory erase refused while locked and vault not ready");
    qemu_check(g_app.current_screen == SCR_LOCK, "lock screen active on reboot");
    qemu_check(strcmp(hal_ota_running_slot(), "ota_0") == 0,
               "reboot boots committed ota_0 slot");
    qemu_check(!secure_storage_vault_ready(), "vault key absent while locked");
    qemu_check(g_app.message_count == 0 && g_app.contact_count == 0 &&
               !g_app.identity.valid,
               "vault data not loaded into RAM while locked");
    qemu_check(strcmp(g_app.device_name, "QEMU Device") == 0,
               "device name persisted in device tier");
    qemu_check(g_app.host_count == 1 &&
               strcmp(g_app.hosts[0].host_id, TEST_HOST_ID) == 0,
               "paired host persisted in device tier");

    long long restored = (long long)hal_time_now();
    qemu_check(restored >= 1790000000LL && restored <= 1790000500LL,
               "clock restored from NVS after reboot");
    qemu_check(hal_time_tz_offset_minutes() == -360,
               "timezone offset restored from NVS after reboot");

    snprintf(s_host_id, sizeof(s_host_id), "%s", g_app.hosts[0].host_id);
    snprintf(s_token, sizeof(s_token), "%s", g_app.hosts[0].token);
    b64url_text("QEMU Browser", s_name_b64, sizeof(s_name_b64));
    qemu_transport_test_connect(&g_app.transport, 0);
    bool locked_auth = qemu_auth_request(0, s_host_id, "QEMU Browser",
                                         s_token);
    qemu_check(locked_auth &&
               g_app.client_sessions[0].state == CLIENT_SESS_AUTHED,
               "paired host re-authenticates while locked");
    bool got = qemu_transport_test_pop_tx(&g_app.transport, 0,
                                          s_tx, sizeof(s_tx));
    qemu_check(got && strncmp(s_tx, "OSM:HELLO_OK2:", 14) == 0,
               "HELLO_OK transmitted while locked");

    qemu_transport_test_connect(&g_app.transport, 1);
    const char *host2 = "22222222-3333-4444-5555-666666666666";
    snprintf(s_env, sizeof(s_env), "OSM:PAIR2:%s:%s:AAAA",
             host2, s_name_b64);
    qemu_transport_test_inject(&g_app.transport, 1, s_env);
    got = qemu_transport_test_pop_tx(&g_app.transport, 1, s_tx, sizeof(s_tx));
    qemu_check(got && strcmp(s_tx, "OSM:PAIR_DENIED:locked") == 0,
               "new pairing denied while locked");
    qemu_transport_test_disconnect(&g_app.transport, 1);

    qemu_transport_test_inject(&g_app.transport, 0, "OSM:DIAG_REQ");
    got = qemu_transport_test_pop_tx(&g_app.transport, 0, s_tx, sizeof(s_tx));
    qemu_check(got && strncmp(s_tx, "OSM:DIAG:", 9) == 0 &&
               strstr(s_tx, "\"locked\":1") && strstr(s_tx, "\"psram_total\":"),
               "diagnostics available to authenticated host while locked");

    const long long epoch2 = 1790003600LL;
    snprintf(s_env, sizeof(s_env), "OSM:TIME:%lld:120", epoch2);
    qemu_transport_test_inject(&g_app.transport, 0, s_env);
    long long now2 = (long long)hal_time_now();
    qemu_check(now2 >= epoch2 && now2 <= epoch2 + 5 &&
               hal_time_tz_offset_minutes() == 120,
               "clock sync accepted from authenticated host while locked");

    memset(s_locked_env, 0, sizeof(s_locked_env));
    size_t locked_len = sizeof(s_locked_env);
    nvs_handle_t h;
    bool have_env = false;
    if (nvs_open("qemu_test", NVS_READONLY, &h) == ESP_OK) {
        have_env = nvs_get_str(h, "locked_env", s_locked_env, &locked_len) == ESP_OK;
        nvs_close(h);
    }
    qemu_check(have_env, "staged locked-envelope ciphertext loaded from NVS");
    if (have_env) {
        qemu_transport_test_inject(&g_app.transport, 0, s_locked_env);
    }
    qemu_check(g_app.locked_inbox_count == 1,
               "ciphertext buffered in encrypted locked inbox");
    qemu_check(g_app.message_count == 0,
               "vault remains wiped while locked");

    lock_result_t bad = app_unlock_device("000000");
    qemu_check(bad == LOCK_WRONG_PIN && g_app.locked,
               "wrong PIN rejected without unlocking");

    /* Storage fault while clearing the failure streak must fail closed: the
     * verified vault key is discarded, the old failure state is kept, and
     * further PIN attempts block on the pending save until it succeeds. */
    secure_storage_test_fail_next("data_lock.json", SEC_TEST_OP_WRITE,
                                  LFS_ERR_IO, 1);
    lock_result_t fault = app_unlock_device("123456");
    qemu_check(fault == LOCK_STORAGE_ERROR && g_app.locked &&
               !secure_storage_vault_ready() &&
               lock_failed_attempts() == 1,
               "lock config clear failure fails closed to locked state");
    g_app.storage_error = false;
    secure_storage_test_fail_next("data_lock.json", SEC_TEST_OP_WRITE,
                                  LFS_ERR_IO, 1);
    fault = app_unlock_device("123456");
    qemu_check(fault == LOCK_STORAGE_ERROR && g_app.locked &&
               lock_failed_attempts() == 1,
               "pending lock config save blocks unlock until retried");
    g_app.storage_error = false;
    lock_result_t res = app_unlock_device("123456");
    qemu_check(res == LOCK_OK && !g_app.locked &&
               lock_failed_attempts() == 0,
               "correct PIN unlocks device after reboot");

    qemu_check(g_app.identity.valid, "identity restored from encrypted vault");
    qemu_check(g_app.contact_count == 1 &&
               strcmp(g_app.contacts[0].name, "QEMU_Peer_Name") == 0 &&
               g_app.contacts[0].status == CONTACT_ESTABLISHED,
               "contacts restored from encrypted vault");
    qemu_check(g_app.pending_key_count == 1,
               "pending key persisted across reboot");
    bool found_secret = false, found_msg1 = false, found_msg2 = false;
    bool digests_ok = true;
    for (uint32_t i = 0; i < g_app.message_count; i++) {
        const char *t = g_app.messages[i].plaintext;
        if (strcmp(t, "QEMU_LOCKED_SECRET") == 0) found_secret = true;
        if (strcmp(t, "QEMU_MESSAGE_ONE") == 0) found_msg1 = true;
        if (strcmp(t, "QEMU_OUTBOX_TEXT") == 0) found_msg2 = true;
        bool nonzero = false;
        for (size_t k = 0; k < sizeof(g_app.messages[i].ct_hash); k++)
            if (g_app.messages[i].ct_hash[k]) nonzero = true;
        if (!nonzero) digests_ok = false;
    }
    qemu_check(found_secret, "locked inbox decrypted and processed after unlock");
    qemu_check(found_msg1 && found_msg2 && digests_ok,
               "earlier messages and replay digests restored after reboot");
    qemu_check(g_app.locked_inbox_count == 0, "locked inbox cleared after processing");
    qemu_check(g_app.host_count == 1 &&
               strcmp(g_app.hosts[0].host_id, s_host_id) == 0,
               "host pairing intact after unlock");

    qemu_check(!storage_partition_contains("QEMU_LOCKED_SECRET"),
               "no locked-message plaintext on flash storage");
    qemu_check(!storage_partition_contains("QEMU_MESSAGE_ONE"),
               "no message plaintext on flash storage");
    qemu_check(!storage_partition_contains("QEMU_Peer_Name"),
               "no contact name plaintext on flash storage");
    qemu_check(!storage_partition_contains("QEMU Device"),
               "no device name plaintext on flash storage");
    qemu_check(!g_app.storage_error, "no storage errors during phase 2");

    /* Destructive erase HAL on the real ESP-IDF storage/NVS backend: after
     * erase the storage partition is blank and NVS data is gone. */
    size_t pre_len = 0;
    char *pre = secure_storage_read(SEC_TIER_VAULT, "data_contacts.json",
                                    &pre_len);
    qemu_check(pre != NULL, "vault contact file readable before erase");
    if (pre) secure_storage_free(pre, pre_len);
    hal_storage_erase_result_t erased = hal_storage_erase_all();
    qemu_check(erased == HAL_STORAGE_ERASE_OK,
               "hal_storage_erase_all completed");
    if (erased == HAL_STORAGE_ERASE_OK) {
        qemu_check(partition_all_ff("storage"),
                   "storage partition is all 0xFF after erase");
        qemu_check(partition_all_ff("nvs"),
                   "NVS partition is all 0xFF after erase");
        qemu_check(hal_storage_init("."),
                   "blank LittleFS mounts after erase");
        size_t post_len = 0;
        char *post = secure_storage_read(SEC_TIER_VAULT, "data_contacts.json",
                                         &post_len);
        qemu_check(post == NULL, "erased storage has no vault contact file");
        if (post) secure_storage_free(post, post_len);
        qemu_check(nvs_flash_init() == ESP_OK,
                   "NVS reinitializes after erase");
        nvs_handle_t erased_h;
        esp_err_t nvs_err = nvs_open("qemu_test", NVS_READONLY, &erased_h);
        if (nvs_err == ESP_OK) nvs_close(erased_h);
        qemu_check(nvs_err != ESP_OK, "erased NVS has no old namespace");
    }

    /* Interrupted factory erase recovery: marker in NVS + partial storage
     * erase + deinit must be completed by hal_storage_boot_recover(). */
    nvs_handle_t mh;
    bool marker = false;
    if (nvs_open("osmstore", NVS_READWRITE, &mh) == ESP_OK) {
        marker = nvs_set_u8(mh, "erase_pending", 1) == ESP_OK &&
                 nvs_commit(mh) == ESP_OK;
        nvs_close(mh);
    }
    qemu_check(marker, "factory-erase marker staged in NVS");
    qemu_check(secure_storage_write(SEC_TIER_DEVICE, "probe.bin",
                                    "RECOVERY_PROBE", 14),
               "probe file written before interrupted erase");
    hal_storage_deinit();
    const esp_partition_t *storage_part = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, "storage");
    if (storage_part) {
        (void)esp_partition_erase_range(storage_part, 0, 4096);
    }
    bool recovered = hal_storage_boot_recover();
    qemu_check(recovered && partition_all_ff("storage"),
               "boot recovery erased partial storage partition");
    nvs_handle_t after_marker;
    esp_err_t marker_err = nvs_open("osmstore", NVS_READONLY, &after_marker);
    if (marker_err == ESP_OK) nvs_close(after_marker);
    qemu_check(marker_err != ESP_OK,
               "boot recovery erased marker and reinitialized NVS");
    qemu_check(hal_storage_init("."),
               "blank LittleFS mounts after boot recovery");
    qemu_check(!secure_storage_exists(SEC_TIER_DEVICE, "probe.bin"),
               "boot recovery leaves no old storage file");

    /* Failure injection: partition/NVS erase failures return FAILED/false
     * with the NVS pending marker preserved; a later recovery completes. */
    if (nvs_open("osmstore", NVS_READWRITE, &mh) == ESP_OK) {
        marker = nvs_set_u8(mh, "erase_pending", 1) == ESP_OK &&
                 nvs_commit(mh) == ESP_OK;
        nvs_close(mh);
    } else {
        marker = false;
    }
    qemu_check(marker, "failure-injection erase marker staged");
    hal_storage_test_fail_erase(true, false);
    hal_storage_erase_result_t failed = hal_storage_erase_all();
    qemu_check(failed == HAL_STORAGE_ERASE_FAILED,
               "storage partition failure returns FAILED");
    qemu_check(!hal_storage_boot_recover(),
               "boot recovery fails closed on partition erase failure");
    bool pending_still = false;
    if (nvs_open("osmstore", NVS_READONLY, &mh) == ESP_OK) {
        uint8_t v = 0;
        pending_still = nvs_get_u8(mh, "erase_pending", &v) == ESP_OK && v == 1;
        nvs_close(mh);
    }
    qemu_check(pending_still,
               "pending marker preserved after partition recovery failure");
    hal_storage_test_fail_erase(false, true);
    qemu_check(!hal_storage_boot_recover(),
               "boot recovery fails closed on NVS erase failure");
    hal_storage_test_fail_erase(false, false);
    qemu_check(hal_storage_boot_recover(),
               "boot recovery succeeds after transient erase failures");
    qemu_check(partition_all_ff("storage"),
               "storage partition all 0xFF after retried recovery");
    marker_err = nvs_open("osmstore", NVS_READONLY, &after_marker);
    if (marker_err == ESP_OK) nvs_close(after_marker);
    qemu_check(marker_err != ESP_OK,
               "retried recovery erased marker and reinitialized NVS");
    qemu_check(hal_storage_init("."),
               "blank LittleFS mounts after retried recovery");

    if (s_fail == 0) {
        /* Second OTA update from ota_0 to ota_1; phase 3 verifies the
         * committed slot survives the factory erase/reboot. */
        qemu_ota_copy_running("ota_0", "ota_1");
    }
    if (s_fail == 0) {
        /* Final integration check: run the real app-level factory erase with
         * unlocked vault state and reboot into phase 3 fresh boot. */
        qemu_check(secure_storage_write(SEC_TIER_VAULT, "erase_probe.bin",
                                        "ERASE_PROBE", 12),
                   "vault probe file written before app factory erase");
        snprintf(s_rtc_device_id, sizeof(s_rtc_device_id), "%s",
                 g_app.device_id);
        s_rtc_phase = 3;
        s_rtc_magic = QEMU_RTC_MAGIC;
        printf("OSM_QEMU_TEST:PHASE2_PASS pass=%d fail=%d\n", s_pass, s_fail);
        fflush(stdout);
        (void)app_factory_erase();
        qemu_fail("app_factory_erase returned without rebooting after factory erase");
        print_result();
        return false;
    }
    printf("OSM_QEMU_TEST:RESULT:FAIL pass=%d fail=%d\n", s_pass, s_fail);
    fflush(stdout);
    return false;
}

static bool phase3(void)
{
    printf("OSM_QEMU_TEST:PHASE3_BEGIN\n");
    fflush(stdout);
    for (int i = 0; i < 4; i++) lv_timer_handler();

    qemu_check(!lock_has_pin(), "factory erase cleared PIN config");
    qemu_check(!g_app.locked && g_app.current_screen == SCR_SETUP,
               "factory erase rebooted to Setup");
    qemu_check(!secure_storage_vault_ready() && !g_app.factory_erased,
               "factory erase boot starts with no vault key");
    qemu_check(g_app.contact_count == 0 && g_app.message_count == 0 &&
               g_app.host_count == 0 && g_app.outbox_count == 0 &&
               !g_app.identity.valid,
               "factory erase boot has empty RAM state");
    qemu_check(strcmp(g_app.device_id, s_rtc_device_id) == 0,
               "hardware device ID survives factory erase");
    qemu_check(strcmp(hal_ota_running_slot(), "ota_1") == 0,
               "factory erase preserves committed ota_1 slot");
    qemu_check(!secure_storage_exists(SEC_TIER_VAULT, "erase_probe.bin") &&
               !secure_storage_exists(SEC_TIER_VAULT, "data_contacts.json") &&
               !secure_storage_exists(SEC_TIER_VAULT, "data_messages.json"),
               "factory erase removed old vault files");
    qemu_check(!secure_storage_exists(SEC_TIER_DEVICE, "probe.bin") &&
               !secure_storage_exists(SEC_TIER_DEVICE, "data_hosts.json") &&
               !secure_storage_exists(SEC_TIER_DEVICE, "data_locked_inbox.json"),
               "factory erase removed old device-tier files");
    qemu_check(!storage_partition_contains("ERASE_PROBE") &&
               !storage_partition_contains("QEMU_Peer_Name"),
               "factory erase leaves no old plaintext in flash storage");
    nvs_handle_t h;
    esp_err_t old_ns = nvs_open("qemu_test", NVS_READONLY, &h);
    if (old_ns == ESP_OK) nvs_close(h);
    qemu_check(old_ns != ESP_OK, "factory erase removed old NVS namespace");
    esp_err_t marker_ns = nvs_open("osmstore", NVS_READONLY, &h);
    if (marker_ns == ESP_OK) nvs_close(h);
    qemu_check(marker_ns != ESP_OK, "factory erase left no erase marker");
    qemu_check(secure_storage_write(SEC_TIER_DEVICE, "post_erase.bin",
                                    "POST_ERASE", 10),
               "storage writable with regenerated dev root after erase");

    if (s_fail == 0)
        printf("OSM_QEMU_TEST:PHASE3_PASS pass=%d fail=%d\n", s_pass, s_fail);
    fflush(stdout);
    return s_fail == 0;
}

void qemu_test_run(lv_display_t *disp, lv_group_t *group)
{
    (void)disp;
    (void)group;
    bool resume = s_rtc_magic == QEMU_RTC_MAGIC &&
                  (s_rtc_phase == 2 || s_rtc_phase == 3);
    uint32_t phase = resume ? s_rtc_phase : 0;
    if (!resume) {
        s_rtc_magic = 0;
        s_rtc_phase = 0;
        s_rtc_pass_total = 0;
        s_rtc_fail_total = 0;
    }
    s_pass = 0;
    s_fail = 0;
    if (resume && phase == 3) {
        s_rtc_magic = 0;
        s_rtc_phase = 0;
        phase3();
        print_result();
        return;
    }
    if (resume && phase == 2) {
        phase2();
        print_result();
        return;
    }
    if (!lock_has_pin()) {
        phase1(); /* restarts on success; prints RESULT on failure */
        return;
    }
    phase2();
    print_result();
}
