#ifndef APP_H
#define APP_H

#include "lvgl.h"
#include "attributes.h"
#include "crypto.h"
#include "data/passwords.h"
#include "data/totp_store.h"
#include "transport/transport.h"
#include "security/lock.h"
#include "hal/hal_power.h"
#include <stdbool.h>
#include <stdint.h>
#include <time.h>

/*====================
   CONSTANTS
====================*/
#define DEVICE_HOR_RES  320
#define DEVICE_VER_RES  480
#define MAX_CONTACTS    32
#define MAX_MESSAGES    256
#define MAX_NAME_LEN    64
#define MAX_TEXT_LEN    1024
#define MAX_CIPHER_LEN  2048
#define MAX_KEY_LEN     256
#define MAX_OUTBOX      32
#define MAX_PENDING_KEYS 8
#define MAX_PAIRED_HOSTS 8
#define DEVICE_ID_LEN   24
#define HOST_ID_LEN     40
#define HOST_TOKEN_LEN  33
#define HOST_TOTP_KEY_LEN 65
#define AUTH_CHALLENGE_TIMEOUT_MS 10000u
#define MAX_LOCKED_INBOX 32
#define MAX_LOCKED_ENVELOPE_LEN 2300
/* Battery threshold for safety gating of firmware updates/erase (voltage-only
 * telemetry; <= this percent blocks flash-writing operations when a battery is
 * reported). */
#define APP_BATTERY_FLASH_MIN_PCT 15
/* Persisted display dim/off timeouts (milliseconds). */
#define APP_SCREEN_DIM_DEFAULT_MS 20000u
#define APP_SCREEN_OFF_DEFAULT_MS 60000u
#define APP_SCREEN_TIMEOUT_MIN_MS 100u
#define APP_SCREEN_TIMEOUT_MAX_MS 86400000u

/*====================
   DATA TYPES
====================*/
/* Fixed-capacity stores surfaced in Device/Diagnostics and near-full hints. */
typedef enum {
    APP_CAP_CONTACTS = 0,
    APP_CAP_MESSAGES,
    APP_CAP_OUTBOX,
    APP_CAP_LOCKED_INBOX,
    APP_CAP_PENDING_KEYS,
    APP_CAP_PAIRED_HOSTS,
    APP_CAP_PASSWORDS,
    APP_CAP_TOTP,
    APP_CAP_COUNT
} app_capacity_id_t;

typedef struct {
    const char *name;
    const char *cleanup_hint;
    uint32_t    used;
    uint32_t    total;
} app_capacity_t;

void app_capacity_get(app_capacity_id_t id, app_capacity_t *out);
bool app_capacity_is_full(const app_capacity_t *cap);
/* True when within the last ~10% of capacity (or at the limit). */
bool app_capacity_near_full(const app_capacity_t *cap);
bool app_capacity_any_full(void);
/* Compact "Full:/Near full:" guidance lines; returns false when all healthy. */
bool app_capacity_warning_summary(char *out, size_t out_len);

typedef enum {
    CONTACT_PENDING_SENT,
    CONTACT_PENDING_RECEIVED,
    CONTACT_ESTABLISHED
} contact_status_t;

typedef struct {
    uint32_t id;
    char     name[MAX_NAME_LEN];
    contact_status_t status;
    char     public_key[MAX_KEY_LEN];   /* peer's pubkey (base64) */
    uint32_t unread_count;
    time_t   created_at;
} contact_t;

typedef struct {
    char     pubkey_b64[MAX_KEY_LEN];
    time_t   received_at;
} pending_key_t;

typedef enum {
    MSG_SENT,
    MSG_RECEIVED
} msg_direction_t;

typedef struct {
    uint32_t        id;
    uint32_t        contact_id;
    msg_direction_t direction;
    char            plaintext[MAX_TEXT_LEN];
    time_t          timestamp;
    uint8_t         ct_hash[16]; /* SHA-512/128 of wire ciphertext for replay dedupe */
} message_t;

/*====================
   SCREEN IDS
====================*/
typedef enum {
    SCR_SETUP,
    SCR_CONTACTS,
    SCR_KEY_EXCHANGE,
    SCR_INBOX,
    SCR_CONVERSATION,
    SCR_ASSIGN_KEY,
    SCR_TIME,
    SCR_HOSTS,
    SCR_DIAG,
    SCR_SD,
    SCR_OUTBOX,
    SCR_PASSWORDS,
    SCR_PM_ENTRY,
    SCR_TOTP,
    SCR_TOTP_ENTRY,
    SCR_LOCK,
    SCR_HOME,
    SCR_FIDO,
    SCR_NEARBY,
    SCR_COUNT
} screen_id_t;

/*====================
   OUTBOX (queued messages to send via transport)
====================*/
typedef struct {
    char     data[MAX_CIPHER_LEN];
    uint16_t char_uuid;
    uint8_t  msg_id[8];  /* SHA-512 first 8 bytes for ACK tracking */
    bool     acked;
    bool     sent;       /* true once sent (reset on host auth/reconnect) */
    uint32_t sent_ms;    /* monotonic send timestamp for ACK retry */
    char     host_id[HOST_ID_LEN]; /* target paired host; empty = active host */
} outbox_entry_t;

/* A paired Companion App host (browser/device identity). */
typedef struct {
    char   host_id[HOST_ID_LEN];     /* globally unique host UUID */
    char   host_name[MAX_NAME_LEN];  /* user-visible browser/computer name */
    char   token[HOST_TOKEN_LEN];    /* 32-hex host auth key (never sent) */
    char   totp_key[HOST_TOTP_KEY_LEN]; /* 64-hex independent TOTP key */
    time_t paired_at;
} paired_host_t;

/* Encrypted envelope buffered while the device is locked. */
typedef struct {
    char   envelope[MAX_LOCKED_ENVELOPE_LEN]; /* full OSM:MSG/OSM:KEY envelope */
    char   host_id[HOST_ID_LEN];
    time_t ts;
} locked_inbox_entry_t;

/* Per-transport-client pairing/authentication state (runtime only). */
typedef enum {
    CLIENT_SESS_NONE = 0,
    CLIENT_SESS_PAIR_QUEUED,
    CLIENT_SESS_PAIR_PROMPT,
    CLIENT_SESS_AUTH_CHALLENGE,
    CLIENT_SESS_AUTHED,
    CLIENT_SESS_DENIED,
} client_session_state_t;

typedef struct {
    client_session_state_t state;
    int8_t host_idx;                 /* index into g_app.hosts when AUTHED */
    char   host_id[HOST_ID_LEN];
    char   host_name[MAX_NAME_LEN];
    /* PAIR2 host ephemeral P-256 public key while awaiting touch approval. */
    bool   pair_pub_valid;
    uint8_t pair_pub[65];
    /* AUTH_REQ challenge nonce/expiry while CLIENT_SESS_AUTH_CHALLENGE. */
    char   auth_nonce[32];
    uint32_t auth_expires_ms;
} client_session_t;

/*====================
   APP STATE
====================*/
typedef struct {
    lv_display_t *dev_disp;
    lv_indev_t   *mouse;
    lv_indev_t   *keyboard;
    lv_group_t   *dev_group;   /* Input group for device keyboard */
    bool          test_mode;
    bool          safe_mode;       /* minimal crash-loop safe mode active */
    bool          quit;
    bool          locked;          /* UI + vault locked (ciphertext still accepted) */
    uint32_t      last_activity_ms;

    /* Screens */
    lv_obj_t     *screens[SCR_COUNT];
    screen_id_t   current_screen;

    /* Navigation context */
    uint32_t      selected_contact_id;
    screen_id_t   nav_back_screen;  /* where Back returns to from Conversation */

    /* Device identity & naming */
    char              device_id[DEVICE_ID_LEN];   /* OSM-XXXXXXXXXXXX */
    char              device_name[32];
    uint8_t           screen_brightness;          /* HAL_POWER_BRIGHTNESS_MIN..MAX */
    uint32_t          screen_dim_ms;              /* persisted dim timeout */
    uint32_t          screen_off_ms;              /* persisted screen-off timeout */

    /* Host pairing (multi-host) */
    char              active_host_id[HOST_ID_LEN];
    paired_host_t     hosts[MAX_PAIRED_HOSTS];
    uint32_t          host_count;
    client_session_t  client_sessions[TRANSPORT_MAX_CLIENTS];
    bool              auto_pair;  /* test-only: approve pair requests automatically */

    /* Identity (our keypair) */
    crypto_identity_t identity;

    /* Transport */
    transport_t   transport;
    uint16_t      transport_port;

    /* Outbound message queue */
    outbox_entry_t outbox[MAX_OUTBOX];
    uint32_t      outbox_count;

    /* Data */
    contact_t     contacts[MAX_CONTACTS];
    uint32_t      contact_count;
    message_t     messages[MAX_MESSAGES];
    uint32_t      message_count;
    uint32_t      message_revision;  /* newest authenticated copy on disk/SD */
    uint32_t      next_contact_id;
    uint32_t      next_message_id;

    /* Pending inbound key exchanges (awaiting user assignment) */
    pending_key_t pending_keys[MAX_PENDING_KEYS];
    uint32_t      pending_key_count;

    /* Ciphertext received while locked; processed on unlock */
    locked_inbox_entry_t locked_inbox[MAX_LOCKED_INBOX];
    uint32_t      locked_inbox_count;

    /* Password manager entries (vault tier, wiped on lock) */
    pm_entry_t    passwords[MAX_PM_ENTRIES];
    uint32_t      password_count;
    uint32_t      next_password_id;

    /* TOTP authenticator entries (vault tier, wiped on lock) */
    totp_entry_t  totp_entries[MAX_TOTP_ENTRIES];
    uint32_t      totp_count;
    uint32_t      next_totp_id;

    /* Storage health flags — set on write/load failure */
    bool          storage_error;
    bool          storage_full;   /* LFS_ERR_NOSPC detected */
    bool          storage_corrupt; /* vault file failed integrity/parse; fail closed */
    bool          locked_inbox_corrupt; /* device-tier inbox unreadable; refuse overwrite */
    bool          factory_erased; /* destructively erased; skip deinit saves */

    /* Battery telemetry (optional; refreshed periodically) */
    bool          battery_valid;
    uint8_t       battery_pct;
    uint16_t      battery_mv;
    uint32_t      battery_last_poll_ms;
} app_state_t;

/* Global app state */
extern app_state_t g_app;

/*====================
   APP FUNCTIONS
====================*/
void app_init(lv_display_t *disp,
              lv_indev_t *mouse, lv_indev_t *kb,
              lv_group_t *dev_group, bool test_mode,
              uint16_t port, const char *name);

/* Log output to stderr (replaces I/O monitor) */
void app_log(const char *context, const char *data);
void app_deinit(void);
bool app_factory_erase(void);
bool app_should_quit(void);
void app_navigate_to(screen_id_t scr);
void app_test_tick(void);

/* Transport: enqueue data to send to CA, flush queued messages */
bool app_outbox_enqueue(uint16_t char_uuid, const char *data);
bool app_outbox_remove(const uint8_t msg_id[TRANSPORT_ACK_ID_LEN]);
void app_outbox_flush(void);
bool app_outbox_save(void) OSM_WARN_UNUSED_RESULT;
bool app_outbox_load(void);
void app_transport_poll(void);

/* Device identity / paired hosts persistence */
void device_load(const char *override_name);
bool device_save(void) OSM_WARN_UNUSED_RESULT;
bool device_valid_name(const char *name, size_t max_len);
bool device_set_name(const char *name) OSM_WARN_UNUSED_RESULT;
bool device_set_active_host(const char *host_id) OSM_WARN_UNUSED_RESULT;
bool device_set_brightness(int percent) OSM_WARN_UNUSED_RESULT;
bool device_set_screen_timeouts(uint32_t dim_ms, uint32_t off_ms) OSM_WARN_UNUSED_RESULT;
void hosts_load(void);
bool hosts_save(void) OSM_WARN_UNUSED_RESULT;
paired_host_t *hosts_find_by_id(const char *host_id);
paired_host_t *hosts_add(const char *host_id, const char *host_name,
                         char out_token[HOST_TOKEN_LEN]);
bool hosts_remove(const char *host_id);
void hosts_generate_token(char out[HOST_TOKEN_LEN]);
void hosts_generate_totp_key(char out[HOST_TOTP_KEY_LEN]);

/* Host pairing & routing helpers */
bool app_host_is_connected(const char *host_id);
int  app_connected_host_count(void);
const char *app_active_host_id(void);
bool app_set_active_host(const char *host_id) OSM_WARN_UNUSED_RESULT;
bool app_set_device_name(const char *name) OSM_WARN_UNUSED_RESULT;
bool app_unpair_host(const char *host_id);
bool app_rename_contact(uint32_t id, const char *name) OSM_WARN_UNUSED_RESULT;

/* Lock / vault lifecycle (security/lock.h, security/secure_storage.h) */
bool app_setup_device_pin(const char *pin);
void app_lock_device(void);
void app_refresh_screen(screen_id_t scr);
lock_result_t app_unlock_device(const char *pin);
lock_result_t app_change_device_pin(const char *current_pin, const char *new_pin);
bool app_load_vault(void);
void app_clear_vault(void);
void app_process_locked_inbox(void);
bool app_is_locked(void);
/* Persistent corrupt/failed vault or locked-inbox state. The lock screen
 * offers an explicit confirmed recovery wipe only while this is true. */
bool app_recovery_available(void);
/* Vault mutation rollback failed: mark storage corrupt and lock fail-closed. */
void app_vault_fail_closed(const char *reason);
bool app_recovery_erase(void);
bool app_storage_is_corrupt(void);
void app_note_activity(void);

/* Display power management: dim/off by inactivity, touch wake overlay. */
hal_screen_state_t app_screen_get_state(void);
/* Effective output brightness for the current screen state. */
int app_screen_brightness_percent(void);
/* Persisted active-brightness setting (valid after app_init). */
int app_screen_brightness_setting(void);
/* Preview (persist=false) or persist an active-brightness change. */
bool app_screen_set_brightness(int percent, bool persist);
void app_screen_wake(void);
/* Wake/refresh display for a remote event without moving the auto-lock
 * activity deadline; true while another prompt/keyboard/setup blocks peer UI. */
void app_screen_wake_passive(void);
bool app_peer_ui_busy(void);
void app_screen_force_state(hal_screen_state_t state);
void app_screen_set_timeouts(uint32_t dim_ms, uint32_t off_ms);
bool app_screen_set_timeout_settings(uint32_t dim_ms, uint32_t off_ms);
void app_screen_get_timeouts(uint32_t *dim_ms, uint32_t *off_ms);

/* Displayed local UTC offset in minutes (-840..+840). Persisted with the
 * device clock; the Companion App's OSM:TIME sync updates it from the host
 * browser timezone after pairing/reconnect. */
int app_utc_offset_minutes(void);
/* Persist a manually chosen UTC offset; returns false and leaves the previous
 * offset active when invalid or when persistence fails. */
bool app_set_utc_offset_minutes(int minutes) OSM_WARN_UNUSED_RESULT;

bool app_pairing_has_prompt(void);
const char *app_pairing_host_name(void);
const char *app_pairing_host_id(void);
bool app_pairing_approve(void);
void app_pairing_deny(void);
void app_pairing_show_next(void);

/* Delivery state of a PENDING_SENT contact's key-exchange key. */
typedef enum {
    APP_KEX_NONE = 0,
    APP_KEX_QUEUED,          /* in outbox, not yet sent to a host */
    APP_KEX_SENDING,         /* sent to transport, awaiting host ACK */
    APP_KEX_AWAITING_REPLY,  /* delivered to Companion queue; wait for peer key */
} app_kex_state_t;
app_kex_state_t app_contact_kex_state(const contact_t *c);

/* Message envelope helpers */
#define MSG_PREFIX_KEY        "OSM:KEY:"
#define MSG_PREFIX_MSG        "OSM:MSG:"
#define MSG_PREFIX_TIME       "OSM:TIME:"
#define MSG_PREFIX_PAIR2      "OSM:PAIR2:"
#define MSG_PREFIX_PAIR_OK2   "OSM:PAIR_OK2:"
#define MSG_PREFIX_PAIR_DENIED "OSM:PAIR_DENIED:"
#define MSG_PREFIX_PAIR_FULL  "OSM:PAIR_FULL:"
#define MSG_PREFIX_HELLO_OK2  "OSM:HELLO_OK2:"
#define MSG_PREFIX_HELLO_ERR  "OSM:HELLO_ERR:"
#define MSG_PREFIX_AUTH_REQ   "OSM:AUTH_REQ:"
#define MSG_PREFIX_AUTH_CHALLENGE "OSM:AUTH_CHALLENGE:"
#define MSG_PREFIX_AUTH_RESPONSE  "OSM:AUTH_RESPONSE:"
#define MSG_PREFIX_UNPAIRED   "OSM:UNPAIRED:"
#define MSG_PREFIX_UNPAIR     "OSM:UNPAIR:"
#define MSG_PREFIX_DEV_NAME   "OSM:DEV_NAME:"
#define MSG_PREFIX_HOST_NAME  "OSM:HOST_NAME:"
#define MSG_PREFIX_DIAG_REQ   "OSM:DIAG_REQ"
#define MSG_PREFIX_TOTP       "OSM:TOTP:"
#define MSG_PREFIX_TOTP_OK    "OSM:TOTP_OK:"
#define MSG_PREFIX_TOTP_ERR   "OSM:TOTP_ERR:"
#define MSG_PREFIX_DIAG       "OSM:DIAG:"
#define MSG_PREFIX_FW_BEGIN   "OSM:FW_BEGIN:"
#define MSG_PREFIX_FW_ABORT   "OSM:FW_ABORT"
bool app_delete_contact(uint32_t id) OSM_WARN_UNUSED_RESULT;
bool app_send_key_exchange(const char *recipient_name, const char *pubkey_b64);
bool app_send_encrypted_msg(const char *recipient_name, const char *ciphertext_b64);
bool app_send_diag_to_client(int client_idx);
void app_build_diag_json(char *out, size_t out_len);
void app_battery_refresh(void);
bool app_battery_is_low(void);
bool app_send_to_client(int client_idx, const char *envelope);

/* Pending key queue management */
bool app_pending_key_add(const char *pubkey_b64);
void app_pending_key_remove(uint32_t index);
bool app_pending_keys_save(void) OSM_WARN_UNUSED_RESULT;
bool app_pending_keys_load(void);
/* After a successful nearby commit: drop any queued pending key matching the
 * peer pubkey and stale OSM:KEY envelopes addressed to the saved contact. */
bool app_nearby_reconcile_contact(const char *saved_name,
                                  const uint8_t pubkey[CRYPTO_PUBKEY_BYTES]);

/* Screenshot helper */
void app_take_screenshot(const char *name);

/* Non-blocking stdin command processing (for E2E test automation) */
void app_poll_stdin(void);

#endif /* APP_H */
