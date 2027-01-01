#ifndef FIDO_H
#define FIDO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "fido_store.h"
#include "fido_pin.h"

/* FIDO2 / CTAP2 / U2F authenticator prototype core.
 *
 * The core owns credential storage (vault-tier OSM2 file), ES256 operations,
 * a single pending user-presence operation and transport-agnostic CTAP2/U2F
 * message handling. CTAPHID (fido_hid.c) and BLE FIDO framing (fido_ble.c)
 * sit on top of this API. */

#define FIDO_CTAP2_MAX_MSG_SIZE   1024
#define FIDO_MAX_MESSAGE          2048
#define FIDO_MAX_RESPONSE         1024
#define FIDO_AAGUID_LEN           16
#define FIDO_UP_TIMEOUT_DEFAULT_MS 30000
#define FIDO_KEEPALIVE_INTERVAL_MS 100

#define FIDO_KEEPALIVE_UP_NEEDED  0x02

/* CTAP2 status codes (CTAP 2.1 section 8.2). */
typedef enum {
    FIDO_CTAP2_OK = 0x00,
    FIDO_CTAP1_ERR_INVALID_COMMAND = 0x01,
    FIDO_CTAP1_ERR_INVALID_PARAMETER = 0x02,
    FIDO_CTAP1_ERR_INVALID_LENGTH = 0x03,
    FIDO_CTAP1_ERR_INVALID_SEQ = 0x04,
    FIDO_CTAP1_ERR_TIMEOUT = 0x05,
    FIDO_CTAP1_ERR_CHANNEL_BUSY = 0x06,
    FIDO_CTAP1_ERR_LOCK_REQUIRED = 0x0A,
    FIDO_CTAP1_ERR_INVALID_CHANNEL = 0x0B,
    FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE = 0x11,
    FIDO_CTAP2_ERR_INVALID_CBOR = 0x12,
    FIDO_CTAP2_ERR_MISSING_PARAMETER = 0x14,
    FIDO_CTAP2_ERR_LIMIT_EXCEEDED = 0x15,
    FIDO_CTAP2_ERR_CREDENTIAL_EXCLUDED = 0x19,
    FIDO_CTAP2_ERR_PROCESSING = 0x21,
    FIDO_CTAP2_ERR_INVALID_CREDENTIAL = 0x22,
    FIDO_CTAP2_ERR_USER_ACTION_PENDING = 0x23,
    FIDO_CTAP2_ERR_OPERATION_PENDING = 0x24,
    FIDO_CTAP2_ERR_NO_OPERATIONS = 0x25,
    FIDO_CTAP2_ERR_UNSUPPORTED_ALGORITHM = 0x26,
    FIDO_CTAP2_ERR_OPERATION_DENIED = 0x27,
    FIDO_CTAP2_ERR_KEY_STORE_FULL = 0x28,
    FIDO_CTAP2_ERR_UNSUPPORTED_OPTION = 0x2B,
    FIDO_CTAP2_ERR_INVALID_OPTION = 0x2C,
    FIDO_CTAP2_ERR_KEEPALIVE_CANCEL = 0x2D,
    FIDO_CTAP2_ERR_NO_CREDENTIALS = 0x2E,
    FIDO_CTAP2_ERR_USER_ACTION_TIMEOUT = 0x2F,
    FIDO_CTAP2_ERR_NOT_ALLOWED = 0x30,
    FIDO_CTAP2_ERR_PIN_INVALID = 0x31,
    FIDO_CTAP2_ERR_PIN_BLOCKED = 0x32,
    FIDO_CTAP2_ERR_PIN_AUTH_INVALID = 0x33,
    FIDO_CTAP2_ERR_PIN_AUTH_BLOCKED = 0x34,
    FIDO_CTAP2_ERR_PIN_NOT_SET = 0x35,
    FIDO_CTAP2_ERR_PUAT_REQUIRED = 0x36,
    FIDO_CTAP2_ERR_PIN_POLICY_VIOLATION = 0x37,
    FIDO_CTAP2_ERR_REQUEST_TOO_LARGE = 0x39,
    FIDO_CTAP2_ERR_INVALID_SUBCOMMAND = 0x3E,
    FIDO_CTAP2_ERR_UNAUTHORIZED_PERMISSION = 0x40,
    FIDO_CTAP1_ERR_OTHER = 0x7F,
} fido_ctap2_status_t;

/* U2F/ISO 7816 status words. */
#define FIDO_SW_NO_ERROR                 0x9000
#define FIDO_SW_WRONG_LENGTH             0x6700
#define FIDO_SW_CONDITIONS_NOT_SATISFIED 0x6985
#define FIDO_SW_COMMAND_NOT_ALLOWED      0x6986
#define FIDO_SW_WRONG_DATA               0x6A80
#define FIDO_SW_INS_NOT_SUPPORTED        0x6D00
#define FIDO_SW_CLA_NOT_SUPPORTED        0x6E00
#define FIDO_SW_OTHER                    0x6F00

/* Raw message sink for one request. send() receives the complete CTAP2
 * response (status byte + CBOR) or U2F response APDU (data + SW1 SW2). */
typedef struct {
    void *ctx;
    void (*send)(void *ctx, const uint8_t *data, size_t len);
    void (*keepalive)(void *ctx, uint8_t status);
    /* Opaque transport/session identity (HID transport + channel, BLE link).
     * Used to bind GetNextAssertion and clean up state on disconnect/lock. */
    const void *origin;
    uint32_t channel;
} fido_sink_t;

void fido_init(void);
void fido_set_up_timeout_ms(uint32_t ms);
uint32_t fido_up_timeout_ms(void);

/* UI hooks invoked when a user-presence prompt starts/stops. */
typedef void (*fido_ui_show_fn)(const char *action, const char *rp,
                                const char *account);
typedef void (*fido_ui_hide_fn)(void);
typedef void (*fido_ui_refresh_fn)(void);
void fido_set_ui_hooks(fido_ui_show_fn show, fido_ui_hide_fn hide,
                       fido_ui_refresh_fn refresh);
void fido_on_transport_reset(const void *origin);

/* Load/wipe the credential store after vault unlock/lock. */
fido_store_load_result_t fido_load(void);
void fido_wipe(void);

/* Handle one complete CTAPHID CBOR payload (command byte + CBOR), one U2F
 * APDU (raw request APDU) or one BLE MSG payload (auto-detects CTAP2 vs APDU
 * by first byte). Returns false if another request is already pending. */
bool fido_handle_ctap2(const uint8_t *data, size_t len,
                       const fido_sink_t *sink);
bool fido_handle_u2f_apdu(const uint8_t *data, size_t len,
                          const fido_sink_t *sink);
bool fido_handle_message(const uint8_t *data, size_t len,
                         const fido_sink_t *sink);

bool fido_request_pending(void);
bool fido_has_active_session(void);
bool fido_user_presence_pending(void);
bool fido_user_presence_approve(void);
bool fido_user_presence_deny(void);
/* UI prompt generation: changes on every show/hide so a click captured on a
 * widget for a previous request cannot approve/deny a replacement request. */
uint32_t fido_prompt_generation(void);
bool fido_user_presence_approve_seq(uint32_t gen);
bool fido_user_presence_deny_seq(uint32_t gen);
bool fido_cancel_request(void);
void fido_tick(uint32_t now_ms);
uint32_t fido_user_presence_elapsed_ms(void);

typedef struct {
    bool loaded;
    bool pending;
    bool storage_error;
    uint32_t cred_count;
    uint32_t resident_count;
    uint32_t cred_writes;
    uint32_t counter_writes;
    bool pin_set;
    uint8_t pin_retries;
    bool pin_blocked;
    bool pin_power_cycle;
    bool pin_storage_error;
} fido_state_t;
void fido_get_state(fido_state_t *st);

/* On-device account picker for a multi-discoverable GetAssertion. While the
 * picker is pending, fido_user_presence_pending() is true and the prompt
 * layer displays the account list. */
bool fido_picker_pending(void);
uint8_t fido_picker_count(void);
bool fido_picker_label(uint8_t index, char *out, size_t cap);
bool fido_picker_select(uint8_t index);
bool fido_picker_cancel(void);
bool fido_picker_select_seq(uint32_t gen, uint8_t index);
bool fido_picker_cancel_seq(uint32_t gen);

/* On-device Security Key screen operations (require unlocked vault). */
fido_pin_result_t fido_set_pin_local(const char *pin);
fido_pin_result_t fido_change_pin_local(const char *current,
                                        const char *new_pin);
bool fido_delete_credential(uint32_t index);
bool fido_reset_local(void);

#endif /* FIDO_H */
