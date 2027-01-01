#ifndef PEER_H
#define PEER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "crypto.h"

/* Direct device-to-device nearby contact exchange (BLE central/peripheral on
 * firmware; simulated transport hooks on desktop builds). */
#define PEER_WIRE_MAGIC0 'O'
#define PEER_WIRE_MAGIC1 'P'
#define PEER_WIRE_VERSION 1
#define PEER_WIRE_NAME_FIELD 32
#define PEER_WIRE_ID_FIELD 24
#define PEER_WIRE_SIZE 104

typedef struct __attribute__((packed)) {
    uint8_t magic[2];                 /* 'O','P' */
    uint8_t version;                  /* PEER_WIRE_VERSION */
    uint8_t type;                     /* PEER_TYPE_REQUEST/RESPONSE */
    uint8_t status;                   /* request: 0; response: peer_status_t */
    uint8_t name_len;                 /* 1..NAME_FIELD-1 */
    uint8_t id_len;                   /* 1..ID_FIELD-1 */
    uint8_t reserved;                 /* must be 0 */
    uint8_t nonce[8];                 /* request/response correlation */
    uint8_t pubkey[CRYPTO_PUBKEY_BYTES];
    char name[PEER_WIRE_NAME_FIELD];
    char device_id[PEER_WIRE_ID_FIELD];
} peer_wire_t;

typedef enum {
    PEER_TYPE_REQUEST = 1,
    PEER_TYPE_RESPONSE = 2
} peer_wire_type_t;

typedef enum {
    PEER_STATUS_OK = 0,
    PEER_STATUS_DENIED = 1,
    PEER_STATUS_BUSY = 2,
    PEER_STATUS_FULL = 3,
    PEER_STATUS_STORAGE = 4,
    PEER_STATUS_BAD = 5,
    PEER_STATUS_TIMEOUT = 6,
    PEER_STATUS_PENDING = 7,
    /* Established duplicate on responder: identity-bearing reply, no prompt. */
    PEER_STATUS_EXISTS = 8
} peer_status_t;

typedef enum {
    PEER_STATE_IDLE = 0,
    PEER_STATE_SCANNING,
    PEER_STATE_SCAN_DONE,
    PEER_STATE_CONNECTING,
    PEER_STATE_DISCOVERING,
    PEER_STATE_SENDING,
    PEER_STATE_WAITING,
    PEER_STATE_SUCCESS,
    PEER_STATE_FAILED
} peer_state_t;

typedef enum {
    PEER_PROMPT_NONE = 0,
    PEER_PROMPT_PENDING,
    PEER_PROMPT_RESULT
} peer_prompt_state_t;

#define PEER_MAX_CANDIDATES 12
typedef struct {
    uint8_t addr[6];
    uint8_t addr_type;
    char    name[PEER_WIRE_NAME_FIELD];
    int8_t  rssi;
    uint8_t name_complete;
} peer_candidate_t;

/* Core lifecycle (called by app.c on the app/LVGL task). */
void peer_poll(void);
void peer_on_lock(void);
bool peer_is_busy(void);
uint32_t peer_generation(void);

/* Initiator UI/actions. */
bool app_peer_start_scan(void);
void app_peer_stop_scan(void);
bool app_peer_scanning(void);
peer_state_t app_peer_state(void);
const char *app_peer_error(void);
const char *app_peer_result_name(void);
const char *app_peer_result_id(void);
const char *app_peer_result_code(void);
bool app_peer_result_matched_existing(void);
bool app_peer_result_matched_added(void);
bool app_peer_result_cleanup_failed(void);
uint32_t app_peer_candidate_count(void);
const peer_candidate_t *app_peer_candidate(uint32_t index);
bool app_peer_connect_candidate(uint32_t index);
void app_peer_cancel_initiator(void);

/* Responder prompt (top-layer modal on any screen). */
peer_prompt_state_t app_peer_prompt_state(void);
uint32_t app_peer_prompt_sequence(void);
bool app_peer_prompt_pending(void);
const char *app_peer_prompt_name(void);
const char *app_peer_prompt_id(void);
const char *app_peer_prompt_result_name(void);
const char *app_peer_prompt_code(void);
bool app_peer_prompt_name_conflict(void);
bool app_peer_prompt_cleanup_failed(void);
int app_peer_prompt_status(void);
bool app_peer_prompt_approve(void);
void app_peer_prompt_deny(void);
void app_peer_prompt_dismiss(void);

/* Build a status-only response frame (no identity fields) for non-OK statuses;
 * shared with firmware GATT callback for initial PENDING/BAD values. */
void peer_fill_response_wire(peer_wire_t *resp, uint8_t status,
                             const uint8_t nonce[8]);

/* Platform interface: implemented by firmware/main/peer_ble_nimble.c on MCU
 * builds and by the simulator stub in peer.c on desktop builds. */
bool peer_platform_available(void);
bool peer_platform_start_scan(void);
void peer_platform_stop_scan(void);
bool peer_platform_connect(const uint8_t addr[6], uint8_t addr_type);
const char *peer_platform_last_error(void);
void peer_platform_disconnect(void);
bool peer_platform_write(const uint8_t *data, size_t len);
bool peer_platform_read(void);
bool peer_platform_set_response(const uint8_t *data, size_t len);
bool peer_platform_requester_connected(const uint8_t nonce[8]);
void peer_platform_poll(void);

/* Platform -> core callbacks (must run on the app task via peer_platform_poll). */
void peer_on_scan_result(const uint8_t addr[6], uint8_t addr_type,
                         const char *name, int rssi, bool name_complete);
void peer_on_scan_complete(void);
void peer_on_connected(bool ok);
void peer_on_service_ready(bool ok);
void peer_on_write_done(bool ok, bool busy);
void peer_on_read_result(int status, const uint8_t *data, size_t len);
void peer_on_disconnected(void);
void peer_on_link_lost(void);
void peer_on_scan_failed(const char *msg);
void peer_on_remote_request(const uint8_t *data, size_t len);
void peer_on_requester_disconnected(void);

#ifndef OSM_MCU_BUILD
/* Desktop test harness hooks (simulated remote peer). */
void peer_sim_found(const char *name, int rssi, bool name_complete);
void peer_sim_scan_complete(void);
void peer_sim_set_response_fail(bool fail);
bool peer_sim_set_peer(int status, const char *name, const char *id,
                       const char *pubkey_b64);
void peer_sim_set_fail(bool connect_fail, bool ready_fail);
void peer_sim_set_requester_connected(bool connected);
void peer_sim_remote_request(const char *name, const char *id,
                             const char *pubkey_b64);
bool peer_sim_get_response(int *status, char *name, size_t name_len,
                           char *id, size_t id_len, bool *own_key);
void peer_sim_disconnect(bool requester);
void peer_sim_link_lost(void);
#endif

#endif /* PEER_H */
