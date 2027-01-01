#ifndef BLE_SESSION_H
#define BLE_SESSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Portable BLE GATT session/link state used by the NimBLE backend and
 * exercised by host tests with synthetic callback sequences. No NimBLE or
 * RTOS types belong here; the backend owns locking and controller calls. */
#define BLE_SESSION_MAX_CLIENTS 4
#define BLE_SESSION_HANDLE_NONE 0xFFFFu
#define BLE_SESSION_MTU_DEFAULT 23u
#define BLE_SESSION_MTU_REQUIRED 203u
#define BLE_SESSION_WRITE_MAX 244u

typedef struct {
    bool used;
    uint16_t conn_handle;
    uint32_t generation;
    uint16_t mtu;
    bool subscribed;
    bool connected_notified;
    /* Connection-interval policy: desired (app request) vs applied (last
     * successful controller update). Initial state before the first update is
     * params_initialized=false. */
    bool fast_desired;
    bool fast_applied;
    bool params_initialized;
    bool params_requested;
    bool params_submitted;
    bool params_retry;
    bool params_fast;
} ble_session_slot_t;

typedef struct {
    ble_session_slot_t slots[BLE_SESSION_MAX_CLIENTS];
    uint32_t next_generation;
} ble_session_table_t;

typedef enum {
    BLE_SESSION_EVT_CONNECT = 1,
    BLE_SESSION_EVT_DISCONNECT = 2,
} ble_session_evt_type_t;

/* State notification snapshot. The MTU is captured when the event is queued
 * so apply_connect_event never derives stream bounds from a reused slot. */
typedef struct {
    uint8_t type;
    uint8_t slot;
    uint16_t conn_handle;
    uint32_t generation;
    uint16_t mtu;
} ble_session_evt_t;

/* App-visible accepted connection identity (mirrors transport_client state). */
typedef struct {
    bool connected;
    int slot;
    uint16_t conn_handle;
    uint32_t generation;
} ble_session_link_t;

void ble_session_init(ble_session_table_t *table);
void ble_session_clear(ble_session_table_t *table);
int ble_session_find(const ble_session_table_t *table, uint16_t conn_handle);
/* Find the handle's slot or allocate a new generation/default-MTU slot. */
int ble_session_ensure(ble_session_table_t *table, uint16_t conn_handle);
bool ble_session_snapshot(const ble_session_table_t *table, int slot,
                          uint16_t *conn_handle, uint32_t *generation,
                          uint16_t *mtu);
bool ble_session_set_mtu(ble_session_table_t *table, int slot,
                         uint16_t conn_handle, uint16_t mtu);
bool ble_session_set_subscribed(ble_session_table_t *table, int slot,
                                uint16_t conn_handle, bool subscribed);
/* Mark TX subscribed; returns true when a connection may be announced (valid
 * subscribed + MTU) and fills a CONNECT event snapshot. */
bool ble_session_ready_connect(ble_session_table_t *table, int slot,
                               ble_session_evt_t *evt);
/* Clear TX subscription. Returns true and fills DISCONNECT when the app had
 * been told the slot was connected. */
bool ble_session_unsubscribe(ble_session_table_t *table, int slot,
                             uint16_t conn_handle, ble_session_evt_t *evt);
/* Free a slot on GAP disconnect. Returns true if the handle matched a live
 * slot; *notify + *evt report whether the app-connected session ended. */
bool ble_session_free_slot(ble_session_table_t *table, int slot,
                           uint16_t conn_handle, bool *notify,
                           ble_session_evt_t *evt);

/* Validate an app state event against the live slot (connect) or against the
 * app link identity (disconnect). Stale events for a replaced connection or
 * an unready slot are rejected. */
bool ble_session_apply_connect_event(const ble_session_table_t *table,
                                     const ble_session_evt_t *evt,
                                     ble_session_link_t *link,
                                     uint16_t *mtu_out);
bool ble_session_apply_disconnect_event(const ble_session_evt_t *evt,
                                        ble_session_link_t *link);
bool ble_session_rx_valid(const ble_session_link_t *link,
                          uint8_t slot, uint16_t conn_handle,
                          uint32_t generation);
/* True when an outgoing notification of wire_len bytes is allowed: live slot
 * matches the app link identity, TX is subscribed, the connection is ready,
 * and ATT MTU has room for opcode + handle + wire_len. */
bool ble_session_send_ok(const ble_session_table_t *table,
                         const ble_session_link_t *link,
                         int slot, uint16_t conn_handle,
                         uint32_t generation, size_t wire_len);

/* Per-connection interval policy. set_fast records the client's desired
 * interval mode; begin_params starts one controller update if needed;
 * conn_update records the result and asks for a retry only when a request
 * failed to reach the current desired mode (or desired changed in flight). */
void ble_session_set_fast(ble_session_table_t *table, int slot, bool enable);
bool ble_session_begin_params(ble_session_table_t *table, int slot,
                              uint16_t *conn_handle, bool *fast);
void ble_session_params_submitted(ble_session_table_t *table, int slot,
                                  uint16_t conn_handle);
void ble_session_params_failed(ble_session_table_t *table, int slot,
                               uint16_t conn_handle, bool procedure_active);
bool ble_session_conn_update(ble_session_table_t *table, int slot,
                             uint16_t conn_handle, int status,
                             uint16_t *retry_handle, bool *retry_fast);

#endif /* BLE_SESSION_H */
