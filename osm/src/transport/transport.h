#ifndef TRANSPORT_H
#define TRANSPORT_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/**
 * Transport layer — abstract interface for sending/receiving data
 * between the OSM and Companion App(s).
 *
 * Desktop simulator: TCP (OSM listens, CA connects)
 * Hardware: BLE GATT
 */

#define TRANSPORT_BLE_MAX_CLIENTS 4
/* Slots 0..3 are BLE clients; slot 4 is the optional firmware USB CDC client. */
#define TRANSPORT_MAX_CLIENTS  5
#define TRANSPORT_USB_CLIENT_IDX 4
#define TRANSPORT_MTU          200   /* BLE-realistic MTU for payload */
#define TRANSPORT_MAX_MSG_SIZE 4096  /* Max reassembled message */
#define TRANSPORT_DEFAULT_PORT 19200

/* Fragmentation flags */
#define FRAG_FLAG_START  0x01
#define FRAG_FLAG_END    0x02
#define FRAG_FLAG_ACK    0x04

/* BLE GATT characteristic UUIDs (as 16-bit short IDs) */
#define CHAR_UUID_TX      0xFE02  /* OSM → CA (Notify) */
#define CHAR_UUID_RX      0xFE03  /* CA → OSM (Write) */
#define CHAR_UUID_STATUS  0xFE04
#define CHAR_UUID_INFO    0xFE05
#define CHAR_UUID_FW      0xFE06  /* CA → OSM binary firmware stream */

/* Client connection state */
typedef enum {
    CLIENT_DISCONNECTED = 0,
    CLIENT_CONNECTED,
} client_state_t;

typedef struct {
    client_state_t  state;
    char            name[32];

    /* Reassembly buffer for incoming fragments (common to all transports) */
    uint8_t         rx_buf[TRANSPORT_MAX_MSG_SIZE];
    size_t          rx_len;
    size_t          rx_expected_len;
    uint16_t        rx_expected_seq;
    bool            rx_active;
    /* Per-client binary stream capabilities, set by the transport backend
     * when a client connects (max_frame includes the 4-byte stream header;
     * stream_window is the unacknowledged byte window offered to the host). */
    size_t          stream_max_frame;
    size_t          stream_window;

#ifdef TRANSPORT_TCP
    /* TCP-specific */
    int             fd;
    uint8_t         tcp_buf[TRANSPORT_MAX_MSG_SIZE + 16];
    size_t          tcp_buf_len;
#define TRANSPORT_TX_BUF_SIZE (TRANSPORT_MAX_MSG_SIZE + 2 * TRANSPORT_MTU + 64)
    uint8_t         tx_buf[TRANSPORT_TX_BUF_SIZE];
    size_t          tx_len;
#endif
} transport_client_t;

/* ACK message ID: first 8 bytes of SHA-512 of reassembled payload */
#define TRANSPORT_ACK_ID_LEN  8

/* Callbacks */
typedef void (*transport_on_connect_cb)(int client_idx);
typedef void (*transport_on_disconnect_cb)(int client_idx);
/* Return true when the message was accepted/handled (send transport ACK);
 * false asks the sender to keep the item queued and retry after reconnect
 * (e.g. transient storage/queue-full conditions). */
typedef bool (*transport_on_message_cb)(int client_idx, uint16_t char_uuid,
                                       const uint8_t *data, size_t len);
typedef void (*transport_on_ack_cb)(int client_idx,
                                    const uint8_t msg_id[TRANSPORT_ACK_ID_LEN]);
/* Raw bulk frame on a dedicated stream characteristic (binary firmware
 * update data). The callback must copy/consume the frame synchronously. */
typedef void (*transport_on_stream_cb)(int client_idx, uint16_t char_uuid,
                                       const uint8_t *data, size_t len);

typedef struct {
    transport_on_connect_cb    on_connect;
    transport_on_disconnect_cb on_disconnect;
    transport_on_message_cb    on_message;
    transport_on_ack_cb        on_ack;
    transport_on_stream_cb     on_stream;
} transport_callbacks_t;

typedef struct {
    bool                running;
    transport_client_t  clients[TRANSPORT_MAX_CLIENTS];
    transport_callbacks_t callbacks;

#ifdef TRANSPORT_TCP
    /* TCP-specific */
    int                 server_fd;
    uint16_t            port;
#endif
    /* Advertised / INFO characteristic device name (UTF-8, NUL-terminated) */
    char                device_name[32];
} transport_t;

/* Initialize transport (does not start listening) */
void transport_init(transport_t *t, uint16_t port);

/* Start listening for connections */
bool transport_start(transport_t *t);

/* Stop transport and close all connections */
bool transport_stop(transport_t *t);

/* Poll for new connections and incoming data (non-blocking) */
void transport_poll(transport_t *t);

/* Send raw data to a client on a specific characteristic */
bool transport_send_raw(transport_t *t, int client_idx,
                        uint16_t char_uuid,
                        const uint8_t *data, size_t len);

/* Return true if the backend can accept a complete message of wire_bytes
 * without partial enqueueing (TCP uses a bounded per-client TX buffer). */
bool transport_can_send(transport_t *t, int client_idx, size_t wire_bytes);

/* Send a message with fragmentation */
bool transport_send_message(transport_t *t, int client_idx,
                            uint16_t char_uuid,
                            const uint8_t *data, size_t len);

/* Send a message to all connected clients */

/* Get number of connected clients */
int transport_connected_count(const transport_t *t);

/* Set callbacks */
void transport_set_callbacks(transport_t *t, transport_callbacks_t cbs);

/* Set the device name exposed via BLE INFO / advertising */
void transport_set_device_name(transport_t *t, const char *name);
/* Backend hook to refresh GAP/scan-response name after a rename. */
void transport_refresh_device_name(transport_t *t);

/* Firmware NimBLE session diagnostics for dev console (returns false on
 * non-NimBLE backends). */
bool transport_ble_debug_state(char *out, size_t out_len);

/* Request a low-latency/high-throughput BLE connection interval for one
 * client (the firmware-update initiator) while its transfer is active.
 * Per-client on firmware NimBLE; no-op on TCP, QEMU and BlueZ backends. */
void transport_set_fast_link(transport_t *t, int client_idx, bool enable);

/* Screen-off power-saving profile for BLE advertising. When `enabled` is
 * true, firmware NimBLE uses a slow advertising interval; `advertise` false
 * stops advertising entirely while no paired host can reconnect (and resumes
 * it when called again with true). No-op on TCP, QEMU and BlueZ backends. */
void transport_set_power_saving(transport_t *t, bool enabled, bool adv_enable);

/* Compute message ID (first 8 bytes of SHA-512 of payload) */
void transport_compute_msg_id(const uint8_t *data, size_t len,
                              uint8_t out[TRANSPORT_ACK_ID_LEN]);

/* Send an ACK for a received message */
bool transport_send_ack(transport_t *t, int client_idx,
                        const uint8_t msg_id[TRANSPORT_ACK_ID_LEN]);

/* Process a received fragment — shared reassembly logic for all backends */
void transport_process_fragment(transport_t *t, int client_idx,
                                uint16_t char_uuid,
                                const uint8_t *data, size_t len);

/* Dispatch one raw binary stream frame (no reassembly or transport ACK). */
void transport_process_stream(transport_t *t, int client_idx,
                              uint16_t char_uuid,
                              const uint8_t *data, size_t len);

#endif /* TRANSPORT_H */
