#ifndef FIDO_BLE_H
#define FIDO_BLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* FIDO BLE transport framing (FIDO Client to Authenticator Protocol BLE
 * binding, section 11.4.4/11.4.10):
 *   init fragment: [CMD bit7 set][HLEN][LLEN][data...]
 *   continuation:  [SEQ 0..0x7f][data...]
 *   response:      [STAT][HLEN][LLEN][data...]
 * Commands: PING 0x81, KEEPALIVE 0x82, MSG 0x83, CANCEL 0xBE, ERROR 0xBF.
 * This module is the host-testable framing layer; GATT service wiring is
 * separate. Singleton owned by the single app/UI task. */

#define FIDO_BLE_DEFAULT_MAX_FRAG 64
#define FIDO_BLE_CMD_PING         0x81
#define FIDO_BLE_CMD_KEEPALIVE    0x82
#define FIDO_BLE_CMD_MSG          0x83
#define FIDO_BLE_CMD_CANCEL       0xBE
#define FIDO_BLE_CMD_ERROR        0xBF

#define FIDO_BLE_ERR_INVALID_CMD  0x01
#define FIDO_BLE_ERR_INVALID_PAR  0x02
#define FIDO_BLE_ERR_INVALID_LEN  0x03
#define FIDO_BLE_ERR_INVALID_SEQ  0x04
#define FIDO_BLE_ERR_REQ_TIMEOUT  0x05
#define FIDO_BLE_ERR_BUSY         0x06
#define FIDO_BLE_ERR_OTHER        0x7F

typedef bool (*fido_ble_send_fn)(void *ctx, const uint8_t *frag, size_t len);

void fido_ble_init(uint16_t max_frag, fido_ble_send_fn send, void *ctx);
void fido_ble_on_fragment(const uint8_t *frag, size_t len);
void fido_ble_tick(uint32_t now_ms);
void fido_ble_reset(void);
void fido_ble_set_max_frag(uint16_t max_frag);
bool fido_ble_rx_active(void);

#endif /* FIDO_BLE_H */
