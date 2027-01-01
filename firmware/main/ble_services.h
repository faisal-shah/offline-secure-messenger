#ifndef BLE_SERVICES_H
#define BLE_SERVICES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Additional NimBLE GATT services on the same peripheral as the OSM transport:
 *   HID over GATT (0x1812) keyboard input/output
 *   FIDO2 / U2F BLE authenticator service (0xFFFD)
 *   Device Information (0x180A)
 * HOGP and FIDO characteristics require an encrypted bonded connection. */

struct ble_gap_event;

/* Register services during transport GATT initialization (before host starts). */
int ble_services_gatt_add(void);
/* Clear runtime state; called on transport stop/start. */
void ble_services_reset(void);
/* NimBLE host reset: clear all connection/owner state and ask the app poll
 * to cancel any in-progress FIDO BLE request (runs on the NimBLE host task). */
void ble_services_on_reset(void);
/* Forward GAP events (connect/disconnect/encrypt/subscribe/repeat pairing). */
void ble_services_on_gap_event(const struct ble_gap_event *event);
/* Drain queued FIDO BLE fragments on the app/UI task. Call from transport_poll. */
void ble_services_poll(void);

/* HID keyboard backend (used by hal_hid_esp.c). */
bool ble_hid_ready(void);
bool ble_hid_send_report(const uint8_t report[8]);
bool ble_hid_caps_lock(void);

/* FIDO BLE transport receive callback from ble_fido_send_frag -> notifications. */
bool ble_fido_send_frag(const uint8_t *frag, size_t len);
bool ble_fido_available(void);

/* Test/debug: true when at least one encrypted bonded peer is active. */
bool ble_services_secure_peer_count(uint32_t *out_count);

/* Screen-off scheduling: true while any BLE service connection exists, and
 * true while FIDO RX/request state needs the fast app-tick cadence. */
bool ble_services_connected(void);
bool ble_services_fast_tick_needed(void);

#endif /* BLE_SERVICES_H */
