#ifndef HAL_HID_H
#define HAL_HID_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Hardware-agnostic HID keyboard output seam.
 *
 * hal_hid_type_text() types plaintext as host keyboard keystrokes when a
 * HID sink is connected. Desktop builds use a fake sink that records the
 * exact text for tests/debug commands; firmware currently links a stub
 * implementation (see docs/PASSWORD_MANAGER_EXPLORATION.md for the proposed
 * NimBLE HOGP and USB-OTG backends). Callers must only invoke this while the
 * vault is unlocked and on explicit user presence (long-press). */
#define HAL_HID_MAX_TYPE_LEN 512

typedef enum {
    HAL_HID_OK = 0,
    HAL_HID_NO_SINK,
    HAL_HID_ERR_EMPTY,
    HAL_HID_ERR_TOO_LONG,
    HAL_HID_ERR_IO,
    HAL_HID_ERR_UNSUPPORTED,
} hal_hid_result_t;

/* Initialize the HAL/sink (desktop reads OSM_SIM_HID=0 to start disconnected). */
void hal_hid_init(void);
/* True when a keyboard/HID sink is connected and able to accept text. */
bool hal_hid_available(void);
/* Stable sink description: "simulator", "ble-hogp", "usb-hid" or "none". */
const char *hal_hid_sink_name(void);
/* Type text as keyboard keystrokes. Returns HAL_HID_OK on success. */
hal_hid_result_t hal_hid_type_text(const char *text);
/* Wipe any recorded/queued text (called on lock, erase and teardown). */
void hal_hid_clear_recorded(void);

#ifndef OSM_MCU_BUILD
/* Desktop simulator test/debug hooks for the fake HID sink. */
void hal_hid_sim_set_connected(bool connected);
bool hal_hid_sim_is_connected(void);
uint32_t hal_hid_sim_send_count(void);
const char *hal_hid_sim_recorded_text(size_t *out_len);
#endif

#endif /* HAL_HID_H */
