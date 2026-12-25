#ifndef FIDO_TRANSPORT_ESP_H
#define FIDO_TRANSPORT_ESP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Firmware-side FIDO transport sinks called by the shared app core:
 *   BLE FIDO GATT 0xFFFD -> ble_fido_send_frag()
 *   USB FIDO HID (TinyUSB) -> usb_fido_send_report()
 * Both run on the single app/LVGL task. */
bool fw_fido_ble_send_frag(const uint8_t *frag, size_t len);
bool fw_fido_hid_send_report(const uint8_t report[64]);
/* Drain queued USB FIDO reports / OSM USB protocol work on the app task. */
void fw_transport_poll(void);

#endif /* FIDO_TRANSPORT_ESP_H */
