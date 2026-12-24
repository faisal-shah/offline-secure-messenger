#ifndef USB_COMPOSITE_H
#define USB_COMPOSITE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "transport/transport.h"

/* USB-OTG composite device: CDC-ACM OSM protocol, HID keyboard, HID FIDO.
 * All TinyUSB calls are made on the USB task or the single app/UI task; the
 * functions below are safe from the app task (blocking waits are bounded). */
bool usb_composite_init(void);
bool usb_composite_active(void);
void usb_composite_poll(void);

bool usb_hid_ready(void);
bool usb_hid_send_report(const uint8_t report[8]);
bool usb_hid_caps_lock(void);

bool usb_fido_send_report(const uint8_t report[64]);

void usb_osm_init(transport_t *t, int slot);
void usb_osm_stop(transport_t *t, int slot);
void usb_osm_poll(transport_t *t, int slot);
bool usb_osm_send_raw(transport_t *t, int slot, uint16_t char_uuid,
                      const uint8_t *data, size_t len);
bool usb_osm_can_send(transport_t *t, int slot, size_t wire_bytes);

#endif /* USB_COMPOSITE_H */
