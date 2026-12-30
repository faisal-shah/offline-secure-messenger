#ifndef USB_MODE_H
#define USB_MODE_H

#include <stdbool.h>
#include <stdint.h>

/* USB-OTG composite boot mode management.
 *
 * The ESP32-S3 native USB PHY (GPIO19/20) is shared by USB-Serial/JTAG and
 * USB-OTG. Dev firmware boots USB-Serial/JTAG unless a one-shot NVS flag is
 * armed (cleared at early boot before USB init). One-shot mode carries an
 * inactivity timeout that reboots into normal USB-Serial/JTAG mode; production
 * builds may default USB-OTG on. */

/* Call after NVS init and before USB/board initialization: consumes (clears)
 * the one-shot flag and returns whether USB-OTG mode is active for this boot. */
bool usb_mode_boot_check(void);
bool usb_mode_is_active(void);
/* True while a USB host is attached/mounted in composite mode (the USB
 * no-light-sleep PM lock is held only during that window). */
bool usb_mode_is_attached(void);
void usb_mode_set_attached(bool attached);
bool usb_mode_is_one_shot(void);
uint32_t usb_mode_timeout_ms(void);
/* Write the one-shot NVS flag (seconds, 30..3600); caller resets the device. */
bool usb_mode_arm_one_shot(uint32_t seconds);
/* Clear the pending one-shot NVS flag. */
bool usb_mode_disarm(void);
/* Whether a one-shot NVS flag is currently stored (pending or active). */
bool usb_mode_is_armed(void);
/* Switch the shared PHY to USB-OTG, install TinyUSB, arm timeout watchdog.
 * Returns true when USB-OTG composite initialized and owns the PHY. */
bool usb_mode_start_after_app(void);
/* Reset the inactivity timeout (host/USB activity). */
void usb_mode_note_activity(void);

#endif /* USB_MODE_H */
