/* ESP32-S3 firmware HID keyboard scaffolding (stub).
 *
 * No HID transport is enabled in the current firmware: output stays
 * unavailable so the shared UI reports "No keyboard connected". The concrete
 * backends are intentionally isolated behind hal_hid.h:
 *   - BLE HOGP peripheral over NimBLE (HID service 0x1812 + report map,
 *     encrypted/bonded link) alongside the existing OSM GATT service.
 *   - USB HID device over USB-OTG (conflicts with the native USB-Serial/JTAG
 *     controller used for flashing/JTAG/console on GPIO19/20; requires a
 *     dedicated build variant and TinyUSB/esp_tinyusb component).
 * See docs/PASSWORD_MANAGER_EXPLORATION.md for feasibility and security plan.
 */
#include "hal/hal_hid.h"

void hal_hid_init(void)
{
}

bool hal_hid_available(void)
{
    return false;
}

const char *hal_hid_sink_name(void)
{
    return "none";
}

hal_hid_result_t hal_hid_type_text(const char *text)
{
    (void)text;
    return HAL_HID_NO_SINK;
}

void hal_hid_clear_recorded(void)
{
}
