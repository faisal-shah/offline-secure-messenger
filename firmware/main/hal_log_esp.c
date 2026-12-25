/* ESP-IDF logging backend for the OSM HAL (USB Serial/JTAG console). */
#include "hal/hal_log.h"
#include "usb_mode.h"
#include "esp_log.h"

void hal_log(const char *context, const char *msg)
{
    if (usb_mode_is_active()) return;
    ESP_LOGI("OSM", "%s: %.120s", context ? context : "", msg ? msg : "");
}
