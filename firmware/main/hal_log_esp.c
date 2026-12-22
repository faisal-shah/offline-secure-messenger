/* ESP-IDF logging backend for the OSM HAL (USB Serial/JTAG console). */
#include "hal/hal_log.h"
#include "esp_log.h"

void hal_log(const char *context, const char *msg)
{
    ESP_LOGI("OSM", "%s: %.120s", context ? context : "", msg ? msg : "");
}
