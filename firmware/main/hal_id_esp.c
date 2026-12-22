/* ESP-IDF HAL: device UID comes from the ESP32-S3 factory base MAC (eFuse). */
#include "hal/hal_id.h"

#include "esp_mac.h"
#include "esp_random.h"

void hal_device_uid_bytes(uint8_t out[6])
{
    if (esp_read_mac(out, ESP_MAC_BASE) != ESP_OK) {
        esp_fill_random(out, 6);
        out[0] = (uint8_t)((out[0] | 0x02) & 0xFE);
    }
}
