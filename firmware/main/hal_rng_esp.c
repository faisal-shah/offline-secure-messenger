/* ESP32-S3 hardware RNG backend for the OSM HAL. */
#include "hal/hal_rng.h"
#include "esp_random.h"

void hal_random_bytes(void *buf, size_t len)
{
    esp_fill_random(buf, len);
}
