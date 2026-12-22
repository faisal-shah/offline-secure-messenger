#ifndef HAL_ID_H
#define HAL_ID_H

#include <stdint.h>

/* 48-bit device unique identifier source: eFuse base MAC on ESP32-S3,
 * persisted random bytes on the desktop simulator. */
void hal_device_uid_bytes(uint8_t out[6]);

#endif /* HAL_ID_H */
