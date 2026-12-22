#ifndef HAL_SECRET_H
#define HAL_SECRET_H

#include <stdbool.h>
#include <stdint.h>

/* Return a stable 32-byte device root secret.
 * Firmware uses an eFuse HMAC-upstream key in production; development builds
 * fall back to a random key in NVS so no fuses need be burned. Desktop emulates
 * it with a per-working-directory key file. */
bool hal_device_root_key(uint8_t out[32]);

#endif /* HAL_SECRET_H */
