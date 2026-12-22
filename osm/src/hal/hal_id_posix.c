/* Desktop HAL: hardware ID is a random 6-byte value (persisted in device.json). */
#include "hal/hal_id.h"
#include "hal/hal_rng.h"

void hal_device_uid_bytes(uint8_t out[6])
{
    hal_random_bytes(out, 6);
    /* Make it look like a locally administered unicast MAC. */
    out[0] = (uint8_t)((out[0] | 0x02) & 0xFE);
}
