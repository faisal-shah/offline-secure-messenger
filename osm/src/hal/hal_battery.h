#ifndef HAL_BATTERY_H
#define HAL_BATTERY_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool     valid;
    uint16_t millivolts;
    uint8_t  percent;
} hal_battery_status_t;

/* Read the battery voltage/charge estimate. Returns false and sets valid=false
 * when no plausible battery reading is available (desktop simulator without
 * OSM_BATTERY_PERCENT, QEMU, or ADC read failure). */
bool hal_battery_read(hal_battery_status_t *out);

#endif /* HAL_BATTERY_H */
