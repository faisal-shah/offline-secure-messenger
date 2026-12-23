#ifndef HAL_POWER_H
#define HAL_POWER_H

#include <stdbool.h>
#include <stdint.h>

/* Display/backlight power states managed by the shared app. */
typedef enum {
    HAL_SCREEN_OFF = 0,
    HAL_SCREEN_DIM = 1,
    HAL_SCREEN_ON  = 2,
} hal_screen_state_t;

/* Backlight duty percentages (the panel driver squares them for a more
 * linear perceived-brightness curve). */
#define HAL_POWER_BRIGHTNESS_ON  65
#define HAL_POWER_BRIGHTNESS_DIM 15
#define HAL_POWER_BRIGHTNESS_OFF 0

void hal_power_init(void);
/* True when the target has a controllable display/backlight and the shared
 * app should auto-dim/off. The desktop simulator and QEMU stubs return false
 * unless explicitly enabled for a test. */
bool hal_power_screen_supported(void);
void hal_power_set_screen(hal_screen_state_t state);
hal_screen_state_t hal_power_get_screen(void);
int hal_power_brightness_percent(void);
const char *hal_power_screen_name(hal_screen_state_t state);

#endif /* HAL_POWER_H */
