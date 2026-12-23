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
 * linear perceived-brightness curve). The user-selectable active brightness
 * defaults to 65%; dim is derived from it and stays below active. */
#define HAL_POWER_BRIGHTNESS_DEFAULT 65
#define HAL_POWER_BRIGHTNESS_MIN     5
#define HAL_POWER_BRIGHTNESS_MAX     100
#define HAL_POWER_BRIGHTNESS_DIM     15
#define HAL_POWER_BRIGHTNESS_OFF     0

/* Dim level for a user-selected active brightness: scales down with it,
 * never exceeds the historical 15%, and is always below active. */
static inline int hal_power_dim_brightness(int active)
{
    int dim = (active * HAL_POWER_BRIGHTNESS_DIM +
               HAL_POWER_BRIGHTNESS_DEFAULT / 2) /
              HAL_POWER_BRIGHTNESS_DEFAULT;
    if (dim > HAL_POWER_BRIGHTNESS_DIM) dim = HAL_POWER_BRIGHTNESS_DIM;
    if (dim < 2) dim = 2;
    if (dim >= active) dim = active > 2 ? active - 1 : 1;
    return dim;
}

void hal_power_init(void);
/* True when the target has a controllable display/backlight and the shared
 * app should auto-dim/off. The desktop simulator and QEMU stubs return false
 * unless explicitly enabled for a test. */
bool hal_power_screen_supported(void);
void hal_power_set_screen(hal_screen_state_t state);
hal_screen_state_t hal_power_get_screen(void);
/* Set the active (fully-on) backlight brightness, clamped to MIN..MAX.
 * Applies immediately when the screen is ON or DIM; OFF stays dark. */
void hal_power_set_brightness(int percent);
/* Current effective backlight percent for the active screen state
 * (0 off, dim level while dimmed, active level while on). */
int hal_power_brightness_percent(void);
const char *hal_power_screen_name(hal_screen_state_t state);

#endif /* HAL_POWER_H */
