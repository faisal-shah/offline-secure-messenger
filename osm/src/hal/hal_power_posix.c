/* Desktop/QEMU-style power HAL stub: tracks screen state and brightness for
 * tests/debug. Auto screen power management is opt-in with
 * OSM_SCREEN_POWER=1 so normal simulator runs and screenshot tests are
 * unaffected. */
#include "hal_power.h"
#include <stdlib.h>
#include <string.h>

static hal_screen_state_t s_state = HAL_SCREEN_ON;
static int s_active_brightness = HAL_POWER_BRIGHTNESS_DEFAULT;
static bool s_supported;

void hal_power_init(void)
{
    const char *env = getenv("OSM_SCREEN_POWER");
    s_supported = env && env[0] && strcmp(env, "0") != 0;
    s_state = HAL_SCREEN_ON;
}

bool hal_power_screen_supported(void)
{
    return s_supported;
}

void hal_power_set_screen(hal_screen_state_t state)
{
    if (state < HAL_SCREEN_OFF || state > HAL_SCREEN_ON)
        state = HAL_SCREEN_ON;
    s_state = state;
}

hal_screen_state_t hal_power_get_screen(void)
{
    return s_state;
}

void hal_power_set_brightness(int percent)
{
    if (percent < HAL_POWER_BRIGHTNESS_MIN) percent = HAL_POWER_BRIGHTNESS_MIN;
    if (percent > HAL_POWER_BRIGHTNESS_MAX) percent = HAL_POWER_BRIGHTNESS_MAX;
    s_active_brightness = percent;
}

int hal_power_brightness_percent(void)
{
    switch (s_state) {
    case HAL_SCREEN_OFF: return HAL_POWER_BRIGHTNESS_OFF;
    case HAL_SCREEN_DIM: return hal_power_dim_brightness(s_active_brightness);
    default:             return s_active_brightness;
    }
}

const char *hal_power_screen_name(hal_screen_state_t state)
{
    switch (state) {
    case HAL_SCREEN_OFF: return "off";
    case HAL_SCREEN_DIM: return "dim";
    default:             return "on";
    }
}
