/* ESP32-S3 ES3C35P display/backlight/amplifier power control.
 * Backlight GPIO41 is active HIGH (LEDC), panel sleep is DISPOFF/DISPON
 * through the ST77922 driver, and the SC8002B speaker amp shutdown GPIO1 is
 * active LOW so it is held HIGH to keep the unused amplifier off. */
#include "hal/hal_power.h"
#include "hal/hal_log.h"
#include "osm_board.h"
#include "osm_board_pins.h"

#include "sdkconfig.h"

#if CONFIG_OSM_QEMU_TEST

static hal_screen_state_t s_state = HAL_SCREEN_ON;
static int s_active_brightness = HAL_POWER_BRIGHTNESS_DEFAULT;

void hal_power_init(void)
{
    hal_power_set_screen(HAL_SCREEN_ON);
}

bool hal_power_screen_supported(void)
{
    return false;
}

bool hal_power_set_screen(hal_screen_state_t state)
{
    if (state < HAL_SCREEN_OFF || state > HAL_SCREEN_ON)
        state = HAL_SCREEN_ON;
    s_state = state;
    return true;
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

#else

#include "driver/gpio.h"
#include "esp_pm.h"

static hal_screen_state_t s_state = HAL_SCREEN_ON;
static int s_active_brightness = HAL_POWER_BRIGHTNESS_DEFAULT;
static bool s_initialized;
#if CONFIG_PM_ENABLE
static esp_pm_lock_handle_t s_screen_lock;
static bool s_screen_lock_held;

/* Keep the APB clock/LEDC PWM running and avoid automatic light sleep while
 * the backlight is on (a frozen PWM output would flicker the panel). Light
 * sleep is allowed again once the screen is fully off. */
static void screen_no_light_sleep(bool hold)
{
    if (!s_screen_lock) return;
    if (hold && !s_screen_lock_held) {
        if (esp_pm_lock_acquire(s_screen_lock) == ESP_OK)
            s_screen_lock_held = true;
        else
            hal_log("Power", "Screen PM lock acquire failed");
    } else if (!hold && s_screen_lock_held) {
        esp_pm_lock_release(s_screen_lock);
        s_screen_lock_held = false;
    }
}
#else
static void screen_no_light_sleep(bool hold)
{
    (void)hold;
}
#endif

static int effective_brightness(hal_screen_state_t state)
{
    switch (state) {
    case HAL_SCREEN_OFF: return HAL_POWER_BRIGHTNESS_OFF;
    case HAL_SCREEN_DIM: return hal_power_dim_brightness(s_active_brightness);
    default:             return s_active_brightness;
    }
}

void hal_power_init(void)
{
    const gpio_config_t amp_cfg = {
        .pin_bit_mask = 1ULL << OSM_AMP_ENABLE,
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    if (gpio_config(&amp_cfg) != ESP_OK) {
        hal_log("Power", "Speaker amp GPIO init failed");
    } else if (gpio_set_level(OSM_AMP_ENABLE, 1) != ESP_OK) {
        hal_log("Power", "Speaker amp shutdown failed");
    }

#if CONFIG_PM_ENABLE
    if (!s_screen_lock) {
        if (esp_pm_lock_create(ESP_PM_NO_LIGHT_SLEEP, 0, "osm_screen",
                               &s_screen_lock) != ESP_OK) {
            s_screen_lock = NULL;
            hal_log("Power", "Screen PM lock create failed");
        }
    }
#endif
    s_state = HAL_SCREEN_ON;
    s_initialized = true;
    screen_no_light_sleep(true);
    (void)osm_board_display_set_power(true);
    osm_board_set_brightness(effective_brightness(HAL_SCREEN_ON));
}

bool hal_power_screen_supported(void)
{
    return true;
}

bool hal_power_set_screen(hal_screen_state_t state)
{
    if (!s_initialized) hal_power_init();
    if (state < HAL_SCREEN_OFF || state > HAL_SCREEN_ON)
        state = HAL_SCREEN_ON;
    if (state == s_state) return true;

    if (state == HAL_SCREEN_OFF) {
        /* Kill the backlight first so the panel-off command cannot show a
         * diagnostic flash, then stop panel scanning/output and put the touch
         * controller into low-power Smart Wake mode (INT stays armed as a
         * light-sleep GPIO wake source). Only then release the PM lock so
         * automatic light sleep can start. */
        osm_board_set_brightness(HAL_POWER_BRIGHTNESS_OFF);
        if (!osm_board_display_set_power(false))
            hal_log("Power", "Display sleep sequence incomplete");
        (void)osm_board_touch_set_low_power(true);
        screen_no_light_sleep(false);
        s_state = HAL_SCREEN_OFF;
        return true;
    }

    screen_no_light_sleep(true);
    if (s_state == HAL_SCREEN_OFF) {
        if (!osm_board_touch_set_low_power(false)) {
            hal_log("Power", "Touch wake failed; staying off");
            screen_no_light_sleep(false);
            return false;
        }
        if (!osm_board_display_set_power(true)) {
            hal_log("Power", "Display wake failed; staying off");
            (void)osm_board_touch_set_low_power(true);
            screen_no_light_sleep(false);
            return false;
        }
        /* Leave the backlight dark until the app has woken, resumed LVGL and
         * completed a full redraw; the caller applies brightness after that
         * so stale panel GRAM contents (e.g. a previous unlocked screen) are
         * never visible on wake. */
        s_state = state;
        return true;
    }

    s_state = state;
    osm_board_set_brightness(effective_brightness(state));
    return true;
}

void hal_power_set_brightness(int percent)
{
    if (percent < HAL_POWER_BRIGHTNESS_MIN) percent = HAL_POWER_BRIGHTNESS_MIN;
    if (percent > HAL_POWER_BRIGHTNESS_MAX) percent = HAL_POWER_BRIGHTNESS_MAX;
    s_active_brightness = percent;
    if (s_initialized && s_state != HAL_SCREEN_OFF)
        osm_board_set_brightness(effective_brightness(s_state));
}

int hal_power_brightness_percent(void)
{
    return effective_brightness(s_state);
}

#endif /* CONFIG_OSM_QEMU_TEST */

const char *hal_power_screen_name(hal_screen_state_t state)
{
    switch (state) {
    case HAL_SCREEN_OFF: return "off";
    case HAL_SCREEN_DIM: return "dim";
    default:             return "on";
    }
}
