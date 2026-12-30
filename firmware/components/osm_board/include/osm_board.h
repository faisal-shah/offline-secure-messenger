#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "driver/i2c_master.h"
#include "esp_err.h"
#include "lvgl.h"

/* Native panel geometry (portrait). Touch reports in this frame too. */
#define OSM_PANEL_WIDTH  320
#define OSM_PANEL_HEIGHT 480

/* Reset the touch controller and create the shared I2C bus (GPIO38/39). */
i2c_master_bus_handle_t osm_board_i2c_init(void);

/* Bring up the ST77922 QSPI panel, backlight PWM and LVGL port task.
 * Returns the LVGL display (320x480 portrait). */
lv_display_t *osm_board_display_init(void);

/* Register the ST7123 capacitive touch controller as an LVGL pointer indev.
 * Uses the touch IRQ (GPIO47) for event-driven reads and supports Smart Wake
 * Up while the display is off. */
lv_indev_t *osm_board_touch_init(lv_display_t *disp, i2c_master_bus_handle_t bus);

/* Called from the touch read path in LVGL task context when a Smart Wake
 * gesture (tap) is detected while the display is off. */
void osm_board_touch_set_wake_callback(void (*cb)(void));

/* Enter/leave screen-off touch power saving (Power Down + Smart Wake Up when
 * supported; INT is always armed as a light-sleep wake source while off). */
bool osm_board_touch_set_low_power(bool enable);
bool osm_board_touch_smart_wake_supported(void);

/* Compact dev-console diagnostics string for CMD:TOUCH_STATE. */
bool osm_board_touch_debug_state(char *out, size_t out_len);

/* 0 (off) to 100, safe to call from any task. */
void osm_board_set_brightness(int percent);

/* Enable/disable the ST77922 display output and Sleep In/Out. Off sends
 * DISPOFF then SLPIN (stops DC/DC, oscillator and scan); on sends SLPOUT,
 * waits for wake-up and then DISPON. GRAM contents are retained, and the
 * caller redraws the full screen after waking. */
bool osm_board_display_set_power(bool on);

/* WS2812 status LED on GPIO40. */
esp_err_t osm_board_led_init(void);
void osm_board_led_set(uint8_t r, uint8_t g, uint8_t b);
