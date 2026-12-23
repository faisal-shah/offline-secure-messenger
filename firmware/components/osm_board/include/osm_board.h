#pragma once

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

/* Register the ST7123 capacitive touch controller as an LVGL pointer indev. */
lv_indev_t *osm_board_touch_init(lv_display_t *disp, i2c_master_bus_handle_t bus);

/* 0 (off) to 100, safe to call from any task. */
void osm_board_set_brightness(int percent);

/* Enable/disable the ST77922 display output (DISPOFF/DISPON). The GRAM
 * contents are retained across off/on. */
void osm_board_display_set_power(bool on);

/* WS2812 status LED on GPIO40. */
esp_err_t osm_board_led_init(void);
void osm_board_led_set(uint8_t r, uint8_t g, uint8_t b);
