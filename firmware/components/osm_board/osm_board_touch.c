/*
 * Sitronix ST7123 capacitive touch controller integrated with the ST77922
 * panel on the ES3C35P / Hosyond board. I2C address 0x55, reset on GPIO48
 * (performed by osm_board_i2c_init()), polled by LVGL (INT unused).
 * Reports arrive in the panel's native 320x480 portrait frame.
 */
#include "osm_board.h"
#include "osm_board_pins.h"

#include "esp_lcd_panel_io.h"
#include "esp_lcd_touch_st7123.h"
#include "esp_lvgl_port.h"
#include "esp_log.h"

static const char *TAG = "osm_touch";

lv_indev_t *osm_board_touch_init(lv_display_t *disp, i2c_master_bus_handle_t bus)
{
    esp_lcd_panel_io_handle_t io = NULL;
    esp_lcd_panel_io_i2c_config_t io_cfg = ESP_LCD_TOUCH_IO_I2C_ST7123_CONFIG();
    io_cfg.scl_speed_hz = 400 * 1000;
    ESP_ERROR_CHECK(esp_lcd_new_panel_io_i2c(bus, &io_cfg, &io));

    const esp_lcd_touch_config_t tp_cfg = {
        .x_max = OSM_PANEL_WIDTH,
        .y_max = OSM_PANEL_HEIGHT,
        .rst_gpio_num = GPIO_NUM_NC,    /* reset handled in osm_board_i2c_init() */
        .int_gpio_num = GPIO_NUM_NC,    /* polled */
    };
    esp_lcd_touch_handle_t tp = NULL;
    esp_err_t err = esp_lcd_touch_new_i2c_st7123(io, &tp_cfg, &tp);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "touch controller not responding at 0x%02X: %s",
                 ESP_LCD_TOUCH_IO_I2C_ST7123_ADDRESS, esp_err_to_name(err));
        return NULL;
    }

    const lvgl_port_touch_cfg_t lvgl_touch_cfg = {
        .disp = disp,
        .handle = tp,
    };
    return lvgl_port_add_touch(&lvgl_touch_cfg);
}
