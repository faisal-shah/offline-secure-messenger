/*
 * Sitronix ST7123 capacitive touch controller integrated with the ST77922
 * panel on the ES3C35P / Hosyond board. I2C address 0x55, reset on GPIO48
 * (performed by osm_board_i2c_init()), event-driven via INT on GPIO47.
 *
 * While the display is off the controller can enter Power Down with Smart
 * Wake Up enabled: the touch IC runs a low-power finger scan and asserts INT
 * on a tap. That interrupt is both the ESP32-S3 light-sleep GPIO wake source
 * and the LVGL event that wakes the screen, so the CPU no longer polls the
 * touch controller.
 */
#include "osm_board.h"
#include "osm_board_pins.h"

#include "driver/gpio.h"
#include "esp_err.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_touch_st7123.h"
#include "esp_lvgl_port.h"
#include "esp_log.h"
#include "esp_sleep.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <stdio.h>
#include <string.h>

static const char *TAG = "osm_touch";

#define TOUCH_STATUS_REG       0x0001
#define TOUCH_CTRL_REG         0x0002
#define TOUCH_MAX_TOUCHES_REG  0x0009
#define TOUCH_REPORT_REG       0x0010
#define TOUCH_GESTURE_OFFSET   2
#define TOUCH_MISC_INFO_REG    0x00F0
#define TOUCH_MISC_CTRL_REG    0x00F1
#define TOUCH_REPORT_BYTES     7
#define TOUCH_MAX_POINTS       10
#define TOUCH_REPORT_LEN       (4 + TOUCH_REPORT_BYTES * TOUCH_MAX_POINTS)
#define TOUCH_CTRL_RESET       0x01
#define TOUCH_CTRL_POWER_DOWN  0x02
#define TOUCH_MISC_SMART_WAKE  0x80
#define TOUCH_WITH_COORD_BIT   0x08
#define TOUCH_REPORT_STALE_US  100000

static esp_lcd_panel_io_handle_t s_io;
static esp_lcd_touch_handle_t s_tp;
static esp_err_t (*s_orig_read_data)(esp_lcd_touch_handle_t tp);
static void (*s_wake_cb)(void);
static uint8_t s_max_touches = 5;
static bool s_smart_wake_supported;
static bool s_low_power;
static uint8_t s_cached_points;
static esp_lcd_touch_point_data_t
    s_cached_coords[CONFIG_ESP_LCD_TOUCH_MAX_POINTS];
static int64_t s_last_report_us;

static esp_err_t touch_read_reg(uint16_t reg, uint8_t *data, size_t len)
{
    if (!s_io || !data || len == 0) return ESP_ERR_INVALID_STATE;
    return esp_lcd_panel_io_rx_param(s_io, (int)reg, data, len);
}

static esp_err_t touch_write_reg(uint16_t reg, uint8_t value)
{
    if (!s_io) return ESP_ERR_INVALID_STATE;
    return esp_lcd_panel_io_tx_param(s_io, (int)reg, &value, 1);
}

static size_t touch_report_len(void)
{
    size_t count = s_max_touches ? s_max_touches : 5u;
    if (count > TOUCH_MAX_POINTS) count = TOUCH_MAX_POINTS;
    return 4u + TOUCH_REPORT_BYTES * count;
}

/* Clear the latched report/INT by reading through the last supported point. */
static void touch_cache_clear(void)
{
    portENTER_CRITICAL(&s_tp->data.lock);
    s_cached_points = 0;
    s_last_report_us = 0;
    s_tp->data.points = 0;
    portEXIT_CRITICAL(&s_tp->data.lock);
}

static void touch_cache_store(esp_lcd_touch_handle_t tp)
{
    portENTER_CRITICAL(&tp->data.lock);
    uint8_t n = tp->data.points;
    if (n > CONFIG_ESP_LCD_TOUCH_MAX_POINTS)
        n = CONFIG_ESP_LCD_TOUCH_MAX_POINTS;
    s_cached_points = n;
    if (n > 0)
        memcpy(s_cached_coords, tp->data.coords,
               sizeof(s_cached_coords[0]) * n);
    s_last_report_us = esp_timer_get_time();
    portEXIT_CRITICAL(&tp->data.lock);
}

static void touch_cache_load(esp_lcd_touch_handle_t tp)
{
    portENTER_CRITICAL(&tp->data.lock);
    uint8_t n = s_cached_points;
    if (n > CONFIG_ESP_LCD_TOUCH_MAX_POINTS)
        n = CONFIG_ESP_LCD_TOUCH_MAX_POINTS;
    tp->data.points = n;
    if (n > 0)
        memcpy(tp->data.coords, s_cached_coords,
               sizeof(s_cached_coords[0]) * n);
    portEXIT_CRITICAL(&tp->data.lock);
}

/* Clear the latched report/INT by reading through the last supported point. */
static void touch_clear_report(void)
{
    uint8_t buf[TOUCH_REPORT_LEN];
    size_t len = touch_report_len();
    if (len > sizeof(buf)) len = sizeof(buf);
    (void)touch_read_reg(TOUCH_REPORT_REG, buf, len);
    if (s_tp) touch_cache_clear();
}

static void touch_log_read_error(esp_err_t err)
{
    static int64_t last_log_us;
    int64_t now = esp_timer_get_time();
    if (now - last_log_us >= 5000000) {
        last_log_us = now;
        ESP_LOGW(TAG, "touch I2C read failed (%s); continuing without touch",
                 esp_err_to_name(err));
    }
}

/* LVGL's port calls esp_lcd_touch_read_data() under ESP_ERROR_CHECK, so a
 * transient I2C failure must be reported as "no touch this frame" rather
 * than propagated (which would abort and reset the MCU). */
static esp_err_t touch_read_data_wrapped(esp_lcd_touch_handle_t tp)
{
    if (s_low_power) {
        /* Smart-wake mode: With Coord is never set, so read the report page
         * directly and use the Gesture byte to distinguish a tap wake from a
         * spurious interrupt. Reading through the coordinate table clears INT
         * and the Gesture register. */
        uint8_t buf[TOUCH_REPORT_LEN];
        size_t len = touch_report_len();
        if (len > sizeof(buf)) len = sizeof(buf);
        esp_err_t err = touch_read_reg(TOUCH_REPORT_REG, buf, len);
        if (err != ESP_OK) {
            touch_log_read_error(err);
            touch_cache_clear();
            return ESP_OK;
        }

        portENTER_CRITICAL(&tp->data.lock);
        tp->data.points = 0;
        s_cached_points = 0;
        s_last_report_us = 0;
        portEXIT_CRITICAL(&tp->data.lock);

        uint8_t gesture = buf[TOUCH_GESTURE_OFFSET];
        if (gesture != 0 && gesture != 0xFF && s_wake_cb) s_wake_cb();
        return ESP_OK;
    }
    if (!s_orig_read_data) {
        touch_cache_clear();
        return ESP_OK;
    }

    /* The ST7123 only populates coordinates when With Coord is set for a new
     * report. LVGL event mode resumes its read timer while pressed for long
     * press/repeat timing, so read_cb can run between touch reports. Report
     * the last latched state for those reads instead of synthesizing a
     * release, which would turn one held key into repeated clicks. */
    uint8_t adv = 0;
    esp_err_t err = touch_read_reg(TOUCH_REPORT_REG, &adv, 1);
    if (err != ESP_OK) {
        touch_log_read_error(err);
        touch_cache_clear();
        return ESP_OK;
    }
    if (adv & TOUCH_WITH_COORD_BIT) {
        err = s_orig_read_data(tp);
        if (err != ESP_OK) {
            touch_log_read_error(err);
            touch_cache_clear();
            return ESP_OK;
        }
        touch_cache_store(tp);
        return ESP_OK;
    }

    int64_t now = esp_timer_get_time();
    if (s_cached_points > 0 && s_last_report_us > 0 &&
        now - s_last_report_us >= TOUCH_REPORT_STALE_US) {
        portENTER_CRITICAL(&tp->data.lock);
        s_cached_points = 0;
        s_last_report_us = 0;
        tp->data.points = 0;
        portEXIT_CRITICAL(&tp->data.lock);
        return ESP_OK;
    }
    touch_cache_load(tp);
    return ESP_OK;
}

static esp_err_t touch_enter_sleep(esp_lcd_touch_handle_t tp)
{
    (void)tp;
    return osm_board_touch_set_low_power(true) ? ESP_OK : ESP_ERR_NOT_SUPPORTED;
}

static esp_err_t touch_exit_sleep(esp_lcd_touch_handle_t tp)
{
    (void)tp;
    return osm_board_touch_set_low_power(false) ? ESP_OK : ESP_FAIL;
}

void osm_board_touch_set_wake_callback(void (*cb)(void))
{
    s_wake_cb = cb;
}

bool osm_board_touch_smart_wake_supported(void)
{
    return s_smart_wake_supported;
}

bool osm_board_touch_set_low_power(bool enable)
{
    if (!s_tp) return false;

    if (enable) {
        /* Always make INT a light-sleep wake source when the screen is off,
         * even if Smart Wake is unavailable and the touch IC stays in normal
         * scanning mode. */
        gpio_wakeup_enable(OSM_TOUCH_INT, GPIO_INTR_LOW_LEVEL);
        esp_sleep_enable_gpio_wakeup();
        if (!s_smart_wake_supported) return false;
        if (s_low_power) return true;

        touch_clear_report();
        s_last_report_us = 0;

        uint8_t misc = 0;
        if (touch_read_reg(TOUCH_MISC_CTRL_REG, &misc, 1) != ESP_OK)
            return false;
        if (touch_write_reg(TOUCH_MISC_CTRL_REG,
                            (uint8_t)(misc | TOUCH_MISC_SMART_WAKE)) != ESP_OK)
            return false;

        uint8_t ctrl = 0;
        if (touch_read_reg(TOUCH_CTRL_REG, &ctrl, 1) != ESP_OK)
            return false;
        uint8_t value = (uint8_t)((ctrl & ~TOUCH_CTRL_RESET) |
                                  TOUCH_CTRL_POWER_DOWN);
        if (touch_write_reg(TOUCH_CTRL_REG, value) != ESP_OK)
            return false;
        s_low_power = true;
        return true;
    }

    if (!s_low_power) {
        gpio_wakeup_disable(OSM_TOUCH_INT);
        /* gpio_wakeup_enable() switches the pin to level-sensitive wake;
         * restore the falling-edge interrupt for normal touch reads. */
        (void)gpio_set_intr_type(OSM_TOUCH_INT, GPIO_INTR_NEGEDGE);
        return true;
    }

    /* Confirm the controller actually left Power Down / Smart Wake Up and is
     * reporting Normal before re-enabling normal reads. Keep the low-power
     * state (and GPIO wake) until that is confirmed so a transient I2C error
     * remains recoverable on the next tap. */
    bool ok = false;
    for (int attempt = 0; attempt < 3 && !ok; attempt++) {
        uint8_t ctrl = 0;
        if (touch_read_reg(TOUCH_CTRL_REG, &ctrl, 1) != ESP_OK ||
            touch_write_reg(TOUCH_CTRL_REG,
                            (uint8_t)(ctrl & ~TOUCH_CTRL_POWER_DOWN)) != ESP_OK) {
            vTaskDelay(pdMS_TO_TICKS(1));
            continue;
        }
        uint8_t misc = 0;
        if (touch_read_reg(TOUCH_MISC_CTRL_REG, &misc, 1) == ESP_OK) {
            (void)touch_write_reg(TOUCH_MISC_CTRL_REG,
                                  (uint8_t)(misc & ~TOUCH_MISC_SMART_WAKE));
        }
        for (int i = 0; i < 25; i++) {
            uint8_t status = 0;
            if (touch_read_reg(TOUCH_STATUS_REG, &status, 1) == ESP_OK &&
                (status & 0x07) == 0) {
                ok = true;
                break;
            }
            vTaskDelay(pdMS_TO_TICKS(1));
        }
    }
    if (!ok) return false;

    touch_clear_report();
    gpio_wakeup_disable(OSM_TOUCH_INT);
    (void)gpio_set_intr_type(OSM_TOUCH_INT, GPIO_INTR_NEGEDGE);
    s_low_power = false;
    return true;
}

bool osm_board_touch_debug_state(char *out, size_t out_len)
{
    if (!out || out_len == 0) return false;
    uint8_t status = 0, ctrl = 0, misc = 0;
    int read_rc = 0;
    if (s_tp) {
        esp_err_t err = touch_read_reg(TOUCH_STATUS_REG, &status, 1);
        if (err == ESP_OK) err = touch_read_reg(TOUCH_CTRL_REG, &ctrl, 1);
        if (err == ESP_OK) err = touch_read_reg(TOUCH_MISC_CTRL_REG, &misc, 1);
        read_rc = (int)err;
    }
    int level = gpio_get_level(OSM_TOUCH_INT);
    int n = snprintf(out, out_len,
                     "present=%d,smart_wake=%d,low_power=%d,int_level=%d,"
                     "status=%u,ctrl=%u,misc=0x%02x,max_touches=%u,read_rc=%d",
                     s_tp ? 1 : 0, s_smart_wake_supported ? 1 : 0,
                     s_low_power ? 1 : 0, level, (unsigned)status,
                     (unsigned)ctrl, (unsigned)misc, (unsigned)s_max_touches,
                     read_rc);
    return n > 0 && (size_t)n < out_len;
}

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
        .int_gpio_num = OSM_TOUCH_INT,
        .levels = {
            .reset = 0,
            .interrupt = 0,             /* active-low / falling edge */
        },
        .flags = {
            .swap_xy = 0,
            .mirror_x = 0,
            .mirror_y = 0,
        },
    };
    esp_lcd_touch_handle_t tp = NULL;
    esp_err_t err = esp_lcd_touch_new_i2c_st7123(io, &tp_cfg, &tp);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "touch controller not responding at 0x%02X: %s",
                 ESP_LCD_TOUCH_IO_I2C_ST7123_ADDRESS, esp_err_to_name(err));
        return NULL;
    }

    s_tp = tp;
    s_io = io;
    s_cached_points = 0;
    s_last_report_us = 0;
    (void)gpio_set_pull_mode(OSM_TOUCH_INT, GPIO_PULLUP_ONLY);

    uint8_t max_touches = 0;
    if (touch_read_reg(TOUCH_MAX_TOUCHES_REG, &max_touches, 1) == ESP_OK &&
        max_touches > 0 && max_touches <= TOUCH_MAX_POINTS)
        s_max_touches = max_touches;
    uint8_t misc_info = 0;
    if (touch_read_reg(TOUCH_MISC_INFO_REG, &misc_info, 1) == ESP_OK)
        s_smart_wake_supported = (misc_info & TOUCH_MISC_SMART_WAKE) != 0;
    ESP_LOGI(TAG, "Smart wake %s (misc=0x%02x, max touches=%u)",
             s_smart_wake_supported ? "supported" : "unsupported",
             (unsigned)misc_info, (unsigned)s_max_touches);

    s_orig_read_data = tp->read_data;
    tp->read_data = touch_read_data_wrapped;
    tp->enter_sleep = touch_enter_sleep;
    tp->exit_sleep = touch_exit_sleep;

    const lvgl_port_touch_cfg_t lvgl_touch_cfg = {
        .disp = disp,
        .handle = tp,
    };
    return lvgl_port_add_touch(&lvgl_touch_cfg);
}
