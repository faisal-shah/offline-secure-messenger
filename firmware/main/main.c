/*
 * Offline Secure Messenger — ESP32-S3 firmware entry point for the
 * LCDwiki ES3C35P / Hosyond ESP32-S3 3.5" 320x480 touch board.
 *
 * The shared application (osm/src) runs on top of the board support package
 * (ST77922 QSPI + ST7123 touch, portrait 320x480), LittleFS on the flash
 * storage partition, and a NimBLE GATT server compatible with the Companion
 * App.
 */
#include <stdio.h>
#include <string.h>

#include "sdkconfig.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_lvgl_port.h"
#include "esp_pm.h"
#include "driver/usb_serial_jtag.h"
#include "esp_system.h"
#include "nvs_flash.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "osm_board.h"
#include "app.h"
#include "hal/hal_log.h"
#include "hal/hal_coop.h"
#include "hal/hal_storage.h"
#include "version.h"
#include "usb_mode.h"
#include "ble_services.h"
#if CONFIG_OSM_DEBUG_UI
#include "debug_ui.h"
#endif

static const char *TAG = "osm_main";

static void nvs_init_or_recover(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
        err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        /* Only version/space errors justify erasing NVS. Other errors do not
         * silently discard the device root or the erase-pending marker. */
        ESP_LOGW(TAG, "NVS init returned %s; erasing NVS partition",
                 esp_err_to_name(err));
        esp_err_t erase_err = nvs_flash_erase();
        if (erase_err == ESP_OK) err = nvs_flash_init();
        else err = erase_err;
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "NVS init failed (%s); delaying and retrying",
                 esp_err_to_name(err));
        vTaskDelay(pdMS_TO_TICKS(1000));
        err = nvs_flash_init();
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "NVS still failed (%s); restarting",
                     esp_err_to_name(err));
            vTaskDelay(pdMS_TO_TICKS(1000));
            esp_restart();
        }
    }
    for (int attempt = 0; ; attempt++) {
        if (hal_storage_boot_recover()) return;
        ESP_LOGE(TAG, "Pending factory erase recovery failed; retrying/restarting");
        if (attempt >= 2) {
            vTaskDelay(pdMS_TO_TICKS(1000));
            esp_restart();
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}

#if CONFIG_OSM_QEMU_TEST
#include "esp_timer.h"
#include "qemu_test.h"

#define QEMU_DRAW_LINES 20
static uint8_t s_qemu_draw_buf[OSM_PANEL_WIDTH * QEMU_DRAW_LINES * 2];

static uint32_t qemu_tick_cb(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000ULL);
}

static void qemu_flush_cb(lv_display_t *disp, const lv_area_t *area,
                          uint8_t *px_map)
{
    (void)area;
    (void)px_map;
    lv_display_flush_ready(disp);
}

static lv_display_t *qemu_display_init(void)
{
    lv_init();
    lv_tick_set_cb(qemu_tick_cb);
    lv_display_t *disp = lv_display_create(OSM_PANEL_WIDTH, OSM_PANEL_HEIGHT);
    if (!disp) return NULL;
    lv_display_set_color_format(disp, LV_COLOR_FORMAT_RGB565);
    lv_display_set_buffers(disp, s_qemu_draw_buf, NULL,
                           sizeof(s_qemu_draw_buf),
                           LV_DISPLAY_RENDER_MODE_PARTIAL);
    lv_display_set_flush_cb(disp, qemu_flush_cb);
    return disp;
}

void app_main(void)
{
    nvs_init_or_recover();

    lv_display_t *disp = qemu_display_init();
    if (!disp) {
        ESP_LOGE(TAG, "QEMU LVGL display init failed");
        return;
    }
    lv_group_t *group = lv_group_create();
    app_init(disp, NULL, NULL, group, false, 0, "");
    ESP_LOGI(TAG, "OSM QEMU test firmware ready: %s (%s, build %s)",
             g_app.device_id, g_app.device_name, osm_get_build_id());
    qemu_test_run(disp, group);
    while (true) {
        lv_timer_handler();
        app_transport_poll();
        vTaskDelay(pdMS_TO_TICKS(20));
    }
}

#else

static void update_status_led(void)
{
    if (app_screen_get_state() == HAL_SCREEN_OFF) {
        osm_board_led_set(0, 0, 0);
        return;
    }
    if (g_app.safe_mode) {
        osm_board_led_set(180, 90, 0);
    } else if (g_app.locked) {
        osm_board_led_set(120, 0, 160);
    } else if (g_app.storage_full) {
        osm_board_led_set(180, 0, 0);
    } else if (g_app.storage_error) {
        osm_board_led_set(180, 80, 0);
    } else if (g_app.pending_key_count > 0) {
        osm_board_led_set(180, 110, 0);
    } else if (transport_connected_count(&g_app.transport) > 0) {
        osm_board_led_set(0, 160, 40);
    } else {
        osm_board_led_set(0, 40, 140);
    }
}

/* Runs inside the esp_lvgl_port task: all app/LVGL access stays on one task. */
static void app_tick_cb(lv_timer_t *timer)
{
    /* Subscribe the single UI/app task to the task watchdog. Cooperative
     * hal_cooperate() calls reset it inside long crypto/storage/SD/OTA work;
     * a hung callback or blocked semaphore stops resets and resets the MCU.
     * Feeds happen only here (task context, real progress boundary). */
    hal_wdt_subscribe_current();
    app_transport_poll();
#if CONFIG_OSM_DEBUG_UI
    debug_ui_poll();
#endif
    hal_wdt_feed();
    uint32_t period = 20;
    if (app_screen_get_state() == HAL_SCREEN_OFF) {
        /* Idle screen-off on battery: no periodic BLE/LVGL work beyond the
         * slow advertising cadence and housekeeping. Keep 100 ms when a
         * client is connected, USB-OTG composite is active or the USB
         * debug console is attached so protocol/console stays responsive. */
        if (usb_mode_is_attached() || usb_serial_jtag_is_connected() ||
            transport_connected_count(&g_app.transport) > 0 ||
            ble_services_connected()) {
            period = ble_services_fast_tick_needed() ? 20 : 100;
        } else {
            period = 1000;
        }
    }
    static uint32_t s_period;
    if (period != s_period) {
        s_period = period;
        lv_timer_set_period(timer, period);
    }
    update_status_led();
}

#if CONFIG_PM_ENABLE
static void power_management_init(void)
{
    esp_pm_config_t cfg = {
        .max_freq_mhz = 160,
        .min_freq_mhz = 80,
        .light_sleep_enable = true,
    };
    esp_err_t pm_err = esp_pm_configure(&cfg);
    if (pm_err == ESP_OK) {
        ESP_LOGI(TAG, "PM: max=%d MHz min=%d MHz automatic light sleep on",
                 (int)cfg.max_freq_mhz, (int)cfg.min_freq_mhz);
    } else {
        ESP_LOGW(TAG, "PM configure failed: %s", esp_err_to_name(pm_err));
    }
}
#else
static void power_management_init(void) {}
#endif

void app_main(void)
{
    /* Monitor the main task only during boot initialization. It is
     * unsubscribed before the 300 s idle sleep loop below. Cooperative
     * storage/crypto helpers reset it at progress points. */
    hal_wdt_subscribe_current();
    nvs_init_or_recover();
    /* Consume the one-shot USB-OTG NVS flag before any USB/USJ init. */
    (void)usb_mode_boot_check();
    hal_wdt_feed();

    power_management_init();

    i2c_master_bus_handle_t i2c = osm_board_i2c_init();
    lv_display_t *disp = osm_board_display_init();
    if (!disp) {
        ESP_LOGE(TAG, "Display init failed");
        hal_wdt_unsubscribe_current();
        return;
    }

    lv_indev_t *touch = osm_board_touch_init(disp, i2c);
    if (!touch) {
        ESP_LOGE(TAG, "Touch init failed — UI will have no pointer input");
    }

    if (osm_board_led_init() != ESP_OK) {
        ESP_LOGW(TAG, "Status LED init failed");
    } else {
        osm_board_led_set(0, 40, 140);
    }

    if (!lvgl_port_lock(0)) {
        ESP_LOGE(TAG, "Could not lock LVGL");
        hal_wdt_unsubscribe_current();
        return;
    }
    lv_group_t *group = lv_group_create();
    /* Empty override name -> device_load() restores the user-set name or
     * derives the default from the unique device ID (eFuse base MAC). */
    app_init(disp, touch, NULL, group, false, 0, "");
    if (touch) osm_board_touch_set_wake_callback(app_screen_wake);
    hal_wdt_feed();
    lv_timer_create(app_tick_cb, 20, NULL);
#if CONFIG_OSM_DEBUG_UI
    debug_ui_lvgl_init();
#endif
    lvgl_port_unlock();
    ESP_LOGI(TAG, "OSM firmware ready: %s (%s, build %s)",
             g_app.device_id, g_app.device_name, osm_get_build_id());
    bool usb_ready = usb_mode_start_after_app();
#if CONFIG_OSM_DEBUG_UI
    if (!usb_ready) {
        debug_ui_start();
        ESP_LOGI(TAG, "Debug UI serial console enabled (USB-Serial/JTAG; send CMD:PING)");
    }
#endif

    /* The main task now sleeps for 5 minutes at a time; runtime liveness is
     * covered by the subscribed LVGL task and both idle-task checks. */
    hal_wdt_unsubscribe_current();
    while (true) {
        vTaskDelay(pdMS_TO_TICKS(300000));
        ESP_LOGI(TAG, "heap: internal free=%u, psram free=%u",
                 (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                 (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    }
}

#endif /* CONFIG_OSM_QEMU_TEST */
