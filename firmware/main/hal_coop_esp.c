/* ESP32-S3 cooperative slicing and task-watchdog helpers.
 *
 * Long operations run on the LVGL task (core 1, priority 4) or, during boot,
 * the main task. Yielding for one FreeRTOS tick lets the idle tasks (and thus
 * the idle-task watchdog checks) run and gives other tasks CPU. Subscribed
 * tasks additionally reset their own TWDT slot only at real progress points;
 * a hang that stops progress is not fed and resets through the task watchdog
 * panic path (CONFIG_ESP_TASK_WDT_PANIC=y).
 */
#include "hal/hal_coop.h"

#include "esp_err.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define COOP_SLICE_US 50000LL

static int64_t s_last_yield_us;
static TaskHandle_t s_last_task;

static void feed_if_subscribed(void)
{
    if (esp_task_wdt_status(NULL) == ESP_OK)
        (void)esp_task_wdt_reset();
}

void hal_cooperate(void)
{
    TaskHandle_t self = xTaskGetCurrentTaskHandle();
    int64_t now = esp_timer_get_time();
    if (s_last_task == self && s_last_yield_us != 0 &&
        now - s_last_yield_us < COOP_SLICE_US)
        return;
    s_last_task = self;
    s_last_yield_us = now;
    feed_if_subscribed();
    vTaskDelay(1);
}

void hal_cooperate_force(void)
{
    s_last_task = xTaskGetCurrentTaskHandle();
    s_last_yield_us = esp_timer_get_time();
    feed_if_subscribed();
    vTaskDelay(1);
}

void hal_wdt_subscribe_current(void)
{
    esp_err_t st = esp_task_wdt_status(NULL);
    if (st == ESP_OK) return;
    if (st == ESP_ERR_NOT_FOUND) {
        esp_err_t rc = esp_task_wdt_add(NULL);
        if (rc != ESP_OK) {
            /* Initialization is enabled in sdkconfig; failing closed here
             * would be worse than leaving idle-task monitoring active. */
        }
    }
}

void hal_wdt_unsubscribe_current(void)
{
    if (esp_task_wdt_status(NULL) == ESP_OK)
        (void)esp_task_wdt_delete(NULL);
}

void hal_wdt_feed(void)
{
    feed_if_subscribed();
}

bool hal_wdt_current_subscribed(void)
{
    return esp_task_wdt_status(NULL) == ESP_OK;
}
