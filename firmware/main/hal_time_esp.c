/* ESP-IDF / FreeRTOS monotonic time + RTC wall clock with NVS persistence. */
#include "hal/hal_time.h"
#include "hal/hal_log.h"

#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs.h"

#include <sys/time.h>

#define CLOCK_NVS_NS       "osmclock"
#define CLOCK_NVS_EPOCH    "epoch"
#define CLOCK_NVS_TZ       "tz_min"
#define CLOCK_PERSIST_SECS 900

static bool     s_time_loaded;
static int      s_tz_minutes;
static time_t   s_last_saved;

uint32_t hal_get_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000ULL);
}

void hal_delay_ms(uint32_t ms)
{
    if (ms == 0) return;
    vTaskDelay(pdMS_TO_TICKS(ms));
}

static bool clock_persist(time_t epoch)
{
    nvs_handle_t h;
    if (nvs_open(CLOCK_NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        hal_log("Clock", "Could not persist clock state");
        return false;
    }
    esp_err_t err = nvs_set_i64(h, CLOCK_NVS_EPOCH, (int64_t)epoch);
    if (err == ESP_OK)
        err = nvs_set_i32(h, CLOCK_NVS_TZ, (int32_t)s_tz_minutes);
    if (err == ESP_OK)
        err = nvs_commit(h);
    nvs_close(h);
    if (err != ESP_OK) {
        hal_log("Clock", "Could not persist clock state");
        return false;
    }
    s_last_saved = epoch;
    return true;
}

void hal_time_init(void)
{
    if (s_time_loaded) return;
    s_time_loaded = true;

    int64_t saved_epoch = 0;
    int32_t tz = 0;
    nvs_handle_t h;
    if (nvs_open(CLOCK_NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        if (nvs_get_i64(h, CLOCK_NVS_EPOCH, &saved_epoch) != ESP_OK)
            saved_epoch = 0;
        if (nvs_get_i32(h, CLOCK_NVS_TZ, &tz) != ESP_OK)
            tz = 0;
        nvs_close(h);
    }
    if (tz < -840) tz = -840;
    if (tz > 840) tz = 840;
    s_tz_minutes = (int)tz;

    time_t now = time(NULL);
    if (now < HAL_TIME_MIN_EPOCH && saved_epoch >= (int64_t)HAL_TIME_MIN_EPOCH &&
        saved_epoch < (int64_t)HAL_TIME_MAX_EPOCH) {
        struct timeval tv = { .tv_sec = (time_t)saved_epoch, .tv_usec = 0 };
        settimeofday(&tv, NULL);
        now = time(NULL);
        hal_log("Clock", "Restored saved time from NVS");
    }
    s_last_saved = now;
}

void hal_time_tick(void)
{
    if (!s_time_loaded) return;
    time_t now = hal_time_now();
    if (now >= HAL_TIME_MIN_EPOCH && now - s_last_saved >= CLOCK_PERSIST_SECS) {
        if (!clock_persist(now)) {
            /* Preserve the 15-minute retry cadence instead of retrying and
             * logging every 1 s tick while NVS is failing. */
            s_last_saved = now;
        }
    }
}

time_t hal_time_now(void)
{
    if (!s_time_loaded) hal_time_init();
    return time(NULL);
}

bool hal_time_set_epoch(time_t epoch)
{
    if (epoch < HAL_TIME_MIN_EPOCH || epoch >= HAL_TIME_MAX_EPOCH) return false;
    if (!s_time_loaded) hal_time_init();
    time_t previous = time(NULL);
    struct timeval tv = { .tv_sec = epoch, .tv_usec = 0 };
    if (settimeofday(&tv, NULL) != 0) return false;
    if (!clock_persist(epoch)) {
        /* Keep the RTC consistent with persisted state on NVS failure. */
        struct timeval back = { .tv_sec = previous, .tv_usec = 0 };
        if (settimeofday(&back, NULL) != 0)
            hal_log("Clock", "Could not restore previous clock");
        return false;
    }
    return true;
}

int hal_time_tz_offset_minutes(void)
{
    if (!s_time_loaded) hal_time_init();
    return s_tz_minutes;
}

bool hal_time_set_tz_offset_minutes(int minutes)
{
    if (minutes < -840 || minutes > 840) return false;
    if (!s_time_loaded) hal_time_init();
    if (minutes == s_tz_minutes) return true;
    int previous = s_tz_minutes;
    s_tz_minutes = minutes;
    time_t now = hal_time_now();
    if (!clock_persist(now)) {
        s_tz_minutes = previous;
        return false;
    }
    return true;
}
