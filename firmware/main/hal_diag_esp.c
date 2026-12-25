/* ESP-IDF diagnostics: reset reason, heap/PSRAM, flash usage, task stacks. */
#include "hal/hal_diag.h"
#include "hal/hal_storage.h"
#include "hal/hal_time.h"

#include "esp_system.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_image_format.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *reset_reason_name(esp_reset_reason_t r)
{
    switch (r) {
    case ESP_RST_POWERON:    return "Power-on";
    case ESP_RST_EXT:        return "External pin";
    case ESP_RST_SW:         return "Software";
    case ESP_RST_PANIC:      return "Panic";
    case ESP_RST_INT_WDT:    return "Interrupt WDT";
    case ESP_RST_TASK_WDT:   return "Task WDT";
    case ESP_RST_WDT:        return "Watchdog";
    case ESP_RST_DEEPSLEEP:  return "Deep sleep";
    case ESP_RST_BROWNOUT:   return "Brownout";
    case ESP_RST_SDIO:       return "SDIO";
    case ESP_RST_USB:        return "USB";
    case ESP_RST_JTAG:       return "JTAG";
    case ESP_RST_EFUSE:      return "eFuse";
    case ESP_RST_PWR_GLITCH: return "Power glitch";
    case ESP_RST_CPU_LOCKUP: return "CPU lockup";
    default:                 return "Unknown";
    }
}

static bool s_boot_meta_cached;
static char s_reset_reason[32];
static uint32_t s_app_total;
static uint32_t s_app_used;

static void cache_boot_metadata(void)
{
    if (s_boot_meta_cached) return;
    snprintf(s_reset_reason, sizeof(s_reset_reason), "%s",
             reset_reason_name(esp_reset_reason()));
    const esp_partition_t *part = esp_ota_get_running_partition();
    if (part) {
        s_app_total = (uint32_t)part->size;
        esp_image_metadata_t meta;
        esp_partition_pos_t pos = { .offset = part->address, .size = part->size };
        if (esp_image_get_metadata(&pos, &meta) == ESP_OK)
            s_app_used = (uint32_t)meta.image_len;
    }
    s_boot_meta_cached = true;
}

void hal_diag_get(hal_diag_stats_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));

    cache_boot_metadata();
    snprintf(out->reset_reason, sizeof(out->reset_reason), "%s",
             s_reset_reason);
    out->uptime_s = (uint32_t)(esp_timer_get_time() / 1000000LL);

    out->heap_free = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
    out->heap_min_free = (uint32_t)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL);
    out->heap_total = (uint32_t)heap_caps_get_total_size(MALLOC_CAP_INTERNAL);

    uint32_t psram_total = (uint32_t)heap_caps_get_total_size(MALLOC_CAP_SPIRAM);
    if (psram_total > 0) {
        out->psram_total = psram_total;
        out->psram_free = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
    }

    uint32_t used = 0, total = 0;
    if (hal_storage_get_usage(&used, &total)) {
        out->storage_used = used;
        out->storage_total = total;
    }

    out->app_total = s_app_total;
    out->app_used = s_app_used;

    TaskStatus_t *tasks = malloc(sizeof(TaskStatus_t) * 24);
    if (!tasks) return;
    UBaseType_t n = uxTaskGetSystemState(tasks, 24, NULL);
    if (n > HAL_DIAG_MAX_TASKS) n = HAL_DIAG_MAX_TASKS;
    out->task_count = (uint32_t)n;
    for (UBaseType_t i = 0; i < n; i++) {
        hal_diag_task_t *t = &out->tasks[i];
        snprintf(t->name, sizeof(t->name), "%.15s",
                 tasks[i].pcTaskName ? tasks[i].pcTaskName : "?");
        t->stack_free = (uint32_t)tasks[i].usStackHighWaterMark;
        t->stack_total = 0;
        t->priority = (uint8_t)tasks[i].uxCurrentPriority;
    }
    free(tasks);
}
