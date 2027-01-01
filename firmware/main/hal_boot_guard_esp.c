/* ESP32-S3 persistent abnormal-reset counter (NVS namespace osmcrash). */
#include "hal/hal_boot_guard.h"

#include "esp_system.h"
#include "nvs.h"
#include "nvs_flash.h"
#include <string.h>

#define BOOT_GUARD_NVS_NS   "osmcrash"
#define BOOT_GUARD_NVS_KEY  "count"
#define BOOT_GUARD_MAX      1000u

static hal_boot_guard_state_t s_state;

static bool reset_is_abnormal(esp_reset_reason_t reason)
{
    switch (reason) {
    case ESP_RST_PANIC:
    case ESP_RST_INT_WDT:
    case ESP_RST_TASK_WDT:
    case ESP_RST_WDT:
    case ESP_RST_CPU_LOCKUP:
    case ESP_RST_PWR_GLITCH:
        return true;
    default:
        return false;
    }
}

static bool guard_store_count(uint32_t count)
{
    nvs_handle_t h;
    if (nvs_open(BOOT_GUARD_NVS_NS, NVS_READWRITE, &h) != ESP_OK)
        return false;
    esp_err_t rc;
    if (count == 0)
        rc = nvs_erase_key(h, BOOT_GUARD_NVS_KEY);
    else
        rc = nvs_set_u32(h, BOOT_GUARD_NVS_KEY, count);
    if (rc == ESP_OK || (count == 0 && rc == ESP_ERR_NVS_NOT_FOUND))
        rc = nvs_commit(h);
    nvs_close(h);
    return rc == ESP_OK;
}

bool hal_boot_guard_begin(void)
{
    memset(&s_state, 0, sizeof(s_state));
    s_state.threshold = HAL_BOOT_GUARD_THRESHOLD;

    bool abnormal = reset_is_abnormal(esp_reset_reason());

    uint32_t stored = 0;
    nvs_handle_t h;
    bool have_nvs = nvs_open(BOOT_GUARD_NVS_NS, NVS_READWRITE, &h) == ESP_OK;
    if (have_nvs) {
        if (nvs_get_u32(h, BOOT_GUARD_NVS_KEY, &stored) != ESP_OK)
            stored = 0;
        nvs_close(h);
    }

    uint32_t next = 0;
    if (abnormal) {
        next = stored < BOOT_GUARD_MAX ? stored + 1u : stored;
        if (next == 0) next = 1;
    }
    bool stored_ok = true;
    if (have_nvs && next != stored)
        stored_ok = guard_store_count(next);

    if (next == 0 && !stored_ok)
        s_state.count = stored; /* healthy boot clear failed: retry via mark_stable */
    else
        s_state.count = next;
    s_state.safe_mode = abnormal && next >= s_state.threshold;
    return s_state.safe_mode;
}

void hal_boot_guard_get(hal_boot_guard_state_t *out)
{
    if (!out) return;
    *out = s_state;
}

void hal_boot_guard_mark_stable(void)
{
    if (s_state.safe_mode) return;
    if (s_state.count == 0) return;
    if (guard_store_count(0)) {
        s_state.count = 0;
    }
}

void hal_boot_guard_clear(void)
{
    (void)guard_store_count(0);
    s_state.count = 0;
}
