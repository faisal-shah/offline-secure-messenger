/* Desktop simulator boot-guard stub: no persistent reset counter, but tests
 * can inject safe mode with OSM_SIM_SAFE_MODE=1 (optional
 * OSM_SIM_CRASH_COUNT=3). */
#include "hal_boot_guard.h"
#include <stdlib.h>
#include <string.h>

static hal_boot_guard_state_t s_state;

bool hal_boot_guard_begin(void)
{
    memset(&s_state, 0, sizeof(s_state));
    s_state.threshold = HAL_BOOT_GUARD_THRESHOLD;
    const char *safe = getenv("OSM_SIM_SAFE_MODE");
    if (safe && safe[0] && safe[0] != '0') {
        long count = HAL_BOOT_GUARD_THRESHOLD;
        const char *env_count = getenv("OSM_SIM_CRASH_COUNT");
        if (env_count && env_count[0]) {
            long v = strtol(env_count, NULL, 10);
            if (v > 0 && v <= 100000) count = v;
        }
        s_state.safe_mode = true;
        s_state.abnormal_reset = true;
        s_state.count = (uint32_t)count;
    }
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
    s_state.count = 0;
    s_state.abnormal_reset = false;
}

void hal_boot_guard_clear(void)
{
    s_state.count = 0;
    s_state.abnormal_reset = false;
}
