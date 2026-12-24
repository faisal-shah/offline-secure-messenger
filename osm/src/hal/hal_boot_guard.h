#ifndef HAL_BOOT_GUARD_H
#define HAL_BOOT_GUARD_H

#include <stdbool.h>
#include <stdint.h>

/* Persistent abnormal-reset counter and safe-mode guard.
 *
 * On boot, an abnormal reset reason (panic, Task/Interrupt WDT, CPU lockup)
 * increments an NVS-backed consecutive-crash counter. Once it reaches the
 * threshold the firmware enters minimal safe mode instead of retrying the
 * full app in a reboot loop. A normal boot clears stale counts; a healthy
 * boot that runs for HAL_BOOT_GUARD_STABLE_UPTIME_MS also clears its count so
 * isolated crashes do not accumulate. Safe mode can clear the counter and
 * retry, or erase internal storage/NVS (marker + reboot recovery). */
#define HAL_BOOT_GUARD_THRESHOLD 3u
#define HAL_BOOT_GUARD_STABLE_UPTIME_MS 30000u

typedef struct {
    bool     safe_mode;
    bool     abnormal_reset;
    uint32_t count;
    uint32_t threshold;
} hal_boot_guard_state_t;

/* Call once at boot after NVS initialization. Returns true for safe mode. */
bool hal_boot_guard_begin(void);
void hal_boot_guard_get(hal_boot_guard_state_t *out);
/* Clear the persisted counter after a healthy stable run (no-op in safe mode). */
void hal_boot_guard_mark_stable(void);
/* Clear the persisted counter (safe-mode Retry or erase). */
void hal_boot_guard_clear(void);

#endif /* HAL_BOOT_GUARD_H */
