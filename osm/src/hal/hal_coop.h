#ifndef HAL_COOP_H
#define HAL_COOP_H

#include <stdbool.h>

/* Cooperative slicing for long-running work on the LVGL/main task.
 *
 * Shared code calls hal_cooperate() inside bounded loops (crypto KDF, OSM2
 * chunk I/O, JSON parse/serialize, flash/SD operations). On firmware it
 * yields to the scheduler for one tick at most every ~50 ms and resets the
 * task watchdog for the current task when that task is subscribed. Desktop
 * builds compile it to a no-op.
 *
 * hal_cooperate_force() always yields; use at explicit phase boundaries
 * (e.g. before/after a blocking vendor call) where a long gap is expected.
 *
 * Task watchdog helpers wrap the ESP-IDF task WDT so shared code stays
 * platform-neutral. They are no-ops on desktop. */
void hal_cooperate(void);
void hal_cooperate_force(void);
void hal_wdt_subscribe_current(void);
void hal_wdt_unsubscribe_current(void);
void hal_wdt_feed(void);
bool hal_wdt_current_subscribed(void);

#endif /* HAL_COOP_H */
