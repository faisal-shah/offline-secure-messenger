/* Lock-protected light-sleep statistics shared by the PM callbacks and the
 * debug-console commands (host-testable without ESP-IDF/LVGL). */
#ifndef LP_STATS_H
#define LP_STATS_H

#include <stdint.h>

typedef struct {
    uint32_t entries;
    uint32_t exits;
    uint32_t zero_exits;
    uint64_t expected_us;
    uint64_t actual_us;
    uint32_t expected_max_us;
    uint32_t min_us;
    uint32_t max_us;
    uint32_t ge1ms;
    uint32_t ge5ms;
    uint32_t ge10ms;
} lp_counters_t;

void lp_stats_reset(void);
void lp_stats_enter(int64_t sleep_time_us);
void lp_stats_exit(int64_t slept_us);
lp_counters_t lp_stats_snapshot(void);

#endif
