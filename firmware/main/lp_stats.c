#include "lp_stats.h"

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <string.h>

static uint32_t s_entries;
static uint32_t s_exits;
static uint32_t s_zero_exits;
static uint64_t s_expected_us;
static uint64_t s_actual_us;
static uint32_t s_expected_max_us;
static uint32_t s_min_us = UINT32_MAX;
static uint32_t s_max_us;
static uint32_t s_ge1ms;
static uint32_t s_ge5ms;
static uint32_t s_ge10ms;
static portMUX_TYPE s_stats_mux = portMUX_INITIALIZER_UNLOCKED;

void lp_stats_reset(void)
{
    taskENTER_CRITICAL(&s_stats_mux);
    s_entries = 0;
    s_exits = 0;
    s_zero_exits = 0;
    s_expected_us = 0;
    s_actual_us = 0;
    s_expected_max_us = 0;
    s_min_us = UINT32_MAX;
    s_max_us = 0;
    s_ge1ms = 0;
    s_ge5ms = 0;
    s_ge10ms = 0;
    taskEXIT_CRITICAL(&s_stats_mux);
}

void lp_stats_enter(int64_t sleep_time_us)
{
    uint32_t expected = sleep_time_us > 0 ? (uint32_t)sleep_time_us : 0;
    taskENTER_CRITICAL(&s_stats_mux);
    s_entries++;
    s_expected_us += (uint64_t)expected;
    if (expected > s_expected_max_us) s_expected_max_us = expected;
    taskEXIT_CRITICAL(&s_stats_mux);
}

void lp_stats_exit(int64_t slept_us)
{
    uint32_t d = slept_us > 0
                     ? (slept_us > (int64_t)UINT32_MAX ? UINT32_MAX
                                                       : (uint32_t)slept_us)
                     : 0;
    taskENTER_CRITICAL(&s_stats_mux);
    s_exits++;
    if (d == 0) {
        s_zero_exits++;
        taskEXIT_CRITICAL(&s_stats_mux);
        return;
    }
    s_actual_us += (uint64_t)d;
    if (s_min_us == UINT32_MAX || d < s_min_us) s_min_us = d;
    if (d > s_max_us) s_max_us = d;
    if (d >= 1000u) s_ge1ms++;
    if (d >= 5000u) s_ge5ms++;
    if (d >= 10000u) s_ge10ms++;
    taskEXIT_CRITICAL(&s_stats_mux);
}

lp_counters_t lp_stats_snapshot(void)
{
    lp_counters_t c;
    memset(&c, 0, sizeof(c));
    taskENTER_CRITICAL(&s_stats_mux);
    c.entries = s_entries;
    c.exits = s_exits;
    c.zero_exits = s_zero_exits;
    c.expected_us = s_expected_us;
    c.actual_us = s_actual_us;
    c.expected_max_us = s_expected_max_us;
    c.min_us = (s_exits > s_zero_exits && s_min_us != UINT32_MAX)
                   ? s_min_us : 0;
    c.max_us = s_max_us;
    c.ge1ms = s_ge1ms;
    c.ge5ms = s_ge5ms;
    c.ge10ms = s_ge10ms;
    taskEXIT_CRITICAL(&s_stats_mux);
    return c;
}
