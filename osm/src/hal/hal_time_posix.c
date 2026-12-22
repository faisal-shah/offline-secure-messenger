/* hal_time_posix.c — POSIX monotonic + emulated device wall clock */
#include "hal/hal_time.h"
#include <time.h>
#include <unistd.h>

uint32_t hal_get_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

void hal_delay_ms(uint32_t ms)
{
    usleep(ms * 1000);
}

/* Device clock is host time plus a settable offset, so simulator tests can
 * move the device's clock without changing the host system clock. */
static time_t s_epoch_offset = 0;
static int s_tz_override_min = 0;
static bool s_tz_override_set = false;

void hal_time_init(void)
{
    /* Nothing to restore on desktop: host time is authoritative. */
}

void hal_time_tick(void)
{
    /* No persistence needed for the simulator's adjusted clock. */
}

time_t hal_time_now(void)
{
    return time(NULL) + s_epoch_offset;
}

bool hal_time_set_epoch(time_t epoch)
{
    if (epoch < HAL_TIME_MIN_EPOCH || epoch >= HAL_TIME_MAX_EPOCH) return false;
    s_epoch_offset = epoch - time(NULL);
    return true;
}

int hal_time_tz_offset_minutes(void)
{
    if (s_tz_override_set) return s_tz_override_min;
    time_t now = time(NULL);
    struct tm lt;
    localtime_r(&now, &lt);
    /* Interpreting local wall-clock fields as UTC yields now + offset. */
    struct tm copy = lt;
    copy.tm_isdst = 0;
    time_t local_as_utc = timegm(&copy);
    return (int)((local_as_utc - now) / 60);
}

void hal_time_set_tz_offset_minutes(int minutes)
{
    if (minutes < -840) minutes = -840;
    if (minutes > 840) minutes = 840;
    s_tz_override_min = minutes;
    s_tz_override_set = true;
}
