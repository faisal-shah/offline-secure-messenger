/* hal_time_posix.c — POSIX monotonic + emulated device wall clock */
#include "hal/hal_time.h"
#include "hal/hal_log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CLOCK_STATE_FILE "device_clock.json"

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
 * move the device's clock without changing the host system clock. The offset
 * and timezone override persist in the data directory like firmware NVS
 * osmclock so manual time and host sync survive simulator restarts. */
static time_t s_epoch_offset = 0;
static int s_tz_override_min = 0;
static bool s_tz_override_set = false;
static bool s_clock_loaded = false;

static void clock_load(void)
{
    if (s_clock_loaded) return;
    s_clock_loaded = true;
    s_epoch_offset = 0;
    s_tz_override_min = 0;
    s_tz_override_set = false;
    FILE *f = fopen(CLOCK_STATE_FILE, "r");
    if (!f) return;
    char buf[256];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    long long offset = 0;
    int tz = 0, tz_set = 0, consumed = 0;
    if (sscanf(buf, "{\"offset\":%lld,\"tz_min\":%d,\"tz_set\":%d}%n",
               &offset, &tz, &tz_set, &consumed) == 3 &&
        consumed > 0) {
        bool trailing_ok = true;
        for (size_t i = (size_t)consumed; i < n; i++) {
            char c = buf[i];
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
                trailing_ok = false;
                break;
            }
        }
        if (trailing_ok &&
            offset >= -4102444800LL && offset <= 4102444800LL &&
            tz >= -840 && tz <= 840 && (tz_set == 0 || tz_set == 1)) {
            s_epoch_offset = (time_t)offset;
            s_tz_override_min = tz;
            s_tz_override_set = tz_set != 0;
        }
    }
}

static bool clock_save(void)
{
    const char *tmp = CLOCK_STATE_FILE ".tmp";
    FILE *f = fopen(tmp, "w");
    if (!f) return false;
    int n = fprintf(f, "{\"offset\":%lld,\"tz_min\":%d,\"tz_set\":%d}\n",
                    (long long)s_epoch_offset, s_tz_override_min,
                    s_tz_override_set ? 1 : 0);
    bool ok = n > 0;
    if (fclose(f) != 0) ok = false;
    if (!ok) {
        unlink(tmp);
        return false;
    }
    if (rename(tmp, CLOCK_STATE_FILE) != 0) {
        unlink(tmp);
        return false;
    }
    return true;
}

void hal_time_init(void)
{
    clock_load();
}

void hal_time_tick(void)
{
    /* Offset + timezone are saved synchronously on change. */
}

time_t hal_time_now(void)
{
    clock_load();
    return time(NULL) + s_epoch_offset;
}

bool hal_time_set_epoch(time_t epoch)
{
    clock_load();
    if (epoch < HAL_TIME_MIN_EPOCH || epoch >= HAL_TIME_MAX_EPOCH) return false;
    time_t previous_offset = s_epoch_offset;
    s_epoch_offset = epoch - time(NULL);
    if (!clock_save()) {
        s_epoch_offset = previous_offset;
        hal_log("Time", "Could not persist clock state");
        return false;
    }
    return true;
}

int hal_time_tz_offset_minutes(void)
{
    clock_load();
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

bool hal_time_set_tz_offset_minutes(int minutes)
{
    clock_load();
    if (minutes < -840 || minutes > 840) return false;
    int previous_min = s_tz_override_min;
    bool previous_set = s_tz_override_set;
    if (previous_set && minutes == previous_min) return true;
    s_tz_override_min = minutes;
    s_tz_override_set = true;
    if (!clock_save()) {
        s_tz_override_min = previous_min;
        s_tz_override_set = previous_set;
        hal_log("Time", "Could not persist timezone override");
        return false;
    }
    return true;
}
