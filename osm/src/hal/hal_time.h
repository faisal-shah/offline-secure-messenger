#ifndef HAL_TIME_H
#define HAL_TIME_H

#include <stdbool.h>
#include <stdint.h>
#include <time.h>

/* Get monotonic time in milliseconds (for LVGL tick and delays) */
uint32_t hal_get_ms(void);

/* Delay for the specified number of milliseconds */
void hal_delay_ms(uint32_t ms);

/* ---- Wall clock (UTC epoch seconds) ----
 * The board has no battery-backed external RTC: the firmware uses the
 * ESP32-S3 internal RTC via settimeofday(), restores the last saved time from
 * NVS after a power loss, and displays local time using a stored UTC offset
 * (updated by the Companion App). The simulator keeps an in-process offset
 * from the host clock so tests can set device time without touching the host.
 */
void    hal_time_init(void);
void    hal_time_tick(void);              /* periodic persistence hook */
time_t  hal_time_now(void);               /* current UTC epoch seconds */
bool    hal_time_set_epoch(time_t epoch); /* returns false for invalid range */
int     hal_time_tz_offset_minutes(void);
/* Set the displayed local UTC offset in minutes (-840..+840). Persists with
 * the clock state and returns false (leaving the previous offset in effect)
 * when the value is invalid or cannot be saved. */
bool    hal_time_set_tz_offset_minutes(int minutes);

/* Local-time conversions using the stored UTC offset (no TZ env dependency). */
void    hal_time_localtime(time_t epoch, struct tm *out);
time_t  hal_time_mktime_local(const struct tm *tm);

#define HAL_TIME_MIN_EPOCH ((time_t)946684800)    /* 2000-01-01T00:00:00Z */
#define HAL_TIME_MAX_EPOCH ((time_t)4102444800)   /* 2100-01-01T00:00:00Z */

static inline bool hal_time_is_set(void)
{
    time_t now = hal_time_now();
    return now >= HAL_TIME_MIN_EPOCH && now < HAL_TIME_MAX_EPOCH;
}

#endif /* HAL_TIME_H */
