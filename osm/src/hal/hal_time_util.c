/* Portable civil-date <-> epoch conversions using the HAL UTC offset. */
#include "hal_time.h"

static int64_t floor_div64(int64_t a, int64_t b)
{
    int64_t q = a / b;
    int64_t r = a % b;
    if (r < 0) q--;
    return q;
}

static int64_t days_from_civil(int y, unsigned m, unsigned d)
{
    y -= m <= 2;
    int era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    int mp = (int)m + ((int)m > 2 ? -3 : 9);
    unsigned doy = (unsigned)((153 * mp + 2) / 5 + (int)d - 1);
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

static void civil_from_days(int64_t z, int *y, unsigned *m, unsigned *d)
{
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int yy = (int)yoe + (int)era * 400;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    unsigned dd = doy - (153 * mp + 2) / 5 + 1;
    unsigned mm = mp + (mp < 10 ? 3 : (unsigned)-9);
    yy += (mm <= 2);
    *y = yy;
    *m = mm;
    *d = dd;
}

void hal_time_localtime(time_t epoch, struct tm *out)
{
    if (!out) return;
    time_t local = epoch + (time_t)hal_time_tz_offset_minutes() * 60;
    int64_t days = floor_div64((int64_t)local, 86400);
    int64_t rem = (int64_t)local - days * 86400;
    int y;
    unsigned m, d;
    civil_from_days(days, &y, &m, &d);

    out->tm_sec = (int)(rem % 60);
    out->tm_min = (int)((rem / 60) % 60);
    out->tm_hour = (int)(rem / 3600);
    out->tm_mday = (int)d;
    out->tm_mon = (int)m - 1;
    out->tm_year = y - 1900;
    int wd = (int)((days + 4) % 7);   /* 1970-01-01 was Thursday */
    if (wd < 0) wd += 7;
    out->tm_wday = wd;
    /* Day of year (0..365), computed from the civil date. */
    static const int cum_days[] =
        { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
    out->tm_yday = cum_days[(int)m - 1] + (int)d - 1 +
                   ((m > 2 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0)) ? 1 : 0);
    out->tm_isdst = 0;
}

time_t hal_time_mktime_local(const struct tm *tm)
{
    if (!tm) return (time_t)-1;
    int y = tm->tm_year + 1900;
    unsigned m = (unsigned)(tm->tm_mon + 1);
    unsigned d = (unsigned)tm->tm_mday;
    int64_t days = days_from_civil(y, m, d);
    int64_t local = days * 86400 + (int64_t)tm->tm_hour * 3600 +
                    (int64_t)tm->tm_min * 60 + tm->tm_sec;
    return (time_t)(local - (int64_t)hal_time_tz_offset_minutes() * 60);
}
