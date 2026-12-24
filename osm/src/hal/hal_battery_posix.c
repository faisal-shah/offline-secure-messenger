/* Desktop simulator battery stub: optional test injection via env. */
#include "hal_battery.h"
#include <stdlib.h>
#include <string.h>

static bool parse_long_env(const char *name, long *out)
{
    const char *env = getenv(name);
    if (!env || !env[0]) return false;
    char *end = NULL;
    long value = strtol(env, &end, 10);
    if (end == env || (end && *end != '\0')) return false;
    *out = value;
    return true;
}

bool hal_battery_read(hal_battery_status_t *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    long pct = 0, mv = 0;
    bool has_pct = parse_long_env("OSM_BATTERY_PERCENT", &pct);
    bool has_mv = parse_long_env("OSM_BATTERY_MV", &mv);
    if (has_pct && (pct < 0 || pct > 100)) return false;
    if (has_mv && (mv < 2500 || mv > 4600)) return false;
    if (!has_pct && !has_mv) return false;
    if (has_mv) {
        out->millivolts = (uint16_t)mv;
        out->percent = has_pct ? (uint8_t)pct
                               : hal_battery_mv_to_percent((int)mv);
    } else {
        out->percent = (uint8_t)pct;
        out->millivolts = hal_battery_percent_to_mv((uint8_t)pct);
    }
    out->valid = true;
    return true;
}
