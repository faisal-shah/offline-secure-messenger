/* Desktop simulator battery stub: optional test injection via env. */
#include "hal_battery.h"
#include <stdlib.h>
#include <string.h>

static uint16_t percent_to_mv(int pct)
{
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    return (uint16_t)(3300 + (pct * 900) / 100);
}

bool hal_battery_read(hal_battery_status_t *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    const char *env = getenv("OSM_BATTERY_PERCENT");
    if (!env || !env[0]) return false;
    char *end = NULL;
    long pct = strtol(env, &end, 10);
    if (end == env || (end && *end != '\0') || pct < 0 || pct > 100)
        return false;
    out->valid = true;
    out->percent = (uint8_t)pct;
    out->millivolts = percent_to_mv((int)pct);
    const char *mv_env = getenv("OSM_BATTERY_MV");
    if (mv_env && mv_env[0]) {
        long mv = strtol(mv_env, &end, 10);
        if (end != mv_env && (end && *end == '\0') && mv >= 2500 && mv <= 4500)
            out->millivolts = (uint16_t)mv;
    }
    return true;
}
