#ifndef HAL_BATTERY_H
#define HAL_BATTERY_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool     valid;
    uint16_t millivolts;
    uint8_t  percent;
} hal_battery_status_t;

/* Single-cell Li-ion voltage/percent curve shared by firmware and the desktop
 * simulator. Valid range is 2.5-4.6 V; the display curve spans 3.3-4.2 V. */
static inline uint8_t hal_battery_mv_to_percent(int mv)
{
    static const struct { int mv; int pct; } curve[] = {
        { 3300, 0 }, { 3500, 10 }, { 3650, 25 }, { 3750, 40 },
        { 3850, 55 }, { 3950, 70 }, { 4050, 85 }, { 4150, 95 },
        { 4200, 100 },
    };
    const int n = (int)(sizeof(curve) / sizeof(curve[0]));
    if (mv <= curve[0].mv) return 0;
    if (mv >= curve[n - 1].mv) return 100;
    for (int i = 1; i < n; i++) {
        if (mv <= curve[i].mv) {
            int span_mv = curve[i].mv - curve[i - 1].mv;
            int span_pct = curve[i].pct - curve[i - 1].pct;
            int offset = mv - curve[i - 1].mv;
            return (uint8_t)(curve[i - 1].pct +
                             (offset * span_pct) / span_mv);
        }
    }
    return 100;
}

static inline uint16_t hal_battery_percent_to_mv(uint8_t pct)
{
    static const struct { int mv; int pct; } curve[] = {
        { 3300, 0 }, { 3500, 10 }, { 3650, 25 }, { 3750, 40 },
        { 3850, 55 }, { 3950, 70 }, { 4050, 85 }, { 4150, 95 },
        { 4200, 100 },
    };
    const int n = (int)(sizeof(curve) / sizeof(curve[0]));
    if (pct >= 100) return (uint16_t)curve[n - 1].mv;
    if (pct == 0) return (uint16_t)curve[0].mv;
    for (int i = 1; i < n; i++) {
        if (pct <= curve[i].pct) {
            int span_pct = curve[i].pct - curve[i - 1].pct;
            int span_mv = curve[i].mv - curve[i - 1].mv;
            int offset_pct = (int)pct - curve[i - 1].pct;
            return (uint16_t)(curve[i - 1].mv +
                              (offset_pct * span_mv + span_pct / 2) /
                                  span_pct);
        }
    }
    return (uint16_t)curve[n - 1].mv;
}

/* Read the battery voltage/charge estimate. Returns false and sets valid=false
 * when no plausible battery reading is available (desktop simulator without
 * OSM_BATTERY_PERCENT/OSM_BATTERY_MV, QEMU, or ADC read failure). */
bool hal_battery_read(hal_battery_status_t *out);

#ifndef OSM_MCU_BUILD
/* Desktop test hook: override battery percent (0..100) or -1 to clear. */
void hal_battery_sim_set(int percent);
#endif

#endif /* HAL_BATTERY_H */
