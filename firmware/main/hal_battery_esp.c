/* ESP32-S3 battery sense on the ES3C35P: GPIO8 = ADC1_CH7, 100K/100K divider
 * from BAT+ (ratio 2:1). No charger status line is wired to the MCU.
 * QEMU does not emulate the ADC; report no battery there. */
#include "hal/hal_battery.h"
#include "hal/hal_log.h"
#include "osm_board_pins.h"

#include "sdkconfig.h"
#include <string.h>

#if CONFIG_OSM_QEMU_TEST

bool hal_battery_read(hal_battery_status_t *out)
{
    if (out) memset(out, 0, sizeof(*out));
    return false;
}

#else

#include "esp_adc/adc_oneshot.h"
#include "esp_adc/adc_cali.h"
#include "esp_adc/adc_cali_scheme.h"

#define BAT_ADC_UNIT      ADC_UNIT_1
#define BAT_ADC_CHANNEL   ADC_CHANNEL_7
#define BAT_ADC_ATTEN     ADC_ATTEN_DB_12
#define BAT_DIVIDER_NUM   2
#define BAT_MIN_MV        2500
#define BAT_MAX_MV        4600

static adc_oneshot_unit_handle_t s_adc;
static adc_cali_handle_t s_cali;
static bool s_adc_tried;
static bool s_cali_tried;

static void battery_adc_init(void)
{
    if (s_adc_tried) return;
    s_adc_tried = true;

    adc_oneshot_unit_init_cfg_t unit_cfg = {
        .unit_id = BAT_ADC_UNIT,
        .clk_src = ADC_RTC_CLK_SRC_DEFAULT,
        .ulp_mode = ADC_ULP_MODE_DISABLE,
    };
    if (adc_oneshot_new_unit(&unit_cfg, &s_adc) != ESP_OK) {
        hal_log("Battery", "ADC unit init failed");
        s_adc = NULL;
        return;
    }
    adc_oneshot_chan_cfg_t chan_cfg = {
        .atten = BAT_ADC_ATTEN,
        .bitwidth = ADC_BITWIDTH_DEFAULT,
    };
    if (adc_oneshot_config_channel(s_adc, BAT_ADC_CHANNEL, &chan_cfg) != ESP_OK) {
        hal_log("Battery", "ADC channel config failed");
        adc_oneshot_del_unit(s_adc);
        s_adc = NULL;
        return;
    }

    if (!s_cali_tried) {
        s_cali_tried = true;
#if ADC_CALI_SCHEME_CURVE_FITTING_SUPPORTED
        adc_cali_curve_fitting_config_t cfg = {
            .unit_id = BAT_ADC_UNIT,
            .chan = BAT_ADC_CHANNEL,
            .atten = BAT_ADC_ATTEN,
            .bitwidth = ADC_BITWIDTH_DEFAULT,
        };
        if (adc_cali_create_scheme_curve_fitting(&cfg, &s_cali) != ESP_OK) {
            s_cali = NULL;
        }
#elif ADC_CALI_SCHEME_LINE_FITTING_SUPPORTED
        adc_cali_line_fitting_config_t cfg = {
            .unit_id = BAT_ADC_UNIT,
            .atten = BAT_ADC_ATTEN,
            .bitwidth = ADC_BITWIDTH_DEFAULT,
        };
        if (adc_cali_create_scheme_line_fitting(&cfg, &s_cali) != ESP_OK) {
            s_cali = NULL;
        }
#endif
    }
}

static uint8_t mv_to_percent(int mv)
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

bool hal_battery_read(hal_battery_status_t *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    battery_adc_init();
    if (!s_adc) return false;

    int raw_sum = 0;
    int samples = 0;
    for (int i = 0; i < 8; i++) {
        int raw = 0;
        if (adc_oneshot_read(s_adc, BAT_ADC_CHANNEL, &raw) != ESP_OK) {
            if (i == 0) return false;
            continue;
        }
        raw_sum += raw;
        samples++;
    }
    if (samples == 0) return false;
    int raw = raw_sum / samples;
    int adc_mv = 0;
    if (s_cali) {
        if (adc_cali_raw_to_voltage(s_cali, raw, &adc_mv) != ESP_OK)
            adc_mv = 0;
    }
    if (adc_mv <= 0) {
        /* Fallback: approximate 12 dB range (~0..3100 mV). */
        adc_mv = (raw * 3100) / 4095;
    }
    int battery_mv = adc_mv * BAT_DIVIDER_NUM;
    if (battery_mv < BAT_MIN_MV || battery_mv > BAT_MAX_MV)
        return false;
    out->valid = true;
    out->millivolts = (uint16_t)battery_mv;
    out->percent = mv_to_percent(battery_mv);
    return true;
}

#endif /* CONFIG_OSM_QEMU_TEST */
