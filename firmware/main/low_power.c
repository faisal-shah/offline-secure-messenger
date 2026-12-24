/* Dev-only low-power bench diagnostics.
 *
 * Compiled only into CONFIG_OSM_DEBUG_UI builds. Production images never
 * contain this code; CONFIG_PM_PROFILING / CONFIG_PM_LIGHT_SLEEP_CALLBACKS
 * are also explicitly disabled in production and QEMU profiles.
 */
#include "sdkconfig.h"
#include "low_power.h"

#if CONFIG_OSM_DEBUG_UI

#include "app.h"
#include "fmt_util.h"
#include "hal/hal_time.h"
#include "screens/ui_common.h"

#include "esp_heap_caps.h"
#include "esp_pm.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "driver/usb_serial_jtag.h"
#include "nvs.h"
#include "lvgl.h"
#include "misc/lv_timer_private.h"
#include "freertos/FreeRTOS.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LP_NVS_NS          "osmlp"
#define LP_NVS_RESULT      "result"
#define LP_NVS_RUNNING     "running"
#define LP_RESULT_MAGIC    0x4C505445u /* "LPTE" */
#define LP_RESULT_VERSION  2u
#define LP_ON_PHASE_MS     1500u
#define LP_WAKE_SETTLE_MS  500u
#define LP_OFF_TIMER_MS    500u

#ifndef CONFIG_USJ_NO_AUTO_LS_ON_CONNECTION
#define LP_USJ_NO_AUTO_LS 0
#else
#define LP_USJ_NO_AUTO_LS CONFIG_USJ_NO_AUTO_LS_ON_CONNECTION
#endif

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

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t fail_bits;
    uint32_t off_requested_ms;
    uint32_t elapsed_ms;
    uint32_t on_elapsed_ms;
    uint32_t off_elapsed_ms;
    uint32_t on_entries;
    uint32_t on_exits;
    uint64_t on_actual_us;
    uint32_t off_entries;
    uint32_t off_exits;
    uint32_t off_zero_exits;
    uint32_t off_min_us;
    uint32_t off_max_us;
    uint32_t off_ge1ms;
    uint32_t off_ge5ms;
    uint32_t off_ge10ms;
    uint64_t off_expected_us;
    uint64_t off_actual_us;
    uint32_t off_expected_max_us;
    uint32_t off_timer_sample_ms;
    uint32_t off_unpaused_timers;
    uint32_t off_min_period_ms;
    uint32_t off_refr_period;
    uint32_t off_refr_paused;
    uint32_t off_touch_period;
    uint32_t off_touch_paused;
    uint32_t bright_before;
    uint32_t bright_after;
    uint32_t level_after;
    uint32_t wake_ok;
    uint32_t overlay_after;
    uint32_t usb_lock_config;
    uint32_t usb_connected_before;
    uint32_t heap_before;
    uint32_t heap_after;
} lp_result_t;

static volatile uint32_t s_entries;
static volatile uint32_t s_exits;
static volatile uint32_t s_zero_exits;
static volatile uint64_t s_expected_us;
static volatile uint64_t s_actual_us;
static volatile uint32_t s_expected_max_us;
static volatile uint32_t s_min_us = UINT32_MAX;
static volatile uint32_t s_max_us;
static volatile uint32_t s_ge1ms;
static volatile uint32_t s_ge5ms;
static volatile uint32_t s_ge10ms;

enum {
    LP_IDLE = 0,
    LP_ON_PHASE,
    LP_OFF_PHASE,
    LP_WAKE_PHASE,
};

static uint32_t s_phase = LP_IDLE;
static uint32_t s_phase_start;
static uint32_t s_start_ms;
static uint32_t s_off_phase_started_ms;
static uint32_t s_off_requested_ms;
static bool s_serial_quiet;
static lv_timer_t *s_test_timer;
static lp_counters_t s_base_all;
static lp_counters_t s_base_off;
static lp_counters_t s_on_snapshot;
static lp_counters_t s_off_snapshot;
static lp_result_t s_result;
static esp_timer_handle_t s_safety_timer;

#if CONFIG_PM_LIGHT_SLEEP_CALLBACKS
static esp_err_t lp_sleep_enter_cb(int64_t sleep_time_us, void *arg)
{
    (void)arg;
    uint32_t expected = sleep_time_us > 0 ? (uint32_t)sleep_time_us : 0;
    s_entries++;
    s_expected_us += (uint64_t)expected;
    if (expected > s_expected_max_us) s_expected_max_us = expected;
    return ESP_OK;
}

static esp_err_t lp_sleep_exit_cb(int64_t slept_us, void *arg)
{
    (void)arg;
    uint32_t d = slept_us > 0
                     ? (slept_us > (int64_t)UINT32_MAX ? UINT32_MAX
                                                       : (uint32_t)slept_us)
                     : 0;
    s_exits++;
    if (d == 0) {
        s_zero_exits++;
        return ESP_OK;
    }
    s_actual_us += (uint64_t)d;
    if (s_min_us == UINT32_MAX || d < s_min_us) s_min_us = d;
    if (d > s_max_us) s_max_us = d;
    if (d >= 1000u) s_ge1ms++;
    if (d >= 5000u) s_ge5ms++;
    if (d >= 10000u) s_ge10ms++;
    return ESP_OK;
}
#endif

static void lp_safety_arm(uint64_t timeout_us);

static lp_counters_t lp_snapshot(void)
{
    lp_counters_t c;
    memset(&c, 0, sizeof(c));
    c.entries = s_entries;
    c.exits = s_exits;
    c.zero_exits = s_zero_exits;
    c.expected_us = s_expected_us;
    c.actual_us = s_actual_us;
    c.expected_max_us = s_expected_max_us;
    c.min_us = (s_exits > s_zero_exits && s_min_us != UINT32_MAX) ? s_min_us : 0;
    c.max_us = s_max_us;
    c.ge1ms = s_ge1ms;
    c.ge5ms = s_ge5ms;
    c.ge10ms = s_ge10ms;
    return c;
}

static void lp_counters_delta(const lp_counters_t *now, const lp_counters_t *base,
                              lp_counters_t *out)
{
    memset(out, 0, sizeof(*out));
    out->entries = now->entries - base->entries;
    out->exits = now->exits - base->exits;
    out->zero_exits = now->zero_exits - base->zero_exits;
    out->expected_us = now->expected_us - base->expected_us;
    out->actual_us = now->actual_us - base->actual_us;
    out->expected_max_us = now->expected_max_us;
    out->max_us = now->max_us;
    out->ge1ms = now->ge1ms - base->ge1ms;
    out->ge5ms = now->ge5ms - base->ge5ms;
    out->ge10ms = now->ge10ms - base->ge10ms;
    /* Interval minimum only needs to be representative; use overall min if
     * it fell inside this delta window. */
    out->min_us = (now->exits > base->exits &&
                   now->min_us <= now->max_us)
                      ? now->min_us
                      : 0;
}

void low_power_reset_stats(void)
{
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
}

bool low_power_serial_quiet(void)
{
    return s_serial_quiet;
}

static bool nvs_write_blob(const char *key, const void *data, size_t len)
{
    nvs_handle_t h;
    if (nvs_open(LP_NVS_NS, NVS_READWRITE, &h) != ESP_OK) return false;
    esp_err_t err = nvs_set_blob(h, key, data, len);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err == ESP_OK;
}

static bool nvs_read_blob(const char *key, void *data, size_t *len)
{
    nvs_handle_t h;
    if (nvs_open(LP_NVS_NS, NVS_READONLY, &h) != ESP_OK) return false;
    size_t sz = *len;
    esp_err_t err = nvs_get_blob(h, key, data, &sz);
    nvs_close(h);
    if (err != ESP_OK) return false;
    *len = sz;
    return true;
}

static void nvs_set_running(bool running)
{
    if (running) {
        uint8_t v = 1;
        (void)nvs_write_blob(LP_NVS_RUNNING, &v, sizeof(v));
    } else {
        nvs_handle_t h;
        if (nvs_open(LP_NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
            (void)nvs_erase_key(h, LP_NVS_RUNNING);
            (void)nvs_commit(h);
            nvs_close(h);
        }
    }
}

void low_power_clear_result(void)
{
    nvs_handle_t h;
    if (nvs_open(LP_NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        (void)nvs_erase_key(h, LP_NVS_RESULT);
        (void)nvs_erase_key(h, LP_NVS_RUNNING);
        (void)nvs_commit(h);
        nvs_close(h);
    }
}

void low_power_note_activity(void)
{
#if CONFIG_OSM_LP_TEST
    if (s_phase == LP_IDLE) lp_safety_arm(120ULL * 1000000ULL);
#endif
}

bool low_power_format_stats(char *out, size_t out_len)
{
    if (!out || out_len == 0) return false;
    lp_counters_t c = lp_snapshot();
    uint32_t sleeps = c.exits >= c.zero_exits ? c.exits - c.zero_exits : 0;
    char exp_s[24], act_s[24];
    osm_u64_to_dec(c.expected_us, exp_s, sizeof(exp_s));
    osm_u64_to_dec(c.actual_us, act_s, sizeof(act_s));
    int n = snprintf(out, out_len,
        "entries=%u,exits=%u,zero=%u,sleeps=%u,expected_us=%s,actual_us=%s,"
        "expected_max_us=%u,min_us=%u,max_us=%u,ge1ms=%u,ge5ms=%u,ge10ms=%u,"
        "serial_quiet=%d,phase=%u,screen=%s",
        (unsigned)c.entries, (unsigned)c.exits, (unsigned)c.zero_exits,
        (unsigned)sleeps, exp_s, act_s, (unsigned)c.expected_max_us,
        (unsigned)c.min_us,
        (unsigned)c.max_us, (unsigned)c.ge1ms, (unsigned)c.ge5ms,
        (unsigned)c.ge10ms, s_serial_quiet ? 1 : 0, (unsigned)s_phase,
        hal_power_screen_name(app_screen_get_state()));
    return n > 0 && (size_t)n < out_len;
}

static bool parse_pm_dump(const char *dump, char *out, size_t out_len)
{
    int slp_counts = -1, slp_reject = -1;
    long long mode_sleep_us = 0, apb_min_us = 0, apb_max_us = 0,
              cpu_max_us = 0;
    int mode_sleep_pct = 0;
    int osm_screen = -1, usb_active = -1;
    char active_locks[192] = "";
    size_t active_len = 0;

    size_t dump_sz = strlen(dump ? dump : "");
    char *copy = (char *)malloc(dump_sz + 1);
    if (!copy) return false;
    if (dump) memcpy(copy, dump, dump_sz + 1);
    else copy[0] = '\0';
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        while (*line == ' ' || *line == '\t') line++;
        if (*line == '\0') continue;
        if (strstr(line, "light_sleep_counts:")) {
            const char *p = strstr(line, "light_sleep_counts:");
            (void)sscanf(p, "light_sleep_counts:%d light_sleep_reject_counts:%d",
                         &slp_counts, &slp_reject);
            const char *r = strstr(line, "light_sleep_reject_counts:");
            if (r) sscanf(r, "light_sleep_reject_counts:%d", &slp_reject);
            continue;
        }
        char tok1[32] = "", tok2[32] = "";
        if (sscanf(line, "%31s %31s", tok1, tok2) == 2) {
            if (strcmp(tok1, "SLEEP") == 0 ||
                strcmp(tok1, "APB_MIN") == 0 ||
                strcmp(tok1, "APB_MAX") == 0 ||
                strcmp(tok1, "CPU_MAX") == 0) {
                /* Mode rows look like "SLEEP     80 M   277461   3 %" or
                 * "CPU_MAX   160M  1911275  22%" (the CPU_freq field has an
                 * embedded space for single-digit MHz values). Strip '%' and
                 * use the last two whitespace-separated tokens. */
                char tmp[128];
                snprintf(tmp, sizeof(tmp), "%s", line);
                for (char *q = tmp; *q; q++)
                    if (*q == '%') *q = ' ';
                char toks[8][24];
                int nt = 0;
                char *sp = NULL;
                for (char *tok = strtok_r(tmp, " \t", &sp);
                     tok && nt < 8; tok = strtok_r(NULL, " \t", &sp))
                    snprintf(toks[nt++], sizeof(toks[0]), "%s", tok);
                if (nt >= 4) {
                    long long t = strtoll(toks[nt - 2], NULL, 10);
                    int pct = atoi(toks[nt - 1]);
                    if (strcmp(tok1, "SLEEP") == 0) {
                        mode_sleep_us = t;
                        mode_sleep_pct = pct;
                    } else if (strcmp(tok1, "APB_MIN") == 0) {
                        apb_min_us = t;
                    } else if (strcmp(tok1, "APB_MAX") == 0) {
                        apb_max_us = t;
                    } else if (strcmp(tok1, "CPU_MAX") == 0) {
                        cpu_max_us = t;
                    }
                }
                continue;
            }
        }
        if (strcmp(tok1, "Name") == 0 || strcmp(tok1, "Lock") == 0 ||
            strcmp(tok1, "Time") == 0 || strcmp(tok1, "Mode") == 0 ||
            strcmp(tok1, "Sleep") == 0) {
            continue;
        }
        char name[32] = "", type[32] = "";
        int arg = 0, active = 0;
        int fields = sscanf(line, "%31s %31s %d %d",
                            name, type, &arg, &active);
        if (fields >= 4 && active >= 0) {
            if (strcmp(name, "osm_screen") == 0) osm_screen = active;
            if (strcmp(name, "usb_serial_jtag") == 0) usb_active = active;
            if (active > 0 && active_len + strlen(name) + 2 < sizeof(active_locks)) {
                if (active_len) active_locks[active_len++] = '|';
                strcpy(active_locks + active_len, name);
                active_len += strlen(name);
            }
        }
    }
    free(copy);

    char sleep_s[24], apbmin_s[24], apbmax_s[24], cpumax_s[24];
    osm_i64_to_dec(mode_sleep_us, sleep_s, sizeof(sleep_s));
    osm_i64_to_dec(apb_min_us, apbmin_s, sizeof(apbmin_s));
    osm_i64_to_dec(apb_max_us, apbmax_s, sizeof(apbmax_s));
    osm_i64_to_dec(cpu_max_us, cpumax_s, sizeof(cpumax_s));
    int n = snprintf(out, out_len,
        "osm_screen=%d,usb_serial_jtag=%d,light_sleep_counts=%d,"
        "light_sleep_reject=%d,mode_sleep_us=%s,mode_sleep_pct=%d,"
        "mode_apb_min_us=%s,mode_apb_max_us=%s,mode_cpu_max_us=%s,"
        "active_locks=%s",
        osm_screen, usb_active, slp_counts, slp_reject, sleep_s,
        mode_sleep_pct, apbmin_s, apbmax_s, cpumax_s,
        active_locks[0] ? active_locks : "-");
    return n > 0 && (size_t)n < out_len;
}

bool low_power_format_pm_stats(char *out, size_t out_len)
{
    if (!out || out_len == 0) return false;
    out[0] = '\0';
#if CONFIG_PM_ENABLE
    char *dump = NULL;
    size_t dump_len = 0;
    FILE *f = open_memstream(&dump, &dump_len);
    if (!f) return false;
    esp_err_t err = esp_pm_dump_locks(f);
    fclose(f);
    bool ok = (err == ESP_OK) && parse_pm_dump(dump, out, out_len);
    free(dump);
    return ok;
#else
    return false;
#endif
}

bool low_power_format_pm_raw(char *out, size_t out_len)
{
    if (!out || out_len == 0) return false;
    out[0] = '\0';
#if CONFIG_PM_ENABLE
    char *dump = NULL;
    size_t dump_len = 0;
    FILE *f = open_memstream(&dump, &dump_len);
    if (!f) return false;
    esp_err_t err = esp_pm_dump_locks(f);
    fclose(f);
    if (err != ESP_OK || !dump) {
        free(dump);
        return false;
    }
    size_t o = 0;
    for (size_t i = 0; dump[i] && o + 1 < out_len; i++) {
        char c = dump[i];
        if (c == '\n' || c == '\r') c = '|';
        out[o++] = c;
    }
    out[o] = '\0';
    free(dump);
    return true;
#else
    return false;
#endif
}

#if CONFIG_OSM_LP_TEST
static void lp_safety_cb(void *arg)
{
    (void)arg;
    esp_restart();
}
#endif

static void lp_safety_arm(uint64_t timeout_us)
{
#if CONFIG_OSM_LP_TEST
    if (!s_safety_timer) return;
    esp_timer_stop(s_safety_timer);
    esp_timer_start_once(s_safety_timer, timeout_us);
#else
    (void)timeout_us;
#endif
}

static void lp_clear_counters(void)
{
    low_power_reset_stats();
}

static void lp_snapshot_to_result(const lp_counters_t *on,
                                  const lp_counters_t *off)
{
    s_result.on_entries = on->entries;
    s_result.on_exits = on->exits;
    s_result.on_actual_us = on->actual_us;
    s_result.off_entries = off->entries;
    s_result.off_exits = off->exits;
    s_result.off_zero_exits = off->zero_exits;
    s_result.off_min_us = off->min_us;
    s_result.off_max_us = off->max_us;
    s_result.off_ge1ms = off->ge1ms;
    s_result.off_ge5ms = off->ge5ms;
    s_result.off_ge10ms = off->ge10ms;
    s_result.off_expected_us = off->expected_us;
    s_result.off_actual_us = off->actual_us;
    s_result.off_expected_max_us = off->expected_max_us;
}

static void lp_finish_test(void)
{
    lp_snapshot_to_result(&s_on_snapshot, &s_off_snapshot);
    s_result.elapsed_ms = hal_get_ms() - s_start_ms;
    s_result.bright_after = (uint32_t)app_screen_brightness_setting();
    s_result.level_after = (uint32_t)app_screen_brightness_percent();
    s_result.wake_ok = app_screen_get_state() == HAL_SCREEN_ON ? 1u : 0u;
    s_result.overlay_after = ui_wake_overlay_is_visible() ? 1u : 0u;
    s_result.heap_after = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_INTERNAL);

    uint32_t fail = 0;
    if (s_result.on_entries != 0 || s_result.on_actual_us != 0)
        fail |= 1u; /* slept while display held the screen lock */
    if (s_result.off_entries == 0 || s_result.off_actual_us == 0)
        fail |= 2u; /* never entered light sleep while screen off */
    if (s_result.wake_ok == 0 || s_result.overlay_after != 0)
        fail |= 4u; /* did not wake cleanly */
    if (s_result.bright_after != s_result.bright_before ||
        s_result.level_after != s_result.bright_before)
        fail |= 8u; /* brightness state lost across sleep */
    s_result.fail_bits = fail;
    s_result.magic = LP_RESULT_MAGIC;
    s_result.version = LP_RESULT_VERSION;
    s_result.elapsed_ms = hal_get_ms() - s_start_ms;

    (void)nvs_write_blob(LP_NVS_RESULT, &s_result, sizeof(s_result));
    nvs_set_running(false);
    s_phase = LP_IDLE;
    s_serial_quiet = false;
    if (s_test_timer) lv_timer_pause(s_test_timer);
    if (s_safety_timer) esp_timer_stop(s_safety_timer);
    /* USB-Serial/JTAG cannot operate after light sleep on ESP32-S3; a clean
     * software reset re-enumerates the console and lets the host read the
     * NVS result. */
    esp_restart();
}

static void lp_test_timer_cb(lv_timer_t *timer)
{
    (void)timer;
    if (s_phase == LP_IDLE) return;
    uint32_t now = hal_get_ms();
    if (s_phase == LP_ON_PHASE) {
        if (now - s_phase_start < LP_ON_PHASE_MS) return;
        lp_counters_t on_now = lp_snapshot();
        lp_counters_delta(&on_now, &s_base_all, &s_on_snapshot);
        s_base_off = on_now;
        s_result.on_elapsed_ms = now - s_phase_start;
        s_result.bright_before = (uint32_t)app_screen_brightness_setting();
        s_result.heap_before = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
        s_phase = LP_OFF_PHASE;
        s_phase_start = now;
        s_off_phase_started_ms = now;
        s_serial_quiet = true;
        lv_timer_set_period(s_test_timer, LP_OFF_TIMER_MS);
        lv_timer_reset(s_test_timer);
        app_screen_force_state(HAL_SCREEN_OFF);
    } else if (s_phase == LP_OFF_PHASE) {
        if (s_result.off_timer_sample_ms == 0 &&
            now - s_off_phase_started_ms >= 500u) {
            lv_timer_t *touch_t = g_app.mouse
                                      ? lv_indev_get_read_timer(g_app.mouse)
                                      : NULL;
            lv_timer_t *refr_t = g_app.dev_disp
                                     ? lv_display_get_refr_timer(g_app.dev_disp)
                                     : NULL;
            if (touch_t) {
                s_result.off_touch_period = touch_t->period;
                s_result.off_touch_paused = touch_t->paused ? 1u : 0u;
            }
            if (refr_t) {
                s_result.off_refr_period = refr_t->period;
                s_result.off_refr_paused = refr_t->paused ? 1u : 0u;
            }
            uint32_t min_p = 0xFFFFFFFFu;
            uint32_t cnt = 0;
            for (lv_timer_t *t = lv_timer_get_next(NULL); t;
                 t = lv_timer_get_next(t)) {
                if (t->paused) continue;
                cnt++;
                if (t->period && t->period < min_p) min_p = t->period;
            }
            s_result.off_unpaused_timers = cnt;
            s_result.off_min_period_ms =
                min_p == 0xFFFFFFFFu ? 0u : min_p;
            s_result.off_timer_sample_ms =
                now - s_off_phase_started_ms ? now - s_off_phase_started_ms : 1u;
        }
        if (now - s_phase_start < s_off_requested_ms) return;
        lp_counters_t off_now = lp_snapshot();
        lp_counters_delta(&off_now, &s_base_off, &s_off_snapshot);
        s_result.off_elapsed_ms = now - s_off_phase_started_ms;
        s_phase = LP_WAKE_PHASE;
        s_phase_start = now;
        s_serial_quiet = false;
        lv_timer_set_period(s_test_timer, 20);
        lv_timer_reset(s_test_timer);
        app_screen_wake();
    } else if (s_phase == LP_WAKE_PHASE) {
        if (now - s_phase_start < LP_WAKE_SETTLE_MS) return;
        lp_finish_test();
    }
}

bool low_power_start_test(uint32_t off_ms, char *err, size_t err_len)
{
    if (s_phase != LP_IDLE) {
        if (err && err_len) snprintf(err, err_len, "busy");
        return false;
    }
    if (off_ms < 1000u || off_ms > 300000u) {
        if (err && err_len) snprintf(err, err_len, "range");
        return false;
    }
    if (!s_test_timer) {
        if (err && err_len) snprintf(err, err_len, "unavailable");
        return false;
    }
    s_off_requested_ms = off_ms;
    memset(&s_result, 0, sizeof(s_result));
    memset(&s_on_snapshot, 0, sizeof(s_on_snapshot));
    memset(&s_off_snapshot, 0, sizeof(s_off_snapshot));
    s_result.off_requested_ms = off_ms;
    s_result.usb_lock_config = LP_USJ_NO_AUTO_LS ? 1u : 0u;
    s_result.usb_connected_before =
        usb_serial_jtag_is_connected() ? 1u : 0u;
    s_result.on_elapsed_ms = 0;
    s_result.off_elapsed_ms = 0;
    s_start_ms = hal_get_ms();
    lp_clear_counters();
    s_base_all = lp_snapshot();
    s_base_off = s_base_all;
    nvs_set_running(true);
    s_phase = LP_ON_PHASE;
    s_phase_start = s_start_ms;
    s_serial_quiet = false;
    app_note_activity();
    app_screen_force_state(HAL_SCREEN_ON);
    lv_timer_set_period(s_test_timer, 50);
    lv_timer_reset(s_test_timer);
    lv_timer_resume(s_test_timer);
    lp_safety_arm((uint64_t)(off_ms + 30000u) * 1000ULL);
    return true;
}

bool low_power_format_result(char *out, size_t out_len)
{
    if (!out || out_len == 0) return false;
    lp_result_t r;
    memset(&r, 0, sizeof(r));
    size_t len = sizeof(r);
    bool present = nvs_read_blob(LP_NVS_RESULT, &r, &len) &&
                   len == sizeof(r) && r.magic == LP_RESULT_MAGIC;
    uint8_t running = 0;
    size_t rlen = sizeof(running);
    (void)nvs_read_blob(LP_NVS_RUNNING, &running, &rlen);
    if (!present) {
        int n = snprintf(out, out_len, "present=0,running=%d",
                         running ? 1 : 0);
        return n > 0 && (size_t)n < out_len;
    }
    uint64_t off_pct = 0;
    if (r.elapsed_ms > 0)
        off_pct = (r.off_actual_us * 100ULL) /
                  ((uint64_t)r.elapsed_ms * 1000ULL);
    char on_act_s[24], off_exp_s[24], off_act_s[24], off_pct_s[24];
    osm_u64_to_dec(r.on_actual_us, on_act_s, sizeof(on_act_s));
    osm_u64_to_dec(r.off_expected_us, off_exp_s, sizeof(off_exp_s));
    osm_u64_to_dec(r.off_actual_us, off_act_s, sizeof(off_act_s));
    osm_u64_to_dec(off_pct, off_pct_s, sizeof(off_pct_s));
    int n = snprintf(out, out_len,
        "present=1,running=%d,magic=0x%08x,version=%u,ok=%d,fail_bits=%u,"
        "off_requested_ms=%u,elapsed_ms=%u,on_elapsed_ms=%u,off_elapsed_ms=%u,"
        "on_entries=%u,on_exits=%u,on_actual_us=%s,"
        "off_entries=%u,off_exits=%u,off_zero=%u,off_expected_us=%s,"
        "off_actual_us=%s,off_expected_max_us=%u,off_min_us=%u,off_max_us=%u,"
        "off_ge1ms=%u,off_ge5ms=%u,off_ge10ms=%u,off_sleep_pct_of_test=%s,"
        "off_timer_sample_ms=%u,off_unpaused_timers=%u,off_min_period_ms=%u,"
        "off_refr_period=%u,off_refr_paused=%u,off_touch_period=%u,"
        "off_touch_paused=%u,"
        "bright_before=%u,bright_after=%u,level_after=%u,wake_ok=%u,"
        "overlay_after=%u,usb_lock_config=%u,usb_connected_before=%u,"
        "heap_before=%u,heap_after=%u",
        running ? 1 : 0, r.magic, r.version,
        (r.fail_bits == 0) ? 1 : 0, r.fail_bits,
        r.off_requested_ms, r.elapsed_ms, r.on_elapsed_ms, r.off_elapsed_ms,
        r.on_entries, r.on_exits, on_act_s,
        r.off_entries, r.off_exits, r.off_zero_exits,
        off_exp_s, off_act_s, r.off_expected_max_us,
        r.off_min_us, r.off_max_us, r.off_ge1ms, r.off_ge5ms, r.off_ge10ms,
        off_pct_s,
        r.off_timer_sample_ms, r.off_unpaused_timers, r.off_min_period_ms,
        r.off_refr_period, r.off_refr_paused, r.off_touch_period,
        r.off_touch_paused,
        r.bright_before, r.bright_after, r.level_after, r.wake_ok,
        r.overlay_after, r.usb_lock_config, r.usb_connected_before,
        r.heap_before, r.heap_after);
    return n > 0 && (size_t)n < out_len;
}

void low_power_init(void)
{
    s_phase = LP_IDLE;
    s_serial_quiet = false;
#if CONFIG_PM_LIGHT_SLEEP_CALLBACKS
    esp_pm_sleep_cbs_register_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.enter_cb = lp_sleep_enter_cb;
    cfg.exit_cb = lp_sleep_exit_cb;
    cfg.enter_cb_prior = 0;
    cfg.exit_cb_prior = 0;
    if (esp_pm_light_sleep_register_cbs(&cfg) != ESP_OK) {
        /* Non-fatal: LP:STATS will simply show zero entries. */
    }
#endif
    if (!s_test_timer) {
        s_test_timer = lv_timer_create(lp_test_timer_cb, 50, NULL);
        if (s_test_timer) lv_timer_pause(s_test_timer);
    }
#if CONFIG_OSM_LP_TEST
    if (!s_safety_timer) {
        const esp_timer_create_args_t args = {
            .callback = lp_safety_cb,
            .arg = NULL,
            .dispatch_method = ESP_TIMER_TASK,
            .name = "lp_safety",
            .skip_unhandled_events = true,
        };
        if (esp_timer_create(&args, &s_safety_timer) == ESP_OK)
            lp_safety_arm(120ULL * 1000000ULL);
    }
#endif
}

#else
typedef int low_power_disabled_t;
#endif /* CONFIG_OSM_DEBUG_UI */
