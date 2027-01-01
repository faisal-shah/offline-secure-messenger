/*
 * Debug-only USB-Serial/JTAG touch-injection console.
 *
 * The ESP32-S3 USB port exposes the USB-Serial/JTAG console (UART-like stdin
 * and stdout) on /dev/ttyACM0. With CONFIG_OSM_DEBUG_UI enabled, this file
 * reads line-oriented CMD:... commands from stdin, queues them to the LVGL
 * task (same thread/stack that processes real touches), and injects pointer
 * events through a synthetic LVGL pointer indev. Query commands return the
 * same CMD:RECT / CMD:TEXT / CMD:UI formats as the desktop simulator harness.
 *
 * Production builds compile this out (CONFIG_OSM_DEBUG_UI=n).
 */
#include "debug_ui.h"
#include "sdkconfig.h"

#if CONFIG_OSM_DEBUG_UI

#include "app.h"
#include "osm_board.h"
#include "crypto.h"
#include "data/contacts.h"
#include "data/messages.h"
#include "screens/ui_common.h"
#include "security/lock.h"
#include "hal/hal_time.h"
#include "hal/hal_coop.h"
#include "hal/hal_sd.h"
#include "low_power.h"
#include "fw_update.h"
#include "peer.h"
#include "version.h"
#include "hal/hal_hid.h"
#include "fido/fido.h"
#include "fido/fido_hid.h"
#include "fido/fido_ble.h"
#include "ble_services.h"
#include "usb_mode.h"
#include "debug_ui_resp.h"
#include "transport/transport.h"

#include "esp_lvgl_port.h"
#include "esp_pm.h"
#include "esp_system.h"
#include "driver/usb_serial_jtag.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lvgl.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef OSM_MCU_BUILD
#include "widgets/buttonmatrix/lv_buttonmatrix_private.h"
#else
#include "../../osm/lvgl/src/widgets/buttonmatrix/lv_buttonmatrix_private.h"
#endif

typedef struct {
    char line[384];
} debug_cmd_t;

static QueueHandle_t s_cmd_queue;
static SemaphoreHandle_t s_resp_sem;
static char s_resp_buf[DEBUG_UI_RESP_BUF_SIZE];
static size_t s_resp_len;

static lv_indev_t *s_synth_indev;
static lv_point_t s_synth_point;
static bool s_synth_pressed;
static bool s_resp_reboot;

/* Busy-overlay telemetry exposed via CMD:BUSY (updated on the LVGL task). */
static bool s_busy_visible;
static bool s_busy_has_progress;
static uint32_t s_busy_last_pct;
static uint32_t s_busy_max_pct;
static uint32_t s_busy_shows;
static uint32_t s_busy_show_ms;
static uint32_t s_busy_last_ms;
static char s_busy_label[64];

void debug_ui_busy_show(const char *label, bool has_progress)
{
    s_busy_shows++;
    s_busy_visible = true;
    s_busy_has_progress = has_progress;
    s_busy_last_pct = 0;
    s_busy_max_pct = 0;
    s_busy_show_ms = hal_get_ms();
    s_busy_last_ms = 0;
    snprintf(s_busy_label, sizeof(s_busy_label), "%s", label ? label : "");
}

void debug_ui_busy_progress(uint32_t pct)
{
    s_busy_visible = true;
    s_busy_last_pct = pct;
    if (pct > s_busy_max_pct) s_busy_max_pct = pct;
}

void debug_ui_busy_set_label(const char *label)
{
    snprintf(s_busy_label, sizeof(s_busy_label), "%s", label ? label : "");
}

void debug_ui_busy_hide(void)
{
    if (s_busy_visible)
        s_busy_last_ms = hal_get_ms() - s_busy_show_ms;
    s_busy_visible = false;
}

static void reply(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    debug_ui_resp_vappend(s_resp_buf, sizeof(s_resp_buf), &s_resp_len,
                          fmt, ap);
    va_end(ap);
}

static bool fido_hex_decode(const char *src, uint8_t *out, size_t cap,
                            size_t *out_len)
{
    if (!src || !out || !out_len) return false;
    size_t slen = strlen(src);
    if ((slen & 1u) != 0 || slen / 2 > cap) return false;
    size_t n = slen / 2;
    for (size_t i = 0; i < n; i++) {
        int hi = -1, lo = -1;
        char a = src[i * 2], b = src[i * 2 + 1];
        if (a >= '0' && a <= '9') hi = a - '0';
        else if (a >= 'a' && a <= 'f') hi = a - 'a' + 10;
        else if (a >= 'A' && a <= 'F') hi = a - 'A' + 10;
        if (b >= '0' && b <= '9') lo = b - '0';
        else if (b >= 'a' && b <= 'f') lo = b - 'a' + 10;
        else if (b >= 'A' && b <= 'F') lo = b - 'A' + 10;
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n;
    return true;
}

/* ---- Widget lookup (mirrors the desktop simulator test harness) ---- */

static lv_obj_t *find_widget_rec(lv_obj_t *obj, const char *query,
                                 bool substring, bool names_only)
{
    if (!obj || lv_obj_has_flag(obj, LV_OBJ_FLAG_HIDDEN)) return NULL;

    const char *name = lv_obj_get_name(obj);
    if (name && name[0] &&
        (substring ? strstr(name, query) != NULL : strcmp(name, query) == 0)) {
        return obj;
    }
    if (!names_only && lv_obj_check_type(obj, &lv_label_class)) {
        const char *t = lv_label_get_text(obj);
        if (t && (substring ? strstr(t, query) != NULL : strcmp(t, query) == 0))
            return obj;
    }
    uint32_t cnt = lv_obj_get_child_count(obj);
    for (int32_t i = (int32_t)cnt - 1; i >= 0; i--) {
        lv_obj_t *r = find_widget_rec(lv_obj_get_child(obj, (uint32_t)i),
                                      query, substring, names_only);
        if (r) return r;
    }
    return NULL;
}

static lv_obj_t *find_widget(const char *query, bool substring, bool names_only)
{
    lv_obj_t *top = lv_layer_top();
    if (top) {
        lv_obj_update_layout(top);
        lv_obj_t *r = find_widget_rec(top, query, substring, names_only);
        if (r) return r;
    }
    lv_obj_t *scr = lv_screen_active();
    if (scr) {
        lv_obj_update_layout(scr);
        return find_widget_rec(scr, query, substring, names_only);
    }
    return NULL;
}

static int count_visible_modals_rec(lv_obj_t *obj)
{
    if (!obj || lv_obj_has_flag(obj, LV_OBJ_FLAG_HIDDEN)) return 0;
    int count = 0;
    const char *name = lv_obj_get_name(obj);
    if (name && strcmp(name, "modal") == 0) count++;
    uint32_t cnt = lv_obj_get_child_count(obj);
    for (uint32_t i = 0; i < cnt; i++)
        count += count_visible_modals_rec(lv_obj_get_child(obj, i));
    return count;
}

static bool key_label_matches(const char *key_text, const char *query)
{
    if (strcmp(query, "BKSP") == 0)
        return strcmp(key_text, LV_SYMBOL_BACKSPACE) == 0;
    if (strcmp(query, "OK") == 0)
        return strcmp(key_text, LV_SYMBOL_OK) == 0;
    if (strcmp(query, "ENTER") == 0)
        return strcmp(key_text, LV_SYMBOL_NEW_LINE) == 0;
    if (strcmp(query, "CLOSE") == 0)
        return strcmp(key_text, LV_SYMBOL_KEYBOARD) == 0 ||
               strcmp(key_text, LV_SYMBOL_CLOSE) == 0;
    if (strcmp(query, "LEFT") == 0)
        return strcmp(key_text, LV_SYMBOL_LEFT) == 0;
    if (strcmp(query, "RIGHT") == 0)
        return strcmp(key_text, LV_SYMBOL_RIGHT) == 0;
    if (strcmp(query, "SPACE") == 0 || strcmp(query, " ") == 0)
        return strcmp(key_text, "Space") == 0;
    return strcmp(key_text, query) == 0;
}

static bool keyboard_key_rect(const char *query, lv_area_t *out)
{
    lv_obj_t *kb = ui_keyboard_get();
    if (!kb || !ui_keyboard_is_visible()) return false;
    lv_obj_update_layout(kb);
    lv_buttonmatrix_t *btnm = (lv_buttonmatrix_t *)kb;

    lv_area_t area_obj;
    lv_obj_get_coords(kb, &area_obj);

    uint32_t btn_i = 0, txt_i = 0;
    for (; btn_i < btnm->btn_cnt; btn_i++, txt_i++) {
        while (btnm->map_p[txt_i] && strcmp(btnm->map_p[txt_i], "\n") == 0)
            txt_i++;
        if (!btnm->map_p[txt_i]) break;
        if (!key_label_matches(btnm->map_p[txt_i], query)) continue;

        lv_area_t a;
        lv_area_copy(&a, &btnm->button_areas[btn_i]);
        a.x1 += area_obj.x1; a.x2 += area_obj.x1;
        a.y1 += area_obj.y1; a.y2 += area_obj.y1;
        *out = a;
        return true;
    }
    return false;
}

static void reply_rect(const lv_area_t *a)
{
    int32_t cx = (a->x1 + a->x2) / 2;
    int32_t cy = (a->y1 + a->y2) / 2;
    reply("CMD:RECT:%d:%d:%d:%d:%d:%d", (int)cx, (int)cy,
          (int)a->x1, (int)a->y1, (int)a->x2, (int)a->y2);
}

/* ---- Synthetic touch injection ---- */

static void synth_read_cb(lv_indev_t *indev, lv_indev_data_t *data)
{
    (void)indev;
    data->point = s_synth_point;
    data->state = s_synth_pressed ? LV_INDEV_STATE_PRESSED
                                  : LV_INDEV_STATE_RELEASED;
}

static bool valid_point(int x, int y)
{
    return x >= 0 && x < DEVICE_HOR_RES && y >= 0 && y < DEVICE_VER_RES;
}

static void synth_activity_cb(lv_event_t *e)
{
    (void)e;
    app_note_activity();
}

static void debug_refr_if_awake(void)
{
    if (app_screen_get_state() != HAL_SCREEN_OFF)
        lv_refr_now(g_app.dev_disp);
}

static void synth_touch_down(int x, int y)
{
    s_synth_point.x = (int16_t)x;
    s_synth_point.y = (int16_t)y;
    s_synth_pressed = true;
    lv_indev_read(s_synth_indev);
}

static void synth_touch_move(int x, int y)
{
    s_synth_point.x = (int16_t)x;
    s_synth_point.y = (int16_t)y;
    lv_indev_read(s_synth_indev);
}

static void synth_touch_up(void)
{
    s_synth_pressed = false;
    lv_indev_read(s_synth_indev);
    debug_refr_if_awake();
}

static void synth_tap(int x, int y)
{
    s_synth_point.x = (int16_t)x;
    s_synth_point.y = (int16_t)y;
    s_synth_pressed = true;
    lv_indev_read(s_synth_indev);
    hal_delay_ms(15);
    s_synth_pressed = false;
    lv_indev_read(s_synth_indev);
    debug_refr_if_awake();
}

static void synth_swipe(int x1, int y1, int x2, int y2, int steps,
                        int step_ms)
{
    if (steps < 2) steps = 2;
    if (steps > 64) steps = 64;
    if (step_ms < 1) step_ms = 1;
    if (step_ms > 100) step_ms = 100;
    s_synth_point.x = (int16_t)x1;
    s_synth_point.y = (int16_t)y1;
    s_synth_pressed = true;
    lv_indev_read(s_synth_indev);
    for (int i = 1; i <= steps; i++) {
        s_synth_point.x = (int16_t)(x1 + (x2 - x1) * i / steps);
        s_synth_point.y = (int16_t)(y1 + (y2 - y1) * i / steps);
        lv_indev_read(s_synth_indev);
        hal_delay_ms((uint32_t)step_ms);
        hal_cooperate();
    }
    s_synth_pressed = false;
    lv_indev_read(s_synth_indev);
    debug_refr_if_awake();
}

static void synth_longpress(int x, int y, int hold_ms)
{
    if (hold_ms < 100) hold_ms = 100;
    if (hold_ms > 5000) hold_ms = 5000;
    s_synth_point.x = (int16_t)x;
    s_synth_point.y = (int16_t)y;
    s_synth_pressed = true;
    lv_indev_read(s_synth_indev);
    uint32_t start = hal_get_ms();
    while (hal_get_ms() - start < (uint32_t)hold_ms) {
        hal_delay_ms(20);
        hal_cooperate();
        lv_indev_read(s_synth_indev);
    }
    s_synth_pressed = false;
    lv_indev_read(s_synth_indev);
    debug_refr_if_awake();
}

static bool hex_digest_matches(const uint8_t digest[32], const char *hex)
{
    static const char digits[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        char hi = hex[i * 2];
        char lo = hex[i * 2 + 1];
        if (hi >= 'A' && hi <= 'F') hi = (char)(hi - 'A' + 'a');
        if (lo >= 'A' && lo <= 'F') lo = (char)(lo - 'A' + 'a');
        if (hi != digits[digest[i] >> 4] || lo != digits[digest[i] & 0x0f])
            return false;
    }
    return hex[64] == '\0';
}

static bool debug_pbkdf2_kat(void)
{
    static const struct {
        const char *password;
        const char *salt;
        uint32_t iterations;
        const char *expected;
    } vectors[] = {
        {"password", "salt", 1,
         "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252"},
        {"password", "salt", 2,
         "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53c"},
        {"password", "salt", 4096,
         "d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5"},
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        uint8_t out[32];
        bool matched = crypto_pbkdf2_sha512(
            vectors[i].password, (const uint8_t *)vectors[i].salt,
            strlen(vectors[i].salt), vectors[i].iterations, out) &&
            hex_digest_matches(out, vectors[i].expected);
        crypto_wipe(out, sizeof(out));
        ok = ok && matched;
    }
    return ok;
}

/* ---- Command processing (runs on the LVGL task) ---- */

static bool handle_command(char *cmd)
{
    bool reboot = false;
    if (strncmp(cmd, "CMD:", 4) == 0) cmd += 4;
    size_t len = strlen(cmd);
    while (len > 0 && (cmd[len - 1] == '\n' || cmd[len - 1] == '\r'))
        cmd[--len] = '\0';
    if (len == 0) return false;

    uint32_t started = hal_get_ms();

    if (strcmp(cmd, "PING") == 0) {
        reply("CMD:PONG:debug_ui:%s", osm_get_build_id());
    } else if (strcmp(cmd, "HELP") == 0) {
        reply("CMD:HELP:TAP,LONGPRESS,SWIPE,TOUCH_DOWN,TOUCH_MOVE,TOUCH_UP,"
              "TAP_OBJ,TAP_KEY,FIND_NAME,FIND_SUB,FIND,KEYPOS,TEXT,UI_STATE,"
              "LOCK_STATE,BUSY,RESET_BUSY,IDENTITY,ADD_CONTACT,SEND,"
              "RECV_COUNT,DELETE,LOCK,UNPAIR_ALL,RESET,STATE,TIME,DIAG,BATTERY,SD,"
              "POWER,PM,PM:STATS,LP:STATS,LP:RESET,LP:TEST,LP:RESULT,"
              "LP:CLEAR,FW_STATE,BLE_STATE,TOUCH_STATE,HID_STATE,HID_TYPE,"
              "FIDO_STATE,FIDO_UP,FIDO_HID,FIDO_BLE,PEER_STATE,PING");
    } else if (strncmp(cmd, "TAP:", 4) == 0) {
        int x = 0, y = 0;
        if (sscanf(cmd + 4, "%d:%d", &x, &y) != 2) {
            reply("CMD:ERR:tap_syntax");
        } else if (!valid_point(x, y)) {
            reply("CMD:ERR:coords");
        } else {
            synth_tap(x, y);
            reply("CMD:OK:tap:%d:%d:ms=%u", x, y,
                  (unsigned)(hal_get_ms() - started));
        }
    } else if (strncmp(cmd, "TOUCH_DOWN:", 11) == 0) {
        int x = 0, y = 0;
        if (sscanf(cmd + 11, "%d:%d", &x, &y) != 2) {
            reply("CMD:ERR:touch_down_syntax");
        } else if (!valid_point(x, y)) {
            reply("CMD:ERR:coords");
        } else {
            synth_touch_down(x, y);
            reply("CMD:OK:touch_down:%d:%d", x, y);
        }
    } else if (strncmp(cmd, "TOUCH_MOVE:", 11) == 0) {
        int x = 0, y = 0;
        if (sscanf(cmd + 11, "%d:%d", &x, &y) != 2) {
            reply("CMD:ERR:touch_move_syntax");
        } else if (!valid_point(x, y)) {
            reply("CMD:ERR:coords");
        } else {
            synth_touch_move(x, y);
            reply("CMD:OK:touch_move:%d:%d", x, y);
        }
    } else if (strcmp(cmd, "TOUCH_UP") == 0) {
        synth_touch_up();
        reply("CMD:OK:touch_up");
    } else if (strncmp(cmd, "LONGPRESS:", 10) == 0) {
        int x = 0, y = 0, ms = 650;
        int n = sscanf(cmd + 10, "%d:%d:%d", &x, &y, &ms);
        if (n < 2) {
            reply("CMD:ERR:longpress_syntax");
        } else if (!valid_point(x, y)) {
            reply("CMD:ERR:coords");
        } else {
            synth_longpress(x, y, ms);
            reply("CMD:OK:longpress:%d:%d:%d:ms=%u", x, y, ms,
                  (unsigned)(hal_get_ms() - started));
        }
    } else if (strncmp(cmd, "SWIPE:", 6) == 0) {
        int x1 = 0, y1 = 0, x2 = 0, y2 = 0, steps = 8, step_ms = 8;
        int n = sscanf(cmd + 6, "%d:%d:%d:%d:%d:%d",
                       &x1, &y1, &x2, &y2, &steps, &step_ms);
        if (n < 4) {
            reply("CMD:ERR:swipe_syntax");
        } else if (!valid_point(x1, y1) || !valid_point(x2, y2)) {
            reply("CMD:ERR:coords");
        } else {
            synth_swipe(x1, y1, x2, y2, steps, step_ms);
            reply("CMD:OK:swipe:ms=%u", (unsigned)(hal_get_ms() - started));
        }
    } else if (strncmp(cmd, "TAP_OBJ:", 8) == 0) {
        lv_obj_t *o = find_widget(cmd + 8, false, true);
        if (!o) {
            reply("CMD:ERR:not_found");
        } else {
            lv_area_t a;
            lv_obj_get_coords(o, &a);
            if (app_screen_get_state() != HAL_SCREEN_ON)
                app_screen_force_state(HAL_SCREEN_ON);
            synth_tap((a.x1 + a.x2) / 2, (a.y1 + a.y2) / 2);
            reply("CMD:OK:tap_obj:%s:ms=%u", cmd + 8,
                  (unsigned)(hal_get_ms() - started));
        }
    } else if (strncmp(cmd, "TAP_KEY:", 8) == 0) {
        lv_area_t a;
        if (!keyboard_key_rect(cmd + 8, &a)) {
            reply("CMD:ERR:key_not_found");
        } else {
            if (app_screen_get_state() != HAL_SCREEN_ON)
                app_screen_force_state(HAL_SCREEN_ON);
            synth_tap((a.x1 + a.x2) / 2, (a.y1 + a.y2) / 2);
            reply("CMD:OK:tap_key:%s:ms=%u", cmd + 8,
                  (unsigned)(hal_get_ms() - started));
        }
    } else if (strncmp(cmd, "FIND_NAME:", 10) == 0) {
        lv_obj_t *o = find_widget(cmd + 10, false, true);
        if (!o) reply("CMD:ERR:not_found");
        else {
            lv_area_t a;
            lv_obj_get_coords(o, &a);
            reply_rect(&a);
        }
    } else if (strncmp(cmd, "FIND_SUB:", 9) == 0) {
        lv_obj_t *o = find_widget(cmd + 9, true, false);
        if (!o) reply("CMD:ERR:not_found");
        else {
            lv_area_t a;
            lv_obj_get_coords(o, &a);
            reply_rect(&a);
        }
    } else if (strncmp(cmd, "FIND:", 5) == 0) {
        lv_obj_t *o = find_widget(cmd + 5, false, false);
        if (!o) reply("CMD:ERR:not_found");
        else {
            lv_area_t a;
            lv_obj_get_coords(o, &a);
            reply_rect(&a);
        }
    } else if (strncmp(cmd, "KEYPOS:", 7) == 0) {
        lv_area_t a;
        if (!keyboard_key_rect(cmd + 7, &a)) reply("CMD:ERR:key_not_found");
        else reply_rect(&a);
    } else if (strncmp(cmd, "TEXT:", 5) == 0) {
        lv_obj_t *o = find_widget(cmd + 5, false, true);
        const char *text = "";
        if (o) {
            if (lv_obj_check_type(o, &lv_textarea_class))
                text = lv_textarea_get_text(o);
            else if (lv_obj_check_type(o, &lv_label_class))
                text = lv_label_get_text(o);
            else if (lv_obj_check_type(o, &lv_button_class)) {
                lv_obj_t *lbl = lv_obj_get_child(o, 0);
                if (lbl && lv_obj_check_type(lbl, &lv_label_class))
                    text = lv_label_get_text(lbl);
            }
        }
        reply("CMD:TEXT:%s", o ? text : "");
    } else if (strcmp(cmd, "UI_STATE") == 0) {
        static const char *const scr_names[] = {
            "SETUP", "CONTACTS", "KEY_EXCHANGE", "INBOX", "CONVERSATION",
            "ASSIGN_KEY", "TIME", "HOSTS", "DIAG", "SD", "OUTBOX",
            "PASSWORDS", "PM_ENTRY", "TOTP", "TOTP_ENTRY", "LOCK",
            "HOME", "FIDO", "NEARBY"
        };
        const char *scr_name = ((unsigned)g_app.current_screen < SCR_COUNT)
                                   ? scr_names[g_app.current_screen]
                                   : "UNKNOWN";
        lv_obj_t *ta = ui_keyboard_get_textarea();
        const char *ta_name =
            (ta && lv_obj_get_name(ta)) ? lv_obj_get_name(ta) : "-";
        const char *ta_text =
            (ta && lv_obj_check_type(ta, &lv_textarea_class))
                ? lv_textarea_get_text(ta)
                : "";
        lv_obj_t *screen = lv_screen_active();
        int modals = screen ? count_visible_modals_rec(screen) : 0;
        bool busy = ui_busy_is_visible();
        int busy_pct = 0;
        if (busy) {
            lv_obj_t *bar = find_widget("busy_progress", false, true);
            if (bar && lv_obj_check_type(bar, &lv_bar_class))
                busy_pct = (int)lv_bar_get_value(bar);
        }
        reply("CMD:UI:screen=%s,keyboard=%d,ta=%s,text=%s,modals=%d,locked=%d,"
              "busy=%d,busy_pct=%d",
              scr_name, ui_keyboard_is_visible() ? 1 : 0, ta_name, ta_text,
              modals, g_app.locked ? 1 : 0, busy ? 1 : 0, busy_pct);
    } else if (strcmp(cmd, "LOCK_STATE") == 0) {
        reply("CMD:LOCK_STATE:locked=%d,pin=%d,corrupt=%d,inbox=%u,failed=%u,"
              "contacts=%u,messages=%u,identity=%d,hosts=%u,connected_hosts=%d,"
              "cooldown=%u,sd=%d,transport=%d",
              g_app.locked ? 1 : 0, lock_has_pin() ? 1 : 0,
              lock_is_corrupt() ? 1 : 0, (unsigned)g_app.locked_inbox_count,
              (unsigned)lock_failed_attempts(), (unsigned)g_app.contact_count,
              (unsigned)g_app.message_count,
              g_app.identity.valid ? 1 : 0, (unsigned)g_app.host_count,
              app_connected_host_count(),
              (unsigned)lock_cooldown_remaining_s(),
              hal_sd_is_mounted() ? 1 : 0,
              g_app.transport.running ? 1 : 0);
    } else if (strcmp(cmd, "BUSY") == 0) {
        uint32_t elapsed = s_busy_visible
                               ? (hal_get_ms() - s_busy_show_ms)
                               : s_busy_last_ms;
        reply("CMD:BUSY:visible=%d,has_progress=%d,last_pct=%u,max_pct=%u,"
              "shows=%u,last_ms=%u,label=%s",
              s_busy_visible ? 1 : 0, s_busy_has_progress ? 1 : 0,
              (unsigned)s_busy_last_pct, (unsigned)s_busy_max_pct,
              (unsigned)s_busy_shows, (unsigned)elapsed, s_busy_label);
    } else if (strcmp(cmd, "RESET_BUSY") == 0) {
        s_busy_shows = 0;
        s_busy_last_pct = 0;
        s_busy_max_pct = 0;
        s_busy_last_ms = 0;
        s_busy_label[0] = '\0';
        reply("CMD:OK:reset_busy");
    } else if (strcmp(cmd, "IDENTITY") == 0) {
        if (!g_app.identity.valid) {
            reply("CMD:ERR:no_identity");
        } else {
            char b64[CRYPTO_PUBKEY_B64_SIZE];
            crypto_pubkey_to_b64(g_app.identity.pubkey, b64, sizeof(b64));
            reply("CMD:IDENTITY:%s", b64);
        }
    } else if (strcmp(cmd, "PBKDF2_KAT") == 0) {
        uint8_t salt[16] = {0};
        uint8_t out[32];
        uint32_t t0 = hal_get_ms();
        bool bench_ok = crypto_pbkdf2_sha512(
                            "123456", salt, sizeof(salt), 96000, out) &&
                        hex_digest_matches(
                            out,
                            "0ccab4f58942eb0113d5077ec1079b402ef871dbbd4a139d9e7996ee1e258a93");
        uint32_t elapsed = hal_get_ms() - t0;
        crypto_wipe(out, sizeof(out));
        reply("CMD:PBKDF2_KAT:vectors_ok=%d,bench_ok=%d,ms=%u",
              debug_pbkdf2_kat() ? 1 : 0, bench_ok ? 1 : 0,
              (unsigned)elapsed);
    } else if (strncmp(cmd, "ADD_CONTACT:", 12) == 0) {
        const char *rest = cmd + 12;
        const char *c1 = strchr(rest, ':');
        const char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
        if (!c1 || !c2) {
            reply("CMD:ERR:add_contact_syntax");
        } else {
            char name[MAX_NAME_LEN];
            size_t nlen = (size_t)(c1 - rest);
            if (nlen >= sizeof(name)) nlen = sizeof(name) - 1;
            memcpy(name, rest, nlen);
            name[nlen] = '\0';
            int status = atoi(c1 + 1);
            const char *pk = c2 + 1;
            uint8_t pk_check[CRYPTO_PUBKEY_BYTES];
            if (!contact_valid_name(name)) {
                reply("CMD:ERR:invalid_contact_name");
            } else if (status < CONTACT_PENDING_SENT ||
                       status > CONTACT_ESTABLISHED) {
                reply("CMD:ERR:invalid_contact_status");
            } else if (pk[0] && !crypto_b64_to_pubkey(pk, pk_check)) {
                reply("CMD:ERR:invalid_contact_pubkey");
            } else if (contacts_find_by_name(name)) {
                reply("CMD:ERR:contact_exists");
            } else if (!contacts_add(name)) {
                reply("CMD:ERR:contacts_full");
            } else {
                contact_t *ct = contacts_find_by_name(name);
                ct->status = (contact_status_t)status;
                snprintf(ct->public_key, sizeof(ct->public_key), "%s", pk);
                if (!contacts_save()) {
                    (void)contacts_load();
                    reply("CMD:ERR:save_failed");
                } else {
                    reply("CMD:OK:add_contact:%s", name);
                }
            }
        }
    } else if (strncmp(cmd, "SEND:", 5) == 0) {
        const char *rest = cmd + 5;
        const char *colon = strchr(rest, ':');
        if (!colon) {
            reply("CMD:ERR:send_syntax");
        } else {
            char name[64];
            size_t nlen = (size_t)(colon - rest);
            if (nlen >= sizeof(name)) nlen = sizeof(name) - 1;
            memcpy(name, rest, nlen);
            name[nlen] = '\0';
            const char *plaintext = colon + 1;
            contact_t *c = contacts_find_by_name(name);
            if (!c) {
                reply("CMD:ERR:contact_not_found:%s", name);
            } else if (c->status != CONTACT_ESTABLISHED) {
                reply("CMD:ERR:not_established:%s", name);
            } else {
                char ciphertext[MAX_CIPHER_LEN];
                if (!messages_make_ciphertext(c->id, plaintext, ciphertext,
                                              sizeof(ciphertext))) {
                    crypto_wipe(ciphertext, sizeof(ciphertext));
                    reply("CMD:ERR:send_msg_add_failed");
                } else {
                    message_t *m = messages_add(c->id, MSG_SENT, plaintext);
                    if (!m) {
                        reply("CMD:ERR:send_msg_add_failed");
                    } else {
                        uint32_t msg_id = m->id;
                        messages_set_ciphertext_hash(m, ciphertext);
                        if (!messages_save()) {
                            (void)messages_load();
                            reply("CMD:ERR:send_save_failed");
                        } else if (!app_send_encrypted_msg(c->name, ciphertext)) {
                            messages_delete_by_id(msg_id);
                            if (!messages_save())
                                app_log("Debug", "Send rollback save failed");
                            reply("CMD:ERR:send_queue_failed");
                        } else {
                            reply("CMD:OK:send:%s:%u", name,
                                  (unsigned)msg_id);
                        }
                    }
                    crypto_wipe(ciphertext, sizeof(ciphertext));
                }
            }
        }
    } else if (strncmp(cmd, "RECV_COUNT:", 11) == 0) {
        const char *name = cmd + 11;
        contact_t *c = contacts_find_by_name(name);
        if (!c) {
            reply("CMD:ERR:contact_not_found:%s", name);
        } else {
            uint32_t recv_count = 0;
            for (uint32_t i = 0; i < g_app.message_count; i++) {
                if (g_app.messages[i].contact_id == c->id &&
                    g_app.messages[i].direction == MSG_RECEIVED)
                    recv_count++;
            }
            reply("CMD:OK:recv_count:%s:%u", name, (unsigned)recv_count);
        }
    } else if (strncmp(cmd, "DELETE:", 7) == 0) {
        const char *name = cmd + 7;
        contact_t *c = contacts_find_by_name(name);
        if (!c) {
            reply("CMD:ERR:contact_not_found:%s", name);
        } else {
            uint32_t cid = c->id;
            if (!app_delete_contact(cid)) {
                reply("CMD:ERR:delete_failed:%s", name);
                return false;
            }
            reply("CMD:OK:delete:%s", name);
        }
    } else if (strcmp(cmd, "LOCK") == 0) {
        if (!lock_has_pin()) {
            reply("CMD:ERR:no_pin");
        } else {
            app_lock_device();
            reply("CMD:OK:lock");
        }
    } else if (strcmp(cmd, "UNPAIR_ALL") == 0) {
        bool ok = true;
        while (g_app.host_count > 0) {
            char host_id[HOST_ID_LEN];
            snprintf(host_id, sizeof(host_id), "%s", g_app.hosts[0].host_id);
            if (!app_unpair_host(host_id) ||
                (g_app.host_count > 0 &&
                 strcmp(g_app.hosts[0].host_id, host_id) == 0)) {
                ok = false;
                break;
            }
        }
        reply(ok ? "CMD:OK:unpair_all" : "CMD:ERR:unpair_all_failed");
    } else if (strcmp(cmd, "STATE") == 0) {
        uint64_t sd_total = 0, sd_free = 0;
        if (hal_sd_is_mounted())
            hal_sd_get_usage(&sd_total, &sd_free);
        reply("CMD:STATE:contacts=%u,pending=%u,outbox=%u,hosts=%u,"
              "connected_hosts=%d,active_host=%s,storage_error=%d,"
              "storage_full=%d,battery_valid=%d,battery_pct=%u,battery_mv=%u,"
              "sd_mounted=%d,sd_total=%llu,sd_free=%llu",
              (unsigned)g_app.contact_count,
              (unsigned)g_app.pending_key_count,
              (unsigned)g_app.outbox_count,
              (unsigned)g_app.host_count,
              app_connected_host_count(),
              g_app.active_host_id[0] ? g_app.active_host_id : "-",
              g_app.storage_error ? 1 : 0,
              g_app.storage_full ? 1 : 0,
              g_app.battery_valid ? 1 : 0,
              (unsigned)g_app.battery_pct,
              (unsigned)g_app.battery_mv,
              hal_sd_is_mounted() ? 1 : 0,
              (unsigned long long)sd_total,
              (unsigned long long)sd_free);
        for (uint32_t i = 0; i < g_app.contact_count; i++) {
            contact_t *c = &g_app.contacts[i];
            reply(";contact:%s:%d:%u", c->name, (int)c->status,
                  (unsigned)strlen(c->public_key));
        }
        for (uint32_t i = 0; i < g_app.host_count; i++) {
            paired_host_t *h = &g_app.hosts[i];
            reply(";host:%s:%s:%d", h->host_id, h->host_name,
                  app_host_is_connected(h->host_id) ? 1 : 0);
        }
        for (uint32_t i = 0; i < g_app.outbox_count; i++) {
            outbox_entry_t *e = &g_app.outbox[i];
            reply(";outbox:%s:%d:%u:%.32s",
                  e->host_id[0] ? e->host_id : "-", e->sent ? 1 : 0,
                  (unsigned)strlen(e->data), e->data);
        }
    } else if (strcmp(cmd, "TIME") == 0) {
        time_t now = hal_time_now();
        struct tm lt;
        hal_time_localtime(now, &lt);
        reply("CMD:TIME:%lld:%04d-%02d-%02dT%02d:%02d:%02d:%d",
              (long long)now, lt.tm_year + 1900, lt.tm_mon + 1, lt.tm_mday,
              lt.tm_hour, lt.tm_min, lt.tm_sec,
              hal_time_tz_offset_minutes());
    } else if (strcmp(cmd, "DIAG") == 0) {
        static char json[2200];
        app_battery_refresh();
        app_build_diag_json(json, sizeof(json));
        reply("CMD:DIAG:%s", json);
    } else if (strcmp(cmd, "BATTERY") == 0) {
        app_battery_refresh();
        reply("CMD:BATTERY:valid=%d,pct=%u,mv=%u",
              g_app.battery_valid ? 1 : 0, (unsigned)g_app.battery_pct,
              (unsigned)g_app.battery_mv);
    } else if (strcmp(cmd, "SD") == 0) {
        uint64_t total = 0, free_b = 0;
        bool mounted = hal_sd_is_mounted();
        if (mounted) hal_sd_get_usage(&total, &free_b);
        reply("CMD:SD:mounted=%d,total=%llu,free=%llu",
              mounted ? 1 : 0, (unsigned long long)total,
              (unsigned long long)free_b);
    } else if (strcmp(cmd, "TOUCH_STATE") == 0) {
        char buf[256];
        if (osm_board_touch_debug_state(buf, sizeof(buf)))
            reply("CMD:TOUCH_STATE:%s", buf);
        else
            reply("CMD:ERR:touch_state");
    } else if (strcmp(cmd, "POWER") == 0) {
        uint32_t dim_ms = 0, off_ms = 0;
        app_screen_get_timeouts(&dim_ms, &off_ms);
        reply("CMD:POWER:state=%s,level=%d,set=%d,dim_ms=%u,off_ms=%u,"
              "supported=%d,overlay=%d",
              hal_power_screen_name(app_screen_get_state()),
              app_screen_brightness_percent(),
              app_screen_brightness_setting(),
              (unsigned)dim_ms, (unsigned)off_ms,
              hal_power_screen_supported() ? 1 : 0,
              ui_wake_overlay_is_visible() ? 1 : 0);
    } else if (strncmp(cmd, "POWER:BRIGHTNESS:", 17) == 0) {
        int pct = 0;
        if (sscanf(cmd + 17, "%d", &pct) != 1 ||
            pct < HAL_POWER_BRIGHTNESS_MIN ||
            pct > HAL_POWER_BRIGHTNESS_MAX) {
            reply("CMD:ERR:brightness_range");
        } else if (app_screen_set_brightness(pct, true)) {
            reply("CMD:OK:brightness:%d", pct);
        } else {
            reply("CMD:ERR:brightness_save");
        }
    } else if (strcmp(cmd, "POWER:ON") == 0 ||
               strcmp(cmd, "POWER:DIM") == 0 ||
               strcmp(cmd, "POWER:OFF") == 0) {
        hal_screen_state_t st = HAL_SCREEN_ON;
        if (strcmp(cmd, "POWER:DIM") == 0) st = HAL_SCREEN_DIM;
        else if (strcmp(cmd, "POWER:OFF") == 0) st = HAL_SCREEN_OFF;
        app_screen_force_state(st);
        reply("CMD:OK:power:%s", hal_power_screen_name(st));
    } else if (strncmp(cmd, "POWER:TIMEOUT:", 14) == 0) {
        unsigned dim_ms = 0, off_ms = 0;
        if (sscanf(cmd + 14, "%u:%u", &dim_ms, &off_ms) != 2 ||
            dim_ms < 100u || off_ms < dim_ms ||
            off_ms > 86400000u) {
            reply("CMD:ERR:power_timeout_range");
        } else {
            app_screen_set_timeouts((uint32_t)dim_ms, (uint32_t)off_ms);
            reply("CMD:OK:power_timeout:%u:%u", dim_ms, off_ms);
        }
    } else if (strcmp(cmd, "PM") == 0) {
#if CONFIG_PM_ENABLE
        esp_pm_config_t cfg = {0};
        esp_err_t pm_err = esp_pm_get_configuration(&cfg);
        reply("CMD:PM:ok=%d,max_mhz=%d,min_mhz=%d,light_sleep=%d",
              pm_err == ESP_OK ? 1 : 0, (int)cfg.max_freq_mhz,
              (int)cfg.min_freq_mhz, cfg.light_sleep_enable ? 1 : 0);
#else
        reply("CMD:PM:ok=0,max_mhz=0,min_mhz=0,light_sleep=0");
#endif
    } else if (strcmp(cmd, "PM:STATS") == 0) {
        char buf[1024];
        if (low_power_format_pm_stats(buf, sizeof(buf)))
            reply("CMD:PM:STATS:%s", buf);
        else
            reply("CMD:ERR:pm_stats");
    } else if (strcmp(cmd, "PM:RAW") == 0) {
        static char raw[2048];
        if (low_power_format_pm_raw(raw, sizeof(raw)))
            reply("CMD:PM:RAW:%s", raw);
        else
            reply("CMD:ERR:pm_raw");
    } else if (strcmp(cmd, "LP:STATS") == 0) {
        char buf[512];
        if (low_power_format_stats(buf, sizeof(buf)))
            reply("CMD:LP:STATS:%s", buf);
        else
            reply("CMD:ERR:lp_stats");
    } else if (strcmp(cmd, "LP:RESET") == 0) {
        low_power_reset_stats();
        reply("CMD:OK:lp_reset");
    } else if (strcmp(cmd, "LP:CLEAR") == 0) {
        low_power_clear_result();
        reply("CMD:OK:lp_clear");
    } else if (strcmp(cmd, "LP:RESULT") == 0) {
        char buf[1024];
        if (low_power_format_result(buf, sizeof(buf)))
            reply("CMD:LP:RESULT:%s", buf);
        else
            reply("CMD:ERR:lp_result");
    } else if (strncmp(cmd, "LP:TEST:", 8) == 0) {
        unsigned off_ms = 0;
        if (sscanf(cmd + 8, "%u", &off_ms) != 1 ||
            off_ms < 1000u || off_ms > 300000u) {
            reply("CMD:ERR:lp_test_range");
        } else {
            char err[32] = "";
            if (low_power_start_test((uint32_t)off_ms, err, sizeof(err)))
                reply("CMD:OK:lp_test:off_ms=%u", off_ms);
            else
                reply("CMD:ERR:lp_test:%s", err[0] ? err : "failed");
        }
    } else if (strcmp(cmd, "HID_STATE") == 0) {
        uint32_t peers = 0;
        ble_services_secure_peer_count(&peers);
        reply("CMD:HID_STATE:available=%d,sink=%s,caps=%d,secure_peers=%u",
              hal_hid_available() ? 1 : 0, hal_hid_sink_name(),
              ble_hid_caps_lock() ? 1 : 0, (unsigned)peers);
    } else if (strncmp(cmd, "HID_TYPE:", 9) == 0) {
        hal_hid_result_t res = hal_hid_type_text(cmd + 9);
        reply("CMD:OK:hid_type:res=%d,sink=%s,ms=%u", (int)res,
              hal_hid_sink_name(), (unsigned)(hal_get_ms() - started));
    } else if (strncmp(cmd, "FIDO_HID:", 9) == 0) {
        uint8_t report[FIDO_HID_PACKET_SIZE];
        size_t rlen = 0;
        if (!fido_hex_decode(cmd + 9, report, sizeof(report), &rlen) ||
            rlen != FIDO_HID_PACKET_SIZE) {
            reply("CMD:ERR:fido_hid_format");
        } else {
            fido_hid_on_report(report);
            reply("CMD:OK:fido_hid");
        }
    } else if (strncmp(cmd, "FIDO_BLE:", 9) == 0) {
        uint8_t frag[FIDO_BLE_DEFAULT_MAX_FRAG];
        size_t flen = 0;
        if (!fido_hex_decode(cmd + 9, frag, sizeof(frag), &flen) ||
            flen == 0) {
            reply("CMD:ERR:fido_ble_format");
        } else {
            fido_ble_on_fragment(frag, flen);
            reply("CMD:OK:fido_ble");
        }
    } else if (strcmp(cmd, "FIDO_STATE") == 0) {
        fido_state_t st;
        fido_get_state(&st);
        reply("CMD:FIDO_STATE:unlocked=%d,pending=%d,storage_error=%d,"
              "creds=%u,resident=%u,pin_set=%d,pin_retries=%u,"
              "pin_blocked=%d,pin_power_cycle=%d,pin_storage_error=%d,"
              "cred_writes=%u,counter_writes=%u",
              st.loaded ? 1 : 0, st.pending ? 1 : 0,
              st.storage_error ? 1 : 0, (unsigned)st.cred_count,
              (unsigned)st.resident_count,
              st.pin_set ? 1 : 0, (unsigned)st.pin_retries,
              st.pin_blocked ? 1 : 0, st.pin_power_cycle ? 1 : 0,
              st.pin_storage_error ? 1 : 0,
              (unsigned)st.cred_writes, (unsigned)st.counter_writes);
    } else if (strncmp(cmd, "FIDO_UP:", 8) == 0) {
        const char *what = cmd + 8;
        bool ok = false;
        if (strcmp(what, "approve") == 0) ok = fido_user_presence_approve();
        else if (strcmp(what, "deny") == 0) ok = fido_user_presence_deny();
        else if (strcmp(what, "cancel") == 0) ok = fido_cancel_request();
        else {
            reply("CMD:ERR:fido_up_action");
            goto fido_up_done;
        }
        reply(ok ? "CMD:OK:fido_up" : "CMD:ERR:no_fido_prompt");
fido_up_done: ;
    } else if (strcmp(cmd, "FW_STATE") == 0) {
        char buf[256];
        if (fw_update_debug_state(buf, sizeof(buf)))
            reply("CMD:FW_STATE:%s", buf);
        else
            reply("CMD:ERR:fw_state");
    } else if (strcmp(cmd, "BLE_STATE") == 0) {
        char buf[512];
        if (transport_ble_debug_state(buf, sizeof(buf)))
            reply("CMD:BLE_STATE:%s", buf);
        else
            reply("CMD:ERR:ble_state");
    } else if (strncmp(cmd, "TEST_HANG", 9) == 0) {
        /* Dev-only deliberate hang for Task WDT reset/crash-counter tests.
         * Do not reply: the subscribed LVGL task stops feeding the 5 s TWDT
         * and the MCU should panic/reset before this returns. */
        uint32_t ms = 10000;
        if (cmd[9] == ':') {
            long v = atol(cmd + 10);
            if (v >= 6000 && v <= 60000) ms = (uint32_t)v;
        }
        vTaskDelay(pdMS_TO_TICKS(ms));
        reply("CMD:OK:hang_survived");
    } else if (strcmp(cmd, "USB_STATE") == 0) {
        reply("CMD:USB_STATE:active=%d,one_shot=%d,timeout_s=%u,armed=%d",
              usb_mode_is_active() ? 1 : 0,
              usb_mode_is_one_shot() ? 1 : 0,
              (unsigned)(usb_mode_timeout_ms() / 1000u),
              usb_mode_is_armed() ? 1 : 0);
    } else if (strncmp(cmd, "USB_OTG:", 8) == 0) {
        const char *arg = cmd + 8;
        if (strcmp(arg, "CANCEL") == 0) {
            reply(usb_mode_disarm() ? "CMD:OK:usb_otg_cancelled"
                                    : "CMD:ERR:usb_otg_cancel");
        } else {
            char *end = NULL;
            unsigned long sec = strtoul(arg, &end, 10);
            if (!end || *end != '\0' || sec < 30 || sec > 3600) {
                reply("CMD:ERR:usb_otg_seconds_range_30_3600");
            } else if (usb_mode_arm_one_shot((uint32_t)sec)) {
                /* Reply first, then reboot; the flag is consumed at early boot
                 * and a watchdog returns the board to USB-Serial/JTAG if the
                 * USB host does not keep the session alive. */
                reply("CMD:OK:usb_otg_armed:%u", (unsigned)sec);
                reboot = true;
            } else {
                reply("CMD:ERR:usb_otg_arm_failed");
            }
        }
    } else if (strcmp(cmd, "PEER_STATE") == 0) {
        reply("CMD:PEER:state=%d,prompt=%d,prompt_status=%d,"
              "candidates=%u,scanning=%d,result=%s,error=%s",
              (int)app_peer_state(), (int)app_peer_prompt_state(),
              app_peer_prompt_status(),
              (unsigned)app_peer_candidate_count(),
              app_peer_scanning() ? 1 : 0,
              app_peer_result_name(), app_peer_error());
    } else if (strcmp(cmd, "RESET") == 0) {
        reply("CMD:OK:reset");
        reboot = true;
    } else {
        reply("CMD:ERR:unknown_command");
    }
    return reboot;
}

void debug_ui_poll(void)
{
    debug_cmd_t msg;
    if (!s_cmd_queue || xQueueReceive(s_cmd_queue, &msg, 0) != pdTRUE) return;
    low_power_note_activity();
    s_resp_len = 0;
    s_resp_buf[0] = '\0';
    s_resp_reboot = handle_command(msg.line);
    if (s_resp_len == 0) reply("CMD:ERR:empty");
    debug_ui_resp_finish(s_resp_buf, sizeof(s_resp_buf), &s_resp_len);
    xSemaphoreGive(s_resp_sem);
}

bool debug_ui_handle_cdc_line(const char *line, const char **response,
                              size_t *response_len, bool *reboot_out)
{
    if (!line || !response || !response_len) return false;
    char buf[sizeof(((debug_cmd_t *)0)->line)];
    size_t n = strlen(line);
    if (n >= sizeof(buf)) n = sizeof(buf) - 1;
    memcpy(buf, line, n);
    buf[n] = '\0';
    low_power_note_activity();
    s_resp_len = 0;
    s_resp_buf[0] = '\0';
    bool reboot = handle_command(buf);
    if (reboot_out) *reboot_out = reboot;
    if (s_resp_len == 0) reply("CMD:ERR:empty");
    debug_ui_resp_finish(s_resp_buf, sizeof(s_resp_buf), &s_resp_len);
    *response = s_resp_buf;
    *response_len = s_resp_len;
    return true;
}

/* Retry short/failed console writes. The USB-Serial/JTAG connection monitor
 * can briefly report disconnected around tick/SOF alignment; a single
 * write() then returns -1 and would silently drop a command response. */
static void debug_console_write(const char *data, size_t len)
{
    if (!data || len == 0) return;
    size_t off = 0;
    for (int attempt = 0; attempt < 200 && off < len; attempt++) {
        ssize_t n = write(STDOUT_FILENO, data + off, len - off);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        vTaskDelay(pdMS_TO_TICKS(usb_serial_jtag_is_connected() ? 1 : 5));
    }
}

static void debug_serial_task(void *arg)
{
    (void)arg;
    char line[sizeof(((debug_cmd_t *)0)->line)];
    size_t line_len = 0;
    bool overflow = false;
    char buf[64];

    for (;;) {
#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
        /* On battery/USB disconnect there is no console input. Sleep instead
         * of polling the VFS every 10 ms so automatic light sleep works. */
        if (!usb_serial_jtag_is_connected() || low_power_serial_quiet()) {
            vTaskDelay(pdMS_TO_TICKS(1000));
            line_len = 0;
            overflow = false;
            continue;
        }
#endif
        int n = read(STDIN_FILENO, buf, sizeof(buf));
        if (n > 0) {
            for (int i = 0; i < n; i++) {
                char c = buf[i];
                if (c == '\r') continue;
                if (c == '\n') {
                    if (overflow) {
                        const char *err = "CMD:ERR:command_too_long\n";
                        debug_console_write(err, strlen(err));
                    } else if (line_len > 0) {
                        line[line_len] = '\0';
                        debug_cmd_t cmd;
                        memset(&cmd, 0, sizeof(cmd));
                        memcpy(cmd.line, line, line_len + 1);
                        if (xQueueSend(s_cmd_queue, &cmd,
                                       portMAX_DELAY) == pdTRUE &&
                            xSemaphoreTake(s_resp_sem, portMAX_DELAY) == pdTRUE) {
                            debug_console_write(s_resp_buf, s_resp_len);
                            if (s_resp_reboot) {
                                s_resp_reboot = false;
                                /* Wait for the response line to leave the USB
                                 * FIFO before resetting into the next mode. */
                                (void)fsync(STDOUT_FILENO);
                                vTaskDelay(pdMS_TO_TICKS(500));
                                esp_restart();
                            }
                        }
                    }
                    line_len = 0;
                    overflow = false;
                } else if (c >= 0x20 || c == '\t') {
                    if (line_len + 1 < sizeof(line)) line[line_len++] = c;
                    else overflow = true;
                }
            }
        } else {
            vTaskDelay(pdMS_TO_TICKS(10));
        }
    }
}

void debug_ui_lvgl_init(void)
{
    s_cmd_queue = xQueueCreate(1, sizeof(debug_cmd_t));
    s_resp_sem = xSemaphoreCreateBinary();
    s_synth_indev = lv_indev_create();
    if (s_synth_indev) {
        lv_indev_set_type(s_synth_indev, LV_INDEV_TYPE_POINTER);
        lv_indev_set_read_cb(s_synth_indev, synth_read_cb);
        /* Commands call lv_indev_read() explicitly; EVENT mode stops the
         * default 33 ms poll timer from waking light sleep while idle. */
        lv_indev_set_mode(s_synth_indev, LV_INDEV_MODE_EVENT);
        ui_touch_guard_attach(s_synth_indev);
        lv_indev_add_event_cb(s_synth_indev, synth_activity_cb,
                              LV_EVENT_PRESSED, NULL);
    }
    s_synth_point.x = 0;
    s_synth_point.y = 0;
    s_synth_pressed = false;
    low_power_init();
}

void debug_ui_start(void)
{
    if (!s_cmd_queue || !s_resp_sem) return;
    xTaskCreate(debug_serial_task, "debug_ui", 4096, NULL, 2, NULL);
}

#else

/* Keep the translation unit non-empty if compiled without CONFIG_OSM_DEBUG_UI. */
typedef int debug_ui_disabled_t;

void debug_ui_poll(void) {}

bool debug_ui_handle_cdc_line(const char *line, const char **response,
                              size_t *response_len, bool *reboot_out)
{
    (void)line;
    (void)response;
    (void)response_len;
    if (reboot_out) *reboot_out = false;
    return false;
}

#endif /* CONFIG_OSM_DEBUG_UI */
