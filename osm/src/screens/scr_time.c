/**
 * Date & Time screen — view and manually set the OSM device clock when no
 * Companion App is available (the CA can also sync date/time over BLE/TCP).
 * The clock is displayed live in the status bar; tapping it opens this screen.
 */
#include "scr_time.h"
#include "scr_contacts.h"
#include "scr_inbox.h"
#include "scr_conversation.h"
#include "scr_key_exchange.h"
#include "scr_assign_key.h"
#include "scr_setup.h"
#include "scr_home.h"
#include "scr_totp.h"
#include "scr_totp_entry.h"
#include "scr_passwords.h"
#include "scr_pm_entry.h"
#include "scr_hosts.h"
#include "scr_fido.h"
#include "scr_entry_resume.h"
#include "ui_common.h"
#include "../hal/hal_time.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

static lv_obj_t *status_bar;
static lv_obj_t *display_lbl;
static lv_obj_t *message_lbl;
static lv_obj_t *time_ta;
static lv_obj_t *ampm_btn;
static lv_obj_t *date_ta;
static lv_obj_t *save_btn;
static bool s_time_pm;
static bool s_time_dirty;
static screen_id_t back_screen = SCR_CONTACTS;
static scr_entry_resume_t back_resume;

static const char *const WEEKDAYS[] =
    { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
static const char *const MONTHS[] =
    { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

static void set_message(const char *text, uint32_t color)
{
    lv_label_set_text(message_lbl, text);
    lv_obj_set_style_text_color(message_lbl, lv_color_hex(color), 0);
}

static bool parse_digits(const char *s, int pos, int len, int *out)
{
    int v = 0;
    for (int i = 0; i < len; i++) {
        char c = s[pos + i];
        if (c < '0' || c > '9') return false;
        v = v * 10 + (c - '0');
    }
    *out = v;
    return true;
}

static bool is_leap_year(int y)
{
    return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

static int days_in_month(int y, int m)
{
    static const int dm[] = { 31, 28, 31, 30, 31, 30,
                              31, 31, 30, 31, 30, 31 };
    if (m < 1 || m > 12) return 0;
    if (m == 2 && is_leap_year(y)) return 29;
    return dm[m - 1];
}

static bool parse_time_12h(const char *ts, int *hour12, int *mm)
{
    if (!ts) return false;
    size_t len = strlen(ts);
    const char *colon = strchr(ts, ':');
    if (!colon || (colon - ts != 1 && colon - ts != 2)) return false;
    size_t hlen = (size_t)(colon - ts);
    if (len != hlen + 3) return false;
    int h = 0;
    for (size_t i = 0; i < hlen; i++) {
        if (ts[i] < '0' || ts[i] > '9') return false;
        h = h * 10 + (ts[i] - '0');
    }
    int m = 0;
    if (!parse_digits(ts, (int)hlen + 1, 2, &m)) return false;
    if (h < 1 || h > 12 || m < 0 || m > 59) return false;
    *hour12 = h;
    *mm = m;
    return true;
}

static bool parse_time_and_date(const char *ts, const char *ds, bool pm,
                                int *hh, int *mm, int *y, int *mo, int *d)
{
    if (!ts || !ds) return false;
    int hour12 = 0;
    if (!parse_time_12h(ts, &hour12, mm)) return false;
    *hh = (hour12 % 12) + (pm ? 12 : 0);

    if (strlen(ds) != 10 || ds[4] != '-' || ds[7] != '-') return false;
    if (!parse_digits(ds, 0, 4, y) || !parse_digits(ds, 5, 2, mo) ||
        !parse_digits(ds, 8, 2, d))
        return false;
    if (*y < 2000 || *y > 2099) return false;
    if (*mo < 1 || *mo > 12) return false;
    if (*d < 1 || *d > days_in_month(*y, *mo)) return false;
    return true;
}

static void update_display(void)
{
    if (!hal_time_is_set()) {
        lv_label_set_text(display_lbl, "Clock not set");
        return;
    }
    struct tm lt;
    hal_time_localtime(hal_time_now(), &lt);
    char clock[16], buf[80];
    ui_format_clock_12h(lt.tm_hour, lt.tm_min, clock, sizeof(clock));
    snprintf(buf, sizeof(buf), "%s %d %s %04d   %s",
             WEEKDAYS[lt.tm_wday % 7], lt.tm_mday, MONTHS[lt.tm_mon % 12],
             lt.tm_year + 1900, clock);
    lv_label_set_text(display_lbl, buf);
}

static void update_ampm_btn(void)
{
    if (ampm_btn) ui_button_set_text(ampm_btn, s_time_pm ? "PM" : "AM");
}

static void fill_inputs(void)
{
    s_time_dirty = false;
    if (!hal_time_is_set()) {
        lv_textarea_set_text(time_ta, "");
        lv_textarea_set_text(date_ta, "");
        s_time_pm = false;
        update_ampm_btn();
        return;
    }
    struct tm lt;
    hal_time_localtime(hal_time_now(), &lt);
    char buf[32];
    int hour12 = lt.tm_hour % 12;
    if (hour12 == 0) hour12 = 12;
    s_time_pm = lt.tm_hour >= 12;
    update_ampm_btn();
    snprintf(buf, sizeof(buf), "%d:%02d", hour12, lt.tm_min);
    lv_textarea_set_text(time_ta, buf);
    snprintf(buf, sizeof(buf), "%04d-%02d-%02d",
             lt.tm_year + 1900, lt.tm_mon + 1, lt.tm_mday);
    lv_textarea_set_text(date_ta, buf);
    s_time_dirty = false;
}

static void back_cb(lv_event_t *e)
{
    (void)e;
    screen_id_t target = back_screen;
    if (scr_entry_resume_go(&back_resume, target)) return;
    app_navigate_to(target);
    app_refresh_screen(target);
    if (target >= SCR_COUNT)
        app_refresh_screen(SCR_HOME);
}

static void ta_cursor_end_cb(lv_event_t *e)
{
    lv_obj_t *ta = lv_event_get_target(e);
    lv_textarea_set_cursor_pos(ta, LV_TEXTAREA_CURSOR_LAST);
}

static void ta_changed_cb(lv_event_t *e)
{
    (void)e;
    s_time_dirty = true;
}

static void ampm_toggle_cb(lv_event_t *e)
{
    (void)e;
    s_time_pm = !s_time_pm;
    s_time_dirty = true;
    update_ampm_btn();
}

static void save_cb(lv_event_t *e)
{
    (void)e;
    int hh, mm, y, mo, d;
    const char *ts = lv_textarea_get_text(time_ta);
    const char *ds = lv_textarea_get_text(date_ta);
    if (!parse_time_and_date(ts, ds, s_time_pm, &hh, &mm, &y, &mo, &d)) {
        set_message("Invalid date or time", UI_COL_RED);
        return;
    }

    struct tm t;
    memset(&t, 0, sizeof(t));
    t.tm_year = y - 1900;
    t.tm_mon = mo - 1;
    t.tm_mday = d;
    t.tm_hour = hh;
    t.tm_min = mm;
    t.tm_sec = 0;

    time_t epoch = hal_time_mktime_local(&t);
    if (epoch < HAL_TIME_MIN_EPOCH || epoch >= HAL_TIME_MAX_EPOCH) {
        set_message("Invalid date or time", UI_COL_RED);
        return;
    }
    if (!hal_time_set_epoch(epoch)) {
        set_message("Could not save clock", UI_COL_RED);
        return;
    }

    ui_keyboard_hide();
    update_display();
    fill_inputs();
    ui_status_bar_refresh_all();
    set_message("Clock updated", UI_COL_GREEN_TXT);
}

void scr_time_leave(void)
{
    ui_keyboard_hide();
    s_time_dirty = false;
    if (time_ta) lv_textarea_set_text(time_ta, "");
    if (date_ta) lv_textarea_set_text(date_ta, "");
    if (message_lbl) lv_label_set_text(message_lbl, "");
}

bool scr_time_is_editing(void)
{
    return s_time_dirty;
}

void scr_time_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_TIME] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_time");

    status_bar = ui_status_bar_create(scr);

    lv_obj_t *header = ui_header_create(scr, "Date & Time");
    ui_back_button_create(header, back_cb);

    display_lbl = lv_label_create(scr);
    lv_label_set_text(display_lbl, "");
    lv_obj_set_style_text_color(display_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(display_lbl, &lv_font_montserrat_16, 0);
    lv_obj_set_width(display_lbl, DEVICE_HOR_RES - 24);
    lv_obj_set_style_text_align(display_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_long_mode(display_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_height(display_lbl, 22);
    lv_obj_align(display_lbl, LV_ALIGN_TOP_MID, 0, 88);
    ui_set_name(display_lbl, "time_display");

    message_lbl = lv_label_create(scr);
    lv_label_set_text(message_lbl, "");
    lv_obj_set_style_text_color(message_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(message_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(message_lbl, DEVICE_HOR_RES - 24);
    lv_obj_set_style_text_align(message_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(message_lbl, LV_ALIGN_TOP_MID, 0, 112);
    ui_set_name(message_lbl, "time_message");

    lv_obj_t *tcap = lv_label_create(scr);
    lv_label_set_text(tcap, "Time (12h)");
    lv_obj_set_style_text_color(tcap, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(tcap, &lv_font_montserrat_12, 0);
    lv_obj_set_pos(tcap, 14, 134);

    lv_obj_t *dcap = lv_label_create(scr);
    lv_label_set_text(dcap, "Date (YYYY-MM-DD)");
    lv_obj_set_style_text_color(dcap, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(dcap, &lv_font_montserrat_10, 0);
    lv_obj_set_pos(dcap, 178, 136);

    time_ta = ui_textarea_create(scr, 102, 52, "H:MM", "time_input");
    lv_obj_set_pos(time_ta, 12, 152);
    lv_obj_set_style_text_font(time_ta, &lv_font_montserrat_20, 0);
    lv_obj_set_style_pad_ver(time_ta, 8, 0);
    lv_obj_set_style_pad_hor(time_ta, 6, 0);
    lv_obj_set_style_text_align(time_ta, LV_TEXT_ALIGN_CENTER, 0);
    ui_textarea_attach(time_ta);
    lv_obj_add_event_cb(time_ta, ta_cursor_end_cb, LV_EVENT_CLICKED, NULL);
    lv_obj_add_event_cb(time_ta, ta_cursor_end_cb, LV_EVENT_FOCUSED, NULL);
    lv_obj_add_event_cb(time_ta, ta_changed_cb, LV_EVENT_VALUE_CHANGED, NULL);
    lv_textarea_set_max_length(time_ta, 5);
    lv_textarea_set_accepted_chars(time_ta, "0123456789:");
    ui_textarea_set_numeric(time_ta, true);

    ampm_btn = ui_button_create(scr, "AM", 52, 44, UI_COL_CARD,
                                ampm_toggle_cb, NULL);
    lv_obj_set_pos(ampm_btn, 120, 156);
    ui_button_set_font(ampm_btn, &lv_font_montserrat_16);
    ui_set_name(ampm_btn, "time_ampm_btn");

    date_ta = ui_textarea_create(scr, 130, 52, "YYYY-MM-DD", "date_input");
    lv_obj_set_pos(date_ta, 178, 152);
    lv_obj_set_style_text_font(date_ta, &lv_font_montserrat_16, 0);
    lv_obj_set_style_pad_ver(date_ta, 8, 0);
    lv_obj_set_style_pad_hor(date_ta, 4, 0);
    lv_obj_set_style_text_align(date_ta, LV_TEXT_ALIGN_CENTER, 0);
    ui_textarea_attach(date_ta);
    lv_obj_add_event_cb(date_ta, ta_cursor_end_cb, LV_EVENT_CLICKED, NULL);
    lv_obj_add_event_cb(date_ta, ta_cursor_end_cb, LV_EVENT_FOCUSED, NULL);
    lv_obj_add_event_cb(date_ta, ta_changed_cb, LV_EVENT_VALUE_CHANGED, NULL);
    lv_textarea_set_max_length(date_ta, 10);
    lv_textarea_set_accepted_chars(date_ta, "0123456789-");
    ui_textarea_set_numeric(date_ta, true);

    save_btn = ui_button_create(scr, LV_SYMBOL_OK " Save", 296, 54,
                                UI_COL_GREEN, save_cb, NULL);
    ui_button_set_font(save_btn, &lv_font_montserrat_16);
    lv_obj_set_pos(save_btn, 12, 214);
    ui_set_name(save_btn, "time_save_btn");
}

void scr_time_refresh(void)
{
    if (!status_bar) return;
    update_display();
    /* Preserve unsaved edits across wake/screen refresh; only reload fields
     * from the clock when the user has not modified them. */
    if (!s_time_dirty) {
        fill_inputs();
        if (hal_time_is_set())
            set_message("Tap a field to edit, then Save", UI_COL_MUTED);
        else
            set_message("Set date and time, or sync from Companion App",
                        UI_COL_MUTED);
    }
    ui_status_bar_refresh_all();
}

void scr_time_open(screen_id_t back)
{
    if (back != SCR_TIME) {
        back_screen = back;
        scr_entry_resume_capture(&back_resume, back);
    }
    scr_time_refresh();
    app_navigate_to(SCR_TIME);
    scr_time_refresh();
}

void scr_time_destroy(void)
{
    if (g_app.screens[SCR_TIME]) {
        ui_wipe_text_tree(g_app.screens[SCR_TIME]);
        lv_obj_delete(g_app.screens[SCR_TIME]);
        g_app.screens[SCR_TIME] = NULL;
    }
    status_bar = NULL;
    display_lbl = NULL;
    message_lbl = NULL;
    time_ta = NULL;
    ampm_btn = NULL;
    date_ta = NULL;
    save_btn = NULL;
    s_time_pm = false;
    s_time_dirty = false;
}
