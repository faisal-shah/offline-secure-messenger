/**
 * ui_common.c — Shared status bar, tab bar, headers, modals and the
 * on-screen keyboard for the 320x480 touch-only OSM panel.
 */
#include "ui_common.h"
#include "scr_contacts.h"
#include "scr_inbox.h"
#include "scr_assign_key.h"
#include "scr_time.h"
#include "scr_hosts.h"
#include "../hal/hal_time.h"
#include "../app.h"
#include "../data/contacts.h"
#include "../transport/transport.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#ifdef OSM_MCU_BUILD
#ifdef OSM_DEBUG_UI
#include "debug_ui.h"
#endif
#include "widgets/buttonmatrix/lv_buttonmatrix_private.h"
#else
#include "../../lvgl/src/widgets/buttonmatrix/lv_buttonmatrix_private.h"
#endif

void ui_set_name(lv_obj_t *obj, const char *name)
{
    if (!obj || !name) return;
    lv_obj_set_name_static(obj, name);
}

void ui_wipe_text_tree(lv_obj_t *root)
{
    if (!root) return;
    if (lv_obj_check_type(root, &lv_label_class)) {
        char *t = (char *)lv_label_get_text(root);
        if (t) for (size_t i = 0; t[i]; i++) t[i] = ' ';
    } else if (lv_obj_check_type(root, &lv_textarea_class)) {
        char *t = (char *)lv_textarea_get_text(root);
        if (t) for (size_t i = 0; t[i]; i++) t[i] = '*';
    }
    uint32_t n = lv_obj_get_child_count(root);
    for (uint32_t i = 0; i < n; i++)
        ui_wipe_text_tree(lv_obj_get_child(root, i));
}

void ui_set_name_fmt(lv_obj_t *obj, const char *fmt, ...)
{
    if (!obj || !fmt) return;
    char buf[96];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    lv_obj_set_name(obj, buf);
}

/* ---- Widget factories ---- */

lv_obj_t *ui_button_create(lv_obj_t *parent, const char *text,
                           int32_t w, int32_t h, uint32_t bg_color,
                           lv_event_cb_t cb, void *user_data)
{
    lv_obj_t *btn = lv_button_create(parent);
    lv_obj_set_size(btn, w, h);
    lv_obj_set_style_bg_color(btn, lv_color_hex(bg_color), 0);
    lv_obj_set_style_bg_opa(btn, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(btn, 8, 0);
    lv_obj_set_style_border_width(btn, 0, 0);
    lv_obj_set_style_shadow_width(btn, 0, 0);
    lv_obj_set_style_pad_all(btn, 0, 0);

    lv_obj_t *lbl = lv_label_create(btn);
    lv_label_set_text(lbl, text);
    lv_obj_set_style_text_color(lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(lbl, &lv_font_montserrat_14, 0);
    lv_obj_center(lbl);

    if (cb) lv_obj_add_event_cb(btn, cb, LV_EVENT_CLICKED, user_data);
    return btn;
}

void ui_button_set_font(lv_obj_t *btn, const lv_font_t *font)
{
    if (!btn || !font) return;
    lv_obj_t *lbl = lv_obj_get_child(btn, 0);
    if (lbl) lv_obj_set_style_text_font(lbl, font, 0);
}

void ui_button_set_text(lv_obj_t *btn, const char *text)
{
    if (!btn || !text) return;
    lv_obj_t *lbl = lv_obj_get_child(btn, 0);
    if (lbl && lv_obj_check_type(lbl, &lv_label_class))
        lv_label_set_text(lbl, text);
}

lv_obj_t *ui_icon_button_create(lv_obj_t *parent, const char *symbol,
                                int32_t w, int32_t h, uint32_t bg_color,
                                lv_event_cb_t cb, void *user_data,
                                const char *name)
{
    lv_obj_t *btn = ui_button_create(parent, symbol, w, h, bg_color, cb, user_data);
    ui_button_set_font(btn, &lv_font_montserrat_20);
    if (name) ui_set_name(btn, name);
    return btn;
}

void ui_format_timestamp(time_t ts, char *out, size_t out_len)
{
    if (!out || out_len == 0) return;
    out[0] = '\0';
    if (!ts || ts < HAL_TIME_MIN_EPOCH || ts >= HAL_TIME_MAX_EPOCH) return;

    static const char *const months[] =
        { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    struct tm lt, now;
    hal_time_localtime(ts, &lt);
    hal_time_localtime(hal_time_now(), &now);
    bool same_year = lt.tm_year == now.tm_year;
    bool same_day = same_year && lt.tm_yday == now.tm_yday;
    if (same_day) {
        snprintf(out, out_len, "%02d:%02d", lt.tm_hour, lt.tm_min);
    } else if (same_year) {
        snprintf(out, out_len, "%d %s %02d:%02d", lt.tm_mday,
                 months[lt.tm_mon % 12], lt.tm_hour, lt.tm_min);
    } else {
        snprintf(out, out_len, "%d %s %04d", lt.tm_mday,
                 months[lt.tm_mon % 12], lt.tm_year + 1900);
    }
}

lv_obj_t *ui_textarea_create(lv_obj_t *parent, int32_t w, int32_t h,
                             const char *placeholder, const char *name)
{
    lv_obj_t *ta = lv_textarea_create(parent);
    lv_obj_set_size(ta, w, h);
    lv_textarea_set_one_line(ta, true);
    if (placeholder) lv_textarea_set_placeholder_text(ta, placeholder);
    lv_obj_set_style_bg_color(ta, lv_color_hex(UI_COL_INPUT_BG), 0);
    lv_obj_set_style_bg_opa(ta, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(ta, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_border_width(ta, 1, 0);
    lv_obj_set_style_border_opa(ta, LV_OPA_50, 0);
    lv_obj_set_style_radius(ta, 8, 0);
    lv_obj_set_style_text_color(ta, lv_color_white(), 0);
    lv_obj_set_style_text_font(ta, &lv_font_montserrat_14, 0);
    lv_obj_set_style_pad_hor(ta, 10, 0);
    lv_obj_set_style_pad_ver(ta, 6, 0);
    lv_obj_set_style_bg_color(ta, lv_color_hex(UI_COL_PRIMARY),
                              LV_PART_CURSOR);
    if (name) ui_set_name(ta, name);
    return ta;
}

/* ---- Status Bar (UI_STATUS_H) ---- */

#define SB_CHILD_TITLE   0
#define SB_CHILD_CLOCK   1
#define SB_CHILD_PENDING 2
#define SB_CHILD_HOST    3

static void pending_keys_tap_cb(lv_event_t *e)
{
    (void)e;
    app_navigate_to(SCR_ASSIGN_KEY);
    scr_assign_key_refresh();
}

static void status_clock_tap_cb(lv_event_t *e)
{
    (void)e;
    if (g_app.current_screen != SCR_TIME)
        scr_time_open(g_app.current_screen);
}

static void status_host_tap_cb(lv_event_t *e)
{
    (void)e;
    if (g_app.current_screen != SCR_HOSTS)
        scr_hosts_open(g_app.current_screen);
}

static lv_obj_t *s_status_bars[12];
static int s_status_bar_count;

void ui_status_bar_refresh_all(void)
{
    for (int i = 0; i < s_status_bar_count; i++)
        ui_status_bar_refresh(s_status_bars[i]);
}

lv_obj_t *ui_status_bar_create(lv_obj_t *parent)
{
    lv_obj_t *bar = lv_obj_create(parent);
    lv_obj_set_size(bar, DEVICE_HOR_RES, UI_STATUS_H);
    lv_obj_set_pos(bar, 0, 0);
    lv_obj_set_style_bg_color(bar, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_border_width(bar, 0, 0);
    lv_obj_set_style_radius(bar, 0, 0);
    lv_obj_set_style_pad_all(bar, 0, 0);
    lv_obj_set_scrollbar_mode(bar, LV_SCROLLBAR_MODE_OFF);
    lv_obj_remove_flag(bar, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(bar, "status_bar");

    /* [0] Device name / title */
    lv_obj_t *title = lv_label_create(bar);
    if (g_app.device_name[0]) {
        lv_label_set_text_fmt(title, LV_SYMBOL_EYE_CLOSE " %s", g_app.device_name);
    } else {
        lv_label_set_text(title, LV_SYMBOL_EYE_CLOSE " OSM");
    }
    lv_obj_set_style_text_color(title, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(title, &lv_font_montserrat_14, 0);
    lv_obj_set_width(title, 84);
    lv_label_set_long_mode(title, LV_LABEL_LONG_DOT);
    lv_obj_set_height(title, 18);
    lv_obj_align(title, LV_ALIGN_LEFT_MID, 6, 0);
    ui_set_name(title, "status_title");

    /* [1] Device clock (tappable to open Date & Time settings) */
    lv_obj_t *clock_btn = lv_button_create(bar);
    lv_obj_set_size(clock_btn, 50, 28);
    lv_obj_align(clock_btn, LV_ALIGN_LEFT_MID, 92, 0);
    lv_obj_set_style_bg_opa(clock_btn, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(clock_btn, 0, 0);
    lv_obj_set_style_shadow_width(clock_btn, 0, 0);
    lv_obj_set_style_pad_all(clock_btn, 0, 0);
    lv_obj_add_event_cb(clock_btn, status_clock_tap_cb, LV_EVENT_CLICKED, NULL);
    ui_set_name(clock_btn, "status_clock_btn");

    lv_obj_t *clock_lbl = lv_label_create(clock_btn);
    lv_label_set_text(clock_lbl, "--:--");
    lv_obj_set_style_text_color(clock_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(clock_lbl, &lv_font_montserrat_14, 0);
    lv_obj_center(clock_lbl);
    ui_set_name(clock_lbl, "status_clock");

    /* [2] Pending keys badge (hidden by default) */
    lv_obj_t *pending = lv_button_create(bar);
    lv_obj_set_size(pending, 48, 26);
    lv_obj_align(pending, LV_ALIGN_RIGHT_MID, -128, 0);
    lv_obj_set_style_bg_color(pending, lv_color_hex(UI_COL_AMBER), 0);
    lv_obj_set_style_radius(pending, 13, 0);
    lv_obj_set_style_pad_all(pending, 0, 0);
    lv_obj_set_style_shadow_width(pending, 0, 0);
    lv_obj_add_event_cb(pending, pending_keys_tap_cb, LV_EVENT_CLICKED, NULL);
    lv_obj_add_flag(pending, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(pending, "pending_keys_badge");

    lv_obj_t *pk_lbl = lv_label_create(pending);
    lv_label_set_text(pk_lbl, "0");
    lv_obj_set_style_text_color(pk_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(pk_lbl, &lv_font_montserrat_12, 0);
    lv_obj_center(pk_lbl);

    /* [3] Active host indicator (tappable to open Device & Hosts) */
    lv_obj_t *host_btn = lv_button_create(bar);
    lv_obj_set_size(host_btn, 116, 32);
    lv_obj_align(host_btn, LV_ALIGN_RIGHT_MID, -4, 0);
    lv_obj_set_style_bg_opa(host_btn, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(host_btn, 0, 0);
    lv_obj_set_style_shadow_width(host_btn, 0, 0);
    lv_obj_set_style_pad_all(host_btn, 0, 0);
    lv_obj_add_event_cb(host_btn, status_host_tap_cb, LV_EVENT_CLICKED, NULL);
    ui_set_name(host_btn, "status_host_btn");

    lv_obj_t *host_lbl = lv_label_create(host_btn);
    lv_label_set_text(host_lbl, LV_SYMBOL_CLOSE " No host");
    lv_obj_set_style_text_color(host_lbl, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(host_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(host_lbl, 112);
    lv_label_set_long_mode(host_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_height(host_lbl, 16);
    lv_obj_set_style_text_align(host_lbl, LV_TEXT_ALIGN_RIGHT, 0);
    lv_obj_center(host_lbl);
    ui_set_name(host_lbl, "status_host");

    if (s_status_bar_count < (int)(sizeof(s_status_bars) / sizeof(s_status_bars[0])))
        s_status_bars[s_status_bar_count++] = bar;

    return bar;
}

void ui_status_bar_refresh(lv_obj_t *bar)
{
    if (!bar) return;

    /* Device name — child [0] */
    lv_obj_t *title_lbl = lv_obj_get_child(bar, SB_CHILD_TITLE);
    if (title_lbl) {
        if (g_app.device_name[0]) {
            lv_label_set_text_fmt(title_lbl, LV_SYMBOL_EYE_CLOSE " %s",
                                  g_app.device_name);
        } else {
            lv_label_set_text(title_lbl, LV_SYMBOL_EYE_CLOSE " OSM");
        }
    }

    /* Active host / storage indicator — child [3] button containing label [0] */
    lv_obj_t *host_btn = lv_obj_get_child(bar, SB_CHILD_HOST);
    if (host_btn) {
        lv_obj_t *host_lbl = lv_obj_get_child(host_btn, 0);
        if (host_lbl) {
            if (g_app.storage_full) {
                lv_label_set_text(host_lbl, LV_SYMBOL_WARNING " FULL");
                lv_obj_set_style_text_color(host_lbl, lv_color_hex(0xFF0000), 0);
            } else if (g_app.storage_error) {
                lv_label_set_text(host_lbl, LV_SYMBOL_WARNING " STOR");
                lv_obj_set_style_text_color(host_lbl, lv_color_hex(UI_COL_AMBER), 0);
            } else {
                paired_host_t *active = hosts_find_by_id(g_app.active_host_id);
                if (active) {
                    lv_label_set_text(host_lbl, active->host_name);
                    bool connected = app_host_is_connected(active->host_id);
                    lv_obj_set_style_text_color(host_lbl,
                        lv_color_hex(connected ? UI_COL_GREEN_TXT : UI_COL_AMBER), 0);
                } else {
                    lv_label_set_text(host_lbl, LV_SYMBOL_CLOSE " No host");
                    lv_obj_set_style_text_color(host_lbl, lv_color_hex(UI_COL_RED), 0);
                }
            }
        }
    }

    /* Pending keys badge — child [2] */
    lv_obj_t *pending = lv_obj_get_child(bar, SB_CHILD_PENDING);
    if (g_app.pending_key_count > 0) {
        lv_obj_clear_flag(pending, LV_OBJ_FLAG_HIDDEN);
        lv_obj_t *pk_lbl = lv_obj_get_child(pending, 0);
        char buf[16];
        snprintf(buf, sizeof(buf), "%u", g_app.pending_key_count);
        lv_label_set_text(pk_lbl, buf);
    } else {
        lv_obj_add_flag(pending, LV_OBJ_FLAG_HIDDEN);
    }

    /* Device clock — child [1] button containing label [0] */
    lv_obj_t *clock_btn = lv_obj_get_child(bar, SB_CHILD_CLOCK);
    if (clock_btn) {
        lv_obj_t *clock_lbl = lv_obj_get_child(clock_btn, 0);
        if (clock_lbl) {
            if (!hal_time_is_set()) {
                lv_label_set_text(clock_lbl, "--:--");
            } else {
                struct tm lt;
                hal_time_localtime(hal_time_now(), &lt);
                char tbuf[8];
                snprintf(tbuf, sizeof(tbuf), "%02d:%02d", lt.tm_hour, lt.tm_min);
                lv_label_set_text(clock_lbl, tbuf);
            }
        }
    }
}

/* ---- Tab Bar (UI_TAB_H) ---- */

static void tab_contacts_cb(lv_event_t *e)
{
    (void)e;
    app_navigate_to(SCR_CONTACTS);
    scr_contacts_refresh();
}

static void tab_inbox_cb(lv_event_t *e)
{
    (void)e;
    app_navigate_to(SCR_INBOX);
    scr_inbox_refresh();
}

lv_obj_t *ui_tab_bar_create(lv_obj_t *parent, int active_tab)
{
    lv_obj_t *bar = lv_obj_create(parent);
    lv_obj_set_size(bar, DEVICE_HOR_RES, UI_TAB_H);
    lv_obj_set_pos(bar, 0, DEVICE_VER_RES - UI_TAB_H);
    lv_obj_set_style_bg_color(bar, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_border_width(bar, 0, 0);
    lv_obj_set_style_radius(bar, 0, 0);
    lv_obj_set_style_pad_all(bar, 5, 0);
    lv_obj_set_layout(bar, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(bar, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(bar, LV_FLEX_ALIGN_SPACE_EVENLY,
                          LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_scrollbar_mode(bar, LV_SCROLLBAR_MODE_OFF);
    lv_obj_remove_flag(bar, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(bar, "tab_bar");

    static const char *labels[] = {
        LV_SYMBOL_LIST " Contacts",
        LV_SYMBOL_ENVELOPE " Inbox"
    };
    static const char *names[] = { "tab_contacts", "tab_inbox" };
    static lv_event_cb_t cbs[] = { tab_contacts_cb, tab_inbox_cb };

    for (int i = 0; i < 2; i++) {
        lv_obj_t *btn = lv_button_create(bar);
        lv_obj_set_size(btn, 148, 46);
        lv_obj_set_style_radius(btn, 8, 0);
        lv_obj_set_style_shadow_width(btn, 0, 0);
        lv_obj_add_event_cb(btn, cbs[i], LV_EVENT_CLICKED, NULL);
        ui_set_name(btn, names[i]);

        if (i == active_tab) {
            lv_obj_set_style_bg_color(btn, lv_color_hex(UI_COL_PRIMARY), 0);
        } else {
            lv_obj_set_style_bg_color(btn, lv_color_hex(UI_COL_CARD), 0);
        }

        lv_obj_t *lbl = lv_label_create(btn);
        lv_label_set_text(lbl, labels[i]);
        lv_obj_set_style_text_font(lbl, &lv_font_montserrat_14, 0);
        lv_obj_set_style_text_color(lbl, lv_color_white(), 0);
        lv_obj_center(lbl);

        if (i == 1) {
            /* Numeric unread badge instead of changing the button wording. */
            lv_obj_t *badge = lv_label_create(btn);
            lv_label_set_text(badge, "");
            lv_obj_set_style_text_color(badge, lv_color_white(), 0);
            lv_obj_set_style_text_font(badge, &lv_font_montserrat_10, 0);
            lv_obj_set_style_bg_color(badge, lv_color_hex(UI_COL_RED), 0);
            lv_obj_set_style_bg_opa(badge, LV_OPA_COVER, 0);
            lv_obj_set_style_radius(badge, 10, 0);
            lv_obj_set_style_pad_hor(badge, 6, 0);
            lv_obj_set_style_pad_ver(badge, 2, 0);
            lv_obj_set_style_text_align(badge, LV_TEXT_ALIGN_CENTER, 0);
            lv_obj_align(badge, LV_ALIGN_TOP_RIGHT, -6, -4);
            lv_obj_add_flag(badge, LV_OBJ_FLAG_HIDDEN);
            ui_set_name(badge, "inbox_tab_badge");
        }
    }

    return bar;
}

void ui_tab_bar_refresh(lv_obj_t *bar)
{
    if (!bar) return;

    /* Update inbox unread badge on the Inbox button (child [1]) */
    lv_obj_t *inbox_btn = lv_obj_get_child(bar, 1);
    if (!inbox_btn) return;

    uint32_t total_unread = 0;
    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        total_unread += g_app.contacts[i].unread_count;
    }

    lv_obj_t *lbl = lv_obj_get_child(inbox_btn, 0);
    lv_label_set_text(lbl, LV_SYMBOL_ENVELOPE " Inbox");

    lv_obj_t *badge = lv_obj_get_child(inbox_btn, 1);
    if (!badge) return;
    if (total_unread > 0) {
        char buf[12];
        if (total_unread > 99) snprintf(buf, sizeof(buf), "99+");
        else snprintf(buf, sizeof(buf), "%u", (unsigned)total_unread);
        lv_label_set_text(badge, buf);
        lv_obj_clear_flag(badge, LV_OBJ_FLAG_HIDDEN);
    } else {
        lv_obj_add_flag(badge, LV_OBJ_FLAG_HIDDEN);
    }
}

/* ---- Header (UI_HEADER_H) ---- */

lv_obj_t *ui_header_create(lv_obj_t *parent, const char *title)
{
    lv_obj_t *header = lv_obj_create(parent);
    lv_obj_set_size(header, DEVICE_HOR_RES, UI_HEADER_H);
    lv_obj_set_pos(header, 0, UI_STATUS_H);
    lv_obj_set_style_bg_color(header, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_border_width(header, 0, 0);
    lv_obj_set_style_radius(header, 0, 0);
    lv_obj_set_style_pad_all(header, 0, 0);
    lv_obj_set_scrollbar_mode(header, LV_SCROLLBAR_MODE_OFF);
    lv_obj_remove_flag(header, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(header, "header");

    lv_obj_t *title_lbl = lv_label_create(header);
    lv_label_set_text(title_lbl, title);
    lv_obj_set_style_text_color(title_lbl, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(title_lbl, &lv_font_montserrat_20, 0);
    lv_obj_align(title_lbl, LV_ALIGN_CENTER, 0, 0);
    ui_set_name(title_lbl, "header_title");

    return header;
}

lv_obj_t *ui_back_button_create(lv_obj_t *header, lv_event_cb_t cb)
{
    lv_obj_t *btn = ui_button_create(header, LV_SYMBOL_LEFT, 44, 44,
                                     UI_COL_CARD, cb, NULL);
    ui_button_set_font(btn, &lv_font_montserrat_20);
    lv_obj_align(btn, LV_ALIGN_LEFT_MID, 6, 0);
    ui_set_name(btn, "back_btn");
    return btn;
}

/* ---- Modal overlay ---- */

lv_obj_t *ui_modal_create(lv_obj_t *parent)
{
    lv_obj_t *overlay = lv_obj_create(parent);
    lv_obj_set_size(overlay, DEVICE_HOR_RES, DEVICE_VER_RES);
    lv_obj_set_pos(overlay, 0, 0);
    lv_obj_set_style_bg_color(overlay, lv_color_black(), 0);
    lv_obj_set_style_bg_opa(overlay, LV_OPA_60, 0);
    lv_obj_set_style_border_width(overlay, 0, 0);
    lv_obj_set_style_radius(overlay, 0, 0);
    lv_obj_set_style_pad_all(overlay, 0, 0);
    lv_obj_set_scrollbar_mode(overlay, LV_SCROLLBAR_MODE_OFF);
    lv_obj_remove_flag(overlay, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(overlay, LV_OBJ_FLAG_HIDDEN);
    lv_obj_add_flag(overlay, LV_OBJ_FLAG_CLICKABLE);
    ui_set_name(overlay, "modal");
    return overlay;
}

void ui_modal_open(lv_obj_t *overlay)
{
    if (!overlay) return;
    ui_keyboard_hide();
    lv_obj_clear_flag(overlay, LV_OBJ_FLAG_HIDDEN);
    lv_obj_move_foreground(overlay);
}

void ui_modal_close(lv_obj_t *overlay)
{
    if (!overlay) return;
    lv_obj_add_flag(overlay, LV_OBJ_FLAG_HIDDEN);
}

lv_obj_t *ui_modal_card(lv_obj_t *overlay, int32_t w, int32_t h, int32_t y)
{
    lv_obj_t *card = lv_obj_create(overlay);
    lv_obj_set_size(card, w, h);
    lv_obj_align(card, LV_ALIGN_TOP_MID, 0, y);
    lv_obj_set_style_bg_color(card, lv_color_hex(0x0F1B33), 0);
    lv_obj_set_style_border_color(card, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_border_width(card, 2, 0);
    lv_obj_set_style_radius(card, 12, 0);
    lv_obj_set_style_pad_all(card, 0, 0);
    lv_obj_set_style_shadow_width(card, 0, 0);
    lv_obj_set_scrollbar_mode(card, LV_SCROLLBAR_MODE_OFF);
    lv_obj_remove_flag(card, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(card, "modal_card");
    return card;
}

/* ---- On-screen keyboard ----
 * Custom 4-row buttonmatrix keyboard tuned for the 320px panel:
 *   Row 1-3: full-width letter/number/symbol rows (no side function keys, so
 *            letter keys are as wide as the panel allows: 10 keys ~30 px,
 *            9 keys ~33 px, 7 keys ~43 px).
 *   Row 4:   Shift | 123/#+=/ABC mode cycle | Space | Backspace | Enter
 *            (numbers/symbol pages drop Shift so Space grows to ~140 px).
 * Keys commit on release (CLICK_TRIG) with a magnified callout bubble above
 * the fingertip and slide-to-correct tracking.
 */
typedef enum {
    KB_MODE_LOWER = 0,
    KB_MODE_UPPER,
    KB_MODE_NUM,
    KB_MODE_SYM,
} kb_mode_t;

#define KB_C     (LV_BUTTONMATRIX_CTRL_WIDTH_1 | LV_BUTTONMATRIX_CTRL_CLICK_TRIG | LV_BUTTONMATRIX_CTRL_NO_REPEAT)
#define KB_W(w)  ((w) | LV_BUTTONMATRIX_CTRL_CLICK_TRIG | LV_BUTTONMATRIX_CTRL_NO_REPEAT)
#define KB_BKSP  (LV_BUTTONMATRIX_CTRL_WIDTH_4 | LV_BUTTONMATRIX_CTRL_CLICK_TRIG)
#define KB_ENTER (LV_BUTTONMATRIX_CTRL_WIDTH_5 | LV_BUTTONMATRIX_CTRL_CLICK_TRIG | LV_BUTTONMATRIX_CTRL_NO_REPEAT)

static const char *kb_map_lower[] = {
    "q", "w", "e", "r", "t", "y", "u", "i", "o", "p", "\n",
    "a", "s", "d", "f", "g", "h", "j", "k", "l", "\n",
    "z", "x", "c", "v", "b", "n", "m", "\n",
    "Shift", "123", "Space", LV_SYMBOL_BACKSPACE, LV_SYMBOL_NEW_LINE, ""
};

static const char *kb_map_upper[] = {
    "Q", "W", "E", "R", "T", "Y", "U", "I", "O", "P", "\n",
    "A", "S", "D", "F", "G", "H", "J", "K", "L", "\n",
    "Z", "X", "C", "V", "B", "N", "M", "\n",
    "Shift", "123", "Space", LV_SYMBOL_BACKSPACE, LV_SYMBOL_NEW_LINE, ""
};

static const char *kb_map_num[] = {
    "1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "\n",
    "-", "_", ",", ".", "!", "?", "'", "\"", ":", ";", "\n",
    "(", ")", "@", "#", "$", "%", "&", "*", "/", "\\", "\n",
    "#+=", "Space", LV_SYMBOL_BACKSPACE, LV_SYMBOL_NEW_LINE, ""
};

static const char *kb_map_sym[] = {
    "[", "]", "{", "}", "<", ">", "+", "=", "~", "`", "\n",
    "^", "|", "\\", "/", ":", ";", "-", "_", ",", ".", "\n",
    "!", "?", "@", "#", "$", "%", "&", "*", "'", "\"", "\n",
    "ABC", "Space", LV_SYMBOL_BACKSPACE, LV_SYMBOL_NEW_LINE, ""
};

static const lv_buttonmatrix_ctrl_t kb_ctrl_lower[] = {
    KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C,
    KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C,
    KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C,
    KB_W(4), KB_W(4), KB_W(10), KB_BKSP, KB_ENTER,
};

static const lv_buttonmatrix_ctrl_t kb_ctrl_upper[] = {
    KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C,
    KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C,
    KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C,
    (LV_BUTTONMATRIX_CTRL_CHECKED | KB_W(4)), KB_W(4), KB_W(10), KB_BKSP, KB_ENTER,
};

static const lv_buttonmatrix_ctrl_t kb_ctrl_num[] = {
    KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C,
    KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C,
    KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C,
    KB_W(4), KB_W(11), KB_BKSP, KB_ENTER,
};

static const lv_buttonmatrix_ctrl_t kb_ctrl_sym[] = {
    KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C,
    KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C,
    KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C, KB_C,
    KB_W(4), KB_W(11), KB_BKSP, KB_ENTER,
};

static lv_obj_t *g_kb;
static bool g_kb_visible;
static lv_obj_t *g_kb_ta;
static kb_mode_t g_kb_mode = KB_MODE_LOWER;
static ui_kb_visibility_cb_t g_kb_cb;

/* Magnified callout */
static lv_obj_t *g_kb_popup;
static lv_obj_t *g_kb_popup_lbl;

static size_t utf8_glyph_len(const char *s)
{
    unsigned char c = (unsigned char)s[0];
    if (c < 0x80) return 1;
    if ((c & 0xE0) == 0xC0) return 2;
    if ((c & 0xF0) == 0xE0) return 3;
    if ((c & 0xF8) == 0xF0) return 4;
    return 1;
}

static void keyboard_popup_hide(void)
{
    if (g_kb_popup) lv_obj_add_flag(g_kb_popup, LV_OBJ_FLAG_HIDDEN);
}

static void keyboard_popup_show(lv_obj_t *kb, uint32_t btn_id, const lv_point_t *p)
{
    if (!g_kb_popup || !g_kb_popup_lbl) return;
    const char *txt = lv_buttonmatrix_get_button_text(kb, btn_id);
    if (!txt) {
        keyboard_popup_hide();
        return;
    }

    const lv_font_t *font = &lv_font_montserrat_40;
    int32_t w = 84, h = 84;
    const char *display = txt;
    if (strcmp(txt, "Space") == 0) {
        font = &lv_font_montserrat_24;
        w = 144; h = 64;
    } else if (strlen(txt) > utf8_glyph_len(txt)) {
        font = &lv_font_montserrat_24;
        w = 108; h = 64;
    }

    lv_obj_set_size(g_kb_popup, w, h);
    lv_obj_set_style_text_font(g_kb_popup_lbl, font, 0);
    lv_label_set_text(g_kb_popup_lbl, display);

    /* Offset above the fingertip, clamped to the display edges. */
    int32_t x = p->x - w / 2;
    if (x < 4) x = 4;
    if (x + w > DEVICE_HOR_RES - 4) x = DEVICE_HOR_RES - 4 - w;
    int32_t y = p->y - 28 - h;
    if (y < 4) y = 4;
    lv_obj_set_pos(g_kb_popup, x, y);

    lv_obj_clear_flag(g_kb_popup, LV_OBJ_FLAG_HIDDEN);
    lv_obj_move_foreground(g_kb_popup);
}

static uint32_t keyboard_key_at_point(lv_obj_t *kb, const lv_point_t *p)
{
    lv_buttonmatrix_t *btnm = (lv_buttonmatrix_t *)kb;
    if (!btnm || !btnm->button_areas) return LV_BUTTONMATRIX_BUTTON_NONE;
    lv_area_t obj;
    lv_obj_get_coords(kb, &obj);
    for (uint32_t i = 0; i < btnm->btn_cnt; i++) {
        lv_buttonmatrix_ctrl_t ctrl = btnm->ctrl_bits[i];
        if (ctrl & (LV_BUTTONMATRIX_CTRL_HIDDEN | LV_BUTTONMATRIX_CTRL_DISABLED))
            continue;
        lv_area_t a;
        a.x1 = btnm->button_areas[i].x1 + obj.x1;
        a.y1 = btnm->button_areas[i].y1 + obj.y1;
        a.x2 = btnm->button_areas[i].x2 + obj.x1;
        a.y2 = btnm->button_areas[i].y2 + obj.y1;
        if (p->x >= a.x1 && p->x <= a.x2 && p->y >= a.y1 && p->y <= a.y2)
            return i;
    }
    return LV_BUTTONMATRIX_BUTTON_NONE;
}

static void kb_pointer_update(lv_obj_t *kb, bool allow_show)
{
    lv_indev_t *indev = lv_indev_active();
    if (!indev) return;
    lv_point_t p;
    lv_indev_get_point(indev, &p);
    lv_obj_update_layout(kb);

    uint32_t btn_id = keyboard_key_at_point(kb, &p);
    lv_buttonmatrix_t *btnm = (lv_buttonmatrix_t *)kb;
    if (btnm->btn_id_sel != btn_id) {
        btnm->btn_id_sel = btn_id;
        lv_obj_invalidate(kb);
    }
    if (allow_show && btn_id != LV_BUTTONMATRIX_BUTTON_NONE) {
        keyboard_popup_show(kb, btn_id, &p);
    } else {
        keyboard_popup_hide();
    }
}

static void kb_apply_mode(kb_mode_t mode)
{
    if (!g_kb) return;
    g_kb_mode = mode;
    const char * const *map;
    const lv_buttonmatrix_ctrl_t *ctrl;
    switch (mode) {
    case KB_MODE_UPPER:
        map = kb_map_upper; ctrl = kb_ctrl_upper; break;
    case KB_MODE_NUM:
        map = kb_map_num; ctrl = kb_ctrl_num; break;
    case KB_MODE_SYM:
        map = kb_map_sym; ctrl = kb_ctrl_sym; break;
    case KB_MODE_LOWER:
    default:
        map = kb_map_lower; ctrl = kb_ctrl_lower; break;
    }
    lv_buttonmatrix_set_map(g_kb, map);
    lv_buttonmatrix_set_ctrl_map(g_kb, ctrl);
    lv_buttonmatrix_set_selected_button(g_kb, LV_BUTTONMATRIX_BUTTON_NONE);
    lv_obj_update_layout(g_kb);
    keyboard_popup_hide();
}

static void kb_send_enter(void)
{
    lv_obj_t *ta = g_kb_ta;
    if (!ta) return;
    if (lv_textarea_get_one_line(ta)) {
        lv_obj_send_event(ta, LV_EVENT_READY, NULL);
        if (g_kb_visible) ui_keyboard_hide();
    } else {
        lv_textarea_add_char(ta, '\n');
    }
}

static void kb_handle_key(const char *txt)
{
    if (!txt) return;
    if (strcmp(txt, "Shift") == 0) {
        if (g_kb_mode == KB_MODE_LOWER) kb_apply_mode(KB_MODE_UPPER);
        else if (g_kb_mode == KB_MODE_UPPER) kb_apply_mode(KB_MODE_LOWER);
        return;
    }
    if (strcmp(txt, "123") == 0) {
        kb_apply_mode(KB_MODE_NUM);
        return;
    }
    if (strcmp(txt, "#+=") == 0) {
        kb_apply_mode(KB_MODE_SYM);
        return;
    }
    if (strcmp(txt, "ABC") == 0) {
        kb_apply_mode(KB_MODE_LOWER);
        return;
    }
    if (strcmp(txt, LV_SYMBOL_BACKSPACE) == 0) {
        if (g_kb_ta) lv_textarea_delete_char(g_kb_ta);
        return;
    }
    if (strcmp(txt, LV_SYMBOL_NEW_LINE) == 0) {
        kb_send_enter();
        return;
    }
    if (!g_kb_ta) return;
    if (strcmp(txt, "Space") == 0) lv_textarea_add_char(g_kb_ta, ' ');
    else lv_textarea_add_text(g_kb_ta, txt);
}

static void kb_custom_event_cb(lv_event_t *e)
{
    lv_event_code_t code = lv_event_get_code(e);
    lv_obj_t *kb = lv_event_get_current_target(e);

    if (code == LV_EVENT_PRESSED) {
        kb_pointer_update(kb, true);
    } else if (code == LV_EVENT_PRESSING) {
        kb_pointer_update(kb, true);
    } else if (code == LV_EVENT_RELEASED || code == LV_EVENT_PRESS_LOST) {
        keyboard_popup_hide();
    } else if (code == LV_EVENT_VALUE_CHANGED) {
        uint32_t btn = lv_buttonmatrix_get_selected_button(kb);
        const char *txt = lv_buttonmatrix_get_button_text(kb, btn);
        kb_handle_key(txt);
    }
}

static void ta_clicked_cb(lv_event_t *e)
{
    lv_obj_t *ta = lv_event_get_target(e);
    ui_keyboard_show(ta);
}

void ui_keyboard_init(void)
{
    if (g_kb) return;
    g_kb = lv_buttonmatrix_create(lv_layer_top());
    lv_obj_set_size(g_kb, DEVICE_HOR_RES, UI_KB_H);
    lv_obj_align(g_kb, LV_ALIGN_BOTTOM_MID, 0, 0);
    lv_obj_set_style_bg_color(g_kb, lv_color_hex(0x0B1220), 0);
    lv_obj_set_style_bg_opa(g_kb, LV_OPA_COVER, 0);
    lv_obj_set_style_border_width(g_kb, 0, 0);
    lv_obj_set_style_radius(g_kb, 0, 0);
    lv_obj_set_style_pad_all(g_kb, 4, 0);
    lv_obj_set_style_pad_row(g_kb, 3, 0);
    lv_obj_set_style_pad_column(g_kb, 2, 0);

    lv_obj_set_style_bg_color(g_kb, lv_color_hex(UI_COL_PANEL), LV_PART_ITEMS);
    lv_obj_set_style_bg_opa(g_kb, LV_OPA_COVER, LV_PART_ITEMS);
    lv_obj_set_style_text_color(g_kb, lv_color_white(), LV_PART_ITEMS);
    lv_obj_set_style_text_font(g_kb, &lv_font_montserrat_16, LV_PART_ITEMS);
    lv_obj_set_style_radius(g_kb, 8, LV_PART_ITEMS);
    lv_obj_set_style_border_width(g_kb, 0, LV_PART_ITEMS);
    lv_obj_set_style_shadow_width(g_kb, 0, LV_PART_ITEMS);
    lv_obj_set_style_bg_color(g_kb, lv_color_hex(UI_COL_PRIMARY),
                              LV_PART_ITEMS | LV_STATE_CHECKED);
    lv_obj_set_style_bg_color(g_kb, lv_color_hex(0x33C4FF),
                              LV_PART_ITEMS | LV_STATE_PRESSED);
    lv_obj_set_style_text_color(g_kb, lv_color_white(),
                                LV_PART_ITEMS | LV_STATE_PRESSED);
    lv_obj_set_style_text_color(g_kb, lv_color_white(),
                                LV_PART_ITEMS | LV_STATE_CHECKED);

    lv_obj_remove_flag(g_kb, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_event_cb(g_kb, kb_custom_event_cb, LV_EVENT_ALL, NULL);
    lv_obj_add_flag(g_kb, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(g_kb, "keyboard");

    g_kb_visible = false;
    g_kb_ta = NULL;
    kb_apply_mode(KB_MODE_LOWER);

    /* Magnified callout bubble shown above the finger while a key is held. */
    g_kb_popup = lv_obj_create(lv_layer_top());
    lv_obj_set_size(g_kb_popup, 84, 84);
    lv_obj_set_style_bg_color(g_kb_popup, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_bg_opa(g_kb_popup, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(g_kb_popup, lv_color_white(), 0);
    lv_obj_set_style_border_width(g_kb_popup, 2, 0);
    lv_obj_set_style_radius(g_kb_popup, 18, 0);
    lv_obj_set_style_pad_all(g_kb_popup, 0, 0);
    lv_obj_set_style_shadow_width(g_kb_popup, 14, 0);
    lv_obj_set_style_shadow_opa(g_kb_popup, LV_OPA_50, 0);
    lv_obj_set_style_shadow_color(g_kb_popup, lv_color_black(), 0);
    lv_obj_set_style_shadow_offset_y(g_kb_popup, 4, 0);
    lv_obj_remove_flag(g_kb_popup, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_remove_flag(g_kb_popup, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_flag(g_kb_popup, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(g_kb_popup, "kb_popup");

    g_kb_popup_lbl = lv_label_create(g_kb_popup);
    lv_label_set_text(g_kb_popup_lbl, "");
    lv_obj_set_style_text_color(g_kb_popup_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(g_kb_popup_lbl, &lv_font_montserrat_40, 0);
    lv_obj_center(g_kb_popup_lbl);
    ui_set_name(g_kb_popup_lbl, "kb_popup_label");
}

void ui_textarea_attach(lv_obj_t *ta)
{
    if (!ta) return;
    if (g_app.dev_group) lv_group_add_obj(g_app.dev_group, ta);
    lv_obj_add_flag(ta, LV_OBJ_FLAG_CLICK_FOCUSABLE);
    /* Highlight the field currently receiving keyboard input. */
    lv_obj_set_style_outline_color(ta, lv_color_hex(UI_COL_PRIMARY),
                                   LV_STATE_FOCUSED);
    lv_obj_set_style_outline_opa(ta, LV_OPA_COVER, LV_STATE_FOCUSED);
    lv_obj_set_style_outline_width(ta, 2, LV_STATE_FOCUSED);
    lv_obj_set_style_outline_pad(ta, 0, LV_STATE_FOCUSED);
    lv_obj_add_event_cb(ta, ta_clicked_cb, LV_EVENT_CLICKED, NULL);
    lv_obj_add_event_cb(ta, ta_clicked_cb, LV_EVENT_FOCUSED, NULL);
}

void ui_textarea_set_numeric(lv_obj_t *ta, bool numeric)
{
    if (!ta) return;
    lv_obj_set_user_data(ta, (void *)(uintptr_t)(numeric ? 1 : 0));
}

void ui_keyboard_show(lv_obj_t *ta)
{
    if (!g_kb || !ta) return;
    g_kb_ta = ta;
    kb_apply_mode(lv_obj_get_user_data(ta) == (void *)1 ? KB_MODE_NUM : KB_MODE_LOWER);
    lv_obj_clear_flag(g_kb, LV_OBJ_FLAG_HIDDEN);
    lv_obj_move_foreground(g_kb);
    lv_obj_update_layout(g_kb);
    bool changed = !g_kb_visible;
    g_kb_visible = true;
    if (changed && g_kb_cb) g_kb_cb(true);
}

void ui_keyboard_hide(void)
{
    if (!g_kb) return;
    keyboard_popup_hide();
    bool was_visible = g_kb_visible;
    lv_obj_add_flag(g_kb, LV_OBJ_FLAG_HIDDEN);
    g_kb_ta = NULL;
    g_kb_visible = false;
    if (was_visible && g_kb_cb) g_kb_cb(false);
}

bool ui_keyboard_is_visible(void)
{
    return g_kb_visible;
}

lv_obj_t *ui_keyboard_get(void)
{
    return g_kb;
}

lv_obj_t *ui_keyboard_get_textarea(void)
{
    return g_kb_ta;
}

void ui_keyboard_set_visibility_cb(ui_kb_visibility_cb_t cb)
{
    g_kb_cb = cb;
}

/* ---- Blocking-operation busy overlay ---- */

static lv_obj_t *g_busy_overlay;
static lv_obj_t *g_busy_card;
static lv_obj_t *g_busy_label;
static lv_obj_t *g_busy_bar;
static lv_obj_t *g_busy_pct;

static void busy_ensure_created(void)
{
    if (g_busy_overlay) return;
    lv_obj_t *top = lv_layer_top();
    if (!top) return;
    g_busy_overlay = lv_obj_create(top);
    lv_obj_set_size(g_busy_overlay, DEVICE_HOR_RES, DEVICE_VER_RES);
    lv_obj_set_pos(g_busy_overlay, 0, 0);
    lv_obj_set_style_bg_color(g_busy_overlay, lv_color_black(), 0);
    lv_obj_set_style_bg_opa(g_busy_overlay, LV_OPA_70, 0);
    lv_obj_set_style_border_width(g_busy_overlay, 0, 0);
    lv_obj_set_style_radius(g_busy_overlay, 0, 0);
    lv_obj_set_style_pad_all(g_busy_overlay, 0, 0);
    lv_obj_remove_flag(g_busy_overlay, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(g_busy_overlay, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_flag(g_busy_overlay, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(g_busy_overlay, "busy_overlay");

    g_busy_card = lv_obj_create(g_busy_overlay);
    lv_obj_set_size(g_busy_card, 284, 104);
    lv_obj_align(g_busy_card, LV_ALIGN_CENTER, 0, 0);
    lv_obj_set_style_bg_color(g_busy_card, lv_color_hex(0x0F1B33), 0);
    lv_obj_set_style_border_color(g_busy_card, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_border_width(g_busy_card, 2, 0);
    lv_obj_set_style_radius(g_busy_card, 12, 0);
    lv_obj_set_style_pad_all(g_busy_card, 0, 0);
    lv_obj_set_style_shadow_width(g_busy_card, 0, 0);
    lv_obj_remove_flag(g_busy_card, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(g_busy_card, "busy_card");

    g_busy_label = lv_label_create(g_busy_card);
    lv_obj_set_width(g_busy_label, 252);
    lv_obj_set_style_text_color(g_busy_label, lv_color_white(), 0);
    lv_obj_set_style_text_font(g_busy_label, &lv_font_montserrat_16, 0);
    lv_obj_set_style_text_align(g_busy_label, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_long_mode(g_busy_label, LV_LABEL_LONG_WRAP);
    ui_set_name(g_busy_label, "busy_message");

    g_busy_bar = lv_bar_create(g_busy_card);
    lv_obj_set_size(g_busy_bar, 232, 12);
    lv_obj_align(g_busy_bar, LV_ALIGN_TOP_MID, 0, 50);
    lv_bar_set_range(g_busy_bar, 0, 100);
    lv_bar_set_value(g_busy_bar, 0, LV_ANIM_OFF);
    lv_obj_set_style_bg_color(g_busy_bar, lv_color_hex(UI_COL_INPUT_BG), 0);
    lv_obj_set_style_bg_opa(g_busy_bar, LV_OPA_COVER, 0);
    lv_obj_set_style_bg_color(g_busy_bar, lv_color_hex(UI_COL_PRIMARY),
                              LV_PART_INDICATOR);
    lv_obj_set_style_bg_opa(g_busy_bar, LV_OPA_COVER, LV_PART_INDICATOR);
    lv_obj_set_style_radius(g_busy_bar, 6, 0);
    lv_obj_set_style_radius(g_busy_bar, 6, LV_PART_INDICATOR);
    ui_set_name(g_busy_bar, "busy_progress");
    lv_obj_add_flag(g_busy_bar, LV_OBJ_FLAG_HIDDEN);

    g_busy_pct = lv_label_create(g_busy_card);
    lv_obj_set_width(g_busy_pct, 232);
    lv_obj_align(g_busy_pct, LV_ALIGN_TOP_MID, 0, 68);
    lv_obj_set_style_text_color(g_busy_pct, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(g_busy_pct, &lv_font_montserrat_12, 0);
    lv_obj_set_style_text_align(g_busy_pct, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_text(g_busy_pct, "0%");
    ui_set_name(g_busy_pct, "busy_percent");
    lv_obj_add_flag(g_busy_pct, LV_OBJ_FLAG_HIDDEN);
}

static void busy_refresh_now(void)
{
    if (!g_busy_overlay) return;
    lv_obj_update_layout(g_busy_overlay);
    if (g_app.dev_disp) lv_refr_now(g_app.dev_disp);
}

static void busy_present(const char *message)
{
    busy_ensure_created();
    if (!g_busy_overlay) return;
    ui_keyboard_hide();
    keyboard_popup_hide();
    lv_label_set_text(g_busy_label, message ? message : "Working...");
#if defined(OSM_MCU_BUILD) && defined(OSM_DEBUG_UI)
    debug_ui_busy_show(message ? message : "Working...",
                       !lv_obj_has_flag(g_busy_bar, LV_OBJ_FLAG_HIDDEN));
#endif
    lv_obj_clear_flag(g_busy_overlay, LV_OBJ_FLAG_HIDDEN);
    lv_obj_move_foreground(g_busy_overlay);
    busy_refresh_now();
}

void ui_busy_show(const char *message)
{
    busy_ensure_created();
    if (!g_busy_overlay) return;
    lv_obj_set_height(g_busy_card, 86);
    lv_obj_align(g_busy_card, LV_ALIGN_CENTER, 0, 0);
    lv_obj_set_height(g_busy_label, LV_SIZE_CONTENT);
    lv_obj_center(g_busy_label);
    lv_obj_add_flag(g_busy_bar, LV_OBJ_FLAG_HIDDEN);
    lv_obj_add_flag(g_busy_pct, LV_OBJ_FLAG_HIDDEN);
    busy_present(message);
}

void ui_busy_show_progress(const char *message)
{
    busy_ensure_created();
    if (!g_busy_overlay) return;
    lv_obj_set_height(g_busy_card, 104);
    lv_obj_align(g_busy_card, LV_ALIGN_CENTER, 0, 0);
    lv_obj_set_height(g_busy_label, 36);
    lv_obj_align(g_busy_label, LV_ALIGN_TOP_MID, 0, 8);
    lv_bar_set_value(g_busy_bar, 0, LV_ANIM_OFF);
    lv_label_set_text(g_busy_pct, "0%");
    lv_obj_clear_flag(g_busy_bar, LV_OBJ_FLAG_HIDDEN);
    lv_obj_clear_flag(g_busy_pct, LV_OBJ_FLAG_HIDDEN);
    busy_present(message);
}

void ui_busy_progress(uint32_t done, uint32_t total, void *ctx)
{
    (void)ctx;
    if (!g_busy_overlay) return;
    uint32_t pct = 0;
    if (total > 0) {
        if (done >= total) pct = 100;
        else pct = (uint32_t)(((uint64_t)done * 100u) / total);
    }
    lv_bar_set_value(g_busy_bar, (int32_t)pct, LV_ANIM_OFF);
    lv_label_set_text_fmt(g_busy_pct, "%u%%", (unsigned)pct);
#if defined(OSM_MCU_BUILD) && defined(OSM_DEBUG_UI)
    debug_ui_busy_progress(pct);
#endif
    lv_obj_move_foreground(g_busy_overlay);
    busy_refresh_now();
}

void ui_busy_hide(void)
{
    if (!g_busy_overlay) return;
#if defined(OSM_MCU_BUILD) && defined(OSM_DEBUG_UI)
    debug_ui_busy_hide();
#endif
    lv_obj_add_flag(g_busy_overlay, LV_OBJ_FLAG_HIDDEN);
    keyboard_popup_hide();
}

bool ui_busy_is_visible(void)
{
    return g_busy_overlay &&
           !lv_obj_has_flag(g_busy_overlay, LV_OBJ_FLAG_HIDDEN);
}
