/**
 * Home / app launcher — root screen after setup and unlock.
 * Lists the device apps as a 2x4 tile grid (Chats, Contacts, Settings,
 * Date & Time, Passwords, Authenticator, Security Key, Lock) with a live
 * clock on the Date & Time tile and an unread badge on Chats.
 *
 * Every app screen returns here with a swipe up from the bottom edge
 * (handled globally by the touch guard in ui_common.c).
 */
#include "scr_home.h"
#include "scr_contacts.h"
#include "scr_hosts.h"
#include "scr_inbox.h"
#include "scr_passwords.h"
#include "scr_time.h"
#include "scr_totp.h"
#include "scr_fido.h"
#include "ui_common.h"
#include "../app.h"
#include "../hal/hal_time.h"
#include <stdio.h>
#include <string.h>

#define HOME_TILE_W 145
#define HOME_TILE_H 86
#define HOME_GAP_X  10
#define HOME_GAP_Y  8
#define HOME_PAD_X  10
#define HOME_TOP    (UI_STATUS_H + 34)

static lv_obj_t *status_bar;
static lv_obj_t *device_lbl;
static lv_obj_t *clock_tile_lbl;
static lv_obj_t *chats_badge;

static int s_last_clock_set = -1;
static int s_last_hour = -1;
static int s_last_min = -1;
static uint32_t s_last_unread = 0xFFFFFFFFu;

static void chats_cb(lv_event_t *e)
{
    (void)e;
    if (g_app.locked) return;
    app_navigate_to(SCR_INBOX);
    scr_inbox_refresh();
}

static void contacts_cb(lv_event_t *e)
{
    (void)e;
    if (g_app.locked) return;
    app_navigate_to(SCR_CONTACTS);
    scr_contacts_refresh();
}

static void settings_cb(lv_event_t *e)
{
    (void)e;
    if (g_app.locked) return;
    scr_hosts_open_settings(SCR_HOME);
}

static void time_cb(lv_event_t *e)
{
    (void)e;
    if (g_app.locked) return;
    scr_time_open(SCR_HOME);
}

static void passwords_cb(lv_event_t *e)
{
    (void)e;
    if (g_app.locked) return;
    scr_passwords_open(SCR_HOME);
}

static void auth_cb(lv_event_t *e)
{
    (void)e;
    if (g_app.locked) return;
    scr_totp_open(SCR_HOME);
}

static void security_cb(lv_event_t *e)
{
    (void)e;
    if (g_app.locked) return;
    scr_fido_open(SCR_HOME);
}

static void lock_cb(lv_event_t *e)
{
    (void)e;
    if (g_app.locked) return;
    app_lock_device();
}

static lv_obj_t *make_tile(lv_obj_t *parent, int col, int row,
                           const char *icon, const char *label,
                           uint32_t color, lv_event_cb_t cb,
                           const char *name, lv_obj_t **out_icon)
{
    lv_obj_t *btn = lv_button_create(parent);
    lv_obj_set_size(btn, HOME_TILE_W, HOME_TILE_H);
    lv_obj_set_pos(btn, HOME_PAD_X + col * (HOME_TILE_W + HOME_GAP_X),
                   HOME_TOP + row * (HOME_TILE_H + HOME_GAP_Y));
    lv_obj_set_style_bg_color(btn, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_bg_opa(btn, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(btn, 12, 0);
    lv_obj_set_style_border_width(btn, 0, 0);
    lv_obj_set_style_shadow_width(btn, 0, 0);
    lv_obj_set_style_pad_all(btn, 0, 0);
    lv_obj_add_event_cb(btn, cb, LV_EVENT_CLICKED, NULL);
    ui_set_name(btn, name);

    lv_obj_t *ico = lv_label_create(btn);
    lv_label_set_text(ico, icon);
    lv_obj_set_style_text_color(ico, lv_color_hex(color), 0);
    lv_obj_set_style_text_font(ico, &lv_font_montserrat_20, 0);
    lv_obj_set_width(ico, HOME_TILE_W - 10);
    lv_obj_set_height(ico, 26);
    lv_obj_set_style_text_align(ico, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_pos(ico, 5, 12);

    lv_obj_t *lbl = lv_label_create(btn);
    lv_label_set_text(lbl, label);
    lv_obj_set_style_text_color(lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(lbl, &lv_font_montserrat_14, 0);
    lv_obj_set_width(lbl, HOME_TILE_W - 10);
    lv_obj_set_height(lbl, 20);
    lv_label_set_long_mode(lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_style_text_align(lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_pos(lbl, 5, 56);

    if (out_icon) *out_icon = ico;
    return btn;
}

static void refresh_chats_badge(void)
{
    if (!chats_badge) return;
    uint32_t unread = 0;
    for (uint32_t i = 0; i < g_app.contact_count; i++)
        unread += g_app.contacts[i].unread_count;
    if (unread == s_last_unread) return;
    s_last_unread = unread;
    if (unread == 0) {
        lv_obj_add_flag(chats_badge, LV_OBJ_FLAG_HIDDEN);
        return;
    }
    char buf[12];
    if (unread > 99) snprintf(buf, sizeof(buf), "99+");
    else snprintf(buf, sizeof(buf), "%u", (unsigned)unread);
    lv_label_set_text(chats_badge, buf);
    lv_obj_clear_flag(chats_badge, LV_OBJ_FLAG_HIDDEN);
}

static void refresh_clock_tile(void)
{
    if (!clock_tile_lbl) return;
    if (!hal_time_is_set()) {
        if (s_last_clock_set != 0) {
            s_last_clock_set = 0;
            s_last_hour = -1;
            s_last_min = -1;
            lv_label_set_text(clock_tile_lbl, "--:--");
        }
        return;
    }
    struct tm lt;
    hal_time_localtime(hal_time_now(), &lt);
    if (s_last_clock_set == 1 && lt.tm_hour == s_last_hour &&
        lt.tm_min == s_last_min)
        return;
    s_last_clock_set = 1;
    s_last_hour = lt.tm_hour;
    s_last_min = lt.tm_min;
    char buf[8];
    snprintf(buf, sizeof(buf), "%02d:%02d", lt.tm_hour, lt.tm_min);
    lv_label_set_text(clock_tile_lbl, buf);
}

void scr_home_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_HOME] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_home");

    status_bar = ui_status_bar_create(scr);

    lv_obj_t *title = lv_label_create(scr);
    lv_label_set_text(title, "Apps");
    lv_obj_set_style_text_color(title, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(title, &lv_font_montserrat_20, 0);
    lv_obj_set_pos(title, 14, UI_STATUS_H + 6);
    ui_set_name(title, "home_title");

    device_lbl = lv_label_create(scr);
    lv_label_set_text(device_lbl, "");
    lv_obj_set_style_text_color(device_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(device_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(device_lbl, 190);
    lv_label_set_long_mode(device_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_height(device_lbl, 18);
    lv_obj_set_style_text_align(device_lbl, LV_TEXT_ALIGN_RIGHT, 0);
    lv_obj_set_pos(device_lbl, 120, UI_STATUS_H + 10);
    ui_set_name(device_lbl, "home_device_name");

    lv_obj_t *chats = make_tile(scr, 0, 0, LV_SYMBOL_ENVELOPE, "Chats",
                                UI_COL_PRIMARY, chats_cb, "home_app_chats",
                                NULL);
    chats_badge = lv_label_create(chats);
    lv_label_set_text(chats_badge, "");
    lv_obj_set_style_bg_color(chats_badge, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_bg_opa(chats_badge, LV_OPA_COVER, 0);
    lv_obj_set_style_text_color(chats_badge, lv_color_white(), 0);
    lv_obj_set_style_text_font(chats_badge, &lv_font_montserrat_10, 0);
    lv_obj_set_style_radius(chats_badge, 9, 0);
    lv_obj_set_style_pad_hor(chats_badge, 5, 0);
    lv_obj_set_style_pad_ver(chats_badge, 1, 0);
    lv_obj_align(chats_badge, LV_ALIGN_TOP_RIGHT, -6, 6);
    lv_obj_add_flag(chats_badge, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(chats_badge, "home_chats_badge");

    make_tile(scr, 1, 0, LV_SYMBOL_CALL, "Contacts", UI_COL_GREEN_TXT,
              contacts_cb, "home_app_contacts", NULL);
    make_tile(scr, 0, 1, LV_SYMBOL_SETTINGS, "Settings", UI_COL_YELLOW,
              settings_cb, "home_app_settings", NULL);
    make_tile(scr, 1, 1, "--:--", "Date & Time", UI_COL_AMBER,
              time_cb, "home_app_time", &clock_tile_lbl);
    ui_set_name(clock_tile_lbl, "home_clock_tile");
    make_tile(scr, 0, 2, LV_SYMBOL_EYE_OPEN, "Passwords", UI_COL_PRIMARY,
              passwords_cb, "home_app_passwords", NULL);
    make_tile(scr, 1, 2, LV_SYMBOL_SHUFFLE, "Authenticator",
              UI_COL_GREEN_TXT, auth_cb, "home_app_auth", NULL);
    make_tile(scr, 0, 3, LV_SYMBOL_USB, "Security Key", UI_COL_AMBER,
              security_cb, "home_app_security_key", NULL);
    make_tile(scr, 1, 3, LV_SYMBOL_POWER, "Lock", UI_COL_RED,
              lock_cb, "home_app_lock", NULL);

    lv_obj_t *hint = lv_label_create(scr);
    lv_label_set_text(hint,
                      "Swipe up from the bottom edge\nin any app to return here");
    lv_obj_set_style_text_color(hint, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(hint, &lv_font_montserrat_10, 0);
    lv_obj_set_style_text_align(hint, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_style_text_line_space(hint, 2, 0);
    lv_obj_set_width(hint, 300);
    lv_obj_set_height(hint, 30);
    lv_obj_set_pos(hint, 10, 444);
    ui_set_name(hint, "home_hint");

    scr_home_refresh();
}

void scr_home_refresh(void)
{
    if (!status_bar) return;
    ui_status_bar_refresh(status_bar);
    if (device_lbl) {
        const char *name = g_app.device_name[0] ? g_app.device_name : "OSM";
        lv_label_set_text(device_lbl, name);
    }
    refresh_clock_tile();
    refresh_chats_badge();
}

void scr_home_tick(void)
{
    if (g_app.current_screen != SCR_HOME) return;
    refresh_clock_tile();
    refresh_chats_badge();
}

void scr_home_destroy(void)
{
    if (g_app.screens[SCR_HOME]) {
        ui_wipe_text_tree(g_app.screens[SCR_HOME]);
        lv_obj_delete(g_app.screens[SCR_HOME]);
        g_app.screens[SCR_HOME] = NULL;
    }
    status_bar = NULL;
    device_lbl = NULL;
    clock_tile_lbl = NULL;
    chats_badge = NULL;
    s_last_clock_set = -1;
    s_last_hour = -1;
    s_last_min = -1;
    s_last_unread = 0xFFFFFFFFu;
}
