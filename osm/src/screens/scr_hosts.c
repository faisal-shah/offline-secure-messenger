/**
 * Device & Hosts screen — tabbed device identity/diagnostics/storage,
 * security/display settings, and paired Companion App hosts (active host
 * selection, unpair). Also owns the compact top-layer "Pair new host?"
 * approval prompt.
 */
#include "scr_hosts.h"
#include "scr_entry_resume.h"
#include "scr_diag.h"
#include "scr_sd.h"
#include "scr_outbox.h"
#include "scr_passwords.h"
#include "scr_totp.h"
#include "scr_contacts.h"
#include "scr_key_exchange.h"
#include "scr_inbox.h"
#include "scr_conversation.h"
#include "scr_assign_key.h"
#include "scr_setup.h"
#include "scr_time.h"
#include "scr_home.h"
#include "ui_common.h"
#include "../app.h"
#include "../version.h"
#include "../security/lock.h"
#include "../security/secure_storage.h"
#include "../hal/hal_sd.h"
#include <stdio.h>
#include <string.h>

typedef enum {
    HOSTS_TAB_DEVICE = 0,
    HOSTS_TAB_SETTINGS,
    HOSTS_TAB_HOSTS,
    HOSTS_TAB_COUNT,
} hosts_tab_t;

#define HOSTS_TAB_BAR_H 52
#define HOSTS_PANEL_Y   (UI_STATUS_H + UI_HEADER_H + HOSTS_TAB_BAR_H)
#define HOSTS_PANEL_H   (DEVICE_VER_RES - HOSTS_PANEL_Y)

static lv_obj_t *status_bar;
static lv_obj_t *tab_btns[HOSTS_TAB_COUNT];
static lv_obj_t *tab_panels[HOSTS_TAB_COUNT];
static int active_tab = HOSTS_TAB_DEVICE;

static lv_obj_t *device_name_lbl;
static lv_obj_t *device_id_lbl;
static lv_obj_t *device_version_lbl;
static lv_obj_t *sd_btn;
static lv_obj_t *sd_btn_icon;
static lv_obj_t *sd_btn_status;
static lv_obj_t *outbox_btn_count;
static lv_obj_t *hosts_list;
static lv_obj_t *hint_lbl;
static lv_obj_t *auto_lock_lbl;
static lv_obj_t *lock_row;
static lv_obj_t *lock_section;
static lv_obj_t *reset_section;
static lv_obj_t *name_error_lbl;
static lv_obj_t *brightness_slider;
static lv_obj_t *brightness_value_lbl;
static lv_obj_t *device_capacity_rows[4];
static lv_obj_t *device_capacity_warning;
static lv_obj_t *change_pin_status_lbl;
static lv_obj_t *auto_lock_status_lbl;
static lv_obj_t *dim_timeout_btn;
static lv_obj_t *off_timeout_btn;
static lv_obj_t *timeout_status_lbl;
static lv_obj_t *utc_offset_btn;
static lv_obj_t *utc_offset_modal;
static lv_obj_t *utc_offset_sign_btn;
static lv_obj_t *utc_offset_input;
static lv_obj_t *utc_offset_preview_lbl;
static lv_obj_t *utc_offset_error_lbl;
static bool s_utc_offset_negative;
static bool s_utc_offset_dirty;
static bool s_utc_offset_programmatic;

static lv_obj_t *change_pin_modal;
static lv_obj_t *change_pin_current_ta;
static lv_obj_t *change_pin_new_ta;
static lv_obj_t *change_pin_confirm_ta;
static lv_obj_t *change_pin_error_lbl;

static lv_obj_t *name_modal;
static lv_obj_t *name_ta;

static lv_obj_t *remove_modal;
static lv_obj_t *remove_prompt;
static char remove_host_id[HOST_ID_LEN];

static lv_obj_t *erase_modal;
static lv_obj_t *erase_error_lbl;

static lv_obj_t *pair_modal;
static lv_obj_t *pair_name_lbl;
static lv_obj_t *pair_id_lbl;
static lv_obj_t *pair_hint_lbl;
static uint32_t pair_prompt_seq;
static uint32_t pair_press_seq;
static int pair_press_action;
static char pair_press_id[HOST_ID_LEN];

static screen_id_t back_screen = SCR_CONTACTS;
static scr_entry_resume_t back_resume;

static void refresh_other_screen(screen_id_t scr)
{
    app_refresh_screen(scr);
}

static void back_cb(lv_event_t *e)
{
    (void)e;
    screen_id_t target = back_screen;
    if (target == SCR_HOSTS || target >= SCR_COUNT) target = SCR_CONTACTS;
    if (scr_entry_resume_go(&back_resume, target)) return;
    app_navigate_to(target);
    refresh_other_screen(target);
}

/* ---- Tabs ---- */
static void hosts_select_tab(int tab)
{
    if (tab < 0 || tab >= HOSTS_TAB_COUNT) tab = HOSTS_TAB_DEVICE;
    active_tab = tab;
    for (int i = 0; i < HOSTS_TAB_COUNT; i++) {
        if (tab_panels[i]) {
            if (i == tab) lv_obj_clear_flag(tab_panels[i], LV_OBJ_FLAG_HIDDEN);
            else lv_obj_add_flag(tab_panels[i], LV_OBJ_FLAG_HIDDEN);
        }
        if (tab_btns[i]) {
            lv_obj_set_style_bg_color(tab_btns[i],
                lv_color_hex(i == tab ? UI_COL_PRIMARY : UI_COL_CARD), 0);
        }
    }
    if (tab_panels[tab])
        lv_obj_scroll_to_y(tab_panels[tab], 0, LV_ANIM_OFF);
}

static void hosts_tab_cb(lv_event_t *e)
{
    int tab = (int)(intptr_t)lv_event_get_user_data(e);
    hosts_select_tab(tab);
}

static lv_obj_t *hosts_panel_create(lv_obj_t *parent, const char *name)
{
    lv_obj_t *panel = lv_obj_create(parent);
    lv_obj_set_size(panel, DEVICE_HOR_RES, HOSTS_PANEL_H);
    lv_obj_set_pos(panel, 0, HOSTS_PANEL_Y);
    lv_obj_set_style_bg_color(panel, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(panel, 0, 0);
    lv_obj_set_style_radius(panel, 0, 0);
    lv_obj_set_style_pad_all(panel, 10, 0);
    lv_obj_set_style_pad_row(panel, 8, 0);
    lv_obj_set_layout(panel, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(panel, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scrollbar_mode(panel, LV_SCROLLBAR_MODE_AUTO);
    lv_obj_set_scroll_dir(panel, LV_DIR_VER);
    ui_set_name(panel, name);
    return panel;
}

/* ---- Device rename ---- */
static void open_name_modal_cb(lv_event_t *e)
{
    (void)e;
    if (name_error_lbl) lv_label_set_text(name_error_lbl, "");
    lv_textarea_set_text(name_ta, g_app.device_name);
    ui_modal_open(name_modal);
}

static void name_cancel_cb(lv_event_t *e)
{
    (void)e;
    ui_keyboard_hide();
    ui_modal_close(name_modal);
}

static void name_changed_cb(lv_event_t *e)
{
    lv_obj_t *err = (lv_obj_t *)lv_event_get_user_data(e);
    if (err) lv_label_set_text(err, "");
}

static void name_save_cb(lv_event_t *e)
{
    (void)e;
    const char *name = lv_textarea_get_text(name_ta);
    if (!name || !device_valid_name(name, sizeof(g_app.device_name) - 1)) {
        if (name_error_lbl)
            lv_label_set_text(name_error_lbl, "Use 1-31 chars, not only spaces");
        return;
    }
    ui_busy_show("Saving device name...");
    bool saved = app_set_device_name(name);
    ui_busy_hide();
    if (!saved) {
        if (name_error_lbl)
            lv_label_set_text(name_error_lbl, "Could not save device name");
        return;
    }
    if (name_error_lbl) lv_label_set_text(name_error_lbl, "");
    ui_keyboard_hide();
    ui_modal_close(name_modal);
    scr_hosts_refresh();
}

/* ---- Unpair host ---- */
static void remove_ask_cb(lv_event_t *e)
{
    uint32_t idx = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    if (idx >= g_app.host_count) return;
    snprintf(remove_host_id, sizeof(remove_host_id), "%s",
             g_app.hosts[idx].host_id);
    char text[MAX_NAME_LEN + 16];
    snprintf(text, sizeof(text), "Unpair %s?", g_app.hosts[idx].host_name);
    lv_label_set_text(remove_prompt, text);
    lv_obj_set_style_text_color(remove_prompt, lv_color_white(), 0);
    ui_modal_open(remove_modal);
}

static void remove_cancel_cb(lv_event_t *e)
{
    (void)e;
    ui_modal_close(remove_modal);
}

static void remove_confirm_cb(lv_event_t *e)
{
    (void)e;
    ui_busy_show("Unpairing host...");
    bool ok = app_unpair_host(remove_host_id);
    ui_busy_hide();
    if (!ok) {
        if (remove_prompt) {
            lv_label_set_text(remove_prompt,
                              "Could not unpair host - storage error");
            lv_obj_set_style_text_color(remove_prompt,
                                        lv_color_hex(UI_COL_RED), 0);
        }
        return;
    }
    ui_modal_close(remove_modal);
}

/* ---- Active host selection ---- */
static void host_select_cb(lv_event_t *e)
{
    uint32_t idx = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    if (idx >= g_app.host_count) return;
    bool ok = app_set_active_host(g_app.hosts[idx].host_id);
    if (!ok)
        app_log("Hosts", "Could not save active host selection");
    scr_hosts_refresh();
    if (!ok && hint_lbl) {
        lv_label_set_text(hint_lbl,
                          "Could not save active host - storage error");
        lv_obj_set_style_text_color(hint_lbl, lv_color_hex(UI_COL_RED), 0);
    }
    ui_status_bar_refresh_all();
}

/* ---- Pairing prompt (top layer) ---- */
static void ensure_pair_prompt(void);

void scr_hosts_show_pair_prompt(void)
{
    pair_prompt_seq++;
    pair_press_seq = 0;
    ensure_pair_prompt();
    if (!pair_modal || !app_pairing_has_prompt()) return;
    lv_label_set_text(pair_name_lbl, app_pairing_host_name());
    char idbuf[HOST_ID_LEN + 12];
    const char *hid = app_pairing_host_id();
    size_t hlen = strlen(hid);
    if (hlen > 16)
        snprintf(idbuf, sizeof(idbuf), "ID: %.8s...%s", hid, hid + hlen - 4);
    else
        snprintf(idbuf, sizeof(idbuf), "ID: %s", hid);
    lv_label_set_text(pair_id_lbl, idbuf);
    if (pair_hint_lbl) {
        lv_label_set_text(pair_hint_lbl, "Approve only if you started pairing.");
        lv_obj_set_style_text_color(pair_hint_lbl, lv_color_hex(UI_COL_MUTED), 0);
    }
    ui_modal_open(pair_modal);
}

void scr_hosts_hide_pair_prompt(void)
{
    pair_prompt_seq++;
    pair_press_seq = 0;
    if (pair_modal) ui_modal_close(pair_modal);
}

bool scr_hosts_pair_prompt_visible(void)
{
    return pair_modal && !lv_obj_has_flag(pair_modal, LV_OBJ_FLAG_HIDDEN);
}

static void pair_press_cb(lv_event_t *e)
{
    int action = (int)(intptr_t)lv_event_get_user_data(e);
    pair_press_seq = pair_prompt_seq;
    pair_press_action = action;
    snprintf(pair_press_id, sizeof(pair_press_id), "%s",
             app_pairing_host_id());
}

static bool pair_press_current(int action)
{
    return pair_prompt_seq != 0 && pair_press_seq == pair_prompt_seq &&
           pair_press_action == action &&
           strcmp(pair_press_id, app_pairing_host_id()) == 0;
}

static void pair_approve_cb(lv_event_t *e)
{
    (void)e;
    if (!pair_press_current(1)) return;
    pair_press_seq = 0;
    ui_busy_show("Pairing host...");
    bool ok = app_pairing_approve();
    ui_busy_hide();
    if (!ok && pair_hint_lbl) {
        lv_label_set_text(pair_hint_lbl, "Could not reach the app. Try again.");
        lv_obj_set_style_text_color(pair_hint_lbl, lv_color_hex(UI_COL_RED), 0);
    }
    if (ok && g_app.current_screen == SCR_HOSTS)
        hosts_select_tab(HOSTS_TAB_HOSTS);
    scr_hosts_refresh();
}

static void pair_deny_cb(lv_event_t *e)
{
    (void)e;
    if (!pair_press_current(2)) return;
    pair_press_seq = 0;
    app_pairing_deny();
    scr_hosts_refresh();
}

static void ensure_pair_prompt(void)
{
    if (pair_modal) return;
    lv_obj_t *top = lv_layer_top();
    if (!top) return;
    pair_modal = ui_modal_create(lv_layer_top());
    lv_obj_t *pcard = ui_modal_card(pair_modal, 300, 172, 140);
    lv_obj_t *ptitle = lv_label_create(pcard);
    lv_label_set_text(ptitle, "Pair new host?");
    lv_obj_set_style_text_color(ptitle, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(ptitle, &lv_font_montserrat_20, 0);
    lv_obj_set_pos(ptitle, 14, 12);

    pair_name_lbl = lv_label_create(pcard);
    lv_label_set_text(pair_name_lbl, "");
    lv_obj_set_style_text_color(pair_name_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(pair_name_lbl, &lv_font_montserrat_16, 0);
    lv_obj_set_width(pair_name_lbl, 272);
    lv_label_set_long_mode(pair_name_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_height(pair_name_lbl, 22);
    lv_obj_set_pos(pair_name_lbl, 14, 44);
    ui_set_name(pair_name_lbl, "pair_host_name");

    pair_id_lbl = lv_label_create(pcard);
    lv_label_set_text(pair_id_lbl, "");
    lv_obj_set_style_text_color(pair_id_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(pair_id_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(pair_id_lbl, 272);
    lv_label_set_long_mode(pair_id_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_height(pair_id_lbl, 16);
    lv_obj_set_pos(pair_id_lbl, 14, 68);
    ui_set_name(pair_id_lbl, "pair_host_id");

    lv_obj_t *warn = lv_label_create(pcard);
    lv_label_set_text(warn, "Approve only if you started pairing.");
    lv_obj_set_style_text_color(warn, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(warn, &lv_font_montserrat_12, 0);
    lv_obj_set_pos(warn, 14, 90);
    pair_hint_lbl = warn;

    lv_obj_t *pdeny = ui_icon_button_create(pcard, LV_SYMBOL_CLOSE, 64, 44,
                                            0x424242, pair_deny_cb, NULL,
                                            "pair_deny_btn");
    lv_obj_set_pos(pdeny, 14, 112);
    lv_obj_add_event_cb(pdeny, pair_press_cb, LV_EVENT_PRESSED,
                        (void *)(intptr_t)2);
    lv_obj_t *pok = ui_icon_button_create(pcard, LV_SYMBOL_OK, 64, 44,
                                          UI_COL_GREEN, pair_approve_cb, NULL,
                                          "pair_approve_btn");
    lv_obj_set_pos(pok, 222, 112);
    lv_obj_add_event_cb(pok, pair_press_cb, LV_EVENT_PRESSED,
                        (void *)(intptr_t)1);
    lv_obj_add_flag(pair_modal, LV_OBJ_FLAG_HIDDEN);
}


static void diag_open_cb(lv_event_t *e)
{
    (void)e;
    scr_diag_open(SCR_HOSTS);
}

static void sd_open_cb(lv_event_t *e)
{
    (void)e;
    scr_sd_open(SCR_HOSTS);
}

static void outbox_open_cb(lv_event_t *e)
{
    (void)e;
    scr_outbox_open(SCR_HOSTS);
}

static void password_manager_open_cb(lv_event_t *e)
{
    (void)e;
    ui_keyboard_hide();
    scr_passwords_open(SCR_HOSTS);
}

static void totp_open_cb(lv_event_t *e)
{
    (void)e;
    ui_keyboard_hide();
    scr_totp_open(SCR_HOSTS);
}

static void lock_now_cb(lv_event_t *e)
{
    (void)e;
    app_lock_device();
}

static void erase_cancel_cb(lv_event_t *e)
{
    (void)e;
    ui_modal_close(erase_modal);
}

static void erase_ask_cb(lv_event_t *e)
{
    (void)e;
    if (erase_error_lbl) lv_label_set_text(erase_error_lbl, "");
    ui_modal_open(erase_modal);
}

static void erase_confirm_cb(lv_event_t *e)
{
    (void)e;
    bool ok = app_factory_erase();
    if (!ok && erase_error_lbl)
        lv_label_set_text(erase_error_lbl,
            app_battery_is_low()
                ? "Battery too low - connect power before erasing."
                : "Could not erase device data.");
}

static void auto_lock_cycle_cb(lv_event_t *e)
{
    (void)e;
    if (!lock_has_pin()) return;
    int cur = lock_auto_lock_minutes();
    int next = 5;
    if (cur == 5) next = 15;
    else if (cur == 15) next = 0;
    else if (cur == 0) next = 1;
    else next = 5;
    bool ok = lock_set_auto_lock_minutes(next);
    if (!ok)
        app_log("Hosts", "Could not save auto-lock setting");
    if (auto_lock_status_lbl) {
        if (ok) {
            lv_label_set_text(auto_lock_status_lbl, "");
            lv_obj_add_flag(auto_lock_status_lbl, LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_label_set_text(auto_lock_status_lbl,
                              "Could not save auto-lock setting");
            lv_obj_set_style_text_color(auto_lock_status_lbl,
                                        lv_color_hex(UI_COL_RED), 0);
            lv_obj_clear_flag(auto_lock_status_lbl, LV_OBJ_FLAG_HIDDEN);
        }
    }
    scr_hosts_refresh();
}

static void brightness_changed_cb(lv_event_t *e)
{
    lv_obj_t *slider = lv_event_get_target(e);
    int percent = (int)lv_slider_get_value(slider);
    if (brightness_value_lbl)
        lv_label_set_text_fmt(brightness_value_lbl, "%d%%", percent);
    (void)app_screen_set_brightness(percent, false);
    app_note_activity();
}

static void brightness_released_cb(lv_event_t *e)
{
    lv_obj_t *slider = lv_event_get_target(e);
    int percent = (int)lv_slider_get_value(slider);
    if (!app_screen_set_brightness(percent, true)) {
        int restored = app_screen_brightness_setting();
        if (brightness_value_lbl)
            lv_label_set_text_fmt(brightness_value_lbl, "%d%%", restored);
        (void)app_screen_set_brightness(restored, false);
        if (slider) lv_slider_set_value(slider, restored, LV_ANIM_OFF);
        app_log("Display", "Could not save brightness setting");
    } else if (brightness_value_lbl) {
        lv_label_set_text_fmt(brightness_value_lbl, "%d%%", percent);
    }
    app_note_activity();
}

/* ---- Change PIN modal ---- */
static void clear_change_pin_fields(void)
{
    ui_wipe_text_tree(change_pin_current_ta);
    ui_wipe_text_tree(change_pin_new_ta);
    ui_wipe_text_tree(change_pin_confirm_ta);
    if (change_pin_current_ta) lv_textarea_set_text(change_pin_current_ta, "");
    if (change_pin_new_ta) lv_textarea_set_text(change_pin_new_ta, "");
    if (change_pin_confirm_ta)
        lv_textarea_set_text(change_pin_confirm_ta, "");
}

static void change_pin_changed_cb(lv_event_t *e)
{
    (void)e;
    if (change_pin_error_lbl) lv_label_set_text(change_pin_error_lbl, "");
}

static void change_pin_ask_cb(lv_event_t *e)
{
    (void)e;
    if (change_pin_status_lbl) {
        lv_label_set_text(change_pin_status_lbl, "");
        lv_obj_add_flag(change_pin_status_lbl, LV_OBJ_FLAG_HIDDEN);
    }
    if (change_pin_error_lbl) lv_label_set_text(change_pin_error_lbl, "");
    clear_change_pin_fields();
    ui_modal_open(change_pin_modal);
}

static void change_pin_cancel_cb(lv_event_t *e)
{
    (void)e;
    clear_change_pin_fields();
    if (change_pin_error_lbl) lv_label_set_text(change_pin_error_lbl, "");
    ui_keyboard_hide();
    ui_modal_close(change_pin_modal);
}

static void change_pin_save_cb(lv_event_t *e)
{
    (void)e;
    const char *cur = lv_textarea_get_text(change_pin_current_ta);
    const char *pin = lv_textarea_get_text(change_pin_new_ta);
    const char *confirm = lv_textarea_get_text(change_pin_confirm_ta);
    if (!lock_pin_valid_format(cur)) {
        lv_label_set_text(change_pin_error_lbl,
                          "Current PIN must be 6-12 digits");
        return;
    }
    if (!lock_pin_valid_format(pin)) {
        lv_label_set_text(change_pin_error_lbl,
                          "New PIN must be 6-12 digits");
        return;
    }
    if (strcmp(pin, confirm) != 0) {
        size_t plen = strlen(pin), clen = strlen(confirm);
        if (plen != clen) {
            lv_label_set_text_fmt(change_pin_error_lbl,
                                  "PINs do not match (%u vs %u digits)",
                                  (unsigned)plen, (unsigned)clen);
        } else {
            lv_label_set_text(change_pin_error_lbl, "PINs do not match");
        }
        return;
    }

    ui_keyboard_hide();
    ui_busy_show_progress("Changing PIN...");
    lock_set_progress_callback(ui_busy_progress, NULL);
    lock_result_t res = app_change_device_pin(cur, pin);
    lock_set_progress_callback(NULL, NULL);
    ui_busy_hide();

    if (res == LOCK_OK) {
        clear_change_pin_fields();
        lv_label_set_text(change_pin_error_lbl, "");
        ui_modal_close(change_pin_modal);
        if (change_pin_status_lbl) {
            lv_label_set_text(change_pin_status_lbl, "PIN updated");
            lv_obj_clear_flag(change_pin_status_lbl, LV_OBJ_FLAG_HIDDEN);
        }
        scr_hosts_refresh();
        return;
    }
    clear_change_pin_fields();
    if (res == LOCK_WRONG_PIN) {
        uint32_t wait = lock_cooldown_remaining_s();
        if (wait > 0)
            lv_label_set_text_fmt(change_pin_error_lbl,
                                  "Too many attempts. Wait %us",
                                  (unsigned)wait);
        else
            lv_label_set_text(change_pin_error_lbl, "Incorrect current PIN");
    } else if (res == LOCK_COOLDOWN) {
        lv_label_set_text_fmt(change_pin_error_lbl,
                              "Too many attempts. Wait %us",
                              (unsigned)lock_cooldown_remaining_s());
    } else if (res == LOCK_STORAGE_ERROR) {
        lv_label_set_text(change_pin_error_lbl,
                          "Storage error - try again");
    } else {
        lv_label_set_text(change_pin_error_lbl, "Could not change PIN");
    }
}

/* ---- Persisted dim/screen-off timeout settings ---- */
static const uint32_t DIM_TIMEOUT_PRESETS[] = {
    5000u, 10000u, 20000u, 30000u, 60000u, 120000u, 300000u
};
static const uint32_t OFF_TIMEOUT_PRESETS[] = {
    10000u, 20000u, 30000u, 60000u, 120000u, 300000u, 600000u
};

static void format_timeout_ms(uint32_t ms, char *out, size_t out_len)
{
    if (ms < 1000u || (ms % 1000u) != 0u) {
        snprintf(out, out_len, "%u ms", (unsigned)ms);
        return;
    }
    uint32_t sec = ms / 1000u;
    if (sec < 60u)
        snprintf(out, out_len, "%u s", (unsigned)sec);
    else if ((sec % 60u) == 0u)
        snprintf(out, out_len, "%u min", (unsigned)(sec / 60u));
    else
        snprintf(out, out_len, "%u s", (unsigned)sec);
}

static uint32_t next_timeout_preset(const uint32_t *values, size_t n,
                                    uint32_t cur, uint32_t floor, bool *ok)
{
    *ok = false;
    for (size_t i = 0; i < n; i++) {
        if (values[i] > cur && values[i] > floor) {
            *ok = true;
            return values[i];
        }
    }
    for (size_t i = 0; i < n; i++) {
        if (values[i] > floor) {
            *ok = true;
            return values[i];
        }
    }
    return cur;
}

static void timeout_save(uint32_t dim_ms, uint32_t off_ms)
{
    if (timeout_status_lbl) {
        lv_label_set_text(timeout_status_lbl, "");
        lv_obj_add_flag(timeout_status_lbl, LV_OBJ_FLAG_HIDDEN);
    }
    if (!app_screen_set_timeout_settings(dim_ms, off_ms)) {
        if (timeout_status_lbl) {
            lv_label_set_text(timeout_status_lbl, "Could not save timeout");
            lv_obj_clear_flag(timeout_status_lbl, LV_OBJ_FLAG_HIDDEN);
        }
    }
    scr_hosts_refresh();
}

static void dim_timeout_cycle_cb(lv_event_t *e)
{
    (void)e;
    uint32_t dim = 0, off = 0;
    app_screen_get_timeouts(&dim, &off);
    bool ok = false;
    uint32_t next_dim = next_timeout_preset(
        DIM_TIMEOUT_PRESETS,
        sizeof(DIM_TIMEOUT_PRESETS) / sizeof(DIM_TIMEOUT_PRESETS[0]),
        dim, 0, &ok);
    if (!ok) {
        timeout_save(dim, off);
        return;
    }
    uint32_t next_off = off;
    if (next_off <= next_dim) {
        next_off = next_timeout_preset(
            OFF_TIMEOUT_PRESETS,
            sizeof(OFF_TIMEOUT_PRESETS) / sizeof(OFF_TIMEOUT_PRESETS[0]),
            0, next_dim, &ok);
        if (!ok) {
            timeout_save(dim, off);
            return;
        }
    }
    timeout_save(next_dim, next_off);
}

static void off_timeout_cycle_cb(lv_event_t *e)
{
    (void)e;
    uint32_t dim = 0, off = 0;
    app_screen_get_timeouts(&dim, &off);
    bool ok = false;
    uint32_t next_off = next_timeout_preset(
        OFF_TIMEOUT_PRESETS,
        sizeof(OFF_TIMEOUT_PRESETS) / sizeof(OFF_TIMEOUT_PRESETS[0]),
        off, dim, &ok);
    if (!ok) {
        timeout_save(dim, off);
        return;
    }
    timeout_save(dim, next_off);
}

/* ---- UTC offset setting ---- */
static void format_utc_offset_minutes(int minutes, char *out, size_t out_len)
{
    char sign = '+';
    int total = minutes;
    if (total < 0) {
        sign = '-';
        total = -total;
    }
    snprintf(out, out_len, "UTC%c%02d:%02d", sign, total / 60, total % 60);
}

static bool parse_utc_offset_text(const char *text, int *total_minutes)
{
    if (!text || !total_minutes) return false;
    const char *colon = strchr(text, ':');
    if (!colon) return false;
    size_t hlen = (size_t)(colon - text);
    size_t mlen = strlen(colon + 1);
    if (hlen < 1 || hlen > 2 || mlen != 2) return false;
    int hours = 0, mins = 0;
    for (size_t i = 0; i < hlen; i++) {
        if (text[i] < '0' || text[i] > '9') return false;
        hours = hours * 10 + (text[i] - '0');
    }
    for (size_t i = 0; i < mlen; i++) {
        char c = colon[1 + i];
        if (c < '0' || c > '9') return false;
        mins = mins * 10 + (c - '0');
    }
    if (hours > 14 || mins > 59) return false;
    int total = hours * 60 + mins;
    if (total > 840) return false;
    *total_minutes = total;
    return true;
}

static void utc_offset_clear_error(void)
{
    if (utc_offset_error_lbl) lv_label_set_text(utc_offset_error_lbl, "");
}

static void utc_offset_update_preview(void)
{
    if (!utc_offset_preview_lbl || !utc_offset_input) return;
    int total = 0;
    if (!parse_utc_offset_text(lv_textarea_get_text(utc_offset_input),
                               &total)) {
        lv_label_set_text(utc_offset_preview_lbl, "Enter HH:MM");
        lv_obj_set_style_text_color(utc_offset_preview_lbl,
                                    lv_color_hex(UI_COL_MUTED), 0);
        return;
    }
    int minutes = s_utc_offset_negative ? -total : total;
    char buf[16];
    format_utc_offset_minutes(minutes, buf, sizeof(buf));
    lv_label_set_text(utc_offset_preview_lbl, buf);
    lv_obj_set_style_text_color(utc_offset_preview_lbl,
                                lv_color_hex(UI_COL_PRIMARY), 0);
}

static void utc_offset_cursor_end_cb(lv_event_t *e)
{
    lv_obj_t *ta = lv_event_get_target(e);
    lv_textarea_set_cursor_pos(ta, LV_TEXTAREA_CURSOR_LAST);
}

static void utc_offset_fill_from_clock(void)
{
    int current = app_utc_offset_minutes();
    s_utc_offset_negative = current < 0;
    int total = current < 0 ? -current : current;
    if (utc_offset_sign_btn)
        ui_button_set_text(utc_offset_sign_btn,
                           s_utc_offset_negative ? "UTC-" : "UTC+");
    if (utc_offset_input) {
        char buf[16];
        snprintf(buf, sizeof(buf), "%02d:%02d", total / 60, total % 60);
        s_utc_offset_programmatic = true;
        lv_textarea_set_text(utc_offset_input, buf);
        s_utc_offset_programmatic = false;
    }
    utc_offset_clear_error();
    utc_offset_update_preview();
}

static void utc_offset_changed_cb(lv_event_t *e)
{
    (void)e;
    if (!s_utc_offset_programmatic) s_utc_offset_dirty = true;
    utc_offset_clear_error();
    utc_offset_update_preview();
}

static void utc_offset_sign_cb(lv_event_t *e)
{
    (void)e;
    s_utc_offset_dirty = true;
    s_utc_offset_negative = !s_utc_offset_negative;
    if (utc_offset_sign_btn)
        ui_button_set_text(utc_offset_sign_btn,
                           s_utc_offset_negative ? "UTC-" : "UTC+");
    utc_offset_clear_error();
    utc_offset_update_preview();
}

static void utc_offset_open_cb(lv_event_t *e)
{
    (void)e;
    if (!utc_offset_modal) return;
    s_utc_offset_dirty = false;
    utc_offset_fill_from_clock();
    ui_modal_open(utc_offset_modal);
}

static void utc_offset_cancel_cb(lv_event_t *e)
{
    (void)e;
    s_utc_offset_dirty = false;
    ui_keyboard_hide();
    utc_offset_clear_error();
    if (utc_offset_modal) ui_modal_close(utc_offset_modal);
}

static void utc_offset_save_cb(lv_event_t *e)
{
    (void)e;
    int total = 0;
    const char *text = utc_offset_input ?
        lv_textarea_get_text(utc_offset_input) : "";
    if (!parse_utc_offset_text(text, &total)) {
        if (utc_offset_error_lbl)
            lv_label_set_text(utc_offset_error_lbl, "Invalid UTC offset");
        return;
    }
    int minutes = s_utc_offset_negative ? -total : total;
    if (!app_set_utc_offset_minutes(minutes)) {
        if (utc_offset_error_lbl)
            lv_label_set_text(utc_offset_error_lbl,
                              "Could not save UTC offset");
        return;
    }
    s_utc_offset_dirty = false;
    ui_keyboard_hide();
    utc_offset_clear_error();
    if (utc_offset_modal) ui_modal_close(utc_offset_modal);
    scr_hosts_refresh();
}

static void fmt_capacity(uint64_t bytes, char *out, size_t out_len)
{
    if (bytes >= 1024ULL * 1024ULL * 1024ULL)
        snprintf(out, out_len, "%.1f GB", (double)bytes / (1024.0 * 1024.0 * 1024.0));
    else if (bytes >= 1024ULL * 1024ULL)
        snprintf(out, out_len, "%.0f MB", (double)bytes / (1024.0 * 1024.0));
    else if (bytes >= 1024ULL)
        snprintf(out, out_len, "%.0f KB", (double)bytes / 1024.0);
    else
        snprintf(out, out_len, "%llu B", (unsigned long long)bytes);
}

static void update_hosts_hint(void)
{
    if (!hint_lbl) return;
    app_capacity_t hcap;
    app_capacity_get(APP_CAP_PAIRED_HOSTS, &hcap);
    uint32_t left = hcap.total > hcap.used ? hcap.total - hcap.used : 0;
    if (app_capacity_is_full(&hcap)) {
        lv_label_set_text_fmt(hint_lbl,
            "Paired hosts full (%u/%u) - unpair unused hosts first.",
            (unsigned)hcap.used, (unsigned)hcap.total);
        lv_obj_set_style_text_color(hint_lbl, lv_color_hex(UI_COL_RED), 0);
    } else if (app_capacity_near_full(&hcap)) {
        lv_label_set_text_fmt(hint_lbl,
            "Paired hosts %u/%u (%u left) - unpair unused hosts.",
            (unsigned)hcap.used, (unsigned)hcap.total, (unsigned)left);
        lv_obj_set_style_text_color(hint_lbl, lv_color_hex(UI_COL_AMBER), 0);
    } else {
        lv_label_set_text_fmt(hint_lbl,
            "Paired hosts %u/%u. Tap a host to make it active for sending.",
            (unsigned)hcap.used, (unsigned)hcap.total);
        lv_obj_set_style_text_color(hint_lbl, lv_color_hex(UI_COL_MUTED), 0);
    }
}

void scr_hosts_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_HOSTS] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_hosts");

    status_bar = ui_status_bar_create(scr);
    lv_obj_t *header = ui_header_create(scr, "Device & Hosts");
    ui_back_button_create(header, back_cb);

    /* Three equal tabs: Device | Settings | Hosts */
    lv_obj_t *tab_bar = lv_obj_create(scr);
    lv_obj_set_size(tab_bar, DEVICE_HOR_RES, HOSTS_TAB_BAR_H);
    lv_obj_set_pos(tab_bar, 0, UI_STATUS_H + UI_HEADER_H);
    lv_obj_set_style_bg_color(tab_bar, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(tab_bar, 0, 0);
    lv_obj_set_style_radius(tab_bar, 0, 0);
    lv_obj_set_style_pad_all(tab_bar, 0, 0);
    lv_obj_set_layout(tab_bar, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(tab_bar, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(tab_bar, LV_FLEX_ALIGN_CENTER,
                          LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_column(tab_bar, 6, 0);
    lv_obj_remove_flag(tab_bar, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(tab_bar, "hosts_tab_bar");

    static const char *tab_labels[HOSTS_TAB_COUNT] = {
        "Device", "Settings", "Hosts"
    };
    static const char *tab_names[HOSTS_TAB_COUNT] = {
        "hosts_tab_device", "hosts_tab_settings", "hosts_tab_hosts"
    };
    for (int i = 0; i < HOSTS_TAB_COUNT; i++) {
        lv_obj_t *btn = ui_button_create(tab_bar, tab_labels[i], 96, 44,
                                         UI_COL_CARD, hosts_tab_cb,
                                         (void *)(intptr_t)i);
        ui_set_name(btn, tab_names[i]);
        tab_btns[i] = btn;
    }

    /* Device tab: identity, diagnostics, storage */
    lv_obj_t *device_panel = hosts_panel_create(scr, "device_panel");
    tab_panels[HOSTS_TAB_DEVICE] = device_panel;

    lv_obj_t *card = lv_obj_create(device_panel);
    lv_obj_set_size(card, 300, 122);
    lv_obj_set_style_bg_color(card, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_radius(card, 10, 0);
    lv_obj_set_style_border_width(card, 0, 0);
    lv_obj_set_style_pad_all(card, 0, 0);
    lv_obj_remove_flag(card, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(card, "device_card");

    lv_obj_t *cap = lv_label_create(card);
    lv_label_set_text(cap, "THIS DEVICE");
    lv_obj_set_style_text_color(cap, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(cap, &lv_font_montserrat_10, 0);
    lv_obj_set_pos(cap, 12, 8);

    lv_obj_t *name_btn = lv_button_create(card);
    lv_obj_set_size(name_btn, 280, 40);
    lv_obj_set_pos(name_btn, 8, 22);
    lv_obj_set_style_bg_color(name_btn, lv_color_hex(UI_COL_CARD), 0);
    lv_obj_set_style_bg_opa(name_btn, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(name_btn, 8, 0);
    lv_obj_set_style_shadow_width(name_btn, 0, 0);
    lv_obj_set_style_pad_all(name_btn, 0, 0);
    lv_obj_add_event_cb(name_btn, open_name_modal_cb, LV_EVENT_CLICKED, NULL);
    ui_set_name(name_btn, "device_name_btn");

    device_name_lbl = lv_label_create(name_btn);
    lv_label_set_text(device_name_lbl, g_app.device_name);
    lv_obj_set_style_text_color(device_name_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(device_name_lbl, &lv_font_montserrat_16, 0);
    lv_obj_set_width(device_name_lbl, 222);
    lv_label_set_long_mode(device_name_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_height(device_name_lbl, 22);
    lv_obj_align(device_name_lbl, LV_ALIGN_LEFT_MID, 10, 0);
    ui_set_name(device_name_lbl, "device_name_value");

    lv_obj_t *edit_ico = lv_label_create(name_btn);
    lv_label_set_text(edit_ico, LV_SYMBOL_EDIT);
    lv_obj_set_style_text_color(edit_ico, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(edit_ico, &lv_font_montserrat_16, 0);
    lv_obj_align(edit_ico, LV_ALIGN_RIGHT_MID, -10, 0);

    device_id_lbl = lv_label_create(card);
    lv_label_set_text(device_id_lbl, "");
    lv_obj_set_style_text_color(device_id_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(device_id_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_pos(device_id_lbl, 12, 70);
    ui_set_name(device_id_lbl, "device_id_value");

    device_version_lbl = lv_label_create(card);
    lv_label_set_text(device_version_lbl, "");
    lv_obj_set_style_text_color(device_version_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(device_version_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(device_version_lbl, 280);
    lv_label_set_long_mode(device_version_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_height(device_version_lbl, 16);
    lv_obj_set_pos(device_version_lbl, 12, 92);
    ui_set_name(device_version_lbl, "device_version_value");

    /* Password manager entry (encrypted vault tier) */
    lv_obj_t *pm_btn = ui_button_create(device_panel,
                                         LV_SYMBOL_EYE_OPEN " Password Manager",
                                         300, 44, UI_COL_CARD,
                                         password_manager_open_cb, NULL);
    ui_button_set_font(pm_btn, &lv_font_montserrat_16);
    lv_obj_set_style_pad_left(pm_btn, 12, 0);
    lv_obj_t *pmlbl = lv_obj_get_child(pm_btn, 0);
    lv_obj_align(pmlbl, LV_ALIGN_LEFT_MID, 0, 0);
    lv_obj_t *pmchev = lv_label_create(pm_btn);
    lv_label_set_text(pmchev, LV_SYMBOL_RIGHT);
    lv_obj_set_style_text_color(pmchev, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(pmchev, &lv_font_montserrat_16, 0);
    lv_obj_align(pmchev, LV_ALIGN_RIGHT_MID, -10, 0);
    ui_set_name(pm_btn, "password_manager_btn");

    /* Diagnostics entry */
    lv_obj_t *diag_btn = ui_button_create(device_panel,
                                          LV_SYMBOL_LIST " Diagnostics",
                                          300, 44, UI_COL_CARD, diag_open_cb,
                                          NULL);
    ui_button_set_font(diag_btn, &lv_font_montserrat_16);
    lv_obj_set_style_pad_left(diag_btn, 12, 0);
    lv_obj_t *dlbl = lv_obj_get_child(diag_btn, 0);
    lv_obj_align(dlbl, LV_ALIGN_LEFT_MID, 0, 0);
    lv_obj_t *dchev = lv_label_create(diag_btn);
    lv_label_set_text(dchev, LV_SYMBOL_RIGHT);
    lv_obj_set_style_text_color(dchev, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(dchev, &lv_font_montserrat_16, 0);
    lv_obj_align(dchev, LV_ALIGN_RIGHT_MID, -10, 0);
    ui_set_name(diag_btn, "diag_btn");

    /* Outbox entry with live queued-envelope count */
    lv_obj_t *outbox_btn = lv_button_create(device_panel);
    lv_obj_set_size(outbox_btn, 300, 44);
    lv_obj_set_style_bg_color(outbox_btn, lv_color_hex(UI_COL_CARD), 0);
    lv_obj_set_style_bg_opa(outbox_btn, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(outbox_btn, 8, 0);
    lv_obj_set_style_border_width(outbox_btn, 0, 0);
    lv_obj_set_style_shadow_width(outbox_btn, 0, 0);
    lv_obj_set_style_pad_all(outbox_btn, 0, 0);
    lv_obj_add_event_cb(outbox_btn, outbox_open_cb, LV_EVENT_CLICKED, NULL);
    ui_set_name(outbox_btn, "outbox_btn");

    lv_obj_t *outbox_icon = lv_label_create(outbox_btn);
    lv_label_set_text(outbox_icon, LV_SYMBOL_UPLOAD);
    lv_obj_set_style_text_color(outbox_icon,
                                lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(outbox_icon, &lv_font_montserrat_16, 0);
    lv_obj_align(outbox_icon, LV_ALIGN_LEFT_MID, 12, 0);

    lv_obj_t *outbox_title = lv_label_create(outbox_btn);
    lv_label_set_text(outbox_title, "Outbox");
    lv_obj_set_style_text_color(outbox_title, lv_color_white(), 0);
    lv_obj_set_style_text_font(outbox_title, &lv_font_montserrat_16, 0);
    lv_obj_align(outbox_title, LV_ALIGN_LEFT_MID, 42, 0);
    ui_set_name(outbox_title, "outbox_btn_title");

    outbox_btn_count = lv_label_create(outbox_btn);
    lv_label_set_text(outbox_btn_count, "");
    lv_obj_set_style_text_color(outbox_btn_count,
                                lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(outbox_btn_count,
                               &lv_font_montserrat_12, 0);
    lv_obj_set_width(outbox_btn_count, 150);
    lv_obj_set_style_text_align(outbox_btn_count, LV_TEXT_ALIGN_RIGHT, 0);
    lv_obj_align(outbox_btn_count, LV_ALIGN_RIGHT_MID, -30, 0);
    ui_set_name(outbox_btn_count, "outbox_btn_count");

    lv_obj_t *ochev = lv_label_create(outbox_btn);
    lv_label_set_text(ochev, LV_SYMBOL_RIGHT);
    lv_obj_set_style_text_color(ochev, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(ochev, &lv_font_montserrat_16, 0);
    lv_obj_align(ochev, LV_ALIGN_RIGHT_MID, -10, 0);

    /* microSD storage entry with live mount/usage summary */
    sd_btn = lv_button_create(device_panel);
    lv_obj_set_size(sd_btn, 300, 54);
    lv_obj_set_style_bg_color(sd_btn, lv_color_hex(UI_COL_CARD), 0);
    lv_obj_set_style_bg_opa(sd_btn, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(sd_btn, 8, 0);
    lv_obj_set_style_border_width(sd_btn, 0, 0);
    lv_obj_set_style_shadow_width(sd_btn, 0, 0);
    lv_obj_set_style_pad_all(sd_btn, 0, 0);
    lv_obj_add_event_cb(sd_btn, sd_open_cb, LV_EVENT_CLICKED, NULL);
    ui_set_name(sd_btn, "sd_btn");

    sd_btn_icon = lv_label_create(sd_btn);
    lv_label_set_text(sd_btn_icon, LV_SYMBOL_SD_CARD);
    lv_obj_set_style_text_font(sd_btn_icon, &lv_font_montserrat_20, 0);
    lv_obj_align(sd_btn_icon, LV_ALIGN_LEFT_MID, 12, 0);

    lv_obj_t *sd_title = lv_label_create(sd_btn);
    lv_label_set_text(sd_title, "microSD Card");
    lv_obj_set_style_text_color(sd_title, lv_color_white(), 0);
    lv_obj_set_style_text_font(sd_title, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(sd_title, 42, 7);
    ui_set_name(sd_title, "sd_btn_title");

    sd_btn_status = lv_label_create(sd_btn);
    lv_label_set_text(sd_btn_status, "");
    lv_obj_set_style_text_color(sd_btn_status, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(sd_btn_status, &lv_font_montserrat_12, 0);
    lv_obj_set_width(sd_btn_status, 218);
    lv_label_set_long_mode(sd_btn_status, LV_LABEL_LONG_DOT);
    lv_obj_set_height(sd_btn_status, 16);
    lv_obj_set_pos(sd_btn_status, 42, 30);
    ui_set_name(sd_btn_status, "sd_btn_status");

    lv_obj_t *schev = lv_label_create(sd_btn);
    lv_label_set_text(schev, LV_SYMBOL_RIGHT);
    lv_obj_set_style_text_color(schev, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(schev, &lv_font_montserrat_16, 0);
    lv_obj_align(schev, LV_ALIGN_RIGHT_MID, -10, 0);

    /* Authenticator (TOTP entries, encrypted vault tier) */
    lv_obj_t *totp_btn = ui_button_create(device_panel,
                                           LV_SYMBOL_SHUFFLE " Authenticator",
                                           300, 44, UI_COL_CARD,
                                           totp_open_cb, NULL);
    ui_button_set_font(totp_btn, &lv_font_montserrat_16);
    lv_obj_set_style_pad_left(totp_btn, 12, 0);
    lv_obj_t *totplbl = lv_obj_get_child(totp_btn, 0);
    lv_obj_align(totplbl, LV_ALIGN_LEFT_MID, 0, 0);
    lv_obj_t *totpchev = lv_label_create(totp_btn);
    lv_label_set_text(totpchev, LV_SYMBOL_RIGHT);
    lv_obj_set_style_text_color(totpchev, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(totpchev, &lv_font_montserrat_16, 0);
    lv_obj_align(totpchev, LV_ALIGN_RIGHT_MID, -10, 0);
    ui_set_name(totp_btn, "totp_btn");

    /* Capacity summary (device + diagnostics mirror the same counts). */
    lv_obj_t *cap_card = lv_obj_create(device_panel);
    lv_obj_set_size(cap_card, 300, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_color(cap_card, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_radius(cap_card, 10, 0);
    lv_obj_set_style_border_width(cap_card, 0, 0);
    lv_obj_set_style_pad_all(cap_card, 10, 0);
    lv_obj_set_style_pad_row(cap_card, 4, 0);
    lv_obj_set_layout(cap_card, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(cap_card, LV_FLEX_FLOW_COLUMN);
    lv_obj_remove_flag(cap_card, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(cap_card, "device_capacity_card");

    lv_obj_t *cap_title = lv_label_create(cap_card);
    lv_label_set_text(cap_title, "CAPACITY");
    lv_obj_set_style_text_color(cap_title, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(cap_title, &lv_font_montserrat_10, 0);
    ui_set_name(cap_title, "device_capacity_title");

    for (int i = 0; i < 4; i++) {
        device_capacity_rows[i] = lv_label_create(cap_card);
        lv_label_set_text(device_capacity_rows[i], "");
        lv_obj_set_style_text_color(device_capacity_rows[i],
                                    lv_color_hex(0xFFFFFF), 0);
        lv_obj_set_style_text_font(device_capacity_rows[i],
                                   &lv_font_montserrat_12, 0);
        lv_obj_set_width(device_capacity_rows[i], 280);
        lv_obj_set_height(device_capacity_rows[i], 16);
        lv_label_set_long_mode(device_capacity_rows[i], LV_LABEL_LONG_DOT);
        ui_set_name_fmt(device_capacity_rows[i], "device_capacity_row:%d", i);
    }

    device_capacity_warning = lv_label_create(cap_card);
    lv_label_set_text(device_capacity_warning, "");
    lv_obj_set_style_text_color(device_capacity_warning,
                                lv_color_hex(UI_COL_AMBER), 0);
    lv_obj_set_style_text_font(device_capacity_warning,
                               &lv_font_montserrat_12, 0);
    lv_obj_set_width(device_capacity_warning, 280);
    lv_label_set_long_mode(device_capacity_warning, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_line_space(device_capacity_warning, 3, 0);
    lv_obj_add_flag(device_capacity_warning, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(device_capacity_warning, "device_capacity_warning");

    /* Settings tab: security + display */
    lv_obj_t *settings_panel = hosts_panel_create(scr, "settings_panel");
    tab_panels[HOSTS_TAB_SETTINGS] = settings_panel;

    lv_obj_t *sec_cap = lv_label_create(settings_panel);
    lv_label_set_text(sec_cap, "SECURITY");
    lv_obj_set_style_text_color(sec_cap, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(sec_cap, &lv_font_montserrat_10, 0);
    ui_set_name(sec_cap, "security_caption");

    lock_section = lv_obj_create(settings_panel);
    lv_obj_set_size(lock_section, 300, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_opa(lock_section, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(lock_section, 0, 0);
    lv_obj_set_style_pad_all(lock_section, 0, 0);
    lv_obj_set_style_pad_row(lock_section, 4, 0);
    lv_obj_set_layout(lock_section, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(lock_section, LV_FLEX_FLOW_COLUMN);
    lv_obj_remove_flag(lock_section, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(lock_section, "lock_section");

    lock_row = lv_obj_create(lock_section);
    lv_obj_set_size(lock_row, 300, 44);
    lv_obj_set_style_bg_opa(lock_row, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(lock_row, 0, 0);
    lv_obj_set_style_pad_all(lock_row, 0, 0);
    lv_obj_remove_flag(lock_row, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(lock_row, 0, 0);
    lv_obj_t *auto_btn = ui_button_create(lock_row, LV_SYMBOL_SETTINGS " Auto-lock: 5 min",
                                          164, 44, UI_COL_CARD,
                                          auto_lock_cycle_cb, NULL);
    ui_button_set_font(auto_btn, &lv_font_montserrat_14);
    lv_obj_set_width(auto_btn, 164);
    lv_obj_set_pos(auto_btn, 136, 0);
    auto_lock_lbl = lv_obj_get_child(auto_btn, 0);
    lv_obj_set_width(auto_lock_lbl, 148);
    lv_label_set_long_mode(auto_lock_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_height(auto_lock_lbl, 20);
    ui_set_name(auto_btn, "auto_lock_btn");

    lv_obj_t *lock_now = ui_button_create(lock_row, "Lock now", 128, 44,
                                          UI_COL_RED, lock_now_cb, NULL);
    ui_button_set_font(lock_now, &lv_font_montserrat_14);
    lv_obj_set_pos(lock_now, 0, 0);
    ui_set_name(lock_now, "lock_now_btn");

    lv_obj_t *change_pin_btn = ui_button_create(lock_section,
                                                LV_SYMBOL_SETTINGS " Change PIN",
                                                300, 44, UI_COL_CARD,
                                                change_pin_ask_cb, NULL);
    ui_button_set_font(change_pin_btn, &lv_font_montserrat_14);
    ui_set_name(change_pin_btn, "change_pin_btn");

    change_pin_status_lbl = lv_label_create(lock_section);
    lv_label_set_text(change_pin_status_lbl, "");
    lv_obj_set_style_text_color(change_pin_status_lbl,
                                lv_color_hex(UI_COL_GREEN_TXT), 0);
    lv_obj_set_style_text_font(change_pin_status_lbl,
                               &lv_font_montserrat_12, 0);
    lv_obj_set_width(change_pin_status_lbl, 300);
    lv_obj_set_height(change_pin_status_lbl, 16);
    lv_label_set_long_mode(change_pin_status_lbl, LV_LABEL_LONG_DOT);
    lv_obj_add_flag(change_pin_status_lbl, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(change_pin_status_lbl, "change_pin_status");

    auto_lock_status_lbl = lv_label_create(lock_section);
    lv_label_set_text(auto_lock_status_lbl, "");
    lv_obj_set_style_text_color(auto_lock_status_lbl,
                                lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(auto_lock_status_lbl,
                               &lv_font_montserrat_12, 0);
    lv_obj_set_width(auto_lock_status_lbl, 300);
    lv_obj_set_height(auto_lock_status_lbl, 16);
    lv_label_set_long_mode(auto_lock_status_lbl, LV_LABEL_LONG_DOT);
    lv_obj_add_flag(auto_lock_status_lbl, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(auto_lock_status_lbl, "auto_lock_status");

    lv_obj_t *display_cap = lv_label_create(settings_panel);
    lv_label_set_text(display_cap, "DISPLAY");
    lv_obj_set_style_text_color(display_cap, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(display_cap, &lv_font_montserrat_10, 0);
    ui_set_name(display_cap, "display_caption");

    lv_obj_t *display_card = lv_obj_create(settings_panel);
    lv_obj_set_size(display_card, 300, 54);
    lv_obj_set_style_bg_color(display_card, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_radius(display_card, 10, 0);
    lv_obj_set_style_border_width(display_card, 0, 0);
    lv_obj_set_style_pad_all(display_card, 0, 0);
    lv_obj_remove_flag(display_card, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(display_card, "display_card");

    lv_obj_t *blbl = lv_label_create(display_card);
    lv_label_set_text(blbl, "Brightness");
    lv_obj_set_style_text_color(blbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(blbl, &lv_font_montserrat_14, 0);
    lv_obj_set_pos(blbl, 12, 6);

    brightness_value_lbl = lv_label_create(display_card);
    lv_label_set_text(brightness_value_lbl, "");
    lv_obj_set_style_text_color(brightness_value_lbl,
                                lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(brightness_value_lbl,
                               &lv_font_montserrat_14, 0);
    lv_obj_set_width(brightness_value_lbl, 64);
    lv_obj_set_style_text_align(brightness_value_lbl, LV_TEXT_ALIGN_RIGHT, 0);
    lv_obj_set_pos(brightness_value_lbl, 224, 6);
    ui_set_name(brightness_value_lbl, "brightness_value");

    brightness_slider = lv_slider_create(display_card);
    lv_obj_set_size(brightness_slider, 276, 18);
    lv_obj_set_pos(brightness_slider, 12, 25);
    lv_slider_set_range(brightness_slider,
                        HAL_POWER_BRIGHTNESS_MIN, HAL_POWER_BRIGHTNESS_MAX);
    lv_slider_set_value(brightness_slider,
                        app_screen_brightness_setting(), LV_ANIM_OFF);
    lv_obj_set_style_bg_color(brightness_slider,
                              lv_color_hex(UI_COL_CARD), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(brightness_slider, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_radius(brightness_slider, LV_RADIUS_CIRCLE, LV_PART_MAIN);
    lv_obj_set_style_bg_color(brightness_slider,
                              lv_color_hex(UI_COL_PRIMARY), LV_PART_INDICATOR);
    lv_obj_set_style_bg_opa(brightness_slider, LV_OPA_COVER, LV_PART_INDICATOR);
    lv_obj_set_style_radius(brightness_slider, LV_RADIUS_CIRCLE,
                            LV_PART_INDICATOR);
    lv_obj_set_style_bg_color(brightness_slider, lv_color_white(),
                              LV_PART_KNOB);
    lv_obj_set_style_bg_opa(brightness_slider, LV_OPA_COVER, LV_PART_KNOB);
    lv_obj_set_style_radius(brightness_slider, LV_RADIUS_CIRCLE,
                            LV_PART_KNOB);
    lv_obj_set_ext_click_area(brightness_slider, 10);
    lv_obj_add_event_cb(brightness_slider, brightness_changed_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(brightness_slider, brightness_released_cb,
                        LV_EVENT_RELEASED, NULL);
    ui_set_name(brightness_slider, "brightness_slider");

    lv_obj_t *timeout_cap = lv_label_create(settings_panel);
    lv_label_set_text(timeout_cap, "SCREEN TIMEOUT");
    lv_obj_set_style_text_color(timeout_cap, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(timeout_cap, &lv_font_montserrat_10, 0);
    ui_set_name(timeout_cap, "timeout_caption");

    lv_obj_t *timeout_row = lv_obj_create(settings_panel);
    lv_obj_set_size(timeout_row, 300, 44);
    lv_obj_set_style_bg_opa(timeout_row, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(timeout_row, 0, 0);
    lv_obj_set_style_pad_all(timeout_row, 0, 0);
    lv_obj_set_style_pad_column(timeout_row, 8, 0);
    lv_obj_set_layout(timeout_row, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(timeout_row, LV_FLEX_FLOW_ROW);
    lv_obj_remove_flag(timeout_row, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(timeout_row, "timeout_row");

    dim_timeout_btn = ui_button_create(timeout_row, "", 146, 44,
                                       UI_COL_CARD, dim_timeout_cycle_cb,
                                       NULL);
    ui_button_set_font(dim_timeout_btn, &lv_font_montserrat_12);
    ui_set_name(dim_timeout_btn, "dim_timeout_btn");

    off_timeout_btn = ui_button_create(timeout_row, "", 146, 44,
                                       UI_COL_CARD, off_timeout_cycle_cb,
                                       NULL);
    ui_button_set_font(off_timeout_btn, &lv_font_montserrat_12);
    ui_set_name(off_timeout_btn, "off_timeout_btn");

    timeout_status_lbl = lv_label_create(settings_panel);
    lv_label_set_text(timeout_status_lbl, "");
    lv_obj_set_style_text_color(timeout_status_lbl,
                                lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(timeout_status_lbl,
                               &lv_font_montserrat_12, 0);
    lv_obj_set_width(timeout_status_lbl, 300);
    lv_obj_set_height(timeout_status_lbl, 16);
    lv_label_set_long_mode(timeout_status_lbl, LV_LABEL_LONG_DOT);
    lv_obj_add_flag(timeout_status_lbl, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(timeout_status_lbl, "timeout_status");

    /* Keep the UTC offset row visible without scrolling on the 320x480
     * Settings tab (it sits directly below the timeout controls). */
    utc_offset_btn = ui_button_create(settings_panel,
                                      LV_SYMBOL_SETTINGS " UTC offset: UTC+00:00",
                                      300, 44, UI_COL_CARD,
                                      utc_offset_open_cb, NULL);
    ui_button_set_font(utc_offset_btn, &lv_font_montserrat_14);
    ui_set_name(utc_offset_btn, "utc_offset_btn");

    /* Reset / release ownership: destructive data erase, no eFuse changes */
    reset_section = lv_obj_create(settings_panel);
    lv_obj_set_size(reset_section, 300, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_opa(reset_section, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(reset_section, 0, 0);
    lv_obj_set_style_pad_all(reset_section, 0, 0);
    lv_obj_set_style_pad_row(reset_section, 6, 0);
    lv_obj_set_layout(reset_section, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(reset_section, LV_FLEX_FLOW_COLUMN);
    lv_obj_remove_flag(reset_section, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(reset_section, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(reset_section, "reset_section");

    lv_obj_t *reset_cap = lv_label_create(reset_section);
    lv_label_set_text(reset_cap, "RESET");
    lv_obj_set_style_text_color(reset_cap, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(reset_cap, &lv_font_montserrat_10, 0);
    ui_set_name(reset_cap, "reset_caption");

    lv_obj_t *erase_btn = ui_button_create(reset_section,
                                           LV_SYMBOL_TRASH " Erase all data",
                                           300, 44, UI_COL_RED,
                                           erase_ask_cb, NULL);
    ui_button_set_font(erase_btn, &lv_font_montserrat_14);
    ui_set_name(erase_btn, "erase_device_btn");

    /* Hosts tab: paired Companion App hosts */
    lv_obj_t *hosts_panel = hosts_panel_create(scr, "hosts_panel");
    tab_panels[HOSTS_TAB_HOSTS] = hosts_panel;
    lv_obj_set_style_pad_row(hosts_panel, 6, 0);

    lv_obj_t *hosts_cap = lv_label_create(hosts_panel);
    lv_label_set_text(hosts_cap, "PAIRED HOSTS");
    lv_obj_set_style_text_color(hosts_cap, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(hosts_cap, &lv_font_montserrat_10, 0);
    ui_set_name(hosts_cap, "hosts_caption");

    hint_lbl = lv_label_create(hosts_panel);
    lv_obj_set_style_text_font(hint_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(hint_lbl, 300);
    ui_set_name(hint_lbl, "hosts_hint");
    update_hosts_hint();

    hosts_list = lv_obj_create(hosts_panel);
    lv_obj_set_width(hosts_list, 300);
    lv_obj_set_height(hosts_list, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_opa(hosts_list, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(hosts_list, 0, 0);
    lv_obj_set_style_pad_all(hosts_list, 0, 0);
    lv_obj_set_style_pad_row(hosts_list, 8, 0);
    lv_obj_set_layout(hosts_list, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(hosts_list, LV_FLEX_FLOW_COLUMN);
    lv_obj_remove_flag(hosts_list, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(hosts_list, "hosts_list");

    hosts_select_tab(active_tab);

    /* Change PIN modal (three dedicated scrambled numeric PIN fields) */
    change_pin_modal = ui_modal_create(scr);
    lv_obj_t *cpcard = ui_modal_card(change_pin_modal, 300, 248, 8);
    lv_obj_t *cptitle = lv_label_create(cpcard);
    lv_label_set_text(cptitle, "Change Device PIN");
    lv_obj_set_style_text_color(cptitle, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(cptitle, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(cptitle, 14, 8);

    change_pin_current_ta = ui_textarea_create(cpcard, 272, 38,
                                               "Current PIN (6-12 digits)",
                                               "change_pin_current");
    lv_obj_set_pos(change_pin_current_ta, 14, 34);
    lv_obj_set_style_text_font(change_pin_current_ta,
                               &lv_font_montserrat_16, 0);
    lv_obj_set_style_pad_ver(change_pin_current_ta, 6, 0);
    lv_textarea_set_password_mode(change_pin_current_ta, true);
    lv_textarea_set_max_length(change_pin_current_ta, LOCK_PIN_MAX_LEN);
    lv_textarea_set_accepted_chars(change_pin_current_ta, "0123456789");
    ui_textarea_set_pin_keypad(change_pin_current_ta);
    ui_textarea_attach(change_pin_current_ta);

    change_pin_new_ta = ui_textarea_create(cpcard, 272, 38,
                                           "New PIN (6-12 digits)",
                                           "change_pin_new");
    lv_obj_set_pos(change_pin_new_ta, 14, 78);
    lv_obj_set_style_text_font(change_pin_new_ta,
                               &lv_font_montserrat_16, 0);
    lv_obj_set_style_pad_ver(change_pin_new_ta, 6, 0);
    lv_textarea_set_password_mode(change_pin_new_ta, true);
    lv_textarea_set_max_length(change_pin_new_ta, LOCK_PIN_MAX_LEN);
    lv_textarea_set_accepted_chars(change_pin_new_ta, "0123456789");
    ui_textarea_set_pin_keypad(change_pin_new_ta);
    ui_textarea_attach(change_pin_new_ta);

    change_pin_confirm_ta = ui_textarea_create(cpcard, 272, 38,
                                               "Confirm new PIN",
                                               "change_pin_confirm");
    lv_obj_set_pos(change_pin_confirm_ta, 14, 122);
    lv_obj_set_style_text_font(change_pin_confirm_ta,
                               &lv_font_montserrat_16, 0);
    lv_obj_set_style_pad_ver(change_pin_confirm_ta, 6, 0);
    lv_textarea_set_password_mode(change_pin_confirm_ta, true);
    lv_textarea_set_max_length(change_pin_confirm_ta, LOCK_PIN_MAX_LEN);
    lv_textarea_set_accepted_chars(change_pin_confirm_ta, "0123456789");
    ui_textarea_set_pin_keypad(change_pin_confirm_ta);
    ui_textarea_attach(change_pin_confirm_ta);

    change_pin_error_lbl = lv_label_create(cpcard);
    lv_label_set_text(change_pin_error_lbl, "");
    lv_obj_set_style_text_color(change_pin_error_lbl, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(change_pin_error_lbl,
                               &lv_font_montserrat_12, 0);
    lv_obj_set_width(change_pin_error_lbl, 272);
    lv_obj_set_height(change_pin_error_lbl, 16);
    lv_label_set_long_mode(change_pin_error_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(change_pin_error_lbl, 14, 164);
    ui_set_name(change_pin_error_lbl, "change_pin_error");

    lv_obj_t *cpcancel = ui_icon_button_create(cpcard, LV_SYMBOL_CLOSE, 64, 42,
                                               0x424242, change_pin_cancel_cb,
                                               NULL, "change_pin_cancel_btn");
    lv_obj_set_pos(cpcancel, 14, 196);
    lv_obj_t *cpsave = ui_icon_button_create(cpcard, LV_SYMBOL_OK, 64, 42,
                                             UI_COL_GREEN, change_pin_save_cb,
                                             NULL, "change_pin_save_btn");
    lv_obj_set_pos(cpsave, 222, 196);

    lv_obj_add_event_cb(change_pin_current_ta, change_pin_changed_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(change_pin_new_ta, change_pin_changed_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(change_pin_confirm_ta, change_pin_changed_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);

    /* Rename device modal (compact) */
    name_modal = ui_modal_create(scr);
    lv_obj_t *ncard = ui_modal_card(name_modal, 296, 188, 56);
    lv_obj_t *ntitle = lv_label_create(ncard);
    lv_label_set_text(ntitle, "Device Name");
    lv_obj_set_style_text_color(ntitle, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(ntitle, &lv_font_montserrat_20, 0);
    lv_obj_set_pos(ntitle, 14, 12);

    name_ta = ui_textarea_create(ncard, 268, 50, "Device name", "device_name_input");
    lv_obj_set_pos(name_ta, 14, 44);
    lv_obj_set_style_text_font(name_ta, &lv_font_montserrat_20, 0);
    lv_obj_set_style_pad_ver(name_ta, 8, 0);
    lv_textarea_set_max_length(name_ta, 31);
    ui_textarea_attach(name_ta);

    name_error_lbl = lv_label_create(ncard);
    lv_label_set_text(name_error_lbl, "");
    lv_obj_set_style_text_color(name_error_lbl, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(name_error_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(name_error_lbl, 268);
    lv_obj_set_height(name_error_lbl, 16);
    lv_label_set_long_mode(name_error_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(name_error_lbl, 14, 98);
    ui_set_name(name_error_lbl, "device_name_error");
    lv_obj_add_event_cb(name_ta, name_changed_cb, LV_EVENT_VALUE_CHANGED,
                        name_error_lbl);
    lv_obj_add_event_cb(name_ta, name_changed_cb, LV_EVENT_CLICKED,
                        name_error_lbl);
    lv_obj_add_event_cb(name_ta, name_changed_cb, LV_EVENT_FOCUSED,
                        name_error_lbl);

    lv_obj_t *ncancel = ui_icon_button_create(ncard, LV_SYMBOL_CLOSE, 64, 44,
                                              0x424242, name_cancel_cb, NULL,
                                              "device_name_cancel_btn");
    lv_obj_set_pos(ncancel, 14, 132);
    lv_obj_t *nsave = ui_icon_button_create(ncard, LV_SYMBOL_OK, 64, 44,
                                            UI_COL_GREEN, name_save_cb, NULL,
                                            "device_name_save_btn");
    lv_obj_set_pos(nsave, 218, 132);

    /* Unpair confirmation modal (compact) */
    remove_modal = ui_modal_create(scr);
    lv_obj_t *rcard = ui_modal_card(remove_modal, 292, 124, 160);
    remove_prompt = lv_label_create(rcard);
    lv_label_set_text(remove_prompt, "Unpair host?");
    lv_obj_set_style_text_color(remove_prompt, lv_color_white(), 0);
    lv_obj_set_style_text_font(remove_prompt, &lv_font_montserrat_16, 0);
    lv_obj_set_width(remove_prompt, 264);
    lv_label_set_long_mode(remove_prompt, LV_LABEL_LONG_DOT);
    lv_obj_set_height(remove_prompt, 22);
    lv_obj_set_pos(remove_prompt, 14, 14);
    ui_set_name(remove_prompt, "host_remove_prompt");

    lv_obj_t *rcancel = ui_icon_button_create(rcard, LV_SYMBOL_CLOSE, 64, 44,
                                              0x424242, remove_cancel_cb, NULL,
                                              "host_remove_cancel_btn");
    lv_obj_set_pos(rcancel, 14, 66);
    lv_obj_t *rconfirm = ui_icon_button_create(rcard, LV_SYMBOL_TRASH, 64, 44,
                                               UI_COL_RED, remove_confirm_cb, NULL,
                                               "host_remove_confirm_btn");
    lv_obj_set_pos(rconfirm, 214, 66);

    /* Destructive erase confirmation modal */
    erase_modal = ui_modal_create(scr);
    lv_obj_t *ecard = ui_modal_card(erase_modal, 300, 232, 124);
    lv_obj_t *etitle = lv_label_create(ecard);
    lv_label_set_text(etitle, "Erase all device data?");
    lv_obj_set_style_text_color(etitle, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(etitle, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(etitle, 14, 12);

    lv_obj_t *ewarn = lv_label_create(ecard);
    lv_label_set_text(ewarn,
        "Erases identity, PIN, contacts, messages, passwords, TOTP, hosts, "
        "queued envelopes and settings on this device, then restarts to Setup. "
        "The microSD card is not erased. This cannot be undone.");
    lv_obj_set_style_text_color(ewarn, lv_color_white(), 0);
    lv_obj_set_style_text_font(ewarn, &lv_font_montserrat_14, 0);
    lv_obj_set_width(ewarn, 272);
    lv_obj_set_height(ewarn, 90);
    lv_label_set_long_mode(ewarn, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_line_space(ewarn, 3, 0);
    lv_obj_set_pos(ewarn, 14, 40);
    ui_set_name(ewarn, "erase_device_warning");

    erase_error_lbl = lv_label_create(ecard);
    lv_label_set_text(erase_error_lbl, "");
    lv_obj_set_style_text_color(erase_error_lbl, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(erase_error_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(erase_error_lbl, 272);
    lv_obj_set_height(erase_error_lbl, 16);
    lv_label_set_long_mode(erase_error_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(erase_error_lbl, 14, 136);
    ui_set_name(erase_error_lbl, "erase_device_error");

    lv_obj_t *ecancel = ui_icon_button_create(ecard, LV_SYMBOL_CLOSE, 64, 44,
                                             0x424242, erase_cancel_cb, NULL,
                                             "erase_device_cancel_btn");
    lv_obj_set_pos(ecancel, 14, 174);
    lv_obj_t *econfirm = ui_icon_button_create(ecard, LV_SYMBOL_TRASH, 64, 44,
                                              UI_COL_RED, erase_confirm_cb, NULL,
                                              "erase_device_confirm_btn");
    lv_obj_set_pos(econfirm, 222, 174);

    /* UTC offset editor modal (fits above the 208 px on-screen keyboard) */
    utc_offset_modal = ui_modal_create(scr);
    lv_obj_t *ucard = ui_modal_card(utc_offset_modal, 300, 218, 14);
    lv_obj_t *utitle = lv_label_create(ucard);
    lv_label_set_text(utitle, "UTC Offset");
    lv_obj_set_style_text_color(utitle, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(utitle, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(utitle, 14, 8);

    utc_offset_sign_btn = ui_button_create(ucard, "UTC+", 72, 46,
                                           UI_COL_CARD, utc_offset_sign_cb,
                                           NULL);
    lv_obj_set_pos(utc_offset_sign_btn, 14, 36);
    ui_button_set_font(utc_offset_sign_btn, &lv_font_montserrat_16);
    ui_set_name(utc_offset_sign_btn, "utc_offset_sign_btn");

    utc_offset_input = ui_textarea_create(ucard, 192, 46, "HH:MM",
                                          "utc_offset_input");
    lv_obj_set_pos(utc_offset_input, 94, 36);
    lv_obj_set_style_text_font(utc_offset_input, &lv_font_montserrat_20, 0);
    lv_obj_set_style_pad_ver(utc_offset_input, 6, 0);
    lv_obj_set_style_pad_hor(utc_offset_input, 6, 0);
    lv_obj_set_style_text_align(utc_offset_input, LV_TEXT_ALIGN_CENTER, 0);
    ui_textarea_attach(utc_offset_input);
    lv_obj_add_event_cb(utc_offset_input, utc_offset_cursor_end_cb,
                        LV_EVENT_CLICKED, NULL);
    lv_obj_add_event_cb(utc_offset_input, utc_offset_cursor_end_cb,
                        LV_EVENT_FOCUSED, NULL);
    lv_textarea_set_max_length(utc_offset_input, 5);
    lv_textarea_set_accepted_chars(utc_offset_input, "0123456789:");
    ui_textarea_set_numeric(utc_offset_input, true);
    lv_obj_add_event_cb(utc_offset_input, utc_offset_changed_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);

    utc_offset_preview_lbl = lv_label_create(ucard);
    lv_label_set_text(utc_offset_preview_lbl, "UTC+00:00");
    lv_obj_set_style_text_color(utc_offset_preview_lbl,
                                lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(utc_offset_preview_lbl,
                               &lv_font_montserrat_16, 0);
    lv_obj_set_width(utc_offset_preview_lbl, 272);
    lv_obj_set_height(utc_offset_preview_lbl, 22);
    lv_obj_set_style_text_align(utc_offset_preview_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_long_mode(utc_offset_preview_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(utc_offset_preview_lbl, 14, 90);
    ui_set_name(utc_offset_preview_lbl, "utc_offset_preview");

    lv_obj_t *uhint = lv_label_create(ucard);
    lv_label_set_text(uhint, "Range UTC-14:00 to UTC+14:00");
    lv_obj_set_style_text_color(uhint, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(uhint, &lv_font_montserrat_10, 0);
    lv_obj_set_width(uhint, 272);
    lv_obj_set_height(uhint, 14);
    lv_obj_set_style_text_align(uhint, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_long_mode(uhint, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(uhint, 14, 115);
    ui_set_name(uhint, "utc_offset_hint");

    utc_offset_error_lbl = lv_label_create(ucard);
    lv_label_set_text(utc_offset_error_lbl, "");
    lv_obj_set_style_text_color(utc_offset_error_lbl,
                                lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(utc_offset_error_lbl,
                               &lv_font_montserrat_12, 0);
    lv_obj_set_width(utc_offset_error_lbl, 272);
    lv_obj_set_height(utc_offset_error_lbl, 16);
    lv_label_set_long_mode(utc_offset_error_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(utc_offset_error_lbl, 14, 133);
    ui_set_name(utc_offset_error_lbl, "utc_offset_error");

    lv_obj_t *ucancel = ui_icon_button_create(ucard, LV_SYMBOL_CLOSE, 64, 44,
                                              0x424242, utc_offset_cancel_cb,
                                              NULL, "utc_offset_cancel_btn");
    lv_obj_set_pos(ucancel, 14, 162);
    lv_obj_t *usave = ui_icon_button_create(ucard, LV_SYMBOL_OK, 64, 44,
                                            UI_COL_GREEN, utc_offset_save_cb,
                                            NULL, "utc_offset_save_btn");
    lv_obj_set_pos(usave, 222, 162);

}

void scr_hosts_refresh(void)
{
    if (!status_bar) return;
    ui_status_bar_refresh(status_bar);

    int brightness = app_screen_brightness_setting();
    if (brightness_slider && lv_slider_is_dragged(brightness_slider))
        brightness = (int)lv_slider_get_value(brightness_slider);
    else if (brightness_slider)
        lv_slider_set_value(brightness_slider, brightness, LV_ANIM_OFF);
    if (brightness_value_lbl)
        lv_label_set_text_fmt(brightness_value_lbl, "%d%%", brightness);

    lv_label_set_text(device_name_lbl, g_app.device_name[0] ? g_app.device_name : "OSM");
    lv_label_set_text_fmt(device_id_lbl, "ID  %s", g_app.device_id);
    lv_label_set_text_fmt(device_version_lbl, "v%s  (build %s)",
                          osm_get_version(), osm_get_build_id());

    if (device_capacity_rows[0]) {
        app_capacity_t c[APP_CAP_COUNT];
        for (int i = 0; i < APP_CAP_COUNT; i++)
            app_capacity_get((app_capacity_id_t)i, &c[i]);
        char sum[96];
        snprintf(sum, sizeof(sum), "Contacts %u/%u   Messages %u/%u",
            (unsigned)c[APP_CAP_CONTACTS].used,
            (unsigned)c[APP_CAP_CONTACTS].total,
            (unsigned)c[APP_CAP_MESSAGES].used,
            (unsigned)c[APP_CAP_MESSAGES].total);
        lv_label_set_text(device_capacity_rows[0], sum);
        snprintf(sum, sizeof(sum), "Outbox %u/%u   Locked inbox %u/%u",
            (unsigned)c[APP_CAP_OUTBOX].used,
            (unsigned)c[APP_CAP_OUTBOX].total,
            (unsigned)c[APP_CAP_LOCKED_INBOX].used,
            (unsigned)c[APP_CAP_LOCKED_INBOX].total);
        lv_label_set_text(device_capacity_rows[1], sum);
        snprintf(sum, sizeof(sum), "Pending keys %u/%u   Hosts %u/%u",
            (unsigned)c[APP_CAP_PENDING_KEYS].used,
            (unsigned)c[APP_CAP_PENDING_KEYS].total,
            (unsigned)c[APP_CAP_PAIRED_HOSTS].used,
            (unsigned)c[APP_CAP_PAIRED_HOSTS].total);
        lv_label_set_text(device_capacity_rows[2], sum);
        snprintf(sum, sizeof(sum), "Passwords %u/%u   Authenticator %u/%u",
            (unsigned)c[APP_CAP_PASSWORDS].used,
            (unsigned)c[APP_CAP_PASSWORDS].total,
            (unsigned)c[APP_CAP_TOTP].used,
            (unsigned)c[APP_CAP_TOTP].total);
        lv_label_set_text(device_capacity_rows[3], sum);
    }
    if (device_capacity_warning) {
        char ws[320];
        if (app_capacity_warning_summary(ws, sizeof(ws))) {
            lv_label_set_text(device_capacity_warning, ws);
            lv_obj_set_style_text_color(device_capacity_warning,
                lv_color_hex(app_capacity_any_full() ? UI_COL_RED : UI_COL_AMBER),
                0);
            lv_obj_clear_flag(device_capacity_warning, LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_label_set_text(device_capacity_warning, "");
            lv_obj_add_flag(device_capacity_warning, LV_OBJ_FLAG_HIDDEN);
        }
    }

    if (outbox_btn_count) {
        uint32_t ob = g_app.outbox_count;
        char obuf[24];
        if (ob == 0) snprintf(obuf, sizeof(obuf), "Empty");
        else if (ob == 1) snprintf(obuf, sizeof(obuf), "1 queued");
        else snprintf(obuf, sizeof(obuf), "%u queued", (unsigned)ob);
        lv_label_set_text(outbox_btn_count, obuf);
        lv_obj_set_style_text_color(outbox_btn_count,
            lv_color_hex(ob ? UI_COL_PRIMARY : UI_COL_MUTED), 0);
    }

    if (sd_btn_status && sd_btn_icon) {
        bool mounted = hal_sd_is_mounted();
        uint64_t total = 0, free_b = 0;
        char cap[24] = "", text[48];
        if (mounted && hal_sd_get_usage(&total, &free_b)) {
            fmt_capacity(free_b, cap, sizeof(cap));
            snprintf(text, sizeof(text), "Mounted, %s free", cap);
        } else if (mounted) {
            snprintf(text, sizeof(text), "Mounted");
        } else {
            snprintf(text, sizeof(text), "Not mounted");
        }
        lv_label_set_text(sd_btn_status, text);
        lv_obj_set_style_text_color(sd_btn_icon,
            lv_color_hex(mounted ? UI_COL_GREEN_TXT : UI_COL_AMBER), 0);
    }

    if (utc_offset_btn) {
        char off[16], ubuf[48];
        format_utc_offset_minutes(app_utc_offset_minutes(), off, sizeof(off));
        snprintf(ubuf, sizeof(ubuf), LV_SYMBOL_SETTINGS " UTC offset: %s", off);
        ui_button_set_text(utc_offset_btn, ubuf);
    }
    if (utc_offset_modal && utc_offset_input &&
        !lv_obj_has_flag(utc_offset_modal, LV_OBJ_FLAG_HIDDEN) &&
        !s_utc_offset_dirty) {
        utc_offset_fill_from_clock();
    }
    if (lock_section) {
        if (lock_has_pin()) lv_obj_clear_flag(lock_section, LV_OBJ_FLAG_HIDDEN);
        else lv_obj_add_flag(lock_section, LV_OBJ_FLAG_HIDDEN);
    }
    if (reset_section) {
        if (lock_has_pin() && secure_storage_vault_ready())
            lv_obj_clear_flag(reset_section, LV_OBJ_FLAG_HIDDEN);
        else
            lv_obj_add_flag(reset_section, LV_OBJ_FLAG_HIDDEN);
    }
    if (auto_lock_lbl) {
        int m = lock_auto_lock_minutes();
        char abuf[48];
        if (m <= 0) snprintf(abuf, sizeof(abuf), LV_SYMBOL_SETTINGS " Auto-lock: Off");
        else if (m < 60) snprintf(abuf, sizeof(abuf), LV_SYMBOL_SETTINGS " Auto-lock: %d min", m);
        else snprintf(abuf, sizeof(abuf), LV_SYMBOL_SETTINGS " Auto-lock: %d h", m / 60);
        lv_label_set_text(auto_lock_lbl, abuf);
    }
    {
        uint32_t dim_ms = 0, off_ms = 0;
        app_screen_get_timeouts(&dim_ms, &off_ms);
        char ds[20], os[20], buf[64];
        format_timeout_ms(dim_ms, ds, sizeof(ds));
        format_timeout_ms(off_ms, os, sizeof(os));
        if (dim_timeout_btn) {
            snprintf(buf, sizeof(buf), LV_SYMBOL_EYE_OPEN " Dim after: %s", ds);
            ui_button_set_text(dim_timeout_btn, buf);
        }
        if (off_timeout_btn) {
            snprintf(buf, sizeof(buf), LV_SYMBOL_POWER " Screen off: %s", os);
            ui_button_set_text(off_timeout_btn, buf);
        }
    }

    update_hosts_hint();

    lv_obj_clean(hosts_list);
    if (g_app.host_count == 0) {
        lv_obj_t *empty = lv_label_create(hosts_list);
        lv_label_set_text(empty,
            "No hosts paired.\nOpen the web app and choose this device to pair.");
        lv_obj_set_style_text_color(empty, lv_color_hex(UI_COL_MUTED), 0);
        lv_obj_set_style_text_font(empty, &lv_font_montserrat_14, 0);
        lv_obj_set_style_text_line_space(empty, 4, 0);
        lv_obj_set_width(empty, 292);
        lv_obj_set_style_pad_top(empty, 6, 0);
        ui_set_name(empty, "hosts_empty");
        return;
    }

    for (uint32_t i = 0; i < g_app.host_count; i++) {
        paired_host_t *h = &g_app.hosts[i];
        bool active = strcmp(h->host_id, g_app.active_host_id) == 0;
        bool connected = app_host_is_connected(h->host_id);

        lv_obj_t *row = lv_obj_create(hosts_list);
        lv_obj_set_size(row, 300, 58);
        lv_obj_set_style_bg_color(row, lv_color_hex(active ? UI_COL_CARD : UI_COL_PANEL), 0);
        lv_obj_set_style_radius(row, 8, 0);
        if (active) {
            lv_obj_set_style_border_color(row, lv_color_hex(UI_COL_PRIMARY), 0);
            lv_obj_set_style_border_width(row, 1, 0);
        } else {
            lv_obj_set_style_border_width(row, 0, 0);
        }
        lv_obj_set_style_pad_all(row, 0, 0);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
        ui_set_name_fmt(row, "host_row:%s", h->host_id);

        lv_obj_t *sel = lv_button_create(row);
        lv_obj_set_size(sel, 246, 56);
        lv_obj_set_pos(sel, 0, 1);
        lv_obj_set_style_bg_opa(sel, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(sel, 0, 0);
        lv_obj_set_style_shadow_width(sel, 0, 0);
        lv_obj_set_style_pad_all(sel, 0, 0);
        lv_obj_add_event_cb(sel, host_select_cb, LV_EVENT_CLICKED,
                            (void *)(uintptr_t)i);
        ui_set_name_fmt(sel, "host_select:%s", h->host_id);

        lv_obj_t *name = lv_label_create(sel);
        lv_label_set_text(name, h->host_name);
        lv_obj_set_style_text_color(name, lv_color_white(), 0);
        lv_obj_set_style_text_font(name, &lv_font_montserrat_16, 0);
        lv_obj_set_width(name, 228);
        lv_label_set_long_mode(name, LV_LABEL_LONG_DOT);
        lv_obj_set_height(name, 22);
        lv_obj_set_pos(name, 12, 7);
        ui_set_name_fmt(name, "host_name:%s", h->host_id);

        lv_obj_t *sub = lv_label_create(sel);
        lv_label_set_text_fmt(sub, "%s%s", active ? "Active, " : "",
                              connected ? "Connected" : "Offline");
        lv_obj_set_style_text_color(sub,
            lv_color_hex(connected ? UI_COL_GREEN_TXT : UI_COL_MUTED), 0);
        lv_obj_set_style_text_font(sub, &lv_font_montserrat_12, 0);
        lv_obj_set_width(sub, 228);
        lv_label_set_long_mode(sub, LV_LABEL_LONG_DOT);
        lv_obj_set_height(sub, 16);
        lv_obj_set_pos(sub, 12, 31);
        ui_set_name_fmt(sub, "host_status:%s", h->host_id);

        lv_obj_t *del = ui_icon_button_create(row, LV_SYMBOL_TRASH, 44, 44,
                                              UI_COL_RED, remove_ask_cb,
                                              (void *)(uintptr_t)i, NULL);
        lv_obj_set_pos(del, 250, 7);
        ui_set_name_fmt(del, "host_remove:%s", h->host_id);
    }
}

void scr_hosts_refresh_if_active(void)
{
    if (g_app.current_screen == SCR_HOSTS) scr_hosts_refresh();
}

static void hosts_open_tab(screen_id_t back, int tab)
{
    if (back != SCR_HOSTS) {
        back_screen = back;
        scr_entry_resume_capture(&back_resume, back);
    }
    hosts_select_tab(tab);
    scr_hosts_refresh();
    app_navigate_to(SCR_HOSTS);
    scr_hosts_refresh();
    if (tab_panels[active_tab])
        lv_obj_scroll_to_y(tab_panels[active_tab], 0, LV_ANIM_OFF);
}

void scr_hosts_open(screen_id_t back)
{
    hosts_open_tab(back, HOSTS_TAB_DEVICE);
}

void scr_hosts_open_settings(screen_id_t back)
{
    hosts_open_tab(back, HOSTS_TAB_SETTINGS);
}

void scr_hosts_open_hosts(screen_id_t back)
{
    hosts_open_tab(back, HOSTS_TAB_HOSTS);
}

void scr_hosts_destroy(void)
{
    if (g_app.screens[SCR_HOSTS]) {
        ui_wipe_text_tree(g_app.screens[SCR_HOSTS]);
        lv_obj_delete(g_app.screens[SCR_HOSTS]);
        g_app.screens[SCR_HOSTS] = NULL;
    }
    status_bar = NULL;
    memset(tab_btns, 0, sizeof(tab_btns));
    memset(tab_panels, 0, sizeof(tab_panels));
    device_name_lbl = NULL;
    device_id_lbl = NULL;
    device_version_lbl = NULL;
    sd_btn = NULL;
    sd_btn_icon = NULL;
    sd_btn_status = NULL;
    outbox_btn_count = NULL;
    hosts_list = NULL;
    hint_lbl = NULL;
    auto_lock_lbl = NULL;
    lock_row = NULL;
    lock_section = NULL;
    reset_section = NULL;
    name_error_lbl = NULL;
    brightness_slider = NULL;
    brightness_value_lbl = NULL;
    memset(device_capacity_rows, 0, sizeof(device_capacity_rows));
    device_capacity_warning = NULL;
    change_pin_status_lbl = NULL;
    auto_lock_status_lbl = NULL;
    dim_timeout_btn = NULL;
    off_timeout_btn = NULL;
    timeout_status_lbl = NULL;
    utc_offset_btn = NULL;
    utc_offset_modal = NULL;
    utc_offset_sign_btn = NULL;
    utc_offset_input = NULL;
    utc_offset_preview_lbl = NULL;
    utc_offset_error_lbl = NULL;
    s_utc_offset_negative = false;
    s_utc_offset_dirty = false;
    s_utc_offset_programmatic = false;
    change_pin_modal = NULL;
    change_pin_current_ta = NULL;
    change_pin_new_ta = NULL;
    change_pin_confirm_ta = NULL;
    change_pin_error_lbl = NULL;
    name_modal = NULL;
    name_ta = NULL;
    remove_modal = NULL;
    remove_prompt = NULL;
    remove_host_id[0] = '\0';
    erase_modal = NULL;
    erase_error_lbl = NULL;
}
