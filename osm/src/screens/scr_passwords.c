/**
 * Password Manager — encrypted entry list (vault tier).
 * Reached from Device & Hosts → Device tab. Tap a row to open its entry.
 */
#include "scr_passwords.h"
#include "scr_pm_entry.h"
#include "scr_hosts.h"
#include "scr_home.h"
#include "scr_contacts.h"
#include "ui_common.h"
#include "../app.h"
#include "../data/passwords.h"
#include "../security/secure_storage.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *status_bar;
static lv_obj_t *list_cont;
static lv_obj_t *new_modal;
static lv_obj_t *new_ta;
static lv_obj_t *new_error_lbl;
static screen_id_t back_screen = SCR_HOSTS;

static void wipe_and_set_ta(lv_obj_t *ta, const char *text)
{
    if (!ta) return;
    char *old = (char *)lv_textarea_get_text(ta);
    if (old) {
        for (size_t i = 0; old[i]; i++) old[i] = '*';
    }
    lv_textarea_set_text(ta, text ? text : "");
}

static void back_cb(lv_event_t *e)
{
    (void)e;
    ui_keyboard_hide();
    screen_id_t target = back_screen;
    app_navigate_to(target);
    if (target == SCR_HOME) scr_home_refresh();
    else if (target == SCR_HOSTS) scr_hosts_refresh();
    else if (target == SCR_CONTACTS) scr_contacts_refresh();
}

static void add_cb(lv_event_t *e)
{
    (void)e;
    wipe_and_set_ta(new_ta, "");
    if (g_app.password_count >= MAX_PM_ENTRIES)
        lv_label_set_text_fmt(new_error_lbl,
            "Full (%u) - delete an entry first",
            (unsigned)MAX_PM_ENTRIES);
    else
        lv_label_set_text(new_error_lbl, "");
    ui_modal_open(new_modal);
}

static void new_title_changed_cb(lv_event_t *e)
{
    (void)e;
    if (new_error_lbl) lv_label_set_text(new_error_lbl, "");
}

static void new_cancel_cb(lv_event_t *e)
{
    (void)e;
    wipe_and_set_ta(new_ta, "");
    if (new_error_lbl) lv_label_set_text(new_error_lbl, "");
    ui_keyboard_hide();
    ui_modal_close(new_modal);
}

static void new_save_cb(lv_event_t *e)
{
    (void)e;
    const char *title = lv_textarea_get_text(new_ta);
    if (!pm_valid_title(title)) {
        lv_label_set_text(new_error_lbl,
                          "Use 1-47 visible chars, not only spaces");
        return;
    }
    if (g_app.password_count >= MAX_PM_ENTRIES) {
        lv_label_set_text_fmt(new_error_lbl,
            "Full (%u) - delete an entry first",
            (unsigned)MAX_PM_ENTRIES);
        return;
    }
    pm_entry_t *entry = passwords_add(title);
    if (!entry) {
        lv_label_set_text(new_error_lbl, "Could not save entry");
        return;
    }
    uint32_t id = entry->id;
    wipe_and_set_ta(new_ta, "");
    lv_label_set_text(new_error_lbl, "");
    ui_keyboard_hide();
    ui_modal_close(new_modal);
    scr_pm_entry_open(id, false);
}

static void entry_row_cb(lv_event_t *e)
{
    uint32_t id = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    if (!passwords_find(id)) return;
    scr_pm_entry_open(id, false);
}

void scr_passwords_leave(void)
{
    ui_keyboard_hide();
    wipe_and_set_ta(new_ta, "");
    if (new_error_lbl) lv_label_set_text(new_error_lbl, "");
    ui_modal_close(new_modal);
    if (list_cont) {
        ui_wipe_text_tree(list_cont);
        lv_obj_clean(list_cont);
    }
}

void scr_passwords_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_PASSWORDS] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_passwords");

    status_bar = ui_status_bar_create(scr);

    lv_obj_t *header = ui_header_create(scr, "Password Manager");
    lv_obj_t *header_title = lv_obj_get_child(header, 0);
    if (header_title) {
        lv_obj_align(header_title, LV_ALIGN_LEFT_MID, 56, 0);
        lv_obj_set_style_text_font(header_title, &lv_font_montserrat_16, 0);
        lv_obj_set_width(header_title, 196);
        lv_obj_set_height(header_title, 22);
        lv_label_set_long_mode(header_title, LV_LABEL_LONG_DOT);
    }
    ui_back_button_create(header, back_cb);

    lv_obj_t *add_btn = ui_icon_button_create(header, LV_SYMBOL_PLUS, 44, 44,
                                               UI_COL_GREEN, add_cb, NULL,
                                               "pm_add_entry_btn");
    lv_obj_align(add_btn, LV_ALIGN_RIGHT_MID, -8, 0);

    list_cont = lv_obj_create(scr);
    lv_obj_set_size(list_cont, DEVICE_HOR_RES,
                    DEVICE_VER_RES - UI_STATUS_H - UI_HEADER_H);
    lv_obj_set_pos(list_cont, 0, UI_STATUS_H + UI_HEADER_H);
    lv_obj_set_style_bg_color(list_cont, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(list_cont, 0, 0);
    lv_obj_set_style_radius(list_cont, 0, 0);
    lv_obj_set_style_pad_all(list_cont, 8, 0);
    lv_obj_set_style_pad_row(list_cont, 8, 0);
    lv_obj_set_layout(list_cont, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(list_cont, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scrollbar_mode(list_cont, LV_SCROLLBAR_MODE_AUTO);
    lv_obj_set_scroll_dir(list_cont, LV_DIR_VER);
    ui_set_name(list_cont, "pm_list");

    new_modal = ui_modal_create(scr);
    lv_obj_t *card = ui_modal_card(new_modal, 300, 188, 50);
    lv_obj_t *title = lv_label_create(card);
    lv_label_set_text(title, "New Entry");
    lv_obj_set_style_text_color(title, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(title, &lv_font_montserrat_20, 0);
    lv_obj_set_pos(title, 14, 10);

    lv_obj_t *cap = lv_label_create(card);
    lv_label_set_text(cap, "Entry name");
    lv_obj_set_style_text_color(cap, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(cap, &lv_font_montserrat_12, 0);
    lv_obj_set_pos(cap, 14, 36);

    new_ta = ui_textarea_create(card, 272, 44, "Entry name",
                                "pm_new_title_input");
    lv_obj_set_pos(new_ta, 14, 52);
    lv_obj_set_style_text_font(new_ta, &lv_font_montserrat_16, 0);
    lv_textarea_set_max_length(new_ta, MAX_PM_TITLE_LEN - 1);
    ui_textarea_attach(new_ta);

    new_error_lbl = lv_label_create(card);
    lv_label_set_text(new_error_lbl, "");
    lv_obj_set_style_text_color(new_error_lbl, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(new_error_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(new_error_lbl, 272);
    lv_obj_set_height(new_error_lbl, 16);
    lv_label_set_long_mode(new_error_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(new_error_lbl, 14, 102);
    ui_set_name(new_error_lbl, "pm_new_title_error");
    lv_obj_add_event_cb(new_ta, new_title_changed_cb, LV_EVENT_VALUE_CHANGED,
                        NULL);
    lv_obj_add_event_cb(new_ta, new_title_changed_cb, LV_EVENT_CLICKED, NULL);
    lv_obj_add_event_cb(new_ta, new_title_changed_cb, LV_EVENT_FOCUSED, NULL);

    lv_obj_t *cancel = ui_icon_button_create(card, LV_SYMBOL_CLOSE, 64, 44,
                                              0x424242, new_cancel_cb, NULL,
                                              "pm_new_cancel_btn");
    lv_obj_set_pos(cancel, 14, 132);
    lv_obj_t *save = ui_icon_button_create(card, LV_SYMBOL_OK, 64, 44,
                                           UI_COL_GREEN, new_save_cb, NULL,
                                           "pm_new_save_btn");
    lv_obj_set_pos(save, 222, 132);
}

void scr_passwords_refresh(void)
{
    if (!list_cont) return;
    if (status_bar) ui_status_bar_refresh(status_bar);
    if (g_app.locked || !secure_storage_vault_ready()) {
        wipe_and_set_ta(new_ta, "");
        if (new_error_lbl) lv_label_set_text(new_error_lbl, "");
    }
    ui_wipe_text_tree(list_cont);
    lv_obj_clean(list_cont);

    if (g_app.password_count == 0) {
        lv_obj_t *lbl = lv_label_create(list_cont);
        lv_label_set_text(lbl, "No saved entries.\nTap + to add one.");
        lv_obj_set_style_text_color(lbl, lv_color_hex(0x888888), 0);
        lv_obj_set_style_text_font(lbl, &lv_font_montserrat_14, 0);
        lv_obj_set_style_text_line_space(lbl, 4, 0);
        lv_obj_set_style_text_align(lbl, LV_TEXT_ALIGN_CENTER, 0);
        lv_obj_set_width(lbl, LV_PCT(100));
        lv_obj_set_style_pad_top(lbl, 50, 0);
        ui_set_name(lbl, "pm_empty");
        return;
    }

    {
        app_capacity_t cap;
        app_capacity_get(APP_CAP_PASSWORDS, &cap);
        if (app_capacity_near_full(&cap)) {
            lv_obj_t *warn = lv_label_create(list_cont);
            char wbuf[128];
            if (app_capacity_is_full(&cap))
                snprintf(wbuf, sizeof(wbuf),
                    "Password Manager full (%u) - delete an entry first",
                    (unsigned)cap.total);
            else
                snprintf(wbuf, sizeof(wbuf),
                    "Password Manager %u/%u (%u left) - delete unused entries",
                    (unsigned)cap.used, (unsigned)cap.total,
                    (unsigned)(cap.total - cap.used));
            lv_label_set_text(warn, wbuf);
            lv_obj_set_style_text_color(warn,
                lv_color_hex(app_capacity_is_full(&cap) ? UI_COL_RED
                                                        : UI_COL_AMBER), 0);
            lv_obj_set_style_text_font(warn, &lv_font_montserrat_12, 0);
            lv_obj_set_width(warn, 300);
            lv_obj_set_height(warn, 32);
            lv_label_set_long_mode(warn, LV_LABEL_LONG_WRAP);
            ui_set_name(warn, "pm_capacity_warning");
        }
    }

    for (uint32_t i = 0; i < g_app.password_count; i++) {
        pm_entry_t *entry = &g_app.passwords[i];
        lv_obj_t *row = lv_obj_create(list_cont);
        lv_obj_set_size(row, 300, 64);
        lv_obj_set_style_bg_color(row, lv_color_hex(UI_COL_PANEL), 0);
        lv_obj_set_style_border_width(row, 0, 0);
        lv_obj_set_style_radius(row, 8, 0);
        lv_obj_set_style_pad_all(row, 0, 0);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_add_flag(row, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_add_event_cb(row, entry_row_cb, LV_EVENT_CLICKED,
                            (void *)(uintptr_t)entry->id);
        ui_set_name_fmt(row, "pm_entry_row:%u", (unsigned)entry->id);

        lv_obj_t *ico = lv_label_create(row);
        lv_label_set_text(ico, LV_SYMBOL_EYE_OPEN);
        lv_obj_set_style_text_color(ico, lv_color_hex(UI_COL_PRIMARY), 0);
        lv_obj_set_style_text_font(ico, &lv_font_montserrat_16, 0);
        lv_obj_set_pos(ico, 12, 22);

        lv_obj_t *title = lv_label_create(row);
        lv_label_set_text(title, entry->title);
        lv_obj_set_style_text_color(title, lv_color_white(), 0);
        lv_obj_set_style_text_font(title, &lv_font_montserrat_16, 0);
        lv_obj_set_width(title, 218);
        lv_obj_set_height(title, 22);
        lv_label_set_long_mode(title, LV_LABEL_LONG_DOT);
        lv_obj_set_pos(title, 40, 9);
        ui_set_name_fmt(title, "pm_entry_title:%u", (unsigned)entry->id);

        lv_obj_t *meta = lv_label_create(row);
        char mbuf[32];
        if (entry->field_count == 0)
            snprintf(mbuf, sizeof(mbuf), "No fields yet");
        else if (entry->field_count == 1)
            snprintf(mbuf, sizeof(mbuf), "1 field");
        else
            snprintf(mbuf, sizeof(mbuf), "%u fields",
                     (unsigned)entry->field_count);
        lv_label_set_text(meta, mbuf);
        lv_obj_set_style_text_color(meta, lv_color_hex(UI_COL_MUTED), 0);
        lv_obj_set_style_text_font(meta, &lv_font_montserrat_12, 0);
        lv_obj_set_pos(meta, 40, 35);
        ui_set_name_fmt(meta, "pm_entry_meta:%u", (unsigned)entry->id);

        lv_obj_t *chev = lv_label_create(row);
        lv_label_set_text(chev, LV_SYMBOL_RIGHT);
        lv_obj_set_style_text_color(chev, lv_color_hex(UI_COL_MUTED), 0);
        lv_obj_set_style_text_font(chev, &lv_font_montserrat_16, 0);
        lv_obj_align(chev, LV_ALIGN_RIGHT_MID, -10, 0);
    }
}

void scr_passwords_open(screen_id_t back)
{
    if (back != SCR_PASSWORDS) back_screen = back;
    scr_passwords_refresh();
    app_navigate_to(SCR_PASSWORDS);
    scr_passwords_refresh();
}

void scr_passwords_destroy(void)
{
    if (g_app.screens[SCR_PASSWORDS]) {
        ui_wipe_text_tree(g_app.screens[SCR_PASSWORDS]);
        lv_obj_delete(g_app.screens[SCR_PASSWORDS]);
        g_app.screens[SCR_PASSWORDS] = NULL;
    }
    status_bar = NULL;
    list_cont = NULL;
    new_modal = NULL;
    new_ta = NULL;
    new_error_lbl = NULL;
}
