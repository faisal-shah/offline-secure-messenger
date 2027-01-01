/**
 * Contacts Screen — Manage contacts + initiate key exchange.
 * Touch-first layout for the 320x480 portrait panel.
 *
 * Interaction model:
 *   - Tap a row: established -> Conversation; pending -> Key Exchange.
 *   - Long-press a row: rename the contact.
 *   - Swipe right on a row: show an inline Delete/Cancel confirmation in
 *     that same row (no modal covering the list).
 *   - Header "+" button adds a contact.
 */
#include "scr_contacts.h"
#include "scr_key_exchange.h"
#include "scr_conversation.h"
#include "scr_home.h"
#include "scr_nearby.h"
#include "ui_common.h"
#include "../app.h"
#include "../data/contacts.h"
#include "../data/messages.h"
#include "../crypto.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *status_bar;
static lv_obj_t *tab_bar;
static lv_obj_t *list_cont;
static lv_obj_t *name_modal;
static lv_obj_t *name_ta;
static lv_obj_t *add_btn_hdr;
static lv_obj_t *ok_btn_dialog;
static lv_obj_t *name_error_lbl;

/* Rename dialog */
static lv_obj_t *rename_modal;
static lv_obj_t *rename_ta;
static lv_obj_t *rename_error_lbl;
static uint32_t  rename_contact_id;
static lv_obj_t *delete_error_modal;

/* Row gesture state */
static int32_t  press_start_x;
static int32_t  press_start_y;
static uint32_t press_idx;
static bool     swipe_consumed;

static void modal_text_changed_cb(lv_event_t *e)
{
    lv_obj_t *err = (lv_obj_t *)lv_event_get_user_data(e);
    if (err) lv_label_set_text(err, "");
}

static void add_contact_confirm_cb(lv_event_t *e)
{
    (void)e;
    const char *name = lv_textarea_get_text(name_ta);
    if (!contact_valid_name(name)) {
        lv_label_set_text(name_error_lbl,
                          "Use 1-63 chars without quotes or \\");
        return;
    }
    if (contacts_find_by_name(name)) {
        lv_label_set_text(name_error_lbl, "Name already exists");
        return;
    }
    contact_t *c = contacts_add(name);
    if (!c) {
        app_capacity_t cap;
        app_capacity_get(APP_CAP_CONTACTS, &cap);
        char msg[72];
        snprintf(msg, sizeof(msg),
                 "Contacts full (%u) - delete one first", (unsigned)cap.total);
        lv_label_set_text(name_error_lbl, msg);
        return;
    }
    crypto_pubkey_to_b64(g_app.identity.pubkey,
                         c->public_key, MAX_KEY_LEN);
    c->status = CONTACT_PENDING_SENT;
    ui_busy_show("Saving contact...");
    if (!contacts_save()) {
        contacts_delete(c->id);
        ui_busy_hide();
        lv_label_set_text(name_error_lbl, "Storage error - contact not saved");
        return;
    }
    if (!app_send_key_exchange(c->name, c->public_key)) {
        app_log("Contacts", "Could not queue key exchange; rolling back contact");
        uint32_t cid = c->id;
        contacts_delete(cid);
        if (!contacts_save()) {
            app_log("Contacts", "Contact rollback not persisted; reloading");
            if (!contacts_load()) {
                ui_busy_hide();
                app_vault_fail_closed(
                    "Contact rollback reload failed; locking fail-closed");
                return;
            }
            /* The contact added before the failed key queue is still on disk
             * and now restored in RAM; keep the visible list in sync. */
            scr_contacts_refresh();
            ui_status_bar_refresh_all();
        }
        ui_busy_hide();
        lv_label_set_text(name_error_lbl,
                          "Storage error - key not queued");
        return;
    }
    {
        char ctx[128];
        snprintf(ctx, sizeof(ctx), "DH Key -> %s (initiated)", c->name);
        app_log(ctx, c->public_key);
    }
    ui_busy_hide();
    g_app.selected_contact_id = c->id;
    ui_modal_close(name_modal);
    ui_keyboard_hide();
    app_navigate_to(SCR_KEY_EXCHANGE);
    scr_key_exchange_refresh();
}

static void contacts_back_cb(lv_event_t *e)
{
    (void)e;
    ui_keyboard_hide();
    app_navigate_to(SCR_HOME);
    scr_home_refresh();
}

static void nearby_open_cb(lv_event_t *e)
{
    (void)e;
    ui_keyboard_hide();
    app_navigate_to(SCR_NEARBY);
    (void)app_peer_start_scan();
    scr_nearby_refresh();
}

static void add_contact_cb(lv_event_t *e)
{
    (void)e;
    lv_textarea_set_text(name_ta, "");
    app_capacity_t cap;
    app_capacity_get(APP_CAP_CONTACTS, &cap);
    char msg[96] = "";
    if (app_capacity_is_full(&cap))
        snprintf(msg, sizeof(msg), "Contacts full (%u) - delete one first",
                 (unsigned)cap.total);
    else if (app_capacity_near_full(&cap))
        snprintf(msg, sizeof(msg), "Near full (%u left) - delete old contacts",
                 (unsigned)(cap.total - cap.used));
    if (name_error_lbl) lv_label_set_text(name_error_lbl, msg);
    ui_modal_open(name_modal);
}

static void cancel_add_cb(lv_event_t *e)
{
    (void)e;
    ui_keyboard_hide();
    ui_modal_close(name_modal);
}

/* ---- Rename dialog ---- */
static void rename_ask(uint32_t idx)
{
    if (idx >= g_app.contact_count) return;
    rename_contact_id = g_app.contacts[idx].id;
    if (rename_error_lbl) lv_label_set_text(rename_error_lbl, "");
    lv_textarea_set_text(rename_ta, g_app.contacts[idx].name);
    ui_modal_open(rename_modal);
}

static void rename_confirm_cb(lv_event_t *e)
{
    (void)e;
    const char *new_name = lv_textarea_get_text(rename_ta);
    if (!contact_valid_name(new_name)) {
        lv_label_set_text(rename_error_lbl,
                          "Use 1-63 chars without quotes or \\");
        return;
    }
    contact_t *dup = contacts_find_by_name(new_name);
    if (dup && dup->id != rename_contact_id) {
        lv_label_set_text(rename_error_lbl, "Name already exists");
        return;
    }
    contact_t *target = contacts_find_by_id(rename_contact_id);
    if (!target) {
        lv_label_set_text(rename_error_lbl, "Contact no longer exists");
        return;
    }
    ui_busy_show("Saving contact...");
    if (!app_rename_contact(rename_contact_id, new_name)) {
        ui_busy_hide();
        if (g_app.locked) return;
        lv_label_set_text(rename_error_lbl,
                          "Storage error - rename not saved");
        return;
    }
    ui_busy_hide();
    ui_keyboard_hide();
    ui_modal_close(rename_modal);
    scr_contacts_refresh();
}

static void rename_cancel_cb(lv_event_t *e)
{
    (void)e;
    ui_keyboard_hide();
    ui_modal_close(rename_modal);
}

/* ---- Inline swipe-to-delete confirmation ---- */
static void row_show_confirm(lv_obj_t *row, bool show)
{
    if (!row) return;
    lv_obj_t *normal = lv_obj_get_child(row, 0);
    lv_obj_t *confirm = lv_obj_get_child(row, 1);
    if (show) {
        lv_obj_add_flag(normal, LV_OBJ_FLAG_HIDDEN);
        lv_obj_clear_flag(confirm, LV_OBJ_FLAG_HIDDEN);
        lv_obj_set_style_bg_color(row, lv_color_hex(0x3A1824), 0);
    } else {
        lv_obj_clear_flag(normal, LV_OBJ_FLAG_HIDDEN);
        lv_obj_add_flag(confirm, LV_OBJ_FLAG_HIDDEN);
        lv_obj_set_style_bg_color(row, lv_color_hex(UI_COL_PANEL), 0);
    }
}

static void delete_error_ok_cb(lv_event_t *e)
{
    (void)e;
    ui_modal_close(delete_error_modal);
}

static void do_delete_contact_async(void *user_data)
{
    uint32_t id = (uint32_t)(uintptr_t)user_data;
    ui_busy_show("Deleting contact...");
    bool deleted = app_delete_contact(id);
    ui_busy_hide();
    if (g_app.locked) return;
    scr_contacts_refresh();
    ui_status_bar_refresh_all();
    if (!deleted) {
        app_log("Contacts", "Contact deletion did not persist");
        if (delete_error_modal) ui_modal_open(delete_error_modal);
    }
}

static void inline_delete_cb(lv_event_t *e)
{
    uint32_t idx = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    if (idx < g_app.contact_count) {
        uint32_t id = g_app.contacts[idx].id;
        /* The inline button lives inside the row that will be removed;
         * defer the list rebuild until after event processing. */
        lv_async_call(do_delete_contact_async, (void *)(uintptr_t)id);
    }
}

static void inline_cancel_cb(lv_event_t *e)
{
    lv_obj_t *btn = lv_event_get_target(e);
    lv_obj_t *confirm = lv_obj_get_parent(btn);
    lv_obj_t *row = lv_obj_get_parent(confirm);
    row_show_confirm(row, false);
    swipe_consumed = false;
}

/* ---- Row gesture callbacks ---- */
static void contact_pressed_cb(lv_event_t *e)
{
    uint32_t idx = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    lv_obj_t *row = lv_event_get_current_target(e);
    lv_obj_t *confirm = lv_obj_get_child(row, 1);
    if (!lv_obj_has_flag(confirm, LV_OBJ_FLAG_HIDDEN)) return;

    lv_indev_t *indev = lv_indev_active();
    if (!indev) return;
    lv_point_t p;
    lv_indev_get_point(indev, &p);
    press_start_x = p.x;
    press_start_y = p.y;
    press_idx = idx;
    swipe_consumed = false;
}

static void contact_pressing_cb(lv_event_t *e)
{
    uint32_t idx = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    if (idx != press_idx) return;
    lv_obj_t *row = lv_event_get_current_target(e);
    lv_obj_t *confirm = lv_obj_get_child(row, 1);
    if (!lv_obj_has_flag(confirm, LV_OBJ_FLAG_HIDDEN)) return;

    lv_indev_t *indev = lv_indev_active();
    if (!indev) return;
    lv_point_t p;
    lv_indev_get_point(indev, &p);
    int32_t dx = p.x - press_start_x;
    int32_t dy = p.y - press_start_y;
    if (dy < 0) dy = -dy;
    /* Swipe right reveals the inline delete confirmation. */
    if (dx > 56 && dx > dy) {
        swipe_consumed = true;
        row_show_confirm(row, true);
    }
}

static void contact_long_press_cb(lv_event_t *e)
{
    uint32_t idx = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    lv_obj_t *row = lv_event_get_current_target(e);
    lv_obj_t *confirm = lv_obj_get_child(row, 1);
    if (!lv_obj_has_flag(confirm, LV_OBJ_FLAG_HIDDEN)) return;
    swipe_consumed = true;
    rename_ask(idx);
}

/* Tap contact row: established -> conversation, pending -> key exchange */
static void contact_tap_cb(lv_event_t *e)
{
    uint32_t idx = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    if (idx >= g_app.contact_count) return;
    lv_obj_t *row = lv_event_get_current_target(e);
    lv_obj_t *confirm = lv_obj_get_child(row, 1);
    if (!lv_obj_has_flag(confirm, LV_OBJ_FLAG_HIDDEN)) return;
    if (swipe_consumed && idx == press_idx) {
        swipe_consumed = false;
        return;
    }

    contact_t *c = &g_app.contacts[idx];
    g_app.selected_contact_id = c->id;
    if (c->status == CONTACT_ESTABLISHED) {
        g_app.nav_back_screen = SCR_CONTACTS;
        if (c->unread_count > 0) {
            uint32_t unread = c->unread_count;
            c->unread_count = 0;
            if (!contacts_save()) c->unread_count = unread;
        }
        app_navigate_to(SCR_CONVERSATION);
        scr_conversation_refresh();
    } else {
        app_navigate_to(SCR_KEY_EXCHANGE);
        scr_key_exchange_refresh();
    }
}

static lv_obj_t *build_text_modal(lv_obj_t *scr, const char *title,
                                  const char *ta_name,
                                  const char *cancel_name,
                                  lv_obj_t **out_ta, lv_obj_t **out_ok,
                                  lv_obj_t **out_err,
                                  lv_event_cb_t ok_cb, lv_event_cb_t cancel_cb)
{
    lv_obj_t *modal = ui_modal_create(scr);
    lv_obj_t *card = ui_modal_card(modal, 300, 188, 56);

    lv_obj_t *prompt = lv_label_create(card);
    lv_label_set_text(prompt, title);
    lv_obj_set_style_text_color(prompt, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(prompt, &lv_font_montserrat_20, 0);
    lv_obj_set_pos(prompt, 14, 12);

    lv_obj_t *ta = ui_textarea_create(card, 272, 50, "Contact name", ta_name);
    lv_obj_set_pos(ta, 14, 44);
    lv_obj_set_style_text_font(ta, &lv_font_montserrat_20, 0);
    lv_obj_set_style_pad_ver(ta, 8, 0);
    lv_textarea_set_max_length(ta, MAX_NAME_LEN - 1);
    ui_textarea_attach(ta);

    lv_obj_t *err = lv_label_create(card);
    lv_label_set_text(err, "");
    lv_obj_set_style_text_color(err, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(err, &lv_font_montserrat_12, 0);
    lv_obj_set_width(err, 272);
    lv_obj_set_height(err, 16);
    lv_label_set_long_mode(err, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(err, 14, 98);
    ui_set_name(err, "contact_name_error");
    lv_obj_add_event_cb(ta, modal_text_changed_cb, LV_EVENT_VALUE_CHANGED, err);
    lv_obj_add_event_cb(ta, modal_text_changed_cb, LV_EVENT_CLICKED, err);
    lv_obj_add_event_cb(ta, modal_text_changed_cb, LV_EVENT_FOCUSED, err);

    lv_obj_t *cancel = ui_icon_button_create(card, LV_SYMBOL_CLOSE, 64, 44,
                                             0x424242, cancel_cb, NULL,
                                             cancel_name);
    lv_obj_set_pos(cancel, 14, 132);

    lv_obj_t *ok = ui_icon_button_create(card, LV_SYMBOL_OK, 64, 44,
                                         UI_COL_GREEN, ok_cb, NULL,
                                         "modal_ok_btn");
    lv_obj_set_pos(ok, 222, 132);

    *out_ta = ta;
    *out_ok = ok;
    *out_err = err;
    return modal;
}

void scr_contacts_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_CONTACTS] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_contacts");

    status_bar = ui_status_bar_create(scr);

    lv_obj_t *header = ui_header_create(scr, "Contacts");
    ui_back_button_create(header, contacts_back_cb);
    lv_obj_t *header_title = lv_obj_get_child(header, 0);
    if (header_title) lv_obj_align(header_title, LV_ALIGN_LEFT_MID, 56, 0);

    add_btn_hdr = ui_icon_button_create(header, LV_SYMBOL_PLUS, 44, 44,
                                        UI_COL_GREEN, add_contact_cb, NULL,
                                        "add_contact_btn");
    lv_obj_align(add_btn_hdr, LV_ALIGN_RIGHT_MID, -8, 0);

    lv_obj_t *nearby_btn = lv_button_create(header);
    lv_obj_set_size(nearby_btn, 88, 44);
    lv_obj_align(nearby_btn, LV_ALIGN_RIGHT_MID, -56, 0);
    lv_obj_set_style_bg_color(nearby_btn, lv_color_hex(UI_COL_CARD), 0);
    lv_obj_set_style_bg_opa(nearby_btn, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(nearby_btn, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_border_width(nearby_btn, 1, 0);
    lv_obj_set_style_radius(nearby_btn, 22, 0);
    lv_obj_set_style_shadow_width(nearby_btn, 0, 0);
    lv_obj_set_style_pad_all(nearby_btn, 0, 0);
    lv_obj_add_event_cb(nearby_btn, nearby_open_cb, LV_EVENT_CLICKED, NULL);
    ui_set_name(nearby_btn, "nearby_btn");
    lv_obj_t *nearby_lbl = lv_label_create(nearby_btn);
    lv_label_set_text(nearby_lbl, LV_SYMBOL_WIFI " Nearby");
    lv_obj_set_style_text_color(nearby_lbl, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(nearby_lbl, &lv_font_montserrat_14, 0);
    lv_obj_center(nearby_lbl);

    list_cont = lv_obj_create(scr);
    lv_obj_set_size(list_cont, DEVICE_HOR_RES,
                    DEVICE_VER_RES - UI_STATUS_H - UI_HEADER_H - UI_TAB_H);
    lv_obj_set_pos(list_cont, 0, UI_STATUS_H + UI_HEADER_H);
    lv_obj_set_style_bg_color(list_cont, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(list_cont, 0, 0);
    lv_obj_set_style_radius(list_cont, 0, 0);
    lv_obj_set_style_pad_all(list_cont, 8, 0);
    lv_obj_set_layout(list_cont, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(list_cont, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(list_cont, 8, 0);
    lv_obj_set_scrollbar_mode(list_cont, LV_SCROLLBAR_MODE_AUTO);
    lv_obj_set_scroll_dir(list_cont, LV_DIR_VER);
    ui_set_name(list_cont, "contacts_list");

    tab_bar = ui_tab_bar_create(scr, 0);

    name_modal = build_text_modal(scr, "New Contact", "contact_name_input",
                                  "modal_cancel_btn",
                                  &name_ta, &ok_btn_dialog, &name_error_lbl,
                                  add_contact_confirm_cb, cancel_add_cb);

    lv_obj_t *ren_ok = NULL;
    rename_modal = build_text_modal(scr, "Rename Contact", "rename_name_input",
                                    "rename_cancel_btn",
                                    &rename_ta, &ren_ok, &rename_error_lbl,
                                    rename_confirm_cb, rename_cancel_cb);
    if (rename_error_lbl) ui_set_name(rename_error_lbl, "contact_rename_error");

    delete_error_modal = ui_modal_create(scr);
    lv_obj_t *derror = ui_modal_card(delete_error_modal, 292, 132, 150);
    lv_obj_t *dt = lv_label_create(derror);
    lv_label_set_text(dt, "Delete failed");
    lv_obj_set_style_text_color(dt, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(dt, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(dt, 14, 10);
    lv_obj_t *dm = lv_label_create(derror);
    lv_label_set_text(dm, "Could not save the change. Check storage and try again.");
    lv_obj_set_style_text_color(dm, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(dm, &lv_font_montserrat_12, 0);
    lv_obj_set_size(dm, 264, 32);
    lv_label_set_long_mode(dm, LV_LABEL_LONG_WRAP);
    lv_obj_set_pos(dm, 14, 34);
    ui_set_name(dm, "contact_delete_error_msg");
    lv_obj_t *dok = ui_icon_button_create(derror, LV_SYMBOL_OK, 64, 44,
                                          UI_COL_GREEN, delete_error_ok_cb,
                                          NULL, "contact_delete_error_ok_btn");
    lv_obj_set_pos(dok, 214, 78);
}

void scr_contacts_refresh(void)
{
    if (!list_cont) return;
    ui_status_bar_refresh(status_bar);
    ui_tab_bar_refresh(tab_bar);
    ui_wipe_text_tree(list_cont);
    lv_obj_clean(list_cont);
    swipe_consumed = false;

    if (g_app.contact_count == 0) {
        lv_obj_t *lbl = lv_label_create(list_cont);
        lv_label_set_text(lbl,
                          "No contacts yet.\nTap + to create one, or the "
                          "Nearby button to add someone nearby.");
        lv_obj_set_style_text_color(lbl, lv_color_hex(0x888888), 0);
        lv_obj_set_style_text_font(lbl, &lv_font_montserrat_14, 0);
        lv_obj_set_style_text_line_space(lbl, 4, 0);
        lv_obj_set_style_text_align(lbl, LV_TEXT_ALIGN_CENTER, 0);
        lv_obj_set_width(lbl, LV_PCT(100));
        lv_obj_set_style_pad_top(lbl, 50, 0);
        return;
    }

    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        contact_t *c = &g_app.contacts[i];

        lv_obj_t *row = lv_obj_create(list_cont);
        lv_obj_set_size(row, LV_PCT(100), UI_ROW_H);
        lv_obj_set_style_bg_color(row, lv_color_hex(UI_COL_PANEL), 0);
        lv_obj_set_style_radius(row, 8, 0);
        lv_obj_set_style_border_width(row, 0, 0);
        lv_obj_set_style_pad_all(row, 0, 0);
        lv_obj_set_scrollbar_mode(row, LV_SCROLLBAR_MODE_OFF);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_add_flag(row, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_add_event_cb(row, contact_pressed_cb, LV_EVENT_PRESSED,
                            (void *)(uintptr_t)i);
        lv_obj_add_event_cb(row, contact_pressing_cb, LV_EVENT_PRESSING,
                            (void *)(uintptr_t)i);
        lv_obj_add_event_cb(row, contact_long_press_cb, LV_EVENT_LONG_PRESSED,
                            (void *)(uintptr_t)i);
        lv_obj_add_event_cb(row, contact_tap_cb, LV_EVENT_CLICKED,
                            (void *)(uintptr_t)i);
        ui_set_name_fmt(row, "contact_row:%s", c->name);

        /* ---- Normal row content (child 0) ---- */
        lv_obj_t *normal = lv_obj_create(row);
        lv_obj_set_size(normal, LV_PCT(100), LV_PCT(100));
        lv_obj_set_pos(normal, 0, 0);
        lv_obj_set_style_bg_opa(normal, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(normal, 0, 0);
        lv_obj_set_style_pad_all(normal, 0, 0);
        lv_obj_remove_flag(normal, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_remove_flag(normal, LV_OBJ_FLAG_CLICKABLE);
        ui_set_name(normal, "contact_normal");

        const char *status_text;
        lv_color_t status_color;
        const char *status_icon;
        switch (c->status) {
        case CONTACT_ESTABLISHED:
            status_text = "Established";
            status_color = lv_color_hex(UI_COL_GREEN_TXT);
            status_icon = LV_SYMBOL_OK;
            break;
        case CONTACT_PENDING_SENT:
            switch (app_contact_kex_state(c)) {
            case APP_KEX_QUEUED:
                status_text = "Key queued (not sent)";
                status_color = lv_color_hex(UI_COL_AMBER);
                status_icon = LV_SYMBOL_UPLOAD;
                break;
            case APP_KEX_SENDING:
                status_text = "Sending key...";
                status_color = lv_color_hex(UI_COL_YELLOW);
                status_icon = LV_SYMBOL_UPLOAD;
                break;
            default:
                status_text = "Waiting for key reply";
                status_color = lv_color_hex(UI_COL_AMBER);
                status_icon = LV_SYMBOL_DOWNLOAD;
                break;
            }
            break;
        case CONTACT_PENDING_RECEIVED:
            status_text = "Pending received";
            status_color = lv_color_hex(UI_COL_AMBER);
            status_icon = LV_SYMBOL_DOWNLOAD;
            break;
        default:
            status_text = "Unknown";
            status_color = lv_color_hex(0x888888);
            status_icon = "?";
        }

        lv_obj_t *ico = lv_label_create(normal);
        lv_label_set_text(ico, status_icon);
        lv_obj_set_style_text_color(ico, status_color, 0);
        lv_obj_set_style_text_font(ico, &lv_font_montserrat_20, 0);
        lv_obj_set_pos(ico, 12, 24);

        if (c->unread_count > 0) {
            lv_obj_t *badge = lv_label_create(normal);
            char btxt[12];
            if (c->unread_count > 99) snprintf(btxt, sizeof(btxt), "99+");
            else snprintf(btxt, sizeof(btxt), "%u", (unsigned)c->unread_count);
            lv_label_set_text(badge, btxt);
            lv_obj_set_style_text_color(badge, lv_color_white(), 0);
            lv_obj_set_style_text_font(badge, &lv_font_montserrat_10, 0);
            lv_obj_set_style_bg_color(badge, lv_color_hex(UI_COL_RED), 0);
            lv_obj_set_style_bg_opa(badge, LV_OPA_COVER, 0);
            lv_obj_set_style_radius(badge, 10, 0);
            lv_obj_set_style_pad_hor(badge, 5, 0);
            lv_obj_set_style_pad_ver(badge, 1, 0);
            lv_obj_set_style_text_align(badge, LV_TEXT_ALIGN_CENTER, 0);
            lv_obj_set_pos(badge, 24, 4);
            ui_set_name_fmt(badge, "contact_unread:%s", c->name);
        }

        lv_obj_t *name = lv_label_create(normal);
        lv_label_set_text(name, c->name);
        lv_obj_set_style_text_color(name, lv_color_white(), 0);
        lv_obj_set_style_text_font(name, &lv_font_montserrat_16, 0);
        lv_obj_set_width(name, 236);
        lv_label_set_long_mode(name, LV_LABEL_LONG_DOT);
        lv_obj_set_height(name, 22);
        lv_obj_set_pos(name, 42, 8);
        ui_set_name_fmt(name, "contact_name:%s", c->name);

        lv_obj_t *sub = lv_label_create(normal);
        lv_label_set_text(sub, status_text);
        lv_obj_set_style_text_color(sub, status_color, 0);
        lv_obj_set_style_text_font(sub, &lv_font_montserrat_14, 0);
        lv_obj_set_width(sub, 236);
        lv_label_set_long_mode(sub, LV_LABEL_LONG_DOT);
        lv_obj_set_height(sub, 18);
        lv_obj_set_pos(sub, 42, 40);
        ui_set_name_fmt(sub, "contact_status:%s", c->name);

        /* ---- Inline delete confirmation (child 1, hidden) ---- */
        lv_obj_t *confirm = lv_obj_create(row);
        lv_obj_set_size(confirm, LV_PCT(100), LV_PCT(100));
        lv_obj_set_pos(confirm, 0, 0);
        lv_obj_set_style_bg_color(confirm, lv_color_hex(0x3A1824), 0);
        lv_obj_set_style_bg_opa(confirm, LV_OPA_COVER, 0);
        lv_obj_set_style_border_width(confirm, 0, 0);
        lv_obj_set_style_radius(confirm, 8, 0);
        lv_obj_set_style_pad_all(confirm, 0, 0);
        lv_obj_remove_flag(confirm, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_remove_flag(confirm, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_add_flag(confirm, LV_OBJ_FLAG_HIDDEN);
        ui_set_name(confirm, "contact_confirm");

        lv_obj_t *prompt = lv_label_create(confirm);
        char ptxt[MAX_NAME_LEN + 12];
        snprintf(ptxt, sizeof(ptxt), "Delete %s?", c->name);
        lv_label_set_text(prompt, ptxt);
        lv_obj_set_style_text_color(prompt, lv_color_white(), 0);
        lv_obj_set_style_text_font(prompt, &lv_font_montserrat_16, 0);
        lv_obj_set_width(prompt, 188);
        lv_label_set_long_mode(prompt, LV_LABEL_LONG_DOT);
        lv_obj_set_height(prompt, 22);
        lv_obj_set_pos(prompt, 10, 23);
        ui_set_name(prompt, "inline_delete_prompt");

        lv_obj_t *cancel = ui_icon_button_create(confirm, LV_SYMBOL_CLOSE, 44, 44,
                                                 0x424242, inline_cancel_cb, NULL,
                                                 "inline_delete_cancel_btn");
        lv_obj_set_pos(cancel, 206, 12);

        lv_obj_t *del = ui_icon_button_create(confirm, LV_SYMBOL_TRASH, 44, 44,
                                              UI_COL_RED, inline_delete_cb,
                                              (void *)(uintptr_t)i,
                                              "inline_delete_confirm_btn");
        lv_obj_set_pos(del, 254, 12);
    }
}

lv_obj_t *scr_contacts_get_add_btn(void) { return add_btn_hdr; }
lv_obj_t *scr_contacts_get_name_ta(void) { return name_ta; }
lv_obj_t *scr_contacts_get_name_ok_btn(void) { return ok_btn_dialog; }

void scr_contacts_destroy(void)
{
    if (g_app.screens[SCR_CONTACTS]) {
        ui_wipe_text_tree(g_app.screens[SCR_CONTACTS]);
        lv_obj_delete(g_app.screens[SCR_CONTACTS]);
        g_app.screens[SCR_CONTACTS] = NULL;
    }
    status_bar = NULL;
    tab_bar = NULL;
    list_cont = NULL;
    name_modal = NULL;
    name_ta = NULL;
    add_btn_hdr = NULL;
    ok_btn_dialog = NULL;
    name_error_lbl = NULL;
    rename_modal = NULL;
    rename_ta = NULL;
    rename_error_lbl = NULL;
    rename_contact_id = 0;
    delete_error_modal = NULL;
    press_start_x = 0;
    press_start_y = 0;
    press_idx = 0;
    swipe_consumed = false;
}
