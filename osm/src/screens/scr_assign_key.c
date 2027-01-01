/**
 * Assign Key Screen — Let user assign an incoming pubkey to a contact.
 */
#include "scr_assign_key.h"
#include "scr_contacts.h"
#include "scr_key_exchange.h"
#include "ui_common.h"
#include "../app.h"
#include "../data/contacts.h"
#include "../crypto.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *ak_status_bar;
static lv_obj_t *body;
static lv_obj_t *info_lbl;
static lv_obj_t *key_display;
static lv_obj_t *contact_list;
static lv_obj_t *new_contact_modal;
static lv_obj_t *name_ta;
static lv_obj_t *badge_lbl;
static lv_obj_t *new_contact_error_lbl;
static lv_obj_t *new_contact_ok_btn;   /* "Create" in new contact dialog */
static lv_obj_t *new_contact_btn;

static uint32_t current_pending_idx;

static void info_lbl_set_storage_error(void)
{
    if (info_lbl)
        lv_label_set_text(info_lbl, "Storage error - key assignment not saved");
}

static void back_cb(lv_event_t *e)
{
    (void)e;
    app_navigate_to(SCR_CONTACTS);
    scr_contacts_refresh();
}

static void assign_to_contact_cb(lv_event_t *e)
{
    uint32_t contact_id = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    if (current_pending_idx >= g_app.pending_key_count) return;

    /* Rows are rebuilt on contact changes, but revalidate by stable contact ID
     * and status so a stale button cannot overwrite an already-established
     * contact key (e.g. after a nearby upgrade while this screen was open). */
    contact_t *c = contacts_find_by_id(contact_id);
    if (!c) {
        scr_assign_key_refresh();
        return;
    }
    if (c->status != CONTACT_PENDING_SENT) {
        current_pending_idx = 0;
        scr_assign_key_refresh();
        return;
    }
    const char *pubkey = g_app.pending_keys[current_pending_idx].pubkey_b64;
    char old_pubkey[MAX_KEY_LEN];
    snprintf(old_pubkey, sizeof(old_pubkey), "%s", c->public_key);
    contact_status_t old_status = c->status;

    strncpy(c->public_key, pubkey, MAX_KEY_LEN - 1);
    c->public_key[MAX_KEY_LEN - 1] = '\0';
    c->status = CONTACT_ESTABLISHED;
    ui_busy_show("Saving contact...");
    if (!contacts_save()) {
        snprintf(c->public_key, sizeof(c->public_key), "%s", old_pubkey);
        c->status = old_status;
        ui_busy_hide();
        info_lbl_set_storage_error();
        return;
    }

    char ctx[128];
    snprintf(ctx, sizeof(ctx), "KEX assigned to %s -> ESTABLISHED", c->name);
    app_log(ctx, pubkey);

    app_pending_key_remove(current_pending_idx);
    if (!app_pending_keys_save()) {
        app_log("KeyExchange", "Could not persist pending-key removal");
        /* Roll the contact assignment back so the pending key and contact
         * state stay consistent; both must commit or neither does. */
        snprintf(c->public_key, sizeof(c->public_key), "%s", old_pubkey);
        c->status = old_status;
        if (!contacts_save()) {
            app_log("KeyExchange", "Rollback contact save failed; reloading");
            if (!contacts_load()) {
                ui_busy_hide();
                app_vault_fail_closed(
                    "Key assignment contact rollback failed; locking fail-closed");
                return;
            }
        }
        if (!app_pending_keys_load()) {
            ui_busy_hide();
            app_vault_fail_closed(
                "Pending-key rollback failed; locking fail-closed");
            return;
        }
        ui_busy_hide();
        scr_assign_key_refresh();
        info_lbl_set_storage_error();
        return;
    }
    ui_busy_hide();

    if (g_app.pending_key_count > 0) {
        current_pending_idx = 0;
        scr_assign_key_refresh();
    } else {
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
    }
}

static void new_contact_changed_cb(lv_event_t *e)
{
    lv_obj_t *err = (lv_obj_t *)lv_event_get_user_data(e);
    if (err) lv_label_set_text(err, "");
}

static void show_new_contact_cb(lv_event_t *e)
{
    (void)e;
    lv_textarea_set_text(name_ta, "");
    app_capacity_t cap;
    app_capacity_get(APP_CAP_CONTACTS, &cap);
    if (new_contact_error_lbl) {
        if (app_capacity_is_full(&cap))
            lv_label_set_text_fmt(new_contact_error_lbl,
                                  "Contacts full (%u) - delete one first",
                                  (unsigned)cap.total);
        else if (app_capacity_near_full(&cap))
            lv_label_set_text_fmt(new_contact_error_lbl,
                                  "Near full (%u left) - delete old contacts",
                                  (unsigned)(cap.total - cap.used));
        else
            lv_label_set_text(new_contact_error_lbl, "");
    }
    ui_modal_open(new_contact_modal);
}

static void cancel_new_cb(lv_event_t *e)
{
    (void)e;
    ui_keyboard_hide();
    ui_modal_close(new_contact_modal);
}

static void confirm_new_cb(lv_event_t *e)
{
    (void)e;
    const char *name = lv_textarea_get_text(name_ta);
    if (!contact_valid_name(name)) {
        lv_label_set_text(new_contact_error_lbl,
                          "Use 1-63 chars without quotes or \\");
        return;
    }
    if (current_pending_idx >= g_app.pending_key_count) {
        lv_label_set_text(new_contact_error_lbl, "No pending key");
        return;
    }

    const char *pubkey = g_app.pending_keys[current_pending_idx].pubkey_b64;

    if (contacts_find_by_name(name)) {
        lv_label_set_text(new_contact_error_lbl, "Name already exists");
        return;
    }
    contact_t *c = contacts_add(name);
    if (!c) {
        app_capacity_t cap;
        app_capacity_get(APP_CAP_CONTACTS, &cap);
        lv_label_set_text_fmt(new_contact_error_lbl,
                              "Contacts full (%u) - delete one first",
                              (unsigned)cap.total);
        return;
    }
    strncpy(c->public_key, pubkey, MAX_KEY_LEN - 1);
    c->public_key[MAX_KEY_LEN - 1] = '\0';
    c->status = CONTACT_PENDING_RECEIVED;
    ui_busy_show("Saving contact...");
    if (!contacts_save()) {
        contacts_delete(c->id);
        ui_busy_hide();
        lv_label_set_text(new_contact_error_lbl, "Storage error - contact not saved");
        return;
    }

    char ctx[128];
    snprintf(ctx, sizeof(ctx), "KEX -> new contact '%s' (PENDING_RECEIVED)", name);
    app_log(ctx, pubkey);

    app_pending_key_remove(current_pending_idx);
    if (!app_pending_keys_save()) {
        app_log("KeyExchange", "Could not persist pending-key removal");
        /* Remove the just-created contact again so contact and pending-key
         * state stay consistent; both must commit or neither does. */
        contacts_delete(c->id);
        if (!contacts_save()) {
            app_log("KeyExchange", "Rollback contact save failed; reloading");
            if (!contacts_load()) {
                ui_busy_hide();
                lv_label_set_text(new_contact_error_lbl,
                                  "Storage error - key not assigned");
                app_vault_fail_closed(
                    "Key assignment contact rollback failed; locking fail-closed");
                return;
            }
        }
        if (!app_pending_keys_load()) {
            ui_busy_hide();
            lv_label_set_text(new_contact_error_lbl,
                              "Storage error - key not assigned");
            app_vault_fail_closed(
                "Pending-key rollback failed; locking fail-closed");
            return;
        }
        g_app.storage_error = true;
        ui_busy_hide();
        lv_label_set_text(new_contact_error_lbl,
                          "Storage error - key not assigned");
        return;
    }
    ui_busy_hide();

    ui_keyboard_hide();
    ui_modal_close(new_contact_modal);

    g_app.selected_contact_id = c->id;
    app_navigate_to(SCR_KEY_EXCHANGE);
    scr_key_exchange_refresh();
}

static void dismiss_cb(lv_event_t *e)
{
    (void)e;
    if (current_pending_idx >= g_app.pending_key_count) return;
    app_pending_key_remove(current_pending_idx);
    if (!app_pending_keys_save()) {
        app_log("KeyExchange", "Could not persist pending-key dismissal");
        if (!app_pending_keys_load()) {
            app_vault_fail_closed(
                "Pending key rollback failed; locking fail-closed");
            return;
        }
        current_pending_idx = 0;
        g_app.storage_error = true;
        scr_assign_key_refresh();
        info_lbl_set_storage_error();
        return;
    }
    current_pending_idx = 0;
    ui_status_bar_refresh_all();
    if (g_app.pending_key_count > 0) {
        scr_assign_key_refresh();
    } else {
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
    }
}

static void later_cb(lv_event_t *e)
{
    (void)e;
    app_navigate_to(SCR_CONTACTS);
    scr_contacts_refresh();
}

void scr_assign_key_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_ASSIGN_KEY] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_assign_key");

    /* Status bar */
    ak_status_bar = ui_status_bar_create(scr);

    /* Header (below status bar) */
    lv_obj_t *header = ui_header_create(scr, "Assign Key");

    ui_back_button_create(header, back_cb);

    badge_lbl = lv_label_create(header);
    lv_label_set_text(badge_lbl, "");
    lv_obj_set_style_text_color(badge_lbl, lv_color_hex(UI_COL_AMBER), 0);
    lv_obj_set_style_text_font(badge_lbl, &lv_font_montserrat_14, 0);
    lv_obj_align(badge_lbl, LV_ALIGN_RIGHT_MID, -10, 0);
    ui_set_name(badge_lbl, "assign_badge");

    /* Body */
    body = lv_obj_create(scr);
    lv_obj_set_size(body, DEVICE_HOR_RES, DEVICE_VER_RES - UI_STATUS_H - UI_HEADER_H);
    lv_obj_set_pos(body, 0, UI_STATUS_H + UI_HEADER_H);
    lv_obj_set_style_bg_color(body, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(body, 0, 0);
    lv_obj_set_style_radius(body, 0, 0);
    lv_obj_set_style_pad_all(body, 10, 0);
    lv_obj_set_layout(body, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(body, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(body, 8, 0);
    lv_obj_set_scrollbar_mode(body, LV_SCROLLBAR_MODE_OFF);

    info_lbl = lv_label_create(body);
    lv_obj_set_style_text_color(info_lbl, lv_color_hex(0xBBBBBB), 0);
    lv_obj_set_style_text_font(info_lbl, &lv_font_montserrat_14, 0);
    lv_obj_set_style_text_line_space(info_lbl, 3, 0);
    lv_obj_set_width(info_lbl, DEVICE_HOR_RES - 20);
    lv_label_set_long_mode(info_lbl, LV_LABEL_LONG_WRAP);
    ui_set_name(info_lbl, "assign_info");

    key_display = lv_label_create(body);
    lv_obj_set_style_text_color(key_display, lv_color_hex(UI_COL_GREEN_TXT), 0);
    lv_obj_set_style_text_font(key_display, &lv_font_montserrat_12, 0);
    lv_obj_set_width(key_display, DEVICE_HOR_RES - 20);
    lv_label_set_long_mode(key_display, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_bg_color(key_display, lv_color_hex(UI_COL_INPUT_BG), 0);
    lv_obj_set_style_bg_opa(key_display, LV_OPA_COVER, 0);
    lv_obj_set_style_pad_all(key_display, 10, 0);
    lv_obj_set_style_radius(key_display, 8, 0);

    contact_list = lv_obj_create(body);
    lv_obj_set_width(contact_list, DEVICE_HOR_RES - 20);
    lv_obj_set_flex_grow(contact_list, 1);
    lv_obj_set_style_bg_opa(contact_list, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(contact_list, 0, 0);
    lv_obj_set_style_pad_all(contact_list, 0, 0);
    lv_obj_set_layout(contact_list, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(contact_list, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(contact_list, 8, 0);
    lv_obj_set_scrollbar_mode(contact_list, LV_SCROLLBAR_MODE_AUTO);
    ui_set_name(contact_list, "assign_contact_list");

    /* New contact modal (hidden by default) */
    new_contact_modal = ui_modal_create(scr);
    lv_obj_t *card = ui_modal_card(new_contact_modal, 300, 188, 56);

    lv_obj_t *prompt = lv_label_create(card);
    lv_label_set_text(prompt, "New Contact");
    lv_obj_set_style_text_color(prompt, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(prompt, &lv_font_montserrat_20, 0);
    lv_obj_set_pos(prompt, 14, 12);

    name_ta = ui_textarea_create(card, 272, 50, "Contact name",
                                 "assign_contact_name_input");
    lv_obj_set_pos(name_ta, 14, 44);
    lv_obj_set_style_text_font(name_ta, &lv_font_montserrat_20, 0);
    lv_obj_set_style_pad_ver(name_ta, 8, 0);
    lv_textarea_set_max_length(name_ta, MAX_NAME_LEN - 1);
    ui_textarea_attach(name_ta);

    new_contact_error_lbl = lv_label_create(card);
    lv_label_set_text(new_contact_error_lbl, "");
    lv_obj_set_style_text_color(new_contact_error_lbl, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(new_contact_error_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(new_contact_error_lbl, 272);
    lv_obj_set_height(new_contact_error_lbl, 16);
    lv_label_set_long_mode(new_contact_error_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(new_contact_error_lbl, 14, 98);
    ui_set_name(new_contact_error_lbl, "assign_new_error");
    lv_obj_add_event_cb(name_ta, new_contact_changed_cb, LV_EVENT_VALUE_CHANGED,
                        new_contact_error_lbl);
    lv_obj_add_event_cb(name_ta, new_contact_changed_cb, LV_EVENT_CLICKED,
                        new_contact_error_lbl);
    lv_obj_add_event_cb(name_ta, new_contact_changed_cb, LV_EVENT_FOCUSED,
                        new_contact_error_lbl);

    lv_obj_t *cancel_btn = ui_icon_button_create(card, LV_SYMBOL_CLOSE, 64, 44,
                                                 0x424242, cancel_new_cb, NULL,
                                                 "assign_cancel_btn");
    lv_obj_set_pos(cancel_btn, 14, 132);

    new_contact_ok_btn = ui_icon_button_create(card, LV_SYMBOL_OK, 64, 44,
                                               UI_COL_GREEN, confirm_new_cb, NULL,
                                               "assign_create_btn");
    lv_obj_set_pos(new_contact_ok_btn, 222, 132);
}

void scr_assign_key_refresh_if_active(void)
{
    if (g_app.current_screen == SCR_ASSIGN_KEY)
        scr_assign_key_refresh();
}

void scr_assign_key_refresh(void)
{
    if (!contact_list) return;
    ui_status_bar_refresh(ak_status_bar);
    ui_wipe_text_tree(contact_list);
    lv_obj_clean(contact_list);

    if (g_app.pending_key_count == 0) {
        lv_label_set_text(info_lbl, "No pending keys.");
        ui_wipe_text_tree(key_display);
        lv_label_set_text(key_display, "");
        lv_label_set_text(badge_lbl, "");
        new_contact_btn = NULL;
        return;
    }

    current_pending_idx = 0;
    const pending_key_t *pk = &g_app.pending_keys[current_pending_idx];

    lv_label_set_text_fmt(badge_lbl, "%u/%u keys",
                          (unsigned)g_app.pending_key_count,
                          (unsigned)MAX_PENDING_KEYS);

    {
        app_capacity_t kcap;
        app_capacity_get(APP_CAP_PENDING_KEYS, &kcap);
        if (app_capacity_is_full(&kcap)) {
            lv_label_set_text_fmt(info_lbl,
                "Pending key queue full (%u/%u) - assign or dismiss keys "
                "before new keys can arrive.",
                (unsigned)kcap.used, (unsigned)kcap.total);
        } else if (app_capacity_near_full(&kcap)) {
            lv_label_set_text_fmt(info_lbl,
                "Pending key queue %u/%u (%u left) - assign or dismiss keys.",
                (unsigned)kcap.used, (unsigned)kcap.total,
                (unsigned)(kcap.total - kcap.used));
        } else {
            lv_label_set_text(info_lbl,
                "Received a public key. Assign it to a pending contact "
                "or create a new one:");
        }
    }
    lv_label_set_text_fmt(key_display, "Key: %s", pk->pubkey_b64);

    bool has_pending = false;
    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        contact_t *c = &g_app.contacts[i];
        if (c->status != CONTACT_PENDING_SENT) continue;
        has_pending = true;

        lv_obj_t *btn = lv_button_create(contact_list);
        lv_obj_set_size(btn, LV_PCT(100), 52);
        lv_obj_set_style_bg_color(btn, lv_color_hex(UI_COL_PANEL), 0);
        lv_obj_set_style_radius(btn, 8, 0);
        lv_obj_set_style_shadow_width(btn, 0, 0);
        lv_obj_set_style_pad_left(btn, 10, 0);
        lv_obj_add_event_cb(btn, assign_to_contact_cb, LV_EVENT_CLICKED,
                            (void *)(uintptr_t)c->id);
        ui_set_name_fmt(btn, "assign:%s", c->name);

        lv_obj_t *ico = lv_label_create(btn);
        lv_label_set_text(ico, LV_SYMBOL_UPLOAD);
        lv_obj_set_style_text_color(ico, lv_color_hex(UI_COL_YELLOW), 0);
        lv_obj_set_style_text_font(ico, &lv_font_montserrat_16, 0);
        lv_obj_align(ico, LV_ALIGN_LEFT_MID, 0, 0);

        lv_obj_t *lbl = lv_label_create(btn);
        lv_label_set_text_fmt(lbl, "%s (awaiting reply)", c->name);
        lv_obj_set_style_text_color(lbl, lv_color_white(), 0);
        lv_obj_set_style_text_font(lbl, &lv_font_montserrat_14, 0);
        lv_obj_set_width(lbl, 256);
        lv_label_set_long_mode(lbl, LV_LABEL_LONG_DOT);
        lv_obj_set_height(lbl, 20);
        lv_obj_align(lbl, LV_ALIGN_LEFT_MID, 28, 0);
    }

    if (!has_pending) {
        lv_obj_t *lbl = lv_label_create(contact_list);
        lv_label_set_text(lbl, "No pending contacts.");
        lv_obj_set_style_text_color(lbl, lv_color_hex(0x888888), 0);
        lv_obj_set_style_text_font(lbl, &lv_font_montserrat_14, 0);
    }

    /* "Create New Contact" button */
    new_contact_btn = ui_button_create(contact_list, LV_SYMBOL_PLUS " Create New Contact",
                                       300, 52, UI_COL_GREEN,
                                       show_new_contact_cb, NULL);
    ui_button_set_font(new_contact_btn, &lv_font_montserrat_16);
    ui_set_name(new_contact_btn, "assign_new_contact_btn");

    /* Dismiss this pending key without assigning it (frees a queue slot). */
    lv_obj_t *dismiss_btn = ui_button_create(contact_list, "Dismiss Key",
                                             300, 46, 0x424242,
                                             dismiss_cb, NULL);
    ui_set_name(dismiss_btn, "assign_dismiss_btn");

    /* "Later" button */
    lv_obj_t *later_btn = ui_button_create(contact_list, "Later", 300, 46,
                                           0x424242, later_cb, NULL);
    ui_set_name(later_btn, "assign_later_btn");
}

lv_obj_t *scr_assign_key_get_contact_list(void) { return contact_list; }
lv_obj_t *scr_assign_key_get_name_ta(void) { return name_ta; }
lv_obj_t *scr_assign_key_get_name_ok_btn(void) { return new_contact_ok_btn; }
lv_obj_t *scr_assign_key_get_new_contact_btn(void) { return new_contact_btn; }

void scr_assign_key_destroy(void)
{
    if (g_app.screens[SCR_ASSIGN_KEY]) {
        ui_wipe_text_tree(g_app.screens[SCR_ASSIGN_KEY]);
        lv_obj_delete(g_app.screens[SCR_ASSIGN_KEY]);
        g_app.screens[SCR_ASSIGN_KEY] = NULL;
    }
    ak_status_bar = NULL;
    body = NULL;
    info_lbl = NULL;
    key_display = NULL;
    contact_list = NULL;
    new_contact_modal = NULL;
    name_ta = NULL;
    badge_lbl = NULL;
    new_contact_error_lbl = NULL;
    new_contact_ok_btn = NULL;
    new_contact_btn = NULL;
    current_pending_idx = 0;
}
