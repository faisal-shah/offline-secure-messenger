/**
 * Password Manager entry screen — view mode (long-press a field/send icon to
 * type it as HID keyboard input) and edit mode (rename/delete entry, add /
 * edit / delete typed fields). All changes persist immediately to the
 * encrypted vault tier; RAM is wiped on lock via app_clear_vault() and
 * refresh() reset.
 */
#include "scr_pm_entry.h"
#include "scr_passwords.h"
#include "ui_common.h"
#include "../app.h"
#include "../data/passwords.h"
#include "../security/secure_storage.h"
#include "../hal/hal_log.h"
#include "../hal/hal_hid.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *status_bar;
static lv_obj_t *content;
static lv_obj_t *status_lbl;
static lv_obj_t *edit_btn;
static lv_obj_t *done_btn;

/* Field editor modal */
static lv_obj_t *field_modal;
static lv_obj_t *field_card;
static lv_obj_t *field_title_lbl;
static lv_obj_t *field_q_caption;
static lv_obj_t *field_q_ta;
static lv_obj_t *field_v_caption;
static lv_obj_t *field_v_ta;
static lv_obj_t *field_error_lbl;
static lv_obj_t *field_cancel_btn;
static lv_obj_t *field_save_btn;

/* Type picker modal */
static lv_obj_t *type_modal;

/* Rename modal */
static lv_obj_t *rename_modal;
static lv_obj_t *rename_ta;
static lv_obj_t *rename_error_lbl;

/* Delete entry modal */
static lv_obj_t *delete_modal;
static lv_obj_t *delete_prompt_lbl;

static uint32_t s_entry_id;
static bool     s_editing;
static int      s_edit_field_idx = -1;
static pm_field_type_t s_edit_field_type = PM_FIELD_EMAIL;

static void wipe_ta_set(lv_obj_t *ta, const char *text)
{
    if (!ta) return;
    char *old = (char *)lv_textarea_get_text(ta);
    if (old) {
        for (size_t i = 0; old[i]; i++) old[i] = '*';
    }
    lv_textarea_set_text(ta, text ? text : "");
}

static bool has_visible_text(const char *s)
{
    if (!s || !s[0]) return false;
    for (size_t i = 0; s[i]; i++) {
        if (s[i] != ' ') return true;
    }
    return false;
}

static void set_status_msg(const char *msg, uint32_t color)
{
    if (!status_lbl) return;
    lv_label_set_text(status_lbl, msg ? msg : "");
    lv_obj_set_style_text_color(status_lbl, lv_color_hex(color), 0);
}

static void set_mode_hint(void)
{
    if (s_editing)
        set_status_msg("Editing entry - changes save immediately",
                       UI_COL_MUTED);
    else
        set_status_msg("Long-press a field to type it on a host.",
                       UI_COL_MUTED);
}

static void wipe_field_modal_inputs(void)
{
    wipe_ta_set(field_q_ta, "");
    wipe_ta_set(field_v_ta, "");
    if (field_error_lbl) lv_label_set_text(field_error_lbl, "");
}

static void wipe_all_modal_inputs(void)
{
    wipe_field_modal_inputs();
    wipe_ta_set(rename_ta, "");
    if (rename_error_lbl) lv_label_set_text(rename_error_lbl, "");
    if (delete_prompt_lbl) lv_label_set_text(delete_prompt_lbl, "");
}

static void field_modal_close(void)
{
    wipe_field_modal_inputs();
    ui_keyboard_hide();
    ui_modal_close(field_modal);
}

static void back_cb(lv_event_t *e)
{
    (void)e;
    ui_keyboard_hide();
    wipe_all_modal_inputs();
    ui_modal_close(field_modal);
    ui_modal_close(type_modal);
    ui_modal_close(rename_modal);
    ui_modal_close(delete_modal);
    s_entry_id = 0;
    s_editing = false;
    s_edit_field_idx = -1;
    app_navigate_to(SCR_PASSWORDS);
    scr_passwords_refresh();
}

static void edit_cb(lv_event_t *e)
{
    (void)e;
    s_editing = true;
    scr_pm_entry_refresh();
}

static void done_cb(lv_event_t *e)
{
    (void)e;
    s_editing = false;
    scr_pm_entry_refresh();
}

static void field_text_changed_cb(lv_event_t *e)
{
    (void)e;
    if (field_error_lbl) lv_label_set_text(field_error_lbl, "");
}

static void rename_text_changed_cb(lv_event_t *e)
{
    (void)e;
    if (rename_error_lbl) lv_label_set_text(rename_error_lbl, "");
}

static void open_field_editor(pm_field_type_t type, int idx,
                              const pm_field_t *existing)
{
    s_edit_field_idx = idx;
    s_edit_field_type = type;
    bool is_sq = (type == PM_FIELD_SECURITY_QUESTION);
    bool is_secret = (type == PM_FIELD_PASSWORD || type == PM_FIELD_PIN ||
                      type == PM_FIELD_SECURITY_QUESTION);

    char title[64];
    snprintf(title, sizeof(title), "%s %s",
             idx < 0 ? "Add" : "Edit", pm_field_type_name(type));
    lv_label_set_text(field_title_lbl, title);
    lv_textarea_set_password_mode(field_v_ta, is_secret);
    lv_textarea_set_password_mode(field_q_ta, false);
    lv_textarea_set_max_length(field_q_ta, MAX_PM_LABEL_LEN - 1);
    lv_textarea_set_max_length(field_v_ta, MAX_PM_VALUE_LEN - 1);

    const char *placeholder = "Value";
    switch (type) {
    case PM_FIELD_EMAIL: placeholder = "Email address"; break;
    case PM_FIELD_USERNAME: placeholder = "Username"; break;
    case PM_FIELD_PASSWORD: placeholder = "Password"; break;
    case PM_FIELD_PIN: placeholder = "PIN code"; break;
    case PM_FIELD_SECURITY_QUESTION: placeholder = "Answer"; break;
    case PM_FIELD_NOTE: placeholder = "Note"; break;
    default: break;
    }
    lv_textarea_set_placeholder_text(field_v_ta, placeholder);
    lv_textarea_set_placeholder_text(field_q_ta, "Security question");

    if (field_error_lbl) lv_label_set_text(field_error_lbl, "");
    if (is_sq) {
        lv_obj_clear_flag(field_q_caption, LV_OBJ_FLAG_HIDDEN);
        lv_obj_clear_flag(field_q_ta, LV_OBJ_FLAG_HIDDEN);
        lv_obj_set_size(field_card, 300, 230);
        lv_obj_align(field_card, LV_ALIGN_TOP_MID, 0, 10);
        lv_obj_set_pos(field_title_lbl, 14, 10);
        lv_obj_set_pos(field_q_caption, 14, 34);
        lv_obj_set_pos(field_q_ta, 14, 48);
        lv_obj_set_size(field_q_ta, 272, 38);
        lv_label_set_text(field_v_caption, "Answer");
        lv_obj_set_pos(field_v_caption, 14, 92);
        lv_obj_set_pos(field_v_ta, 14, 106);
        lv_obj_set_size(field_v_ta, 272, 38);
        lv_obj_set_pos(field_error_lbl, 14, 148);
        lv_obj_set_pos(field_cancel_btn, 14, 172);
        lv_obj_set_pos(field_save_btn, 222, 172);
    } else {
        lv_obj_add_flag(field_q_caption, LV_OBJ_FLAG_HIDDEN);
        lv_obj_add_flag(field_q_ta, LV_OBJ_FLAG_HIDDEN);
        lv_obj_set_size(field_card, 300, 194);
        lv_obj_align(field_card, LV_ALIGN_TOP_MID, 0, 24);
        lv_obj_set_pos(field_title_lbl, 14, 10);
        lv_label_set_text(field_v_caption, "Value");
        lv_obj_set_pos(field_v_caption, 14, 34);
        lv_obj_set_pos(field_v_ta, 14, 48);
        lv_obj_set_size(field_v_ta, 272, 44);
        lv_obj_set_pos(field_error_lbl, 14, 100);
        lv_obj_set_pos(field_cancel_btn, 14, 132);
        lv_obj_set_pos(field_save_btn, 222, 132);
    }

    if (existing) {
        if (is_sq) {
            wipe_ta_set(field_q_ta, existing->label);
            wipe_ta_set(field_v_ta, existing->value);
        } else {
            wipe_ta_set(field_q_ta, "");
            wipe_ta_set(field_v_ta, existing->value);
        }
    } else {
        wipe_ta_set(field_q_ta, "");
        wipe_ta_set(field_v_ta, "");
    }
    ui_modal_open(field_modal);
}

static void add_field_cb(lv_event_t *e)
{
    (void)e;
    pm_entry_t *entry = passwords_find(s_entry_id);
    if (!entry) return;
    if (entry->field_count >= MAX_PM_FIELDS) {
        char msg[48];
        snprintf(msg, sizeof(msg), "Field limit reached (%u)",
                 (unsigned)MAX_PM_FIELDS);
        set_status_msg(msg, UI_COL_RED);
        return;
    }
    ui_modal_open(type_modal);
}

static void type_pick_cb(lv_event_t *e)
{
    pm_field_type_t type = (pm_field_type_t)(intptr_t)lv_event_get_user_data(e);
    ui_modal_close(type_modal);
    open_field_editor(type, -1, NULL);
}

static void type_cancel_cb(lv_event_t *e)
{
    (void)e;
    ui_modal_close(type_modal);
}

static void field_save_cb(lv_event_t *e)
{
    (void)e;
    pm_entry_t *entry = passwords_find(s_entry_id);
    if (!entry) {
        field_modal_close();
        scr_pm_entry_refresh();
        return;
    }
    const char *q = lv_textarea_get_text(field_q_ta);
    const char *v = lv_textarea_get_text(field_v_ta);
    bool is_sq = (s_edit_field_type == PM_FIELD_SECURITY_QUESTION);
    if (is_sq) {
        if (!has_visible_text(q) || !has_visible_text(v)) {
            lv_label_set_text(field_error_lbl,
                              "Enter a security question and answer");
            return;
        }
    } else if (!has_visible_text(v)) {
        lv_label_set_text(field_error_lbl, "Enter a value");
        return;
    }

    bool ok;
    if (s_edit_field_idx < 0) {
        ok = passwords_add_field(s_entry_id, s_edit_field_type,
                                 is_sq ? q : NULL, v);
    } else {
        ok = passwords_update_field(s_entry_id,
                                    (uint32_t)s_edit_field_idx,
                                    is_sq ? q : NULL, v);
    }
    if (!ok) {
        lv_label_set_text(field_error_lbl,
                          s_edit_field_idx < 0
                              ? "Could not add field (limit reached?)"
                              : "Could not save field");
        return;
    }
    field_modal_close();
    scr_pm_entry_refresh();
}

static void field_cancel_cb(lv_event_t *e)
{
    (void)e;
    field_modal_close();
}

static void field_edit_cb(lv_event_t *e)
{
    uint32_t idx = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    pm_entry_t *entry = passwords_find(s_entry_id);
    if (!entry || idx >= entry->field_count) return;
    pm_field_t *f = &entry->fields[idx];
    open_field_editor((pm_field_type_t)f->type, (int)idx, f);
}

static void field_delete_cb(lv_event_t *e)
{
    uint32_t idx = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    if (!passwords_delete_field(s_entry_id, idx)) {
        scr_pm_entry_refresh();
        set_status_msg("Could not delete field", UI_COL_RED);
        return;
    }
    scr_pm_entry_refresh();
}

static void rename_open_cb(lv_event_t *e)
{
    (void)e;
    pm_entry_t *entry = passwords_find(s_entry_id);
    if (!entry) return;
    wipe_ta_set(rename_ta, entry->title);
    if (rename_error_lbl) lv_label_set_text(rename_error_lbl, "");
    ui_modal_open(rename_modal);
}

static void rename_cancel_cb(lv_event_t *e)
{
    (void)e;
    wipe_ta_set(rename_ta, "");
    if (rename_error_lbl) lv_label_set_text(rename_error_lbl, "");
    ui_keyboard_hide();
    ui_modal_close(rename_modal);
}

static void rename_save_cb(lv_event_t *e)
{
    (void)e;
    const char *title = lv_textarea_get_text(rename_ta);
    if (!pm_valid_title(title)) {
        lv_label_set_text(rename_error_lbl,
                          "Use 1-47 visible chars, not only spaces");
        return;
    }
    if (!passwords_rename(s_entry_id, title)) {
        lv_label_set_text(rename_error_lbl, "Could not rename entry");
        return;
    }
    wipe_ta_set(rename_ta, "");
    lv_label_set_text(rename_error_lbl, "");
    ui_keyboard_hide();
    ui_modal_close(rename_modal);
    scr_pm_entry_refresh();
}

static void delete_open_cb(lv_event_t *e)
{
    (void)e;
    pm_entry_t *entry = passwords_find(s_entry_id);
    if (!entry) return;
    char prompt[96];
    snprintf(prompt, sizeof(prompt), "Delete \"%.47s\" and all its fields?",
             entry->title);
    lv_label_set_text(delete_prompt_lbl, prompt);
    ui_modal_open(delete_modal);
}

static void delete_cancel_cb(lv_event_t *e)
{
    (void)e;
    lv_label_set_text(delete_prompt_lbl, "");
    ui_modal_close(delete_modal);
}

static void delete_confirm_cb(lv_event_t *e)
{
    (void)e;
    uint32_t id = s_entry_id;
    lv_label_set_text(delete_prompt_lbl, "");
    ui_modal_close(delete_modal);
    if (!passwords_delete(id)) {
        scr_pm_entry_refresh();
        set_status_msg("Could not delete entry", UI_COL_RED);
        return;
    }
    s_entry_id = 0;
    s_editing = false;
    wipe_all_modal_inputs();
    app_navigate_to(SCR_PASSWORDS);
    scr_passwords_refresh();
}

static void send_field_by_index(uint32_t idx)
{
    if (g_app.locked || !secure_storage_vault_ready()) {
        set_status_msg("Unlock device to send", UI_COL_RED);
        return;
    }
    pm_entry_t *entry = passwords_find(s_entry_id);
    if (!entry || idx >= entry->field_count) {
        set_status_msg("Field not found", UI_COL_RED);
        return;
    }
    if (s_editing) {
        set_status_msg("Exit edit mode to send", UI_COL_RED);
        return;
    }
    pm_field_t *field = &entry->fields[idx];
    if (!field->value[0]) {
        set_status_msg("Field is empty", UI_COL_RED);
        return;
    }
    if (!hal_hid_available()) {
        set_status_msg("No keyboard connected", UI_COL_RED);
        app_log("Passwords", "HID send refused: no keyboard connected");
        return;
    }
    hal_hid_result_t res = hal_hid_type_text(field->value);
    if (res == HAL_HID_OK) {
        size_t chars = 0;
        for (const unsigned char *p = (const unsigned char *)field->value;
             *p; p++) {
            if ((*p & 0xC0u) != 0x80u) chars++;
        }
        char msg[64];
        snprintf(msg, sizeof(msg), "Sent to keyboard (%u chars)",
                 (unsigned)chars);
        set_status_msg(msg, UI_COL_GREEN_TXT);
        app_log("Passwords", "Field sent to keyboard");
    } else if (res == HAL_HID_NO_SINK) {
        set_status_msg("No keyboard connected", UI_COL_RED);
        app_log("Passwords", "HID send refused: no keyboard connected");
    } else if (res == HAL_HID_ERR_TOO_LONG) {
        set_status_msg("Value too long for keyboard", UI_COL_RED);
    } else if (res == HAL_HID_ERR_EMPTY) {
        set_status_msg("Field is empty", UI_COL_RED);
    } else if (res == HAL_HID_ERR_UNSUPPORTED) {
        set_status_msg("Value has unsupported characters", UI_COL_RED);
        app_log("Passwords", "HID send refused: unsupported characters");
    } else {
        set_status_msg("Keyboard send failed", UI_COL_RED);
    }
}

static void field_long_press_cb(lv_event_t *e)
{
    uint32_t idx = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    send_field_by_index(idx);
}

static void build_title_card(pm_entry_t *entry)
{
    lv_obj_t *card = lv_obj_create(content);
    lv_obj_set_size(card, 300, 68);
    lv_obj_set_style_bg_color(card, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_border_width(card, 0, 0);
    lv_obj_set_style_radius(card, 8, 0);
    lv_obj_set_style_pad_all(card, 0, 0);
    lv_obj_remove_flag(card, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(card, "pm_entry_card");

    lv_obj_t *title = lv_label_create(card);
    lv_label_set_text(title, entry->title);
    lv_obj_set_style_text_color(title, lv_color_white(), 0);
    lv_obj_set_style_text_font(title, &lv_font_montserrat_16, 0);
    lv_obj_set_width(title, s_editing ? 184 : 276);
    lv_obj_set_height(title, 22);
    lv_label_set_long_mode(title, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(title, 12, 8);
    ui_set_name(title, "pm_entry_title");

    lv_obj_t *meta = lv_label_create(card);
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
    lv_obj_set_pos(meta, 12, 38);
    ui_set_name(meta, "pm_entry_meta");

    if (s_editing) {
        lv_obj_t *ren = ui_icon_button_create(card, LV_SYMBOL_EDIT, 44, 44,
                                               UI_COL_CARD, rename_open_cb,
                                               NULL, "pm_rename_entry_btn");
        lv_obj_set_pos(ren, 202, 12);
        lv_obj_t *del = ui_icon_button_create(card, LV_SYMBOL_TRASH, 44, 44,
                                               UI_COL_RED, delete_open_cb,
                                               NULL, "pm_delete_entry_btn");
        lv_obj_set_pos(del, 248, 12);
    }
}

static void build_view_field(uint32_t idx, pm_field_t *f)
{
    bool is_sq = (f->type == PM_FIELD_SECURITY_QUESTION);
    int32_t row_h = is_sq ? 104 : 76;
    lv_obj_t *row = lv_obj_create(content);
    lv_obj_set_size(row, 300, row_h);
    lv_obj_set_style_bg_color(row, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_border_width(row, 0, 0);
    lv_obj_set_style_radius(row, 8, 0);
    lv_obj_set_style_pad_all(row, 0, 0);
    lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(row, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_event_cb(row, field_long_press_cb, LV_EVENT_LONG_PRESSED,
                        (void *)(uintptr_t)idx);
    ui_set_name_fmt(row, "pm_field_row:%u", (unsigned)idx);

    lv_obj_t *type_lbl = lv_label_create(row);
    lv_label_set_text(type_lbl, pm_field_type_name((pm_field_type_t)f->type));
    lv_obj_set_style_text_color(type_lbl, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(type_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(type_lbl, 226);
    lv_obj_set_height(type_lbl, 16);
    lv_label_set_long_mode(type_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(type_lbl, 10, 6);
    ui_set_name_fmt(type_lbl, "pm_field_type:%u", (unsigned)idx);

    if (is_sq) {
        lv_obj_t *q = lv_label_create(row);
        lv_label_set_text(q, f->label);
        lv_obj_set_style_text_color(q, lv_color_white(), 0);
        lv_obj_set_style_text_font(q, &lv_font_montserrat_12, 0);
        lv_obj_set_width(q, 226);
        lv_obj_set_height(q, 30);
        lv_label_set_long_mode(q, LV_LABEL_LONG_WRAP);
        lv_obj_set_pos(q, 10, 24);
        ui_set_name_fmt(q, "pm_field_question:%u", (unsigned)idx);
    }

    lv_obj_t *val = lv_label_create(row);
    lv_label_set_text(val, f->value);
    lv_obj_set_style_text_color(val, lv_color_white(), 0);
    lv_obj_set_style_text_font(val, &lv_font_montserrat_14, 0);
    lv_obj_set_width(val, 226);
    lv_obj_set_height(val, is_sq ? 38 : 44);
    lv_label_set_long_mode(val, LV_LABEL_LONG_WRAP);
    lv_obj_set_pos(val, 10, is_sq ? 56 : 24);
    ui_set_name_fmt(val, "pm_field_value:%u", (unsigned)idx);

    lv_obj_t *send = ui_icon_button_create(row, LV_SYMBOL_UPLOAD, 44, 44,
                                           UI_COL_CARD, NULL, NULL, NULL);
    lv_obj_set_pos(send, 248, (row_h - 44) / 2);
    lv_obj_t *sl = lv_obj_get_child(send, 0);
    if (sl) lv_obj_set_style_text_color(sl, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_add_event_cb(send, field_long_press_cb, LV_EVENT_LONG_PRESSED,
                        (void *)(uintptr_t)idx);
    ui_set_name_fmt(send, "pm_field_send:%u", (unsigned)idx);
}

static void build_edit_field(uint32_t idx, pm_field_t *f)
{
    bool is_sq = (f->type == PM_FIELD_SECURITY_QUESTION);
    int32_t row_h = is_sq ? 104 : 76;
    lv_obj_t *row = lv_obj_create(content);
    lv_obj_set_size(row, 300, row_h);
    lv_obj_set_style_bg_color(row, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_border_width(row, 0, 0);
    lv_obj_set_style_radius(row, 8, 0);
    lv_obj_set_style_pad_all(row, 0, 0);
    lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name_fmt(row, "pm_edit_field_row:%u", (unsigned)idx);

    lv_obj_t *type_lbl = lv_label_create(row);
    lv_label_set_text(type_lbl, pm_field_type_name((pm_field_type_t)f->type));
    lv_obj_set_style_text_color(type_lbl, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(type_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(type_lbl, 190);
    lv_obj_set_height(type_lbl, 16);
    lv_label_set_long_mode(type_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(type_lbl, 10, 6);
    ui_set_name_fmt(type_lbl, "pm_edit_field_type:%u", (unsigned)idx);

    if (is_sq) {
        lv_obj_t *q = lv_label_create(row);
        lv_label_set_text(q, f->label);
        lv_obj_set_style_text_color(q, lv_color_white(), 0);
        lv_obj_set_style_text_font(q, &lv_font_montserrat_12, 0);
        lv_obj_set_width(q, 190);
        lv_obj_set_height(q, 30);
        lv_label_set_long_mode(q, LV_LABEL_LONG_WRAP);
        lv_obj_set_pos(q, 10, 24);
        ui_set_name_fmt(q, "pm_edit_field_question:%u", (unsigned)idx);
    }

    lv_obj_t *val = lv_label_create(row);
    lv_label_set_text(val, f->value);
    lv_obj_set_style_text_color(val, lv_color_white(), 0);
    lv_obj_set_style_text_font(val, &lv_font_montserrat_14, 0);
    lv_obj_set_width(val, 190);
    lv_obj_set_height(val, is_sq ? 38 : 44);
    lv_label_set_long_mode(val, LV_LABEL_LONG_WRAP);
    lv_obj_set_pos(val, 10, is_sq ? 56 : 24);
    ui_set_name_fmt(val, "pm_edit_field_value:%u", (unsigned)idx);

    lv_obj_t *eb = ui_icon_button_create(row, LV_SYMBOL_EDIT, 44, 44,
                                          UI_COL_CARD, field_edit_cb,
                                          (void *)(uintptr_t)idx, NULL);
    lv_obj_set_pos(eb, 202, (row_h - 44) / 2);
    ui_set_name_fmt(eb, "pm_field_edit:%u", (unsigned)idx);

    lv_obj_t *db = ui_icon_button_create(row, LV_SYMBOL_TRASH, 44, 44,
                                          UI_COL_RED, field_delete_cb,
                                          (void *)(uintptr_t)idx, NULL);
    lv_obj_set_pos(db, 248, (row_h - 44) / 2);
    ui_set_name_fmt(db, "pm_field_delete:%u", (unsigned)idx);
}

void scr_pm_entry_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_PM_ENTRY] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_pm_entry");

    status_bar = ui_status_bar_create(scr);

    lv_obj_t *header = ui_header_create(scr, "Entry");
    lv_obj_set_pos(header, 0, UI_STATUS_H);
    ui_back_button_create(header, back_cb);

    edit_btn = ui_icon_button_create(header, LV_SYMBOL_EDIT, 44, 44,
                                     UI_COL_GREEN, edit_cb, NULL,
                                     "pm_edit_btn");
    lv_obj_align(edit_btn, LV_ALIGN_RIGHT_MID, -8, 0);
    done_btn = ui_icon_button_create(header, LV_SYMBOL_OK, 44, 44,
                                     UI_COL_GREEN, done_cb, NULL,
                                     "pm_done_btn");
    lv_obj_align(done_btn, LV_ALIGN_RIGHT_MID, -8, 0);
    lv_obj_add_flag(done_btn, LV_OBJ_FLAG_HIDDEN);

    status_lbl = lv_label_create(scr);
    lv_label_set_text(status_lbl, "");
    lv_obj_set_style_text_color(status_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(status_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(status_lbl, 300);
    lv_obj_set_height(status_lbl, 18);
    lv_label_set_long_mode(status_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_style_text_align(status_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_pos(status_lbl, 10, 84);
    ui_set_name(status_lbl, "pm_send_status");

    content = lv_obj_create(scr);
    lv_obj_set_size(content, DEVICE_HOR_RES,
                    DEVICE_VER_RES - UI_STATUS_H - UI_HEADER_H - 28);
    lv_obj_set_pos(content, 0, UI_STATUS_H + UI_HEADER_H + 28);
    lv_obj_set_style_bg_color(content, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(content, 0, 0);
    lv_obj_set_style_radius(content, 0, 0);
    lv_obj_set_style_pad_all(content, 10, 0);
    lv_obj_set_style_pad_row(content, 8, 0);
    lv_obj_set_layout(content, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(content, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scrollbar_mode(content, LV_SCROLLBAR_MODE_AUTO);
    lv_obj_set_scroll_dir(content, LV_DIR_VER);
    ui_set_name(content, "pm_entry_content");

    /* Field editor modal */
    field_modal = ui_modal_create(scr);
    field_card = ui_modal_card(field_modal, 300, 194, 24);
    field_title_lbl = lv_label_create(field_card);
    lv_label_set_text(field_title_lbl, "Add field");
    lv_obj_set_style_text_color(field_title_lbl, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(field_title_lbl, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(field_title_lbl, 14, 10);
    ui_set_name(field_title_lbl, "pm_field_modal_title");

    field_q_caption = lv_label_create(field_card);
    lv_label_set_text(field_q_caption, "Question");
    lv_obj_set_style_text_color(field_q_caption, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(field_q_caption, &lv_font_montserrat_12, 0);
    lv_obj_set_pos(field_q_caption, 14, 34);
    ui_set_name(field_q_caption, "pm_field_question_caption");

    field_q_ta = ui_textarea_create(field_card, 272, 38, "Security question",
                                    "pm_field_question_input");
    lv_obj_set_style_text_font(field_q_ta, &lv_font_montserrat_14, 0);
    lv_obj_set_pos(field_q_ta, 14, 48);
    lv_textarea_set_max_length(field_q_ta, MAX_PM_LABEL_LEN - 1);
    ui_textarea_attach(field_q_ta);
    lv_obj_add_event_cb(field_q_ta, field_text_changed_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(field_q_ta, field_text_changed_cb,
                        LV_EVENT_CLICKED, NULL);
    lv_obj_add_event_cb(field_q_ta, field_text_changed_cb,
                        LV_EVENT_FOCUSED, NULL);

    field_v_caption = lv_label_create(field_card);
    lv_label_set_text(field_v_caption, "Value");
    lv_obj_set_style_text_color(field_v_caption, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(field_v_caption, &lv_font_montserrat_12, 0);
    lv_obj_set_pos(field_v_caption, 14, 34);
    ui_set_name(field_v_caption, "pm_field_value_caption");

    field_v_ta = ui_textarea_create(field_card, 272, 44, "Value",
                                    "pm_field_value_input");
    lv_obj_set_style_text_font(field_v_ta, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(field_v_ta, 14, 48);
    lv_textarea_set_max_length(field_v_ta, MAX_PM_VALUE_LEN - 1);
    ui_textarea_attach(field_v_ta);
    lv_obj_add_event_cb(field_v_ta, field_text_changed_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(field_v_ta, field_text_changed_cb,
                        LV_EVENT_CLICKED, NULL);
    lv_obj_add_event_cb(field_v_ta, field_text_changed_cb,
                        LV_EVENT_FOCUSED, NULL);

    field_error_lbl = lv_label_create(field_card);
    lv_label_set_text(field_error_lbl, "");
    lv_obj_set_style_text_color(field_error_lbl, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(field_error_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(field_error_lbl, 272);
    lv_obj_set_height(field_error_lbl, 16);
    lv_label_set_long_mode(field_error_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(field_error_lbl, 14, 100);
    ui_set_name(field_error_lbl, "pm_field_error");

    field_cancel_btn = ui_icon_button_create(field_card, LV_SYMBOL_CLOSE,
                                              64, 44, 0x424242,
                                              field_cancel_cb, NULL,
                                              "pm_field_cancel_btn");
    lv_obj_set_pos(field_cancel_btn, 14, 132);
    field_save_btn = ui_icon_button_create(field_card, LV_SYMBOL_OK, 64, 44,
                                           UI_COL_GREEN, field_save_cb, NULL,
                                           "pm_field_save_btn");
    lv_obj_set_pos(field_save_btn, 222, 132);

    /* Field type picker modal (keyboard hidden) */
    type_modal = ui_modal_create(scr);
    lv_obj_t *tcard = ui_modal_card(type_modal, 300, 244, 100);
    lv_obj_t *ttitle = lv_label_create(tcard);
    lv_label_set_text(ttitle, "Add field");
    lv_obj_set_style_text_color(ttitle, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(ttitle, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(ttitle, 12, 10);

    static const struct {
        pm_field_type_t type;
        const char *label;
        const char *name;
    } type_btns[] = {
        { PM_FIELD_EMAIL, "Email", "pm_type_email_btn" },
        { PM_FIELD_USERNAME, "Username", "pm_type_username_btn" },
        { PM_FIELD_PASSWORD, "Password", "pm_type_password_btn" },
        { PM_FIELD_PIN, "PIN code", "pm_type_pin_btn" },
        { PM_FIELD_SECURITY_QUESTION, "Security Q",
          "pm_type_security_question_btn" },
        { PM_FIELD_NOTE, "Other / Note", "pm_type_note_btn" },
    };
    for (size_t i = 0; i < sizeof(type_btns) / sizeof(type_btns[0]); i++) {
        lv_obj_t *btn = ui_button_create(tcard, type_btns[i].label, 134, 42,
                                         UI_COL_CARD, type_pick_cb,
                                         (void *)(intptr_t)type_btns[i].type);
        ui_button_set_font(btn, &lv_font_montserrat_14);
        lv_obj_set_pos(btn, (i % 2) ? 152 : 12, 38 + (int32_t)(i / 2) * 48);
        ui_set_name(btn, type_btns[i].name);
    }
    lv_obj_t *tcancel = ui_icon_button_create(tcard, LV_SYMBOL_CLOSE, 64, 40,
                                              0x424242, type_cancel_cb, NULL,
                                              "pm_type_cancel_btn");
    lv_obj_set_pos(tcancel, 222, 192);

    /* Rename entry modal */
    rename_modal = ui_modal_create(scr);
    lv_obj_t *rncard = ui_modal_card(rename_modal, 300, 188, 40);
    lv_obj_t *rntitle = lv_label_create(rncard);
    lv_label_set_text(rntitle, "Rename Entry");
    lv_obj_set_style_text_color(rntitle, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(rntitle, &lv_font_montserrat_20, 0);
    lv_obj_set_pos(rntitle, 14, 10);
    rename_ta = ui_textarea_create(rncard, 272, 44, "Entry name",
                                   "pm_rename_input");
    lv_obj_set_style_text_font(rename_ta, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(rename_ta, 14, 46);
    lv_textarea_set_max_length(rename_ta, MAX_PM_TITLE_LEN - 1);
    ui_textarea_attach(rename_ta);
    lv_obj_add_event_cb(rename_ta, rename_text_changed_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(rename_ta, rename_text_changed_cb,
                        LV_EVENT_CLICKED, NULL);
    lv_obj_add_event_cb(rename_ta, rename_text_changed_cb,
                        LV_EVENT_FOCUSED, NULL);
    rename_error_lbl = lv_label_create(rncard);
    lv_label_set_text(rename_error_lbl, "");
    lv_obj_set_style_text_color(rename_error_lbl, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(rename_error_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(rename_error_lbl, 272);
    lv_obj_set_height(rename_error_lbl, 16);
    lv_label_set_long_mode(rename_error_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(rename_error_lbl, 14, 98);
    ui_set_name(rename_error_lbl, "pm_rename_error");
    lv_obj_t *rncancel = ui_icon_button_create(rncard, LV_SYMBOL_CLOSE,
                                               64, 44, 0x424242,
                                               rename_cancel_cb, NULL,
                                               "pm_rename_cancel_btn");
    lv_obj_set_pos(rncancel, 14, 132);
    lv_obj_t *rnsave = ui_icon_button_create(rncard, LV_SYMBOL_OK, 64, 44,
                                             UI_COL_GREEN, rename_save_cb,
                                             NULL, "pm_rename_save_btn");
    lv_obj_set_pos(rnsave, 222, 132);

    /* Delete entry confirmation modal */
    delete_modal = ui_modal_create(scr);
    lv_obj_t *dcard = ui_modal_card(delete_modal, 300, 150, 150);
    lv_obj_t *dtitle = lv_label_create(dcard);
    lv_label_set_text(dtitle, "Delete entry?");
    lv_obj_set_style_text_color(dtitle, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(dtitle, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(dtitle, 14, 12);
    delete_prompt_lbl = lv_label_create(dcard);
    lv_label_set_text(delete_prompt_lbl, "");
    lv_obj_set_style_text_color(delete_prompt_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(delete_prompt_lbl, &lv_font_montserrat_14, 0);
    lv_obj_set_width(delete_prompt_lbl, 272);
    lv_obj_set_height(delete_prompt_lbl, 44);
    lv_label_set_long_mode(delete_prompt_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_pos(delete_prompt_lbl, 14, 42);
    ui_set_name(delete_prompt_lbl, "pm_delete_prompt");
    lv_obj_t *dcancel = ui_icon_button_create(dcard, LV_SYMBOL_CLOSE, 64, 44,
                                              0x424242, delete_cancel_cb,
                                              NULL, "pm_delete_cancel_btn");
    lv_obj_set_pos(dcancel, 14, 94);
    lv_obj_t *dconfirm = ui_icon_button_create(dcard, LV_SYMBOL_TRASH, 64, 44,
                                               UI_COL_RED, delete_confirm_cb,
                                               NULL, "pm_delete_confirm_btn");
    lv_obj_set_pos(dconfirm, 222, 94);
}

bool scr_pm_entry_open(uint32_t entry_id, bool edit_mode)
{
    if (!secure_storage_vault_ready() || g_app.locked) return false;
    if (!passwords_find(entry_id)) return false;
    s_entry_id = entry_id;
    s_editing = edit_mode;
    s_edit_field_idx = -1;
    ui_keyboard_hide();
    app_navigate_to(SCR_PM_ENTRY);
    scr_pm_entry_refresh();
    return true;
}

uint32_t scr_pm_entry_current_id(bool *editing)
{
    if (editing) *editing = s_editing;
    return secure_storage_vault_ready() && !g_app.locked &&
           s_entry_id && passwords_find(s_entry_id) ? s_entry_id : 0;
}

void scr_pm_entry_leave(void)
{
    ui_keyboard_hide();
    wipe_all_modal_inputs();
    ui_modal_close(field_modal);
    ui_modal_close(type_modal);
    ui_modal_close(rename_modal);
    ui_modal_close(delete_modal);
    s_entry_id = 0;
    s_editing = false;
    s_edit_field_idx = -1;
    if (edit_btn) lv_obj_add_flag(edit_btn, LV_OBJ_FLAG_HIDDEN);
    if (done_btn) lv_obj_add_flag(done_btn, LV_OBJ_FLAG_HIDDEN);
    if (status_lbl) {
        lv_label_set_text(status_lbl, "");
        lv_obj_set_style_text_color(status_lbl,
                                    lv_color_hex(UI_COL_MUTED), 0);
    }
    if (content) {
        ui_wipe_text_tree(content);
        lv_obj_clean(content);
    }
}

void scr_pm_entry_refresh(void)
{
    if (!content) return;
    if (status_bar) ui_status_bar_refresh(status_bar);

    pm_entry_t *entry =
        (secure_storage_vault_ready() && !g_app.locked)
            ? passwords_find(s_entry_id)
            : NULL;
    if (!entry) {
        s_entry_id = 0;
        s_editing = false;
        s_edit_field_idx = -1;
        if (edit_btn) lv_obj_add_flag(edit_btn, LV_OBJ_FLAG_HIDDEN);
        if (done_btn) lv_obj_add_flag(done_btn, LV_OBJ_FLAG_HIDDEN);
        ui_wipe_text_tree(content);
        lv_obj_clean(content);
        wipe_all_modal_inputs();
        ui_modal_close(field_modal);
        ui_modal_close(type_modal);
        ui_modal_close(rename_modal);
        ui_modal_close(delete_modal);
        set_status_msg("", UI_COL_MUTED);
        if (!g_app.locked && secure_storage_vault_ready() &&
            g_app.current_screen == SCR_PM_ENTRY) {
            app_navigate_to(SCR_PASSWORDS);
            scr_passwords_refresh();
        }
        return;
    }

    if (edit_btn) {
        if (s_editing) lv_obj_add_flag(edit_btn, LV_OBJ_FLAG_HIDDEN);
        else lv_obj_clear_flag(edit_btn, LV_OBJ_FLAG_HIDDEN);
    }
    if (done_btn) {
        if (s_editing) lv_obj_clear_flag(done_btn, LV_OBJ_FLAG_HIDDEN);
        else lv_obj_add_flag(done_btn, LV_OBJ_FLAG_HIDDEN);
    }

    ui_wipe_text_tree(content);
    lv_obj_clean(content);
    set_mode_hint();

    build_title_card(entry);

    if (s_editing) {
        lv_obj_t *add = ui_button_create(content, LV_SYMBOL_PLUS " Add field",
                                         300, 44, UI_COL_GREEN,
                                         add_field_cb, NULL);
        ui_button_set_font(add, &lv_font_montserrat_16);
        ui_set_name(add, "pm_add_field_btn");
    }

    if (entry->field_count == 0) {
        lv_obj_t *hint = lv_label_create(content);
        lv_label_set_text(hint,
            s_editing
                ? "Tap Add field to create one."
                : "No fields yet.\nTap Edit to add one.");
        lv_obj_set_style_text_color(hint, lv_color_hex(0x888888), 0);
        lv_obj_set_style_text_font(hint, &lv_font_montserrat_14, 0);
        lv_obj_set_style_text_line_space(hint, 4, 0);
        lv_obj_set_style_text_align(hint, LV_TEXT_ALIGN_CENTER, 0);
        lv_obj_set_width(hint, 300);
        lv_obj_set_style_pad_top(hint, 20, 0);
        ui_set_name(hint, s_editing ? "pm_edit_empty" : "pm_view_empty");
        return;
    }

    for (uint32_t i = 0; i < entry->field_count; i++) {
        if (s_editing) build_edit_field(i, &entry->fields[i]);
        else build_view_field(i, &entry->fields[i]);
    }
}

void scr_pm_entry_destroy(void)
{
    if (g_app.screens[SCR_PM_ENTRY]) {
        ui_wipe_text_tree(g_app.screens[SCR_PM_ENTRY]);
        lv_obj_delete(g_app.screens[SCR_PM_ENTRY]);
        g_app.screens[SCR_PM_ENTRY] = NULL;
    }
    status_bar = NULL;
    content = NULL;
    status_lbl = NULL;
    edit_btn = NULL;
    done_btn = NULL;
    field_modal = NULL;
    field_card = NULL;
    field_title_lbl = NULL;
    field_q_caption = NULL;
    field_q_ta = NULL;
    field_v_caption = NULL;
    field_v_ta = NULL;
    field_error_lbl = NULL;
    field_cancel_btn = NULL;
    field_save_btn = NULL;
    type_modal = NULL;
    rename_modal = NULL;
    rename_ta = NULL;
    rename_error_lbl = NULL;
    delete_modal = NULL;
    delete_prompt_lbl = NULL;
    s_entry_id = 0;
    s_editing = false;
    s_edit_field_idx = -1;
    s_edit_field_type = PM_FIELD_EMAIL;
}
