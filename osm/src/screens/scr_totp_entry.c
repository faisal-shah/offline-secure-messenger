/**
 * Authenticator entry screen — live TOTP code with countdown/progress,
 * metadata, view/edit mode (rename/delete) like Password Manager. Codes are
 * generated on-device from hal_time_now() and the vault-decrypted secret.
 */
#include "scr_totp_entry.h"
#include "scr_totp.h"
#include "scr_hosts.h"
#include "ui_common.h"
#include "../app.h"
#include "../totp.h"
#include "../data/totp_store.h"
#include "../security/secure_storage.h"
#include "../hal/hal_time.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *status_bar;
static lv_obj_t *content;
static lv_obj_t *code_lbl;
static lv_obj_t *title_lbl;
static lv_obj_t *subtitle_lbl;
static lv_obj_t *meta_lbl;
static lv_obj_t *issuer_lbl;
static lv_obj_t *account_lbl;
static lv_obj_t *secret_lbl;
static lv_obj_t *hint_lbl;
static lv_obj_t *remaining_lbl;
static lv_obj_t *progress_bar;
static lv_obj_t *clock_warn_lbl;
static lv_obj_t *edit_btn;
static lv_obj_t *done_btn;
static lv_obj_t *rename_btn;
static lv_obj_t *delete_btn;
static lv_obj_t *rename_modal;
static lv_obj_t *rename_ta;
static lv_obj_t *rename_error_lbl;
static lv_obj_t *delete_modal;
static lv_obj_t *delete_prompt_lbl;

static uint32_t s_entry_id;
static bool s_editing;

typedef struct {
    bool     valid;
    uint32_t entry_id;
    uint8_t  algorithm;
    uint8_t  digits;
    uint16_t period;
    uint64_t counter;
    uint32_t code;
    char     code_text[16];
} totp_live_cache_t;
static totp_live_cache_t s_live_cache;

static void label_set_if_changed(lv_obj_t *lbl, const char *text)
{
    if (!lbl || !text) return;
    const char *cur = lv_label_get_text(lbl);
    if (cur && strcmp(cur, text) == 0) return;
    lv_label_set_text(lbl, text);
}

static void wipe_ta_set(lv_obj_t *ta, const char *text)
{
    if (!ta) return;
    char *old = (char *)lv_textarea_get_text(ta);
    if (old) {
        for (size_t i = 0; old[i]; i++) old[i] = '*';
    }
    lv_textarea_set_text(ta, text ? text : "");
}

static void wipe_modals(void)
{
    wipe_ta_set(rename_ta, "");
    if (rename_error_lbl) lv_label_set_text(rename_error_lbl, "");
    if (delete_prompt_lbl) lv_label_set_text(delete_prompt_lbl, "");
}

static void back_cb(lv_event_t *e)
{
    (void)e;
    ui_keyboard_hide();
    wipe_modals();
    ui_modal_close(rename_modal);
    ui_modal_close(delete_modal);
    s_entry_id = 0;
    s_editing = false;
    app_navigate_to(SCR_TOTP);
    scr_totp_refresh();
}

static void edit_cb(lv_event_t *e)
{
    (void)e;
    s_editing = true;
    scr_totp_entry_refresh();
}

static void done_cb(lv_event_t *e)
{
    (void)e;
    s_editing = false;
    scr_totp_entry_refresh();
}

static void update_live(const totp_entry_t *entry)
{
    if (!entry || !code_lbl) return;
    time_t now = hal_time_now();
    bool clock_ok = hal_time_is_set();
    uint64_t ts = clock_ok ? (uint64_t)now : 0;
    const char *code_text = "------";
    if (clock_ok) {
        uint32_t period = entry->period >= TOTP_PERIOD_MIN
            ? entry->period : TOTP_DEFAULT_PERIOD;
        uint64_t counter = ts / (uint64_t)period;
        bool hit = entry->period >= TOTP_PERIOD_MIN &&
                   s_live_cache.valid &&
                   s_live_cache.entry_id == entry->id &&
                   s_live_cache.algorithm == entry->algorithm &&
                   s_live_cache.digits == entry->digits &&
                   s_live_cache.period == entry->period &&
                   s_live_cache.counter == counter;
        if (!hit) {
            uint32_t code = 0;
            s_live_cache.valid = false;
            s_live_cache.code_text[0] = '\0';
            if (totp_generate_entry(entry, ts, &code)) {
                totp_code_format(code, entry->digits,
                                 s_live_cache.code_text,
                                 sizeof(s_live_cache.code_text));
                s_live_cache.entry_id = entry->id;
                s_live_cache.algorithm = entry->algorithm;
                s_live_cache.digits = entry->digits;
                s_live_cache.period = entry->period;
                s_live_cache.counter = counter;
                s_live_cache.code = code;
                s_live_cache.valid = true;
            }
        }
        if (s_live_cache.valid) code_text = s_live_cache.code_text;
    } else {
        s_live_cache.valid = false;
    }
    label_set_if_changed(code_lbl, code_text);

    /* Preserve the entry screen's display behavior when code generation is
     * unavailable: treat it like an unset clock for countdown/warnings. */
    bool clock_display_ok = clock_ok && s_live_cache.valid;
    uint32_t rem = clock_display_ok
        ? totp_remaining_seconds(ts, entry->period)
        : 0;
    if (lv_bar_get_max_value(progress_bar) != (int32_t)entry->period)
        lv_bar_set_range(progress_bar, 0, entry->period);
    if (lv_bar_get_value(progress_bar) != (int32_t)rem)
        lv_bar_set_value(progress_bar, (int32_t)rem, LV_ANIM_OFF);
    if (clock_display_ok) {
        char rem_buf[48];
        snprintf(rem_buf, sizeof(rem_buf), "Refreshes in %u s", (unsigned)rem);
        label_set_if_changed(remaining_lbl, rem_buf);
        if (!lv_obj_has_flag(clock_warn_lbl, LV_OBJ_FLAG_HIDDEN))
            lv_obj_add_flag(clock_warn_lbl, LV_OBJ_FLAG_HIDDEN);
    } else {
        label_set_if_changed(remaining_lbl, "Clock not set");
        label_set_if_changed(clock_warn_lbl,
                             "Device clock is not set. Set date/time in Date & "
                             "Time before relying on codes.");
        if (lv_obj_has_flag(clock_warn_lbl, LV_OBJ_FLAG_HIDDEN))
            lv_obj_clear_flag(clock_warn_lbl, LV_OBJ_FLAG_HIDDEN);
    }
}

static void rename_open_cb(lv_event_t *e)
{
    (void)e;
    totp_entry_t *entry = totp_find(s_entry_id);
    if (!entry) return;
    wipe_ta_set(rename_ta, entry->title);
    if (rename_error_lbl) lv_label_set_text(rename_error_lbl, "");
    ui_modal_open(rename_modal);
}

static void rename_changed_cb(lv_event_t *e)
{
    (void)e;
    if (rename_error_lbl) lv_label_set_text(rename_error_lbl, "");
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
    if (!totp_valid_title(title)) {
        lv_label_set_text(rename_error_lbl,
                          "Use 1-47 visible chars, not only spaces");
        return;
    }
    if (!totp_rename(s_entry_id, title)) {
        lv_label_set_text(rename_error_lbl, "Could not rename entry");
        return;
    }
    wipe_ta_set(rename_ta, "");
    lv_label_set_text(rename_error_lbl, "");
    ui_keyboard_hide();
    ui_modal_close(rename_modal);
    scr_totp_entry_refresh();
}

static void delete_open_cb(lv_event_t *e)
{
    (void)e;
    totp_entry_t *entry = totp_find(s_entry_id);
    if (!entry) return;
    char prompt[96];
    snprintf(prompt, sizeof(prompt), "Delete \"%.47s\" from the authenticator?",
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
    if (!totp_delete(id)) {
        scr_totp_entry_refresh();
        if (hint_lbl) {
            lv_obj_set_style_text_color(hint_lbl,
                                        lv_color_hex(UI_COL_RED), 0);
            lv_label_set_text(hint_lbl,
                              "Could not delete entry - storage error");
        }
        return;
    }
    s_entry_id = 0;
    s_editing = false;
    wipe_modals();
    app_navigate_to(SCR_TOTP);
    scr_totp_refresh();
}

void scr_totp_entry_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_TOTP_ENTRY] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_totp_entry");

    status_bar = ui_status_bar_create(scr);
    lv_obj_t *header = ui_header_create(scr, "Authenticator");
    lv_obj_set_pos(header, 0, UI_STATUS_H);
    ui_back_button_create(header, back_cb);

    edit_btn = ui_icon_button_create(header, LV_SYMBOL_EDIT, 44, 44,
                                     UI_COL_GREEN, edit_cb, NULL,
                                     "totp_edit_btn");
    lv_obj_align(edit_btn, LV_ALIGN_RIGHT_MID, -8, 0);
    done_btn = ui_icon_button_create(header, LV_SYMBOL_OK, 44, 44,
                                     UI_COL_GREEN, done_cb, NULL,
                                     "totp_done_btn");
    lv_obj_align(done_btn, LV_ALIGN_RIGHT_MID, -8, 0);
    lv_obj_add_flag(done_btn, LV_OBJ_FLAG_HIDDEN);

    content = lv_obj_create(scr);
    lv_obj_set_size(content, DEVICE_HOR_RES,
                    DEVICE_VER_RES - UI_STATUS_H - UI_HEADER_H);
    lv_obj_set_pos(content, 0, UI_STATUS_H + UI_HEADER_H);
    lv_obj_set_style_bg_color(content, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(content, 0, 0);
    lv_obj_set_style_radius(content, 0, 0);
    lv_obj_set_style_pad_all(content, 10, 0);
    lv_obj_set_style_pad_row(content, 8, 0);
    lv_obj_set_layout(content, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(content, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scrollbar_mode(content, LV_SCROLLBAR_MODE_AUTO);
    lv_obj_set_scroll_dir(content, LV_DIR_VER);
    ui_set_name(content, "totp_entry_content");

    lv_obj_t *code_card = lv_obj_create(content);
    lv_obj_set_size(code_card, 300, 168);
    lv_obj_set_style_bg_color(code_card, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_border_width(code_card, 0, 0);
    lv_obj_set_style_radius(code_card, 10, 0);
    lv_obj_set_style_pad_all(code_card, 0, 0);
    lv_obj_remove_flag(code_card, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(code_card, "totp_code_card");

    title_lbl = lv_label_create(code_card);
    lv_label_set_text(title_lbl, "");
    lv_obj_set_style_text_color(title_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(title_lbl, &lv_font_montserrat_16, 0);
    lv_obj_set_width(title_lbl, 276);
    lv_obj_set_height(title_lbl, 22);
    lv_label_set_long_mode(title_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(title_lbl, 12, 8);
    ui_set_name(title_lbl, "totp_entry_title");

    subtitle_lbl = lv_label_create(code_card);
    lv_label_set_text(subtitle_lbl, "");
    lv_obj_set_style_text_color(subtitle_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(subtitle_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(subtitle_lbl, 276);
    lv_obj_set_height(subtitle_lbl, 16);
    lv_label_set_long_mode(subtitle_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(subtitle_lbl, 12, 30);
    ui_set_name(subtitle_lbl, "totp_entry_subtitle");

    rename_btn = ui_icon_button_create(code_card, LV_SYMBOL_EDIT, 44, 44,
                                       UI_COL_CARD, rename_open_cb, NULL,
                                       "totp_rename_entry_btn");
    lv_obj_set_pos(rename_btn, 202, 8);
    lv_obj_add_flag(rename_btn, LV_OBJ_FLAG_HIDDEN);
    delete_btn = ui_icon_button_create(code_card, LV_SYMBOL_TRASH, 44, 44,
                                       UI_COL_RED, delete_open_cb, NULL,
                                       "totp_delete_entry_btn");
    lv_obj_set_pos(delete_btn, 248, 8);
    lv_obj_add_flag(delete_btn, LV_OBJ_FLAG_HIDDEN);

    code_lbl = lv_label_create(code_card);
    lv_label_set_text(code_lbl, "------");
    lv_obj_set_style_text_color(code_lbl, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(code_lbl, &lv_font_montserrat_40, 0);
    lv_obj_set_style_text_align(code_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_width(code_lbl, 276);
    lv_obj_set_height(code_lbl, 52);
    lv_obj_set_pos(code_lbl, 12, 50);
    ui_set_name(code_lbl, "totp_code");

    progress_bar = lv_bar_create(code_card);
    lv_obj_set_size(progress_bar, 276, 8);
    lv_obj_set_pos(progress_bar, 12, 112);
    lv_bar_set_range(progress_bar, 0, TOTP_DEFAULT_PERIOD);
    lv_bar_set_value(progress_bar, TOTP_DEFAULT_PERIOD, LV_ANIM_OFF);
    lv_obj_set_style_bg_color(progress_bar, lv_color_hex(UI_COL_INPUT_BG), 0);
    lv_obj_set_style_bg_opa(progress_bar, LV_OPA_COVER, 0);
    lv_obj_set_style_bg_color(progress_bar, lv_color_hex(UI_COL_PRIMARY),
                              LV_PART_INDICATOR);
    lv_obj_set_style_bg_opa(progress_bar, LV_OPA_COVER, LV_PART_INDICATOR);
    lv_obj_set_style_radius(progress_bar, 4, 0);
    lv_obj_set_style_radius(progress_bar, 4, LV_PART_INDICATOR);
    lv_obj_remove_flag(progress_bar, LV_OBJ_FLAG_CLICKABLE);
    ui_set_name(progress_bar, "totp_progress");

    remaining_lbl = lv_label_create(code_card);
    lv_label_set_text(remaining_lbl, "");
    lv_obj_set_style_text_color(remaining_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(remaining_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(remaining_lbl, 276);
    lv_obj_set_height(remaining_lbl, 16);
    lv_obj_set_style_text_align(remaining_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_pos(remaining_lbl, 12, 128);
    ui_set_name(remaining_lbl, "totp_remaining");

    clock_warn_lbl = lv_label_create(content);
    lv_label_set_text(clock_warn_lbl,
                      "Device clock is not set. Set date/time in Date & "
                      "Time before relying on codes.");
    lv_obj_set_style_text_color(clock_warn_lbl, lv_color_hex(UI_COL_AMBER), 0);
    lv_obj_set_style_text_font(clock_warn_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(clock_warn_lbl, 300);
    lv_obj_set_height(clock_warn_lbl, 34);
    lv_label_set_long_mode(clock_warn_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_add_flag(clock_warn_lbl, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(clock_warn_lbl, "totp_clock_warning");

    lv_obj_t *details = lv_obj_create(content);
    lv_obj_set_size(details, 300, 162);
    lv_obj_set_style_bg_color(details, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_border_width(details, 0, 0);
    lv_obj_set_style_radius(details, 10, 0);
    lv_obj_set_style_pad_all(details, 0, 0);
    lv_obj_remove_flag(details, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(details, "totp_details_card");

    meta_lbl = lv_label_create(details);
    lv_label_set_text(meta_lbl, "");
    lv_obj_set_style_text_color(meta_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(meta_lbl, &lv_font_montserrat_14, 0);
    lv_obj_set_width(meta_lbl, 276);
    lv_obj_set_height(meta_lbl, 20);
    lv_label_set_long_mode(meta_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(meta_lbl, 12, 10);
    ui_set_name(meta_lbl, "totp_meta");

    issuer_lbl = lv_label_create(details);
    lv_label_set_text(issuer_lbl, "");
    lv_obj_set_style_text_color(issuer_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(issuer_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(issuer_lbl, 276);
    lv_obj_set_height(issuer_lbl, 18);
    lv_label_set_long_mode(issuer_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(issuer_lbl, 12, 38);
    ui_set_name(issuer_lbl, "totp_issuer");

    account_lbl = lv_label_create(details);
    lv_label_set_text(account_lbl, "");
    lv_obj_set_style_text_color(account_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(account_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(account_lbl, 276);
    lv_obj_set_height(account_lbl, 18);
    lv_label_set_long_mode(account_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(account_lbl, 12, 62);
    ui_set_name(account_lbl, "totp_account");

    secret_lbl = lv_label_create(details);
    lv_label_set_text(secret_lbl, "");
    lv_obj_set_style_text_color(secret_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(secret_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(secret_lbl, 276);
    lv_obj_set_height(secret_lbl, 18);
    lv_label_set_long_mode(secret_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(secret_lbl, 12, 90);
    ui_set_name(secret_lbl, "totp_secret_masked");

    hint_lbl = lv_label_create(details);
    lv_label_set_text(hint_lbl, "");
    lv_obj_set_style_text_color(hint_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(hint_lbl, &lv_font_montserrat_10, 0);
    lv_obj_set_width(hint_lbl, 276);
    lv_obj_set_height(hint_lbl, 30);
    lv_label_set_long_mode(hint_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_pos(hint_lbl, 12, 120);
    ui_set_name(hint_lbl, "totp_entry_hint");

    /* Rename modal */
    rename_modal = ui_modal_create(scr);
    lv_obj_t *rcard = ui_modal_card(rename_modal, 300, 168, 72);
    lv_obj_t *rtitle = lv_label_create(rcard);
    lv_label_set_text(rtitle, "Rename Entry");
    lv_obj_set_style_text_color(rtitle, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(rtitle, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(rtitle, 14, 8);
    lv_obj_t *rcap = lv_label_create(rcard);
    lv_label_set_text(rcap, "Entry name");
    lv_obj_set_style_text_color(rcap, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(rcap, &lv_font_montserrat_12, 0);
    lv_obj_set_pos(rcap, 14, 32);
    rename_ta = ui_textarea_create(rcard, 272, 40, "Entry name",
                                   "totp_rename_input");
    lv_obj_set_style_text_font(rename_ta, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(rename_ta, 14, 46);
    lv_textarea_set_max_length(rename_ta, TOTP_MAX_TITLE_LEN - 1);
    ui_textarea_attach(rename_ta);
    lv_obj_add_event_cb(rename_ta, rename_changed_cb, LV_EVENT_VALUE_CHANGED,
                        NULL);
    lv_obj_add_event_cb(rename_ta, rename_changed_cb, LV_EVENT_CLICKED, NULL);
    lv_obj_add_event_cb(rename_ta, rename_changed_cb, LV_EVENT_FOCUSED, NULL);
    rename_error_lbl = lv_label_create(rcard);
    lv_label_set_text(rename_error_lbl, "");
    lv_obj_set_style_text_color(rename_error_lbl, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(rename_error_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(rename_error_lbl, 272);
    lv_obj_set_height(rename_error_lbl, 16);
    lv_label_set_long_mode(rename_error_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(rename_error_lbl, 14, 90);
    ui_set_name(rename_error_lbl, "totp_rename_error");
    lv_obj_t *rcancel = ui_icon_button_create(rcard, LV_SYMBOL_CLOSE, 64, 44,
                                              0x424242, rename_cancel_cb, NULL,
                                              "totp_rename_cancel_btn");
    lv_obj_set_pos(rcancel, 14, 112);
    lv_obj_t *rsave = ui_icon_button_create(rcard, LV_SYMBOL_OK, 64, 44,
                                            UI_COL_GREEN, rename_save_cb,
                                            NULL, "totp_rename_save_btn");
    lv_obj_set_pos(rsave, 222, 112);

    /* Delete confirmation modal */
    delete_modal = ui_modal_create(scr);
    lv_obj_t *dcard = ui_modal_card(delete_modal, 300, 152, 150);
    delete_prompt_lbl = lv_label_create(dcard);
    lv_label_set_text(delete_prompt_lbl, "");
    lv_obj_set_style_text_color(delete_prompt_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(delete_prompt_lbl, &lv_font_montserrat_14, 0);
    lv_obj_set_width(delete_prompt_lbl, 272);
    lv_obj_set_height(delete_prompt_lbl, 40);
    lv_label_set_long_mode(delete_prompt_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_pos(delete_prompt_lbl, 14, 12);
    ui_set_name(delete_prompt_lbl, "totp_delete_prompt");
    lv_obj_t *dcancel = ui_icon_button_create(dcard, LV_SYMBOL_CLOSE, 64, 44,
                                              0x424242, delete_cancel_cb, NULL,
                                              "totp_delete_cancel_btn");
    lv_obj_set_pos(dcancel, 14, 96);
    lv_obj_t *dconfirm = ui_icon_button_create(dcard, LV_SYMBOL_TRASH, 64, 44,
                                               UI_COL_RED, delete_confirm_cb,
                                               NULL, "totp_delete_confirm_btn");
    lv_obj_set_pos(dconfirm, 222, 96);
}

bool scr_totp_entry_open_ex(uint32_t entry_id, bool edit_mode)
{
    if (g_app.locked || !secure_storage_vault_ready()) return false;
    if (!totp_find(entry_id)) return false;
    s_entry_id = entry_id;
    s_editing = edit_mode;
    memset(&s_live_cache, 0, sizeof(s_live_cache));
    app_navigate_to(SCR_TOTP_ENTRY);
    scr_totp_entry_refresh();
    return true;
}

bool scr_totp_entry_open(uint32_t entry_id)
{
    return scr_totp_entry_open_ex(entry_id, false);
}

uint32_t scr_totp_entry_current_id(bool *editing)
{
    if (editing) *editing = s_editing;
    return !g_app.locked && secure_storage_vault_ready() &&
           s_entry_id && totp_find(s_entry_id) ? s_entry_id : 0;
}

void scr_totp_entry_leave(void)
{
    ui_keyboard_hide();
    wipe_modals();
    ui_modal_close(rename_modal);
    ui_modal_close(delete_modal);
    s_entry_id = 0;
    s_editing = false;
    memset(&s_live_cache, 0, sizeof(s_live_cache));
    if (edit_btn) lv_obj_add_flag(edit_btn, LV_OBJ_FLAG_HIDDEN);
    if (done_btn) lv_obj_add_flag(done_btn, LV_OBJ_FLAG_HIDDEN);
    if (rename_btn) lv_obj_add_flag(rename_btn, LV_OBJ_FLAG_HIDDEN);
    if (delete_btn) lv_obj_add_flag(delete_btn, LV_OBJ_FLAG_HIDDEN);
    if (content) ui_wipe_text_tree(content);
}

void scr_totp_entry_refresh(void)
{
    if (!content) return;
    if (status_bar) ui_status_bar_refresh(status_bar);
    if (g_app.locked || !secure_storage_vault_ready()) {
        s_entry_id = 0;
        s_editing = false;
        memset(&s_live_cache, 0, sizeof(s_live_cache));
        wipe_modals();
        ui_modal_close(rename_modal);
        ui_modal_close(delete_modal);
        if (edit_btn) lv_obj_add_flag(edit_btn, LV_OBJ_FLAG_HIDDEN);
        if (done_btn) lv_obj_add_flag(done_btn, LV_OBJ_FLAG_HIDDEN);
        if (rename_btn) lv_obj_add_flag(rename_btn, LV_OBJ_FLAG_HIDDEN);
        if (delete_btn) lv_obj_add_flag(delete_btn, LV_OBJ_FLAG_HIDDEN);
        ui_wipe_text_tree(content);
        lv_obj_t *labels[] = {
            code_lbl, title_lbl, subtitle_lbl, meta_lbl, issuer_lbl,
            account_lbl, secret_lbl, hint_lbl, remaining_lbl,
            clock_warn_lbl,
        };
        for (size_t i = 0; i < sizeof(labels) / sizeof(labels[0]); i++) {
            if (labels[i]) lv_label_set_text(labels[i], "");
        }
        lv_obj_add_flag(clock_warn_lbl, LV_OBJ_FLAG_HIDDEN);
        return;
    }
    totp_entry_t *entry = s_entry_id ? totp_find(s_entry_id) : NULL;
    if (!entry) {
        s_entry_id = 0;
        s_editing = false;
        memset(&s_live_cache, 0, sizeof(s_live_cache));
        wipe_modals();
        ui_modal_close(rename_modal);
        ui_modal_close(delete_modal);
        if (g_app.current_screen == SCR_TOTP_ENTRY) {
            app_navigate_to(SCR_TOTP);
            scr_totp_refresh();
        }
        return;
    }
    lv_label_set_text(title_lbl, entry->title);
    lv_label_set_text(subtitle_lbl,
                      entry->issuer[0] && entry->account[0]
                          ? "" : (entry->issuer[0] ? entry->issuer :
                                  (entry->account[0] ? entry->account : "")));
    if (entry->issuer[0] && entry->account[0]) {
        char sub[TOTP_MAX_ISSUER_LEN + TOTP_MAX_ACCOUNT_LEN + 8];
        snprintf(sub, sizeof(sub), "%s - %s", entry->issuer, entry->account);
        lv_label_set_text(subtitle_lbl, sub);
    }
    char meta[64];
    snprintf(meta, sizeof(meta), "%s - %u digits - %u s",
             totp_algorithm_name(entry->algorithm), (unsigned)entry->digits,
             (unsigned)entry->period);
    lv_label_set_text(meta_lbl, meta);
    if (entry->issuer[0]) {
        char buf[TOTP_MAX_ISSUER_LEN + 16];
        snprintf(buf, sizeof(buf), "Issuer: %s", entry->issuer);
        lv_label_set_text(issuer_lbl, buf);
    } else {
        lv_label_set_text(issuer_lbl, "Issuer: (not set)");
    }
    if (entry->account[0]) {
        char buf[TOTP_MAX_ACCOUNT_LEN + 16];
        snprintf(buf, sizeof(buf), "Account: %s", entry->account);
        lv_label_set_text(account_lbl, buf);
    } else {
        lv_label_set_text(account_lbl, "Account: (not set)");
    }
    char secbuf[64];
    snprintf(secbuf, sizeof(secbuf), "Secret masked (%u bytes)",
             (unsigned)entry->secret_len);
    lv_label_set_text(secret_lbl, secbuf);

    if (hint_lbl)
        lv_obj_set_style_text_color(hint_lbl,
                                    lv_color_hex(UI_COL_MUTED), 0);
    if (s_editing) {
        lv_obj_add_flag(edit_btn, LV_OBJ_FLAG_HIDDEN);
        lv_obj_clear_flag(done_btn, LV_OBJ_FLAG_HIDDEN);
        lv_obj_clear_flag(rename_btn, LV_OBJ_FLAG_HIDDEN);
        lv_obj_clear_flag(delete_btn, LV_OBJ_FLAG_HIDDEN);
        lv_obj_set_width(title_lbl, 184);
        lv_label_set_text(hint_lbl,
                          "Editing entry - changes save immediately");
    } else {
        lv_obj_clear_flag(edit_btn, LV_OBJ_FLAG_HIDDEN);
        lv_obj_add_flag(done_btn, LV_OBJ_FLAG_HIDDEN);
        lv_obj_add_flag(rename_btn, LV_OBJ_FLAG_HIDDEN);
        lv_obj_add_flag(delete_btn, LV_OBJ_FLAG_HIDDEN);
        lv_obj_set_width(title_lbl, 276);
        lv_label_set_text(hint_lbl,
                          "Codes refresh every second from the device clock");
    }
    update_live(entry);
}

void scr_totp_entry_tick(void)
{
    if (g_app.current_screen != SCR_TOTP_ENTRY) return;
    if (g_app.locked || !secure_storage_vault_ready()) return;
    totp_entry_t *entry = s_entry_id ? totp_find(s_entry_id) : NULL;
    if (entry) update_live(entry);
}

void scr_totp_entry_destroy(void)
{
    if (g_app.screens[SCR_TOTP_ENTRY]) {
        ui_wipe_text_tree(g_app.screens[SCR_TOTP_ENTRY]);
        lv_obj_delete(g_app.screens[SCR_TOTP_ENTRY]);
        g_app.screens[SCR_TOTP_ENTRY] = NULL;
    }
    status_bar = NULL;
    content = NULL;
    code_lbl = NULL;
    title_lbl = NULL;
    subtitle_lbl = NULL;
    meta_lbl = NULL;
    issuer_lbl = NULL;
    account_lbl = NULL;
    secret_lbl = NULL;
    hint_lbl = NULL;
    remaining_lbl = NULL;
    progress_bar = NULL;
    clock_warn_lbl = NULL;
    edit_btn = NULL;
    done_btn = NULL;
    rename_btn = NULL;
    delete_btn = NULL;
    rename_modal = NULL;
    rename_ta = NULL;
    rename_error_lbl = NULL;
    delete_modal = NULL;
    delete_prompt_lbl = NULL;
    s_entry_id = 0;
    s_editing = false;
    memset(&s_live_cache, 0, sizeof(s_live_cache));
}
