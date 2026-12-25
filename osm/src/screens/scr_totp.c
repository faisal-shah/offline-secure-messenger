/**
 * Authenticator — encrypted TOTP entry list (vault tier).
 * Reached from Device & Hosts -> Device tab. Displays live codes, remaining
 * seconds and a period progress bar for every stored entry; codes update once
 * per second from the device clock (hal_time_now()).
 */
#include "scr_totp.h"
#include "scr_totp_entry.h"
#include "scr_hosts.h"
#include "scr_home.h"
#include "scr_contacts.h"
#include "ui_common.h"
#include "../app.h"
#include "../totp.h"
#include "../data/totp_store.h"
#include "../security/secure_storage.h"
#include "../hal/hal_time.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *status_bar;
static lv_obj_t *list_cont;
static lv_obj_t *new_modal;
static lv_obj_t *new_title_ta;
static lv_obj_t *new_uri_ta;
static lv_obj_t *new_error_lbl;

static lv_obj_t *row_code[MAX_TOTP_ENTRIES];
static lv_obj_t *row_progress[MAX_TOTP_ENTRIES];
static lv_obj_t *row_remaining[MAX_TOTP_ENTRIES];
static lv_obj_t *row_name[MAX_TOTP_ENTRIES];
static lv_obj_t *row_meta[MAX_TOTP_ENTRIES];

typedef struct {
    bool     valid;
    uint32_t entry_id;
    uint8_t  algorithm;
    uint8_t  digits;
    uint16_t period;
    uint64_t counter;
    uint32_t code;
    char     code_text[16];
} totp_row_cache_t;
static totp_row_cache_t row_cache[MAX_TOTP_ENTRIES];
static screen_id_t back_screen = SCR_HOSTS;

static void label_set_if_changed(lv_obj_t *lbl, const char *text)
{
    if (!lbl || !text) return;
    const char *cur = lv_label_get_text(lbl);
    if (cur && strcmp(cur, text) == 0) return;
    lv_label_set_text(lbl, text);
}

static void clear_row_cache(void)
{
    memset(row_cache, 0, sizeof(row_cache));
}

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

static void input_changed_cb(lv_event_t *e)
{
    (void)e;
    if (new_error_lbl) lv_label_set_text(new_error_lbl, "");
}

static void add_cb(lv_event_t *e)
{
    (void)e;
    wipe_and_set_ta(new_title_ta, "");
    wipe_and_set_ta(new_uri_ta, "");
    if (g_app.totp_count >= MAX_TOTP_ENTRIES)
        lv_label_set_text_fmt(new_error_lbl,
            "Authenticator full (%u) - delete an entry first",
            (unsigned)MAX_TOTP_ENTRIES);
    else
        lv_label_set_text(new_error_lbl, "");
    ui_modal_open(new_modal);
}

static void new_cancel_cb(lv_event_t *e)
{
    (void)e;
    wipe_and_set_ta(new_title_ta, "");
    wipe_and_set_ta(new_uri_ta, "");
    if (new_error_lbl) lv_label_set_text(new_error_lbl, "");
    ui_keyboard_hide();
    ui_modal_close(new_modal);
}

static bool starts_with_ci(const char *s, const char *prefix)
{
    while (*prefix) {
        char a = *s++;
        char b = *prefix++;
        if (a >= 'a' && a <= 'z') a = (char)(a - 'a' + 'A');
        if (b >= 'a' && b <= 'z') b = (char)(b - 'a' + 'A');
        if (a != b) return false;
    }
    return true;
}

static void new_save_cb(lv_event_t *e)
{
    (void)e;
    const char *raw_title = lv_textarea_get_text(new_title_ta);
    const char *raw_input = lv_textarea_get_text(new_uri_ta);
    if (!raw_input || !raw_input[0]) {
        lv_label_set_text(new_error_lbl,
                          "Enter an otpauth:// URI or Base32 secret");
        return;
    }
    if (g_app.totp_count >= MAX_TOTP_ENTRIES) {
        lv_label_set_text_fmt(new_error_lbl,
            "Authenticator full (%u) - delete an entry first",
            (unsigned)MAX_TOTP_ENTRIES);
        return;
    }

    totp_parsed_t parsed;
    memset(&parsed, 0, sizeof(parsed));
    parsed.algorithm = TOTP_ALG_SHA1;
    parsed.digits = TOTP_DEFAULT_DIGITS;
    parsed.period = TOTP_DEFAULT_PERIOD;
    totp_err_t err = TOTP_OK;
    const char *p = raw_input;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    bool looks_uri = starts_with_ci(p, "otpauth:") ||
                     strstr(p, "://") != NULL;
    if (looks_uri) {
        err = totp_parse_uri(p, &parsed);
    } else {
        size_t slen = 0;
        err = totp_decode_secret(p, parsed.secret, sizeof(parsed.secret),
                                 &slen);
        if (err == TOTP_OK) parsed.secret_len = (uint8_t)slen;
    }
    if (err != TOTP_OK) {
        lv_label_set_text(new_error_lbl, totp_err_str(err));
        totp_parsed_wipe(&parsed);
        return;
    }

    char title[TOTP_MAX_TITLE_LEN];
    if (raw_title && raw_title[0]) {
        if (!totp_valid_title(raw_title)) {
            lv_label_set_text(new_error_lbl,
                              "Use 1-47 visible chars, not only spaces");
            totp_parsed_wipe(&parsed);
            return;
        }
        snprintf(title, sizeof(title), "%s", raw_title);
    } else {
        totp_default_title(parsed.issuer, parsed.account, title,
                           sizeof(title));
    }
    if (totp_find_duplicate(parsed.issuer, parsed.account, parsed.secret,
                            parsed.secret_len, parsed.algorithm,
                            parsed.digits, parsed.period)) {
        lv_label_set_text(new_error_lbl, totp_err_str(TOTP_ERR_DUPLICATE));
        totp_parsed_wipe(&parsed);
        return;
    }
    if (!totp_add(title, parsed.issuer, parsed.account, parsed.secret,
                  parsed.secret_len, parsed.algorithm, parsed.digits,
                  parsed.period)) {
        lv_label_set_text(new_error_lbl, "Could not save entry");
        totp_parsed_wipe(&parsed);
        return;
    }
    totp_parsed_wipe(&parsed);
    wipe_and_set_ta(new_title_ta, "");
    wipe_and_set_ta(new_uri_ta, "");
    lv_label_set_text(new_error_lbl, "");
    ui_keyboard_hide();
    ui_modal_close(new_modal);
    scr_totp_refresh();
}

static void entry_row_cb(lv_event_t *e)
{
    uint32_t id = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    if (!totp_find(id)) return;
    scr_totp_entry_open(id);
}

static void style_progress_bar(lv_obj_t *bar)
{
    lv_bar_set_range(bar, 0, TOTP_DEFAULT_PERIOD);
    lv_bar_set_value(bar, TOTP_DEFAULT_PERIOD, LV_ANIM_OFF);
    lv_obj_set_style_bg_color(bar, lv_color_hex(UI_COL_INPUT_BG), 0);
    lv_obj_set_style_bg_opa(bar, LV_OPA_COVER, 0);
    lv_obj_set_style_bg_color(bar, lv_color_hex(UI_COL_PRIMARY),
                              LV_PART_INDICATOR);
    lv_obj_set_style_bg_opa(bar, LV_OPA_COVER, LV_PART_INDICATOR);
    lv_obj_set_style_radius(bar, 3, 0);
    lv_obj_set_style_radius(bar, 3, LV_PART_INDICATOR);
    lv_obj_remove_flag(bar, LV_OBJ_FLAG_CLICKABLE);
}

static void update_rows(void)
{
    if (!list_cont) return;
    time_t now = hal_time_now();
    bool clock_ok = hal_time_is_set();
    uint64_t ts = clock_ok ? (uint64_t)now : 0;
    for (uint32_t i = 0; i < g_app.totp_count && i < MAX_TOTP_ENTRIES; i++) {
        totp_entry_t *entry = &g_app.totp_entries[i];
        if (!row_code[i] || !row_progress[i] || !row_remaining[i]) continue;
        totp_row_cache_t *cache = &row_cache[i];
        const char *code_text = "------";
        if (clock_ok) {
            uint32_t period = entry->period >= TOTP_PERIOD_MIN
                ? entry->period : TOTP_DEFAULT_PERIOD;
            uint64_t counter = ts / (uint64_t)period;
            bool hit = entry->period >= TOTP_PERIOD_MIN &&
                       cache->valid && cache->entry_id == entry->id &&
                       cache->algorithm == entry->algorithm &&
                       cache->digits == entry->digits &&
                       cache->period == entry->period &&
                       cache->counter == counter;
            if (!hit) {
                uint32_t code = 0;
                cache->valid = false;
                cache->code_text[0] = '\0';
                if (totp_generate_entry(entry, ts, &code)) {
                    totp_code_format(code, entry->digits, cache->code_text,
                                     sizeof(cache->code_text));
                    cache->entry_id = entry->id;
                    cache->algorithm = entry->algorithm;
                    cache->digits = entry->digits;
                    cache->period = entry->period;
                    cache->counter = counter;
                    cache->code = code;
                    cache->valid = true;
                }
            }
            if (cache->valid) code_text = cache->code_text;
        } else {
            cache->valid = false;
        }
        label_set_if_changed(row_code[i], code_text);
        uint32_t rem = clock_ok
            ? totp_remaining_seconds(ts, entry->period)
            : 0;
        if (lv_bar_get_max_value(row_progress[i]) != (int32_t)entry->period)
            lv_bar_set_range(row_progress[i], 0, entry->period);
        if (lv_bar_get_value(row_progress[i]) != (int32_t)rem)
            lv_bar_set_value(row_progress[i], (int32_t)rem, LV_ANIM_OFF);
        char rem_buf[16];
        if (clock_ok)
            snprintf(rem_buf, sizeof(rem_buf), "%us", (unsigned)rem);
        else
            snprintf(rem_buf, sizeof(rem_buf), "--");
        label_set_if_changed(row_remaining[i], rem_buf);
    }
}

void scr_totp_leave(void)
{
    ui_keyboard_hide();
    wipe_and_set_ta(new_title_ta, "");
    wipe_and_set_ta(new_uri_ta, "");
    if (new_error_lbl) lv_label_set_text(new_error_lbl, "");
    ui_modal_close(new_modal);
    memset(row_code, 0, sizeof(row_code));
    memset(row_progress, 0, sizeof(row_progress));
    memset(row_remaining, 0, sizeof(row_remaining));
    memset(row_name, 0, sizeof(row_name));
    memset(row_meta, 0, sizeof(row_meta));
    clear_row_cache();
    if (list_cont) {
        ui_wipe_text_tree(list_cont);
        lv_obj_clean(list_cont);
    }
}

void scr_totp_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_TOTP] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_totp");

    status_bar = ui_status_bar_create(scr);

    lv_obj_t *header = ui_header_create(scr, "Authenticator");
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
                                               "totp_add_btn");
    lv_obj_align(add_btn, LV_ALIGN_RIGHT_MID, -8, 0);

    list_cont = lv_obj_create(scr);
    lv_obj_set_size(list_cont, DEVICE_HOR_RES,
                    DEVICE_VER_RES - UI_STATUS_H - UI_HEADER_H);
    lv_obj_set_pos(list_cont, 0, UI_STATUS_H + UI_HEADER_H);
    lv_obj_set_style_bg_color(list_cont, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(list_cont, 0, 0);
    lv_obj_set_style_radius(list_cont, 0, 0);
    lv_obj_set_style_pad_all(list_cont, 10, 0);
    lv_obj_set_style_pad_row(list_cont, 8, 0);
    lv_obj_set_layout(list_cont, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(list_cont, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scrollbar_mode(list_cont, LV_SCROLLBAR_MODE_AUTO);
    lv_obj_set_scroll_dir(list_cont, LV_DIR_VER);
    ui_set_name(list_cont, "totp_list");

    new_modal = ui_modal_create(scr);
    lv_obj_t *card = ui_modal_card(new_modal, 300, 238, 10);
    lv_obj_t *title = lv_label_create(card);
    lv_label_set_text(title, "Add Authenticator Entry");
    lv_obj_set_style_text_color(title, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(title, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(title, 14, 8);

    lv_obj_t *cap1 = lv_label_create(card);
    lv_label_set_text(cap1, "Entry name (optional)");
    lv_obj_set_style_text_color(cap1, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(cap1, &lv_font_montserrat_12, 0);
    lv_obj_set_pos(cap1, 14, 32);

    new_title_ta = ui_textarea_create(card, 272, 38,
                                      "Entry name or leave blank",
                                      "totp_new_title_input");
    lv_obj_set_style_text_font(new_title_ta, &lv_font_montserrat_14, 0);
    lv_obj_set_pos(new_title_ta, 14, 46);
    lv_textarea_set_max_length(new_title_ta, TOTP_MAX_TITLE_LEN - 1);
    ui_textarea_attach(new_title_ta);
    lv_obj_add_event_cb(new_title_ta, input_changed_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(new_title_ta, input_changed_cb, LV_EVENT_CLICKED,
                        NULL);
    lv_obj_add_event_cb(new_title_ta, input_changed_cb, LV_EVENT_FOCUSED,
                        NULL);

    lv_obj_t *cap2 = lv_label_create(card);
    lv_label_set_text(cap2, "otpauth:// URI or Base32 secret");
    lv_obj_set_style_text_color(cap2, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(cap2, &lv_font_montserrat_12, 0);
    lv_obj_set_pos(cap2, 14, 88);

    new_uri_ta = ui_textarea_create(card, 272, 44,
                                    "otpauth://totp/... or BASE32",
                                    "totp_new_uri_input");
    lv_obj_set_style_text_font(new_uri_ta, &lv_font_montserrat_12, 0);
    lv_obj_set_pos(new_uri_ta, 14, 102);
    lv_textarea_set_max_length(new_uri_ta, TOTP_MAX_URI_LEN - 1);
    ui_textarea_attach(new_uri_ta);
    lv_obj_add_event_cb(new_uri_ta, input_changed_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(new_uri_ta, input_changed_cb, LV_EVENT_CLICKED, NULL);
    lv_obj_add_event_cb(new_uri_ta, input_changed_cb, LV_EVENT_FOCUSED, NULL);

    new_error_lbl = lv_label_create(card);
    lv_label_set_text(new_error_lbl, "");
    lv_obj_set_style_text_color(new_error_lbl, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(new_error_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(new_error_lbl, 272);
    lv_obj_set_height(new_error_lbl, 30);
    lv_label_set_long_mode(new_error_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_pos(new_error_lbl, 14, 148);
    ui_set_name(new_error_lbl, "totp_new_error");

    lv_obj_t *cancel = ui_icon_button_create(card, LV_SYMBOL_CLOSE, 64, 44,
                                              0x424242, new_cancel_cb, NULL,
                                              "totp_new_cancel_btn");
    lv_obj_set_pos(cancel, 14, 184);
    lv_obj_t *save = ui_icon_button_create(card, LV_SYMBOL_OK, 64, 44,
                                           UI_COL_GREEN, new_save_cb, NULL,
                                           "totp_new_save_btn");
    lv_obj_set_pos(save, 222, 184);
}

void scr_totp_refresh(void)
{
    if (!list_cont) return;
    if (status_bar) ui_status_bar_refresh(status_bar);
    if (g_app.locked || !secure_storage_vault_ready()) {
        wipe_and_set_ta(new_title_ta, "");
        wipe_and_set_ta(new_uri_ta, "");
        if (new_error_lbl) lv_label_set_text(new_error_lbl, "");
        ui_modal_close(new_modal);
    }
    ui_wipe_text_tree(list_cont);
    lv_obj_clean(list_cont);
    memset(row_code, 0, sizeof(row_code));
    memset(row_progress, 0, sizeof(row_progress));
    memset(row_remaining, 0, sizeof(row_remaining));
    memset(row_name, 0, sizeof(row_name));
    memset(row_meta, 0, sizeof(row_meta));
    clear_row_cache();

    if (g_app.totp_count == 0) {
        lv_obj_t *lbl = lv_label_create(list_cont);
        lv_label_set_text(lbl,
                          "No authenticator entries.\nTap + to add one or "
                          "provision from the Companion App.");
        lv_obj_set_style_text_color(lbl, lv_color_hex(0x888888), 0);
        lv_obj_set_style_text_font(lbl, &lv_font_montserrat_14, 0);
        lv_obj_set_style_text_line_space(lbl, 4, 0);
        lv_obj_set_style_text_align(lbl, LV_TEXT_ALIGN_CENTER, 0);
        lv_obj_set_width(lbl, LV_PCT(100));
        lv_obj_set_style_pad_top(lbl, 40, 0);
        ui_set_name(lbl, "totp_empty");
        return;
    }

    if (!hal_time_is_set()) {
        lv_obj_t *warn = lv_label_create(list_cont);
        lv_label_set_text(warn,
            "Device clock not set - open Date & Time to set it.");
        lv_obj_set_style_text_color(warn, lv_color_hex(UI_COL_AMBER), 0);
        lv_obj_set_style_text_font(warn, &lv_font_montserrat_12, 0);
        lv_obj_set_width(warn, 300);
        lv_obj_set_height(warn, 32);
        lv_label_set_long_mode(warn, LV_LABEL_LONG_WRAP);
        ui_set_name(warn, "totp_clock_warning");
    }

    {
        app_capacity_t cap;
        app_capacity_get(APP_CAP_TOTP, &cap);
        if (app_capacity_near_full(&cap)) {
            lv_obj_t *warn = lv_label_create(list_cont);
            char wbuf[128];
            if (app_capacity_is_full(&cap))
                snprintf(wbuf, sizeof(wbuf),
                    "Authenticator full (%u) - delete an entry first",
                    (unsigned)cap.total);
            else
                snprintf(wbuf, sizeof(wbuf),
                    "Authenticator %u/%u (%u left) - delete unused entries",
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
            ui_set_name(warn, "totp_capacity_warning");
        }
    }

    for (uint32_t i = 0; i < g_app.totp_count && i < MAX_TOTP_ENTRIES; i++) {
        totp_entry_t *entry = &g_app.totp_entries[i];
        lv_obj_t *row = lv_obj_create(list_cont);
        lv_obj_set_size(row, 300, 82);
        lv_obj_set_style_bg_color(row, lv_color_hex(UI_COL_PANEL), 0);
        lv_obj_set_style_border_width(row, 0, 0);
        lv_obj_set_style_radius(row, 8, 0);
        lv_obj_set_style_pad_all(row, 0, 0);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_add_flag(row, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_add_event_cb(row, entry_row_cb, LV_EVENT_CLICKED,
                            (void *)(uintptr_t)entry->id);
        ui_set_name_fmt(row, "totp_entry_row:%u", (unsigned)entry->id);

        lv_obj_t *name = lv_label_create(row);
        lv_label_set_text(name, entry->title);
        lv_obj_set_style_text_color(name, lv_color_white(), 0);
        lv_obj_set_style_text_font(name, &lv_font_montserrat_14, 0);
        lv_obj_set_width(name, 164);
        lv_obj_set_height(name, 20);
        lv_label_set_long_mode(name, LV_LABEL_LONG_DOT);
        lv_obj_set_pos(name, 12, 8);
        ui_set_name_fmt(name, "totp_entry_name:%u", (unsigned)entry->id);
        row_name[i] = name;

        lv_obj_t *meta = lv_label_create(row);
        char mbuf[136];
        if (entry->issuer[0] && entry->account[0])
            snprintf(mbuf, sizeof(mbuf), "%s - %s", entry->issuer,
                     entry->account);
        else if (entry->issuer[0])
            snprintf(mbuf, sizeof(mbuf), "%s", entry->issuer);
        else if (entry->account[0])
            snprintf(mbuf, sizeof(mbuf), "%s", entry->account);
        else
            snprintf(mbuf, sizeof(mbuf), "Authenticator code");
        lv_label_set_text(meta, mbuf);
        lv_obj_set_style_text_color(meta, lv_color_hex(UI_COL_MUTED), 0);
        lv_obj_set_style_text_font(meta, &lv_font_montserrat_10, 0);
        lv_obj_set_width(meta, 164);
        lv_obj_set_height(meta, 16);
        lv_label_set_long_mode(meta, LV_LABEL_LONG_DOT);
        lv_obj_set_pos(meta, 12, 31);
        ui_set_name_fmt(meta, "totp_entry_meta:%u", (unsigned)entry->id);
        row_meta[i] = meta;

        lv_obj_t *code = lv_label_create(row);
        lv_label_set_text(code, "------");
        lv_obj_set_style_text_color(code, lv_color_hex(UI_COL_PRIMARY), 0);
        lv_obj_set_style_text_font(code, &lv_font_montserrat_24, 0);
        lv_obj_set_width(code, 118);
        lv_obj_set_height(code, 32);
        lv_obj_set_style_text_align(code, LV_TEXT_ALIGN_RIGHT, 0);
        lv_obj_set_pos(code, 170, 4);
        ui_set_name_fmt(code, "totp_entry_code:%u", (unsigned)entry->id);
        row_code[i] = code;

        lv_obj_t *bar = lv_bar_create(row);
        lv_obj_set_size(bar, 246, 6);
        lv_obj_set_pos(bar, 12, 58);
        style_progress_bar(bar);
        ui_set_name_fmt(bar, "totp_entry_progress:%u",
                        (unsigned)entry->id);
        row_progress[i] = bar;

        lv_obj_t *rem = lv_label_create(row);
        lv_label_set_text(rem, "--");
        lv_obj_set_style_text_color(rem, lv_color_hex(UI_COL_MUTED), 0);
        lv_obj_set_style_text_font(rem, &lv_font_montserrat_10, 0);
        lv_obj_set_width(rem, 36);
        lv_obj_set_height(rem, 14);
        lv_obj_set_style_text_align(rem, LV_TEXT_ALIGN_RIGHT, 0);
        lv_obj_set_pos(rem, 254, 53);
        ui_set_name_fmt(rem, "totp_entry_remaining:%u",
                        (unsigned)entry->id);
        row_remaining[i] = rem;
    }
    update_rows();
}

void scr_totp_tick(void)
{
    if (g_app.current_screen != SCR_TOTP) return;
    if (g_app.locked || !secure_storage_vault_ready()) return;
    update_rows();
}

void scr_totp_open(screen_id_t back)
{
    if (back != SCR_TOTP) back_screen = back;
    scr_totp_refresh();
    app_navigate_to(SCR_TOTP);
    scr_totp_refresh();
}

void scr_totp_destroy(void)
{
    if (g_app.screens[SCR_TOTP]) {
        ui_wipe_text_tree(g_app.screens[SCR_TOTP]);
        lv_obj_delete(g_app.screens[SCR_TOTP]);
        g_app.screens[SCR_TOTP] = NULL;
    }
    status_bar = NULL;
    list_cont = NULL;
    new_modal = NULL;
    new_title_ta = NULL;
    new_uri_ta = NULL;
    new_error_lbl = NULL;
    memset(row_code, 0, sizeof(row_code));
    memset(row_progress, 0, sizeof(row_progress));
    memset(row_remaining, 0, sizeof(row_remaining));
    memset(row_name, 0, sizeof(row_name));
    memset(row_meta, 0, sizeof(row_meta));
    clear_row_cache();
}
