/**
 * Nearby Devices screen + global nearby contact-request prompt.
 *
 * Initiator side: scans for nearby OSM devices over BLE, lists candidates,
 * taps one to connect and exchange identity public keys, then reports success
 * (with device ID and a six-digit comparison code) or failure. Responder side:
 * a top-layer modal on any screen asks the user to approve/deny the incoming
 * request and reports the result; both screens show the same safety code.
 */
#include "scr_nearby.h"
#include "scr_contacts.h"
#include "ui_common.h"
#include "../app.h"
#include "../peer.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *status_bar;
static lv_obj_t *status_lbl;
static lv_obj_t *list_cont;
static lv_obj_t *action_btn;
static lv_obj_t *action_lbl;
static uint32_t  last_generation;
static peer_state_t last_state;
static bool s_seen_scan;

/* Candidate rows are kept stable by BLE address and updated in place so RSSI
 * updates never destroy a row between touch-down and touch-up. */
static lv_obj_t *row_objs[PEER_MAX_CANDIDATES];
static lv_obj_t *row_name_lbls[PEER_MAX_CANDIDATES];
static lv_obj_t *row_sub_lbls[PEER_MAX_CANDIDATES];
static uint8_t  row_addrs[PEER_MAX_CANDIDATES][6];
static uint8_t  row_addr_types[PEER_MAX_CANDIDATES];
static uint32_t row_count;
static int      empty_mode = -1; /* -1 none, 0 scanning, 1 scan done */

/* Top-layer nearby request prompt (created lazily; survives screen changes) */
static lv_obj_t *peer_modal;
static lv_obj_t *peer_title;
static lv_obj_t *peer_name_lbl;
static lv_obj_t *peer_id_lbl;
static lv_obj_t *peer_hint_lbl;
static lv_obj_t *peer_deny_btn;
static lv_obj_t *peer_approve_btn;
static peer_prompt_state_t last_prompt_state = PEER_PROMPT_NONE;
static int last_prompt_status = 0;
static bool s_prompt_press_valid;
static uint32_t s_prompt_press_gen;

static void nearby_back_cb(lv_event_t *e)
{
    (void)e;
    app_peer_cancel_initiator();
    app_navigate_to(SCR_CONTACTS);
    scr_contacts_refresh();
}

static void nearby_row_cb(lv_event_t *e)
{
    uint32_t idx = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    if (app_peer_connect_candidate(idx))
        scr_nearby_refresh();
}

static void nearby_action_cb(lv_event_t *e)
{
    (void)e;
    peer_state_t st = app_peer_state();
    switch (st) {
    case PEER_STATE_SUCCESS:
        app_peer_cancel_initiator();
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        break;
    case PEER_STATE_SCANNING:
        app_peer_stop_scan();
        break;
    case PEER_STATE_CONNECTING:
    case PEER_STATE_DISCOVERING:
    case PEER_STATE_SENDING:
    case PEER_STATE_WAITING:
        app_peer_cancel_initiator();
        break;
    default:
        (void)app_peer_start_scan();
        break;
    }
    scr_nearby_refresh();
}

static void peer_prompt_pressed_cb(lv_event_t *e)
{
    (void)e;
    s_prompt_press_valid = true;
    s_prompt_press_gen = app_peer_prompt_sequence();
}

/* A press only commits if the exact prompt generation it started on is still
 * current; replacing prompt A with prompt B under a held finger must never
 * approve B. */
static bool peer_prompt_click_current(void)
{
    bool ok = s_prompt_press_valid &&
              s_prompt_press_gen == app_peer_prompt_sequence();
    s_prompt_press_valid = false;
    return ok;
}

static void peer_approve_cb(lv_event_t *e)
{
    (void)e;
    if (!peer_prompt_click_current()) {
        scr_nearby_prompt_sync();
        return;
    }
    if (app_peer_prompt_state() == PEER_PROMPT_PENDING)
        (void)app_peer_prompt_approve();
    else if (app_peer_prompt_state() == PEER_PROMPT_RESULT)
        app_peer_prompt_dismiss();
    scr_nearby_prompt_sync();
    if (g_app.current_screen == SCR_CONTACTS)
        scr_contacts_refresh();
}

static void peer_deny_cb(lv_event_t *e)
{
    (void)e;
    if (!peer_prompt_click_current()) {
        scr_nearby_prompt_sync();
        return;
    }
    app_peer_prompt_deny();
    scr_nearby_prompt_sync();
}

static void peer_format_id(const char *pid, char *out, size_t out_len)
{
    if (!out || out_len == 0) return;
    if (!pid || !pid[0]) {
        out[0] = '\0';
        return;
    }
    size_t plen = strlen(pid);
    if (plen > 16)
        snprintf(out, out_len, "ID: %.8s...%s", pid, pid + plen - 4);
    else
        snprintf(out, out_len, "ID: %s", pid);
}

static void ensure_peer_modal(void)
{
    if (peer_modal) return;
    lv_obj_t *top = lv_layer_top();
    if (!top) return;
    peer_modal = ui_modal_create(lv_layer_top());
    lv_obj_t *card = ui_modal_card(peer_modal, 300, 224, 128);

    peer_title = lv_label_create(card);
    lv_obj_set_style_text_color(peer_title, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(peer_title, &lv_font_montserrat_20, 0);
    lv_obj_set_pos(peer_title, 14, 12);
    ui_set_name(peer_title, "peer_prompt_title");

    peer_name_lbl = lv_label_create(card);
    lv_obj_set_style_text_color(peer_name_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(peer_name_lbl, &lv_font_montserrat_16, 0);
    lv_obj_set_width(peer_name_lbl, 272);
    lv_label_set_long_mode(peer_name_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_height(peer_name_lbl, 22);
    lv_obj_set_pos(peer_name_lbl, 14, 44);
    ui_set_name(peer_name_lbl, "peer_prompt_name");

    peer_id_lbl = lv_label_create(card);
    lv_obj_set_style_text_color(peer_id_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(peer_id_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(peer_id_lbl, 272);
    lv_label_set_long_mode(peer_id_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_height(peer_id_lbl, 18);
    lv_obj_set_pos(peer_id_lbl, 14, 70);
    ui_set_name(peer_id_lbl, "peer_prompt_id");

    peer_hint_lbl = lv_label_create(card);
    lv_obj_set_style_text_color(peer_hint_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(peer_hint_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(peer_hint_lbl, 272);
    lv_obj_set_height(peer_hint_lbl, 64);
    lv_label_set_long_mode(peer_hint_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_line_space(peer_hint_lbl, 2, 0);
    lv_obj_set_pos(peer_hint_lbl, 14, 92);
    ui_set_name(peer_hint_lbl, "peer_prompt_hint");

    peer_deny_btn = ui_button_create(card, "Deny", 124, 44, 0x424242,
                                     peer_deny_cb, NULL);
    lv_obj_set_pos(peer_deny_btn, 14, 166);
    lv_obj_add_event_cb(peer_deny_btn, peer_prompt_pressed_cb,
                        LV_EVENT_PRESSED, NULL);
    ui_set_name(peer_deny_btn, "peer_prompt_deny_btn");

    peer_approve_btn = ui_button_create(card, "Approve", 124, 44,
                                        UI_COL_GREEN, peer_approve_cb, NULL);
    lv_obj_set_pos(peer_approve_btn, 162, 166);
    lv_obj_add_event_cb(peer_approve_btn, peer_prompt_pressed_cb,
                        LV_EVENT_PRESSED, NULL);
    ui_set_name(peer_approve_btn, "peer_prompt_approve_btn");
    lv_obj_add_flag(peer_modal, LV_OBJ_FLAG_HIDDEN);
}

void scr_nearby_prompt_hide(void)
{
    if (peer_modal) ui_modal_close(peer_modal);
    last_prompt_state = PEER_PROMPT_NONE;
    last_prompt_status = 0;
    s_prompt_press_valid = false;
}

void scr_nearby_prompt_sync(void)
{
    peer_prompt_state_t ps = app_peer_prompt_state();
    if (ps == PEER_PROMPT_NONE) {
        if (peer_modal) ui_modal_close(peer_modal);
        last_prompt_state = PEER_PROMPT_NONE;
        last_prompt_status = 0;
        return;
    }
    ensure_peer_modal();
    if (!peer_modal) return;

    int status = app_peer_prompt_status();
    bool changed = (ps != last_prompt_state) || (status != last_prompt_status);
    if (!changed) return;
    last_prompt_state = ps;
    last_prompt_status = status;
    s_prompt_press_valid = false;

    if (ps == PEER_PROMPT_PENDING) {
        lv_label_set_text(peer_title, "Nearby Contact Request");
        lv_label_set_text(peer_name_lbl, app_peer_prompt_name());
        char idbuf[PEER_WIRE_ID_FIELD + 16];
        peer_format_id(app_peer_prompt_id(), idbuf, sizeof(idbuf));
        lv_label_set_text(peer_id_lbl, idbuf);
        if (app_peer_prompt_name_conflict())
            lv_label_set_text(peer_hint_lbl,
                "Only approve someone physically with you. Name already in "
                "use; saved with a suffix. Compare a code after adding.");
        else
            lv_label_set_text(peer_hint_lbl,
                "Only approve someone physically with you. Compare the code "
                "shown after adding with their screen.");
        lv_obj_clear_flag(peer_deny_btn, LV_OBJ_FLAG_HIDDEN);
        ui_button_set_text(peer_approve_btn, "Approve");
        lv_obj_set_pos(peer_approve_btn, 162, 166);
        lv_obj_set_style_text_color(peer_hint_lbl,
                                    lv_color_hex(UI_COL_MUTED), 0);
    } else {
        bool ok = (status == PEER_STATUS_OK);
        lv_label_set_text(peer_title, ok ? "Contact Added" : "Request Failed");
        lv_label_set_text(peer_name_lbl, app_peer_prompt_name());
        char idbuf[PEER_WIRE_ID_FIELD + 16];
        peer_format_id(app_peer_prompt_id(), idbuf, sizeof(idbuf));
        lv_label_set_text(peer_id_lbl, idbuf);
        char hint[240];
        bool cleanup_failed = ok && app_peer_prompt_cleanup_failed();
        if (ok) {
            const char *saved = app_peer_prompt_result_name();
            const char *code = app_peer_prompt_code();
            if (code && code[0]) {
                snprintf(hint, sizeof(hint),
                         "Saved as %s. Code %s - compare on both screens.",
                         saved && saved[0] ? saved
                                           : app_peer_prompt_name(),
                         code);
            } else {
                snprintf(hint, sizeof(hint),
                         "Saved as %s. Other device did not get confirmation; "
                         "check it or retry.",
                         saved && saved[0] ? saved
                                           : app_peer_prompt_name());
            }
            if (cleanup_failed) {
                size_t used = strlen(hint);
                snprintf(hint + used, sizeof(hint) - used,
                         " Could not clean up queued key exchange; check Outbox.");
            }
        } else {
            const char *why = app_peer_prompt_result_name();
            snprintf(hint, sizeof(hint), "%s. No contact was added.",
                     why && why[0] ? why : "Request failed");
        }
        lv_label_set_text(peer_hint_lbl, hint);
        lv_obj_add_flag(peer_deny_btn, LV_OBJ_FLAG_HIDDEN);
        ui_button_set_text(peer_approve_btn, "OK");
        lv_obj_set_pos(peer_approve_btn, 88, 166);
        lv_obj_set_style_text_color(peer_hint_lbl,
            lv_color_hex(!ok ? UI_COL_RED :
                         cleanup_failed ? UI_COL_AMBER : UI_COL_GREEN_TXT), 0);
    }
    ui_modal_open(peer_modal);
}

static void nearby_clear_list(void)
{
    if (list_cont) {
        ui_wipe_text_tree(list_cont);
        lv_obj_clean(list_cont);
    }
    memset(row_objs, 0, sizeof(row_objs));
    memset(row_name_lbls, 0, sizeof(row_name_lbls));
    memset(row_sub_lbls, 0, sizeof(row_sub_lbls));
    row_count = 0;
    empty_mode = -1;
}

static void label_set_if_changed(lv_obj_t *lbl, const char *text)
{
    if (!lbl || !text) return;
    const char *cur = lv_label_get_text(lbl);
    if (cur && strcmp(cur, text) == 0) return;
    lv_label_set_text(lbl, text);
}

static void nearby_add_row(uint32_t idx, const peer_candidate_t *c)
{
    lv_obj_t *row = lv_obj_create(list_cont);
    lv_obj_set_size(row, LV_PCT(100), 56);
    lv_obj_set_style_bg_color(row, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_radius(row, 8, 0);
    lv_obj_set_style_border_width(row, 0, 0);
    lv_obj_set_style_pad_all(row, 0, 0);
    lv_obj_set_scrollbar_mode(row, LV_SCROLLBAR_MODE_OFF);
    lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(row, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_event_cb(row, nearby_row_cb, LV_EVENT_CLICKED,
                        (void *)(uintptr_t)idx);
    ui_set_name_fmt(row, "nearby_row:%u", (unsigned)idx);

    lv_obj_t *ico = lv_label_create(row);
    lv_label_set_text(ico, LV_SYMBOL_BLUETOOTH);
    lv_obj_set_style_text_color(ico, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(ico, &lv_font_montserrat_20, 0);
    lv_obj_set_pos(ico, 12, 16);

    lv_obj_t *name = lv_label_create(row);
    lv_label_set_text(name, c->name[0] ? c->name : "OSM device");
    lv_obj_set_style_text_color(name, lv_color_white(), 0);
    lv_obj_set_style_text_font(name, &lv_font_montserrat_16, 0);
    lv_obj_set_width(name, 214);
    lv_label_set_long_mode(name, LV_LABEL_LONG_DOT);
    lv_obj_set_height(name, 22);
    lv_obj_set_pos(name, 42, 7);
    ui_set_name_fmt(name, "nearby_name:%u", (unsigned)idx);

    lv_obj_t *sub = lv_label_create(row);
    lv_label_set_text(sub, "");
    lv_obj_set_style_text_color(sub, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(sub, &lv_font_montserrat_12, 0);
    lv_obj_set_width(sub, 236);
    lv_label_set_long_mode(sub, LV_LABEL_LONG_DOT);
    lv_obj_set_height(sub, 16);
    lv_obj_set_pos(sub, 42, 32);
    ui_set_name_fmt(sub, "nearby_sub:%u", (unsigned)idx);

    row_objs[idx] = row;
    row_name_lbls[idx] = name;
    row_sub_lbls[idx] = sub;
    memcpy(row_addrs[idx], c->addr, 6);
    row_addr_types[idx] = c->addr_type;
    row_count = idx + 1;
}

static void nearby_update_row_labels(uint32_t idx, const peer_candidate_t *c)
{
    if (idx >= row_count || !row_name_lbls[idx] || !row_sub_lbls[idx])
        return;
    label_set_if_changed(row_name_lbls[idx],
                         c->name[0] ? c->name : "OSM device");
    char sbuf[56];
    snprintf(sbuf, sizeof(sbuf), "Tap to add - %d dBm - %02X%02X%02X",
             (int)c->rssi, c->addr[3], c->addr[4], c->addr[5]);
    label_set_if_changed(row_sub_lbls[idx], sbuf);
}

static void nearby_status_text(char *out, size_t out_len)
{
    peer_state_t st = app_peer_state();
    const char *err = app_peer_error();
    const char *res = app_peer_result_name();
    if (st == PEER_STATE_SCANNING) {
        snprintf(out, out_len,
                 "Searching for nearby OSM devices... Keep both devices "
                 "unlocked and nearby.");
    } else if (st == PEER_STATE_SCAN_DONE) {
        if (app_peer_candidate_count() == 0)
            snprintf(out, out_len,
                     "No nearby devices found. Move closer and tap Scan again.");
        else if (app_peer_candidate_count() >= PEER_MAX_CANDIDATES)
            snprintf(out, out_len,
                     "Tap a device below (first %d shown). Only add someone "
                     "physically with you.", PEER_MAX_CANDIDATES);
        else
            snprintf(out, out_len,
                     "Tap a device below to send a contact request. Only add "
                     "someone physically with you.");
    } else if (st == PEER_STATE_CONNECTING) {
        snprintf(out, out_len, "Connecting to %s... Keep both devices close.",
                 res[0] ? res : "device");
    } else if (st == PEER_STATE_DISCOVERING) {
        snprintf(out, out_len, "Checking nearby services...");
    } else if (st == PEER_STATE_SENDING) {
        snprintf(out, out_len, "Sending request...");
    } else if (st == PEER_STATE_WAITING) {
        snprintf(out, out_len,
                 "Waiting for %s to approve... Ask them to check their screen; "
                 "keep both unlocked.", res[0] ? res : "the other device");
    } else if (st == PEER_STATE_SUCCESS) {
        const char *id = app_peer_result_id();
        const char *code = app_peer_result_code();
        if (app_peer_result_matched_existing()) {
            if (app_peer_result_matched_added())
                snprintf(out, out_len,
                         "Added: %s - ID: %s (existing contact on other "
                         "device)", res[0] ? res : "Contact",
                         id[0] ? id : "-");
            else
                snprintf(out, out_len,
                         "Already in contacts: %s - ID: %s",
                         res[0] ? res : "Contact",
                         id[0] ? id : "-");
        } else {
            snprintf(out, out_len,
                     "Added: %s - ID: %s - Code: %s (compare both screens)",
                     res[0] ? res : "Contact",
                     id[0] ? id : "-",
                     code[0] ? code : "------");
        }
        if (app_peer_result_cleanup_failed() && out_len > 0) {
            size_t used = strlen(out);
            snprintf(out + used, out_len - used,
                     " Key cleanup failed; check Outbox.");
        }
    } else if (st == PEER_STATE_FAILED) {
        snprintf(out, out_len, "%s", err[0] ? err : "Exchange failed");
    } else {
        snprintf(out, out_len,
                 "Find another OSM device nearby. Only add someone physically "
                 "with you.");
    }
}

static void nearby_action_label(char *out, size_t out_len, uint32_t *color)
{
    switch (app_peer_state()) {
    case PEER_STATE_SUCCESS:
        snprintf(out, out_len, "Done");
        *color = UI_COL_GREEN;
        break;
    case PEER_STATE_SCANNING:
        snprintf(out, out_len, "Stop scan");
        *color = UI_COL_CARD;
        break;
    case PEER_STATE_CONNECTING:
    case PEER_STATE_DISCOVERING:
    case PEER_STATE_SENDING:
    case PEER_STATE_WAITING:
        snprintf(out, out_len, "Cancel");
        *color = UI_COL_CARD;
        break;
    case PEER_STATE_IDLE:
        snprintf(out, out_len, "%s", s_seen_scan ? "Scan again" : "Scan");
        *color = UI_COL_PRIMARY;
        break;
    default:
        snprintf(out, out_len, "Scan again");
        *color = UI_COL_PRIMARY;
        break;
    }
}

void scr_nearby_refresh(void)
{
    if (!list_cont) return;
    ui_status_bar_refresh(status_bar);
    last_generation = peer_generation();
    last_state = app_peer_state();
    if (last_state == PEER_STATE_SCANNING ||
        last_state == PEER_STATE_CONNECTING ||
        last_state == PEER_STATE_DISCOVERING ||
        last_state == PEER_STATE_SENDING ||
        last_state == PEER_STATE_WAITING ||
        last_state == PEER_STATE_SCAN_DONE ||
        last_state == PEER_STATE_SUCCESS ||
        last_state == PEER_STATE_FAILED)
        s_seen_scan = true;

    char stxt[200];
    nearby_status_text(stxt, sizeof(stxt));
    label_set_if_changed(status_lbl, stxt);
    lv_obj_set_style_text_color(status_lbl,
        lv_color_hex(last_state == PEER_STATE_FAILED ? UI_COL_RED :
                     last_state == PEER_STATE_SUCCESS ? UI_COL_GREEN_TXT :
                     UI_COL_MUTED), 0);

    char abtn[32];
    uint32_t acol = UI_COL_CARD;
    nearby_action_label(abtn, sizeof(abtn), &acol);
    if (action_lbl) label_set_if_changed(action_lbl, abtn);
    if (action_btn)
        lv_obj_set_style_bg_color(action_btn, lv_color_hex(acol), 0);

    bool show_list = (last_state == PEER_STATE_SCANNING ||
                      last_state == PEER_STATE_SCAN_DONE);
    uint32_t count = app_peer_candidate_count();
    if (!show_list) {
        if (row_count || empty_mode != -1) nearby_clear_list();
        return;
    }
    if (count == 0) {
        int want = last_state == PEER_STATE_SCANNING ? 0 : 1;
        if (row_count || empty_mode != want) {
            nearby_clear_list();
            lv_obj_t *lbl = lv_label_create(list_cont);
            lv_label_set_text(lbl, want == 0 ? "Looking for devices..."
                                             : "No devices listed");
            lv_obj_set_style_text_color(lbl, lv_color_hex(0x888888), 0);
            lv_obj_set_style_text_font(lbl, &lv_font_montserrat_14, 0);
            lv_obj_set_style_text_align(lbl, LV_TEXT_ALIGN_CENTER, 0);
            lv_obj_set_width(lbl, LV_PCT(100));
            lv_obj_set_style_pad_top(lbl, 24, 0);
            ui_set_name(lbl, "nearby_empty");
            empty_mode = want;
        }
        return;
    }

    if (empty_mode != -1) nearby_clear_list();
    /* Existing rows stay stable unless their address/type list changed. */
    if (row_count > count) nearby_clear_list();
    for (uint32_t i = 0; i < row_count; i++) {
        const peer_candidate_t *c = app_peer_candidate(i);
        if (!c || c->addr_type != row_addr_types[i] ||
            memcmp(c->addr, row_addrs[i], 6) != 0) {
            nearby_clear_list();
            break;
        }
    }
    for (uint32_t i = row_count; i < count; i++) {
        const peer_candidate_t *c = app_peer_candidate(i);
        if (c) nearby_add_row(i, c);
    }
    for (uint32_t i = 0; i < count; i++) {
        const peer_candidate_t *c = app_peer_candidate(i);
        if (c) nearby_update_row_labels(i, c);
    }
}

void scr_nearby_tick(void)
{
    scr_nearby_prompt_sync();
    if (!list_cont) return;
    if (peer_generation() != last_generation ||
        app_peer_state() != last_state)
        scr_nearby_refresh();
}

void scr_nearby_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_NEARBY] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_nearby");

    status_bar = ui_status_bar_create(scr);

    lv_obj_t *header = ui_header_create(scr, "Nearby Devices");
    ui_back_button_create(header, nearby_back_cb);

    status_lbl = lv_label_create(scr);
    lv_label_set_text(status_lbl, "");
    lv_obj_set_style_text_font(status_lbl, &lv_font_montserrat_14, 0);
    lv_obj_set_style_text_color(status_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_width(status_lbl, 300);
    lv_obj_set_height(status_lbl, 64);
    lv_label_set_long_mode(status_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_align(status_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_style_text_line_space(status_lbl, 2, 0);
    lv_obj_set_pos(status_lbl, 10, 84);
    ui_set_name(status_lbl, "nearby_status");

    list_cont = lv_obj_create(scr);
    lv_obj_set_size(list_cont, 300, 242);
    lv_obj_set_pos(list_cont, 10, 152);
    lv_obj_set_style_bg_color(list_cont, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(list_cont, 0, 0);
    lv_obj_set_style_radius(list_cont, 0, 0);
    lv_obj_set_style_pad_all(list_cont, 0, 0);
    lv_obj_set_layout(list_cont, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(list_cont, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(list_cont, 8, 0);
    lv_obj_set_scrollbar_mode(list_cont, LV_SCROLLBAR_MODE_AUTO);
    lv_obj_set_scroll_dir(list_cont, LV_DIR_VER);
    ui_set_name(list_cont, "nearby_list");

    action_btn = ui_button_create(scr, "Scan", 300, 44, UI_COL_PRIMARY,
                                  nearby_action_cb, NULL);
    lv_obj_set_pos(action_btn, 10, 402);
    action_lbl = lv_obj_get_child(action_btn, 0);
    if (action_lbl && !lv_obj_check_type(action_lbl, &lv_label_class))
        action_lbl = NULL;
    ui_set_name(action_btn, "nearby_action_btn");

    row_count = 0;
    empty_mode = -1;
    s_seen_scan = false;
    last_generation = 0;
    last_state = PEER_STATE_IDLE;
    scr_nearby_prompt_sync();
    scr_nearby_refresh();
}

void scr_nearby_leave(void)
{
    app_peer_cancel_initiator();
}

void scr_nearby_destroy(void)
{
    if (g_app.screens[SCR_NEARBY]) {
        ui_wipe_text_tree(g_app.screens[SCR_NEARBY]);
        lv_obj_delete(g_app.screens[SCR_NEARBY]);
        g_app.screens[SCR_NEARBY] = NULL;
    }
    status_bar = NULL;
    status_lbl = NULL;
    list_cont = NULL;
    action_btn = NULL;
    action_lbl = NULL;
    memset(row_objs, 0, sizeof(row_objs));
    memset(row_name_lbls, 0, sizeof(row_name_lbls));
    memset(row_sub_lbls, 0, sizeof(row_sub_lbls));
    row_count = 0;
    empty_mode = -1;
}
