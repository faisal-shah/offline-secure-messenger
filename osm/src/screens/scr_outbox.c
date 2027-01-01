/**
 * Outbox screen — inspect queued encrypted envelopes (message and key
 * exchange), target host routing/delivery state, and drop a queued envelope
 * after confirmation. Envelope payloads are never decrypted or displayed.
 */
#include "scr_outbox.h"
#include "scr_entry_resume.h"
#include "scr_contacts.h"
#include "scr_inbox.h"
#include "scr_conversation.h"
#include "scr_key_exchange.h"
#include "scr_assign_key.h"
#include "scr_setup.h"
#include "scr_time.h"
#include "scr_hosts.h"
#include "scr_diag.h"
#include "scr_sd.h"
#include "ui_common.h"
#include "../app.h"
#include "../crypto.h"
#include "../hal/hal_log.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *status_bar;
static lv_obj_t *body_cont;
static lv_obj_t *summary_lbl;
static lv_obj_t *capacity_warning_lbl;
static lv_obj_t *list_cont;
static lv_obj_t *remove_modal;
static lv_obj_t *remove_prompt;
static uint8_t remove_msg_id[TRANSPORT_ACK_ID_LEN];
static bool remove_target_valid;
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
    if (target == SCR_OUTBOX || target >= SCR_COUNT) target = SCR_CONTACTS;
    if (scr_entry_resume_go(&back_resume, target)) {
        ui_status_bar_refresh_all();
        return;
    }
    app_navigate_to(target);
    refresh_other_screen(target);
    ui_status_bar_refresh_all();
}

static void fmt_bytes(size_t bytes, char *out, size_t out_len)
{
    if (bytes >= 1024u)
        snprintf(out, out_len, "%.1f KB", (double)bytes / 1024.0);
    else
        snprintf(out, out_len, "%u B", (unsigned)bytes);
}

static bool decode_recipient(const char *start, size_t len,
                             char *out, size_t out_len)
{
    if (!start || len == 0 || len > 100 || !out || out_len < 2) return false;
    char b64[104];
    memcpy(b64, start, len);
    b64[len] = '\0';
    uint8_t raw[MAX_NAME_LEN * 2];
    size_t raw_len = 0;
    if (!crypto_b64url_decode(b64, raw, sizeof(raw), &raw_len)) return false;
    if (raw_len == 0 || raw_len >= out_len) return false;
    for (size_t i = 0; i < raw_len; i++) {
        unsigned char c = raw[i];
        out[i] = (c >= 0x20 && c <= 0x7e) ? (char)c : '?';
    }
    out[raw_len] = '\0';
    return true;
}

/* Populate row title/type and a delivery/routing detail line from an
 * envelope entry. Only envelope metadata and length are inspected; payload
 * ciphertext is never decoded or shown. */
static void describe_entry(const outbox_entry_t *e,
                           char *title, size_t title_len,
                           char *detail, size_t detail_len,
                           char *kind_buf, size_t kind_len)
{
    const char *kind = "Envelope";
    const char *lower_kind = "envelope";
    const char *rest = NULL;
    if (strncmp(e->data, MSG_PREFIX_MSG, strlen(MSG_PREFIX_MSG)) == 0) {
        kind = "Message";
        lower_kind = "message";
        rest = e->data + strlen(MSG_PREFIX_MSG);
    } else if (strncmp(e->data, MSG_PREFIX_KEY, strlen(MSG_PREFIX_KEY)) == 0) {
        kind = "Key exchange";
        lower_kind = "key exchange";
        rest = e->data + strlen(MSG_PREFIX_KEY);
    }
    if (kind_buf && kind_len)
        snprintf(kind_buf, kind_len, "%s", lower_kind);

    char recipient[48] = "";
    if (rest) {
        const char *colon = strchr(rest, ':');
        if (colon)
            (void)decode_recipient(rest, (size_t)(colon - rest),
                                   recipient, sizeof(recipient));
    }
    if (recipient[0])
        snprintf(title, title_len, "%s to %s", kind, recipient);
    else
        snprintf(title, title_len, "%s", kind);

    char host[80] = "";
    if (e->host_id[0]) {
        paired_host_t *h = hosts_find_by_id(e->host_id);
        if (h) snprintf(host, sizeof(host), "%s", h->host_name);
        else snprintf(host, sizeof(host), "unknown host");
    } else if (g_app.active_host_id[0]) {
        paired_host_t *h = hosts_find_by_id(g_app.active_host_id);
        if (h) snprintf(host, sizeof(host), "active host %s", h->host_name);
        else snprintf(host, sizeof(host), "active host");
    } else {
        snprintf(host, sizeof(host), "no target host");
    }

    char size_s[16];
    fmt_bytes(strlen(e->data), size_s, sizeof(size_s));
    snprintf(detail, detail_len, "%s, %s, via %s",
             e->sent ? "Sent, waiting for ACK" : "Queued",
             size_s, host);
}

static void remove_cancel_cb(lv_event_t *e)
{
    (void)e;
    remove_target_valid = false;
    ui_modal_close(remove_modal);
}

static void remove_confirm_cb(lv_event_t *e)
{
    (void)e;
    if (!remove_target_valid) {
        ui_modal_close(remove_modal);
        return;
    }
    uint8_t id[TRANSPORT_ACK_ID_LEN];
    memcpy(id, remove_msg_id, sizeof(id));
    bool removed = app_outbox_remove(id);
    if (g_app.locked) return;
    if (!removed) {
        bool still_queued = false;
        for (uint32_t i = 0; i < g_app.outbox_count; i++) {
            if (memcmp(g_app.outbox[i].msg_id, id, sizeof(id)) == 0) {
                still_queued = true;
                break;
            }
        }
        if (still_queued) {
            if (remove_prompt) {
                lv_label_set_text(remove_prompt,
                    "Could not remove - storage error.\nTry again.");
                lv_obj_set_style_text_color(remove_prompt,
                                            lv_color_hex(UI_COL_RED), 0);
            }
            return;
        }
        hal_log("Outbox", "Queued envelope already delivered or missing");
    }
    remove_target_valid = false;
    ui_modal_close(remove_modal);
    scr_outbox_refresh();
}

static void remove_ask_cb(lv_event_t *e)
{
    uint32_t idx = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    if (idx >= g_app.outbox_count) return;
    const outbox_entry_t *entry = &g_app.outbox[idx];
    memcpy(remove_msg_id, entry->msg_id, sizeof(remove_msg_id));
    remove_target_valid = true;

    char title[96], detail[160], lower_kind[24];
    describe_entry(entry, title, sizeof(title), detail, sizeof(detail),
                   lower_kind, sizeof(lower_kind));
    char prompt[176];
    if (strcmp(lower_kind, "key exchange") == 0) {
        snprintf(prompt, sizeof(prompt),
                 "Remove this queued key exchange?\n"
                 "The pending contact may need Resend key later.");
    } else {
        snprintf(prompt, sizeof(prompt),
                 "Remove this queued %s?\nIt will not be delivered to the host.",
                 lower_kind);
    }
    lv_label_set_text(remove_prompt, prompt);
    lv_obj_set_style_text_color(remove_prompt, lv_color_white(), 0);
    ui_modal_open(remove_modal);
}

void scr_outbox_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_OUTBOX] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_outbox");

    status_bar = ui_status_bar_create(scr);
    lv_obj_t *header = ui_header_create(scr, "Outbox");
    ui_back_button_create(header, back_cb);

    body_cont = lv_obj_create(scr);
    lv_obj_set_size(body_cont, DEVICE_HOR_RES,
                    DEVICE_VER_RES - UI_STATUS_H - UI_HEADER_H);
    lv_obj_set_pos(body_cont, 0, UI_STATUS_H + UI_HEADER_H);
    lv_obj_set_style_bg_color(body_cont, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(body_cont, 0, 0);
    lv_obj_set_style_radius(body_cont, 0, 0);
    lv_obj_set_style_pad_all(body_cont, 10, 0);
    lv_obj_set_style_pad_row(body_cont, 8, 0);
    lv_obj_set_layout(body_cont, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(body_cont, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scrollbar_mode(body_cont, LV_SCROLLBAR_MODE_AUTO);
    lv_obj_set_scroll_dir(body_cont, LV_DIR_VER);
    ui_set_name(body_cont, "outbox_body");

    lv_obj_t *summary = lv_obj_create(body_cont);
    lv_obj_set_size(summary, 300, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_color(summary, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_border_width(summary, 0, 0);
    lv_obj_set_style_radius(summary, 10, 0);
    lv_obj_set_style_pad_all(summary, 12, 0);
    lv_obj_set_style_pad_row(summary, 4, 0);
    lv_obj_set_layout(summary, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(summary, LV_FLEX_FLOW_COLUMN);
    lv_obj_remove_flag(summary, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(summary, "outbox_summary_card");

    lv_obj_t *cap = lv_label_create(summary);
    lv_label_set_text(cap, "OUTBOUND QUEUE");
    lv_obj_set_style_text_color(cap, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(cap, &lv_font_montserrat_10, 0);

    summary_lbl = lv_label_create(summary);
    lv_label_set_text(summary_lbl, "");
    lv_obj_set_style_text_font(summary_lbl, &lv_font_montserrat_16, 0);
    lv_obj_set_width(summary_lbl, 276);
    ui_set_name(summary_lbl, "outbox_summary");

    lv_obj_t *note = lv_label_create(summary);
    lv_label_set_text(note,
        "Encrypted envelopes wait here until their paired host acknowledges "
        "delivery. Message text is never stored or shown here.");
    lv_obj_set_style_text_color(note, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(note, &lv_font_montserrat_12, 0);
    lv_obj_set_width(note, 276);
    lv_label_set_long_mode(note, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_line_space(note, 3, 0);
    ui_set_name(note, "outbox_note");

    capacity_warning_lbl = lv_label_create(summary);
    lv_label_set_text(capacity_warning_lbl, "");
    lv_obj_set_style_text_color(capacity_warning_lbl,
                                lv_color_hex(UI_COL_AMBER), 0);
    lv_obj_set_style_text_font(capacity_warning_lbl,
                               &lv_font_montserrat_12, 0);
    lv_obj_set_width(capacity_warning_lbl, 276);
    lv_label_set_long_mode(capacity_warning_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_line_space(capacity_warning_lbl, 3, 0);
    lv_obj_add_flag(capacity_warning_lbl, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(capacity_warning_lbl, "outbox_capacity_warning");

    list_cont = lv_obj_create(body_cont);
    lv_obj_set_width(list_cont, 300);
    lv_obj_set_height(list_cont, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_opa(list_cont, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(list_cont, 0, 0);
    lv_obj_set_style_pad_all(list_cont, 0, 0);
    lv_obj_set_style_pad_row(list_cont, 8, 0);
    lv_obj_set_layout(list_cont, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(list_cont, LV_FLEX_FLOW_COLUMN);
    lv_obj_remove_flag(list_cont, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(list_cont, "outbox_list");

    /* Drop-envelope confirmation modal */
    remove_modal = ui_modal_create(scr);
    lv_obj_t *mcard = ui_modal_card(remove_modal, 300, 152, 164);
    remove_prompt = lv_label_create(mcard);
    lv_label_set_text(remove_prompt, "Remove queued envelope?");
    lv_obj_set_style_text_color(remove_prompt, lv_color_white(), 0);
    lv_obj_set_style_text_font(remove_prompt, &lv_font_montserrat_14, 0);
    lv_obj_set_width(remove_prompt, 272);
    lv_obj_set_height(remove_prompt, 48);
    lv_label_set_long_mode(remove_prompt, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_line_space(remove_prompt, 4, 0);
    lv_obj_set_pos(remove_prompt, 14, 14);
    ui_set_name(remove_prompt, "outbox_remove_prompt");

    lv_obj_t *cancel = ui_icon_button_create(mcard, LV_SYMBOL_CLOSE, 64, 44,
                                             0x424242, remove_cancel_cb, NULL,
                                             "outbox_remove_cancel_btn");
    lv_obj_set_pos(cancel, 14, 94);
    lv_obj_t *confirm = ui_icon_button_create(mcard, LV_SYMBOL_TRASH, 64, 44,
                                             UI_COL_RED, remove_confirm_cb, NULL,
                                             "outbox_remove_confirm_btn");
    lv_obj_set_pos(confirm, 222, 94);
}

void scr_outbox_refresh(void)
{
    if (!status_bar || !list_cont) return;
    ui_status_bar_refresh(status_bar);

    uint32_t n = g_app.outbox_count;
    if (summary_lbl) {
        if (n == 0) {
            lv_label_set_text(summary_lbl, "Outbox empty");
            lv_obj_set_style_text_color(summary_lbl,
                lv_color_hex(UI_COL_MUTED), 0);
        } else if (n == 1) {
            lv_label_set_text(summary_lbl, "1 queued envelope");
            lv_obj_set_style_text_color(summary_lbl,
                lv_color_hex(UI_COL_PRIMARY), 0);
        } else {
            lv_label_set_text_fmt(summary_lbl, "%u queued envelopes",
                                  (unsigned)n);
            lv_obj_set_style_text_color(summary_lbl,
                lv_color_hex(UI_COL_PRIMARY), 0);
        }
    }

    if (capacity_warning_lbl) {
        app_capacity_t cap;
        app_capacity_get(APP_CAP_OUTBOX, &cap);
        if (app_capacity_is_full(&cap)) {
            lv_label_set_text_fmt(capacity_warning_lbl,
                "Outbox full (%u/%u) - connect a host or drop envelopes.",
                (unsigned)cap.used, (unsigned)cap.total);
            lv_obj_set_style_text_color(capacity_warning_lbl,
                                        lv_color_hex(UI_COL_RED), 0);
            lv_obj_clear_flag(capacity_warning_lbl, LV_OBJ_FLAG_HIDDEN);
        } else if (app_capacity_near_full(&cap)) {
            lv_label_set_text_fmt(capacity_warning_lbl,
                "Outbox %u/%u (%u left) - connect a host or drop envelopes.",
                (unsigned)cap.used, (unsigned)cap.total,
                (unsigned)(cap.total - cap.used));
            lv_obj_set_style_text_color(capacity_warning_lbl,
                                        lv_color_hex(UI_COL_AMBER), 0);
            lv_obj_clear_flag(capacity_warning_lbl, LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_label_set_text(capacity_warning_lbl, "");
            lv_obj_add_flag(capacity_warning_lbl, LV_OBJ_FLAG_HIDDEN);
        }
    }

    ui_wipe_text_tree(list_cont);
    lv_obj_clean(list_cont);
    if (n == 0) {
        remove_target_valid = false;
        lv_obj_t *empty = lv_label_create(list_cont);
        lv_label_set_text(empty,
            "No queued envelopes.\nNew messages and key exchanges are sent "
            "immediately when their paired host is connected.");
        lv_obj_set_style_text_color(empty, lv_color_hex(UI_COL_MUTED), 0);
        lv_obj_set_style_text_font(empty, &lv_font_montserrat_14, 0);
        lv_obj_set_style_text_line_space(empty, 4, 0);
        lv_obj_set_width(empty, 292);
        lv_obj_set_style_pad_top(empty, 8, 0);
        ui_set_name(empty, "outbox_empty");
        return;
    }

    for (uint32_t i = 0; i < n; i++) {
        const outbox_entry_t *entry = &g_app.outbox[i];
        char title[96], detail[160], lower_kind[24];
        describe_entry(entry, title, sizeof(title), detail, sizeof(detail),
                       &lower_kind[0], sizeof(lower_kind));

        lv_obj_t *row = lv_obj_create(list_cont);
        lv_obj_set_size(row, 300, 62);
        lv_obj_set_style_bg_color(row, lv_color_hex(UI_COL_PANEL), 0);
        lv_obj_set_style_radius(row, 8, 0);
        lv_obj_set_style_border_width(row, 0, 0);
        lv_obj_set_style_pad_all(row, 0, 0);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
        ui_set_name_fmt(row, "outbox_row:%u", (unsigned)i);

        lv_obj_t *title_lbl = lv_label_create(row);
        lv_label_set_text(title_lbl, title);
        lv_obj_set_style_text_color(title_lbl, lv_color_white(), 0);
        lv_obj_set_style_text_font(title_lbl, &lv_font_montserrat_16, 0);
        lv_obj_set_width(title_lbl, 236);
        lv_label_set_long_mode(title_lbl, LV_LABEL_LONG_DOT);
        lv_obj_set_height(title_lbl, 22);
        lv_obj_set_pos(title_lbl, 12, 7);
        ui_set_name_fmt(title_lbl, "outbox_title:%u", (unsigned)i);

        lv_obj_t *detail_lbl = lv_label_create(row);
        lv_label_set_text(detail_lbl, detail);
        lv_obj_set_style_text_font(detail_lbl, &lv_font_montserrat_12, 0);
        lv_obj_set_style_text_color(detail_lbl,
            lv_color_hex(entry->sent ? UI_COL_GREEN_TXT : UI_COL_MUTED), 0);
        lv_obj_set_width(detail_lbl, 236);
        lv_label_set_long_mode(detail_lbl, LV_LABEL_LONG_DOT);
        lv_obj_set_height(detail_lbl, 16);
        lv_obj_set_pos(detail_lbl, 12, 34);
        ui_set_name_fmt(detail_lbl, "outbox_detail:%u", (unsigned)i);

        lv_obj_t *del = ui_icon_button_create(row, LV_SYMBOL_TRASH, 44, 44,
                                              UI_COL_RED, remove_ask_cb,
                                              (void *)(uintptr_t)i, NULL);
        lv_obj_set_pos(del, 248, 9);
        ui_set_name_fmt(del, "outbox_remove:%u", (unsigned)i);
    }
}

void scr_outbox_refresh_if_active(void)
{
    if (g_app.current_screen == SCR_OUTBOX) scr_outbox_refresh();
}

void scr_outbox_open(screen_id_t back)
{
    if (back != SCR_OUTBOX && back < SCR_COUNT) {
        back_screen = back;
        scr_entry_resume_capture(&back_resume, back);
    }
    remove_target_valid = false;
    if (remove_modal) ui_modal_close(remove_modal);
    scr_outbox_refresh();
    app_navigate_to(SCR_OUTBOX);
    if (body_cont) lv_obj_scroll_to_y(body_cont, 0, LV_ANIM_OFF);
    scr_outbox_refresh();
}

void scr_outbox_destroy(void)
{
    if (g_app.screens[SCR_OUTBOX]) {
        ui_wipe_text_tree(g_app.screens[SCR_OUTBOX]);
        lv_obj_delete(g_app.screens[SCR_OUTBOX]);
        g_app.screens[SCR_OUTBOX] = NULL;
    }
    status_bar = NULL;
    body_cont = NULL;
    summary_lbl = NULL;
    capacity_warning_lbl = NULL;
    list_cont = NULL;
    remove_modal = NULL;
    remove_prompt = NULL;
    remove_target_valid = false;
    memset(remove_msg_id, 0, sizeof(remove_msg_id));
}
