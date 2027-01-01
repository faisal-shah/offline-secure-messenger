/**
 * Conversation Screen — Threaded chat view for a single contact.
 * Full-screen (no tabs); Back returns to nav_back_screen.
 */
#include "scr_conversation.h"
#include "scr_inbox.h"
#include "scr_contacts.h"
#include "ui_common.h"
#include "../app.h"
#include "../data/contacts.h"
#include "../data/messages.h"
#include "../crypto.h"
#include "../hal/hal_time.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *status_bar;
static lv_obj_t *header;
static lv_obj_t *header_name;
static lv_obj_t *msg_list;
static lv_obj_t *reply_bar;
static lv_obj_t *reply_ta;
static lv_obj_t *send_btn;
static lv_obj_t *confirm_del_thread;
static lv_obj_t *confirm_del_msg;
static lv_obj_t *feedback_lbl;
static uint32_t  pending_del_msg_id;

#define REPLY_BAR_H 60
#define MSG_WINDOW_STEP 20

/* Number of messages shown at the end of the thread.  Older messages are
 * paged in on demand so the LVGL object count (and RAM) stays bounded. */
static uint32_t msg_window = MSG_WINDOW_STEP;
static uint32_t msg_window_contact_id;

static void layout_for_keyboard(bool visible)
{
    if (!msg_list || !reply_bar) return;
    int32_t bar_y;
    if (visible) {
        bar_y = DEVICE_VER_RES - UI_KB_H - REPLY_BAR_H;
    } else {
        bar_y = DEVICE_VER_RES - REPLY_BAR_H;
    }
    lv_obj_set_pos(reply_bar, 0, bar_y);
    lv_obj_set_height(msg_list, bar_y - (UI_STATUS_H + UI_HEADER_H));
    if (feedback_lbl) lv_obj_set_y(feedback_lbl, bar_y - 26);
    lv_obj_update_layout(msg_list);
    lv_obj_scroll_to_y(msg_list, LV_COORD_MAX, LV_ANIM_OFF);
}

static void show_feedback(const char *text)
{
    if (!feedback_lbl) return;
    lv_label_set_text(feedback_lbl, text ? text : "");
    lv_obj_clear_flag(feedback_lbl, LV_OBJ_FLAG_HIDDEN);
    lv_obj_move_foreground(feedback_lbl);
}

static void hide_feedback(void)
{
    if (feedback_lbl) lv_obj_add_flag(feedback_lbl, LV_OBJ_FLAG_HIDDEN);
}

static void reply_changed_cb(lv_event_t *e)
{
    (void)e;
    hide_feedback();
}

static void back_cb(lv_event_t *e)
{
    (void)e;
    screen_id_t back = g_app.nav_back_screen;
    if (back != SCR_CONTACTS && back != SCR_INBOX) back = SCR_CONTACTS;
    app_navigate_to(back);
    if (back == SCR_INBOX) scr_inbox_refresh();
    else scr_contacts_refresh();
}

static void send_reply_cb(lv_event_t *e)
{
    (void)e;
    const char *text = lv_textarea_get_text(reply_ta);
    if (!text || strlen(text) == 0) return;

    contact_t *c = contacts_find_by_id(g_app.selected_contact_id);
    if (!c) {
        show_feedback("Contact no longer exists");
        return;
    }
    if (g_app.message_count >= MAX_MESSAGES) {
        app_capacity_t cap;
        app_capacity_get(APP_CAP_MESSAGES, &cap);
        char fb[80];
        snprintf(fb, sizeof(fb),
                 "Message list full (%u) - delete old messages",
                 (unsigned)cap.total);
        show_feedback(fb);
        return;  /* keep draft so the user does not lose it */
    }
    char ciphertext[MAX_CIPHER_LEN];
    if (!messages_make_ciphertext(c->id, text, ciphertext, sizeof(ciphertext))) {
        crypto_wipe(ciphertext, sizeof(ciphertext));
        show_feedback("Could not encrypt message");
        return;  /* keep draft so the user does not lose it */
    }
    message_t *msg = messages_add(c->id, MSG_SENT, text);
    if (!msg) {
        crypto_wipe(ciphertext, sizeof(ciphertext));
        show_feedback("Could not encrypt message");
        return;  /* keep draft so the user does not lose it */
    }
    messages_set_ciphertext_hash(msg, ciphertext);
    uint32_t msg_id = msg->id;
    ui_busy_show("Saving message...");
    /* Save local history durably before queuing/transmitting. */
    if (!messages_save()) {
        messages_delete_by_id(msg_id);
        crypto_wipe(ciphertext, sizeof(ciphertext));
        ui_busy_hide();
        show_feedback("Storage error — message not sent");
        return;  /* keep draft */
    }
    if (!app_send_encrypted_msg(c->name, ciphertext)) {
        /* Outbox save failed; undo the history entry so the bubble does not
         * claim an unsent message was sent. If the rollback cannot be
         * persisted, the on-disk history would keep the ghost message, so
         * fail closed instead of returning to an inconsistent unlocked UI. */
        messages_delete_by_id(msg_id);
        if (!messages_save()) {
            crypto_wipe(ciphertext, sizeof(ciphertext));
            ui_busy_hide();
            app_vault_fail_closed(
                "Message rollback failed after outbox error; locking fail-closed");
            return;
        }
        crypto_wipe(ciphertext, sizeof(ciphertext));
        ui_busy_hide();
        show_feedback("Storage error — message not queued");
        return;  /* keep draft */
    }
    {
        char ctx[128];
        snprintf(ctx, sizeof(ctx), "Encrypted Msg -> %s", c->name);
        app_log(ctx, ciphertext);
    }
    crypto_wipe(ciphertext, sizeof(ciphertext));
    ui_busy_hide();
    lv_textarea_set_text(reply_ta, "");
    ui_keyboard_hide();
    scr_conversation_refresh();
}

/* --- Load earlier messages --- */
static void load_earlier_cb(lv_event_t *e)
{
    (void)e;
    msg_window += MSG_WINDOW_STEP;
    scr_conversation_refresh();
    lv_obj_scroll_to_y(msg_list, 0, LV_ANIM_OFF);
}

/* --- Delete thread --- */
static void delete_thread_ask_cb(lv_event_t *e)
{
    (void)e;
    ui_modal_open(confirm_del_thread);
}

static void delete_thread_yes_cb(lv_event_t *e)
{
    (void)e;
    ui_modal_close(confirm_del_thread);
    ui_busy_show("Deleting conversation...");
    messages_delete_for_contact(g_app.selected_contact_id);
    bool saved = messages_save();
    if (!saved && !messages_load()) {
        ui_busy_hide();
        app_vault_fail_closed(
            "Conversation rollback failed; locking fail-closed");
        return;
    }
    ui_busy_hide();
    scr_conversation_refresh();
    if (!saved) show_feedback("Storage error — conversation not deleted");
}

static void delete_thread_no_cb(lv_event_t *e)
{
    (void)e;
    ui_modal_close(confirm_del_thread);
}

/* --- Delete single message --- */
static void msg_bubble_tap_cb(lv_event_t *e)
{
    pending_del_msg_id = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    ui_modal_open(confirm_del_msg);
}

static void delete_msg_yes_cb(lv_event_t *e)
{
    (void)e;
    ui_modal_close(confirm_del_msg);
    ui_busy_show("Deleting message...");
    messages_delete_by_id(pending_del_msg_id);
    bool saved = messages_save();
    if (!saved && !messages_load()) {
        ui_busy_hide();
        app_vault_fail_closed(
            "Message rollback failed; locking fail-closed");
        return;
    }
    ui_busy_hide();
    scr_conversation_refresh();
    if (!saved) show_feedback("Storage error — message not deleted");
}

static void delete_msg_no_cb(lv_event_t *e)
{
    (void)e;
    ui_modal_close(confirm_del_msg);
}

void scr_conversation_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_CONVERSATION] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_conversation");

    /* Status bar at top */
    status_bar = ui_status_bar_create(scr);

    /* Header (below status bar) — Back + contact name + delete */
    header = ui_header_create(scr, "");

    ui_back_button_create(header, back_cb);

    header_name = lv_label_create(header);
    lv_label_set_text(header_name, "Conversation");
    lv_obj_set_style_text_color(header_name, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(header_name, &lv_font_montserrat_16, 0);
    lv_obj_set_width(header_name, 176);
    lv_label_set_long_mode(header_name, LV_LABEL_LONG_DOT);
    lv_obj_set_height(header_name, 22);
    lv_obj_set_style_text_align(header_name, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(header_name, LV_ALIGN_CENTER, 0, 0);
    ui_set_name(header_name, "conversation_name");

    lv_obj_t *del_thread_btn = ui_icon_button_create(header, LV_SYMBOL_TRASH,
                                                     44, 44, UI_COL_RED,
                                                     delete_thread_ask_cb, NULL,
                                                     "delete_thread_btn");
    lv_obj_align(del_thread_btn, LV_ALIGN_RIGHT_MID, -6, 0);

    /* Message list — between header and reply bar */
    msg_list = lv_obj_create(scr);
    lv_obj_set_size(msg_list, DEVICE_HOR_RES,
                    DEVICE_VER_RES - REPLY_BAR_H - UI_STATUS_H - UI_HEADER_H);
    lv_obj_set_pos(msg_list, 0, UI_STATUS_H + UI_HEADER_H);
    lv_obj_set_style_bg_color(msg_list, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(msg_list, 0, 0);
    lv_obj_set_style_radius(msg_list, 0, 0);
    lv_obj_set_style_pad_all(msg_list, 10, 0);
    lv_obj_set_scrollbar_mode(msg_list, LV_SCROLLBAR_MODE_AUTO);
    lv_obj_set_scroll_dir(msg_list, LV_DIR_VER);
    ui_set_name(msg_list, "message_list");

    /* Reply bar at bottom */
    reply_bar = lv_obj_create(scr);
    lv_obj_set_size(reply_bar, DEVICE_HOR_RES, REPLY_BAR_H);
    lv_obj_set_pos(reply_bar, 0, DEVICE_VER_RES - REPLY_BAR_H);
    lv_obj_set_style_bg_color(reply_bar, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_border_width(reply_bar, 0, 0);
    lv_obj_set_style_radius(reply_bar, 0, 0);
    lv_obj_set_style_pad_all(reply_bar, 0, 0);
    lv_obj_set_scrollbar_mode(reply_bar, LV_SCROLLBAR_MODE_OFF);
    lv_obj_remove_flag(reply_bar, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(reply_bar, "reply_bar");

    reply_ta = ui_textarea_create(reply_bar, 234, 46, "Message", "reply_input");
    lv_textarea_set_max_length(reply_ta, MAX_TEXT_LEN - 1);
    lv_obj_set_pos(reply_ta, 8, 7);
    lv_obj_set_style_text_font(reply_ta, &lv_font_montserrat_16, 0);
    lv_obj_add_event_cb(reply_ta, send_reply_cb, LV_EVENT_READY, NULL);
    lv_obj_add_event_cb(reply_ta, reply_changed_cb, LV_EVENT_VALUE_CHANGED, NULL);
    ui_textarea_attach(reply_ta);

    send_btn = ui_button_create(reply_bar, "Send", 64, 46, UI_COL_GREEN,
                                send_reply_cb, NULL);
    ui_button_set_font(send_btn, &lv_font_montserrat_16);
    lv_obj_set_x(send_btn, 248);
    lv_obj_set_y(send_btn, 7);
    ui_set_name(send_btn, "send_btn");

    feedback_lbl = lv_label_create(scr);
    lv_obj_set_width(feedback_lbl, DEVICE_HOR_RES - 16);
    lv_obj_set_height(feedback_lbl, 22);
    lv_obj_set_pos(feedback_lbl, 8, DEVICE_VER_RES - REPLY_BAR_H - 26);
    lv_label_set_text(feedback_lbl, "");
    lv_obj_set_style_bg_color(feedback_lbl, lv_color_hex(0x3A1824), 0);
    lv_obj_set_style_bg_opa(feedback_lbl, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(feedback_lbl, 8, 0);
    lv_obj_set_style_pad_top(feedback_lbl, 3, 0);
    lv_obj_set_style_text_color(feedback_lbl, lv_color_hex(0xFFB0C0), 0);
    lv_obj_set_style_text_font(feedback_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_style_text_align(feedback_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_long_mode(feedback_lbl, LV_LABEL_LONG_DOT);
    lv_obj_add_flag(feedback_lbl, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(feedback_lbl, "conversation_feedback");

    /* --- Delete thread confirmation dialog (compact) --- */
    confirm_del_thread = ui_modal_create(scr);
    lv_obj_t *dt_card = ui_modal_card(confirm_del_thread, 292, 136, 160);
    lv_obj_t *dt_prompt = lv_label_create(dt_card);
    lv_label_set_text(dt_prompt, "Delete all messages\nin this conversation?");
    lv_obj_set_style_text_color(dt_prompt, lv_color_white(), 0);
    lv_obj_set_style_text_font(dt_prompt, &lv_font_montserrat_16, 0);
    lv_obj_set_style_text_line_space(dt_prompt, 4, 0);
    lv_obj_set_pos(dt_prompt, 14, 14);

    lv_obj_t *dt_no = ui_icon_button_create(dt_card, LV_SYMBOL_CLOSE, 64, 44,
                                            0x424242, delete_thread_no_cb, NULL,
                                            "thread_cancel_btn");
    lv_obj_set_pos(dt_no, 14, 78);

    lv_obj_t *dt_yes = ui_icon_button_create(dt_card, LV_SYMBOL_TRASH, 64, 44,
                                             UI_COL_RED, delete_thread_yes_cb, NULL,
                                             "thread_delete_btn");
    lv_obj_set_pos(dt_yes, 214, 78);

    /* --- Delete single message confirmation dialog (compact) --- */
    confirm_del_msg = ui_modal_create(scr);
    lv_obj_t *dm_card = ui_modal_card(confirm_del_msg, 292, 118, 170);
    lv_obj_t *dm_prompt = lv_label_create(dm_card);
    lv_label_set_text(dm_prompt, "Delete this message?");
    lv_obj_set_style_text_color(dm_prompt, lv_color_white(), 0);
    lv_obj_set_style_text_font(dm_prompt, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(dm_prompt, 14, 14);

    lv_obj_t *dm_no = ui_icon_button_create(dm_card, LV_SYMBOL_CLOSE, 64, 44,
                                            0x424242, delete_msg_no_cb, NULL,
                                            "msg_cancel_btn");
    lv_obj_set_pos(dm_no, 14, 62);

    lv_obj_t *dm_yes = ui_icon_button_create(dm_card, LV_SYMBOL_TRASH, 64, 44,
                                             UI_COL_RED, delete_msg_yes_cb, NULL,
                                             "msg_delete_btn");
    lv_obj_set_pos(dm_yes, 214, 62);

    ui_keyboard_set_visibility_cb(layout_for_keyboard);
}

void scr_conversation_refresh(void)
{
    if (!msg_list) return;
    ui_status_bar_refresh(status_bar);
    hide_feedback();
    {
        app_capacity_t mcap;
        app_capacity_get(APP_CAP_MESSAGES, &mcap);
        if (app_capacity_near_full(&mcap)) {
            char fb[128];
            if (app_capacity_is_full(&mcap))
                snprintf(fb, sizeof(fb),
                         "Messages full (%u) - delete old messages",
                         (unsigned)mcap.total);
            else
                snprintf(fb, sizeof(fb),
                         "Messages %u/%u (%u left) - delete old messages",
                         (unsigned)mcap.used, (unsigned)mcap.total,
                         (unsigned)(mcap.total - mcap.used));
            show_feedback(fb);
        }
    }

    contact_t *c = contacts_find_by_id(g_app.selected_contact_id);
    if (c) {
        lv_label_set_text_fmt(header_name, LV_SYMBOL_EYE_CLOSE " %s", c->name);
        if (c->unread_count > 0) {
            uint32_t unread = c->unread_count;
            c->unread_count = 0;
            if (!contacts_save()) c->unread_count = unread;
        }
    } else {
        lv_label_set_text(header_name, "Conversation");
    }

    ui_wipe_text_tree(msg_list);
    lv_obj_clean(msg_list);

    if (msg_window_contact_id != g_app.selected_contact_id) {
        msg_window_contact_id = g_app.selected_contact_id;
        msg_window = MSG_WINDOW_STEP;
    }

    uint32_t total = 0;
    for (uint32_t i = 0; i < g_app.message_count; i++) {
        if (g_app.messages[i].contact_id == g_app.selected_contact_id) total++;
    }

    if (total == 0) {
        lv_obj_t *empty = lv_label_create(msg_list);
        lv_label_set_text(empty, "No messages yet.\nTap below to start the conversation.");
        lv_obj_set_style_text_color(empty, lv_color_hex(0x888888), 0);
        lv_obj_set_style_text_font(empty, &lv_font_montserrat_14, 0);
        lv_obj_set_style_text_line_space(empty, 4, 0);
        lv_obj_set_style_text_align(empty, LV_TEXT_ALIGN_CENTER, 0);
        lv_obj_set_width(empty, DEVICE_HOR_RES - 32);
        lv_obj_set_pos(empty, 0, 36);
        lv_obj_update_layout(empty);
        return;
    }

    uint32_t skip = total > msg_window ? total - msg_window : 0;
    uint32_t seen = 0;
    int32_t y = 0;

    if (skip > 0) {
        char lbl[64];
        snprintf(lbl, sizeof(lbl), "Load earlier (%u)", skip);
        lv_obj_t *btn = ui_button_create(msg_list, lbl, LV_PCT(100), 44,
                                         UI_COL_CARD, load_earlier_cb, NULL);
        lv_obj_set_pos(btn, 0, y);
        ui_set_name(btn, "load_earlier_btn");
        y += 52;
    }

    const int32_t bubble_w = 264;
    const int32_t text_w = bubble_w - 20;
    lv_area_t msg_content;
    lv_obj_get_content_coords(msg_list, &msg_content);
    const int32_t content_w = lv_area_get_width(&msg_content);

    for (uint32_t i = 0; i < g_app.message_count; i++) {
        message_t *m = &g_app.messages[i];
        if (m->contact_id != g_app.selected_contact_id) continue;
        if (seen++ < skip) continue;

        bool is_sent = (m->direction == MSG_SENT);

        lv_obj_t *bubble = lv_obj_create(msg_list);
        lv_obj_set_size(bubble, bubble_w, 44);
        lv_obj_set_pos(bubble, is_sent ? (content_w - bubble_w) : 0, y);
        lv_obj_set_style_radius(bubble, 12, 0);
        lv_obj_set_style_border_width(bubble, 0, 0);
        lv_obj_set_style_pad_all(bubble, 10, 0);
        lv_obj_set_scrollbar_mode(bubble, LV_SCROLLBAR_MODE_OFF);
        lv_obj_remove_flag(bubble, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_add_flag(bubble, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_style_bg_color(bubble,
            lv_color_hex(is_sent ? UI_COL_CARD : 0x2D2D44), 0);
        lv_obj_add_event_cb(bubble, msg_bubble_tap_cb, LV_EVENT_CLICKED,
                            (void *)(uintptr_t)m->id);
        ui_set_name_fmt(bubble, "bubble:%u", m->id);

        lv_obj_t *dir_lbl = lv_label_create(bubble);
        lv_label_set_text(dir_lbl, is_sent ? LV_SYMBOL_RIGHT " You" : LV_SYMBOL_LEFT " Them");
        lv_obj_set_style_text_color(dir_lbl,
            is_sent ? lv_color_hex(UI_COL_PRIMARY) : lv_color_hex(UI_COL_AMBER), 0);
        lv_obj_set_style_text_font(dir_lbl, &lv_font_montserrat_10, 0);
        lv_obj_set_pos(dir_lbl, 0, 0);

        char tbuf[32];
        ui_format_timestamp(m->timestamp, tbuf, sizeof(tbuf));
        if (tbuf[0]) {
            lv_obj_t *time_lbl = lv_label_create(bubble);
            lv_label_set_text(time_lbl, tbuf);
            lv_obj_set_style_text_color(time_lbl, lv_color_hex(UI_COL_MUTED), 0);
            lv_obj_set_style_text_font(time_lbl, &lv_font_montserrat_10, 0);
            lv_obj_align(time_lbl, LV_ALIGN_TOP_RIGHT, 0, 0);
            ui_set_name_fmt(time_lbl, "bubble_time:%u", m->id);
        }

        lv_obj_t *text = lv_label_create(bubble);
        lv_label_set_text(text, m->plaintext);
        lv_obj_set_style_text_color(text, lv_color_white(), 0);
        lv_obj_set_style_text_font(text, &lv_font_montserrat_14, 0);
        lv_obj_set_width(text, text_w);
        lv_label_set_long_mode(text, LV_LABEL_LONG_WRAP);
        lv_obj_set_pos(text, 0, 16);

        lv_obj_update_layout(text);
        int32_t text_h = lv_obj_get_height(text);
        int32_t bubble_h = text_h + 36;  /* pads + direction + text */
        lv_obj_set_height(bubble, bubble_h);
        y += bubble_h + 8;
    }

    /* Apply keyboard-aware layout, then scroll to bottom */
    layout_for_keyboard(ui_keyboard_is_visible());
}

lv_obj_t *scr_conversation_get_reply_ta(void) { return reply_ta; }
lv_obj_t *scr_conversation_get_send_btn(void) { return send_btn; }

void scr_conversation_destroy(void)
{
    if (g_app.screens[SCR_CONVERSATION]) {
        ui_wipe_text_tree(g_app.screens[SCR_CONVERSATION]);
        lv_obj_delete(g_app.screens[SCR_CONVERSATION]);
        g_app.screens[SCR_CONVERSATION] = NULL;
    }
    status_bar = NULL;
    header = NULL;
    header_name = NULL;
    msg_list = NULL;
    reply_bar = NULL;
    reply_ta = NULL;
    send_btn = NULL;
    confirm_del_thread = NULL;
    confirm_del_msg = NULL;
    feedback_lbl = NULL;
    pending_del_msg_id = 0;
    msg_window = MSG_WINDOW_STEP;
    msg_window_contact_id = 0;
    ui_keyboard_set_visibility_cb(NULL);
}
