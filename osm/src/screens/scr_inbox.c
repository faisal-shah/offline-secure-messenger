/**
 * Inbox Screen — Conversation list sorted by recency.
 * Status bar on top, header, tab bar at the bottom.
 */
#include "scr_inbox.h"
#include "scr_conversation.h"
#include "scr_home.h"
#include "ui_common.h"
#include "../app.h"
#include "../data/contacts.h"
#include "../data/messages.h"
#include "../hal/hal_time.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *status_bar;
static lv_obj_t *tab_bar;
static lv_obj_t *list_cont;

static void inbox_back_cb(lv_event_t *e)
{
    (void)e;
    ui_keyboard_hide();
    app_navigate_to(SCR_HOME);
    scr_home_refresh();
}

static void convo_tap_cb(lv_event_t *e)
{
    uint32_t contact_id = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    g_app.selected_contact_id = contact_id;
    g_app.nav_back_screen = SCR_INBOX;
    contact_t *c = contacts_find_by_id(contact_id);
    if (c && c->unread_count > 0) {
        uint32_t unread = c->unread_count;
        c->unread_count = 0;
        if (!contacts_save()) c->unread_count = unread;
    }
    app_navigate_to(SCR_CONVERSATION);
    scr_conversation_refresh();
}

typedef struct {
    uint32_t contact_id;
    time_t   latest_ts;
    uint32_t latest_index;
} convo_entry_t;

void scr_inbox_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_INBOX] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_inbox");

    status_bar = ui_status_bar_create(scr);
    lv_obj_t *header = ui_header_create(scr, "Inbox");
    ui_back_button_create(header, inbox_back_cb);

    list_cont = lv_obj_create(scr);
    lv_obj_set_size(list_cont, DEVICE_HOR_RES, DEVICE_VER_RES - UI_STATUS_H - UI_HEADER_H - UI_TAB_H);
    lv_obj_set_pos(list_cont, 0, UI_STATUS_H + UI_HEADER_H);
    lv_obj_set_style_bg_color(list_cont, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(list_cont, 0, 0);
    lv_obj_set_style_radius(list_cont, 0, 0);
    lv_obj_set_style_pad_all(list_cont, 8, 0);
    lv_obj_set_layout(list_cont, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(list_cont, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(list_cont, 8, 0);
    lv_obj_set_scrollbar_mode(list_cont, LV_SCROLLBAR_MODE_AUTO);
    ui_set_name(list_cont, "inbox_list");

    tab_bar = ui_tab_bar_create(scr, 1);  /* 1 = Inbox active */
}

void scr_inbox_refresh(void)
{
    if (!list_cont) return;
    ui_status_bar_refresh(status_bar);
    ui_tab_bar_refresh(tab_bar);
    ui_wipe_text_tree(list_cont);
    lv_obj_clean(list_cont);

    convo_entry_t entries[MAX_CONTACTS];
    uint32_t entry_count = 0;

    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        contact_t *c = &g_app.contacts[i];
        message_t *latest = messages_get_latest_for_contact(c->id);
        if (latest) {
            entries[entry_count].contact_id = c->id;
            entries[entry_count].latest_ts = latest->timestamp;
            /* Array position is a monotonic tie-breaker when wall-clock time
             * is unavailable (MCU without RTC) or has 1-second resolution. */
            entries[entry_count].latest_index = (uint32_t)(latest - g_app.messages);
            entry_count++;
        }
    }

    /* Sort descending by latest message timestamp; tie-break on insertion order */
    for (uint32_t i = 0; i < entry_count; i++) {
        for (uint32_t j = i + 1; j < entry_count; j++) {
            bool swap = entries[j].latest_ts > entries[i].latest_ts ||
                        (entries[j].latest_ts == entries[i].latest_ts &&
                         entries[j].latest_index > entries[i].latest_index);
            if (swap) {
                convo_entry_t tmp = entries[i];
                entries[i] = entries[j];
                entries[j] = tmp;
            }
        }
    }

    if (entry_count == 0) {
        lv_obj_t *lbl = lv_label_create(list_cont);
        lv_label_set_text(lbl, "No conversations yet.\nSend or receive a message.");
        lv_obj_set_style_text_color(lbl, lv_color_hex(0x888888), 0);
        lv_obj_set_style_text_font(lbl, &lv_font_montserrat_14, 0);
        lv_obj_set_style_text_line_space(lbl, 4, 0);
        lv_obj_set_style_text_align(lbl, LV_TEXT_ALIGN_CENTER, 0);
        lv_obj_set_width(lbl, LV_PCT(100));
        lv_obj_set_style_pad_top(lbl, 50, 0);
        return;
    }

    for (uint32_t i = 0; i < entry_count; i++) {
        contact_t *c = contacts_find_by_id(entries[i].contact_id);
        if (!c) continue;
        message_t *latest = messages_get_latest_for_contact(c->id);

        lv_obj_t *row = lv_obj_create(list_cont);
        lv_obj_set_size(row, LV_PCT(100), 72);
        lv_obj_set_style_bg_color(row, lv_color_hex(UI_COL_PANEL), 0);
        lv_obj_set_style_radius(row, 8, 0);
        lv_obj_set_style_border_width(row, 0, 0);
        lv_obj_set_style_pad_all(row, 0, 0);
        lv_obj_set_scrollbar_mode(row, LV_SCROLLBAR_MODE_OFF);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_add_flag(row, LV_OBJ_FLAG_CLICKABLE);
        lv_obj_add_event_cb(row, convo_tap_cb, LV_EVENT_CLICKED,
                            (void *)(uintptr_t)c->id);
        ui_set_name_fmt(row, "inbox_row:%s", c->name);

        lv_obj_t *name = lv_label_create(row);
        lv_label_set_text(name, c->name);
        lv_obj_set_style_text_color(name, lv_color_white(), 0);
        lv_obj_set_style_text_font(name, &lv_font_montserrat_16, 0);
        lv_obj_set_width(name, 180);
        lv_label_set_long_mode(name, LV_LABEL_LONG_DOT);
        lv_obj_set_height(name, 22);
        lv_obj_set_pos(name, 12, 8);

        uint32_t msg_count = messages_count_for_contact(c->id);
        lv_obj_t *meta_lbl = lv_label_create(row);
        char tbuf[32] = "";
        if (latest) ui_format_timestamp(latest->timestamp, tbuf, sizeof(tbuf));
        if (tbuf[0]) lv_label_set_text(meta_lbl, tbuf);
        else lv_label_set_text_fmt(meta_lbl, "%u msgs", msg_count);
        lv_obj_set_style_text_color(meta_lbl, lv_color_hex(0x8A94A6), 0);
        lv_obj_set_style_text_font(meta_lbl, &lv_font_montserrat_12, 0);
        lv_obj_align(meta_lbl, LV_ALIGN_TOP_RIGHT, -12, 10);
        ui_set_name_fmt(meta_lbl, "inbox_meta:%s", c->name);

        if (latest) {
            lv_obj_t *preview = lv_label_create(row);
            char prev_text[MAX_TEXT_LEN + 12];
            snprintf(prev_text, sizeof(prev_text), "%s%s",
                     latest->direction == MSG_SENT ? "You: " : "",
                     latest->plaintext);
            lv_label_set_text(preview, prev_text);
            lv_obj_set_style_text_color(preview, lv_color_hex(UI_COL_MUTED), 0);
            lv_obj_set_style_text_font(preview, &lv_font_montserrat_14, 0);
            lv_label_set_long_mode(preview, LV_LABEL_LONG_DOT);
            lv_obj_set_height(preview, 20);
            lv_obj_set_width(preview, 228);
            lv_obj_set_pos(preview, 12, 40);
        }

        if (c->unread_count > 0) {
            lv_obj_t *badge = lv_label_create(row);
            lv_label_set_text_fmt(badge, "%u", c->unread_count);
            lv_obj_set_style_text_color(badge, lv_color_white(), 0);
            lv_obj_set_style_text_font(badge, &lv_font_montserrat_12, 0);
            lv_obj_set_style_bg_color(badge, lv_color_hex(UI_COL_RED), 0);
            lv_obj_set_style_bg_opa(badge, LV_OPA_COVER, 0);
            lv_obj_set_style_radius(badge, 11, 0);
            lv_obj_set_style_pad_hor(badge, 7, 0);
            lv_obj_set_style_pad_ver(badge, 3, 0);
            lv_obj_align(badge, LV_ALIGN_BOTTOM_RIGHT, -12, -10);
        }
    }
}

void scr_inbox_destroy(void)
{
    if (g_app.screens[SCR_INBOX]) {
        ui_wipe_text_tree(g_app.screens[SCR_INBOX]);
        lv_obj_delete(g_app.screens[SCR_INBOX]);
        g_app.screens[SCR_INBOX] = NULL;
    }
    status_bar = NULL;
    tab_bar = NULL;
    list_cont = NULL;
}
