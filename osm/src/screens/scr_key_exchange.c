/**
 * Key Exchange Wizard — Guided DH key exchange flow.
 */
#include "scr_key_exchange.h"
#include "scr_contacts.h"
#include "ui_common.h"
#include "../app.h"
#include "../data/contacts.h"
#include "../crypto.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *kex_status_bar;
static lv_obj_t *status_icon;
static lv_obj_t *contact_name_lbl;
static lv_obj_t *step_lbl;
static lv_obj_t *info_lbl;
static lv_obj_t *key_display;
static lv_obj_t *action_btn;
static lv_obj_t *action_lbl;
static char s_error_step[64];
static char s_error_info[192];
static uint32_t s_error_contact_id;
static contact_status_t s_error_status;

static void action_error_clear(void)
{
    s_error_step[0] = '\0';
    s_error_info[0] = '\0';
    s_error_contact_id = 0;
}

static void action_error_set(uint32_t contact_id, contact_status_t status,
                             const char *step, const char *info)
{
    snprintf(s_error_step, sizeof(s_error_step), "%s", step ? step : "");
    snprintf(s_error_info, sizeof(s_error_info), "%s", info ? info : "");
    s_error_contact_id = contact_id;
    s_error_status = status;
}

static void back_cb(lv_event_t *e)
{
    (void)e;
    app_navigate_to(SCR_CONTACTS);
    scr_contacts_refresh();
}

static void action_cb(lv_event_t *e)
{
    (void)e;
    contact_t *c = contacts_find_by_id(g_app.selected_contact_id);
    if (!c) return;

    switch (c->status) {
    case CONTACT_PENDING_SENT:
        /* Resend our public key (retargeted to the active host) so it can
         * always be recovered into the Companion App queue. */
        {
            char our_b64[CRYPTO_PUBKEY_B64_SIZE];
            crypto_pubkey_to_b64(g_app.identity.pubkey,
                                 our_b64, sizeof(our_b64));
            action_error_clear();
            ui_busy_show("Sending public key...");
            bool queued = app_send_key_exchange(c->name, our_b64);
            if (queued) app_outbox_flush();
            ui_busy_hide();
            if (!queued) {
                app_log("KeyExchange", "Could not requeue public key");
                action_error_set(c->id, c->status,
                    "Storage error - key not queued",
                    "Could not save the key envelope. Try again when storage is available.");
                scr_key_exchange_refresh();
                return;
            }
            app_log("KeyExchange", "Public key requeued");
            scr_key_exchange_refresh();
        }
        break;
    case CONTACT_PENDING_RECEIVED:
        /* Persist the established transition first, then queue/send our
         * pubkey; if the outbox save fails, roll the contact back. */
        {
            char our_b64[CRYPTO_PUBKEY_B64_SIZE];
            crypto_pubkey_to_b64(g_app.identity.pubkey,
                                 our_b64, sizeof(our_b64));
            action_error_clear();
            ui_busy_show("Saving key exchange...");
            c->status = CONTACT_ESTABLISHED;
            if (!contacts_save()) {
                c->status = CONTACT_PENDING_RECEIVED;
                app_log("KeyExchange", "Could not persist key exchange state");
                ui_busy_hide();
                action_error_set(c->id, c->status,
                    "Storage error - exchange not saved",
                    "Could not save the contact state. Try again.");
                scr_key_exchange_refresh();
                return;
            }
            if (!app_send_key_exchange(c->name, our_b64)) {
                c->status = CONTACT_PENDING_RECEIVED;
                bool rolled_back = contacts_save();
                app_log("KeyExchange", "Could not queue public key");
                if (!rolled_back) {
                    app_vault_fail_closed(
                        "Key exchange rollback failed; locking fail-closed");
                    ui_busy_hide();
                    return;
                }
                ui_busy_hide();
                action_error_set(c->id, c->status,
                    "Storage error - key not queued",
                    "Could not save the key envelope. Try again when storage is available.");
                scr_key_exchange_refresh();
                return;
            }
            char ctx[128];
            snprintf(ctx, sizeof(ctx), "DH Key -> %s", c->name);
            app_log(ctx, our_b64);
            ui_busy_hide();
            scr_key_exchange_refresh();
        }
        break;
    case CONTACT_ESTABLISHED:
        app_navigate_to(SCR_CONTACTS);
        scr_contacts_refresh();
        break;
    }
}

void scr_key_exchange_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_KEY_EXCHANGE] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_key_exchange");

    /* Status bar */
    kex_status_bar = ui_status_bar_create(scr);

    /* Header (below status bar) */
    lv_obj_t *header = ui_header_create(scr, "Key Exchange");
    ui_back_button_create(header, back_cb);

    /* Body */
    lv_obj_t *body = lv_obj_create(scr);
    lv_obj_set_size(body, DEVICE_HOR_RES, DEVICE_VER_RES - UI_STATUS_H - UI_HEADER_H);
    lv_obj_set_pos(body, 0, UI_STATUS_H + UI_HEADER_H);
    lv_obj_set_style_bg_color(body, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(body, 0, 0);
    lv_obj_set_style_radius(body, 0, 0);
    lv_obj_set_style_pad_all(body, 16, 0);
    lv_obj_set_style_pad_top(body, 20, 0);
    lv_obj_set_layout(body, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(body, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(body, 14, 0);
    lv_obj_set_flex_align(body, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                          LV_FLEX_ALIGN_CENTER);
    lv_obj_set_scrollbar_mode(body, LV_SCROLLBAR_MODE_AUTO);

    /* Status icon (large) */
    status_icon = lv_label_create(body);
    lv_obj_set_style_text_font(status_icon, &lv_font_montserrat_20, 0);

    /* Contact name */
    contact_name_lbl = lv_label_create(body);
    lv_obj_set_style_text_color(contact_name_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(contact_name_lbl, &lv_font_montserrat_20, 0);
    lv_obj_set_width(contact_name_lbl, DEVICE_HOR_RES - 32);
    lv_label_set_long_mode(contact_name_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_height(contact_name_lbl, 26);
    lv_obj_set_style_text_align(contact_name_lbl, LV_TEXT_ALIGN_CENTER, 0);

    /* Step description */
    step_lbl = lv_label_create(body);
    lv_obj_set_style_text_color(step_lbl, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(step_lbl, &lv_font_montserrat_16, 0);
    lv_obj_set_width(step_lbl, DEVICE_HOR_RES - 28);
    lv_obj_set_style_text_align(step_lbl, LV_TEXT_ALIGN_CENTER, 0);
    ui_set_name(step_lbl, "kex_step");

    /* Info text */
    info_lbl = lv_label_create(body);
    lv_obj_set_style_text_color(info_lbl, lv_color_hex(0xBBBBBB), 0);
    lv_obj_set_style_text_font(info_lbl, &lv_font_montserrat_14, 0);
    lv_obj_set_width(info_lbl, DEVICE_HOR_RES - 32);
    lv_label_set_long_mode(info_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_align(info_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_style_text_line_space(info_lbl, 4, 0);

    /* Key display */
    key_display = lv_label_create(body);
    lv_obj_set_style_text_color(key_display, lv_color_hex(UI_COL_GREEN_TXT), 0);
    lv_obj_set_style_text_font(key_display, &lv_font_montserrat_12, 0);
    lv_obj_set_width(key_display, DEVICE_HOR_RES - 32);
    lv_label_set_long_mode(key_display, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_bg_color(key_display, lv_color_hex(UI_COL_INPUT_BG), 0);
    lv_obj_set_style_bg_opa(key_display, LV_OPA_COVER, 0);
    lv_obj_set_style_pad_all(key_display, 10, 0);
    lv_obj_set_style_radius(key_display, 8, 0);

    /* Action button */
    action_btn = ui_button_create(body, "", 288, 56, UI_COL_CARD, action_cb, NULL);
    action_lbl = lv_obj_get_child(action_btn, 0);
    lv_obj_set_style_text_font(action_lbl, &lv_font_montserrat_16, 0);
    ui_set_name(action_btn, "kex_action_btn");
}

void scr_key_exchange_refresh(void)
{
    if (!kex_status_bar) return;
    ui_status_bar_refresh(kex_status_bar);

    contact_t *c = contacts_find_by_id(g_app.selected_contact_id);
    if (!c) {
        ui_wipe_text_tree(contact_name_lbl);
        ui_wipe_text_tree(key_display);
        lv_label_set_text(contact_name_lbl, "Key Exchange");
        lv_label_set_text(key_display, "");
        return;
    }

    lv_label_set_text_fmt(contact_name_lbl, "Contact: %s", c->name);
    if (s_error_step[0] &&
        (s_error_contact_id != c->id || s_error_status != c->status))
        action_error_clear();

    switch (c->status) {
    case CONTACT_PENDING_SENT: {
        app_kex_state_t kex = app_contact_kex_state(c);
        if (kex == APP_KEX_QUEUED) {
            lv_label_set_text(status_icon, LV_SYMBOL_UPLOAD);
            lv_obj_set_style_text_color(status_icon, lv_color_hex(UI_COL_AMBER), 0);
            lv_label_set_text(step_lbl, "Step 1/2: Key queued (not sent)");
            lv_label_set_text(info_lbl,
                "Not sent to the Companion App yet. Connect a host, or tap "
                "Resend key once connected, to place it in the queue.");
        } else if (kex == APP_KEX_SENDING) {
            lv_label_set_text(status_icon, LV_SYMBOL_UPLOAD);
            lv_obj_set_style_text_color(status_icon, lv_color_hex(UI_COL_YELLOW), 0);
            lv_label_set_text(step_lbl, "Step 1/2: Sending key...");
            lv_label_set_text(info_lbl,
                "Sending your public key to the Companion App. It will "
                "appear in the queue once acknowledged.");
        } else {
            lv_label_set_text(status_icon, LV_SYMBOL_DOWNLOAD);
            lv_obj_set_style_text_color(status_icon, lv_color_hex(UI_COL_AMBER), 0);
            lv_label_set_text(step_lbl, "Step 1/2: Key sent - awaiting reply");
            lv_label_set_text(info_lbl,
                "Your public key is in the Companion App queue. Share it "
                "with this contact and wait for their reply.");
        }
        lv_label_set_text_fmt(key_display, "Your key:\n%.44s", c->public_key);
        lv_label_set_text(action_lbl, LV_SYMBOL_UPLOAD " Resend key");
        lv_obj_set_style_bg_color(action_btn, lv_color_hex(UI_COL_PRIMARY), 0);
        break;
    }

    case CONTACT_PENDING_RECEIVED:
        lv_label_set_text(status_icon, LV_SYMBOL_DOWNLOAD);
        lv_obj_set_style_text_color(status_icon, lv_color_hex(UI_COL_AMBER), 0);
        lv_label_set_text(step_lbl, "Step 2/2: Send Your Key");
        lv_label_set_text(info_lbl,
            "Received their public key. Tap the button below to send your "
            "key back and establish the secure channel.");
        lv_label_set_text_fmt(key_display, "Their key:\n%.44s", c->public_key);
        lv_label_set_text(action_lbl, LV_SYMBOL_OK " Complete Exchange");
        lv_obj_set_style_bg_color(action_btn, lv_color_hex(UI_COL_GREEN), 0);
        break;

    case CONTACT_ESTABLISHED:
        lv_label_set_text(status_icon, LV_SYMBOL_OK);
        lv_obj_set_style_text_color(status_icon, lv_color_hex(UI_COL_GREEN_TXT), 0);
        lv_label_set_text(step_lbl, "Secure Channel Established!");
        lv_label_set_text(info_lbl,
            "Key exchange complete. You can now send and receive encrypted "
            "messages with this contact.");
        lv_label_set_text(key_display, LV_SYMBOL_EYE_CLOSE " Encryption active");
        lv_label_set_text(action_lbl, LV_SYMBOL_LEFT " Back to Contacts");
        lv_obj_set_style_bg_color(action_btn, lv_color_hex(UI_COL_CARD), 0);
        break;
    }
    if (s_error_step[0]) {
        lv_label_set_text(step_lbl, s_error_step);
        lv_label_set_text(info_lbl, s_error_info);
    }
}

lv_obj_t *scr_key_exchange_get_action_btn(void) { return action_btn; }

void scr_key_exchange_destroy(void)
{
    action_error_clear();
    if (g_app.screens[SCR_KEY_EXCHANGE]) {
        ui_wipe_text_tree(g_app.screens[SCR_KEY_EXCHANGE]);
        lv_obj_delete(g_app.screens[SCR_KEY_EXCHANGE]);
        g_app.screens[SCR_KEY_EXCHANGE] = NULL;
    }
    kex_status_bar = NULL;
    status_icon = NULL;
    contact_name_lbl = NULL;
    step_lbl = NULL;
    info_lbl = NULL;
    key_display = NULL;
    action_btn = NULL;
    action_lbl = NULL;
}
