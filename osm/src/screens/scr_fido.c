/**
 * Security Key — FIDO2 / U2F status screen opened from the Home launcher.
 * Shows the credential store state/counts and the user-presence behavior.
 * Host requests arrive over the BLE FIDO GATT service (0xFFFD) or the USB
 * OTG composite FIDO HID interface; prompts appear in scr_fido_prompt.
 */
#include "scr_fido.h"
#include "scr_home.h"
#include "scr_hosts.h"
#include "ui_common.h"
#include "../app.h"
#include "../fido/fido.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *status_bar;
static lv_obj_t *status_lbl;
static lv_obj_t *counts_lbl;
static screen_id_t back_screen = SCR_HOME;

static void back_cb(lv_event_t *e)
{
    (void)e;
    ui_keyboard_hide();
    screen_id_t target = back_screen;
    app_navigate_to(target);
    if (target == SCR_HOME) scr_home_refresh();
    else if (target == SCR_HOSTS) scr_hosts_refresh();
}

static lv_obj_t *make_label(lv_obj_t *parent, int y, int h,
                            const lv_font_t *font, uint32_t color,
                            const char *name)
{
    lv_obj_t *l = lv_label_create(parent);
    lv_label_set_text(l, "");
    lv_obj_set_pos(l, 12, y);
    lv_obj_set_size(l, 276, h);
    lv_label_set_long_mode(l, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_color(l, lv_color_hex(color), 0);
    lv_obj_set_style_text_font(l, font, 0);
    if (name) ui_set_name(l, name);
    return l;
}

void scr_fido_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_FIDO] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_fido");

    status_bar = ui_status_bar_create(scr);
    lv_obj_t *header = ui_header_create(scr, "Security Key");
    ui_back_button_create(header, back_cb);

    lv_obj_t *body = lv_obj_create(scr);
    lv_obj_set_size(body, DEVICE_HOR_RES,
                    DEVICE_VER_RES - UI_STATUS_H - UI_HEADER_H);
    lv_obj_set_pos(body, 0, UI_STATUS_H + UI_HEADER_H);
    lv_obj_set_style_bg_color(body, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(body, 0, 0);
    lv_obj_set_style_radius(body, 0, 0);
    lv_obj_set_style_pad_all(body, 10, 0);
    lv_obj_set_style_pad_row(body, 8, 0);
    lv_obj_set_layout(body, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(body, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scrollbar_mode(body, LV_SCROLLBAR_MODE_AUTO);
    lv_obj_set_scroll_dir(body, LV_DIR_VER);
    ui_set_name(body, "fido_body");

    lv_obj_t *card = lv_obj_create(body);
    lv_obj_set_size(card, 300, 152);
    lv_obj_set_style_bg_color(card, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_radius(card, 10, 0);
    lv_obj_set_style_border_width(card, 0, 0);
    lv_obj_set_style_pad_all(card, 0, 0);
    lv_obj_remove_flag(card, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(card, "fido_card");

    lv_obj_t *title = lv_label_create(card);
    lv_label_set_text(title, "FIDO2 / U2F security key");
    lv_obj_set_style_text_color(title, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(title, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(title, 12, 12);
    ui_set_name(title, "fido_card_title");

    status_lbl = make_label(card, 42, 22, &lv_font_montserrat_14,
                            0xFFFFFF, "fido_status");
    counts_lbl = make_label(card, 68, 42, &lv_font_montserrat_12,
                            UI_COL_MUTED, "fido_counts");
    lv_obj_t *transport = make_label(card, 114, 30,
                                     &lv_font_montserrat_10, UI_COL_AMBER,
                                     "fido_transport");
    lv_label_set_text(transport,
        "Host transports: BLE GATT and USB HID (when connected).");

    lv_obj_t *hint_card = lv_obj_create(body);
    lv_obj_set_size(hint_card, 300, 120);
    lv_obj_set_style_bg_color(hint_card, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_radius(hint_card, 10, 0);
    lv_obj_set_style_border_width(hint_card, 0, 0);
    lv_obj_set_style_pad_all(hint_card, 0, 0);
    lv_obj_remove_flag(hint_card, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(hint_card, "fido_hint_card");

    lv_obj_t *hint = make_label(hint_card, 12, 96,
                                &lv_font_montserrat_12, UI_COL_MUTED,
                                "fido_hint");
    lv_label_set_text(hint,
        "When a host sends a MakeCredential, GetAssertion, U2F register/"
        "authenticate or Reset request, an Approve/Cancel prompt appears "
        "here. Credentials and private keys stay in the encrypted PIN vault.");
}

void scr_fido_refresh(void)
{
    if (!status_bar) return;
    ui_status_bar_refresh(status_bar);
    fido_state_t st;
    fido_get_state(&st);
    if (st.storage_error) {
        lv_label_set_text(status_lbl, "Status: credential store error");
        lv_obj_set_style_text_color(status_lbl, lv_color_hex(UI_COL_RED), 0);
    } else if (g_app.locked || !st.loaded) {
        lv_label_set_text(status_lbl, "Status: locked (unlock device to use)");
        lv_obj_set_style_text_color(status_lbl,
                                    lv_color_hex(UI_COL_AMBER), 0);
    } else {
        lv_label_set_text(status_lbl, "Status: ready (vault unlocked)");
        lv_obj_set_style_text_color(status_lbl,
                                    lv_color_hex(UI_COL_GREEN_TXT), 0);
    }
    lv_label_set_text_fmt(counts_lbl,
                          "Stored credentials: %u\nDiscoverable: %u",
                          (unsigned)st.cred_count,
                          (unsigned)st.resident_count);
}

void scr_fido_open(screen_id_t back)
{
    if (back != SCR_FIDO) back_screen = back;
    scr_fido_refresh();
    app_navigate_to(SCR_FIDO);
    scr_fido_refresh();
}

void scr_fido_destroy(void)
{
    if (g_app.screens[SCR_FIDO]) {
        ui_wipe_text_tree(g_app.screens[SCR_FIDO]);
        lv_obj_delete(g_app.screens[SCR_FIDO]);
        g_app.screens[SCR_FIDO] = NULL;
    }
    status_bar = NULL;
    status_lbl = NULL;
    counts_lbl = NULL;
}
