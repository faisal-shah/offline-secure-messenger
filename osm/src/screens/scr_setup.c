/**
 * Setup screen — first-launch keypair generation wizard.
 * Gates access to all other screens until a keypair exists.
 */
#include "scr_setup.h"
#include "../app.h"
#include "../data/identity.h"
#include "scr_contacts.h"
#include "ui_common.h"
#include <stdio.h>

static lv_obj_t *status_bar;
static lv_obj_t *info_lbl;
static lv_obj_t *pubkey_lbl;
static lv_obj_t *generate_btn;
static lv_obj_t *continue_btn;

static void generate_cb(lv_event_t *e)
{
    (void)e;
    crypto_generate_keypair(&g_app.identity);
    identity_save(&g_app.identity);
    scr_setup_refresh();
}

static void continue_cb(lv_event_t *e)
{
    (void)e;
    app_navigate_to(SCR_CONTACTS);
    scr_contacts_refresh();
}

void scr_setup_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_SETUP] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_setup");

    status_bar = ui_status_bar_create(scr);

    lv_obj_t *title = lv_label_create(scr);
    lv_label_set_text(title, "Offline Secure Messenger");
    lv_obj_set_style_text_color(title, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(title, &lv_font_montserrat_20, 0);
    lv_obj_align(title, LV_ALIGN_TOP_MID, 0, 50);

    lv_obj_t *subtitle = lv_label_create(scr);
    lv_label_set_text(subtitle, "Device Setup");
    lv_obj_set_style_text_color(subtitle, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(subtitle, &lv_font_montserrat_14, 0);
    lv_obj_align(subtitle, LV_ALIGN_TOP_MID, 0, 82);

    /* Info text */
    info_lbl = lv_label_create(scr);
    lv_label_set_text(info_lbl,
        "Generate your encryption keypair to get started. "
        "This key will be used for all secure communications. "
        "It never leaves this device.");
    lv_obj_set_width(info_lbl, DEVICE_HOR_RES - 32);
    lv_label_set_long_mode(info_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_color(info_lbl, lv_color_hex(0xCCCCCC), 0);
    lv_obj_set_style_text_font(info_lbl, &lv_font_montserrat_16, 0);
    lv_obj_set_style_text_line_space(info_lbl, 5, 0);
    lv_obj_set_pos(info_lbl, 16, 116);
    ui_set_name(info_lbl, "setup_info");

    /* Generate button */
    generate_btn = ui_button_create(scr, LV_SYMBOL_CHARGE " Generate Keypair",
                                    288, 56, UI_COL_CARD, generate_cb, NULL);
    ui_button_set_font(generate_btn, &lv_font_montserrat_16);
    lv_obj_align(generate_btn, LV_ALIGN_TOP_MID, 0, 330);
    ui_set_name(generate_btn, "generate_keypair_btn");

    /* Public key display (hidden initially) */
    pubkey_lbl = lv_label_create(scr);
    lv_label_set_text(pubkey_lbl, "");
    lv_obj_set_width(pubkey_lbl, 288);
    lv_label_set_long_mode(pubkey_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_color(pubkey_lbl, lv_color_hex(UI_COL_GREEN_TXT), 0);
    lv_obj_set_style_text_font(pubkey_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_style_bg_color(pubkey_lbl, lv_color_hex(UI_COL_INPUT_BG), 0);
    lv_obj_set_style_bg_opa(pubkey_lbl, LV_OPA_COVER, 0);
    lv_obj_set_style_pad_all(pubkey_lbl, 12, 0);
    lv_obj_set_style_radius(pubkey_lbl, 8, 0);
    lv_obj_align(pubkey_lbl, LV_ALIGN_TOP_MID, 0, 204);
    lv_obj_add_flag(pubkey_lbl, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(pubkey_lbl, "setup_pubkey");

    /* Continue button (hidden until keypair generated) */
    continue_btn = ui_button_create(scr, LV_SYMBOL_RIGHT " Continue",
                                    288, 56, UI_COL_GREEN, continue_cb, NULL);
    ui_button_set_font(continue_btn, &lv_font_montserrat_16);
    lv_obj_align(continue_btn, LV_ALIGN_BOTTOM_MID, 0, -24);
    lv_obj_add_flag(continue_btn, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(continue_btn, "setup_continue_btn");
}

void scr_setup_refresh(void)
{
    ui_status_bar_refresh(status_bar);

    if (g_app.identity.valid) {
        lv_label_set_text(info_lbl,
            "Your encryption keypair is ready. Share your public key "
            "with a contact to begin a secure key exchange.");
        lv_obj_set_style_text_color(info_lbl, lv_color_hex(UI_COL_GREEN_TXT), 0);

        char b64[CRYPTO_PUBKEY_B64_SIZE];
        crypto_pubkey_to_b64(g_app.identity.pubkey, b64, sizeof(b64));
        char text[128];
        snprintf(text, sizeof(text), "Your public key:\n%s", b64);
        lv_label_set_text(pubkey_lbl, text);
        lv_obj_clear_flag(pubkey_lbl, LV_OBJ_FLAG_HIDDEN);

        lv_obj_add_flag(generate_btn, LV_OBJ_FLAG_HIDDEN);
        lv_obj_clear_flag(continue_btn, LV_OBJ_FLAG_HIDDEN);
    } else {
        lv_obj_add_flag(pubkey_lbl, LV_OBJ_FLAG_HIDDEN);
        lv_obj_clear_flag(generate_btn, LV_OBJ_FLAG_HIDDEN);
        lv_obj_add_flag(continue_btn, LV_OBJ_FLAG_HIDDEN);
    }
}
