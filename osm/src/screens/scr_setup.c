/**
 * Setup screen — first-launch keypair generation wizard.
 * Gates access to all other screens until a keypair exists.
 */
#include "scr_setup.h"
#include "../app.h"
#include "../data/identity.h"
#include "scr_contacts.h"
#include "scr_home.h"
#include "ui_common.h"
#include "../security/lock.h"
#include "../security/secure_storage.h"
#include "scr_lock.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *status_bar;
static lv_obj_t *info_lbl;
static lv_obj_t *pubkey_lbl;
static lv_obj_t *generate_btn;
static lv_obj_t *continue_btn;
static lv_obj_t *pin_modal;
static lv_obj_t *pin_ta;
static lv_obj_t *pin_confirm_ta;
static lv_obj_t *pin_error_lbl;

static void generate_cb(lv_event_t *e)
{
    (void)e;
    crypto_generate_keypair(&g_app.identity);
    if (secure_storage_vault_ready() && !identity_save(&g_app.identity)) {
        g_app.storage_error = true;
        app_log("Identity", "Could not persist generated identity");
    }
    scr_setup_refresh();
}

static void pin_changed_cb(lv_event_t *e)
{
    (void)e;
    if (pin_error_lbl) lv_label_set_text(pin_error_lbl, "");
}

static void pin_modal_close(void)
{
    ui_keyboard_hide();
    ui_modal_close(pin_modal);
}

static void clear_pin_fields(void)
{
    ui_wipe_text_tree(pin_ta);
    ui_wipe_text_tree(pin_confirm_ta);
    lv_textarea_set_text(pin_ta, "");
    lv_textarea_set_text(pin_confirm_ta, "");
}

static void pin_cancel_cb(lv_event_t *e)
{
    (void)e;
    clear_pin_fields();
    pin_modal_close();
}

static void pin_save_cb(lv_event_t *e)
{
    (void)e;
    const char *pin = lv_textarea_get_text(pin_ta);
    const char *confirm = lv_textarea_get_text(pin_confirm_ta);
    if (!lock_pin_valid_format(pin)) {
        lv_label_set_text(pin_error_lbl, "Use 6-12 digits");
        return;
    }
    if (strcmp(pin, confirm) != 0) {
        size_t pin_len = strlen(pin);
        size_t confirm_len = strlen(confirm);
        if (pin_len != confirm_len) {
            lv_label_set_text_fmt(pin_error_lbl,
                                  "PINs do not match (%u vs %u digits)",
                                  (unsigned)pin_len, (unsigned)confirm_len);
        } else {
            lv_label_set_text(pin_error_lbl, "PINs do not match");
        }
        return;
    }
    ui_keyboard_hide();
    ui_busy_show_progress("Creating encrypted vault...");
    lock_set_progress_callback(ui_busy_progress, NULL);
    bool created = app_setup_device_pin(pin);
    lock_set_progress_callback(NULL, NULL);
    ui_busy_hide();
    if (!created) {
        if (g_app.locked && app_recovery_available()) {
            clear_pin_fields();
            pin_modal_close();
            app_navigate_to(SCR_LOCK);
            scr_lock_refresh();
            return;
        }
        lv_label_set_text(pin_error_lbl, "Could not create vault");
        return;
    }
    clear_pin_fields();
    lv_label_set_text(pin_error_lbl, "");
    pin_modal_close();
    app_navigate_to(SCR_HOME);
    scr_home_refresh();
}

static void continue_cb(lv_event_t *e)
{
    (void)e;
    if (!lock_has_pin() || !secure_storage_vault_ready()) {
        clear_pin_fields();
        lv_label_set_text(pin_error_lbl, "");
        ui_modal_open(pin_modal);
        return;
    }
    app_navigate_to(SCR_HOME);
    scr_home_refresh();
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

    /* PIN setup dialog (shown after Continue; keyboard clears below it).
     * Use an opaque backdrop so the underlying Setup screen (public key,
     * status bar and buttons) cannot show through around the card/keyboard. */
    pin_modal = ui_modal_create(scr);
    lv_obj_set_style_bg_color(pin_modal, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_bg_opa(pin_modal, LV_OPA_COVER, 0);
    lv_obj_t *card = ui_modal_card(pin_modal, 300, 228, 14);
    lv_obj_t *ptitle = lv_label_create(card);
    lv_label_set_text(ptitle, "Set Device PIN");
    lv_obj_set_style_text_color(ptitle, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(ptitle, &lv_font_montserrat_20, 0);
    lv_obj_set_pos(ptitle, 14, 10);

    lv_obj_t *cap = lv_label_create(card);
    lv_label_set_text(cap, "Unlocks encrypted storage on this device");
    lv_obj_set_style_text_color(cap, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(cap, &lv_font_montserrat_12, 0);
    lv_obj_set_pos(cap, 14, 36);

    pin_ta = ui_textarea_create(card, 272, 42, "PIN (6-12 digits)", "setup_pin_input");
    lv_obj_set_pos(pin_ta, 14, 58);
    lv_obj_set_style_text_font(pin_ta, &lv_font_montserrat_20, 0);
    lv_obj_set_style_pad_ver(pin_ta, 6, 0);
    lv_textarea_set_password_mode(pin_ta, true);
    lv_textarea_set_max_length(pin_ta, LOCK_PIN_MAX_LEN);
    lv_textarea_set_accepted_chars(pin_ta, "0123456789");
    ui_textarea_set_pin_keypad(pin_ta);
    ui_textarea_attach(pin_ta);

    pin_confirm_ta = ui_textarea_create(card, 272, 42, "Confirm PIN",
                                        "setup_pin_confirm");
    lv_obj_set_pos(pin_confirm_ta, 14, 106);
    lv_obj_set_style_text_font(pin_confirm_ta, &lv_font_montserrat_20, 0);
    lv_obj_set_style_pad_ver(pin_confirm_ta, 6, 0);
    lv_textarea_set_password_mode(pin_confirm_ta, true);
    lv_textarea_set_max_length(pin_confirm_ta, LOCK_PIN_MAX_LEN);
    lv_textarea_set_accepted_chars(pin_confirm_ta, "0123456789");
    ui_textarea_set_pin_keypad(pin_confirm_ta);
    ui_textarea_attach(pin_confirm_ta);

    pin_error_lbl = lv_label_create(card);
    lv_label_set_text(pin_error_lbl, "");
    lv_obj_set_style_text_color(pin_error_lbl, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(pin_error_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(pin_error_lbl, 272);
    lv_label_set_long_mode(pin_error_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(pin_error_lbl, 14, 152);
    ui_set_name(pin_error_lbl, "setup_pin_error");
    lv_obj_add_event_cb(pin_ta, pin_changed_cb, LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(pin_ta, pin_changed_cb, LV_EVENT_CLICKED, NULL);
    lv_obj_add_event_cb(pin_ta, pin_changed_cb, LV_EVENT_FOCUSED, NULL);
    lv_obj_add_event_cb(pin_confirm_ta, pin_changed_cb, LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(pin_confirm_ta, pin_changed_cb, LV_EVENT_CLICKED, NULL);
    lv_obj_add_event_cb(pin_confirm_ta, pin_changed_cb, LV_EVENT_FOCUSED, NULL);

    lv_obj_t *cancel = ui_icon_button_create(card, LV_SYMBOL_CLOSE, 64, 42,
                                             0x424242, pin_cancel_cb, NULL,
                                             "setup_pin_cancel_btn");
    lv_obj_set_style_bg_color(cancel, lv_color_hex(0x424242), 0);
    lv_obj_set_pos(cancel, 14, 174);
    lv_obj_t *save = ui_icon_button_create(card, LV_SYMBOL_OK, 64, 42,
                                           UI_COL_GREEN, pin_save_cb, NULL,
                                           "setup_pin_save_btn");
    lv_obj_set_pos(save, 222, 174);
}

void scr_setup_refresh(void)
{
    if (!status_bar) return;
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
        ui_wipe_text_tree(pubkey_lbl);
        lv_label_set_text(pubkey_lbl, "");
        lv_obj_add_flag(pubkey_lbl, LV_OBJ_FLAG_HIDDEN);
        lv_obj_clear_flag(generate_btn, LV_OBJ_FLAG_HIDDEN);
        lv_obj_add_flag(continue_btn, LV_OBJ_FLAG_HIDDEN);
    }
}

void scr_setup_destroy(void)
{
    if (g_app.screens[SCR_SETUP]) {
        ui_wipe_text_tree(g_app.screens[SCR_SETUP]);
        lv_obj_delete(g_app.screens[SCR_SETUP]);
        g_app.screens[SCR_SETUP] = NULL;
    }
    status_bar = NULL;
    info_lbl = NULL;
    pubkey_lbl = NULL;
    generate_btn = NULL;
    continue_btn = NULL;
    pin_modal = NULL;
    pin_ta = NULL;
    pin_confirm_ta = NULL;
    pin_error_lbl = NULL;
}
