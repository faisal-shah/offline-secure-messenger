/**
 * Security Key — FIDO2 / U2F management screen opened from the Home launcher.
 * Shows credential capacity/state, the independent FIDO PIN (set/change) and
 * the stored credential list with confirmed individual delete plus a
 * confirmed full security-key reset. Host requests arrive over the BLE FIDO
 * GATT service (0xFFFD) or the USB OTG composite FIDO HID interface; user
 * presence and account selection prompts appear in scr_fido_prompt.
 */
#include "scr_fido.h"
#include "scr_home.h"
#include "scr_hosts.h"
#include "ui_common.h"
#include "../app.h"
#include "../crypto.h"
#include "../fido/fido.h"
#include "../security/secure_storage.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *status_bar;
static lv_obj_t *body;
static screen_id_t back_screen = SCR_HOME;

static lv_obj_t *delete_modal;
static lv_obj_t *delete_text_lbl;
static lv_obj_t *delete_error_lbl;
static lv_obj_t *reset_modal;
static lv_obj_t *reset_error_lbl;
static lv_obj_t *pin_modal;
static lv_obj_t *pin_modal_title;
static lv_obj_t *pin_current_input;
static lv_obj_t *pin_new_input;
static lv_obj_t *pin_confirm_input;
static lv_obj_t *pin_error_lbl;
static bool s_pin_change_mode;
static uint8_t s_delete_cred_id[FIDO_CRED_ID_LEN];
static bool s_delete_valid;
static uint8_t s_row_cred_ids[FIDO_MAX_CREDENTIALS][FIDO_CRED_ID_LEN];

static void ta_clear(lv_obj_t *ta)
{
    if (!ta) return;
    char *t = (char *)lv_textarea_get_text(ta);
    if (t) {
        for (size_t i = 0; t[i]; i++) t[i] = '*';
    }
    lv_textarea_set_text(ta, "");
}

static void back_cb(lv_event_t *e)
{
    (void)e;
    ui_keyboard_hide();
    screen_id_t target = back_screen;
    app_navigate_to(target);
    if (target == SCR_HOME) scr_home_refresh();
    else if (target == SCR_HOSTS) scr_hosts_refresh();
}

static lv_obj_t *make_label(lv_obj_t *parent, int x, int y, int w, int h,
                            const lv_font_t *font, uint32_t color,
                            const char *name)
{
    lv_obj_t *l = lv_label_create(parent);
    lv_label_set_text(l, "");
    lv_obj_set_pos(l, x, y);
    lv_obj_set_size(l, w, h);
    lv_label_set_long_mode(l, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_color(l, lv_color_hex(color), 0);
    lv_obj_set_style_text_font(l, font, 0);
    if (name) ui_set_name(l, name);
    return l;
}

static lv_obj_t *make_card(lv_obj_t *parent, int w, int h, const char *name)
{
    lv_obj_t *card = lv_obj_create(parent);
    lv_obj_set_size(card, w, h);
    lv_obj_set_style_bg_color(card, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_radius(card, 10, 0);
    lv_obj_set_style_border_width(card, 0, 0);
    lv_obj_set_style_pad_all(card, 0, 0);
    lv_obj_remove_flag(card, LV_OBJ_FLAG_SCROLLABLE);
    if (name) ui_set_name(card, name);
    return card;
}

static void format_user_label(const fido_credential_t *c, char *out,
                              size_t cap)
{
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (c->user_name[0] && c->user_display[0] &&
        strcmp(c->user_name, c->user_display) != 0) {
        snprintf(out, cap, "%s - %s", c->user_name, c->user_display);
    } else if (c->user_name[0]) {
        snprintf(out, cap, "%s", c->user_name);
    } else if (c->user_display[0]) {
        snprintf(out, cap, "%s", c->user_display);
    } else if (c->user_id_len > 0) {
        snprintf(out, cap, "User %02x%02x%02x%02x",
                 c->user_id[0],
                 c->user_id_len > 1 ? c->user_id[1] : 0,
                 c->user_id_len > 2 ? c->user_id[2] : 0,
                 c->user_id_len > 3 ? c->user_id[3] : 0);
    } else {
        snprintf(out, cap, "Passkey");
    }
}

/* ---- credential delete modal ---- */

static void clear_delete_target(void)
{
    s_delete_valid = false;
    crypto_wipe(s_delete_cred_id, sizeof(s_delete_cred_id));
}

static void delete_cancel_cb(lv_event_t *e)
{
    (void)e;
    clear_delete_target();
    if (delete_error_lbl) lv_label_set_text(delete_error_lbl, "");
    ui_modal_close(delete_modal);
}

static void delete_confirm_cb(lv_event_t *e)
{
    (void)e;
    fido_credential_t *c = s_delete_valid
        ? fido_store_find_by_id(s_delete_cred_id, sizeof(s_delete_cred_id))
        : NULL;
    int idx = c ? fido_store_index_of(c) : -1;
    if (idx >= 0 && fido_delete_credential((uint32_t)idx)) {
        clear_delete_target();
        if (delete_error_lbl) lv_label_set_text(delete_error_lbl, "");
        ui_modal_close(delete_modal);
        scr_fido_refresh();
        return;
    }
    if (idx < 0) {
        clear_delete_target();
        if (delete_error_lbl)
            lv_label_set_text(delete_error_lbl, "Credential no longer exists");
        return;
    }
    if (delete_error_lbl)
        lv_label_set_text(delete_error_lbl,
                          "Could not delete credential - try again");
}

static void credential_delete_cb(lv_event_t *e)
{
    int32_t idx = (int32_t)(intptr_t)lv_event_get_user_data(e);
    if (idx < 0 || idx >= FIDO_MAX_CREDENTIALS) return;
    uint8_t bound_id[FIDO_CRED_ID_LEN];
    memcpy(bound_id, s_row_cred_ids[idx], sizeof(bound_id));
    fido_credential_t *c =
        fido_store_find_by_id(bound_id, sizeof(bound_id));
    if (!c || !c->used) {
        crypto_wipe(bound_id, sizeof(bound_id));
        scr_fido_refresh();
        return;
    }
    memcpy(s_delete_cred_id, bound_id, sizeof(s_delete_cred_id));
    crypto_wipe(bound_id, sizeof(bound_id));
    s_delete_valid = true;
    char user[160];
    format_user_label(c, user, sizeof(user));
    if (delete_text_lbl) {
        char msg[360];
        snprintf(msg, sizeof(msg), "%s\n%s",
                 c->rp_id,
                 c->resident ? user : (c->rp_name[0] ? c->rp_name : user));
        lv_label_set_text(delete_text_lbl, msg);
    }
    if (delete_error_lbl) lv_label_set_text(delete_error_lbl, "");
    ui_modal_open(delete_modal);
}

/* ---- reset modal ---- */

static void reset_cancel_cb(lv_event_t *e)
{
    (void)e;
    if (reset_error_lbl) lv_label_set_text(reset_error_lbl, "");
    ui_modal_close(reset_modal);
}

static void reset_confirm_cb(lv_event_t *e)
{
    (void)e;
    if (fido_reset_local()) {
        if (reset_error_lbl) lv_label_set_text(reset_error_lbl, "");
        ui_modal_close(reset_modal);
        scr_fido_refresh();
        return;
    }
    if (reset_error_lbl)
        lv_label_set_text(reset_error_lbl, "Could not reset security key");
    scr_fido_refresh();
}

/* ---- FIDO PIN modal ---- */

static void pin_input_changed_cb(lv_event_t *e)
{
    (void)e;
    if (pin_error_lbl) lv_label_set_text(pin_error_lbl, "");
}

static void pin_cancel_cb(lv_event_t *e)
{
    (void)e;
    ta_clear(pin_current_input);
    ta_clear(pin_new_input);
    ta_clear(pin_confirm_input);
    if (pin_error_lbl) lv_label_set_text(pin_error_lbl, "");
    ui_keyboard_hide();
    ui_modal_close(pin_modal);
    scr_fido_refresh();
}

static const char *pin_result_message(fido_pin_result_t res, bool change)
{
    switch (res) {
    case FIDO_PIN_RESULT_LOCKED: return "Unlock device first";
    case FIDO_PIN_RESULT_NOT_SET: return "No FIDO PIN is set";
    case FIDO_PIN_RESULT_ALREADY_SET: return "FIDO PIN already set; use Change PIN";
    case FIDO_PIN_RESULT_POLICY:
        return "PIN must be 4-63 UTF-8 bytes (at least 4 characters)";
    case FIDO_PIN_RESULT_BLOCKED:
        return "FIDO PIN blocked (0 retries). Reset security key.";
    case FIDO_PIN_RESULT_AUTH_BLOCKED:
        return "Too many attempts. Restart device to clear.";
    case FIDO_PIN_RESULT_STORAGE: return "Could not save FIDO PIN";
    case FIDO_PIN_RESULT_WRONG:
        if (change) {
            fido_state_t st;
            fido_get_state(&st);
            if (st.pin_blocked)
                return "FIDO PIN blocked (0 retries). Reset security key.";
            if (st.pin_power_cycle)
                return "Too many attempts. Restart device to clear.";
            static char msg[72];
            snprintf(msg, sizeof(msg),
                     "Incorrect current FIDO PIN (%u retries left)",
                     (unsigned)st.pin_retries);
            return msg;
        }
        return "Incorrect FIDO PIN";
    default:
        return "Could not update FIDO PIN";
    }
}

static void pin_save_cb(lv_event_t *e)
{
    (void)e;
    char cur[128], newp[128], confirm[128];
    snprintf(cur, sizeof(cur), "%s",
             pin_current_input ? lv_textarea_get_text(pin_current_input) : "");
    snprintf(newp, sizeof(newp), "%s",
             pin_new_input ? lv_textarea_get_text(pin_new_input) : "");
    snprintf(confirm, sizeof(confirm), "%s",
             pin_confirm_input ? lv_textarea_get_text(pin_confirm_input) : "");
    if (strcmp(newp, confirm) != 0) {
        lv_label_set_text(pin_error_lbl, "New PIN entries do not match");
        crypto_wipe(cur, sizeof(cur));
        crypto_wipe(newp, sizeof(newp));
        crypto_wipe(confirm, sizeof(confirm));
        return;
    }
    fido_pin_result_t res;
    if (s_pin_change_mode)
        res = fido_change_pin_local(cur, newp);
    else
        res = fido_set_pin_local(newp);
    crypto_wipe(cur, sizeof(cur));
    crypto_wipe(newp, sizeof(newp));
    crypto_wipe(confirm, sizeof(confirm));
    if (res != FIDO_PIN_RESULT_OK) {
        if (pin_error_lbl)
            lv_label_set_text(pin_error_lbl,
                              pin_result_message(res, s_pin_change_mode));
        scr_fido_refresh();
        return;
    }
    ta_clear(pin_current_input);
    ta_clear(pin_new_input);
    ta_clear(pin_confirm_input);
    if (pin_error_lbl) lv_label_set_text(pin_error_lbl, "");
    ui_keyboard_hide();
    ui_modal_close(pin_modal);
    scr_fido_refresh();
}

static void layout_pin_modal(void)
{
    if (!pin_modal) return;
    if (s_pin_change_mode) {
        lv_obj_clear_flag(pin_current_input, LV_OBJ_FLAG_HIDDEN);
        lv_obj_set_pos(pin_current_input, 14, 38);
        lv_obj_set_pos(pin_new_input, 14, 80);
        lv_obj_set_pos(pin_confirm_input, 14, 122);
        lv_label_set_text(pin_modal_title, "Change FIDO PIN");
    } else {
        lv_obj_add_flag(pin_current_input, LV_OBJ_FLAG_HIDDEN);
        lv_obj_set_pos(pin_new_input, 14, 40);
        lv_obj_set_pos(pin_confirm_input, 14, 86);
        lv_label_set_text(pin_modal_title, "Set FIDO PIN");
    }
}

static void pin_open_cb(lv_event_t *e)
{
    (void)e;
    fido_state_t st;
    fido_get_state(&st);
    if (g_app.locked || !st.loaded) return;
    s_pin_change_mode = st.pin_set;
    ta_clear(pin_current_input);
    ta_clear(pin_new_input);
    ta_clear(pin_confirm_input);
    if (pin_error_lbl) lv_label_set_text(pin_error_lbl, "");
    layout_pin_modal();
    ui_modal_open(pin_modal);
}

static void reset_open_cb(lv_event_t *e)
{
    (void)e;
    if (reset_error_lbl) lv_label_set_text(reset_error_lbl, "");
    ui_modal_open(reset_modal);
}

/* ---- screen construction/refresh ---- */

static void build_modals(lv_obj_t *scr)
{
    delete_modal = ui_modal_create(scr);
    lv_obj_t *dcard = ui_modal_card(delete_modal, 300, 196, 128);
    ui_set_name(dcard, "fido_delete_prompt");
    lv_obj_t *dtitle = make_label(dcard, 14, 10, 272, 24,
                                  &lv_font_montserrat_16, UI_COL_RED,
                                  "fido_delete_title");
    lv_label_set_text(dtitle, "Delete credential?");
    delete_text_lbl = make_label(dcard, 14, 38, 272, 72,
                                 &lv_font_montserrat_12, 0xFFFFFF,
                                 "fido_delete_text");
    delete_error_lbl = make_label(dcard, 14, 112, 272, 16,
                                  &lv_font_montserrat_10, UI_COL_RED,
                                  "fido_delete_error");
    lv_obj_t *dcancel = ui_icon_button_create(dcard, LV_SYMBOL_CLOSE, 64, 44,
                                              0x424242, delete_cancel_cb,
                                              NULL, "fido_delete_cancel_btn");
    lv_obj_set_pos(dcancel, 14, 142);
    lv_obj_t *dconfirm = ui_icon_button_create(dcard, LV_SYMBOL_TRASH, 64, 44,
                                               UI_COL_RED, delete_confirm_cb,
                                               NULL, "fido_delete_confirm_btn");
    lv_obj_set_pos(dconfirm, 222, 142);

    reset_modal = ui_modal_create(scr);
    lv_obj_t *rcard = ui_modal_card(reset_modal, 300, 208, 124);
    ui_set_name(rcard, "fido_reset_prompt");
    lv_obj_t *rtitle = make_label(rcard, 14, 10, 272, 24,
                                  &lv_font_montserrat_16, UI_COL_RED,
                                  "fido_reset_title");
    lv_label_set_text(rtitle, "Reset security key?");
    lv_obj_t *rwarn = make_label(rcard, 14, 38, 272, 76,
                                 &lv_font_montserrat_12, 0xFFFFFF,
                                 "fido_reset_warning");
    lv_label_set_text(rwarn,
        "Erases all stored FIDO credentials and the FIDO PIN (including a "
        "blocked PIN). Device data, contacts, Password Manager and "
        "Authenticator are untouched. This cannot be undone.");
    reset_error_lbl = make_label(rcard, 14, 116, 272, 16,
                                 &lv_font_montserrat_10, UI_COL_RED,
                                 "fido_reset_error");
    lv_obj_t *rcancel = ui_icon_button_create(rcard, LV_SYMBOL_CLOSE, 64, 44,
                                              0x424242, reset_cancel_cb,
                                              NULL, "fido_reset_cancel_btn");
    lv_obj_set_pos(rcancel, 14, 150);
    lv_obj_t *rconfirm = ui_icon_button_create(rcard, LV_SYMBOL_TRASH, 64, 44,
                                               UI_COL_RED, reset_confirm_cb,
                                               NULL, "fido_reset_confirm_btn");
    lv_obj_set_pos(rconfirm, 222, 150);

    pin_modal = ui_modal_create(scr);
    lv_obj_t *pcard = ui_modal_card(pin_modal, 300, 246, 10);
    ui_set_name(pcard, "fido_pin_prompt");
    pin_modal_title = make_label(pcard, 14, 8, 272, 22,
                                 &lv_font_montserrat_16, UI_COL_PRIMARY,
                                 "fido_pin_modal_title");
    lv_label_set_text(pin_modal_title, "Set FIDO PIN");

    pin_current_input = ui_textarea_create(pcard, 272, 34,
                                           "Current FIDO PIN",
                                           "fido_pin_current_input");
    ui_textarea_attach(pin_current_input);
    lv_textarea_set_password_mode(pin_current_input, true);
    lv_textarea_set_max_length(pin_current_input, 127);
    lv_obj_add_event_cb(pin_current_input, pin_input_changed_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(pin_current_input, pin_input_changed_cb,
                        LV_EVENT_CLICKED, NULL);

    pin_new_input = ui_textarea_create(pcard, 272, 34,
                                       "New FIDO PIN (4-63 bytes)",
                                       "fido_pin_new_input");
    ui_textarea_attach(pin_new_input);
    lv_textarea_set_password_mode(pin_new_input, true);
    lv_textarea_set_max_length(pin_new_input, 127);
    lv_obj_add_event_cb(pin_new_input, pin_input_changed_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(pin_new_input, pin_input_changed_cb,
                        LV_EVENT_CLICKED, NULL);

    pin_confirm_input = ui_textarea_create(pcard, 272, 34,
                                           "Confirm new FIDO PIN",
                                           "fido_pin_confirm_input");
    ui_textarea_attach(pin_confirm_input);
    lv_textarea_set_password_mode(pin_confirm_input, true);
    lv_textarea_set_max_length(pin_confirm_input, 127);
    lv_obj_add_event_cb(pin_confirm_input, pin_input_changed_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(pin_confirm_input, pin_input_changed_cb,
                        LV_EVENT_CLICKED, NULL);

    pin_error_lbl = make_label(pcard, 14, 158, 272, 32,
                               &lv_font_montserrat_10, UI_COL_RED,
                               "fido_pin_error");
    lv_obj_t *pcancel = ui_icon_button_create(pcard, LV_SYMBOL_CLOSE, 64, 44,
                                              0x424242, pin_cancel_cb,
                                              NULL, "fido_pin_cancel_btn");
    lv_obj_set_pos(pcancel, 14, 194);
    lv_obj_t *psave = ui_icon_button_create(pcard, LV_SYMBOL_OK, 64, 44,
                                            UI_COL_GREEN, pin_save_cb,
                                            NULL, "fido_pin_save_btn");
    lv_obj_set_pos(psave, 222, 194);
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

    body = lv_obj_create(scr);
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

    build_modals(scr);
}

static void rebuild_body(const fido_state_t *st)
{
    if (!body) return;
    ui_wipe_text_tree(body);
    lv_obj_clean(body);

    /* Status/capacity card */
    lv_obj_t *card = make_card(body, 300, 146, "fido_card");
    lv_obj_t *title = make_label(card, 12, 10, 276, 20,
                                 &lv_font_montserrat_14, UI_COL_PRIMARY,
                                 "fido_card_title");
    lv_label_set_text(title, "FIDO2 / U2F security key");

    lv_obj_t *status_lbl = make_label(card, 12, 34, 276, 20,
                                      &lv_font_montserrat_14, 0xFFFFFF,
                                      "fido_status");
    if (st->storage_error) {
        lv_label_set_text(status_lbl, "Status: credential store error");
        lv_obj_set_style_text_color(status_lbl, lv_color_hex(UI_COL_RED), 0);
    } else if (g_app.locked || !st->loaded) {
        lv_label_set_text(status_lbl, "Status: locked (unlock device to use)");
        lv_obj_set_style_text_color(status_lbl, lv_color_hex(UI_COL_AMBER), 0);
    } else {
        lv_label_set_text(status_lbl, "Status: ready (vault unlocked)");
        lv_obj_set_style_text_color(status_lbl,
                                    lv_color_hex(UI_COL_GREEN_TXT), 0);
    }

    uint32_t free_slots = st->cred_count < FIDO_MAX_CREDENTIALS
        ? FIDO_MAX_CREDENTIALS - st->cred_count : 0;
    lv_obj_t *counts_lbl = make_label(card, 12, 58, 276, 52,
                                      &lv_font_montserrat_12, UI_COL_MUTED,
                                      "fido_counts");
    lv_label_set_text_fmt(counts_lbl,
                          "Stored credentials: %u / %u (%u free)\n"
                          "Discoverable: %u",
                          (unsigned)st->cred_count,
                          (unsigned)FIDO_MAX_CREDENTIALS,
                          (unsigned)free_slots,
                          (unsigned)st->resident_count);

    lv_obj_t *transport = make_label(card, 12, 114, 276, 26,
                                     &lv_font_montserrat_10, UI_COL_AMBER,
                                     "fido_transport");
    lv_label_set_text(transport,
        "Host transports: BLE GATT and USB HID (when connected).");

    /* FIDO PIN card */
    lv_obj_t *pincard = make_card(body, 300, 128, "fido_pin_card");
    lv_obj_t *pin_title = make_label(pincard, 12, 10, 276, 20,
                                     &lv_font_montserrat_14, UI_COL_PRIMARY,
                                     "fido_pin_title");
    lv_label_set_text(pin_title, "FIDO PIN (separate from device PIN)");

    lv_obj_t *pin_status = make_label(pincard, 12, 32, 276, 42,
                                      &lv_font_montserrat_12, UI_COL_MUTED,
                                      "fido_pin_status");
    if (g_app.locked || !st->loaded) {
        lv_label_set_text(pin_status,
                          "Locked. Unlock the device to manage the FIDO PIN.");
    } else if (st->pin_storage_error) {
        lv_label_set_text(pin_status,
                          "FIDO PIN storage error. Lock/unlock or restart to "
                          "retry; Reset key can also recover.");
        lv_obj_set_style_text_color(pin_status, lv_color_hex(UI_COL_RED), 0);
    } else if (st->pin_blocked) {
        lv_label_set_text(pin_status,
                          "Blocked (0 retries left). Reset security key to "
                          "recover.");
        lv_obj_set_style_text_color(pin_status, lv_color_hex(UI_COL_RED), 0);
    } else if (st->pin_power_cycle) {
        lv_label_set_text(pin_status,
                          "Temporarily blocked after 3 wrong attempts. "
                          "Restart device to clear.");
        lv_obj_set_style_text_color(pin_status, lv_color_hex(UI_COL_AMBER), 0);
    } else if (!st->pin_set) {
        lv_label_set_text(pin_status,
                          "Not set. Set one here or from the host "
                          "(CTAP2 clientPIN).");
    } else {
        lv_label_set_text_fmt(pin_status,
                              "Set. %u PIN retries remaining. Independent "
                              "from the device vault PIN.",
                              (unsigned)st->pin_retries);
        lv_obj_set_style_text_color(pin_status,
                                    lv_color_hex(UI_COL_GREEN_TXT), 0);
    }

    lv_obj_t *pin_btn = ui_button_create(pincard,
                                         st->pin_set ? "Change PIN" : "Set PIN",
                                         132, 40, UI_COL_GREEN,
                                         pin_open_cb, NULL);
    lv_obj_set_pos(pin_btn, 12, 80);
    ui_button_set_font(pin_btn, &lv_font_montserrat_14);
    ui_set_name(pin_btn, "fido_pin_btn");

    lv_obj_t *reset_btn = ui_button_create(pincard, "Reset key", 132, 40,
                                           0x8B1A1A, reset_open_cb, NULL);
    lv_obj_set_pos(reset_btn, 156, 80);
    ui_button_set_font(reset_btn, &lv_font_montserrat_14);
    ui_set_name(reset_btn, "fido_reset_btn");

    /* Credential list */
    lv_obj_t *list_title = make_label(body, 2, 0, 296, 20,
                                      &lv_font_montserrat_12, UI_COL_MUTED,
                                      "fido_cred_list_title");
    lv_label_set_text_fmt(list_title, "Stored credentials (%u)",
                          (unsigned)st->cred_count);

    if (st->cred_count == 0) {
        lv_obj_t *empty = make_label(body, 2, 0, 296, 44,
                                     &lv_font_montserrat_12, UI_COL_MUTED,
                                     "fido_empty");
        lv_label_set_text(empty, "No stored credentials.");
        return;
    }

    for (uint32_t i = 0; i < FIDO_MAX_CREDENTIALS; i++) {
        fido_credential_t *c = fido_store_get(i);
        if (!c || !c->used) continue;
        lv_obj_t *row = make_card(body, 300, 72, NULL);
        ui_set_name_fmt(row, "fido_cred_row:%u", (unsigned)i);

        lv_obj_t *rp = lv_label_create(row);
        lv_label_set_text(rp, c->rp_id);
        lv_obj_set_pos(rp, 10, 6);
        lv_obj_set_size(rp, 196, 20);
        lv_label_set_long_mode(rp, LV_LABEL_LONG_DOT);
        lv_obj_set_style_text_color(rp, lv_color_white(), 0);
        lv_obj_set_style_text_font(rp, &lv_font_montserrat_14, 0);
        ui_set_name_fmt(rp, "fido_cred_rp:%u", (unsigned)i);

        lv_obj_t *badge = lv_label_create(row);
        lv_label_set_text(badge, c->resident ? "Resident" : "Non-resident");
        lv_obj_set_pos(badge, 200, 8);
        lv_obj_set_size(badge, 90, 16);
        lv_obj_set_style_text_align(badge, LV_TEXT_ALIGN_RIGHT, 0);
        lv_obj_set_style_text_color(badge,
            lv_color_hex(c->resident ? UI_COL_GREEN_TXT : UI_COL_AMBER), 0);
        lv_obj_set_style_text_font(badge, &lv_font_montserrat_10, 0);
        ui_set_name_fmt(badge, "fido_cred_badge:%u", (unsigned)i);

        char user[160];
        format_user_label(c, user, sizeof(user));
        lv_obj_t *ulbl = lv_label_create(row);
        lv_label_set_text(ulbl, user);
        lv_obj_set_pos(ulbl, 10, 27);
        lv_obj_set_size(ulbl, 230, 18);
        lv_label_set_long_mode(ulbl, LV_LABEL_LONG_DOT);
        lv_obj_set_style_text_color(ulbl, lv_color_white(), 0);
        lv_obj_set_style_text_font(ulbl, &lv_font_montserrat_12, 0);
        ui_set_name_fmt(ulbl, "fido_cred_user:%u", (unsigned)i);

        lv_obj_t *rpname = lv_label_create(row);
        lv_label_set_text(rpname, c->rp_name);
        lv_obj_set_pos(rpname, 10, 48);
        lv_obj_set_size(rpname, 196, 14);
        lv_label_set_long_mode(rpname, LV_LABEL_LONG_DOT);
        lv_obj_set_style_text_color(rpname, lv_color_hex(UI_COL_MUTED), 0);
        lv_obj_set_style_text_font(rpname, &lv_font_montserrat_10, 0);
        ui_set_name_fmt(rpname, "fido_cred_rpname:%u", (unsigned)i);

        memcpy(s_row_cred_ids[i], c->cred_id, FIDO_CRED_ID_LEN);
        lv_obj_t *del = ui_icon_button_create(row, LV_SYMBOL_TRASH, 44, 44,
                                              UI_COL_RED,
                                              credential_delete_cb,
                                              (void *)(intptr_t)i, NULL);
        lv_obj_set_pos(del, 248, 14);
        ui_set_name_fmt(del, "fido_cred_delete:%u", (unsigned)i);
    }
}

void scr_fido_refresh(void)
{
    if (!status_bar || !body) return;
    ui_status_bar_refresh(status_bar);
    fido_state_t st;
    fido_get_state(&st);
    if (s_delete_valid &&
        !fido_store_find_by_id(s_delete_cred_id, sizeof(s_delete_cred_id))) {
        clear_delete_target();
        if (delete_error_lbl) lv_label_set_text(delete_error_lbl, "");
        ui_modal_close(delete_modal);
    }
    crypto_wipe(s_row_cred_ids, sizeof(s_row_cred_ids));

    if (g_app.locked || !st.loaded || !secure_storage_vault_ready()) {
        ta_clear(pin_current_input);
        ta_clear(pin_new_input);
        ta_clear(pin_confirm_input);
        if (pin_error_lbl) lv_label_set_text(pin_error_lbl, "");
        if (delete_error_lbl) lv_label_set_text(delete_error_lbl, "");
        if (reset_error_lbl) lv_label_set_text(reset_error_lbl, "");
        if (delete_text_lbl) lv_label_set_text(delete_text_lbl, "");
        ui_keyboard_hide();
        ui_modal_close(pin_modal);
        ui_modal_close(delete_modal);
        ui_modal_close(reset_modal);
        clear_delete_target();
    }
    rebuild_body(&st);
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
    body = NULL;
    crypto_wipe(s_row_cred_ids, sizeof(s_row_cred_ids));
    clear_delete_target();
    delete_modal = NULL;
    delete_text_lbl = NULL;
    delete_error_lbl = NULL;
    reset_modal = NULL;
    reset_error_lbl = NULL;
    pin_modal = NULL;
    pin_modal_title = NULL;
    pin_current_input = NULL;
    pin_new_input = NULL;
    pin_confirm_input = NULL;
    pin_error_lbl = NULL;
    s_pin_change_mode = false;
    clear_delete_target();
}
