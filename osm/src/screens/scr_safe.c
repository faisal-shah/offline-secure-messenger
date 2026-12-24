/* Safe mode screen: minimal UI independent of storage/root/BLE/app state. */
#include "scr_safe.h"
#include "ui_common.h"
#include "../app.h"
#include "../hal/hal_boot_guard.h"
#include "../hal/hal_diag.h"
#include "../hal/hal_ota.h"
#include "../hal/hal_storage.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *s_scr;
static lv_obj_t *s_status_lbl;
static lv_obj_t *s_confirm;
static lv_obj_t *s_confirm_yes;

static void safe_set_status(const char *text)
{
    if (!s_status_lbl) return;
    lv_label_set_text(s_status_lbl, text ? text : "");
}

static void safe_retry_cb(lv_event_t *e)
{
    (void)e;
    hal_boot_guard_clear();
    safe_set_status("Restarting...");
    if (!hal_ota_reboot())
        safe_set_status("Restart requested; restart the device.");
}

static void safe_confirm_show(bool show)
{
    if (!s_confirm) return;
    if (show) {
        lv_obj_clear_flag(s_confirm, LV_OBJ_FLAG_HIDDEN);
        lv_obj_move_foreground(s_confirm);
    } else {
        lv_obj_add_flag(s_confirm, LV_OBJ_FLAG_HIDDEN);
    }
}

static void safe_erase_ask_cb(lv_event_t *e)
{
    (void)e;
    safe_set_status("");
    safe_confirm_show(true);
}

static void safe_erase_cancel_cb(lv_event_t *e)
{
    (void)e;
    safe_confirm_show(false);
    safe_set_status("");
}

static void safe_erase_confirm_cb(lv_event_t *e)
{
    (void)e;
    safe_set_status("Erasing internal data...");
    hal_storage_erase_result_t res = hal_storage_erase_all();
    if (res == HAL_STORAGE_ERASE_UNCHANGED) {
        safe_confirm_show(false);
        safe_set_status("Could not erase device data.");
        return;
    }
    bool complete = (res == HAL_STORAGE_ERASE_OK);
    /* OK erased NVS (including the crash counter); FAILED leaves the pending
     * marker for boot recovery after the immediate restart. */
    safe_set_status(complete
        ? "Device data erased; restarting..."
        : "Erase incomplete; restarting to finish cleanup...");
    if (!hal_ota_reboot()) {
        safe_confirm_show(false);
        safe_set_status(complete
            ? "Device data erased; restart the device."
            : "Erase incomplete; restart the device to finish cleanup.");
    }
}

lv_obj_t *scr_safe_create(void)
{
    hal_boot_guard_state_t guard;
    hal_diag_stats_t diag;
    memset(&guard, 0, sizeof(guard));
    memset(&diag, 0, sizeof(diag));
    hal_boot_guard_get(&guard);
    hal_diag_get(&diag);

    s_scr = lv_obj_create(NULL);
    if (!s_scr) return NULL;
    lv_obj_set_style_bg_color(s_scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_bg_opa(s_scr, LV_OPA_COVER, 0);
    lv_obj_set_style_border_width(s_scr, 0, 0);
    lv_obj_remove_flag(s_scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(s_scr, "screen_safe");

    lv_obj_t *card = lv_obj_create(s_scr);
    lv_obj_set_size(card, 300, 420);
    lv_obj_set_pos(card, 10, 30);
    lv_obj_set_style_bg_color(card, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_bg_opa(card, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(card, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_border_width(card, 2, 0);
    lv_obj_set_style_radius(card, 12, 0);
    lv_obj_set_style_pad_all(card, 0, 0);
    lv_obj_remove_flag(card, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(card, "safe_card");

    lv_obj_t *title = lv_label_create(card);
    lv_label_set_text(title, "Safe mode");
    lv_obj_set_style_text_color(title, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(title, &lv_font_montserrat_20, 0);
    lv_obj_set_pos(title, 14, 14);
    ui_set_name(title, "safe_title");

    char detail[160];
    snprintf(detail, sizeof(detail),
             "Startup failed repeatedly (%u abnormal resets, limit %u).\n"
             "Last reset: %s",
             (unsigned)guard.count, (unsigned)guard.threshold,
             diag.reset_reason[0] ? diag.reset_reason : "Unknown");
    lv_obj_t *detail_lbl = lv_label_create(card);
    lv_label_set_text(detail_lbl, detail);
    lv_obj_set_style_text_color(detail_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(detail_lbl, &lv_font_montserrat_14, 0);
    lv_obj_set_width(detail_lbl, 272);
    lv_obj_set_height(detail_lbl, 72);
    lv_label_set_long_mode(detail_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_pos(detail_lbl, 14, 52);
    ui_set_name(detail_lbl, "safe_detail");

    lv_obj_t *help = lv_label_create(card);
    lv_label_set_text(help,
        "Retry clears the reset streak and restarts the device. If startup "
        "keeps failing, erase internal data to return to Setup. microSD and "
        "eFuse keys are not erased.");
    lv_obj_set_style_text_color(help, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(help, &lv_font_montserrat_12, 0);
    lv_obj_set_width(help, 272);
    lv_obj_set_height(help, 88);
    lv_label_set_long_mode(help, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_line_space(help, 3, 0);
    lv_obj_set_pos(help, 14, 132);
    ui_set_name(help, "safe_help");

    lv_obj_t *retry = ui_button_create(card, "Retry boot", 272, 44,
                                       UI_COL_PRIMARY, safe_retry_cb, NULL);
    lv_obj_set_pos(retry, 14, 238);
    ui_set_name(retry, "safe_retry_btn");

    lv_obj_t *erase = ui_button_create(card, "Erase all data", 272, 44,
                                       UI_COL_RED, safe_erase_ask_cb, NULL);
    lv_obj_set_pos(erase, 14, 292);
    ui_set_name(erase, "safe_erase_btn");

    s_status_lbl = lv_label_create(card);
    lv_label_set_text(s_status_lbl, "");
    lv_obj_set_style_text_color(s_status_lbl, lv_color_hex(UI_COL_AMBER), 0);
    lv_obj_set_style_text_font(s_status_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(s_status_lbl, 272);
    lv_obj_set_height(s_status_lbl, 40);
    lv_label_set_long_mode(s_status_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_pos(s_status_lbl, 14, 350);
    ui_set_name(s_status_lbl, "safe_status");

    /* Erase confirmation overlay (same screen, hidden until requested). */
    s_confirm = lv_obj_create(s_scr);
    lv_obj_set_size(s_confirm, DEVICE_HOR_RES, DEVICE_VER_RES);
    lv_obj_set_pos(s_confirm, 0, 0);
    lv_obj_set_style_bg_color(s_confirm, lv_color_hex(0x000000), 0);
    lv_obj_set_style_bg_opa(s_confirm, LV_OPA_60, 0);
    lv_obj_set_style_border_width(s_confirm, 0, 0);
    lv_obj_set_style_radius(s_confirm, 0, 0);
    lv_obj_set_style_pad_all(s_confirm, 0, 0);
    lv_obj_remove_flag(s_confirm, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(s_confirm, "safe_erase_modal");

    lv_obj_t *ecard = lv_obj_create(s_confirm);
    lv_obj_set_size(ecard, 300, 210);
    lv_obj_set_pos(ecard, 10, 135);
    lv_obj_set_style_bg_color(ecard, lv_color_hex(0x0F1B33), 0);
    lv_obj_set_style_bg_opa(ecard, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(ecard, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_border_width(ecard, 2, 0);
    lv_obj_set_style_radius(ecard, 12, 0);
    lv_obj_set_style_pad_all(ecard, 0, 0);
    lv_obj_remove_flag(ecard, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(ecard, "safe_erase_card");

    lv_obj_t *ewarn = lv_label_create(ecard);
    lv_label_set_text(ewarn,
        "Erase all internal data?\n\n"
        "This removes the device identity, PIN/vault, contacts, messages, "
        "hosts, queued envelopes and settings, then restarts to Setup. "
        "The microSD card and burned eFuse keys are not erased. "
        "This cannot be undone.");
    lv_obj_set_style_text_color(ewarn, lv_color_white(), 0);
    lv_obj_set_style_text_font(ewarn, &lv_font_montserrat_12, 0);
    lv_obj_set_width(ewarn, 272);
    lv_obj_set_height(ewarn, 132);
    lv_label_set_long_mode(ewarn, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_line_space(ewarn, 2, 0);
    lv_obj_set_pos(ewarn, 14, 14);
    ui_set_name(ewarn, "safe_erase_warning");

    lv_obj_t *ecancel = ui_icon_button_create(ecard, LV_SYMBOL_CLOSE, 64, 44,
                                              0x424242, safe_erase_cancel_cb,
                                              NULL, "safe_erase_cancel_btn");
    lv_obj_set_pos(ecancel, 14, 152);
    s_confirm_yes = ui_icon_button_create(ecard, LV_SYMBOL_TRASH, 64, 44,
                                          UI_COL_RED, safe_erase_confirm_cb,
                                          NULL, "safe_erase_confirm_btn");
    lv_obj_set_pos(s_confirm_yes, 214, 152);
    lv_obj_add_flag(s_confirm, LV_OBJ_FLAG_HIDDEN);

    lv_screen_load(s_scr);
    return s_scr;
}
