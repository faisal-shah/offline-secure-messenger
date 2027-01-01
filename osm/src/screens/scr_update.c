/* Firmware-update modal: confirmation prompt, staged transfer/install
 * progress, failure details and installed/restarting state. Lives on
 * lv_layer_top() so it appears over every screen and blocks stray touches. */
#include "scr_update.h"
#include "ui_common.h"
#include "../app.h"
#include "../fw_update.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *overlay;
static lv_obj_t *card;
static lv_obj_t *title_lbl;
static lv_obj_t *host_lbl;
static lv_obj_t *version_lbl;
static lv_obj_t *meta_lbl;
static lv_obj_t *stage_lbl;
static lv_obj_t *percent_lbl;
static lv_obj_t *progress_bar;
static lv_obj_t *detail_lbl;
static lv_obj_t *warning_lbl;
static lv_obj_t *cancel_btn;
static lv_obj_t *install_btn;
static lv_obj_t *close_btn;
static uint32_t s_press_seq;
static uint8_t s_press_role;
enum { UPDATE_PRESS_NONE = 0, UPDATE_PRESS_CANCEL, UPDATE_PRESS_INSTALL,
       UPDATE_PRESS_CLOSE };

static void set_hidden(lv_obj_t *o, bool hidden)
{
    if (!o) return;
    if (hidden) lv_obj_add_flag(o, LV_OBJ_FLAG_HIDDEN);
    else lv_obj_clear_flag(o, LV_OBJ_FLAG_HIDDEN);
}

static void update_press_cb(lv_event_t *e)
{
    s_press_role = (uint8_t)(uintptr_t)lv_event_get_user_data(e);
    if (s_press_role == UPDATE_PRESS_CLOSE)
        s_press_seq = fw_update_result_seq();
    else
        s_press_seq = fw_update_prompt_seq();
}

static void update_cancel_cb(lv_event_t *e)
{
    (void)e;
    if (s_press_role != UPDATE_PRESS_CANCEL || s_press_seq == 0) return;
    uint32_t seq = s_press_seq;
    s_press_role = UPDATE_PRESS_NONE;
    (void)fw_update_user_deny_seq(seq);
}

static void update_install_cb(lv_event_t *e)
{
    (void)e;
    if (s_press_role != UPDATE_PRESS_INSTALL || s_press_seq == 0) return;
    uint32_t seq = s_press_seq;
    s_press_role = UPDATE_PRESS_NONE;
    (void)fw_update_user_approve_seq(seq);
}

static void update_close_cb(lv_event_t *e)
{
    (void)e;
    if (s_press_role != UPDATE_PRESS_CLOSE || s_press_seq == 0) return;
    uint32_t seq = s_press_seq;
    s_press_role = UPDATE_PRESS_NONE;
    (void)fw_update_user_dismiss_seq(seq);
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

static void hide_all(void)
{
    set_hidden(host_lbl, true);
    set_hidden(version_lbl, true);
    set_hidden(meta_lbl, true);
    set_hidden(stage_lbl, true);
    set_hidden(percent_lbl, true);
    set_hidden(progress_bar, true);
    set_hidden(detail_lbl, true);
    set_hidden(warning_lbl, true);
    set_hidden(cancel_btn, true);
    set_hidden(install_btn, true);
    set_hidden(close_btn, true);
}

static void show_overlay(void)
{
    if (!overlay) return;
    app_note_activity();
    ui_keyboard_hide();
    lv_obj_clear_flag(overlay, LV_OBJ_FLAG_HIDDEN);
    lv_obj_move_foreground(overlay);
}

void scr_update_create(void)
{
    if (overlay) return;
    lv_obj_t *top = lv_layer_top();
    if (!top) return;
    overlay = ui_modal_create(top);

    card = ui_modal_card(overlay, 300, 280, 100);
    ui_set_name(card, "update_card");

    title_lbl = make_label(card, 14, 12, 272, 26, &lv_font_montserrat_20,
                           UI_COL_PRIMARY, "update_title");
    lv_label_set_text(title_lbl, "Firmware Update");

    host_lbl = make_label(card, 14, 42, 272, 20, &lv_font_montserrat_14,
                          0xFFFFFF, "update_host");
    version_lbl = make_label(card, 14, 66, 272, 24, &lv_font_montserrat_16,
                             0xFFFFFF, "update_version");
    meta_lbl = make_label(card, 14, 94, 272, 18, &lv_font_montserrat_12,
                          UI_COL_MUTED, "update_meta");
    warning_lbl = make_label(card, 14, 122, 272, 82, &lv_font_montserrat_12,
                             UI_COL_AMBER, "update_warning");
    lv_label_set_text(warning_lbl,
        "Installs to the inactive firmware slot and is verified before activation.\n"
        "Keep the device powered on. Only install updates you trust.\n"
        "The device verifies the signed update before installing.");

    stage_lbl = make_label(card, 14, 46, 272, 24, &lv_font_montserrat_16,
                           0xFFFFFF, "update_stage");
    lv_obj_set_style_text_align(stage_lbl, LV_TEXT_ALIGN_CENTER, 0);
    percent_lbl = make_label(card, 14, 74, 272, 34, &lv_font_montserrat_24,
                             UI_COL_PRIMARY, "update_percent");
    lv_obj_set_style_text_align(percent_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_text(percent_lbl, "0%");

    progress_bar = lv_bar_create(card);
    lv_obj_set_pos(progress_bar, 14, 116);
    lv_obj_set_size(progress_bar, 272, 14);
    lv_bar_set_range(progress_bar, 0, 100);
    lv_bar_set_value(progress_bar, 0, LV_ANIM_OFF);
    lv_obj_set_style_bg_color(progress_bar, lv_color_hex(UI_COL_INPUT_BG), 0);
    lv_obj_set_style_bg_opa(progress_bar, LV_OPA_COVER, 0);
    lv_obj_set_style_bg_color(progress_bar, lv_color_hex(UI_COL_PRIMARY),
                              LV_PART_INDICATOR);
    lv_obj_set_style_bg_opa(progress_bar, LV_OPA_COVER, LV_PART_INDICATOR);
    lv_obj_set_style_radius(progress_bar, 7, 0);
    lv_obj_set_style_radius(progress_bar, 7, LV_PART_INDICATOR);
    ui_set_name(progress_bar, "update_progress");

    detail_lbl = make_label(card, 14, 138, 272, 76, &lv_font_montserrat_12,
                            UI_COL_MUTED, "update_detail");

    cancel_btn = ui_button_create(card, "Cancel", 128, 44, 0x424242,
                                  update_cancel_cb, NULL);
    lv_obj_set_pos(cancel_btn, 14, 222);
    lv_obj_add_event_cb(cancel_btn, update_press_cb, LV_EVENT_PRESSED,
                        (void *)(uintptr_t)UPDATE_PRESS_CANCEL);
    ui_button_set_font(cancel_btn, &lv_font_montserrat_16);
    ui_set_name(cancel_btn, "update_cancel_btn");

    install_btn = ui_button_create(card, "Install", 128, 44, UI_COL_GREEN,
                                   update_install_cb, NULL);
    lv_obj_set_pos(install_btn, 158, 222);
    lv_obj_add_event_cb(install_btn, update_press_cb, LV_EVENT_PRESSED,
                        (void *)(uintptr_t)UPDATE_PRESS_INSTALL);
    ui_button_set_font(install_btn, &lv_font_montserrat_16);
    ui_set_name(install_btn, "update_install_btn");

    close_btn = ui_button_create(card, "Close", 272, 44, UI_COL_CARD,
                                 update_close_cb, NULL);
    lv_obj_set_pos(close_btn, 14, 222);
    lv_obj_add_event_cb(close_btn, update_press_cb, LV_EVENT_PRESSED,
                        (void *)(uintptr_t)UPDATE_PRESS_CLOSE);
    ui_button_set_font(close_btn, &lv_font_montserrat_16);
    ui_set_name(close_btn, "update_close_btn");

    lv_obj_move_foreground(overlay);
    lv_obj_add_flag(overlay, LV_OBJ_FLAG_HIDDEN);
}

void scr_update_show_prompt(const char *host, const char *version,
                            const char *build, const char *size_text,
                            const char *board)
{
    if (!overlay) scr_update_create();
    if (!overlay) return;
    hide_all();
    lv_label_set_text(title_lbl, "Firmware Update");
    lv_obj_set_style_text_color(title_lbl, lv_color_hex(UI_COL_PRIMARY), 0);
    char buf[160];
    snprintf(buf, sizeof(buf), "From %s", (host && host[0]) ? host : "Companion App");
    lv_label_set_text(host_lbl, buf);
    snprintf(buf, sizeof(buf), "New: v%s", (version && version[0]) ? version : "?");
    lv_label_set_text(version_lbl, buf);
    snprintf(buf, sizeof(buf), "Build %s  ·  %s  ·  %s",
             (build && build[0]) ? build : "?",
             (size_text && size_text[0]) ? size_text : "?",
             (board && board[0]) ? board : "?");
    lv_label_set_text(meta_lbl, buf);
    lv_label_set_text_fmt(warning_lbl,
        "Installs to the inactive firmware slot and is verified first.\n"
        "Keep the device powered on. Only install updates you trust.\n"
        "The device verifies the signed update before installing.\n"
        "Board: %.24s", (board && board[0]) ? board : "?");
    s_press_seq = 0;
    s_press_role = UPDATE_PRESS_NONE;
    set_hidden(host_lbl, false);
    set_hidden(version_lbl, false);
    set_hidden(meta_lbl, false);
    set_hidden(warning_lbl, false);
    set_hidden(cancel_btn, false);
    set_hidden(install_btn, false);
    show_overlay();
}

void scr_update_show_progress(const char *stage, const char *detail, int pct)
{
    if (!overlay) scr_update_create();
    if (!overlay) return;
    hide_all();
    lv_label_set_text(title_lbl, "Firmware Update");
    lv_obj_set_style_text_color(title_lbl, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_color(detail_lbl, lv_color_hex(UI_COL_MUTED), 0);
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    lv_label_set_text(stage_lbl, stage ? stage : "Updating...");
    lv_label_set_text_fmt(percent_lbl, "%d%%", pct);
    lv_bar_set_value(progress_bar, pct, LV_ANIM_OFF);
    lv_label_set_text(detail_lbl, detail ? detail : "");
    set_hidden(stage_lbl, false);
    set_hidden(percent_lbl, false);
    set_hidden(progress_bar, false);
    set_hidden(detail_lbl, false);
    show_overlay();
}

void scr_update_set_progress(const char *stage, const char *detail, int pct)
{
    if (!overlay || lv_obj_has_flag(overlay, LV_OBJ_FLAG_HIDDEN)) return;
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    app_note_activity();
    if (stage) lv_label_set_text(stage_lbl, stage);
    if (detail) lv_label_set_text(detail_lbl, detail);
    lv_label_set_text_fmt(percent_lbl, "%d%%", pct);
    lv_bar_set_value(progress_bar, pct, LV_ANIM_OFF);
}

void scr_update_show_error(const char *message)
{
    if (!overlay) scr_update_create();
    if (!overlay) return;
    hide_all();
    lv_label_set_text(title_lbl, "Update Failed");
    lv_obj_set_style_text_color(title_lbl, lv_color_hex(UI_COL_RED), 0);
    lv_label_set_text(stage_lbl, "Update Failed");
    lv_label_set_text(detail_lbl, message && message[0] ? message : "Update failed");
    lv_obj_set_style_text_color(detail_lbl, lv_color_hex(0xFFFFFF), 0);
    s_press_seq = 0;
    s_press_role = UPDATE_PRESS_NONE;
    set_hidden(stage_lbl, false);
    set_hidden(detail_lbl, false);
    set_hidden(close_btn, false);
    show_overlay();
}

void scr_update_show_installed(const char *detail)
{
    if (!overlay) scr_update_create();
    if (!overlay) return;
    hide_all();
    lv_label_set_text(title_lbl, "Update Installed");
    lv_obj_set_style_text_color(title_lbl, lv_color_hex(UI_COL_GREEN_TXT), 0);
    lv_label_set_text(stage_lbl, "Update installed");
    lv_label_set_text(percent_lbl, "100%");
    lv_bar_set_value(progress_bar, 100, LV_ANIM_OFF);
    lv_label_set_text(detail_lbl, detail ? detail : "Restarting...");
    lv_obj_set_style_text_color(detail_lbl, lv_color_hex(0xFFFFFF), 0);
    set_hidden(stage_lbl, false);
    set_hidden(percent_lbl, false);
    set_hidden(progress_bar, false);
    set_hidden(detail_lbl, false);
    set_hidden(close_btn, false);
    s_press_seq = 0;
    s_press_role = UPDATE_PRESS_NONE;
    show_overlay();
}

void scr_update_set_installed_detail(const char *detail)
{
    if (!overlay || !detail_lbl) return;
    lv_label_set_text(detail_lbl, detail ? detail : "");
}

void scr_update_hide(void)
{
    if (!overlay) return;
    lv_obj_add_flag(overlay, LV_OBJ_FLAG_HIDDEN);
}

bool scr_update_is_active(void)
{
    return overlay && !lv_obj_has_flag(overlay, LV_OBJ_FLAG_HIDDEN);
}
