/* On-device user-presence confirmation prompt for the FIDO2/U2F security key
 * feature. Top-layer modal shown when a host requests credential creation,
 * assertion, U2F registration/authentication or reset. Approve/Cancel map to
 * the FIDO core; the core enforces the user-action timeout and sends the
 * appropriate CTAP error/status. */
#include "scr_fido_prompt.h"
#include "ui_common.h"
#include "scr_fido.h"
#include "../app.h"
#include "../fido/fido.h"
#include "../hal/hal_time.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *overlay;
static lv_obj_t *action_lbl;
static lv_obj_t *rp_lbl;
static lv_obj_t *account_lbl;
static lv_obj_t *timeout_lbl;
static lv_obj_t *timeout_bar;
static bool s_visible;
static uint32_t s_last_remaining_s = 0xFFFFFFFFu;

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

static void refresh_if_fido_screen(void)
{
    if (g_app.current_screen == SCR_FIDO) scr_fido_refresh();
}

static void approve_cb(lv_event_t *e)
{
    (void)e;
    (void)fido_user_presence_approve();
    refresh_if_fido_screen();
}

static void cancel_cb(lv_event_t *e)
{
    (void)e;
    (void)fido_user_presence_deny();
    refresh_if_fido_screen();
}

void scr_fido_prompt_create(void)
{
    if (overlay) return;
    lv_obj_t *top = lv_layer_top();
    if (!top) return;
    overlay = ui_modal_create(top);
    lv_obj_t *card = ui_modal_card(overlay, 300, 250, 110);
    ui_set_name(card, "fido_card");

    lv_obj_t *title = make_label(card, 14, 10, 272, 24,
                                 &lv_font_montserrat_20, UI_COL_PRIMARY,
                                 "fido_title");
    lv_label_set_text(title, "Security key request");

    action_lbl = make_label(card, 14, 38, 272, 22,
                            &lv_font_montserrat_16, 0xFFFFFF, "fido_action");
    rp_lbl = make_label(card, 14, 60, 272, 36,
                        &lv_font_montserrat_14, 0xFFFFFF, "fido_rp");
    account_lbl = make_label(card, 14, 98, 272, 18,
                             &lv_font_montserrat_12, UI_COL_MUTED,
                             "fido_account");
    lv_obj_t *hint = make_label(card, 14, 120, 272, 30,
                                &lv_font_montserrat_10, UI_COL_AMBER,
                                "fido_hint");
    lv_label_set_text(hint,
        "Tap Approve only if you started this request on your computer.");

    timeout_lbl = make_label(card, 14, 154, 272, 16,
                             &lv_font_montserrat_12, UI_COL_MUTED,
                             "fido_timeout_lbl");
    lv_obj_set_style_text_align(timeout_lbl, LV_TEXT_ALIGN_CENTER, 0);

    timeout_bar = lv_bar_create(card);
    lv_obj_set_pos(timeout_bar, 14, 174);
    lv_obj_set_size(timeout_bar, 272, 8);
    lv_bar_set_range(timeout_bar, 0, 100);
    lv_bar_set_value(timeout_bar, 100, LV_ANIM_OFF);
    lv_obj_set_style_bg_color(timeout_bar, lv_color_hex(UI_COL_INPUT_BG), 0);
    lv_obj_set_style_bg_opa(timeout_bar, LV_OPA_COVER, 0);
    lv_obj_set_style_bg_color(timeout_bar, lv_color_hex(UI_COL_PRIMARY),
                              LV_PART_INDICATOR);
    lv_obj_set_style_bg_opa(timeout_bar, LV_OPA_COVER, LV_PART_INDICATOR);
    lv_obj_set_style_radius(timeout_bar, 4, 0);
    lv_obj_set_style_radius(timeout_bar, 4, LV_PART_INDICATOR);
    ui_set_name(timeout_bar, "fido_timeout_bar");

    lv_obj_t *cancel = ui_button_create(card, "Cancel", 128, 44, 0x424242,
                                        cancel_cb, NULL);
    lv_obj_set_pos(cancel, 14, 194);
    ui_button_set_font(cancel, &lv_font_montserrat_16);
    ui_set_name(cancel, "fido_cancel_btn");

    lv_obj_t *approve = ui_button_create(card, "Approve", 128, 44,
                                         UI_COL_GREEN, approve_cb, NULL);
    lv_obj_set_pos(approve, 158, 194);
    ui_button_set_font(approve, &lv_font_montserrat_16);
    ui_set_name(approve, "fido_approve_btn");

    lv_obj_move_foreground(overlay);
    lv_obj_add_flag(overlay, LV_OBJ_FLAG_HIDDEN);
    s_visible = false;
}

void scr_fido_prompt_show(const char *action, const char *rp,
                          const char *account)
{
    if (!overlay) scr_fido_prompt_create();
    if (!overlay) return;
    lv_label_set_text(action_lbl, action ? action : "Security key request");
    const char *rp_text = rp ? rp : "";
    size_t rp_len = strlen(rp_text);
    const lv_font_t *rp_font = &lv_font_montserrat_14;
    if (rp_len > 80) rp_font = &lv_font_montserrat_10;
    else if (rp_len > 44) rp_font = &lv_font_montserrat_12;
    lv_obj_set_style_text_font(rp_lbl, rp_font, 0);
    lv_label_set_text(rp_lbl, rp_text);
    if (account && account[0]) {
        lv_label_set_text(account_lbl, account);
        lv_obj_clear_flag(account_lbl, LV_OBJ_FLAG_HIDDEN);
    } else {
        lv_label_set_text(account_lbl, "");
        lv_obj_add_flag(account_lbl, LV_OBJ_FLAG_HIDDEN);
    }
    s_last_remaining_s = 0xFFFFFFFFu;
    s_visible = true;
    app_screen_wake();
    app_note_activity();
    ui_modal_open(overlay);
    scr_fido_prompt_tick();
}

void scr_fido_prompt_hide(void)
{
    s_visible = false;
    if (overlay) ui_modal_close(overlay);
}

bool scr_fido_prompt_visible(void)
{
    return s_visible;
}

void scr_fido_prompt_tick(void)
{
    if (!s_visible || !timeout_lbl || !timeout_bar) return;
    uint32_t total = fido_up_timeout_ms();
    if (total == 0) total = FIDO_UP_TIMEOUT_DEFAULT_MS;
    uint32_t elapsed = fido_user_presence_elapsed_ms();
    uint32_t remain_ms = elapsed < total ? total - elapsed : 0;
    uint32_t remain_s = (remain_ms + 999u) / 1000u;
    if (remain_s == s_last_remaining_s) return;
    s_last_remaining_s = remain_s;
    lv_label_set_text_fmt(timeout_lbl, "Expires in %us", (unsigned)remain_s);
    uint32_t pct = (uint32_t)(((uint64_t)remain_ms * 100u) / total);
    lv_bar_set_value(timeout_bar, (int32_t)pct, LV_ANIM_OFF);
    app_note_activity();
}
