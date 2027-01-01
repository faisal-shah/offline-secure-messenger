/* On-device user-presence confirmation prompt and account picker for the
 * FIDO2/U2F security key feature. Top-layer modal shown when a host requests
 * credential creation, assertion, U2F registration/authentication or reset.
 * For a GetAssertion with multiple discoverable credentials (FIDO PIN set),
 * an account picker lists the matching accounts instead of the plain
 * Approve/Cancel prompt. Approve/Cancel map to the FIDO core; the core enforces
 * the user-action timeout and sends the appropriate CTAP error/status. */
#include "scr_fido_prompt.h"
#include "ui_common.h"
#include "scr_fido.h"
#include "../app.h"
#include "../fido/fido.h"
#include "../hal/hal_time.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *overlay;
static lv_obj_t *prompt_card;
static lv_obj_t *picker_card;
static lv_obj_t *action_lbl;
static lv_obj_t *rp_lbl;
static lv_obj_t *account_lbl;
static lv_obj_t *timeout_lbl;
static lv_obj_t *timeout_bar;
static lv_obj_t *picker_rp_lbl;
static lv_obj_t *picker_list;
static lv_obj_t *picker_timeout_lbl;
static lv_obj_t *picker_timeout_bar;
static bool s_visible;
static bool s_picker_visible;
static uint32_t s_last_remaining_s = 0xFFFFFFFFu;
static uint32_t s_picker_last_remaining_s = 0xFFFFFFFFu;
static uint32_t s_press_gen;
static uint8_t s_press_role;
static uint8_t s_press_idx;
enum { PRESS_NONE = 0, PRESS_APPROVE, PRESS_CANCEL, PRESS_PICKER_ROW,
       PRESS_PICKER_CANCEL };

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

static void style_timeout_bar(lv_obj_t *bar)
{
    lv_obj_set_style_bg_color(bar, lv_color_hex(UI_COL_INPUT_BG), 0);
    lv_obj_set_style_bg_opa(bar, LV_OPA_COVER, 0);
    lv_obj_set_style_bg_color(bar, lv_color_hex(UI_COL_PRIMARY),
                              LV_PART_INDICATOR);
    lv_obj_set_style_bg_opa(bar, LV_OPA_COVER, LV_PART_INDICATOR);
    lv_obj_set_style_radius(bar, 4, 0);
    lv_obj_set_style_radius(bar, 4, LV_PART_INDICATOR);
}

static void refresh_if_fido_screen(void)
{
    if (g_app.current_screen == SCR_FIDO) scr_fido_refresh();
}

static bool press_matches(uint8_t role, uint8_t idx)
{
    return s_press_gen != 0 && s_press_role == role &&
           s_press_idx == idx && s_press_gen == fido_prompt_generation();
}

static void remember_press(uint8_t role, uint8_t idx)
{
    s_press_gen = fido_prompt_generation();
    s_press_role = role;
    s_press_idx = idx;
}

static void approve_press_cb(lv_event_t *e)
{
    (void)e;
    remember_press(PRESS_APPROVE, 0);
}

static void cancel_press_cb(lv_event_t *e)
{
    (void)e;
    remember_press(PRESS_CANCEL, 0);
}

static void approve_cb(lv_event_t *e)
{
    (void)e;
    if (!press_matches(PRESS_APPROVE, 0)) return;
    uint32_t gen = s_press_gen;
    s_press_gen = 0;
    (void)fido_user_presence_approve_seq(gen);
    refresh_if_fido_screen();
}

static void cancel_cb(lv_event_t *e)
{
    (void)e;
    if (!press_matches(PRESS_CANCEL, 0)) return;
    uint32_t gen = s_press_gen;
    s_press_gen = 0;
    (void)fido_user_presence_deny_seq(gen);
    refresh_if_fido_screen();
}

static void picker_row_press_cb(lv_event_t *e)
{
    uint8_t idx = (uint8_t)(uintptr_t)lv_event_get_user_data(e);
    remember_press(PRESS_PICKER_ROW, idx);
}

static void picker_row_cb(lv_event_t *e)
{
    uint8_t idx = (uint8_t)(uintptr_t)lv_event_get_user_data(e);
    if (!press_matches(PRESS_PICKER_ROW, idx)) return;
    uint32_t gen = s_press_gen;
    s_press_gen = 0;
    (void)fido_picker_select_seq(gen, idx);
    refresh_if_fido_screen();
}

static void picker_cancel_press_cb(lv_event_t *e)
{
    (void)e;
    remember_press(PRESS_PICKER_CANCEL, 0);
}

static void picker_cancel_cb(lv_event_t *e)
{
    (void)e;
    if (!press_matches(PRESS_PICKER_CANCEL, 0)) return;
    uint32_t gen = s_press_gen;
    s_press_gen = 0;
    (void)fido_picker_cancel_seq(gen);
    refresh_if_fido_screen();
}

static void create_picker_card(void)
{
    picker_card = ui_modal_card(overlay, 300, 360, 56);
    ui_set_name(picker_card, "fido_picker_card");

    lv_obj_t *title = make_label(picker_card, 14, 10, 272, 22,
                                 &lv_font_montserrat_16, UI_COL_PRIMARY,
                                 "fido_picker_title");
    lv_label_set_text(title, "Select account");

    picker_rp_lbl = make_label(picker_card, 14, 34, 272, 28,
                               &lv_font_montserrat_14, 0xFFFFFF,
                               "fido_picker_rp");

    picker_list = lv_obj_create(picker_card);
    lv_obj_set_pos(picker_list, 14, 66);
    lv_obj_set_size(picker_list, 272, 220);
    lv_obj_set_style_bg_color(picker_list, lv_color_hex(UI_COL_INPUT_BG), 0);
    lv_obj_set_style_border_width(picker_list, 0, 0);
    lv_obj_set_style_radius(picker_list, 8, 0);
    lv_obj_set_style_pad_all(picker_list, 6, 0);
    lv_obj_set_style_pad_row(picker_list, 6, 0);
    lv_obj_set_layout(picker_list, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(picker_list, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scrollbar_mode(picker_list, LV_SCROLLBAR_MODE_AUTO);
    lv_obj_set_scroll_dir(picker_list, LV_DIR_VER);
    ui_set_name(picker_list, "fido_picker_list");

    picker_timeout_lbl = make_label(picker_card, 14, 292, 272, 16,
                                    &lv_font_montserrat_12, UI_COL_MUTED,
                                    "fido_picker_timeout_lbl");
    lv_obj_set_style_text_align(picker_timeout_lbl, LV_TEXT_ALIGN_CENTER, 0);

    picker_timeout_bar = lv_bar_create(picker_card);
    lv_obj_set_pos(picker_timeout_bar, 14, 311);
    lv_obj_set_size(picker_timeout_bar, 272, 8);
    lv_bar_set_range(picker_timeout_bar, 0, 100);
    lv_bar_set_value(picker_timeout_bar, 100, LV_ANIM_OFF);
    style_timeout_bar(picker_timeout_bar);
    ui_set_name(picker_timeout_bar, "fido_picker_timeout_bar");

    lv_obj_t *cancel = ui_button_create(picker_card, "Cancel", 128, 36,
                                        0x424242, picker_cancel_cb, NULL);
    lv_obj_set_pos(cancel, 86, 320);
    lv_obj_add_event_cb(cancel, picker_cancel_press_cb, LV_EVENT_PRESSED,
                        NULL);
    ui_button_set_font(cancel, &lv_font_montserrat_14);
    ui_set_name(cancel, "fido_picker_cancel_btn");

    lv_obj_add_flag(picker_card, LV_OBJ_FLAG_HIDDEN);
}

void scr_fido_prompt_create(void)
{
    if (overlay) return;
    lv_obj_t *top = lv_layer_top();
    if (!top) return;
    overlay = ui_modal_create(top);
    prompt_card = ui_modal_card(overlay, 300, 250, 110);
    ui_set_name(prompt_card, "fido_card");

    lv_obj_t *title = make_label(prompt_card, 14, 10, 272, 24,
                                 &lv_font_montserrat_20, UI_COL_PRIMARY,
                                 "fido_title");
    lv_label_set_text(title, "Security key request");

    action_lbl = make_label(prompt_card, 14, 38, 272, 22,
                            &lv_font_montserrat_16, 0xFFFFFF, "fido_action");
    rp_lbl = make_label(prompt_card, 14, 60, 272, 36,
                        &lv_font_montserrat_14, 0xFFFFFF, "fido_rp");
    account_lbl = make_label(prompt_card, 14, 98, 272, 18,
                             &lv_font_montserrat_12, UI_COL_MUTED,
                             "fido_account");
    lv_obj_t *hint = make_label(prompt_card, 14, 120, 272, 30,
                                &lv_font_montserrat_10, UI_COL_AMBER,
                                "fido_hint");
    lv_label_set_text(hint,
        "Tap Approve only if you started this request on your computer.");

    timeout_lbl = make_label(prompt_card, 14, 154, 272, 16,
                             &lv_font_montserrat_12, UI_COL_MUTED,
                             "fido_timeout_lbl");
    lv_obj_set_style_text_align(timeout_lbl, LV_TEXT_ALIGN_CENTER, 0);

    timeout_bar = lv_bar_create(prompt_card);
    lv_obj_set_pos(timeout_bar, 14, 174);
    lv_obj_set_size(timeout_bar, 272, 8);
    lv_bar_set_range(timeout_bar, 0, 100);
    lv_bar_set_value(timeout_bar, 100, LV_ANIM_OFF);
    style_timeout_bar(timeout_bar);
    ui_set_name(timeout_bar, "fido_timeout_bar");

    lv_obj_t *cancel = ui_button_create(prompt_card, "Cancel", 128, 44,
                                        0x424242, cancel_cb, NULL);
    lv_obj_set_pos(cancel, 14, 194);
    lv_obj_add_event_cb(cancel, cancel_press_cb, LV_EVENT_PRESSED, NULL);
    ui_button_set_font(cancel, &lv_font_montserrat_16);
    ui_set_name(cancel, "fido_cancel_btn");

    lv_obj_t *approve = ui_button_create(prompt_card, "Approve", 128, 44,
                                         UI_COL_GREEN, approve_cb, NULL);
    lv_obj_set_pos(approve, 158, 194);
    lv_obj_add_event_cb(approve, approve_press_cb, LV_EVENT_PRESSED, NULL);
    ui_button_set_font(approve, &lv_font_montserrat_16);
    ui_set_name(approve, "fido_approve_btn");

    create_picker_card();

    lv_obj_move_foreground(overlay);
    lv_obj_add_flag(overlay, LV_OBJ_FLAG_HIDDEN);
    s_visible = false;
    s_picker_visible = false;
}

static void picker_rebuild(const char *rp)
{
    lv_obj_clean(picker_list);
    if (picker_rp_lbl) {
        const char *rp_text = rp ? rp : "";
        const lv_font_t *font = &lv_font_montserrat_14;
        if (strlen(rp_text) > 80) font = &lv_font_montserrat_10;
        else if (strlen(rp_text) > 44) font = &lv_font_montserrat_12;
        lv_obj_set_style_text_font(picker_rp_lbl, font, 0);
        lv_label_set_text(picker_rp_lbl, rp_text);
    }
    uint8_t count = fido_picker_count();
    for (uint8_t i = 0; i < count; i++) {
        char label[128];
        if (!fido_picker_label(i, label, sizeof(label)))
            snprintf(label, sizeof(label), "Passkey %u", (unsigned)(i + 1));
        lv_obj_t *row = lv_button_create(picker_list);
        lv_obj_set_size(row, 260, 42);
        lv_obj_set_style_bg_color(row, lv_color_hex(UI_COL_PANEL), 0);
        lv_obj_set_style_radius(row, 6, 0);
        lv_obj_set_style_border_width(row, 0, 0);
        lv_obj_set_style_shadow_width(row, 0, 0);
        lv_obj_set_style_pad_all(row, 0, 0);
        lv_obj_add_event_cb(row, picker_row_press_cb, LV_EVENT_PRESSED,
                            (void *)(uintptr_t)i);
        lv_obj_add_event_cb(row, picker_row_cb, LV_EVENT_CLICKED,
                            (void *)(uintptr_t)i);
        ui_set_name_fmt(row, "fido_picker_row:%u", (unsigned)i);

        lv_obj_t *lbl = lv_label_create(row);
        lv_label_set_text(lbl, label);
        lv_obj_set_size(lbl, 240, 22);
        lv_obj_set_pos(lbl, 10, 10);
        lv_label_set_long_mode(lbl, LV_LABEL_LONG_DOT);
        lv_obj_set_style_text_color(lbl, lv_color_white(), 0);
        lv_obj_set_style_text_font(lbl, &lv_font_montserrat_14, 0);
        ui_set_name_fmt(lbl, "fido_picker_label:%u", (unsigned)i);
    }
}

static void update_timeout_widgets(lv_obj_t *lbl, lv_obj_t *bar,
                                   uint32_t *last_remaining_s)
{
    if (!lbl || !bar) return;
    uint32_t total = fido_up_timeout_ms();
    if (total == 0) total = FIDO_UP_TIMEOUT_DEFAULT_MS;
    uint32_t elapsed = fido_user_presence_elapsed_ms();
    uint32_t remain_ms = elapsed < total ? total - elapsed : 0;
    uint32_t remain_s = (remain_ms + 999u) / 1000u;
    if (remain_s == *last_remaining_s) return;
    *last_remaining_s = remain_s;
    lv_label_set_text_fmt(lbl, "Expires in %us", (unsigned)remain_s);
    uint32_t pct = (uint32_t)(((uint64_t)remain_ms * 100u) / total);
    lv_bar_set_value(bar, (int32_t)pct, LV_ANIM_OFF);
}

void scr_fido_prompt_show(const char *action, const char *rp,
                          const char *account)
{
    if (!overlay) scr_fido_prompt_create();
    if (!overlay) return;
    s_press_gen = 0;
    s_press_role = PRESS_NONE;
    s_press_idx = 0;
    bool picker = fido_picker_pending();
    s_picker_visible = picker;
    s_visible = true;
    app_screen_wake();
    app_note_activity();
    ui_modal_open(overlay);

    if (picker) {
        lv_obj_add_flag(prompt_card, LV_OBJ_FLAG_HIDDEN);
        lv_obj_clear_flag(picker_card, LV_OBJ_FLAG_HIDDEN);
        picker_rebuild(rp);
        s_picker_last_remaining_s = 0xFFFFFFFFu;
        scr_fido_prompt_tick();
        return;
    }

    lv_obj_add_flag(picker_card, LV_OBJ_FLAG_HIDDEN);
    lv_obj_clear_flag(prompt_card, LV_OBJ_FLAG_HIDDEN);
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
    scr_fido_prompt_tick();
}

void scr_fido_prompt_hide(void)
{
    s_visible = false;
    s_picker_visible = false;
    if (overlay) ui_modal_close(overlay);
}

bool scr_fido_prompt_visible(void)
{
    return s_visible;
}

void scr_fido_prompt_tick(void)
{
    if (!s_visible) return;
    if (s_picker_visible)
        update_timeout_widgets(picker_timeout_lbl, picker_timeout_bar,
                               &s_picker_last_remaining_s);
    else
        update_timeout_widgets(timeout_lbl, timeout_bar,
                               &s_last_remaining_s);
}
