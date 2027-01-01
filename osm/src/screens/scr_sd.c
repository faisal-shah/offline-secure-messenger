/**
 * microSD Card menu — explain optional card storage, mount/remount, format
 * FAT32 with a destructive confirmation and step progress, and safe eject.
 * Internal encrypted history always remains on the device; mounting or
 * formatting copies the current history to the card's encrypted mirror.
 */
#include "scr_sd.h"
#include "scr_hosts.h"
#include "scr_contacts.h"
#include "ui_common.h"
#include "../app.h"
#include "../data/messages.h"
#include "../hal/hal_sd.h"
#include "../hal/hal_log.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *status_bar;
static lv_obj_t *state_lbl;
static lv_obj_t *usage_lbl;
static lv_obj_t *history_lbl;
static lv_obj_t *note_lbl;
static lv_obj_t *message_lbl;
static lv_obj_t *mount_btn;
static lv_obj_t *format_btn;
static lv_obj_t *eject_btn;
static lv_obj_t *format_modal;
static char message_text[160];
static uint32_t message_color = UI_COL_MUTED;
static screen_id_t back_screen = SCR_HOSTS;
static const char *last_step;

static void fmt_size(uint64_t bytes, char *out, size_t out_len)
{
    if (bytes >= 1000000000ull)
        snprintf(out, out_len, "%.1f GB", (double)bytes / 1e9);
    else if (bytes >= 1000000ull)
        snprintf(out, out_len, "%.1f MB", (double)bytes / 1e6);
    else if (bytes >= 1000ull)
        snprintf(out, out_len, "%.1f KB", (double)bytes / 1e3);
    else
        snprintf(out, out_len, "%llu B", (unsigned long long)bytes);
}

static void set_message(const char *text, uint32_t color)
{
    snprintf(message_text, sizeof(message_text), "%s", text ? text : "");
    message_color = color;
}

static void back_cb(lv_event_t *e)
{
    (void)e;
    screen_id_t target = back_screen;
    if (target == SCR_SD) target = SCR_HOSTS;
    app_navigate_to(target);
    app_refresh_screen(target);
}

static void update_mount_controls(void)
{
    bool mounted = hal_sd_is_mounted();
    if (mount_btn)
        ui_button_set_text(mount_btn, mounted ? LV_SYMBOL_REFRESH " Remount card"
                                              : LV_SYMBOL_SD_CARD " Mount card");
    if (eject_btn) {
        if (mounted) lv_obj_clear_flag(eject_btn, LV_OBJ_FLAG_HIDDEN);
        else lv_obj_add_flag(eject_btn, LV_OBJ_FLAG_HIDDEN);
    }
}

static void mount_card_cb(lv_event_t *e)
{
    (void)e;
    if (hal_sd_is_mounted()) hal_sd_unmount();
    ui_busy_show("Mounting microSD card...");
    bool ok = hal_sd_mount();
    if (ok) {
        /* Migration / sync: write the current encrypted history to the card.
         * messages_save() also keeps the internal copy current. */
        if (!messages_save())
            set_message("Card mounted; could not save history.", UI_COL_RED);
        else if (!messages_mirror_ok())
            set_message("Card mounted; history saved internally, card mirror failed.", UI_COL_AMBER);
        else
            set_message("Card mounted; history synced to card.", UI_COL_GREEN_TXT);
    } else {
        set_message("No usable card found. Insert a card or format it here.",
                    UI_COL_AMBER);
    }
    ui_busy_hide();
    scr_sd_refresh();
}

static void eject_card_cb(lv_event_t *e)
{
    (void)e;
    bool was_mounted = hal_sd_is_mounted();
    if (was_mounted) {
        /* Internal copy is always authoritative/current; ensure it is saved,
         * then release the card safely so it can be removed. */
        bool synced = messages_save();
        hal_sd_unmount();
        if (synced)
            set_message("Card ejected. History remains on the device.",
                        UI_COL_GREEN_TXT);
        else
            set_message("Card ejected; could not save history.", UI_COL_RED);
    } else {
        set_message("No card is mounted.", UI_COL_MUTED);
    }
    scr_sd_refresh();
}

static void sd_format_progress(uint32_t pct, const char *step, void *ctx)
{
    (void)ctx;
    if (step && step != last_step &&
        (!last_step || strcmp(step, last_step) != 0)) {
        last_step = step;
        ui_busy_set_message(step);
        hal_log("SD", step);
    }
    ui_busy_progress(pct, 100, NULL);
}

static void format_confirm_cb(lv_event_t *e)
{
    (void)e;
    ui_modal_close(format_modal);
    last_step = NULL;
    ui_busy_show_progress("Preparing microSD card...");
    bool ok = hal_sd_format(sd_format_progress, NULL);
    if (ok) {
        ui_busy_set_message("Syncing history to card...");
        ui_busy_progress(99, 100, NULL);
        if (!messages_save())
            set_message("Card formatted; could not save history.", UI_COL_RED);
        else if (!messages_mirror_ok())
            set_message("Card formatted; history saved internally, card mirror failed.",
                        UI_COL_AMBER);
        else
            set_message("Card formatted (FAT32); history synced.",
                        UI_COL_GREEN_TXT);
    } else {
        set_message("Format failed. Check that a card is inserted.",
                    UI_COL_RED);
    }
    ui_busy_hide();
    scr_sd_refresh();
}

static void format_cancel_cb(lv_event_t *e)
{
    (void)e;
    ui_modal_close(format_modal);
}

static void format_ask_cb(lv_event_t *e)
{
    (void)e;
    ui_modal_open(format_modal);
}

void scr_sd_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_SD] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_sd");

    status_bar = ui_status_bar_create(scr);
    lv_obj_t *header = ui_header_create(scr, "microSD Card");
    ui_back_button_create(header, back_cb);

    lv_obj_t *body = lv_obj_create(scr);
    lv_obj_set_size(body, DEVICE_HOR_RES, DEVICE_VER_RES - UI_STATUS_H - UI_HEADER_H);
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
    ui_set_name(body, "sd_body");

    /* Status card */
    lv_obj_t *card = lv_obj_create(body);
    lv_obj_set_size(card, 300, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_color(card, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_radius(card, 10, 0);
    lv_obj_set_style_border_width(card, 0, 0);
    lv_obj_set_style_pad_all(card, 12, 0);
    lv_obj_set_style_pad_row(card, 4, 0);
    lv_obj_set_layout(card, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(card, LV_FLEX_FLOW_COLUMN);
    lv_obj_remove_flag(card, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(card, "sd_status_card");

    lv_obj_t *cap = lv_label_create(card);
    lv_label_set_text(cap, "OPTIONAL STORAGE");
    lv_obj_set_style_text_color(cap, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(cap, &lv_font_montserrat_10, 0);

    state_lbl = lv_label_create(card);
    lv_obj_set_style_text_font(state_lbl, &lv_font_montserrat_16, 0);
    lv_obj_set_width(state_lbl, 276);
    ui_set_name(state_lbl, "sd_state");

    usage_lbl = lv_label_create(card);
    lv_obj_set_style_text_color(usage_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(usage_lbl, &lv_font_montserrat_14, 0);
    lv_obj_set_width(usage_lbl, 276);
    lv_label_set_long_mode(usage_lbl, LV_LABEL_LONG_WRAP);
    ui_set_name(usage_lbl, "sd_usage");

    history_lbl = lv_label_create(card);
    lv_obj_set_style_text_color(history_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(history_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(history_lbl, 276);
    lv_label_set_long_mode(history_lbl, LV_LABEL_LONG_WRAP);
    ui_set_name(history_lbl, "sd_history");

    /* Action buttons */
    mount_btn = ui_button_create(body, LV_SYMBOL_SD_CARD " Mount card",
                                 300, 44, UI_COL_CARD, mount_card_cb, NULL);
    ui_button_set_font(mount_btn, &lv_font_montserrat_14);
    ui_set_name(mount_btn, "sd_mount_btn");

    format_btn = ui_button_create(body, "Format card (FAT32)", 300, 44,
                                  UI_COL_RED, format_ask_cb, NULL);
    ui_button_set_font(format_btn, &lv_font_montserrat_14);
    ui_set_name(format_btn, "sd_format_btn");

    eject_btn = ui_button_create(body, LV_SYMBOL_REFRESH " Eject card safely",
                                 300, 44, UI_COL_CARD, eject_card_cb, NULL);
    ui_button_set_font(eject_btn, &lv_font_montserrat_14);
    ui_set_name(eject_btn, "sd_eject_btn");

    message_lbl = lv_label_create(body);
    lv_label_set_text(message_lbl, "");
    lv_obj_set_style_text_font(message_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(message_lbl, 300);
    lv_label_set_long_mode(message_lbl, LV_LABEL_LONG_WRAP);
    ui_set_name(message_lbl, "sd_message");

    note_lbl = lv_label_create(body);
    lv_label_set_text(note_lbl,
        "The device never requires a card. Internal history stays on the "
        "device; mounting or formatting copies it to the card's encrypted "
        "mirror, and ejecting keeps it in internal memory.");
    lv_obj_set_style_text_color(note_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(note_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(note_lbl, 300);
    lv_label_set_long_mode(note_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_line_space(note_lbl, 3, 0);
    ui_set_name(note_lbl, "sd_note");

    /* Destructive format confirmation modal */
    format_modal = ui_modal_create(scr);
    lv_obj_t *mcard = ui_modal_card(format_modal, 300, 208, 136);
    lv_obj_t *mtitle = lv_label_create(mcard);
    lv_label_set_text(mtitle, "Format microSD card?");
    lv_obj_set_style_text_color(mtitle, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(mtitle, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(mtitle, 14, 12);

    lv_obj_t *warn = lv_label_create(mcard);
    lv_label_set_text(warn,
        "This permanently erases ALL files on the microSD card. "
        "Internal history, contacts, keys and pairings are not affected.");
    lv_obj_set_style_text_color(warn, lv_color_white(), 0);
    lv_obj_set_style_text_font(warn, &lv_font_montserrat_14, 0);
    lv_obj_set_width(warn, 272);
    lv_label_set_long_mode(warn, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_line_space(warn, 4, 0);
    lv_obj_set_pos(warn, 14, 46);
    ui_set_name(warn, "sd_format_warning");

    lv_obj_t *cancel = ui_icon_button_create(mcard, LV_SYMBOL_CLOSE, 64, 44,
                                             0x424242, format_cancel_cb, NULL,
                                             "sd_format_cancel_btn");
    lv_obj_set_pos(cancel, 14, 148);
    lv_obj_t *confirm = ui_icon_button_create(mcard, LV_SYMBOL_TRASH, 64, 44,
                                              UI_COL_RED, format_confirm_cb, NULL,
                                              "sd_format_confirm_btn");
    lv_obj_set_pos(confirm, 222, 148);
}

void scr_sd_refresh(void)
{
    if (!status_bar) return;
    ui_status_bar_refresh_all();

    bool mounted = hal_sd_is_mounted();
    if (state_lbl) {
        lv_label_set_text(state_lbl,
            mounted ? "microSD card: Mounted" : "microSD card: Not mounted");
        lv_obj_set_style_text_color(state_lbl,
            lv_color_hex(mounted ? UI_COL_GREEN_TXT : UI_COL_AMBER), 0);
    }
    if (usage_lbl) {
        uint64_t total = 0, free_b = 0;
        if (mounted && hal_sd_get_usage(&total, &free_b)) {
            uint64_t used = total > free_b ? total - free_b : 0;
            char tb[24], ub[24], fb[24];
            fmt_size(total, tb, sizeof(tb));
            fmt_size(used, ub, sizeof(ub));
            fmt_size(free_b, fb, sizeof(fb));
            lv_label_set_text_fmt(usage_lbl,
                "Used %s / %s (%s free)", ub, tb, fb);
        } else if (mounted) {
            lv_label_set_text(usage_lbl, "Mounted (usage unavailable)");
        } else {
            lv_label_set_text(usage_lbl,
                "No mounted card. Internal storage is still available.");
        }
    }
    if (history_lbl) {
        lv_label_set_text_fmt(history_lbl,
            "Internal history: %u / %u messages\nCard holds an encrypted mirror of history.",
            (unsigned)g_app.message_count, (unsigned)MAX_MESSAGES);
    }
    if (message_lbl) {
        lv_label_set_text(message_lbl, message_text);
        lv_obj_set_style_text_color(message_lbl,
            lv_color_hex(message_color), 0);
    }
    update_mount_controls();
}

void scr_sd_open(screen_id_t back)
{
    if (back != SCR_SD) back_screen = back;
    set_message("", UI_COL_MUTED);
    scr_sd_refresh();
    app_navigate_to(SCR_SD);
    scr_sd_refresh();
}

void scr_sd_destroy(void)
{
    if (g_app.screens[SCR_SD]) {
        ui_wipe_text_tree(g_app.screens[SCR_SD]);
        lv_obj_delete(g_app.screens[SCR_SD]);
        g_app.screens[SCR_SD] = NULL;
    }
    status_bar = NULL;
    state_lbl = NULL;
    usage_lbl = NULL;
    history_lbl = NULL;
    note_lbl = NULL;
    message_lbl = NULL;
    mount_btn = NULL;
    format_btn = NULL;
    eject_btn = NULL;
    format_modal = NULL;
    message_text[0] = '\0';
    message_color = UI_COL_MUTED;
    last_step = NULL;
}
