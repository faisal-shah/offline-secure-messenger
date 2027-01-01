/**
 * Lock screen — shown at boot when a PIN is configured and whenever the
 * device is locked. Only the clock, date, waiting-ciphertext count and PIN
 * entry are shown; vault plaintext is not in RAM while locked.
 */
#include "scr_lock.h"
#include "ui_common.h"
#include "../security/lock.h"
#include "../hal/hal_time.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *scr;
static lv_obj_t *clock_lbl;
static lv_obj_t *date_lbl;
static lv_obj_t *waiting_lbl;
static lv_obj_t *pin_ta;
static lv_obj_t *error_lbl;
static lv_obj_t *attempt_lbl;
static lv_obj_t *unlock_btn;
static lv_obj_t *recovery_btn;
static lv_obj_t *recovery_modal;
static lv_obj_t *recovery_error_lbl;
static bool     s_cooldown_msg;
static uint32_t s_tick_last_ms;
static time_t   s_tick_last_minute;
static uint32_t s_tick_last_inbox;
static uint32_t s_tick_last_failed;
static bool     s_tick_have_last;

static const char *const WEEKDAYS[] =
    { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
static const char *const MONTHS[] =
    { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

static void set_error(const char *msg)
{
    if (!error_lbl) return;
    lv_label_set_text(error_lbl, msg ? msg : "");
}

static void set_cooldown_error(uint32_t wait)
{
    if (!error_lbl) return;
    if (wait > 0) {
        char buf[64];
        snprintf(buf, sizeof(buf), "Too many attempts. Wait %us", (unsigned)wait);
        lv_label_set_text(error_lbl, buf);
        s_cooldown_msg = true;
    } else {
        lv_label_set_text(error_lbl, "Too many attempts. Try again");
        s_cooldown_msg = false;
    }
}

/* Persistent attempt/cooldown warning below the Unlock button. Counts come
 * from the persisted lock config; displaying them never mutates the failure
 * counter or cooldown schedule. */
static void refresh_attempt_warning(void)
{
    if (!attempt_lbl) return;
    if (app_recovery_available()) {
        lv_label_set_text(attempt_lbl, "");
        lv_obj_add_flag(attempt_lbl, LV_OBJ_FLAG_HIDDEN);
        return;
    }
    uint32_t wait = lock_cooldown_remaining_s();
    uint32_t failed = lock_failed_attempts();
    if (wait > 0 || failed == 0) {
        lv_label_set_text(attempt_lbl, "");
        lv_obj_add_flag(attempt_lbl, LV_OBJ_FLAG_HIDDEN);
        return;
    }
    char buf[96];
    if (failed < LOCK_COOLDOWN_THRESHOLD) {
        snprintf(buf, sizeof(buf),
                 "%u failed attempt%s - %u left before lockout",
                 (unsigned)failed, failed == 1 ? "" : "s",
                 (unsigned)(LOCK_COOLDOWN_THRESHOLD - failed));
        lv_obj_set_style_text_color(attempt_lbl,
                                    lv_color_hex(UI_COL_AMBER), 0);
    } else {
        uint32_t next_wait = lock_next_cooldown_seconds();
        snprintf(buf, sizeof(buf),
                 "%u failed attempts - next wrong PIN waits %us",
                 (unsigned)failed, (unsigned)next_wait);
        lv_obj_set_style_text_color(attempt_lbl,
                                    lv_color_hex(UI_COL_RED), 0);
    }
    lv_label_set_text(attempt_lbl, buf);
    lv_obj_clear_flag(attempt_lbl, LV_OBJ_FLAG_HIDDEN);
}

static void clear_pin_entry(void)
{
    if (!pin_ta) return;
    char *txt = (char *)lv_textarea_get_text(pin_ta);
    if (txt) {
        for (size_t i = 0; txt[i]; i++) txt[i] = '*';
    }
    lv_textarea_set_text(pin_ta, "");
}

static void pin_changed_cb(lv_event_t *e)
{
    (void)e;
    /* Keep a live cooldown countdown visible while typing; clear only
     * transient feedback. */
    if (lock_cooldown_remaining_s() > 0) return;
    s_cooldown_msg = false;
    if (error_lbl && lv_label_get_text(error_lbl)[0] != '\0')
        set_error("");
}

static void unlock_attempt_cb(lv_event_t *e)
{
    (void)e;
    const char *typed = pin_ta ? lv_textarea_get_text(pin_ta) : "";
    if (!lock_pin_valid_format(typed)) {
        /* A blank/partial PIN is a local input error, not a wrong-PIN
         * attempt: reject it without consuming the persisted failure budget. */
        if (lock_cooldown_remaining_s() > 0) {
            set_cooldown_error(lock_cooldown_remaining_s());
        } else {
            s_cooldown_msg = false;
            set_error("Enter 6-12 digits");
        }
        scr_lock_refresh();
        return;
    }
    char pin[LOCK_PIN_MAX_LEN + 1];
    snprintf(pin, sizeof(pin), "%s", typed);
    bool slow = lock_has_pin() && !lock_is_corrupt() &&
                lock_cooldown_remaining_s() == 0;
    if (slow) {
        lock_set_progress_callback(ui_busy_progress, NULL);
        ui_busy_show_progress("Unlocking device...");
    }
    lock_result_t res = app_unlock_device(pin);
    crypto_wipe(pin, sizeof(pin));
    if (slow) {
        lock_set_progress_callback(NULL, NULL);
        ui_busy_hide();
    }
    if (res == LOCK_OK) {
        s_cooldown_msg = false;
        clear_pin_entry();
        set_error("");
        return;
    }
    clear_pin_entry();
    if (res == LOCK_WRONG_PIN) {
        uint32_t wait = lock_cooldown_remaining_s();
        if (wait > 0) {
            set_cooldown_error(wait);
        } else {
            s_cooldown_msg = false;
            set_error("Incorrect PIN");
        }
    } else if (res == LOCK_COOLDOWN) {
        set_cooldown_error(lock_cooldown_remaining_s());
    } else if (res == LOCK_STORAGE_ERROR) {
        s_cooldown_msg = false;
        set_error("Storage error - try again");
    } else if (lock_is_corrupt()) {
        s_cooldown_msg = false;
        set_error("Lock data invalid");
    } else {
        s_cooldown_msg = false;
        set_error("Unable to unlock");
    }
    scr_lock_refresh();
}

static void recovery_cancel_cb(lv_event_t *e)
{
    (void)e;
    if (recovery_error_lbl) lv_label_set_text(recovery_error_lbl, "");
    ui_modal_close(recovery_modal);
}

static void recovery_ask_cb(lv_event_t *e)
{
    (void)e;
    if (recovery_error_lbl) lv_label_set_text(recovery_error_lbl, "");
    ui_modal_open(recovery_modal);
}

static void recovery_confirm_cb(lv_event_t *e)
{
    (void)e;
    if (!app_recovery_erase() && recovery_error_lbl)
        lv_label_set_text(recovery_error_lbl, "Could not erase device data.");
}

void scr_lock_create(void)
{
    scr = lv_obj_create(NULL);
    g_app.screens[SCR_LOCK] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_lock");

    lv_obj_t *title = lv_label_create(scr);
    lv_label_set_text(title, "Device Locked");
    lv_obj_set_style_text_color(title, lv_color_hex(UI_COL_PRIMARY), 0);
    lv_obj_set_style_text_font(title, &lv_font_montserrat_16, 0);
    lv_obj_align(title, LV_ALIGN_TOP_MID, 0, 14);
    ui_set_name(title, "lock_title");

    clock_lbl = lv_label_create(scr);
    lv_label_set_text(clock_lbl, "09:45");
    lv_obj_set_style_text_color(clock_lbl, lv_color_white(), 0);
    lv_obj_set_style_text_font(clock_lbl, &lv_font_montserrat_40, 0);
    lv_obj_set_width(clock_lbl, DEVICE_HOR_RES - 24);
    lv_obj_set_style_text_align(clock_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(clock_lbl, LV_ALIGN_TOP_MID, 0, 36);
    ui_set_name(clock_lbl, "lock_clock");

    date_lbl = lv_label_create(scr);
    lv_label_set_text(date_lbl, "");
    lv_obj_set_style_text_color(date_lbl, lv_color_hex(UI_COL_MUTED), 0);
    lv_obj_set_style_text_font(date_lbl, &lv_font_montserrat_14, 0);
    lv_obj_align(date_lbl, LV_ALIGN_TOP_MID, 0, 88);
    ui_set_name(date_lbl, "lock_date");

    waiting_lbl = lv_label_create(scr);
    lv_label_set_text(waiting_lbl, "");
    lv_obj_set_style_text_color(waiting_lbl, lv_color_hex(UI_COL_AMBER), 0);
    lv_obj_set_style_text_font(waiting_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(waiting_lbl, DEVICE_HOR_RES - 24);
    lv_obj_set_style_text_align(waiting_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(waiting_lbl, LV_ALIGN_TOP_MID, 0, 110);
    ui_set_name(waiting_lbl, "lock_inbox_count");

    pin_ta = ui_textarea_create(scr, 220, 46, "PIN", "lock_pin_input");
    lv_obj_set_style_text_font(pin_ta, &lv_font_montserrat_20, 0);
    lv_obj_set_style_text_align(pin_ta, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_style_pad_ver(pin_ta, 8, 0);
    lv_textarea_set_password_mode(pin_ta, true);
    lv_textarea_set_max_length(pin_ta, LOCK_PIN_MAX_LEN);
    lv_obj_align(pin_ta, LV_ALIGN_TOP_MID, 0, 132);
    ui_textarea_set_pin_keypad(pin_ta);
    lv_textarea_set_accepted_chars(pin_ta, "0123456789");
    ui_textarea_attach(pin_ta);
    lv_obj_add_event_cb(pin_ta, pin_changed_cb, LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(pin_ta, unlock_attempt_cb, LV_EVENT_READY, NULL);

    error_lbl = lv_label_create(scr);
    lv_label_set_text(error_lbl, "");
    lv_obj_set_style_text_color(error_lbl, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(error_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(error_lbl, DEVICE_HOR_RES - 24);
    lv_obj_set_style_text_align(error_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_height(error_lbl, 18);
    lv_label_set_long_mode(error_lbl, LV_LABEL_LONG_DOT);
    lv_obj_align(error_lbl, LV_ALIGN_TOP_MID, 0, 184);
    ui_set_name(error_lbl, "lock_error");

    unlock_btn = ui_button_create(scr, LV_SYMBOL_OK " Unlock", 200, 44,
                                  UI_COL_GREEN, unlock_attempt_cb, NULL);
    ui_button_set_font(unlock_btn, &lv_font_montserrat_16);
    lv_obj_align(unlock_btn, LV_ALIGN_TOP_MID, 0, 210);
    ui_set_name(unlock_btn, "unlock_btn");

    attempt_lbl = lv_label_create(scr);
    lv_label_set_text(attempt_lbl, "");
    lv_obj_set_style_text_color(attempt_lbl, lv_color_hex(UI_COL_AMBER), 0);
    lv_obj_set_style_text_font(attempt_lbl, &lv_font_montserrat_10, 0);
    lv_obj_set_width(attempt_lbl, DEVICE_HOR_RES - 24);
    lv_obj_set_style_text_align(attempt_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_long_mode(attempt_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_height(attempt_lbl, 12);
    lv_obj_align(attempt_lbl, LV_ALIGN_TOP_MID, 0, 257);
    lv_obj_add_flag(attempt_lbl, LV_OBJ_FLAG_HIDDEN);
    ui_set_name(attempt_lbl, "lock_attempt_warning");

    /* Shown only when persistent lock/storage/vault integrity failed; offers
     * an explicit confirmed recovery wipe without requiring the lost vault. */
    recovery_btn = ui_button_create(scr, LV_SYMBOL_TRASH " Erase and recover",
                                    260, 44, UI_COL_RED,
                                    recovery_ask_cb, NULL);
    ui_button_set_font(recovery_btn, &lv_font_montserrat_14);
    lv_obj_align(recovery_btn, LV_ALIGN_TOP_MID, 0, 210);
    ui_set_name(recovery_btn, "recovery_erase_btn");
    lv_obj_add_flag(recovery_btn, LV_OBJ_FLAG_HIDDEN);

    recovery_modal = ui_modal_create(scr);
    lv_obj_t *rcard = ui_modal_card(recovery_modal, 300, 232, 124);
    lv_obj_t *rtitle = lv_label_create(rcard);
    lv_label_set_text(rtitle, "Erase corrupted data?");
    lv_obj_set_style_text_color(rtitle, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(rtitle, &lv_font_montserrat_16, 0);
    lv_obj_set_pos(rtitle, 14, 12);

    lv_obj_t *rwarn = lv_label_create(rcard);
    lv_label_set_text(rwarn,
        "Storage or lock data failed integrity checks. Erasing wipes all "
        "device data, PIN, identity, messages and settings, then restarts "
        "to Setup. The microSD card is not erased. This cannot be undone.");
    lv_obj_set_style_text_color(rwarn, lv_color_white(), 0);
    lv_obj_set_style_text_font(rwarn, &lv_font_montserrat_14, 0);
    lv_obj_set_width(rwarn, 272);
    lv_obj_set_height(rwarn, 90);
    lv_label_set_long_mode(rwarn, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_line_space(rwarn, 3, 0);
    lv_obj_set_pos(rwarn, 14, 40);
    ui_set_name(rwarn, "recovery_warning");

    recovery_error_lbl = lv_label_create(rcard);
    lv_label_set_text(recovery_error_lbl, "");
    lv_obj_set_style_text_color(recovery_error_lbl, lv_color_hex(UI_COL_RED), 0);
    lv_obj_set_style_text_font(recovery_error_lbl, &lv_font_montserrat_12, 0);
    lv_obj_set_width(recovery_error_lbl, 272);
    lv_obj_set_height(recovery_error_lbl, 16);
    lv_label_set_long_mode(recovery_error_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(recovery_error_lbl, 14, 136);
    ui_set_name(recovery_error_lbl, "recovery_error");

    lv_obj_t *rcancel = ui_icon_button_create(rcard, LV_SYMBOL_CLOSE, 64, 44,
                                              0x424242, recovery_cancel_cb, NULL,
                                              "recovery_cancel_btn");
    lv_obj_set_pos(rcancel, 14, 174);
    lv_obj_t *rconfirm = ui_icon_button_create(rcard, LV_SYMBOL_TRASH, 64, 44,
                                               UI_COL_RED, recovery_confirm_cb, NULL,
                                               "recovery_confirm_btn");
    lv_obj_set_pos(rconfirm, 222, 174);
}

void scr_lock_refresh(void)
{
    if (!clock_lbl) return;
    bool recovery = app_recovery_available();
    if (recovery) {
        if (pin_ta) lv_obj_add_flag(pin_ta, LV_OBJ_FLAG_HIDDEN);
        if (unlock_btn) lv_obj_add_flag(unlock_btn, LV_OBJ_FLAG_HIDDEN);
        if (recovery_btn) lv_obj_clear_flag(recovery_btn, LV_OBJ_FLAG_HIDDEN);
        ui_keyboard_hide();
    } else {
        if (pin_ta) lv_obj_clear_flag(pin_ta, LV_OBJ_FLAG_HIDDEN);
        if (unlock_btn) lv_obj_clear_flag(unlock_btn, LV_OBJ_FLAG_HIDDEN);
        if (recovery_btn) lv_obj_add_flag(recovery_btn, LV_OBJ_FLAG_HIDDEN);
    }
    if (recovery) {
        if (error_lbl) set_error("Storage data damaged - recovery required");
    } else {
        uint32_t wait = lock_cooldown_remaining_s();
        if (wait > 0) {
            set_cooldown_error(wait);
        } else if (s_cooldown_msg) {
            s_cooldown_msg = false;
            set_error("");
        }
    }
    if (hal_time_is_set()) {
        struct tm lt;
        hal_time_localtime(hal_time_now(), &lt);
        char tbuf[16], dbuf[32];
        ui_format_clock_12h(lt.tm_hour, lt.tm_min, tbuf, sizeof(tbuf));
        snprintf(dbuf, sizeof(dbuf), "%s %d %s %04d",
                 WEEKDAYS[lt.tm_wday % 7], lt.tm_mday,
                 MONTHS[lt.tm_mon % 12], lt.tm_year + 1900);
        lv_label_set_text(clock_lbl, tbuf);
        lv_label_set_text(date_lbl, dbuf);
    } else {
        lv_label_set_text(clock_lbl, "--:--");
        lv_label_set_text(date_lbl, "Clock not set");
    }

    refresh_attempt_warning();

    uint32_t n = g_app.locked_inbox_count;
    if (n == 0) {
        lv_label_set_text(waiting_lbl, "Locked - connections off");
        lv_obj_set_style_text_color(waiting_lbl, lv_color_hex(UI_COL_MUTED), 0);
    } else {
        app_capacity_t cap;
        app_capacity_get(APP_CAP_LOCKED_INBOX, &cap);
        char buf[96];
        bool full = app_capacity_is_full(&cap);
        bool near = app_capacity_near_full(&cap);
        if (full) {
            snprintf(buf, sizeof(buf),
                     "Locked inbox full (%u/%u) - unlock to clear",
                     (unsigned)n, (unsigned)cap.total);
            lv_obj_set_style_text_color(waiting_lbl, lv_color_hex(UI_COL_RED), 0);
        } else if (near) {
            snprintf(buf, sizeof(buf),
                     "Locked inbox %u/%u - unlock soon to clear",
                     (unsigned)n, (unsigned)cap.total);
            lv_obj_set_style_text_color(waiting_lbl, lv_color_hex(UI_COL_AMBER), 0);
        } else {
            snprintf(buf, sizeof(buf), "%u encrypted message%s waiting",
                     (unsigned)n, n == 1 ? "" : "s");
            lv_obj_set_style_text_color(waiting_lbl, lv_color_hex(UI_COL_AMBER), 0);
        }
        lv_label_set_long_mode(waiting_lbl, LV_LABEL_LONG_DOT);
        lv_obj_set_height(waiting_lbl, 16);
        lv_label_set_text(waiting_lbl, buf);
    }
}

void scr_lock_clear_input(void)
{
    s_cooldown_msg = false;
    clear_pin_entry();
    if (error_lbl) lv_label_set_text(error_lbl, "");
}

void scr_lock_tick(void)
{
    if (!g_app.locked || !clock_lbl) return;
    /* Rebuild labels once per second while a cooldown countdown is live;
     * otherwise only when the displayed minute, inbox count or failure
     * state changes. */
    uint32_t now = hal_get_ms();
    if (s_tick_have_last && now - s_tick_last_ms < 1000u) return;
    s_tick_last_ms = now;
    time_t minute = hal_time_now() / 60;
    uint32_t inbox = g_app.locked_inbox_count;
    uint32_t failed = lock_failed_attempts();
    bool live_cooldown = lock_cooldown_remaining_s() > 0;
    if (!live_cooldown && !s_cooldown_msg && s_tick_have_last &&
        minute == s_tick_last_minute && inbox == s_tick_last_inbox &&
        failed == s_tick_last_failed)
        return;
    s_tick_have_last = true;
    s_tick_last_minute = minute;
    s_tick_last_inbox = inbox;
    s_tick_last_failed = failed;
    scr_lock_refresh();
}

void scr_lock_destroy(void)
{
    if (g_app.screens[SCR_LOCK]) {
        ui_wipe_text_tree(g_app.screens[SCR_LOCK]);
        lv_obj_delete(g_app.screens[SCR_LOCK]);
        g_app.screens[SCR_LOCK] = NULL;
    }
    scr = NULL;
    clock_lbl = NULL;
    date_lbl = NULL;
    waiting_lbl = NULL;
    pin_ta = NULL;
    error_lbl = NULL;
    attempt_lbl = NULL;
    unlock_btn = NULL;
    recovery_btn = NULL;
    recovery_modal = NULL;
    recovery_error_lbl = NULL;
    s_cooldown_msg = false;
    s_tick_last_ms = 0;
    s_tick_last_minute = 0;
    s_tick_last_inbox = 0;
    s_tick_last_failed = 0;
    s_tick_have_last = false;
}
