#ifndef UI_COMMON_H
#define UI_COMMON_H

#include "lvgl.h"
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <time.h>

/* Layout metrics for the 320x480 portrait capacitive-touch panel. */
#define UI_STATUS_H   32
#define UI_HEADER_H   48
#define UI_TAB_H      56
#define UI_KB_H       208
#define UI_ROW_H      68

/* Shared palette */
#define UI_COL_BG         0x1A1A2E
#define UI_COL_PANEL      0x16213E
#define UI_COL_CARD       0x0F3460
#define UI_COL_PRIMARY    0x00B0FF
#define UI_COL_GREEN      0x00C853
#define UI_COL_GREEN_TXT  0x00E676
#define UI_COL_RED        0xFF1744
#define UI_COL_AMBER      0xFF9100
#define UI_COL_YELLOW     0xFFD600
#define UI_COL_MUTED      0x99A5B5
#define UI_COL_INPUT_BG   0x0D1117

/* Enforce tap semantics on a pointer input device: a click fires only when
 * the finger stays within UI_TAP_SLOP_PX of the touch-down point and releases
 * on the same widget. Swipes, drags and releases elsewhere do not activate
 * buttons. Safe to call more than once per device. */
void ui_touch_guard_attach(lv_indev_t *indev);

/* Global bottom-edge swipe-up gesture: a pointer press starting within
 * UI_HOME_SWIPE_EDGE_PX of the bottom edge and moving up at least
 * UI_HOME_SWIPE_MIN_DY px (mostly vertical) calls the registered callback on
 * release. Wired to every pointer device by ui_touch_guard_attach(). */
#define UI_HOME_SWIPE_EDGE_PX 28
#define UI_HOME_SWIPE_MIN_DY  80
typedef void (*ui_home_swipe_cb_t)(void);
void ui_home_swipe_set_callback(ui_home_swipe_cb_t cb);
/* Snapshot whether an overlay/modal/busy/prompt blocks Home navigation at
 * touch-down; evaluated again when the callback fires. */
typedef bool (*ui_home_swipe_blocked_t)(void);
void ui_home_swipe_set_blocked_cb(ui_home_swipe_blocked_t cb);

/* Object names are a test/debug affordance (touch harness + dev serial
 * console). Production firmware compiles the setters to no-ops so the name
 * strings and per-object name storage/allocations disappear. */
#if !defined(OSM_MCU_BUILD) || defined(OSM_DEBUG_UI)
#define UI_OBJ_NAMES 1
#else
#define UI_OBJ_NAMES 0
#endif
#if UI_OBJ_NAMES
/* Set an object name. The pointer is stored without copying, so name must
 * point to static storage (string literals). Use ui_set_name_fmt for dynamic
 * names. */
void ui_set_name(lv_obj_t *obj, const char *name);
void ui_set_name_fmt(lv_obj_t *obj, const char *fmt, ...);
#else
#define ui_set_name(obj, name) ((void)0)
#define ui_set_name_fmt(obj, ...) ((void)0)
#endif
/* Overwrite label/textarea text buffers in place with mask chars (for
 * clearing sensitive UI state before rebuilding or locking). */
void ui_wipe_text_tree(lv_obj_t *root);

/* Convenience widget factories */
lv_obj_t *ui_button_create(lv_obj_t *parent, const char *text,
                           int32_t w, int32_t h, uint32_t bg_color,
                           lv_event_cb_t cb, void *user_data);
void ui_button_set_font(lv_obj_t *btn, const lv_font_t *font);
void ui_button_set_text(lv_obj_t *btn, const char *text);
lv_obj_t *ui_icon_button_create(lv_obj_t *parent, const char *symbol,
                                int32_t w, int32_t h, uint32_t bg_color,
                                lv_event_cb_t cb, void *user_data,
                                const char *name);
lv_obj_t *ui_textarea_create(lv_obj_t *parent, int32_t w, int32_t h,
                             const char *placeholder, const char *name);

/* Format a device-clock timestamp for compact UI labels:
 * same local day -> "HH:MM", same year -> "D Mon HH:MM", older -> "D Mon YYYY".
 * Returns an empty string for unset/zero timestamps. */
void ui_format_timestamp(time_t ts, char *out, size_t out_len);

/* Shared status bar — notification badges, host/connection indicator,
 * clock, compact battery gauge and microSD glyph.
 * Returns the bar container (UI_STATUS_H high). Parent should be the screen root. */
lv_obj_t *ui_status_bar_create(lv_obj_t *parent);

/* Update the status bar indicators (CA count, storage, pending keys).
 * Call from each screen's refresh function. */
void ui_status_bar_refresh(lv_obj_t *bar);
void ui_status_bar_refresh_all(void);

/* Bottom tab bar — Contacts | Inbox. active_tab: 0=Contacts, 1=Inbox.
 * Returns the bar container (UI_TAB_H high). */
lv_obj_t *ui_tab_bar_create(lv_obj_t *parent, int active_tab);

/* Update the inbox unread badge on a tab bar. */
void ui_tab_bar_refresh(lv_obj_t *bar);

/* Header row (UI_HEADER_H high) below the status bar with a centred title.
 * Screens add their own buttons on top of it. */
lv_obj_t *ui_header_create(lv_obj_t *parent, const char *title);
lv_obj_t *ui_back_button_create(lv_obj_t *header, lv_event_cb_t cb);

/* Modal overlay helpers: full-screen dimmed backdrop that swallows touches. */
lv_obj_t *ui_modal_create(lv_obj_t *parent);
int ui_modal_visible_count(void);
void ui_modal_hide_all(void);
void ui_modal_open(lv_obj_t *overlay);
void ui_modal_close(lv_obj_t *overlay);
lv_obj_t *ui_modal_card(lv_obj_t *overlay, int32_t w, int32_t h, int32_t y);

/* Full-screen transparent touch catcher shown while the display is off.
 * The first touch wakes the screen through app_note_activity() and is
 * consumed so it cannot activate an underlying widget. */
void ui_wake_overlay_init(void);
void ui_wake_overlay_show(bool show);
bool ui_wake_overlay_is_visible(void);

/* Blocking-operation feedback on lv_layer_top(). Shows a dimmed backdrop
 * that swallows touches so slow crypto/flash work cannot receive stray taps.
 * ui_busy_show_progress() adds a progress bar driven by
 * ui_busy_progress() (signature matches lock_progress_cb_t). */
void ui_busy_show(const char *message);
void ui_busy_show_progress(const char *message);
void ui_busy_progress(uint32_t done, uint32_t total, void *ctx);

/* Update the busy overlay's message/step label while keeping the current
 * progress bar value (used for multi-step storage operations). */
void ui_busy_set_message(const char *message);
void ui_busy_hide(void);
bool ui_busy_is_visible(void);

/* On-screen keyboard (shared, lives on lv_layer_top(), hidden by default).
 * The device is touch-only, so every textarea must be attached with
 * ui_textarea_attach() to open the keyboard when tapped. */
void ui_keyboard_init(void);
void ui_textarea_attach(lv_obj_t *ta);
void ui_textarea_set_numeric(lv_obj_t *ta, bool numeric);
void ui_keyboard_show(lv_obj_t *ta);
void ui_keyboard_hide(void);
bool ui_keyboard_is_visible(void);
lv_obj_t *ui_keyboard_get(void);
lv_obj_t *ui_keyboard_get_textarea(void);

typedef void (*ui_kb_visibility_cb_t)(bool visible);
void ui_keyboard_set_visibility_cb(ui_kb_visibility_cb_t cb);

#endif /* UI_COMMON_H */
