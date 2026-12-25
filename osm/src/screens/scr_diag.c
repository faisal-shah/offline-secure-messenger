/**
 * Diagnostics screen — firmware version/build, reset reason, uptime,
 * heap/PSRAM/flash usage and per-task stack high-water marks.
 */
#include "scr_diag.h"
#include "scr_hosts.h"
#include "scr_contacts.h"
#include "scr_time.h"
#include "ui_common.h"
#include "../app.h"
#include "../version.h"
#include "../hal/hal_diag.h"
#include "../hal/hal_time.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *status_bar;
static lv_obj_t *fw_lbl;
static lv_obj_t *built_lbl;
static lv_obj_t *reset_lbl;
static lv_obj_t *uptime_lbl;
static lv_obj_t *heap_lbl;
static lv_obj_t *psram_lbl;
static lv_obj_t *flash_lbl;
static lv_obj_t *battery_lbl;
static lv_obj_t *battery_note;
static lv_obj_t *capacity_title;
static lv_obj_t *capacity_lbls[APP_CAP_COUNT];
static lv_obj_t *capacity_warning;
static lv_obj_t *tasks_title;
static lv_obj_t *task_lbls[HAL_DIAG_MAX_TASKS];
static lv_obj_t *host_note;
static bool s_static_labels_set;
static screen_id_t back_screen = SCR_HOSTS;

static void label_set_if_changed(lv_obj_t *lbl, const char *text)
{
    if (!lbl || !text) return;
    const char *cur = lv_label_get_text(lbl);
    if (cur && strcmp(cur, text) == 0) return;
    lv_label_set_text(lbl, text);
}

static void label_set_color_hex(lv_obj_t *lbl, uint32_t hex)
{
    if (!lbl) return;
    lv_color_t color = lv_color_hex(hex);
    if (lv_color_eq(lv_obj_get_style_text_color(lbl, 0), color)) return;
    lv_obj_set_style_text_color(lbl, color, 0);
}

static void label_show_if_needed(lv_obj_t *lbl, bool show)
{
    if (!lbl) return;
    bool hidden = lv_obj_has_flag(lbl, LV_OBJ_FLAG_HIDDEN);
    if (show && hidden) lv_obj_clear_flag(lbl, LV_OBJ_FLAG_HIDDEN);
    else if (!show && !hidden) lv_obj_add_flag(lbl, LV_OBJ_FLAG_HIDDEN);
}

static void fmt_bytes(uint32_t bytes, char *out, size_t out_len)
{
    if (bytes >= 1024u * 1024u)
        snprintf(out, out_len, "%.2f MB", (double)bytes / (1024.0 * 1024.0));
    else if (bytes >= 1024u)
        snprintf(out, out_len, "%.1f KB", (double)bytes / 1024.0);
    else
        snprintf(out, out_len, "%u B", (unsigned)bytes);
}

static void back_cb(lv_event_t *e)
{
    (void)e;
    screen_id_t target = back_screen;
    if (target == SCR_DIAG) target = SCR_HOSTS;
    app_navigate_to(target);
    app_refresh_screen(target);
}

static lv_obj_t *section_card(lv_obj_t *parent, int32_t h)
{
    lv_obj_t *card = lv_obj_create(parent);
    lv_obj_set_size(card, 300, h);
    lv_obj_set_style_bg_color(card, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_radius(card, 10, 0);
    lv_obj_set_style_border_width(card, 0, 0);
    lv_obj_set_style_pad_all(card, 10, 0);
    lv_obj_set_style_pad_row(card, 4, 0);
    lv_obj_set_layout(card, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(card, LV_FLEX_FLOW_COLUMN);
    lv_obj_remove_flag(card, LV_OBJ_FLAG_SCROLLABLE);
    return card;
}

static lv_obj_t *make_label(lv_obj_t *parent, const lv_font_t *font,
                            uint32_t color, const char *name)
{
    lv_obj_t *l = lv_label_create(parent);
    lv_label_set_text(l, "");
    lv_obj_set_style_text_color(l, lv_color_hex(color), 0);
    lv_obj_set_style_text_font(l, font, 0);
    lv_obj_set_width(l, 280);
    lv_label_set_long_mode(l, LV_LABEL_LONG_WRAP);
    if (name) ui_set_name(l, name);
    return l;
}

void scr_diag_create(void)
{
    lv_obj_t *scr = lv_obj_create(NULL);
    g_app.screens[SCR_DIAG] = scr;
    lv_obj_set_style_bg_color(scr, lv_color_hex(UI_COL_BG), 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(scr, "screen_diag");

    status_bar = ui_status_bar_create(scr);
    lv_obj_t *header = ui_header_create(scr, "Diagnostics");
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
    ui_set_name(body, "diag_body");

    lv_obj_t *c1 = section_card(body, 124);
    fw_lbl = make_label(c1, &lv_font_montserrat_16, UI_COL_PRIMARY, "diag_fw");
    built_lbl = make_label(c1, &lv_font_montserrat_12, UI_COL_MUTED, "diag_built");
    reset_lbl = make_label(c1, &lv_font_montserrat_14, 0xFFFFFF, "diag_reset");
    uptime_lbl = make_label(c1, &lv_font_montserrat_14, 0xFFFFFF, "diag_uptime");

    lv_obj_t *c2 = section_card(body, 112);
    heap_lbl = make_label(c2, &lv_font_montserrat_12, 0xFFFFFF, "diag_heap");
    psram_lbl = make_label(c2, &lv_font_montserrat_12, 0xFFFFFF, "diag_psram");
    flash_lbl = make_label(c2, &lv_font_montserrat_12, 0xFFFFFF, "diag_flash");

    lv_obj_t *batt_card = section_card(body, 62);
    battery_lbl = make_label(batt_card, &lv_font_montserrat_14, 0xFFFFFF,
                             "diag_battery");
    battery_note = make_label(batt_card, &lv_font_montserrat_12,
                              UI_COL_MUTED, "diag_battery_note");
    lv_label_set_text(battery_note, "GPIO8 ADC; charging state unavailable");

    lv_obj_t *cap_card = lv_obj_create(body);
    lv_obj_set_size(cap_card, 300, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_color(cap_card, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_radius(cap_card, 10, 0);
    lv_obj_set_style_border_width(cap_card, 0, 0);
    lv_obj_set_style_pad_all(cap_card, 10, 0);
    lv_obj_set_style_pad_row(cap_card, 3, 0);
    lv_obj_set_layout(cap_card, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(cap_card, LV_FLEX_FLOW_COLUMN);
    lv_obj_remove_flag(cap_card, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(cap_card, "diag_capacity_card");

    capacity_title = make_label(cap_card, &lv_font_montserrat_14,
                                UI_COL_PRIMARY, "diag_capacity_title");
    capacity_warning = make_label(cap_card, &lv_font_montserrat_12,
                                  UI_COL_AMBER, "diag_capacity_warning");
    lv_obj_add_flag(capacity_warning, LV_OBJ_FLAG_HIDDEN);
    for (int i = 0; i < APP_CAP_COUNT; i++) {
        capacity_lbls[i] = make_label(cap_card, &lv_font_montserrat_12,
                                      0xFFFFFF, NULL);
        ui_set_name_fmt(capacity_lbls[i], "diag_capacity:%d", i);
    }

    lv_obj_t *c3 = lv_obj_create(body);
    lv_obj_set_size(c3, 300, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_color(c3, lv_color_hex(UI_COL_PANEL), 0);
    lv_obj_set_style_radius(c3, 10, 0);
    lv_obj_set_style_border_width(c3, 0, 0);
    lv_obj_set_style_pad_all(c3, 10, 0);
    lv_obj_set_style_pad_row(c3, 3, 0);
    lv_obj_set_layout(c3, LV_LAYOUT_FLEX);
    lv_obj_set_flex_flow(c3, LV_FLEX_FLOW_COLUMN);
    lv_obj_remove_flag(c3, LV_OBJ_FLAG_SCROLLABLE);
    ui_set_name(c3, "diag_tasks_card");

    tasks_title = make_label(c3, &lv_font_montserrat_14, UI_COL_PRIMARY, "diag_tasks_title");
    host_note = make_label(c3, &lv_font_montserrat_12, UI_COL_MUTED, "diag_tasks_note");
    for (int i = 0; i < HAL_DIAG_MAX_TASKS; i++) {
        task_lbls[i] = make_label(c3, &lv_font_montserrat_12, 0xCCCCCC, NULL);
        ui_set_name_fmt(task_lbls[i], "diag_task:%d", i);
        lv_obj_add_flag(task_lbls[i], LV_OBJ_FLAG_HIDDEN);
    }
}

void scr_diag_refresh(void)
{
    if (!status_bar) return;
    ui_status_bar_refresh(status_bar);

    hal_diag_stats_t d;
    hal_diag_get(&d);
    if (!s_static_labels_set) {
        lv_label_set_text_fmt(fw_lbl, "OSM v%s  (%s)",
                              osm_get_version(), osm_get_build_id());
        lv_label_set_text_fmt(built_lbl, "Built %s", osm_get_build_date());
        lv_label_set_text_fmt(reset_lbl, "Reset: %s", d.reset_reason);
        s_static_labels_set = true;
    }
    char b1[32], b2[32], b3[32], line[192];
    uint32_t days = d.uptime_s / 86400u;
    uint32_t rem = d.uptime_s % 86400u;
    snprintf(line, sizeof(line), "Uptime: %ud %02u:%02u:%02u",
             (unsigned)days, (unsigned)(rem / 3600u),
             (unsigned)((rem / 60u) % 60u), (unsigned)(rem % 60u));
    label_set_if_changed(uptime_lbl, line);

    fmt_bytes(d.heap_free, b1, sizeof(b1));
    fmt_bytes(d.heap_total, b2, sizeof(b2));
    fmt_bytes(d.heap_min_free, b3, sizeof(b3));
    snprintf(line, sizeof(line), "Heap %s free / %s\nMin free %s",
             b1, b2, b3);
    label_set_if_changed(heap_lbl, line);

    if (d.psram_total > 0) {
        fmt_bytes(d.psram_free, b1, sizeof(b1));
        fmt_bytes(d.psram_total, b2, sizeof(b2));
        snprintf(line, sizeof(line), "PSRAM %s free / %s", b1, b2);
        label_set_if_changed(psram_lbl, line);
        label_show_if_needed(psram_lbl, true);
    } else {
        label_show_if_needed(psram_lbl, false);
    }

    if (d.app_total > 0 || d.storage_total > 0) {
        fmt_bytes(d.storage_used, b1, sizeof(b1));
        fmt_bytes(d.storage_total, b2, sizeof(b2));
        if (d.app_total > 0) {
            fmt_bytes(d.app_used, b3, sizeof(b3));
            char app_total[32];
            fmt_bytes(d.app_total, app_total, sizeof(app_total));
            snprintf(line, sizeof(line),
                     "Flash app %s / %s\nStorage %s / %s",
                     b3, app_total, b1, b2);
        } else {
            snprintf(line, sizeof(line), "Flash storage %s / %s", b1, b2);
        }
        label_set_if_changed(flash_lbl, line);
    } else {
        label_set_if_changed(flash_lbl, "Flash usage unavailable");
    }

    if (g_app.battery_valid) {
        snprintf(line, sizeof(line), "Battery: %u%%  %u.%02u V",
                 (unsigned)g_app.battery_pct,
                 (unsigned)(g_app.battery_mv / 1000u),
                 (unsigned)((g_app.battery_mv % 1000u) / 10u));
        label_set_if_changed(battery_lbl, line);
        label_set_if_changed(battery_note,
            app_battery_is_low()
                ? "Low battery; GPIO8 ADC; charging unavailable"
                : "GPIO8 ADC; charging state unavailable");
    } else {
        label_set_if_changed(battery_lbl, "Battery: not detected");
        label_set_if_changed(battery_note,
                             "GPIO8 ADC; charging state unavailable");
    }

    if (capacity_title) {
        char ws[320];
        bool any_warn = app_capacity_warning_summary(ws, sizeof(ws));
        if (any_warn) {
            label_set_if_changed(capacity_warning, ws);
            label_set_color_hex(capacity_warning,
                app_capacity_any_full() ? UI_COL_RED : UI_COL_AMBER);
            label_show_if_needed(capacity_warning, true);
        } else {
            label_show_if_needed(capacity_warning, false);
        }
        for (int i = 0; i < APP_CAP_COUNT; i++) {
            app_capacity_t cap;
            app_capacity_get((app_capacity_id_t)i, &cap);
            bool full = app_capacity_is_full(&cap);
            bool near = app_capacity_near_full(&cap);
            uint32_t left = cap.total > cap.used ? cap.total - cap.used : 0;
            if (full)
                snprintf(line, sizeof(line), "%s %u/%u FULL - %s",
                         cap.name, (unsigned)cap.used, (unsigned)cap.total,
                         cap.cleanup_hint);
            else if (near)
                snprintf(line, sizeof(line), "%s %u/%u (%u left) - %s",
                         cap.name, (unsigned)cap.used, (unsigned)cap.total,
                         (unsigned)left, cap.cleanup_hint);
            else
                snprintf(line, sizeof(line), "%s %u/%u (%u left)",
                         cap.name, (unsigned)cap.used, (unsigned)cap.total,
                         (unsigned)left);
            label_set_if_changed(capacity_lbls[i], line);
            label_set_color_hex(capacity_lbls[i],
                full ? UI_COL_RED : near ? UI_COL_AMBER : 0xFFFFFF);
        }
    }

    snprintf(line, sizeof(line), "Tasks (%u)", (unsigned)d.task_count);
    label_set_if_changed(tasks_title, line);
    bool simulator_host = (d.task_count == 1 && d.tasks[0].stack_free == 0 &&
                           strcmp(d.tasks[0].name, "host") == 0);
    if (simulator_host) {
        label_set_if_changed(host_note,
            "Task stack stats are available on hardware.");
        label_show_if_needed(host_note, true);
    } else {
        label_show_if_needed(host_note, false);
    }
    for (int i = 0; i < HAL_DIAG_MAX_TASKS; i++) {
        bool show = !simulator_host && (uint32_t)i < d.task_count;
        if (show) {
            hal_diag_task_t *t = &d.tasks[i];
            if (t->stack_total > 0) {
                fmt_bytes(t->stack_free, b1, sizeof(b1));
                fmt_bytes(t->stack_total, b2, sizeof(b2));
                snprintf(line, sizeof(line), "%s  p%u  %s free / %s",
                         t->name, (unsigned)t->priority, b1, b2);
            } else {
                fmt_bytes(t->stack_free, b1, sizeof(b1));
                snprintf(line, sizeof(line), "%s  p%u  min free %s",
                         t->name, (unsigned)t->priority, b1);
            }
            label_set_if_changed(task_lbls[i], line);
        }
        label_show_if_needed(task_lbls[i], show);
    }
}

void scr_diag_tick(void)
{
    if (g_app.current_screen != SCR_DIAG) return;
    static uint32_t last_ms;
    uint32_t now = hal_get_ms();
    if (now - last_ms >= 1000u) {
        last_ms = now;
        scr_diag_refresh();
    }
}

void scr_diag_open(screen_id_t back)
{
    if (back != SCR_DIAG) back_screen = back;
    scr_diag_refresh();
    app_navigate_to(SCR_DIAG);
    scr_diag_refresh();
}

void scr_diag_destroy(void)
{
    if (g_app.screens[SCR_DIAG]) {
        ui_wipe_text_tree(g_app.screens[SCR_DIAG]);
        lv_obj_delete(g_app.screens[SCR_DIAG]);
        g_app.screens[SCR_DIAG] = NULL;
    }
    status_bar = NULL;
    fw_lbl = NULL;
    built_lbl = NULL;
    reset_lbl = NULL;
    uptime_lbl = NULL;
    heap_lbl = NULL;
    psram_lbl = NULL;
    flash_lbl = NULL;
    battery_lbl = NULL;
    battery_note = NULL;
    capacity_title = NULL;
    capacity_warning = NULL;
    memset(capacity_lbls, 0, sizeof(capacity_lbls));
    tasks_title = NULL;
    memset(task_lbls, 0, sizeof(task_lbls));
    host_note = NULL;
    s_static_labels_set = false;
}
