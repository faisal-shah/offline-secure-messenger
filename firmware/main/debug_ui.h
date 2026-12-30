#ifndef DEBUG_UI_H
#define DEBUG_UI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Debug-only USB-Serial/JTAG touch-injection console (CONFIG_OSM_DEBUG_UI).
 * Created under the LVGL port lock during app boot, then started after the
 * lock is released so the serial reader task is independent of LVGL. */
void debug_ui_lvgl_init(void);
void debug_ui_start(void);
/* Drain one queued console command from the app/LVGL tick. */
void debug_ui_poll(void);

/* Handle one CMD: line synchronously on the app/LVGL task (used by the
 * dev-only USB-OTG composite debug CDC interface). The returned response
 * pointer stays valid until the next call. */
bool debug_ui_handle_cdc_line(const char *line, const char **response,
                              size_t *response_len, bool *reboot_out);

/* Busy-overlay hooks used by ui_common.c when OSM_DEBUG_UI is defined. */
void debug_ui_busy_show(const char *label, bool has_progress);
void debug_ui_busy_progress(uint32_t pct);
void debug_ui_busy_set_label(const char *label);
void debug_ui_busy_hide(void);

#ifdef __cplusplus
}
#endif

#endif /* DEBUG_UI_H */
