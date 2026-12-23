#ifndef SCR_UPDATE_H
#define SCR_UPDATE_H

#include <stdbool.h>
#include <stdint.h>

/* Top-layer firmware-update prompt/progress/result modal. */
void scr_update_create(void);
void scr_update_show_prompt(const char *host, const char *version,
                            const char *build, const char *size_text,
                            const char *board);
void scr_update_show_progress(const char *stage, const char *detail, int pct);
void scr_update_set_progress(const char *stage, const char *detail, int pct);
void scr_update_show_error(const char *message);
void scr_update_show_installed(const char *detail);
void scr_update_set_installed_detail(const char *detail);
void scr_update_hide(void);
bool scr_update_is_active(void);

#endif /* SCR_UPDATE_H */
