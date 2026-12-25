#ifndef SCR_SD_H
#define SCR_SD_H

#include "../app.h"

void scr_sd_create(void);
void scr_sd_refresh(void);
void scr_sd_open(screen_id_t back_screen);

void scr_sd_destroy(void);

#endif /* SCR_SD_H */
