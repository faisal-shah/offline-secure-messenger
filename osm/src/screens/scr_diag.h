#ifndef SCR_DIAG_H
#define SCR_DIAG_H

#include "../app.h"

void scr_diag_create(void);
void scr_diag_refresh(void);
void scr_diag_open(screen_id_t back_screen);
void scr_diag_tick(void);

void scr_diag_destroy(void);

#endif /* SCR_DIAG_H */
