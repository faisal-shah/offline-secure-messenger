#ifndef SCR_OUTBOX_H
#define SCR_OUTBOX_H

#include "../app.h"

void scr_outbox_create(void);
void scr_outbox_refresh(void);
void scr_outbox_refresh_if_active(void);
void scr_outbox_open(screen_id_t back_screen);

void scr_outbox_destroy(void);

#endif /* SCR_OUTBOX_H */
