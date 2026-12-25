#ifndef SCR_LOCK_H
#define SCR_LOCK_H

#include "../app.h"

void scr_lock_create(void);
void scr_lock_refresh(void);
void scr_lock_clear_input(void);
void scr_lock_tick(void);

void scr_lock_destroy(void);

#endif /* SCR_LOCK_H */
