#ifndef SCR_TIME_H
#define SCR_TIME_H

#include "../app.h"

void scr_time_create(void);
void scr_time_refresh(void);
bool scr_time_is_editing(void);
void scr_time_open(screen_id_t back_screen);
void scr_time_leave(void);

void scr_time_destroy(void);

#endif /* SCR_TIME_H */
