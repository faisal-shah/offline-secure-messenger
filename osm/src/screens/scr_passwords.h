#ifndef SCR_PASSWORDS_H
#define SCR_PASSWORDS_H

#include "../app.h"

void scr_passwords_create(void);
void scr_passwords_refresh(void);
void scr_passwords_open(screen_id_t back);
void scr_passwords_leave(void);

void scr_passwords_destroy(void);

#endif /* SCR_PASSWORDS_H */
