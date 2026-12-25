#ifndef SCR_TOTP_H
#define SCR_TOTP_H

#include "../app.h"

void scr_totp_create(void);
void scr_totp_refresh(void);
void scr_totp_tick(void);
void scr_totp_open(screen_id_t back);
void scr_totp_leave(void);

void scr_totp_destroy(void);

#endif /* SCR_TOTP_H */
