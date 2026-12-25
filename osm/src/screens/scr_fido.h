#ifndef SCR_FIDO_H
#define SCR_FIDO_H

#include "../app.h"

void scr_fido_create(void);
void scr_fido_refresh(void);
void scr_fido_open(screen_id_t back);

void scr_fido_destroy(void);

#endif /* SCR_FIDO_H */
