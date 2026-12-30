#ifndef SCR_NEARBY_H
#define SCR_NEARBY_H

#include "../app.h"
#include "../peer.h"

void scr_nearby_create(void);
void scr_nearby_refresh(void);
void scr_nearby_tick(void);
void scr_nearby_leave(void);
void scr_nearby_destroy(void);
/* Keep the global nearby-request prompt in sync; hide on lock. */
void scr_nearby_prompt_sync(void);
void scr_nearby_prompt_hide(void);

#endif /* SCR_NEARBY_H */
