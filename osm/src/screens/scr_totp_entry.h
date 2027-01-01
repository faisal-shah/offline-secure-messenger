#ifndef SCR_TOTP_ENTRY_H
#define SCR_TOTP_ENTRY_H

#include "../app.h"

void scr_totp_entry_create(void);
void scr_totp_entry_refresh(void);
void scr_totp_entry_tick(void);
bool scr_totp_entry_open(uint32_t entry_id);
bool scr_totp_entry_open_ex(uint32_t entry_id, bool edit_mode);
uint32_t scr_totp_entry_current_id(bool *editing);
void scr_totp_entry_leave(void);

void scr_totp_entry_destroy(void);

#endif /* SCR_TOTP_ENTRY_H */
