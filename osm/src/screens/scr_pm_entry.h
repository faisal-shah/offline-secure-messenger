#ifndef SCR_PM_ENTRY_H
#define SCR_PM_ENTRY_H

#include "../app.h"

void scr_pm_entry_create(void);
void scr_pm_entry_refresh(void);
bool scr_pm_entry_open(uint32_t entry_id, bool edit_mode);
uint32_t scr_pm_entry_current_id(bool *editing);
void scr_pm_entry_leave(void);

void scr_pm_entry_destroy(void);

#endif /* SCR_PM_ENTRY_H */
