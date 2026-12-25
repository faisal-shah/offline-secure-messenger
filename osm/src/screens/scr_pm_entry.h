#ifndef SCR_PM_ENTRY_H
#define SCR_PM_ENTRY_H

#include "../app.h"

void scr_pm_entry_create(void);
void scr_pm_entry_refresh(void);
void scr_pm_entry_open(uint32_t entry_id, bool edit_mode);
void scr_pm_entry_leave(void);

void scr_pm_entry_destroy(void);

#endif /* SCR_PM_ENTRY_H */
