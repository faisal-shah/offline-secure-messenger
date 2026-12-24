#ifndef SCR_SAFE_H
#define SCR_SAFE_H

#include "lvgl.h"

/* Minimal no-storage/no-BLE safe mode shown after repeated abnormal resets.
 * Offers Retry (clear crash count + restart) or confirmed Erase all data
 * (internal storage/NVS; microSD and eFuse keys untouched). */
lv_obj_t *scr_safe_create(void);

#endif /* SCR_SAFE_H */
