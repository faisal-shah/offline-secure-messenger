#ifndef HAL_SD_H
#define HAL_SD_H

#include <stdbool.h>
#include <stdint.h>

/* Mount the microSD card if present. Desktop emulates it with ./sdcard
 * (set OSM_SD_DISABLE=1 to test without a card). */
bool hal_sd_mount(void);
void hal_sd_unmount(void);
bool hal_sd_is_mounted(void);
const char *hal_sd_root(void);
bool hal_sd_get_usage(uint64_t *total_bytes, uint64_t *free_bytes);

#endif /* HAL_SD_H */
