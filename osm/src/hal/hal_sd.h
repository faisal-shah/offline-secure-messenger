#ifndef HAL_SD_H
#define HAL_SD_H

#include <stdbool.h>
#include <stdint.h>

typedef void (*hal_sd_progress_cb_t)(uint32_t pct, const char *step, void *ctx);

/* Mount the microSD card if present (existing FAT32 volume). Desktop emulates
 * it with ./sdcard (set OSM_SD_DISABLE=1 to test without a card). */
bool hal_sd_mount(void);
void hal_sd_unmount(void);
bool hal_sd_is_mounted(void);
const char *hal_sd_root(void);
bool hal_sd_get_usage(uint64_t *total_bytes, uint64_t *free_bytes);

/* Format the inserted card as FAT32 and leave it mounted. Destructive: erases
 * the card's filesystem. Calls progress steps so the UI can show multi-step
 * progress. Returns false if no usable card is present or format fails. */
bool hal_sd_format(hal_sd_progress_cb_t cb, void *ctx);

#endif /* HAL_SD_H */
