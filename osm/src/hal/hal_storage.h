#ifndef HAL_STORAGE_H
#define HAL_STORAGE_H

#include "lfs.h"
#include <stdbool.h>

/* Initialize the storage subsystem (mount or format+mount).
 * data_dir: directory for the backing file (desktop) or ignored (MCU).
 * Returns true on success. */
bool hal_storage_init(const char *data_dir);

/* Unmount and clean up. */
void hal_storage_deinit(void);

/* Get the mounted LittleFS handle for direct lfs_file_* calls. */
lfs_t *hal_storage_get(void);

typedef enum {
    HAL_STORAGE_ERASE_OK = 0,       /* storage partition + NVS/config erased */
    HAL_STORAGE_ERASE_UNCHANGED,    /* precheck failed; storage still usable */
    HAL_STORAGE_ERASE_FAILED,       /* erase started and failed part-way */
} hal_storage_erase_result_t;

/* Destructively erase all persistent user/device storage managed by this HAL:
 * the internal LittleFS storage partition and NVS on firmware (NVS holds the
 * dev root key, clock and settings), or osm_data.img on desktop. Hardware
 * roots in eFuse are untouched. On firmware a pending-erase marker lets the
 * next boot finish an interrupted erase; call hal_storage_boot_recover() after
 * NVS init and before hal_storage_init(). Caller must reboot/exit after OK or
 * FAILED. */
hal_storage_erase_result_t hal_storage_erase_all(void);

/* Finish any interrupted factory erase before mounting the filesystem.
 * Returns true when there was nothing to recover or recovery verified the
 * erase and reinitialized NVS; false means the caller must fail closed
 * (refuse to mount/boot) and retry on a later reset. */
bool hal_storage_boot_recover(void);

/* Report filesystem usage in bytes (blocks allocated vs total blocks). */
bool hal_storage_get_usage(uint32_t *used_bytes, uint32_t *total_bytes);

#endif /* HAL_STORAGE_H */
