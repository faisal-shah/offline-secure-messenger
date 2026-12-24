/* hal_storage_filebd.c — Desktop LittleFS storage using file-backed block device */
#include "hal/hal_storage.h"
#include "bd/lfs_filebd.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#define BLOCK_SIZE  4096
#define BLOCK_COUNT 256   /* 1 MB virtual flash */

static lfs_t lfs;
static lfs_filebd_t bd;
static struct lfs_config cfg;
static struct lfs_filebd_config bd_cfg;
static bool mounted;
static char backing_path[512] = "./osm_data.img";

bool hal_storage_init(const char *data_dir)
{
    if (mounted) return true;

    snprintf(backing_path, sizeof(backing_path), "%s/osm_data.img",
             data_dir ? data_dir : ".");

    memset(&bd_cfg, 0, sizeof(bd_cfg));
    bd_cfg.read_size   = 16;
    bd_cfg.prog_size   = 16;
    bd_cfg.erase_size  = BLOCK_SIZE;
    bd_cfg.erase_count = BLOCK_COUNT;

    memset(&cfg, 0, sizeof(cfg));
    cfg.context        = &bd;
    cfg.read           = lfs_filebd_read;
    cfg.prog           = lfs_filebd_prog;
    cfg.erase          = lfs_filebd_erase;
    cfg.sync           = lfs_filebd_sync;
    cfg.read_size      = 16;
    cfg.prog_size      = 16;
    cfg.block_size     = BLOCK_SIZE;
    cfg.block_count    = BLOCK_COUNT;
    cfg.cache_size     = 256;
    cfg.lookahead_size = 16;
    cfg.block_cycles   = 500;

    struct stat st;
    bool preexisting = (stat(backing_path, &st) == 0 && st.st_size > 0);

    int err = lfs_filebd_create(&cfg, backing_path, &bd_cfg);
    if (err) return false;

    err = lfs_mount(&lfs, &cfg);
    if (err) {
        if (preexisting) {
            fprintf(stderr,
                    "FATAL: corrupt LittleFS image (mount err %d); refusing to format\n",
                    err);
            lfs_filebd_destroy(&cfg);
            return false;
        }
        /* First use — format then mount */
        lfs_format(&lfs, &cfg);
        err = lfs_mount(&lfs, &cfg);
        if (err) {
            lfs_filebd_destroy(&cfg);
            return false;
        }
    }

    mounted = true;
    return true;
}

void hal_storage_deinit(void)
{
    if (!mounted) return;
    lfs_unmount(&lfs);
    lfs_filebd_destroy(&cfg);
    mounted = false;
}

lfs_t *hal_storage_get(void)
{
    return mounted ? &lfs : NULL;
}

hal_storage_erase_result_t hal_storage_erase_all(void)
{
    if (mounted) {
        /* Unlink while the fd is open so failure leaves the mounted filesystem
         * intact and usable; Linux allows unlinking an open backing file. */
        if (remove(backing_path) != 0 && errno != ENOENT)
            return HAL_STORAGE_ERASE_UNCHANGED;
        lfs_unmount(&lfs);
        lfs_filebd_destroy(&cfg);
        mounted = false;
        return HAL_STORAGE_ERASE_OK;
    }
    /* Recovery path: a corrupt/unmountable image can still be removed. */
    if (!backing_path[0]) return HAL_STORAGE_ERASE_UNCHANGED;
    struct stat st;
    if (stat(backing_path, &st) != 0)
        return HAL_STORAGE_ERASE_UNCHANGED;
    if (remove(backing_path) != 0 && errno != ENOENT)
        return HAL_STORAGE_ERASE_UNCHANGED;
    return HAL_STORAGE_ERASE_OK;
}

bool hal_storage_boot_recover(void)
{
    /* Desktop storage has no pending marker; erase is atomic via unlink. */
    return true;
}

bool hal_storage_get_usage(uint32_t *used_bytes, uint32_t *total_bytes)
{
    if (!mounted) return false;
    lfs_ssize_t blocks = lfs_fs_size(&lfs);
    if (blocks < 0) return false;
    if (used_bytes) *used_bytes = (uint32_t)blocks * BLOCK_SIZE;
    if (total_bytes) *total_bytes = (uint32_t)BLOCK_COUNT * BLOCK_SIZE;
    return true;
}
