/*
 * LittleFS on the ESP32-S3 SPI flash "storage" data partition.
 * Uses the same lfs.c / lfs_util.c shipped in osm/littlefs, with a block
 * device backend that calls esp_partition_read/write/erase_range.
 */
#include "hal/hal_storage.h"
#include "hal/hal_log.h"

#include "esp_partition.h"
#include <stdio.h>
#include <string.h>

#define BLOCK_SIZE  4096
#define PART_LABEL  "storage"

static lfs_t s_lfs;
static const esp_partition_t *s_part;
static struct lfs_config s_cfg;
static bool s_mounted;

static int bd_read(const struct lfs_config *c, lfs_block_t block,
                   lfs_off_t off, void *buffer, lfs_size_t size)
{
    size_t addr = (size_t)block * c->block_size + off;
    esp_err_t err = esp_partition_read(s_part, addr, buffer, size);
    return (err == ESP_OK) ? 0 : LFS_ERR_IO;
}

static int bd_prog(const struct lfs_config *c, lfs_block_t block,
                   lfs_off_t off, const void *buffer, lfs_size_t size)
{
    size_t addr = (size_t)block * c->block_size + off;
    esp_err_t err = esp_partition_write(s_part, addr, buffer, size);
    return (err == ESP_OK) ? 0 : LFS_ERR_IO;
}

static int bd_erase(const struct lfs_config *c, lfs_block_t block)
{
    size_t addr = (size_t)block * c->block_size;
    esp_err_t err = esp_partition_erase_range(s_part, addr, c->block_size);
    return (err == ESP_OK) ? 0 : LFS_ERR_IO;
}

static int bd_sync(const struct lfs_config *c)
{
    (void)c;
    return 0;
}

static bool partition_is_erased(void)
{
    uint8_t buf[256];
    size_t off = 0;
    while (off < s_part->size) {
        size_t n = s_part->size - off;
        if (n > sizeof(buf)) n = sizeof(buf);
        if (esp_partition_read(s_part, off, buf, n) != ESP_OK)
            return false;
        for (size_t i = 0; i < n; i++) {
            if (buf[i] != 0xFF) return false;
        }
        off += n;
    }
    return true;
}

bool hal_storage_init(const char *data_dir)
{
    (void)data_dir;
    if (s_mounted) return true;

    s_part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                      ESP_PARTITION_SUBTYPE_ANY, PART_LABEL);
    if (!s_part) {
        hal_log("Storage", "FATAL: storage partition not found");
        return false;
    }
    if (s_part->size < BLOCK_SIZE) {
        hal_log("Storage", "FATAL: storage partition too small");
        return false;
    }

    memset(&s_cfg, 0, sizeof(s_cfg));
    s_cfg.read           = bd_read;
    s_cfg.prog           = bd_prog;
    s_cfg.erase          = bd_erase;
    s_cfg.sync           = bd_sync;
    s_cfg.read_size      = 16;
    s_cfg.prog_size      = 16;
    s_cfg.block_size     = BLOCK_SIZE;
    s_cfg.block_count    = s_part->size / BLOCK_SIZE;
    s_cfg.cache_size     = 256;
    s_cfg.lookahead_size = 16;
    s_cfg.block_cycles   = 500;

    int err = lfs_mount(&s_lfs, &s_cfg);
    if (err != 0) {
        if (!partition_is_erased()) {
            char msg[64];
            snprintf(msg, sizeof(msg),
                     "FATAL: corrupt LittleFS (mount err %d); refusing to format", err);
            hal_log("Storage", msg);
            return false;
        }
        err = lfs_format(&s_lfs, &s_cfg);
        if (err != 0) {
            char msg[48];
            snprintf(msg, sizeof(msg), "format failed (%d)", err);
            hal_log("Storage", msg);
            return false;
        }
        err = lfs_mount(&s_lfs, &s_cfg);
        if (err != 0) {
            char msg[48];
            snprintf(msg, sizeof(msg), "mount after format failed (%d)", err);
            hal_log("Storage", msg);
            return false;
        }
        hal_log("Storage", "LittleFS formatted and mounted");
    } else {
        hal_log("Storage", "LittleFS mounted");
    }

    s_mounted = true;
    return true;
}

void hal_storage_deinit(void)
{
    if (!s_mounted) return;
    lfs_unmount(&s_lfs);
    s_mounted = false;
}

lfs_t *hal_storage_get(void)
{
    return s_mounted ? &s_lfs : NULL;
}

bool hal_storage_get_usage(uint32_t *used_bytes, uint32_t *total_bytes)
{
    if (!s_mounted || !s_part) return false;
    lfs_ssize_t blocks = lfs_fs_size(&s_lfs);
    if (blocks < 0) return false;
    if (used_bytes) *used_bytes = (uint32_t)blocks * BLOCK_SIZE;
    if (total_bytes) *total_bytes = (uint32_t)s_part->size;
    return true;
}
