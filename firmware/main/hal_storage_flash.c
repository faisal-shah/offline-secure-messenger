/*
 * LittleFS on the ESP32-S3 SPI flash "storage" data partition.
 * Uses the same lfs.c / lfs_util.c shipped in osm/littlefs, with a block
 * device backend that calls esp_partition_read/write/erase_range.
 */
#include "hal/hal_storage.h"
#include "hal/hal_log.h"

#include "esp_partition.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "sdkconfig.h"
#include <stdio.h>
#include <string.h>

#define BLOCK_SIZE  4096
#define PART_LABEL  "storage"
#define ERASE_NVS_NS "osmstore"
#define ERASE_NVS_KEY "erase_pending"

static lfs_t s_lfs;
static const esp_partition_t *s_part;
static struct lfs_config s_cfg;
static bool s_mounted;

#if CONFIG_OSM_QEMU_TEST
static bool s_test_fail_partition_erase;
static bool s_test_fail_nvs_erase;

void hal_storage_test_fail_erase(bool partition_fail, bool nvs_fail)
{
    s_test_fail_partition_erase = partition_fail;
    s_test_fail_nvs_erase = nvs_fail;
}
#else
#define s_test_fail_partition_erase false
#define s_test_fail_nvs_erase false
#endif

static esp_err_t erase_partition(const esp_partition_t *part,
                                 size_t offset, size_t size)
{
    if (s_test_fail_partition_erase) return ESP_FAIL;
    return esp_partition_erase_range(part, offset, size);
}

static bool erase_nvs_partition(void)
{
    if (s_test_fail_nvs_erase) return false;
    return nvs_flash_erase() == ESP_OK;
}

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
    esp_err_t err = erase_partition(s_part, addr, c->block_size);
    return (err == ESP_OK) ? 0 : LFS_ERR_IO;
}

static int bd_sync(const struct lfs_config *c)
{
    (void)c;
    return 0;
}

static bool partition_is_erased(const esp_partition_t *part)
{
    uint8_t buf[256];
    size_t off = 0;
    while (off < part->size) {
        size_t n = part->size - off;
        if (n > sizeof(buf)) n = sizeof(buf);
        if (esp_partition_read(part, off, buf, n) != ESP_OK)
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
        if (!partition_is_erased(s_part)) {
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

static bool erase_pending_get(uint8_t *out)
{
    if (!out) return false;
    nvs_handle_t h;
    if (nvs_open(ERASE_NVS_NS, NVS_READONLY, &h) != ESP_OK) return false;
    uint8_t v = 0;
    esp_err_t rc = nvs_get_u8(h, ERASE_NVS_KEY, &v);
    nvs_close(h);
    if (rc != ESP_OK || v != 1) return false;
    *out = 1;
    return true;
}

bool hal_storage_boot_recover(void)
{
    uint8_t pending = 0;
    if (!erase_pending_get(&pending)) return true;
    hal_log("Storage", "Completing interrupted factory erase");
    const esp_partition_t *part = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, PART_LABEL);
    if (!part) {
        hal_log("Storage", "FATAL: storage partition missing during recovery");
        return false;
    }
    esp_err_t rc = erase_partition(part, 0, part->size);
    if (rc != ESP_OK) {
        char msg[64];
        snprintf(msg, sizeof(msg), "Recovery storage erase failed (%d)", (int)rc);
        hal_log("Storage", msg);
        return false;
    }
    if (!partition_is_erased(part)) {
        hal_log("Storage", "FATAL: recovery erase verification failed");
        return false;
    }
    bool nvs_ok = false;
    for (int i = 0; i < 3; i++) {
        if (erase_nvs_partition()) {
            nvs_ok = true;
            break;
        }
    }
    if (!nvs_ok) {
        hal_log("Storage", "Recovery NVS erase failed; will retry on reboot");
        return false;
    }
    rc = nvs_flash_init();
    if (rc != ESP_OK) {
        (void)erase_nvs_partition();
        rc = nvs_flash_init();
    }
    if (rc != ESP_OK) {
        hal_log("Storage", "FATAL: NVS reinit failed after factory erase");
        return false;
    }
    hal_log("Storage", "Interrupted factory erase completed");
    return true;
}

hal_storage_erase_result_t hal_storage_erase_all(void)
{
    if (!s_mounted) return HAL_STORAGE_ERASE_UNCHANGED;
    if (!s_part) {
        s_part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                          ESP_PARTITION_SUBTYPE_ANY, PART_LABEL);
    }
    if (!s_part) return HAL_STORAGE_ERASE_UNCHANGED;

    /* Persist a marker in NVS before erasing anything. If the marker cannot be
     * written, storage is untouched and the caller can safely stay running. */
    nvs_handle_t h;
    if (nvs_open(ERASE_NVS_NS, NVS_READWRITE, &h) != ESP_OK)
        return HAL_STORAGE_ERASE_UNCHANGED;
    esp_err_t mark_rc = nvs_set_u8(h, ERASE_NVS_KEY, 1);
    if (mark_rc == ESP_OK) mark_rc = nvs_commit(h);
    nvs_close(h);
    if (mark_rc != ESP_OK) {
        hal_log("Storage", "Could not stage factory erase marker");
        return HAL_STORAGE_ERASE_UNCHANGED;
    }

    if (lfs_unmount(&s_lfs) != 0)
        hal_log("Storage", "LittleFS unmount warning during erase");
    s_mounted = false;
    esp_err_t rc = erase_partition(s_part, 0, s_part->size);
    if (rc != ESP_OK) {
        char msg[64];
        snprintf(msg, sizeof(msg), "Storage partition erase failed (%d)", (int)rc);
        hal_log("Storage", msg);
        return HAL_STORAGE_ERASE_FAILED;
    }
    if (!partition_is_erased(s_part)) {
        hal_log("Storage", "Storage partition erase verification failed");
        return HAL_STORAGE_ERASE_FAILED;
    }
    /* Erase NVS last so the device root fallback / clock / marker are removed.
     * Production keeps its HMAC_UP root in eFuse, which remains untouched. */
    bool nvs_ok = false;
    for (int i = 0; i < 3; i++) {
        if (erase_nvs_partition()) {
            nvs_ok = true;
            break;
        }
    }
    if (!nvs_ok) {
        hal_log("Storage", "NVS erase failed; restart will retry cleanup");
        return HAL_STORAGE_ERASE_FAILED;
    }
    return HAL_STORAGE_ERASE_OK;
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
