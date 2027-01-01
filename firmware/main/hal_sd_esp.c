/* ESP-IDF microSD card (4-bit SDMMC on the ES3C35P board, FATFS at /sdcard).
 * Mount/usage and user-triggered FAT32 format (no auto-format); the
 * application stores encrypted files on the card. */
#include "hal/hal_sd.h"
#include "hal/hal_log.h"
#include "osm_board_pins.h"

#include "sdkconfig.h"

#if CONFIG_OSM_QEMU_TEST

/* ESP32-S3 QEMU does not emulate the SDMMC slot/card. */
bool hal_sd_mount(void)
{
    static bool logged;
    if (!logged) {
        hal_log("SD", "QEMU: microSD slot not emulated (disabled)");
        logged = true;
    }
    return false;
}
void hal_sd_unmount(void) {}
bool hal_sd_is_mounted(void) { return false; }
const char *hal_sd_root(void) { return "/sdcard"; }
bool hal_sd_get_usage(uint64_t *total_bytes, uint64_t *free_bytes)
{
    (void)total_bytes;
    (void)free_bytes;
    return false;
}
bool hal_sd_format(hal_sd_progress_cb_t cb, void *ctx)
{
    (void)cb;
    (void)ctx;
    return false;
}

#else

#include "driver/sdmmc_host.h"
#include "sdmmc_cmd.h"
#include "esp_vfs_fat.h"
#include "ff.h"
#include "diskio_impl.h"
#include "diskio_sdmmc.h"
#include "hal/hal_time.h"
#include "hal/hal_coop.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <stdlib.h>
#include <string.h>

static bool s_mounted;
static sdmmc_card_t *s_card;
/* Shared DMA-capable bounce buffer for SD transfers from PSRAM/FatFs buffers.
 * Allocated once while boot memory is plentiful and kept for remounts/format;
 * SDMMC cannot DMA directly from PSRAM on ESP32-S3. */
#define SD_DMA_BUF_SIZE (2u * 1024u)
static void *s_dma_buf;

static void *sd_dma_buf(void)
{
    if (!s_dma_buf)
        s_dma_buf = heap_caps_malloc(SD_DMA_BUF_SIZE,
                                     MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
    return s_dma_buf;
}

/* Progress-aware diskio wrapper used only while f_fdisk/f_mkfs runs. */
static sdmmc_card_t *s_fmt_card;
static hal_sd_progress_cb_t s_fmt_cb;
static void *s_fmt_ctx;
static uint64_t s_fmt_bytes;
static uint64_t s_fmt_est_bytes;
static uint32_t s_fmt_last_pct;
static uint32_t s_fmt_last_ms;
static int s_fmt_phase; /* 1 = partition table, 2 = filesystem */

static DSTATUS fmt_init(BYTE pdrv)
{
    (void)pdrv;
    return s_fmt_card ? 0 : STA_NOINIT;
}

static DSTATUS fmt_status(BYTE pdrv)
{
    (void)pdrv;
    return s_fmt_card ? 0 : STA_NOINIT;
}

static DRESULT fmt_read(BYTE pdrv, BYTE *buff, LBA_t sector, UINT count)
{
    (void)pdrv;
    if (!s_fmt_card) return RES_NOTRDY;
    esp_err_t err = sdmmc_read_sectors(s_fmt_card, buff, (size_t)sector, count);
    hal_cooperate();
    return err == ESP_OK ? RES_OK : RES_ERROR;
}

static DRESULT fmt_write(BYTE pdrv, const BYTE *buff, LBA_t sector, UINT count)
{
    (void)pdrv;
    if (!s_fmt_card) return RES_NOTRDY;
    esp_err_t err = sdmmc_write_sectors(s_fmt_card, buff, (size_t)sector, count);
    if (err != ESP_OK) return RES_ERROR;
    if (s_fmt_phase == 2 && s_fmt_cb) {
        uint32_t ss = (uint32_t)s_fmt_card->csd.sector_size;
        s_fmt_bytes += (uint64_t)count * ss;
        uint32_t now = hal_get_ms();
        uint32_t pct = 8;
        if (s_fmt_est_bytes > 0) {
            uint64_t span = 87; /* 8..95% */
            uint64_t p = 8 + (s_fmt_bytes * span) / s_fmt_est_bytes;
            if (p > 95) p = 95;
            pct = (uint32_t)p;
        }
        if (pct > s_fmt_last_pct &&
            (pct >= 95 || (uint32_t)(now - s_fmt_last_ms) >= 100u)) {
            s_fmt_last_pct = pct;
            s_fmt_last_ms = now;
            s_fmt_cb(pct, "Formatting FAT32 filesystem...", s_fmt_ctx);
        }
    }
    /* Progress percentage stops at 95%, so yield independently of pct on the
     * FAT/metadata tail as well as during the bulk writes. */
    hal_cooperate();
    return RES_OK;
}

static DRESULT fmt_ioctl(BYTE pdrv, BYTE cmd, void *buff)
{
    (void)pdrv;
    if (!s_fmt_card) return RES_NOTRDY;
    switch (cmd) {
    case CTRL_SYNC:
        return RES_OK;
    case GET_SECTOR_COUNT:
        *(DWORD *)buff = (DWORD)s_fmt_card->csd.capacity;
        return RES_OK;
    case GET_SECTOR_SIZE:
        *(WORD *)buff = (WORD)s_fmt_card->csd.sector_size;
        return RES_OK;
    case GET_BLOCK_SIZE:
        return RES_ERROR;
    default:
        return RES_PARERR;
    }
}

static const ff_diskio_impl_t s_fmt_driver = {
    .init = fmt_init,
    .status = fmt_status,
    .read = fmt_read,
    .write = fmt_write,
    .ioctl = fmt_ioctl,
};

static sdmmc_slot_config_t make_slot_config(void)
{
    sdmmc_slot_config_t slot = SDMMC_SLOT_CONFIG_DEFAULT();
    slot.clk = OSM_SD_CLK;
    slot.cmd = OSM_SD_CMD;
    slot.d0 = OSM_SD_D0;
    slot.d1 = OSM_SD_D1;
    slot.d2 = OSM_SD_D2;
    slot.d3 = OSM_SD_D3;
    slot.width = 4;
    slot.flags |= SDMMC_SLOT_FLAG_INTERNAL_PULLUP;
    return slot;
}

static void host_deinit(sdmmc_host_t *host)
{
    if (host->flags & SDMMC_HOST_FLAG_DEINIT_ARG) {
        if (host->deinit_p) host->deinit_p(host->slot);
    } else if (host->deinit) {
        host->deinit();
    }
}

bool hal_sd_format(hal_sd_progress_cb_t cb, void *ctx)
{
    if (s_mounted) hal_sd_unmount();
    s_card = NULL;
    s_mounted = false;
    if (cb) cb(2, "Preparing microSD card...", ctx);

    sdmmc_host_t host = SDMMC_HOST_DEFAULT();
    host.slot = SDMMC_HOST_SLOT_1;
    host.max_freq_khz = SDMMC_FREQ_DEFAULT;
    host.dma_aligned_buffer = sd_dma_buf();
    sdmmc_slot_config_t slot = make_slot_config();

    sdmmc_card_t *card = calloc(1, sizeof(*card));
    if (!card) {
        hal_log("SD", "Format failed: no memory for card struct");
        return false;
    }
    bool host_inited = false;
    bool diskio_registered = false;
    BYTE pdrv = FF_DRV_NOT_USED;
    void *work = NULL;
    bool ok = false;

    if (host.init() != ESP_OK) {
        hal_log("SD", "Format failed: host init");
        goto done;
    }
    host_inited = true;
    if (sdmmc_host_init_slot(host.slot, &slot) != ESP_OK) {
        hal_log("SD", "Format failed: slot init");
        goto done;
    }
    if (sdmmc_card_init(&host, card) != ESP_OK) {
        hal_log("SD", "Format failed: no usable card detected");
        goto done;
    }
    if (ff_diskio_get_drive(&pdrv) != ESP_OK) {
        hal_log("SD", "Format failed: no free FatFs drive");
        goto done;
    }

    s_fmt_card = card;
    s_fmt_cb = cb;
    s_fmt_ctx = ctx;
    s_fmt_phase = 1;
    ff_diskio_register(pdrv, &s_fmt_driver);
    diskio_registered = true;

    work = ff_memalloc(4096);
    if (!work) {
        hal_log("SD", "Format failed: work buffer alloc");
        goto done;
    }

    if (cb) cb(4, "Creating partition table...", ctx);
    hal_cooperate_force();
    LBA_t plist[] = { 100, 0, 0, 0 };
    FRESULT res = f_fdisk(pdrv, plist, work);
    if (res != FR_OK) {
        char msg[48];
        snprintf(msg, sizeof(msg), "Format failed: f_fdisk (%d)", (int)res);
        hal_log("SD", msg);
        goto done;
    }

    if (cb) cb(8, "Formatting FAT32 filesystem...", ctx);
    uint64_t card_bytes = (uint64_t)card->csd.capacity *
                          (uint64_t)card->csd.sector_size;
    uint32_t sector_size = (uint32_t)card->csd.sector_size;
    /* FAT32 needs >65525 clusters; pick the largest power-of-two cluster size
     * up to 32 KiB that leaves enough clusters for the card capacity. */
    uint32_t au = 32u * 1024u;
    while (au > sector_size && (card_bytes / au) <= 66560u)
        au >>= 1;
    if (au < sector_size) au = sector_size;
    if (au > sector_size * 128u) au = sector_size * 128u;
    s_fmt_bytes = 0;
    s_fmt_est_bytes = (card_bytes / au) * 8u; /* both FAT32 tables */
    if (s_fmt_est_bytes < 1024u * 1024u) s_fmt_est_bytes = 1024u * 1024u;
    s_fmt_last_pct = 8;
    s_fmt_last_ms = hal_get_ms();
    s_fmt_phase = 2;

    char drv[3] = { (char)('0' + pdrv), ':', 0 };
    MKFS_PARM opt = { (BYTE)FM_FAT32, 2, 0, 0, (DWORD)au };
    res = f_mkfs(drv, &opt, work, 4096);
    if (res != FR_OK) {
        char msg[48];
        snprintf(msg, sizeof(msg), "Format failed: f_mkfs (%d)", (int)res);
        hal_log("SD", msg);
        goto done;
    }
    ok = true;

done:
    s_fmt_phase = 0;
    s_fmt_cb = NULL;
    s_fmt_ctx = NULL;
    s_fmt_card = NULL;
    if (work) ff_memfree(work);
    if (diskio_registered) ff_diskio_unregister(pdrv);
    if (host_inited) host_deinit(&host);
    free(card);
    if (!ok) {
        s_mounted = false;
        s_card = NULL;
        return false;
    }
    if (cb) cb(97, "Mounting formatted card...", ctx);
    if (!hal_sd_mount()) {
        hal_log("SD", "Format failed: remount after format");
        return false;
    }
    if (cb) cb(100, "microSD card ready", ctx);
    return true;
}

/* Cooperative diskio wrapper for the mounted FAT volume. A stale/missing
 * FSInfo free count makes FatFs scan the whole FAT in f_getfree() (called by
 * hal_sd_get_usage on the LVGL/app task); yielding/feeding the watchdog per
 * sector read keeps large-card scans from tripping the 5 s Task WDT. */
static DSTATUS mount_init(BYTE pdrv)
{
    (void)pdrv;
    return s_card ? 0 : STA_NOINIT;
}

static DSTATUS mount_status(BYTE pdrv)
{
    (void)pdrv;
    return s_card ? 0 : STA_NOINIT;
}

static DRESULT mount_read(BYTE pdrv, BYTE *buff, LBA_t sector, UINT count)
{
    (void)pdrv;
    if (!s_card) return RES_NOTRDY;
    esp_err_t err = sdmmc_read_sectors(s_card, buff, (size_t)sector, count);
    hal_cooperate();
    return err == ESP_OK ? RES_OK : RES_ERROR;
}

static DRESULT mount_write(BYTE pdrv, const BYTE *buff, LBA_t sector,
                           UINT count)
{
    (void)pdrv;
    if (!s_card) return RES_NOTRDY;
    esp_err_t err = sdmmc_write_sectors(s_card, buff, (size_t)sector, count);
    hal_cooperate();
    return err == ESP_OK ? RES_OK : RES_ERROR;
}

static DRESULT mount_ioctl(BYTE pdrv, BYTE cmd, void *buff)
{
    (void)pdrv;
    if (!s_card) return RES_NOTRDY;
    switch (cmd) {
    case CTRL_SYNC:
        return RES_OK;
    case GET_SECTOR_COUNT:
        *(DWORD *)buff = s_card->csd.capacity;
        return RES_OK;
    case GET_SECTOR_SIZE:
        *(WORD *)buff = s_card->csd.sector_size;
        return RES_OK;
    case GET_BLOCK_SIZE:
        return RES_ERROR;
    default:
        return RES_PARERR;
    }
}

static const ff_diskio_impl_t s_mount_driver = {
    .init = mount_init,
    .status = mount_status,
    .read = mount_read,
    .write = mount_write,
    .ioctl = mount_ioctl,
};

bool hal_sd_mount(void)
{
    if (s_mounted) return true;

    sdmmc_host_t host = SDMMC_HOST_DEFAULT();
    host.slot = SDMMC_HOST_SLOT_1;
    host.max_freq_khz = SDMMC_FREQ_DEFAULT;
    host.dma_aligned_buffer = sd_dma_buf();
    sdmmc_slot_config_t slot = make_slot_config();

    esp_vfs_fat_sdmmc_mount_config_t mount_cfg = {
        .format_if_mount_failed = false,
        .max_files = 5,
        .allocation_unit_size = 16 * 1024,
    };
    if (esp_vfs_fat_sdmmc_mount("/sdcard", &host, &slot,
                                            &mount_cfg, &s_card) != ESP_OK) {
        hal_log("SD", "No mounted microSD card (FAT volume required)");
        s_mounted = false;
        return false;
    }
    if (s_card && host.dma_aligned_buffer)
        s_card->host.dma_aligned_buffer = host.dma_aligned_buffer;
    BYTE pdrv = ff_diskio_get_pdrv_card(s_card);
    if (pdrv == FF_DRV_NOT_USED) {
        hal_log("SD", "microSD diskio drive lookup failed");
        (void)esp_vfs_fat_sdcard_unmount("/sdcard", s_card);
        s_card = NULL;
        s_mounted = false;
        return false;
    }
    ff_diskio_register(pdrv, &s_mount_driver);
    s_mounted = true;
    hal_log("SD", "microSD mounted");
    return true;
}

void hal_sd_unmount(void)
{
    if (!s_mounted) return;
    esp_err_t err = esp_vfs_fat_sdcard_unmount("/sdcard", s_card);
    if (err != ESP_OK)
        hal_log("SD", "microSD unmount reported an error");
    s_card = NULL;
    s_mounted = false;
}

bool hal_sd_is_mounted(void)
{
    return s_mounted;
}

const char *hal_sd_root(void)
{
    return "/sdcard";
}

bool hal_sd_get_usage(uint64_t *total_bytes, uint64_t *free_bytes)
{
    if (!s_mounted) return false;
    uint64_t total = 0, free_b = 0;
    if (esp_vfs_fat_info("/sdcard", &total, &free_b) != ESP_OK)
        return false;
    if (total_bytes) *total_bytes = total;
    if (free_bytes) *free_bytes = free_b;
    return true;
}

#endif /* CONFIG_OSM_QEMU_TEST */
