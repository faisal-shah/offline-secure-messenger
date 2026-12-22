/* ESP-IDF microSD card (4-bit SDMMC on the ES3C35P board, FATFS at /sdcard).
 * Mount only; the application stores encrypted files on the card. */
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

#else

#include "driver/sdmmc_host.h"
#include "sdmmc_cmd.h"
#include "esp_vfs_fat.h"
#include <string.h>

static bool s_mounted;
static sdmmc_card_t *s_card;

bool hal_sd_mount(void)
{
    if (s_mounted) return true;

    sdmmc_host_t host = SDMMC_HOST_DEFAULT();
    host.slot = SDMMC_HOST_SLOT_1;
    host.max_freq_khz = SDMMC_FREQ_DEFAULT;

    sdmmc_slot_config_t slot = SDMMC_SLOT_CONFIG_DEFAULT();
    slot.clk = OSM_SD_CLK;
    slot.cmd = OSM_SD_CMD;
    slot.d0 = OSM_SD_D0;
    slot.d1 = OSM_SD_D1;
    slot.d2 = OSM_SD_D2;
    slot.d3 = OSM_SD_D3;
    slot.width = 4;
    slot.flags |= SDMMC_SLOT_FLAG_INTERNAL_PULLUP;

    esp_vfs_fat_sdmmc_mount_config_t mount_cfg = {
        .format_if_mount_failed = false,
        .max_files = 5,
        .allocation_unit_size = 16 * 1024,
    };
    esp_err_t err = esp_vfs_fat_sdmmc_mount("/sdcard", &host, &slot,
                                            &mount_cfg, &s_card);
    if (err != ESP_OK) {
        hal_log("SD", "No mounted microSD card (FAT32 required)");
        s_mounted = false;
        return false;
    }
    s_mounted = true;
    hal_log("SD", "microSD mounted");
    return true;
}

void hal_sd_unmount(void)
{
    if (!s_mounted) return;
    esp_vfs_fat_sdcard_unmount("/sdcard", s_card);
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
