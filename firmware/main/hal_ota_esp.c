/* ESP32-S3 firmware-update HAL: writes the staged, app-verified image into
 * the inactive OTA slot with esp_ota_*, validates it with esp_ota_end, and
 * selects it for the next boot. With CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE,
 * the new app must call hal_ota_boot_complete() after successful boot or the
 * bootloader rolls back to the previous working slot. */
#include "hal/hal_ota.h"
#include "hal/hal_log.h"
#include "sdkconfig.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <stdio.h>
#include <string.h>

#if defined(CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK) && \
    defined(CONFIG_BOOTLOADER_APP_SECURE_VERSION)
#if CONFIG_BOOTLOADER_APP_SECURE_VERSION != OSM_APP_SECURE_VERSION
#error "CONFIG_BOOTLOADER_APP_SECURE_VERSION must match SECURITY_VERSION"
#endif
#endif

bool hal_ota_supported(void)
{
    return esp_ota_get_next_update_partition(NULL) != NULL;
}

size_t hal_ota_slot_size(void)
{
    const esp_partition_t *p = esp_ota_get_next_update_partition(NULL);
    return p ? (size_t)p->size : 0;
}

const char *hal_ota_board_id(void)
{
    return OSM_APP_BOARD_ID;
}

const char *hal_ota_running_slot(void)
{
    const esp_partition_t *p = esp_ota_get_running_partition();
    return (p && p->label[0]) ? p->label : "-";
}

bool hal_ota_install(const char *image_path, size_t image_size,
                     hal_ota_progress_cb_t cb, void *ctx,
                     char *err, size_t err_len)
{
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    if (!part) {
        if (err && err_len) snprintf(err, err_len, "No inactive OTA slot");
        return false;
    }
    if (image_size == 0 || image_size > part->size) {
        if (err && err_len) snprintf(err, err_len, "Image too large for OTA slot");
        return false;
    }
    FILE *f = fopen(image_path, "rb");
    if (!f) {
        if (err && err_len) snprintf(err, err_len, "Cannot open staged image");
        return false;
    }
    esp_ota_handle_t handle = 0;
    esp_err_t rc = esp_ota_begin(part, image_size, &handle);
    if (rc != ESP_OK) {
        fclose(f);
        if (err && err_len) snprintf(err, err_len, "OTA begin failed (%d)", (int)rc);
        return false;
    }
    uint8_t buf[4096];
    size_t done = 0;
    bool ok = true;
    if (cb) cb(0, (uint32_t)image_size, ctx);
    while (done < image_size) {
        size_t want = image_size - done;
        if (want > sizeof(buf)) want = sizeof(buf);
        size_t n = fread(buf, 1, want, f);
        if (n == 0) {
            ok = false;
            if (err && err_len) snprintf(err, err_len, "Staged image truncated");
            break;
        }
        rc = esp_ota_write(handle, buf, n);
        if (rc != ESP_OK) {
            ok = false;
            if (err && err_len) snprintf(err, err_len, "OTA write failed (%d)", (int)rc);
            break;
        }
        done += n;
        if (cb) cb((uint32_t)done, (uint32_t)image_size, ctx);
        if ((done & 0x3fffu) == 0) vTaskDelay(1);
    }
    fclose(f);
    if (ok) {
        rc = esp_ota_end(handle);
        if (rc != ESP_OK) {
            ok = false;
            if (err && err_len) snprintf(err, err_len, "Image validation failed (%d)", (int)rc);
        }
    } else {
        (void)esp_ota_abort(handle);
    }
    if (!ok) return false;
    rc = esp_ota_set_boot_partition(part);
    if (rc != ESP_OK) {
        if (err && err_len) snprintf(err, err_len, "Could not select boot slot (%d)", (int)rc);
        return false;
    }
    return true;
}

bool hal_ota_reboot(void)
{
    esp_restart();
    return true;
}

void hal_ota_boot_complete(void)
{
#if CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
    esp_err_t rc = esp_ota_mark_app_valid_cancel_rollback();
    if (rc != ESP_OK && rc != ESP_ERR_OTA_ROLLBACK_INVALID_STATE) {
        hal_log("Update", "Could not mark OTA image valid");
    }
#endif
}
