/* ESP32-S3 firmware-update HAL: streams the verified image into the inactive
 * OTA slot with esp_ota_* sequential writes, validates it with esp_ota_end,
 * and selects it for the next boot only after the OSM package signature,
 * image hash and descriptor have been verified. With
 * CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE, the new app must call
 * hal_ota_boot_complete() after successful boot or the bootloader rolls back
 * to the previous working slot. */
#include "hal/hal_ota.h"
#include "hal/hal_log.h"
#include "hal/hal_coop.h"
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

typedef enum {
    OTA_PHASE_IDLE = 0,
    OTA_PHASE_OPEN,
    OTA_PHASE_READY,
} ota_phase_t;

static ota_phase_t s_phase;
static esp_ota_handle_t s_handle;
static const esp_partition_t *s_part;
static size_t s_expected;
static size_t s_written;

static void fmt_err(char *err, size_t err_len, const char *msg, int code)
{
    if (err && err_len) snprintf(err, err_len, "%s (%d)", msg, code);
}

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

bool hal_ota_begin(size_t image_size, char *err, size_t err_len)
{
    if (s_phase != OTA_PHASE_IDLE) {
        if (err && err_len) snprintf(err, err_len, "Update already in progress");
        return false;
    }
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    if (!part) {
        if (err && err_len) snprintf(err, err_len, "No inactive OTA slot");
        return false;
    }
    if (image_size == 0 || image_size > part->size) {
        if (err && err_len) snprintf(err, err_len, "Image too large for OTA slot");
        return false;
    }
#ifdef CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
    {
        const esp_partition_t *running = esp_ota_get_running_partition();
        esp_ota_img_states_t state = ESP_OTA_IMG_UNDEFINED;
        if (running &&
            esp_ota_get_state_partition(running, &state) == ESP_OK &&
            state == ESP_OTA_IMG_PENDING_VERIFY) {
            if (err && err_len)
                snprintf(err, err_len,
                         "Current firmware boot is not confirmed yet");
            return false;
        }
    }
#endif
    /* Erase the image-sized inactive region up front: the flash driver uses
     * block erases for aligned 64 KiB runs instead of one 4 KiB sector erase
     * per write, which is much faster for a multi-hundred-KB update. The
     * running slot is untouched; a failed attempt only consumes inactive-slot
     * write cycles. */
    hal_cooperate_force(); /* feed the subscribed app task right before erase */
    esp_ota_handle_t handle = 0;
    esp_err_t rc = esp_ota_begin(part, image_size, &handle);
    hal_cooperate_force();
    if (rc != ESP_OK) {
        /* IDF assigns *out_handle after inserting the OTA ops entry, before
         * erasing the partition; a failed erase leaves that entry behind
         * unless we abort the returned handle. */
        if (handle != 0)
            (void)esp_ota_abort(handle);
        fmt_err(err, err_len, "OTA begin failed", (int)rc);
        return false;
    }
    s_handle = handle;
    s_part = part;
    s_expected = image_size;
    s_written = 0;
    s_phase = OTA_PHASE_OPEN;
    return true;
}

bool hal_ota_write(const uint8_t *data, size_t len, char *err, size_t err_len)
{
    if (s_phase != OTA_PHASE_OPEN) {
        if (err && err_len) snprintf(err, err_len, "No open update slot");
        return false;
    }
    if (!data && len) {
        if (err && err_len) snprintf(err, err_len, "Invalid update data");
        return false;
    }
    if (len == 0) return true;
    if (s_written > s_expected || len > s_expected - s_written) {
        if (err && err_len) snprintf(err, err_len, "Image exceeds declared size");
        return false;
    }
    esp_err_t rc = esp_ota_write(s_handle, data, len);
    if (rc != ESP_OK) {
        fmt_err(err, err_len, "OTA write failed", (int)rc);
        return false;
    }
    s_written += len;
    /* Flash erase/program inside esp_ota_write can block for milliseconds;
     * cooperate after every chunk so an OTA stream cannot starve the idle/
     * task watchdogs. */
    hal_cooperate();
    return true;
}

bool hal_ota_finish(char *err, size_t err_len)
{
    if (s_phase != OTA_PHASE_OPEN) {
        if (err && err_len) snprintf(err, err_len, "No open update slot");
        return false;
    }
    if (s_written != s_expected) {
        if (err && err_len) snprintf(err, err_len, "Update image incomplete");
        return false;
    }
    hal_cooperate_force();
    esp_err_t rc = esp_ota_end(s_handle);
    hal_cooperate_force();
    s_handle = 0;
    s_phase = OTA_PHASE_IDLE;
    if (rc != ESP_OK) {
        s_part = NULL;
        fmt_err(err, err_len, "Image validation failed", (int)rc);
        return false;
    }
    s_phase = OTA_PHASE_READY;
    return true;
}

bool hal_ota_commit(char *err, size_t err_len)
{
    if (s_phase != OTA_PHASE_READY || !s_part) {
        if (err && err_len) snprintf(err, err_len, "Update not ready to commit");
        return false;
    }
    esp_err_t rc = esp_ota_set_boot_partition(s_part);
    s_part = NULL;
    s_phase = OTA_PHASE_IDLE;
    if (rc != ESP_OK) {
        fmt_err(err, err_len, "Could not select boot slot", (int)rc);
        return false;
    }
    return true;
}

void hal_ota_abort(void)
{
    if (s_phase == OTA_PHASE_OPEN && s_handle != 0)
        (void)esp_ota_abort(s_handle);
    s_handle = 0;
    s_part = NULL;
    s_expected = 0;
    s_written = 0;
    s_phase = OTA_PHASE_IDLE;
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
