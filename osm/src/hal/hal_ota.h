#ifndef HAL_OTA_H
#define HAL_OTA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef OSM_APP_BOARD_ID
#define OSM_APP_BOARD_ID "es3c35p"
#endif

/* Minimum accepted firmware update security version. Bump SECURITY_VERSION
 * on security releases; update packages carry the same value and devices
 * reject packages with a lower value. Production builds also enable ESP-IDF
 * eFuse anti-rollback with the matching CONFIG_BOOTLOADER_APP_SECURE_VERSION
 * (see docs/PRODUCTION_PROVISIONING.md). */
#ifndef OSM_APP_SECURE_VERSION
#define OSM_APP_SECURE_VERSION 1u
#endif

typedef void (*hal_ota_progress_cb_t)(uint32_t done, uint32_t total,
                                      void *ctx);

/* Firmware update platform boundary. Desktop simulates a slot file so the
 * full protocol, signing, confirmation and UI flow can be tested; ESP32-S3
 * uses the inactive OTA partition via esp_ota_* with rollback support. */
bool hal_ota_supported(void);
size_t hal_ota_slot_size(void);
const char *hal_ota_board_id(void);
const char *hal_ota_running_slot(void);

/* Write a verified image file to the inactive OTA slot and mark it as the
 * next boot partition. Does not reboot. On failure fills err. */
bool hal_ota_install(const char *image_path, size_t image_size,
                     hal_ota_progress_cb_t cb, void *ctx,
                     char *err, size_t err_len);

/* Schedule/perform reboot into the new image. Returns true when the platform
 * actually reboots synchronously (firmware); false on desktop. */
bool hal_ota_reboot(void);

/* Called once after successful application boot to confirm a pending OTA
 * image (cancels rollback). No-op when no update is pending. */
void hal_ota_boot_complete(void);

#endif /* HAL_OTA_H */
