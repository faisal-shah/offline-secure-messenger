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
#error "OSM_APP_SECURE_VERSION must be defined from SECURITY_VERSION"
#endif

/* Firmware update platform boundary. The engine streams chunks into the
 * inactive OTA slot while hashing, verifies hash/signature/descriptor, then
 * calls finish (platform image validation) and commit (select next boot
 * partition). The running slot is never modified; abort leaves it selected.
 * Desktop simulates two slots with files so the full protocol, signing,
 * confirmation and UI flow can be tested; ESP32-S3 uses esp_ota_*. */
bool hal_ota_supported(void);
size_t hal_ota_slot_size(void);
const char *hal_ota_board_id(void);
const char *hal_ota_running_slot(void);

/* Begin writing an image of image_size bytes to the inactive slot. */
bool hal_ota_begin(size_t image_size, char *err, size_t err_len);
/* Append bytes in order to the open inactive slot image. */
bool hal_ota_write(const uint8_t *data, size_t len, char *err, size_t err_len);
/* Finish writing and validate the image without changing boot selection. */
bool hal_ota_finish(char *err, size_t err_len);
/* Select the fully validated inactive slot as the next boot partition. */
bool hal_ota_commit(char *err, size_t err_len);
/* Abort an open/validated-but-uncommitted update and discard partial state.
 * Safe to call when no update is active or after finish/commit failure. */
void hal_ota_abort(void);

/* Schedule/perform reboot into the new image. Returns true when the platform
 * actually reboots synchronously (firmware); false on desktop. */
bool hal_ota_reboot(void);

/* Called once after successful application boot to confirm a pending OTA
 * image (cancels rollback). No-op when no update is pending. */
void hal_ota_boot_complete(void);

#endif /* HAL_OTA_H */
