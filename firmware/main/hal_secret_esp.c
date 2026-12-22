/* ESP-IDF device root secret: eFuse HMAC-upstream key (production) or a
 * development-only random key persisted in NVS (no fuse burning required). */
#include "hal/hal_secret.h"
#include "hal/hal_log.h"
#include "hal/hal_rng.h"

#include "sdkconfig.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "esp_efuse.h"
#include "esp_hmac.h"
#include "hal/hmac_types.h"
#include <string.h>

#define DEV_NVS_NS   "osmdev"
#define DEV_NVS_KEY  "root"

#ifndef CONFIG_OSM_REQUIRE_EFUSE_ROOT
static bool dev_nvs_root(uint8_t out[32])
{
    nvs_handle_t h;
    if (nvs_open(DEV_NVS_NS, NVS_READWRITE, &h) != ESP_OK) return false;
    size_t len = 32;
    esp_err_t err = nvs_get_blob(h, DEV_NVS_KEY, out, &len);
    bool ok = false;
    if (err == ESP_OK && len == 32) {
        ok = true;
    } else if (err == ESP_ERR_NVS_NOT_FOUND) {
        hal_random_bytes(out, 32);
        if (nvs_set_blob(h, DEV_NVS_KEY, out, 32) == ESP_OK &&
            nvs_commit(h) == ESP_OK) {
            ok = true;
            hal_log("Secret", "Development root key created in NVS (no eFuse burned)");
        }
    } else {
        /* A present but unreadable/wrong-sized dev root must fail closed; do
         * not silently rotate it and orphan encrypted data. */
        hal_log("Secret", "FATAL: development root key in NVS is corrupt");
    }
    nvs_close(h);
    return ok;
}
#endif

bool hal_device_root_key(uint8_t out[32])
{
    if (!out) return false;

    esp_efuse_block_t blk;
    if (esp_efuse_find_purpose(ESP_EFUSE_KEY_PURPOSE_HMAC_UP, &blk)) {
        int key_id = (int)blk - (int)EFUSE_BLK_KEY0;
        static const char label[] = "osm-device-root-v1";
        if (key_id >= 0 && key_id < 6 &&
            esp_hmac_calculate((hmac_key_id_t)key_id, label,
                               sizeof(label) - 1, out) == ESP_OK) {
            return true;
        }
        /* A provisioned HMAC_UP block that cannot be used must fail closed;
         * silently falling back to an NVS key would create a second root and
         * could mask tampering/wrong eFuse purpose. */
        hal_log("Secret", "FATAL: eFuse HMAC_UP root key present but HMAC call failed");
        return false;
    }

#ifdef CONFIG_OSM_REQUIRE_EFUSE_ROOT
    hal_log("Secret", "FATAL: production build requires eFuse HMAC_UP root key");
    return false;
#else
    return dev_nvs_root(out);
#endif
}
