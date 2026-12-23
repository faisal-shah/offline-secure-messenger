#ifndef FW_UPDATE_PUBKEY_H
#define FW_UPDATE_PUBKEY_H

#include <stdint.h>

/* Ed25519 firmware-update verification keys.
 * - Development builds use the checked-in development key so locally built
 *   update packages work out of the box.
 * - Production builds (OSM_FW_USE_PROD_KEY) embed only the production key;
 *   the private seed lives outside the repository (GitHub Actions secret
 *   OSM_FW_SIGNING_KEY) and never in firmware or git.
 * - Self-owned builds can supply their own key table at configure time
 *   (OSM_FW_UPDATE_KEYS_FILE / ./dev firmware build --update-keys-file):
 *   tools/ci/gen_update_keys.py generates osm_fw_update_keys_generated.h and
 *   OSM_FW_UPDATE_KEYS_CUSTOM selects it instead of the dev/prod tables.
 * - Key rotation uses a bridge release: ship firmware containing both the
 *   old and new public keys signed by the old key, then switch release signing
 *   to the new key. Devices that accepted the bridge accept new-key packages;
 *   a later cleanup release removes the old key. Verification tries each
 *   trusted key in order and logs only the matched public key label through
 *   the caller (see fw_update.c). Package header v1 stays unchanged. */
typedef struct {
    const char *label;
    uint8_t key[32];
} osm_fw_update_key_t;

#if defined(OSM_FW_UPDATE_KEYS_CUSTOM)
#include "osm_fw_update_keys_generated.h"
#elif defined(OSM_FW_USE_PROD_KEY)
static const osm_fw_update_key_t OSM_FW_UPDATE_KEYS[] = {
    {
        "prod",
        {
            0xad, 0x9d, 0x7e, 0x17, 0x2f, 0xe1, 0xc9, 0x0d,
            0xda, 0xff, 0x93, 0xa1, 0x52, 0x2e, 0x3c, 0x57,
            0x13, 0xc0, 0x47, 0x01, 0xe2, 0xd0, 0xa4, 0x0e,
            0x45, 0xd5, 0x67, 0xdf, 0x77, 0x52, 0x23, 0xc9,
        },
    },
};
#else
static const osm_fw_update_key_t OSM_FW_UPDATE_KEYS[] = {
    {
        "dev",
        {
            0x11, 0x83, 0x45, 0x72, 0x18, 0xf1, 0x15, 0x76,
            0x91, 0x5f, 0x53, 0xa4, 0x94, 0x2f, 0xcf, 0x9a,
            0xe7, 0x44, 0xb6, 0xeb, 0x4c, 0x4a, 0xc9, 0x24,
            0xa9, 0xf7, 0x79, 0x6c, 0x36, 0x82, 0x0c, 0x20,
        },
    },
};
#endif

#ifndef OSM_FW_UPDATE_KEY_COUNT
#define OSM_FW_UPDATE_KEY_COUNT \
    (sizeof(OSM_FW_UPDATE_KEYS) / sizeof(OSM_FW_UPDATE_KEYS[0]))
#endif

#endif /* FW_UPDATE_PUBKEY_H */
