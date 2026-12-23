/* Desktop firmware-update HAL: copies the verified image into
 * ./fw_slot_image.bin atomically so simulator tests exercise the full update
 * protocol, signature checks and UI without rebooting the process. */
#include "hal_ota.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool hal_ota_supported(void)
{
    return true;
}

size_t hal_ota_slot_size(void)
{
    const char *env = getenv("OSM_OTA_SLOT_SIZE");
    if (env && env[0]) {
        unsigned long v = strtoul(env, NULL, 0);
        if (v >= 1024ul) return (size_t)v;
    }
    return 2u * 1024u * 1024u;
}

const char *hal_ota_board_id(void)
{
    return OSM_APP_BOARD_ID;
}

const char *hal_ota_running_slot(void)
{
    return "ota_0";
}

bool hal_ota_install(const char *image_path, size_t image_size,
                     hal_ota_progress_cb_t cb, void *ctx,
                     char *err, size_t err_len)
{
    if (!image_path || image_size == 0 || image_size > hal_ota_slot_size()) {
        if (err && err_len) snprintf(err, err_len, "Image does not fit update slot");
        return false;
    }
    FILE *in = fopen(image_path, "rb");
    if (!in) {
        if (err && err_len) snprintf(err, err_len, "Cannot open staged image");
        return false;
    }
    const char *tmp = "fw_slot_image.bin.tmp";
    const char *dst = "fw_slot_image.bin";
    FILE *out = fopen(tmp, "wb");
    if (!out) {
        fclose(in);
        if (err && err_len) snprintf(err, err_len, "Cannot create update slot file");
        return false;
    }
    uint8_t buf[4096];
    size_t done = 0;
    bool ok = true;
    if (cb) cb(0, (uint32_t)image_size, ctx);
    while (done < image_size) {
        size_t want = image_size - done;
        if (want > sizeof(buf)) want = sizeof(buf);
        size_t n = fread(buf, 1, want, in);
        if (n == 0) { ok = false; break; }
        if (fwrite(buf, 1, n, out) != n) { ok = false; break; }
        done += n;
        if (cb) cb((uint32_t)done, (uint32_t)image_size, ctx);
    }
    if (fflush(out) != 0 || fclose(out) != 0) ok = false;
    fclose(in);
    if (!ok) {
        remove(tmp);
        if (err && err_len) snprintf(err, err_len, "Failed writing update slot file");
        return false;
    }
    remove(dst);
    if (rename(tmp, dst) != 0) {
        remove(tmp);
        if (err && err_len) snprintf(err, err_len, "Failed committing update slot file");
        return false;
    }
    return true;
}

bool hal_ota_reboot(void)
{
    return false; /* simulator keeps running; tests inspect installed slot */
}

void hal_ota_boot_complete(void)
{
}
