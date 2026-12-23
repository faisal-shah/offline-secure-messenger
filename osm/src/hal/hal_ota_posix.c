/* Desktop firmware-update HAL: streams the image into ./fw_slot_image.bin.tmp
 * and atomically moves it to ./fw_slot_image.bin only on commit, so simulator
 * tests exercise begin/write/finish/commit/abort, signature checks and UI
 * without rebooting the process. Optional env failure injection:
 *   OSM_OTA_FAIL_BEGIN=1
 *   OSM_OTA_FAIL_WRITE_AT=<byte offset>
 *   OSM_OTA_FAIL_FINISH=1
 *   OSM_OTA_FAIL_COMMIT=1
 */
#include "hal_ota.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define OTA_TMP_FILE "fw_slot_image.bin.tmp"
#define OTA_DST_FILE "fw_slot_image.bin"

typedef enum {
    OTA_PHASE_IDLE = 0,
    OTA_PHASE_OPEN,
    OTA_PHASE_READY,
} ota_phase_t;

static ota_phase_t s_phase;
static FILE *s_file;
static size_t s_expected;
static size_t s_written;

static bool env_set(const char *name)
{
    const char *v = getenv(name);
    return v && v[0] && strcmp(v, "0") != 0;
}

static bool env_ulong(const char *name, unsigned long *out)
{
    const char *v = getenv(name);
    if (!v || !v[0]) return false;
    char *end = NULL;
    unsigned long n = strtoul(v, &end, 0);
    if (!end || *end != '\0') return false;
    *out = n;
    return true;
}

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

bool hal_ota_begin(size_t image_size, char *err, size_t err_len)
{
    if (s_phase != OTA_PHASE_IDLE) {
        if (err && err_len) snprintf(err, err_len, "Update already in progress");
        return false;
    }
    if (image_size == 0 || image_size > hal_ota_slot_size()) {
        if (err && err_len) snprintf(err, err_len, "Image does not fit update slot");
        return false;
    }
    if (env_set("OSM_OTA_FAIL_BEGIN")) {
        if (err && err_len) snprintf(err, err_len, "Injected OTA begin failure");
        return false;
    }
    s_file = fopen(OTA_TMP_FILE, "wb");
    if (!s_file) {
        if (err && err_len) snprintf(err, err_len, "Cannot create update slot file");
        return false;
    }
    s_expected = image_size;
    s_written = 0;
    s_phase = OTA_PHASE_OPEN;
    return true;
}

bool hal_ota_write(const uint8_t *data, size_t len, char *err, size_t err_len)
{
    if (s_phase != OTA_PHASE_OPEN || !s_file) {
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
    unsigned long fail_at = 0;
    if (env_ulong("OSM_OTA_FAIL_WRITE_AT", &fail_at) && fail_at > 0 &&
        s_written < fail_at && fail_at <= s_written + len) {
        if (err && err_len) snprintf(err, err_len, "Injected flash write failure");
        return false;
    }
    if (fwrite(data, 1, len, s_file) != len) {
        if (err && err_len) snprintf(err, err_len, "Failed writing update slot file");
        return false;
    }
    s_written += len;
    return true;
}

bool hal_ota_finish(char *err, size_t err_len)
{
    if (s_phase != OTA_PHASE_OPEN || !s_file) {
        if (err && err_len) snprintf(err, err_len, "No open update slot");
        return false;
    }
    if (s_written != s_expected) {
        if (err && err_len) snprintf(err, err_len, "Update image incomplete");
        return false;
    }
    int flush_rc = fflush(s_file);
    int close_rc = fclose(s_file);
    s_file = NULL;
    s_phase = OTA_PHASE_IDLE;
    if (flush_rc != 0 || close_rc != 0) {
        if (err && err_len) snprintf(err, err_len, "Failed finishing update slot file");
        return false;
    }
    if (env_set("OSM_OTA_FAIL_FINISH")) {
        if (err && err_len) snprintf(err, err_len, "Injected OTA validation failure");
        return false;
    }
    s_phase = OTA_PHASE_READY;
    return true;
}

bool hal_ota_commit(char *err, size_t err_len)
{
    if (s_phase != OTA_PHASE_READY) {
        if (err && err_len) snprintf(err, err_len, "Update not ready to commit");
        return false;
    }
    if (env_set("OSM_OTA_FAIL_COMMIT")) {
        s_phase = OTA_PHASE_IDLE;
        if (err && err_len) snprintf(err, err_len, "Injected OTA commit failure");
        return false;
    }
    /* POSIX rename atomically replaces an existing slot; never unlink the
     * previous working slot first or a rename failure destroys both. */
    if (rename(OTA_TMP_FILE, OTA_DST_FILE) != 0) {
        s_phase = OTA_PHASE_IDLE;
        if (err && err_len) snprintf(err, err_len, "Failed committing update slot file");
        return false;
    }
    s_phase = OTA_PHASE_IDLE;
    return true;
}

void hal_ota_abort(void)
{
    if (s_file) {
        fclose(s_file);
        s_file = NULL;
    }
    remove(OTA_TMP_FILE);
    s_phase = OTA_PHASE_IDLE;
    s_expected = 0;
    s_written = 0;
}

bool hal_ota_reboot(void)
{
    return false; /* simulator keeps running; tests inspect installed slot */
}

void hal_ota_boot_complete(void)
{
}
