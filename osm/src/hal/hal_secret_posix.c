/* Desktop emulation of the device root secret: a persistent key file in the
 * simulator working directory (not a hardware security boundary). */
#include "hal/hal_secret.h"
#include "hal/hal_rng.h"
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define ROOT_KEY_FILE "./device_root.bin"

bool hal_device_root_key(uint8_t out[32])
{
    if (!out) return false;
    int fd = open(ROOT_KEY_FILE, O_RDONLY);
    if (fd >= 0) {
        uint8_t buf[32];
        ssize_t n = read(fd, buf, sizeof(buf));
        uint8_t extra;
        ssize_t extra_n = read(fd, &extra, 1);
        close(fd);
        if (n == 32 && extra_n == 0) {
            memcpy(out, buf, 32);
            memset(buf, 0, sizeof(buf));
            memset(&extra, 0, sizeof(extra));
            return true;
        }
        /* Existing but malformed root file: fail closed instead of silently
         * rotating the root and orphaning all encrypted user data. */
        memset(buf, 0, sizeof(buf));
        memset(&extra, 0, sizeof(extra));
        return false;
    }
    if (errno != ENOENT) return false;
    uint8_t buf[32];
    hal_random_bytes(buf, sizeof(buf));
    fd = open(ROOT_KEY_FILE, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { memset(buf, 0, sizeof(buf)); return false; }
    ssize_t n = write(fd, buf, sizeof(buf));
    close(fd);
    if (n != 32) { memset(buf, 0, sizeof(buf)); return false; }
    memcpy(out, buf, 32);
    memset(buf, 0, sizeof(buf));
    return true;
}
