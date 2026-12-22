/* hal_rng_posix.c — POSIX random number generation for the simulator.
 * Must never silently return predictable/partially filled bytes: device root
 * keys, tokens and nonces depend on this. */
#include "hal/hal_rng.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

void hal_random_bytes(void *buf, size_t len)
{
    if (!buf || len == 0) return;
    unsigned char *out = (unsigned char *)buf;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t done = 0;
        while (done < len) {
            ssize_t n = read(fd, out + done, len - done);
            if (n > 0) { done += (size_t)n; continue; }
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        close(fd);
        if (done == len) return;
    }
    fprintf(stderr, "FATAL: system RNG unavailable\n");
    abort();
}
