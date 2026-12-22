/* Desktop microSD emulation: ./sdcard directory (or $OSM_SD_ROOT). */
#include "hal/hal_sd.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>

static bool s_mounted;
static char s_root[512] = "./sdcard";

bool hal_sd_mount(void)
{
    const char *disable = getenv("OSM_SD_DISABLE");
    if (disable && disable[0] == '1') {
        s_mounted = false;
        return false;
    }
    const char *env_root = getenv("OSM_SD_ROOT");
    if (env_root && env_root[0])
        snprintf(s_root, sizeof(s_root), "%s", env_root);
    else
        snprintf(s_root, sizeof(s_root), "./sdcard");
    mkdir(s_root, 0755);
    s_mounted = true;
    return true;
}

void hal_sd_unmount(void)
{
    s_mounted = false;
}

bool hal_sd_is_mounted(void)
{
    return s_mounted;
}

const char *hal_sd_root(void)
{
    return s_root;
}

bool hal_sd_get_usage(uint64_t *total_bytes, uint64_t *free_bytes)
{
    if (!s_mounted) return false;
    struct statvfs st;
    if (statvfs(s_root, &st) != 0) return false;
    if (total_bytes) *total_bytes = (uint64_t)st.f_blocks * st.f_frsize;
    if (free_bytes) *free_bytes = (uint64_t)st.f_bavail * st.f_frsize;
    return true;
}
