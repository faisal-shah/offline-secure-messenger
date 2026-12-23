/* Desktop microSD emulation: ./sdcard directory (or $OSM_SD_ROOT). */
#include "hal/hal_sd.h"
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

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

static void clear_dir_contents(const char *path)
{
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;
        char full[600];
        if (snprintf(full, sizeof(full), "%s/%s", path, ent->d_name) >=
            (int)sizeof(full))
            continue;
        struct stat st;
        if (stat(full, &st) == 0 && S_ISDIR(st.st_mode))
            clear_dir_contents(full);
        unlink(full);
        rmdir(full);
    }
    closedir(d);
}

bool hal_sd_format(hal_sd_progress_cb_t cb, void *ctx)
{
    const char *disable = getenv("OSM_SD_DISABLE");
    if (disable && disable[0] == '1') return false;
    if (cb) cb(5, "Preparing microSD card...", ctx);
    const char *env_root = getenv("OSM_SD_ROOT");
    if (env_root && env_root[0])
        snprintf(s_root, sizeof(s_root), "%s", env_root);
    else
        snprintf(s_root, sizeof(s_root), "./sdcard");
    if (cb) cb(20, "Erasing card contents...", ctx);
    clear_dir_contents(s_root);
    usleep(10000);
    if (cb) cb(45, "Creating FAT32 filesystem...", ctx);
    if (mkdir(s_root, 0755) != 0) {
        struct stat st;
        if (stat(s_root, &st) != 0 || !S_ISDIR(st.st_mode)) {
            s_mounted = false;
            return false;
        }
    }
    usleep(20000);
    if (cb) cb(80, "Mounting formatted card...", ctx);
    s_mounted = true;
    if (cb) cb(100, "microSD card ready", ctx);
    return true;
}
