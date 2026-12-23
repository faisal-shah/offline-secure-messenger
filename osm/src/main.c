/**
 * Secure Communicator — Desktop simulator entry point.
 * LVGL + SDL2 on a 320x480 portrait touch panel (same geometry as the
 * ES3C35P / Hosyond ESP32-S3 3.5" board).
 */

#include "lvgl.h"
#include "app.h"
#include "hal/hal_time.h"
#include "version.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SDL_DEFAULT_ZOOM 1

static uint32_t tick_get_cb(void)
{
    return hal_get_ms();
}

static void print_usage(FILE *out)
{
    fprintf(out,
        "Offline Secure Messenger - 320x480 touch simulator\n"
        "\n"
        "Usage: secure_communicator [OPTIONS]\n"
        "\n"
        "Options:\n"
        "  --port PORT       TCP transport port, 1-65535 (default 19200)\n"
        "  --name NAME       Device name hint / window title\n"
        "  --zoom N          SDL window zoom 1-3 (default 1)\n"
        "  --data-dir DIR    Directory for osm_data.img, device_root.bin,\n"
        "                    sdcard/ and screenshots/ (created if needed)\n"
        "  --test            Run the built-in headless test suite\n"
        "  -h, --help        Show this help and exit\n"
        "  -V, --version     Show version and build ID and exit\n"
        "\n"
        "Test/runtime environment variables:\n"
        "  SDL_VIDEODRIVER=dummy   Run without a display (automation/tests)\n"
        "  OSM_AUTO_PAIR=1         Auto-approve pairing (test only)\n"
        "  OSM_AUTO_UNLOCK_PIN=N   Create/unlock vault PIN at boot (test only)\n"
        "  OSM_SD_DISABLE=1        Disable ./sdcard mirror emulation\n"
        "  OSM_SD_ROOT=DIR         Alternate microSD emulation directory\n"
        "\n"
        "The interactive stdin command protocol (CMD:...) is documented in\n"
        "osm/README.md. For a complete two-device + web session run:\n"
        "  ./dev up\n");
}

static bool mkdir_p(const char *path, char *err, size_t err_len)
{
    char tmp[1024];
    if (!path || !path[0]) {
        snprintf(err, err_len, "data directory path is empty");
        return false;
    }
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) {
        snprintf(err, err_len, "data directory path is too long");
        return false;
    }
    memcpy(tmp, path, len + 1);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';

    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/') continue;
        *p = '\0';
        if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
            snprintf(err, err_len, "cannot create '%s': %s", tmp, strerror(errno));
            return false;
        }
        *p = '/';
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        snprintf(err, err_len, "cannot create '%s': %s", tmp, strerror(errno));
        return false;
    }
    struct stat st;
    if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) {
        snprintf(err, err_len, "'%s' is not a directory", tmp);
        return false;
    }
    return true;
}

static int usage_error(const char *fmt, const char *arg)
{
    fprintf(stderr, fmt, arg);
    fprintf(stderr, "\nTry '--help' for usage.\n");
    return 2;
}

int main(int argc, char *argv[])
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    setvbuf(stderr, NULL, _IOLBF, 0);

    bool test_mode = false;
    uint16_t port = TRANSPORT_DEFAULT_PORT;
    const char *name = "";
    const char *data_dir = NULL;
    int zoom = SDL_DEFAULT_ZOOM;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(stdout);
            return 0;
        } else if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0) {
            printf("Offline Secure Messenger %s (build %s)\n",
                   osm_get_version(), osm_get_build_id());
            return 0;
        } else if (strcmp(argv[i], "--test") == 0) {
            test_mode = true;
        } else if (strcmp(argv[i], "--port") == 0) {
            if (i + 1 >= argc)
                return usage_error("%s requires a value", "--port");
            const char *val = argv[++i];
            char *end = NULL;
            errno = 0;
            long v = strtol(val, &end, 10);
            if (errno || !end || end == val || *end || v < 1 || v > 65535)
                return usage_error("Invalid --port (expected 1-65535): %s", val);
            port = (uint16_t)v;
        } else if (strcmp(argv[i], "--name") == 0) {
            if (i + 1 >= argc)
                return usage_error("%s requires a value", "--name");
            name = argv[++i];
        } else if (strcmp(argv[i], "--data-dir") == 0) {
            if (i + 1 >= argc)
                return usage_error("%s requires a value", "--data-dir");
            data_dir = argv[++i];
        } else if (strcmp(argv[i], "--zoom") == 0) {
            if (i + 1 >= argc)
                return usage_error("%s requires a value", "--zoom");
            const char *val = argv[++i];
            char *end = NULL;
            errno = 0;
            long v = strtol(val, &end, 10);
            if (errno || !end || end == val || *end || v < 1 || v > 3)
                return usage_error("Invalid --zoom (expected 1-3): %s", val);
            zoom = (int)v;
        } else {
            return usage_error("Unknown option: %s", argv[i]);
        }
    }

    if (data_dir) {
        char err[160];
        if (!mkdir_p(data_dir, err, sizeof(err)))
            return usage_error("--data-dir failed: %s", err);
        if (chdir(data_dir) != 0)
            return usage_error("--data-dir failed: %s", strerror(errno));
    }

#ifdef TRANSPORT_BLE
    printf("[OSM] Transport: BLE (BlueZ)\n");
#else
    printf("[OSM] Transport: TCP (port %d)\n", port);
#endif

    lv_init();
    lv_tick_set_cb(tick_get_cb);

    /* Device display — 320x480 portrait touchscreen (becomes default display) */
    lv_display_t *dev_disp = lv_sdl_window_create(DEVICE_HOR_RES, DEVICE_VER_RES);
    lv_sdl_window_set_zoom(dev_disp, zoom);
    lv_sdl_window_set_title(dev_disp,
        name[0] ? name : "Secure Communicator");

    /* Pointer input: mouse acts as the capacitive touch digitizer */
    lv_indev_t *mouse = lv_sdl_mouse_create();
    /* Optional physical keyboard for desktop convenience */
    lv_indev_t *kb    = lv_sdl_keyboard_create();

    /* Device input group — do NOT set as default to avoid
       auto-adding every widget from every screen/display */
    lv_group_t *dev_group = lv_group_create();
    lv_indev_set_group(kb, dev_group);

    /* Initialize the application */
    app_init(dev_disp, mouse, kb, dev_group, test_mode, port, name);

    /* Main loop */
    while (!app_should_quit()) {
        uint32_t sleep_ms = lv_timer_handler();
        if (app_should_quit()) break;
        app_transport_poll();
        if (app_should_quit()) break;
        if (test_mode) {
            app_test_tick();
        } else {
            app_poll_stdin();
        }
        if (app_should_quit()) break;
        hal_delay_ms(sleep_ms);
    }

    app_deinit();
    /* Detach widgets from the input group before LVGL tears down screens:
     * deleting grouped textareas otherwise triggers a focus change into
     * ta_clicked_cb() while the display is already being destroyed. */
    lv_group_delete(dev_group);
    lv_sdl_quit();
    lv_deinit();

    return 0;
}
