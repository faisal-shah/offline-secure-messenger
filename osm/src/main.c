/**
 * Secure Communicator — Desktop simulator entry point.
 * LVGL + SDL2 on a 320x480 portrait touch panel (same geometry as the
 * ES3C35P / Hosyond ESP32-S3 3.5" board).
 */

#include "lvgl.h"
#include "app.h"
#include "hal/hal_time.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SDL_DEFAULT_ZOOM 1

static uint32_t tick_get_cb(void)
{
    return hal_get_ms();
}

int main(int argc, char *argv[])
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    setvbuf(stderr, NULL, _IOLBF, 0);

    bool test_mode = false;
    uint16_t port = TRANSPORT_DEFAULT_PORT;
    const char *name = "";
    int zoom = SDL_DEFAULT_ZOOM;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--test") == 0) {
            test_mode = true;
        } else if (strcmp(argv[i], "--port") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "--port requires a value\n");
                return 2;
            }
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (!end || end == argv[i] || *end || v < 1 || v > 65535) {
                fprintf(stderr, "Invalid --port (expected 1-65535): %s\n", argv[i]);
                return 2;
            }
            port = (uint16_t)v;
        } else if (strcmp(argv[i], "--name") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "--name requires a value\n");
                return 2;
            }
            name = argv[++i];
        } else if (strcmp(argv[i], "--zoom") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "--zoom requires a value\n");
                return 2;
            }
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (!end || end == argv[i] || *end || v < 1 || v > 3) {
                fprintf(stderr, "Invalid --zoom (expected 1-3): %s\n", argv[i]);
                return 2;
            }
            zoom = (int)v;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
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
        app_transport_poll();
        if (test_mode) {
            app_test_tick();
        } else {
            app_poll_stdin();
        }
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
