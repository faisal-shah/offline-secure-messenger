/* ESP32-S3 firmware HID keyboard backend.
 *
 * Routes hal_hid.h to a real HID sink: BLE HOGP over the NimBLE HID service
 * (encrypted/bonded link, report or boot keyboard). The USB-OTG HID path is
 * layered on in usb_composite.c when the USB build profile is enabled.
 * Text is restricted to printable US-layout ASCII; non-ASCII returns
 * HAL_HID_ERR_UNSUPPORTED without emitting partial output. */
#include "hal/hal_hid.h"
#include "hal/hal_coop.h"
#include "hal/hal_time.h"
#include "sdkconfig.h"

#include <string.h>

#ifndef CONFIG_OSM_QEMU_TEST
#include "ble_services.h"
#include "usb_composite.h"
#endif

typedef struct {
    uint8_t usage;
    bool shift;
} hid_char_map_t;

/* Map printable US-layout ASCII to HID keyboard usage + shift. */
static bool ascii_to_hid(char c, uint8_t *usage, bool *shift)
{
    *shift = false;
    if (c >= 'a' && c <= 'z') {
        *usage = (uint8_t)(0x04 + (c - 'a'));
        return true;
    }
    if (c >= 'A' && c <= 'Z') {
        *usage = (uint8_t)(0x04 + (c - 'A'));
        *shift = true;
        return true;
    }
    if (c >= '1' && c <= '9') {
        *usage = (uint8_t)(0x1E + (c - '1'));
        return true;
    }
    switch (c) {
    case '0': *usage = 0x27; return true;
    case '\n': *usage = 0x28; return true;
    case '\r': *usage = 0x28; return true;
    case '\t': *usage = 0x2B; return true;
    case ' ': *usage = 0x2C; return true;
    case '-': *usage = 0x2D; return true;
    case '=': *usage = 0x2E; return true;
    case '[': *usage = 0x2F; return true;
    case ']': *usage = 0x30; return true;
    case '\\': *usage = 0x31; return true;
    case ';': *usage = 0x33; return true;
    case '\'': *usage = 0x34; return true;
    case '`': *usage = 0x35; return true;
    case ',': *usage = 0x36; return true;
    case '.': *usage = 0x37; return true;
    case '/': *usage = 0x38; return true;
    case '!': *usage = 0x1E; *shift = true; return true;
    case '@': *usage = 0x1F; *shift = true; return true;
    case '#': *usage = 0x20; *shift = true; return true;
    case '$': *usage = 0x21; *shift = true; return true;
    case '%': *usage = 0x22; *shift = true; return true;
    case '^': *usage = 0x23; *shift = true; return true;
    case '&': *usage = 0x24; *shift = true; return true;
    case '*': *usage = 0x25; *shift = true; return true;
    case '(': *usage = 0x26; *shift = true; return true;
    case ')': *usage = 0x27; *shift = true; return true;
    case '_': *usage = 0x2D; *shift = true; return true;
    case '+': *usage = 0x2E; *shift = true; return true;
    case '{': *usage = 0x2F; *shift = true; return true;
    case '}': *usage = 0x30; *shift = true; return true;
    case '|': *usage = 0x31; *shift = true; return true;
    case ':': *usage = 0x33; *shift = true; return true;
    case '"': *usage = 0x34; *shift = true; return true;
    case '~': *usage = 0x35; *shift = true; return true;
    case '<': *usage = 0x36; *shift = true; return true;
    case '>': *usage = 0x37; *shift = true; return true;
    case '?': *usage = 0x38; *shift = true; return true;
    default:
        return false;
    }
}

enum {
    HID_BACKEND_NONE = 0,
    HID_BACKEND_USB = 1,
    HID_BACKEND_BLE = 2,
};

static int select_backend(void)
{
#ifndef CONFIG_OSM_QEMU_TEST
    if (usb_hid_ready()) return HID_BACKEND_USB;
    if (ble_hid_ready()) return HID_BACKEND_BLE;
#endif
    return HID_BACKEND_NONE;
}

static bool backend_ready(void)
{
    return select_backend() != HID_BACKEND_NONE;
}

static const char *backend_name(void)
{
    int backend = select_backend();
    if (backend == HID_BACKEND_USB) return "usb-hid";
    if (backend == HID_BACKEND_BLE) return "ble-hogp";
    return "none";
}

static bool backend_send_on(int backend, const uint8_t report[8])
{
#ifndef CONFIG_OSM_QEMU_TEST
    if (backend == HID_BACKEND_USB) return usb_hid_send_report(report);
    if (backend == HID_BACKEND_BLE) return ble_hid_send_report(report);
#else
    (void)backend;
    (void)report;
#endif
    return false;
}

static bool backend_caps_lock_on(int backend)
{
#ifndef CONFIG_OSM_QEMU_TEST
    if (backend == HID_BACKEND_USB) return usb_hid_caps_lock();
    if (backend == HID_BACKEND_BLE) return ble_hid_caps_lock();
#else
    (void)backend;
#endif
    return false;
}

static bool emit_key_on(int backend, uint8_t modifier, uint8_t usage)
{
    uint8_t report[8] = { modifier, 0, usage, 0, 0, 0, 0, 0 };
    if (!backend_send_on(backend, report)) return false;
    hal_delay_ms(8);
    memset(report, 0, sizeof(report));
    if (!backend_send_on(backend, report)) return false;
    hal_delay_ms(8);
    return true;
}

void hal_hid_init(void)
{
}

bool hal_hid_available(void)
{
    return backend_ready();
}

const char *hal_hid_sink_name(void)
{
    return backend_name();
}

hal_hid_result_t hal_hid_type_text(const char *text)
{
    if (!text || !text[0]) return HAL_HID_ERR_EMPTY;
    size_t len = 0;
    while (text[len]) {
        if (len >= HAL_HID_MAX_TYPE_LEN) return HAL_HID_ERR_TOO_LONG;
        len++;
    }
    /* Validate the whole value before emitting the first keystroke. */
    for (size_t i = 0; i < len; i++) {
        uint8_t usage;
        bool shift;
        if (!ascii_to_hid(text[i], &usage, &shift))
            return HAL_HID_ERR_UNSUPPORTED;
    }
    int backend = select_backend();
    if (backend == HID_BACKEND_NONE) return HAL_HID_NO_SINK;

    /* Pin the operation to one physical host for the whole string; never
     * complete a password or field on a different transport if USB/BLE
     * changes mid-typing. */
    bool caps = backend_caps_lock_on(backend);
    for (size_t i = 0; i < len; i++) {
        uint8_t usage = 0;
        bool shift = false;
        (void)ascii_to_hid(text[i], &usage, &shift);
        /* Caps Lock applies only to alphabetic keys. */
        if ((usage >= 0x04 && usage <= 0x1D)) shift = shift != caps;
        uint8_t modifier = shift ? 0x02 : 0x00; /* Left Shift */
        if (!emit_key_on(backend, modifier, usage)) {
            uint8_t release[8] = {0};
            (void)backend_send_on(backend, release);
            return HAL_HID_ERR_IO;
        }
        /* Each key takes ~16 ms; feed/yield periodically so long field values
         * stay under the 5 s Task WDT and other work runs. */
        hal_cooperate();
    }
    return HAL_HID_OK;
}

void hal_hid_clear_recorded(void)
{
#ifndef CONFIG_OSM_QEMU_TEST
    uint8_t release[8] = {0};
    if (usb_hid_ready()) (void)usb_hid_send_report(release);
    if (ble_hid_ready()) (void)ble_hid_send_report(release);
#endif
}
