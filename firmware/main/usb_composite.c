/* USB-OTG composite device for the ESP32-S3 native USB port:
 *   - CDC-ACM interface carrying the OSM host protocol (Web Serial / ttyACM)
 *   - HID keyboard interface (report map + 8-byte boot-compatible reports)
 *   - HID FIDO interface (usage page 0xF1D0, 64-byte IN/OUT CTAPHID reports)
 *
 * TinyUSB callbacks execute on the TinyUSB task; data crossing into the
 * single app/LVGL task is queued (FIDO IN reports) or polled on the app task
 * (CDC RX frames). */
#include "usb_composite.h"
#include "usb_mode.h"
#include "sdkconfig.h"

#include <stdio.h>
#include <string.h>

#if CONFIG_OSM_USB_OTG && !CONFIG_OSM_QEMU_TEST

#include "tinyusb.h"
#include "tinyusb_default_config.h"
#include "tusb.h"
#include "class/hid/hid_device.h"
#include "class/cdc/cdc_device.h"

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"

#include "hal/hal_coop.h"
#include "hal/hal_id.h"
#include "esp_system.h"
#include "app.h"
#include "debug_ui.h"
#include "fido/fido.h"
#include "fido/fido_hid.h"
#include "transport/transport.h"

/* ---- descriptors ---- */

static const uint8_t s_kbd_report_map[] = {
    0x05, 0x01,        /* Usage Page (Generic Desktop) */
    0x09, 0x06,        /* Usage (Keyboard) */
    0xA1, 0x01,        /* Collection (Application) */
    0x05, 0x07,        /* Usage Page (Key Codes) */
    0x19, 0xE0, 0x29, 0xE7, /* Usage Min/Max modifiers */
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02,
    0x95, 0x01, 0x75, 0x08, 0x81, 0x01, /* reserved */
    0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05,
    0x91, 0x02,        /* 5 LED bits */
    0x95, 0x01, 0x75, 0x03, 0x91, 0x01,
    0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65, 0x05, 0x07,
    0x19, 0x00, 0x29, 0x65, 0x81, 0x00, /* 6-key array */
    0xC0
};

/* FIDO HID report descriptor: usage page 0xF1D0, usage 1; 64-byte IN/OUT. */
static const uint8_t s_fido_report_map[] = {
    0x06, 0xD0, 0xF1,  /* Usage Page (FIDO Alliance) */
    0x09, 0x01,        /* Usage (FIDO) */
    0xA1, 0x01,        /* Collection (Application) */
    0x09, 0x20,        /* Usage (Input Report Data) */
    0x15, 0x00,        /* Logical Min 0 */
    0x26, 0xFF, 0x00,  /* Logical Max 255 */
    0x75, 0x08,        /* Report Size 8 */
    0x95, 0x40,        /* Report Count 64 */
    0x81, 0x02,        /* Input (Data,Var,Abs) */
    0x09, 0x21,        /* Usage (Output Report Data) */
    0x15, 0x00,
    0x26, 0xFF, 0x00,
    0x75, 0x08,
    0x95, 0x40,
    0x91, 0x02,        /* Output (Data,Var,Abs) */
    0xC0
};

#define ITF_NUM_CDC       0
#define ITF_NUM_CDC_DATA  1
#define ITF_NUM_KBD       2
#define ITF_NUM_FIDO      3
#define ITF_NUM_TOTAL     4

#define EP_CDC_NOTIF 0x81
#define EP_CDC_OUT   0x02
#define EP_CDC_IN    0x82
#define EP_KBD_IN    0x83
#define EP_FIDO_OUT  0x04
#define EP_FIDO_IN   0x84

#define TUSB_DESC_TOTAL_LEN (TUD_CONFIG_DESC_LEN + TUD_CDC_DESC_LEN + \
                             TUD_HID_DESC_LEN + TUD_HID_INOUT_DESC_LEN)

static const uint8_t s_config_desc[] = {
    TUD_CONFIG_DESCRIPTOR(1, ITF_NUM_TOTAL, 0, TUSB_DESC_TOTAL_LEN, 0, 100),
    TUD_CDC_DESCRIPTOR(ITF_NUM_CDC, 4, EP_CDC_NOTIF, 8,
                       EP_CDC_OUT, EP_CDC_IN, 64),
    TUD_HID_DESCRIPTOR(ITF_NUM_KBD, 5, HID_ITF_PROTOCOL_KEYBOARD,
                       sizeof(s_kbd_report_map), EP_KBD_IN, 8, 10),
    TUD_HID_INOUT_DESCRIPTOR(ITF_NUM_FIDO, 6, HID_ITF_PROTOCOL_NONE,
                             sizeof(s_fido_report_map), EP_FIDO_OUT,
                             EP_FIDO_IN, 64, 1),
};

static const tusb_desc_device_t s_device_desc = {
    .bLength = sizeof(tusb_desc_device_t),
    .bDescriptorType = TUSB_DESC_DEVICE,
    .bcdUSB = 0x0200,
    .bDeviceClass = TUSB_CLASS_MISC,
    .bDeviceSubClass = MISC_SUBCLASS_COMMON,
    .bDeviceProtocol = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE,
    .idVendor = 0x303A,
    .idProduct = 0x8053,
    .bcdDevice = 0x0100,
    .iManufacturer = 1,
    .iProduct = 2,
    .iSerialNumber = 3,
    .bNumConfigurations = 1,
};

static char s_langid[2] = { 0x09, 0x04 };
static char s_mfr[] = "OSM";
static char s_prod[] = "OSM Security Key";
static char s_serial[24];
static char s_str_cdc[] = "OSM CDC Serial";
static char s_str_kbd[] = "OSM HID Keyboard";
static char s_str_fido[] = "OSM FIDO HID";
static const char *const s_string_ptrs[] = {
    s_langid, s_mfr, s_prod, s_serial, s_str_cdc, s_str_kbd, s_str_fido,
};

/* ---- runtime state ---- */

/* Enough room for the initial CTAPHID report plus every continuation report
 * of a maximum-length message (57-byte first payload, 59-byte continuations),
 * so a large PIN/credential request is never silently dropped mid-flight. */
#define USB_FIDO_QUEUE_LEN 48
_Static_assert(USB_FIDO_QUEUE_LEN >=
               1 + (FIDO_MAX_MESSAGE - (FIDO_HID_PACKET_SIZE - 7) +
                    (FIDO_HID_PACKET_SIZE - 5) - 1) /
                   (FIDO_HID_PACKET_SIZE - 5),
               "USB FIDO queue must fit a maximum CTAPHID message");

typedef struct {
    uint8_t data[64];
} usb_fido_evt_t;

static bool s_inited;
static bool s_prev_mounted;
static bool s_was_locked;
static uint8_t s_kbd_leds;
static QueueHandle_t s_fido_q;

/* OSM CDC framing/reassembly state (single USB client slot). */
#define USB_RX_BUF_SIZE 2048
#define USB_CDC_FRAME_MAX 1024
#define USB_POLL_BYTE_BUDGET 16384u
static bool s_osm_connected;
static uint8_t s_osm_rx[USB_RX_BUF_SIZE];
static size_t s_osm_rx_len;

/* ---- TinyUSB callbacks ---- */

static void usb_event_cb(tinyusb_event_t *event, void *arg)
{
    (void)arg;
    if (!event) return;
    if (event->id == TINYUSB_EVENT_ATTACHED) {
        usb_mode_set_attached(true);
        usb_mode_note_activity();
    } else if (event->id == TINYUSB_EVENT_DETACHED) {
        usb_mode_set_attached(false);
    }
}

uint8_t const *tud_hid_descriptor_report_cb(uint8_t instance)
{
    if (instance == 0) return s_kbd_report_map;
    return s_fido_report_map;
}

uint16_t tud_hid_get_report_cb(uint8_t instance, uint8_t report_id,
                               hid_report_type_t report_type,
                               uint8_t *buffer, uint16_t reqlen)
{
    (void)report_id;
    size_t n = 0;
    if (instance == 0) {
        if (report_type == HID_REPORT_TYPE_OUTPUT && reqlen >= 1) {
            buffer[0] = s_kbd_leds;
            return 1;
        }
        n = reqlen < 8 ? reqlen : 8;
    } else if (instance == 1) {
        if (reqlen > 64) return 0;
        n = reqlen;
    } else {
        return 0;
    }
    if (n) memset(buffer, 0, n);
    return (uint16_t)n;
}

void tud_hid_set_report_cb(uint8_t instance, uint8_t report_id,
                           hid_report_type_t report_type,
                           uint8_t const *buffer, uint16_t bufsize)
{
    (void)report_id;
    (void)report_type;
    usb_mode_note_activity();
    if (instance == 0) {
        if (buffer && bufsize >= 1) s_kbd_leds = buffer[0];
        return;
    }
    if (instance == 1 && buffer && s_fido_q) {
        if (app_is_locked()) return;
        usb_fido_evt_t evt;
        memset(&evt, 0, sizeof(evt));
        size_t n = bufsize > sizeof(evt.data) ? sizeof(evt.data) : bufsize;
        memcpy(evt.data, buffer, n);
        /* Never block the TinyUSB task; host retransmits on overflow. */
        (void)xQueueSend(s_fido_q, &evt, 0);
    }
}

/* ---- public API ---- */

bool usb_composite_init(void)
{
    if (s_inited) return true;
    uint8_t uid[6];
    hal_device_uid_bytes(uid);
    snprintf(s_serial, sizeof(s_serial), "OSM-%02X%02X%02X%02X%02X%02X",
             uid[0], uid[1], uid[2], uid[3], uid[4], uid[5]);
    s_fido_q = xQueueCreate(USB_FIDO_QUEUE_LEN, sizeof(usb_fido_evt_t));
    if (!s_fido_q) return false;
    tinyusb_config_t cfg = TINYUSB_DEFAULT_CONFIG(usb_event_cb, NULL);
    cfg.descriptor.device = &s_device_desc;
    cfg.descriptor.string = (const char **)s_string_ptrs;
    cfg.descriptor.string_count = (int)(sizeof(s_string_ptrs) /
                                        sizeof(s_string_ptrs[0]));
    cfg.descriptor.full_speed_config = s_config_desc;
    cfg.descriptor.high_speed_config = s_config_desc;
    esp_err_t err = tinyusb_driver_install(&cfg);
    if (err != ESP_OK) {
        vQueueDelete(s_fido_q);
        s_fido_q = NULL;
        return false;
    }
    s_inited = true;
    s_prev_mounted = false;
    s_was_locked = app_is_locked();
    usb_mode_note_activity();
    return true;
}

bool usb_composite_active(void)
{
    return s_inited && usb_mode_is_active();
}

bool usb_hid_ready(void)
{
    return s_inited && tud_mounted() && tud_ready();
}

bool usb_hid_send_report(const uint8_t report[8])
{
    if (!report || app_is_locked() || !usb_hid_ready()) return false;
    for (int i = 0; i < 50 && !tud_hid_n_ready(0); i++) {
        vTaskDelay(pdMS_TO_TICKS(1));
        hal_cooperate();
    }
    if (!tud_hid_n_ready(0)) return false;
    bool ok = tud_hid_n_report(0, 0, report, 8);
    if (ok) usb_mode_note_activity();
    return ok;
}

bool usb_hid_caps_lock(void)
{
    return (s_kbd_leds & 0x02u) != 0;
}

bool usb_fido_send_report(const uint8_t report[64])
{
    if (!report || app_is_locked() || !usb_hid_ready()) return false;
    for (int i = 0; i < 100 && !tud_hid_n_ready(1); i++) {
        vTaskDelay(pdMS_TO_TICKS(1));
        hal_cooperate();
    }
    if (!tud_hid_n_ready(1)) return false;
    bool ok = tud_hid_n_report(1, 0, report, 64);
    if (ok) usb_mode_note_activity();
    return ok;
}

/* ---- Dev-only debug console multiplexed on CDC-ACM ----
 * Valid OSM protocol frames start with a 4-byte length <= 1024, so the first
 * byte is always 0x00. Text lines starting with CMD: are parsed as debug_ui
 * commands and replied to as plain CMD:... lines on the same CDC stream. */

#if CONFIG_OSM_DEBUG_UI
#define USB_DBG_LINE_MAX 384
static char s_dbg_line[USB_DBG_LINE_MAX];
static size_t s_dbg_len;
static bool s_dbg_overflow;
static uint8_t s_dbg_bin_hdr[6];
static size_t s_dbg_bin_hdr_len;
static size_t s_dbg_bin_skip;

static void usb_dbg_reset(void)
{
    s_dbg_len = 0;
    s_dbg_overflow = false;
    s_dbg_bin_hdr_len = 0;
    s_dbg_bin_skip = 0;
}

static void usb_dbg_write(const char *data, size_t len)
{
    if (!data || len == 0) return;
    size_t off = 0;
    for (int attempt = 0; attempt < 200 && off < len; attempt++) {
        if (!tud_mounted() || !tud_cdc_connected()) return;
        uint32_t avail = tud_cdc_write_available();
        if (avail > 0) {
            size_t chunk = len - off;
            if (chunk > avail) chunk = avail;
            uint32_t wrote = tud_cdc_write(data + off, (uint32_t)chunk);
            off += wrote;
            (void)tud_cdc_write_flush();
        }
        if (off < len) vTaskDelay(pdMS_TO_TICKS(1));
    }
    usb_mode_note_activity();
}

static void usb_dbg_finish_line(void)
{
    const char *resp = NULL;
    size_t rlen = 0;
    bool reboot = false;
    if (s_dbg_overflow) {
        resp = "CMD:ERR:command_too_long\n";
        rlen = strlen(resp);
    } else if (s_dbg_len > 0) {
        s_dbg_line[s_dbg_len] = '\0';
        if (!debug_ui_handle_cdc_line(s_dbg_line, &resp, &rlen, &reboot))
            resp = NULL;
    }
    usb_dbg_reset();
    if (!resp) return;
    usb_dbg_write(resp, rlen);
    if (reboot) {
        /* Flush the composite CDC response, then restart into the newly
         * armed mode. Matches the USB-Serial/JTAG debug console contract. */
        for (int i = 0; i < 200 && tud_mounted() && tud_cdc_connected(); i++) {
            if (tud_cdc_write_flush()) break;
            vTaskDelay(pdMS_TO_TICKS(1));
        }
        vTaskDelay(pdMS_TO_TICKS(500));
        esp_restart();
    }
}
#else
static inline void usb_dbg_reset(void) {}
#endif

void usb_composite_poll(void)
{
    if (!s_inited || !usb_mode_is_active()) return;
    bool locked = app_is_locked();
    if (locked != s_was_locked) {
        if (locked) {
            if (s_fido_q) xQueueReset(s_fido_q);
            fido_hid_reset();
        }
        s_was_locked = locked;
    }
    bool mounted = tud_mounted();
    if (mounted != s_prev_mounted) {
        if (!mounted) {
            if (s_fido_q) xQueueReset(s_fido_q);
            fido_hid_reset();
        }
        s_prev_mounted = mounted;
    }
    if (!mounted || !s_fido_q) return;
    usb_fido_evt_t evt;
    for (int drained = 0; drained < USB_FIDO_QUEUE_LEN; drained++) {
        if (xQueueReceive(s_fido_q, &evt, 0) != pdTRUE) break;
        if (locked) continue;
        fido_hid_on_report(evt.data);
    }
}

/* ---- OSM protocol over CDC-ACM ---- */

void usb_osm_init(transport_t *t, int slot)
{
    if (!t || slot < 0 || slot >= TRANSPORT_MAX_CLIENTS) return;
    memset(&t->clients[slot], 0, sizeof(t->clients[slot]));
    t->clients[slot].state = CLIENT_DISCONNECTED;
    s_osm_connected = false;
    s_osm_rx_len = 0;
    usb_dbg_reset();
}

void usb_osm_stop(transport_t *t, int slot)
{
    if (!t || slot < 0 || slot >= TRANSPORT_MAX_CLIENTS) return;
    if (s_osm_connected && t->callbacks.on_disconnect)
        t->callbacks.on_disconnect(slot);
    memset(&t->clients[slot], 0, sizeof(t->clients[slot]));
    t->clients[slot].state = CLIENT_DISCONNECTED;
    s_osm_connected = false;
    s_osm_rx_len = 0;
    if (tud_mounted()) tud_cdc_read_flush();
    usb_dbg_reset();
}

static uint8_t s_osm_dispatch[USB_CDC_FRAME_MAX];

static void usb_osm_parse(transport_t *t, int slot)
{
    while (s_osm_rx_len >= 6 && s_osm_connected && t->running) {
        uint32_t msg_len = ((uint32_t)s_osm_rx[0] << 24) |
                           ((uint32_t)s_osm_rx[1] << 16) |
                           ((uint32_t)s_osm_rx[2] << 8) |
                           (uint32_t)s_osm_rx[3];
        uint16_t uuid = (uint16_t)(((uint16_t)s_osm_rx[4] << 8) |
                                   (uint16_t)s_osm_rx[5]);
        if (msg_len == 0 || msg_len > USB_CDC_FRAME_MAX) {
            s_osm_rx_len = 0;
            return;
        }
        size_t used = 6 + (size_t)msg_len;
        if (s_osm_rx_len < used) return;
        /* Consume the frame before invoking app callbacks: a callback may
         * fail closed and lock the device (stopping/resetting this transport)
         * synchronously. */
        memcpy(s_osm_dispatch, s_osm_rx + 6, msg_len);
        size_t remaining = s_osm_rx_len - used;
        if (remaining > 0)
            memmove(s_osm_rx, s_osm_rx + used, remaining);
        s_osm_rx_len = remaining;
        if (uuid == CHAR_UUID_FW)
            transport_process_stream(t, slot, uuid, s_osm_dispatch, msg_len);
        else
            transport_process_fragment(t, slot, uuid, s_osm_dispatch, msg_len);
        if (!s_osm_connected || !t->running) {
            s_osm_rx_len = 0;
            return;
        }
        hal_cooperate();
    }
}

static void usb_osm_feed(transport_t *t, int slot,
                         const uint8_t *buf, size_t got)
{
    size_t pos = 0;
    while (pos < got && s_osm_connected) {
#if CONFIG_OSM_DEBUG_UI
        /* Empty CR/LF lines between debug commands are framing noise, not
         * the first byte of a binary frame length header. */
        if (s_osm_rx_len == 0 && s_dbg_len == 0 && !s_dbg_overflow &&
            (buf[pos] == '\r' || buf[pos] == '\n')) {
            pos++;
            continue;
        }
        /* At a frame boundary, printable ASCII starts a debug line;
         * valid binary protocol frames always start with length 0x00. */
        if (s_osm_rx_len == 0 &&
            (s_dbg_len > 0 || s_dbg_overflow) &&
            !(buf[pos] >= 0x20 && buf[pos] < 0x7f) &&
            buf[pos] != '\r' && buf[pos] != '\n') {
            /* A non-printable byte inside an incomplete debug line aborts
             * the line and starts a binary OSM frame instead of swallowing
             * it as command text (mirrors the locked debug-only feed). */
            usb_dbg_reset();
        }
        if (s_osm_rx_len == 0 &&
            (s_dbg_len > 0 || s_dbg_overflow ||
             (buf[pos] >= 0x20 && buf[pos] < 0x7f))) {
            char c = (char)buf[pos++];
            if (c == '\r') continue;
            if (c == '\n') {
                usb_dbg_finish_line();
                continue;
            }
            if (s_dbg_len + 1 < sizeof(s_dbg_line))
                s_dbg_line[s_dbg_len++] = c;
            else
                s_dbg_overflow = true;
            continue;
        }
#endif
        if (s_osm_rx_len < 6) {
            size_t take = 6 - s_osm_rx_len;
            if (take > got - pos) take = got - pos;
            memcpy(s_osm_rx + s_osm_rx_len, buf + pos, take);
            s_osm_rx_len += take;
            pos += take;
            if (s_osm_rx_len < 6) continue;
        }
        uint32_t msg_len = ((uint32_t)s_osm_rx[0] << 24) |
                           ((uint32_t)s_osm_rx[1] << 16) |
                           ((uint32_t)s_osm_rx[2] << 8) |
                           (uint32_t)s_osm_rx[3];
        if (msg_len == 0 || msg_len > USB_CDC_FRAME_MAX) {
            /* Consume all six header bytes before resynchronizing so the
             * UUID bytes cannot be misread as the next frame's length. */
            s_osm_rx_len = 0;
            continue;
        }
        size_t total = 6 + (size_t)msg_len;
        if (s_osm_rx_len < total) {
            size_t take = total - s_osm_rx_len;
            if (take > got - pos) take = got - pos;
            memcpy(s_osm_rx + s_osm_rx_len, buf + pos, take);
            s_osm_rx_len += take;
            pos += take;
        }
        if (s_osm_rx_len == total)
            usb_osm_parse(t, slot);
    }
}

#if CONFIG_OSM_DEBUG_UI
/* While the OSM transport is stopped (locked device) the composite CDC
 * interface remains only as the dev debug console: printable command lines
 * are still accepted, but binary OSM protocol frames are discarded and no
 * transport client/session is created. */
static void usb_dbg_only_feed(const uint8_t *buf, size_t got)
{
    for (size_t i = 0; i < got; i++) {
        uint8_t b = buf[i];
        if (s_dbg_bin_skip > 0) {
            s_dbg_bin_skip--;
            continue;
        }
        if (s_dbg_bin_hdr_len > 0) {
            s_dbg_bin_hdr[s_dbg_bin_hdr_len++] = b;
            if (s_dbg_bin_hdr_len == sizeof(s_dbg_bin_hdr)) {
                uint32_t msg_len =
                    ((uint32_t)s_dbg_bin_hdr[0] << 24) |
                    ((uint32_t)s_dbg_bin_hdr[1] << 16) |
                    ((uint32_t)s_dbg_bin_hdr[2] << 8) |
                    (uint32_t)s_dbg_bin_hdr[3];
                s_dbg_bin_hdr_len = 0;
                if (msg_len > 0 && msg_len <= USB_CDC_FRAME_MAX) {
                    s_dbg_bin_skip = msg_len;
                }
            }
            continue;
        }
        if (s_dbg_len == 0 && !s_dbg_overflow) {
            if (b == '\r' || b == '\n') continue;
            if (b >= 0x20 && b < 0x7f) {
                s_dbg_line[s_dbg_len++] = (char)b;
                continue;
            }
            /* Non-printable byte at command boundary: discard the complete
             * binary protocol frame (length-prefixed header + payload) so
             * bytes inside it can never be parsed as debug commands. */
            s_dbg_bin_hdr[0] = b;
            s_dbg_bin_hdr_len = 1;
            continue;
        }
        if (b == '\r') continue;
        if (b == '\n') {
            usb_dbg_finish_line();
            continue;
        }
        if (b >= 0x20 && b < 0x7f) {
            if (s_dbg_len + 1 < sizeof(s_dbg_line))
                s_dbg_line[s_dbg_len++] = (char)b;
            else
                s_dbg_overflow = true;
        } else {
            usb_dbg_reset();
            s_dbg_bin_hdr[0] = b;
            s_dbg_bin_hdr_len = 1;
        }
    }
}

static void usb_dbg_only_poll(void)
{
    uint32_t budget = USB_POLL_BYTE_BUDGET;
    while (budget > 0) {
        uint32_t avail = tud_cdc_available();
        if (avail == 0) break;
        uint8_t tmp[512];
        uint32_t want = avail;
        if (want > sizeof(tmp)) want = (uint32_t)sizeof(tmp);
        if (want > budget) want = budget;
        uint32_t got = tud_cdc_read(tmp, want);
        if (got == 0) break;
        usb_mode_note_activity();
        budget -= got;
        usb_dbg_only_feed(tmp, got);
    }
}
#else
static void usb_cdc_discard_poll(void)
{
    uint32_t budget = USB_POLL_BYTE_BUDGET;
    while (budget > 0) {
        uint32_t avail = tud_cdc_available();
        if (avail == 0) break;
        uint8_t tmp[512];
        uint32_t want = avail;
        if (want > sizeof(tmp)) want = (uint32_t)sizeof(tmp);
        if (want > budget) want = budget;
        uint32_t got = tud_cdc_read(tmp, want);
        if (got == 0) break;
        budget -= got;
    }
}
#endif

void usb_osm_poll(transport_t *t, int slot)
{
    if (!t || slot < 0 || slot >= TRANSPORT_MAX_CLIENTS) return;
    if (!usb_composite_active()) return;
    if (!t->running) {
        /* Locked: drain CDC input without dispatching OSM frames. Dev builds
         * keep the text debug console; production discards everything so
         * stale bytes cannot execute after unlock. */
        if (tud_mounted() && tud_cdc_connected()) {
#if CONFIG_OSM_DEBUG_UI
            usb_dbg_only_poll();
#else
            usb_cdc_discard_poll();
#endif
        }
        return;
    }
    bool connected = tud_mounted() && tud_cdc_connected();
    if (connected != s_osm_connected) {
        if (connected) {
            memset(&t->clients[slot], 0, sizeof(t->clients[slot]));
            t->clients[slot].state = CLIENT_CONNECTED;
            t->clients[slot].stream_max_frame = 1024;
            t->clients[slot].stream_window = 32768;
            snprintf(t->clients[slot].name, sizeof(t->clients[slot].name),
                     "USB-%d", slot);
            s_osm_connected = true;
            s_osm_rx_len = 0;
            usb_dbg_reset();
            if (t->callbacks.on_connect) t->callbacks.on_connect(slot);
        } else {
            usb_osm_stop(t, slot);
        }
        usb_mode_note_activity();
    }
    if (!connected) return;
    /* CDC RX is drained in a bounded burst rather than one small slice per
     * timer tick. 16 KiB per poll keeps the 32 KiB firmware stream window
     * full while yielding between app ticks; TinyUSB preempts on core 1 and
     * refills its FIFO as this loop consumes it. */
    uint32_t budget = USB_POLL_BYTE_BUDGET;
    while (budget > 0 && s_osm_connected) {
        uint32_t avail = tud_cdc_available();
        if (avail == 0) break;
        uint8_t tmp[512];
        uint32_t want = avail;
        if (want > sizeof(tmp)) want = (uint32_t)sizeof(tmp);
        if (want > budget) want = budget;
        uint32_t got = tud_cdc_read(tmp, want);
        if (got == 0) break;
        usb_mode_note_activity();
        budget -= got;
        usb_osm_feed(t, slot, tmp, got);
    }
}

bool usb_osm_send_raw(transport_t *t, int slot, uint16_t char_uuid,
                      const uint8_t *data, size_t len)
{
    if (!t || slot < 0 || slot >= TRANSPORT_MAX_CLIENTS) return false;
    if (!t->running || !usb_composite_active() || !s_osm_connected ||
        t->clients[slot].state != CLIENT_CONNECTED)
        return false;
    if (char_uuid != CHAR_UUID_TX || !data || len == 0 ||
        len > TRANSPORT_MTU)
        return false;
    uint32_t need = (uint32_t)len + 6;
    for (int i = 0; i < 100; i++) {
        if (!tud_mounted() || !tud_cdc_connected()) return false;
        if (tud_cdc_write_available() >= need) break;
        vTaskDelay(pdMS_TO_TICKS(1));
        hal_cooperate();
    }
    if (tud_cdc_write_available() < need) return false;
    uint8_t hdr[6] = {
        (uint8_t)(len >> 24), (uint8_t)(len >> 16),
        (uint8_t)(len >> 8), (uint8_t)len,
        (uint8_t)(char_uuid >> 8), (uint8_t)char_uuid,
    };
    uint32_t w1 = tud_cdc_write(hdr, sizeof(hdr));
    uint32_t w2 = tud_cdc_write(data, (uint32_t)len);
    (void)tud_cdc_write_flush();
    if (w1 != sizeof(hdr) || w2 != len) return false;
    usb_mode_note_activity();
    return true;
}

bool usb_osm_can_send(transport_t *t, int slot, size_t wire_bytes)
{
    if (!t || slot < 0 || slot >= TRANSPORT_MAX_CLIENTS) return false;
    if (!t->running || !usb_composite_active() || !s_osm_connected ||
        t->clients[slot].state != CLIENT_CONNECTED)
        return false;
    if (!tud_mounted() || !tud_cdc_connected() || wire_bytes == 0)
        return false;
    /* Ensure the first fragment can be enqueued without sleeping in
     * usb_osm_send_raw(); a stalled CDC host must not block the app task for
     * every queued outbox entry on each poll. */
    size_t need = 6u + TRANSPORT_MTU;
    if (wire_bytes < need) need = wire_bytes;
    return tud_cdc_write_available() >= need;
}

#else /* !CONFIG_OSM_USB_OTG || CONFIG_OSM_QEMU_TEST */

bool usb_composite_init(void) { return false; }
bool usb_composite_active(void) { return false; }
void usb_composite_poll(void) {}
bool usb_hid_ready(void) { return false; }
bool usb_hid_send_report(const uint8_t report[8]) { (void)report; return false; }
bool usb_hid_caps_lock(void) { return false; }
bool usb_fido_send_report(const uint8_t report[64])
{
    (void)report;
    return false;
}
void usb_osm_init(transport_t *t, int slot)
{
    if (!t || slot < 0 || slot >= TRANSPORT_MAX_CLIENTS) return;
    memset(&t->clients[slot], 0, sizeof(t->clients[slot]));
    t->clients[slot].state = CLIENT_DISCONNECTED;
}
void usb_osm_stop(transport_t *t, int slot)
{
    if (!t || slot < 0 || slot >= TRANSPORT_MAX_CLIENTS) return;
    memset(&t->clients[slot], 0, sizeof(t->clients[slot]));
    t->clients[slot].state = CLIENT_DISCONNECTED;
}
void usb_osm_poll(transport_t *t, int slot)
{
    (void)t;
    (void)slot;
}
bool usb_osm_send_raw(transport_t *t, int slot, uint16_t char_uuid,
                      const uint8_t *data, size_t len)
{
    (void)t; (void)slot; (void)char_uuid; (void)data; (void)len;
    return false;
}
bool usb_osm_can_send(transport_t *t, int slot, size_t wire_bytes)
{
    (void)t; (void)slot; (void)wire_bytes;
    return false;
}

#endif
