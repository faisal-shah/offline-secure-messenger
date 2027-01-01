#include "fido_ble.h"
#include "fido.h"
#include "fido_extram.h"
#include "../crypto.h"
#include "../hal/hal_time.h"

#include <string.h>
#ifndef OSM_MCU_BUILD
#include <stdlib.h>
#endif

/* Abandon a partial multi-fragment request that stalls mid-transfer so the
 * BLE FIDO owner is released instead of blocking other bonded connections. */
#define FIDO_BLE_RX_TIMEOUT_MS 5000u

static uint32_t rx_timeout_ms(void)
{
#ifndef OSM_MCU_BUILD
    const char *v = getenv("OSM_FIDO_BLE_RX_TIMEOUT_MS");
    if (v && *v) {
        char *end = NULL;
        long ms = strtol(v, &end, 10);
        if (end && *end == '\0' && ms >= 50 && ms <= 60000)
            return (uint32_t)ms;
    }
#endif
    return FIDO_BLE_RX_TIMEOUT_MS;
}

static fido_ble_send_fn s_send;
static void *s_send_ctx;
static uint16_t s_max_frag = FIDO_BLE_DEFAULT_MAX_FRAG;

static bool s_rx_active;
static uint8_t s_rx_cmd;
static uint16_t s_rx_len;
static uint16_t s_rx_got;
static uint8_t s_rx_next_seq;
static uint32_t s_rx_last_ms;
static FIDO_EXT_RAM_BSS uint8_t s_rx_buf[FIDO_MAX_MESSAGE];

static struct {
    uint8_t resp_cmd;
} s_sink_ctx;

static bool send_frag(const uint8_t *frag, size_t len)
{
    if (!s_send) return true;
    if (len == 0) return false;
    return s_send(s_send_ctx, frag, len);
}

static void send_message(uint8_t stat, const uint8_t *data, size_t len)
{
    if (s_max_frag < 4 || len > 65535) return;
    uint8_t frag[512];
    if (s_max_frag > sizeof(frag)) return;
    size_t hdr = 3;
    size_t first_cap = s_max_frag - hdr;
    size_t first = len < first_cap ? len : first_cap;
    frag[0] = stat;
    frag[1] = (uint8_t)(len >> 8);
    frag[2] = (uint8_t)len;
    if (first) memcpy(frag + hdr, data, first);
    if (!send_frag(frag, hdr + first)) return;

    size_t off = first;
    uint8_t seq = 0;
    while (off < len) {
        size_t cap = s_max_frag - 1;
        size_t chunk = len - off;
        if (chunk > cap) chunk = cap;
        frag[0] = seq & 0x7F;
        memcpy(frag + 1, data + off, chunk);
        if (!send_frag(frag, 1 + chunk)) return;
        off += chunk;
        seq = (uint8_t)((seq + 1) & 0x7F);
    }
}

static void send_error(uint8_t code)
{
    send_message(FIDO_BLE_CMD_ERROR, &code, 1);
}

static void rx_clear(void)
{
    s_rx_active = false;
    s_rx_cmd = 0;
    s_rx_len = 0;
    s_rx_got = 0;
    s_rx_next_seq = 0;
    s_rx_last_ms = 0;
    crypto_wipe(s_rx_buf, sizeof(s_rx_buf));
}

void fido_ble_tick(uint32_t now_ms)
{
    if (!s_rx_active || !s_rx_last_ms) return;
    if ((uint32_t)(now_ms - s_rx_last_ms) > rx_timeout_ms())
        rx_clear();
}

static void ble_sink_send(void *ctx, const uint8_t *data, size_t len)
{
    (void)ctx;
    send_message(s_sink_ctx.resp_cmd, data, len);
}

static void ble_sink_keepalive(void *ctx, uint8_t status)
{
    (void)ctx;
    send_message(FIDO_BLE_CMD_KEEPALIVE, &status, 1);
}

static void handle_completed(uint8_t cmd, const uint8_t *data, size_t len)
{
    if (cmd == FIDO_BLE_CMD_PING) {
        send_message(FIDO_BLE_CMD_PING, data, len);
        return;
    }
    s_sink_ctx.resp_cmd = FIDO_BLE_CMD_MSG;
    fido_sink_t sink = {
        .ctx = &s_sink_ctx,
        .send = ble_sink_send,
        .keepalive = ble_sink_keepalive,
        .origin = &s_sink_ctx,
        .channel = 0,
    };
    bool accepted = fido_handle_message(data, len, &sink);
    if (!accepted) send_error(FIDO_BLE_ERR_BUSY);
}

void fido_ble_init(uint16_t max_frag, fido_ble_send_fn send, void *ctx)
{
    if (max_frag < 4) max_frag = 4;
    if (max_frag > 512) max_frag = 512;
    s_max_frag = max_frag;
    s_send = send;
    s_send_ctx = ctx;
    fido_ble_reset();
}

bool fido_ble_rx_active(void)
{
    return s_rx_active;
}

void fido_ble_set_max_frag(uint16_t max_frag)
{
    if (max_frag < 4) max_frag = 4;
    if (max_frag > 512) max_frag = 512;
    s_max_frag = max_frag;
}

void fido_ble_reset(void)
{
    fido_on_transport_reset(&s_sink_ctx);
    rx_clear();
    memset(&s_sink_ctx, 0, sizeof(s_sink_ctx));
}

void fido_ble_on_fragment(const uint8_t *frag, size_t len)
{
    if (!frag || len == 0 || len > s_max_frag) return;

    if (frag[0] & 0x80) {
        uint8_t cmd = frag[0];
        if (cmd == FIDO_BLE_CMD_CANCEL) {
            rx_clear();
            if (fido_request_pending()) (void)fido_cancel_request();
            return;
        }
        if (fido_request_pending()) {
            send_error(FIDO_BLE_ERR_BUSY);
            return;
        }
        if (len < 3) {
            rx_clear();
            send_error(FIDO_BLE_ERR_INVALID_LEN);
            return;
        }
        if (cmd != FIDO_BLE_CMD_MSG && cmd != FIDO_BLE_CMD_PING) {
            rx_clear();
            send_error(FIDO_BLE_ERR_INVALID_CMD);
            return;
        }
        uint16_t total = (uint16_t)(((uint16_t)frag[1] << 8) | frag[2]);
        if (total > FIDO_MAX_MESSAGE ||
            (cmd == FIDO_BLE_CMD_MSG && total == 0)) {
            rx_clear();
            send_error(FIDO_BLE_ERR_INVALID_LEN);
            return;
        }
        if (s_rx_active) rx_clear();
        size_t avail = len - 3;
        size_t first = total < avail ? total : avail;
        if (first == total) {
            rx_clear();
            handle_completed(cmd, frag + 3, total);
            return;
        }
        memcpy(s_rx_buf, frag + 3, first);
        s_rx_active = true;
        s_rx_cmd = cmd;
        s_rx_len = total;
        s_rx_got = (uint16_t)first;
        s_rx_next_seq = 0;
        s_rx_last_ms = hal_get_ms();
        if (!s_rx_last_ms) s_rx_last_ms = 1;
        return;
    }

    /* Continuation fragment */
    if (!s_rx_active) return;
    uint32_t now_ms = hal_get_ms();
    if (s_rx_last_ms && (uint32_t)(now_ms - s_rx_last_ms) > rx_timeout_ms()) {
        rx_clear();
        return;
    }
    s_rx_last_ms = now_ms ? now_ms : 1;
    uint8_t seq = frag[0] & 0x7F;
    if (seq != s_rx_next_seq) {
        send_error(FIDO_BLE_ERR_INVALID_SEQ);
        rx_clear();
        return;
    }
    uint16_t remain = s_rx_len - s_rx_got;
    size_t take = len - 1;
    if (take > remain) take = remain;
    memcpy(s_rx_buf + s_rx_got, frag + 1, take);
    s_rx_got = (uint16_t)(s_rx_got + take);
    s_rx_next_seq = (uint8_t)((s_rx_next_seq + 1) & 0x7F);
    if (s_rx_got < s_rx_len) return;

    uint8_t cmd = s_rx_cmd;
    uint16_t total = s_rx_len;
    s_rx_active = false;
    handle_completed(cmd, s_rx_buf, total);
    rx_clear();
}
