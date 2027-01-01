#include "fido_hid.h"
#include "fido.h"
#include "fido_extram.h"
#include "../crypto.h"
#include "../hal/hal_rng.h"

#include <string.h>

/* CTAPHID wire command values (bit 7 set). */
#define HID_CMD_PING      0x81
#define HID_CMD_MSG       0x83
#define HID_CMD_LOCK      0x84
#define HID_CMD_INIT      0x86
#define HID_CMD_WINK      0x88
#define HID_CMD_CBOR      0x90
#define HID_CMD_CANCEL    0x91
#define HID_CMD_KEEPALIVE 0xBB
#define HID_CMD_ERROR     0xBF

#define HID_CID_BROADCAST 0xFFFFFFFFu
#define HID_MAX_CHANNELS  8

#define HID_ERR_INVALID_CMD     0x01
#define HID_ERR_INVALID_PAR     0x02
#define HID_ERR_INVALID_LEN     0x03
#define HID_ERR_INVALID_SEQ     0x04
#define HID_ERR_MSG_TIMEOUT     0x05
#define HID_ERR_CHANNEL_BUSY    0x06
#define HID_ERR_LOCK_REQUIRED   0x0A
#define HID_ERR_INVALID_CHANNEL 0x0B
#define HID_ERR_OTHER           0x7F

#define HID_PROTOCOL_VERSION 2
#define HID_CAPABILITY_CBOR  0x04

static fido_hid_send_report_fn s_send_report;
static void *s_send_ctx;

static uint32_t s_channels[HID_MAX_CHANNELS];
static bool s_channel_used[HID_MAX_CHANNELS];

static bool s_rx_active;
static uint32_t s_rx_cid;
static uint8_t s_rx_cmd;
static uint16_t s_rx_len;
static uint16_t s_rx_got;
static uint8_t s_rx_next_seq;
static FIDO_EXT_RAM_BSS uint8_t s_rx_buf[FIDO_MAX_MESSAGE];

typedef struct {
    uint32_t cid;
    uint8_t resp_cmd;
} hid_sink_ctx_t;
static hid_sink_ctx_t s_sink_ctx;

static uint32_t get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint16_t get_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static bool emit_report(const uint8_t report[FIDO_HID_PACKET_SIZE])
{
    if (!s_send_report) return true;
    return s_send_report(s_send_ctx, report);
}

static void send_message(uint32_t cid, uint8_t cmd,
                         const uint8_t *data, size_t len)
{
    if (len > 7609) return;
    uint8_t pkt[FIDO_HID_PACKET_SIZE];
    memset(pkt, 0, sizeof(pkt));
    put_be32(pkt, cid);
    pkt[4] = cmd;
    put_be16(pkt + 5, (uint16_t)len);
    size_t first = len < FIDO_HID_PACKET_SIZE - 7 ? len : FIDO_HID_PACKET_SIZE - 7;
    if (first) memcpy(pkt + 7, data, first);
    if (!emit_report(pkt)) return;

    size_t off = first;
    uint8_t seq = 0;
    while (off < len) {
        memset(pkt, 0, sizeof(pkt));
        put_be32(pkt, cid);
        pkt[4] = seq & 0x7F;
        size_t chunk = len - off;
        if (chunk > FIDO_HID_PACKET_SIZE - 5) chunk = FIDO_HID_PACKET_SIZE - 5;
        memcpy(pkt + 5, data + off, chunk);
        /* Abort the whole CTAPHID response on the first failed report; a
         * partial continuation sequence is unusable by the host. */
        if (!emit_report(pkt)) return;
        off += chunk;
        seq++;
    }
}

static void send_error(uint32_t cid, uint8_t code)
{
    send_message(cid, HID_CMD_ERROR, &code, 1);
}

static bool channel_exists(uint32_t cid)
{
    for (int i = 0; i < HID_MAX_CHANNELS; i++)
        if (s_channel_used[i] && s_channels[i] == cid) return true;
    return false;
}

static bool channel_alloc(uint32_t *out)
{
    for (int i = 0; i < HID_MAX_CHANNELS; i++) {
        if (s_channel_used[i]) continue;
        uint32_t cid = 0;
        for (int attempt = 0; attempt < 16; attempt++) {
            hal_random_bytes(&cid, sizeof(cid));
            if (cid != 0 && cid != HID_CID_BROADCAST && !channel_exists(cid))
                break;
            cid = 0;
        }
        if (cid == 0) return false;
        s_channel_used[i] = true;
        s_channels[i] = cid;
        *out = cid;
        return true;
    }
    return false;
}

static void rx_clear(void)
{
    s_rx_active = false;
    s_rx_cid = 0;
    s_rx_cmd = 0;
    s_rx_len = 0;
    s_rx_got = 0;
    s_rx_next_seq = 0;
    crypto_wipe(s_rx_buf, sizeof(s_rx_buf));
}

static void hid_sink_send(void *ctx, const uint8_t *data, size_t len)
{
    hid_sink_ctx_t *sc = (hid_sink_ctx_t *)ctx;
    send_message(sc->cid, sc->resp_cmd, data, len);
}

static void hid_sink_keepalive(void *ctx, uint8_t status)
{
    hid_sink_ctx_t *sc = (hid_sink_ctx_t *)ctx;
    send_message(sc->cid, HID_CMD_KEEPALIVE, &status, 1);
}

static void handle_completed(uint32_t cid, uint8_t cmd,
                             const uint8_t *data, size_t len)
{
    if (cmd == HID_CMD_PING) {
        send_message(cid, HID_CMD_PING, data, len);
        return;
    }
    s_sink_ctx.cid = cid;
    s_sink_ctx.resp_cmd = cmd;
    fido_sink_t sink = {
        .ctx = &s_sink_ctx,
        .send = hid_sink_send,
        .keepalive = hid_sink_keepalive,
        .origin = &s_sink_ctx,
        .channel = cid,
    };
    bool accepted;
    if (cmd == HID_CMD_CBOR)
        accepted = fido_handle_ctap2(data, len, &sink);
    else
        accepted = fido_handle_u2f_apdu(data, len, &sink);
    if (!accepted)
        send_error(cid, HID_ERR_CHANNEL_BUSY);
}

static void handle_init(const uint8_t report[FIDO_HID_PACKET_SIZE],
                        uint32_t cid, uint16_t len)
{
    if (len != 8) {
        send_error(cid, HID_ERR_INVALID_LEN);
        return;
    }
    uint32_t new_cid = cid;
    if (cid == HID_CID_BROADCAST) {
        if (!channel_alloc(&new_cid)) {
            send_error(cid, HID_ERR_CHANNEL_BUSY);
            return;
        }
    } else if (!channel_exists(cid)) {
        send_error(cid, HID_ERR_INVALID_CHANNEL);
        return;
    }
    uint8_t rsp[17];
    memcpy(rsp, report + 7, 8);
    put_be32(rsp + 8, new_cid);
    rsp[12] = HID_PROTOCOL_VERSION;
    rsp[13] = 1;
    rsp[14] = 0;
    rsp[15] = 0;
    rsp[16] = HID_CAPABILITY_CBOR;
    send_message(cid, HID_CMD_INIT, rsp, sizeof(rsp));
}

static void start_transaction(const uint8_t report[FIDO_HID_PACKET_SIZE],
                              uint32_t cid, uint8_t cmd, uint16_t len)
{
    if (cmd == HID_CMD_MSG || cmd == HID_CMD_CBOR) {
        if (!channel_exists(cid)) {
            send_error(cid, HID_ERR_INVALID_CHANNEL);
            return;
        }
        if (len == 0 || len > FIDO_MAX_MESSAGE) {
            send_error(cid, HID_ERR_INVALID_LEN);
            return;
        }
        s_rx_active = true;
        s_rx_cid = cid;
        s_rx_cmd = cmd;
        s_rx_len = len;
        s_rx_got = 0;
        s_rx_next_seq = 0;
        size_t take = len < FIDO_HID_PACKET_SIZE - 7 ? len
                                                      : FIDO_HID_PACKET_SIZE - 7;
        memcpy(s_rx_buf, report + 7, take);
        s_rx_got = (uint16_t)take;
        if (s_rx_got == s_rx_len) {
            uint8_t c = s_rx_cmd;
            uint16_t l = s_rx_len;
            uint32_t rcid = s_rx_cid;
            s_rx_active = false;
            handle_completed(rcid, c, s_rx_buf, l);
            rx_clear();
        }
        return;
    }
    if (cmd == HID_CMD_PING) {
        if (cid != HID_CID_BROADCAST && !channel_exists(cid)) {
            send_error(cid, HID_ERR_INVALID_CHANNEL);
            return;
        }
        if (len > FIDO_MAX_MESSAGE) {
            send_error(cid, HID_ERR_INVALID_LEN);
            return;
        }
        if (len == 0) {
            send_message(cid, HID_CMD_PING, NULL, 0);
            return;
        }
        s_rx_active = true;
        s_rx_cid = cid;
        s_rx_cmd = cmd;
        s_rx_len = len;
        s_rx_got = 0;
        s_rx_next_seq = 0;
        size_t take = len < FIDO_HID_PACKET_SIZE - 7 ? len
                                                      : FIDO_HID_PACKET_SIZE - 7;
        memcpy(s_rx_buf, report + 7, take);
        s_rx_got = (uint16_t)take;
        if (s_rx_got == s_rx_len) {
            uint8_t c = s_rx_cmd;
            uint16_t l = s_rx_len;
            uint32_t rcid = s_rx_cid;
            handle_completed(rcid, c, s_rx_buf, l);
            rx_clear();
        }
        return;
    }
    if (cmd == HID_CMD_WINK) {
        if (!channel_exists(cid)) {
            send_error(cid, HID_ERR_INVALID_CHANNEL);
            return;
        }
        if (len != 0) {
            send_error(cid, HID_ERR_INVALID_LEN);
            return;
        }
        send_message(cid, HID_CMD_WINK, NULL, 0);
        return;
    }
    if (cmd == HID_CMD_LOCK) {
        send_error(cid, HID_ERR_INVALID_CMD);
        return;
    }
    send_error(cid, HID_ERR_INVALID_CMD);
}

void fido_hid_init(fido_hid_send_report_fn send_report, void *ctx)
{
    s_send_report = send_report;
    s_send_ctx = ctx;
    fido_hid_reset();
}

void fido_hid_reset(void)
{
    fido_on_transport_reset(&s_sink_ctx);
    memset(s_channels, 0, sizeof(s_channels));
    memset(s_channel_used, 0, sizeof(s_channel_used));
    rx_clear();
    memset(&s_sink_ctx, 0, sizeof(s_sink_ctx));
}

void fido_hid_on_report(const uint8_t report[FIDO_HID_PACKET_SIZE])
{
    if (!report) return;
    uint32_t cid = get_be32(report);
    uint8_t first = report[4];

    if (first & 0x80) {
        uint8_t cmd = first;
        if (cmd == HID_CMD_CANCEL) {
            if (s_rx_active && cid == s_rx_cid) rx_clear();
            if (fido_request_pending() && cid == s_sink_ctx.cid)
                (void)fido_cancel_request();
            return;
        }
        uint16_t len = get_be16(report + 5);
        /* CTAPHID_INIT is channel management; allow it even while a
         * transaction is waiting for user presence on another channel. */
        if (cmd == HID_CMD_INIT) {
            if (s_rx_active && cid == s_rx_cid) rx_clear();
            handle_init(report, cid, len);
            return;
        }
        /* While core is waiting for user presence, reject other requests. */
        if (fido_request_pending()) {
            send_error(cid, HID_ERR_CHANNEL_BUSY);
            return;
        }
        /* An initialization packet aborts/restarts an incomplete request. */
        if (s_rx_active) {
            if (cid != s_rx_cid) {
                send_error(cid, HID_ERR_CHANNEL_BUSY);
                return;
            }
            rx_clear();
        }
        start_transaction(report, cid, cmd, len);
        return;
    }

    /* Continuation packet */
    if (!s_rx_active) return;
    if (cid != s_rx_cid) return;
    if (fido_request_pending()) {
        send_error(cid, HID_ERR_CHANNEL_BUSY);
        rx_clear();
        return;
    }
    uint8_t seq = first & 0x7F;
    if (seq != s_rx_next_seq) {
        send_error(s_rx_cid, HID_ERR_INVALID_SEQ);
        rx_clear();
        return;
    }
    uint16_t remain = s_rx_len - s_rx_got;
    size_t take = remain < FIDO_HID_PACKET_SIZE - 5 ? remain
                                                     : FIDO_HID_PACKET_SIZE - 5;
    memcpy(s_rx_buf + s_rx_got, report + 5, take);
    s_rx_got = (uint16_t)(s_rx_got + take);
    s_rx_next_seq++;
    if (s_rx_got < s_rx_len) return;

    uint32_t rcid = s_rx_cid;
    uint8_t rcmd = s_rx_cmd;
    uint16_t rlen = s_rx_len;
    if (rcmd == HID_CMD_PING) {
        send_message(rcid, HID_CMD_PING, s_rx_buf, rlen);
        rx_clear();
    } else {
        s_rx_active = false;
        handle_completed(rcid, rcmd, s_rx_buf, rlen);
        rx_clear();
    }
}
