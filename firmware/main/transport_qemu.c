/*
 * QEMU headless transport backend + test harness hooks.
 * Replaces NimBLE when CONFIG_OSM_QEMU_TEST is enabled; QEMU does not emulate
 * the BLE radio. Outbound fragments are reassembled for test inspection.
 */
#include "transport/transport.h"
#include "transport_qemu.h"

#include <stdio.h>
#include <string.h>

static char s_tx_asm[TRANSPORT_MAX_CLIENTS][TRANSPORT_MAX_MSG_SIZE + 1];
static size_t s_tx_asm_len[TRANSPORT_MAX_CLIENTS];
static size_t s_tx_expected[TRANSPORT_MAX_CLIENTS];
static uint16_t s_tx_seq[TRANSPORT_MAX_CLIENTS];
static bool s_tx_active[TRANSPORT_MAX_CLIENTS];
static char s_tx_last[TRANSPORT_MAX_CLIENTS][TRANSPORT_MAX_MSG_SIZE + 1];
static bool s_tx_ready[TRANSPORT_MAX_CLIENTS];

static void qemu_tx_reset(int slot)
{
    if (slot < 0 || slot >= TRANSPORT_MAX_CLIENTS) return;
    s_tx_asm_len[slot] = 0;
    s_tx_expected[slot] = 0;
    s_tx_seq[slot] = 0;
    s_tx_active[slot] = false;
    s_tx_last[slot][0] = '\0';
    s_tx_ready[slot] = false;
}

void transport_init(transport_t *t, uint16_t port)
{
    (void)port;
    if (!t) return;
    memset(t, 0, sizeof(*t));
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        t->clients[i].state = CLIENT_DISCONNECTED;
        qemu_tx_reset(i);
    }
}

bool transport_start(transport_t *t)
{
    if (!t) return false;
    t->running = true;
    return true;
}

bool transport_stop(transport_t *t)
{
    if (!t) return false;
    t->running = false;
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        t->clients[i].state = CLIENT_DISCONNECTED;
        t->clients[i].rx_active = false;
        t->clients[i].rx_len = 0;
        qemu_tx_reset(i);
    }
    return true;
}

void transport_poll(transport_t *t)
{
    (void)t;
}

bool transport_can_send(transport_t *t, int client_idx, size_t wire_bytes)
{
    (void)wire_bytes;
    if (!t || client_idx < 0 || client_idx >= TRANSPORT_MAX_CLIENTS) return false;
    return t->clients[client_idx].state == CLIENT_CONNECTED;
}

bool transport_send_raw(transport_t *t, int client_idx,
                        uint16_t char_uuid,
                        const uint8_t *data, size_t len)
{
    if (!t || !t->running || !data || len < 3 || len > TRANSPORT_MTU) return false;
    if (char_uuid != CHAR_UUID_TX) return false;
    if (client_idx < 0 || client_idx >= TRANSPORT_MAX_CLIENTS) return false;
    if (t->clients[client_idx].state != CLIENT_CONNECTED) return false;

    uint8_t flags = data[0];
    uint16_t seq = (uint16_t)(data[1] | ((uint16_t)data[2] << 8));
    const uint8_t *payload = data + 3;
    size_t plen = len - 3;

    if (flags & FRAG_FLAG_ACK) return true; /* ACK frame: not a message payload */

    if (flags & FRAG_FLAG_START) {
        qemu_tx_reset(client_idx);
        if (plen < 2) return false;
        size_t expected = (size_t)payload[0] | ((size_t)payload[1] << 8);
        if (expected > TRANSPORT_MAX_MSG_SIZE || seq != 0) return true;
        s_tx_expected[client_idx] = expected;
        payload += 2;
        plen -= 2;
        s_tx_seq[client_idx] = 0;
        s_tx_active[client_idx] = true;
    }
    if (!s_tx_active[client_idx] || seq != s_tx_seq[client_idx]) {
        qemu_tx_reset(client_idx);
        return true; /* drop malformed/out-of-order fragment like a radio stack */
    }
    if (s_tx_asm_len[client_idx] + plen > s_tx_expected[client_idx]) {
        qemu_tx_reset(client_idx);
        return true;
    }
    if (plen)
        memcpy(s_tx_asm[client_idx] + s_tx_asm_len[client_idx], payload, plen);
    s_tx_asm_len[client_idx] += plen;
    s_tx_seq[client_idx]++;

    if (flags & FRAG_FLAG_END) {
        if (s_tx_asm_len[client_idx] == s_tx_expected[client_idx]) {
            size_t n = s_tx_asm_len[client_idx];
            memcpy(s_tx_last[client_idx], s_tx_asm[client_idx], n);
            s_tx_last[client_idx][n] = '\0';
            s_tx_ready[client_idx] = true;
        }
        s_tx_active[client_idx] = false;
        s_tx_asm_len[client_idx] = 0;
        s_tx_expected[client_idx] = 0;
        s_tx_seq[client_idx] = 0;
    }
    return true;
}

/* ---- test harness hooks ---- */

void qemu_transport_test_connect(transport_t *t, int slot)
{
    if (!t || slot < 0 || slot >= TRANSPORT_MAX_CLIENTS) return;
    qemu_tx_reset(slot);
    t->clients[slot].state = CLIENT_CONNECTED;
    t->clients[slot].stream_max_frame = 1024;
    t->clients[slot].stream_window = 32768;
    snprintf(t->clients[slot].name, sizeof(t->clients[slot].name),
             "QEMU-%d", slot);
    t->clients[slot].rx_active = false;
    t->clients[slot].rx_len = 0;
    if (t->callbacks.on_connect) t->callbacks.on_connect(slot);
}

void qemu_transport_test_disconnect(transport_t *t, int slot)
{
    if (!t || slot < 0 || slot >= TRANSPORT_MAX_CLIENTS) return;
    if (t->clients[slot].state == CLIENT_CONNECTED &&
        t->callbacks.on_disconnect)
        t->callbacks.on_disconnect(slot);
    t->clients[slot].state = CLIENT_DISCONNECTED;
    t->clients[slot].rx_active = false;
    t->clients[slot].rx_len = 0;
    qemu_tx_reset(slot);
}

void qemu_transport_test_inject(transport_t *t, int slot, const char *envelope)
{
    if (!t || !envelope || slot < 0 || slot >= TRANSPORT_MAX_CLIENTS) return;
    if (t->clients[slot].state != CLIENT_CONNECTED) return;
    if (t->callbacks.on_message) {
        t->callbacks.on_message(slot, CHAR_UUID_RX,
                                (const uint8_t *)envelope, strlen(envelope));
    }
}

void qemu_transport_test_inject_stream(transport_t *t, int slot,
                                        const uint8_t *data, size_t len)
{
    if (!t || !data || len == 0 || slot < 0 ||
        slot >= TRANSPORT_MAX_CLIENTS) return;
    transport_process_stream(t, slot, CHAR_UUID_FW, data, len);
}

void qemu_transport_test_ack(transport_t *t, int slot, const char *envelope)
{
    if (!t || !envelope || slot < 0 || slot >= TRANSPORT_MAX_CLIENTS) return;
    uint8_t msg_id[TRANSPORT_ACK_ID_LEN];
    transport_compute_msg_id((const uint8_t *)envelope, strlen(envelope), msg_id);
    if (t->callbacks.on_ack) t->callbacks.on_ack(slot, msg_id);
}

bool qemu_transport_test_pop_tx(transport_t *t, int slot, char *out, size_t out_len)
{
    (void)t;
    if (slot < 0 || slot >= TRANSPORT_MAX_CLIENTS || !out || out_len == 0) return false;
    if (!s_tx_ready[slot]) return false;
    snprintf(out, out_len, "%s", s_tx_last[slot]);
    s_tx_ready[slot] = false;
    return true;
}

/* QEMU uses an in-memory loopback transport with no BLE link timing. */
void transport_set_fast_link(transport_t *t, int client_idx, bool enable)
{
    (void)t;
    (void)client_idx;
    (void)enable;
}

bool transport_ble_debug_state(char *out, size_t out_len)
{
    (void)out;
    (void)out_len;
    return false;
}

/* Power-saving advertising is firmware-NimBLE-specific. */
void transport_set_power_saving(transport_t *t, bool enabled, bool advertise)
{
    (void)t;
    (void)enabled;
    (void)advertise;
}

void transport_refresh_device_name(transport_t *t)
{
    (void)t;
}
