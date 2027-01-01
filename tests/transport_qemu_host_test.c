/* Host-side tests for the QEMU transport harness state machine. Compiled and
 * run by tests/ble_session_test.py with no ESP-IDF/RTOS dependencies. */
#include "transport/transport.h"
#include "transport_qemu.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

void transport_process_stream(transport_t *t, int client_idx,
                              uint16_t char_uuid,
                              const uint8_t *data, size_t len)
{
    (void)t; (void)client_idx; (void)char_uuid; (void)data; (void)len;
}

void transport_compute_msg_id(const uint8_t *data, size_t len,
                              uint8_t msg_id[TRANSPORT_ACK_ID_LEN])
{
    (void)data; (void)len;
    memset(msg_id, 0, TRANSPORT_ACK_ID_LEN);
}

static bool send_complete(transport_t *t, const char *msg)
{
    uint8_t frag[3 + 2 + 32];
    size_t len = strlen(msg);
    assert(len <= 32);
    memset(frag, 0, sizeof(frag));
    frag[0] = FRAG_FLAG_START | FRAG_FLAG_END;
    frag[3] = (uint8_t)(len & 0xFF);
    frag[4] = (uint8_t)((len >> 8) & 0xFF);
    memcpy(frag + 5, msg, len);
    return transport_send_raw(t, 0, CHAR_UUID_TX, frag, 5 + len);
}

int main(void)
{
    transport_t t;
    transport_init(&t, 0);
    assert(transport_start(&t));
    qemu_transport_test_connect(&t, 0);

    char out[64];
    assert(send_complete(&t, "test"));
    assert(qemu_transport_test_pop_tx(&t, 0, out, sizeof(out)));
    assert(strcmp(out, "test") == 0);

    /* A queued outbound message is cleared when the slot disconnects so a
     * later connection cannot pop stale TX from the previous session. */
    assert(send_complete(&t, "stale"));
    qemu_transport_test_disconnect(&t, 0);
    qemu_transport_test_connect(&t, 0);
    assert(!qemu_transport_test_pop_tx(&t, 0, out, sizeof(out)));

    /* Malformed START (seq != 0) aborts any assembly; a following seq-0
     * continuation must not complete a message. */
    uint8_t bad_start[5] = { FRAG_FLAG_START, 1, 0, 5, 0 };
    assert(transport_send_raw(&t, 0, CHAR_UUID_TX, bad_start,
                              sizeof(bad_start)));
    uint8_t cont[7] = { 0, 0, 0, 'h', 'e', 'l', 'l' };
    assert(transport_send_raw(&t, 0, CHAR_UUID_TX, cont, sizeof(cont)));
    assert(!qemu_transport_test_pop_tx(&t, 0, out, sizeof(out)));

    /* Overflowing a declared message length resets the assembly instead of
     * accepting later continuation fragments. */
    uint8_t start_small[7] = { FRAG_FLAG_START, 0, 0, 2, 0, 'a', 'b' };
    assert(transport_send_raw(&t, 0, CHAR_UUID_TX, start_small,
                              sizeof(start_small)));
    uint8_t over[5] = { 0, 1, 0, 'c', 'd' };
    assert(transport_send_raw(&t, 0, CHAR_UUID_TX, over, sizeof(over)));
    uint8_t cont2[5] = { 0, 2, 0, 'e', 'f' };
    assert(transport_send_raw(&t, 0, CHAR_UUID_TX, cont2, sizeof(cont2)));
    assert(!qemu_transport_test_pop_tx(&t, 0, out, sizeof(out)));

    /* transport_stop clears queued TX as well. */
    assert(send_complete(&t, "stopped"));
    assert(transport_stop(&t));
    assert(!qemu_transport_test_pop_tx(&t, 0, out, sizeof(out)));

    printf("TRANSPORT_QEMU_TESTS_PASSED\n");
    return 0;
}
