/* Host-side tests for the pure BLE session state machine. Compiled and run
 * by tests/ble_session_test.py; no NimBLE/RTOS dependencies. */
#include "ble_session.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void setup_ready_slot(ble_session_table_t *t, uint16_t handle,
                             int *slot_out, ble_session_link_t *links)
{
    int slot = ble_session_ensure(t, handle);
    assert(slot >= 0);
    assert(ble_session_set_subscribed(t, slot, handle, true));
    assert(ble_session_set_mtu(t, slot, handle, 203));
    ble_session_evt_t evt;
    assert(ble_session_ready_connect(t, slot, &evt));
    uint16_t mtu = 0;
    assert(ble_session_apply_connect_event(t, &evt, links, &mtu));
    assert(mtu == 203);
    assert(links->connected && links->slot == slot &&
           links->conn_handle == handle);
    *slot_out = slot;
}

static void test_slot_allocation_and_connect_gating(void)
{
    ble_session_table_t t;
    ble_session_init(&t);
    assert(ble_session_find(&t, 1) == -1);
    int s1 = ble_session_ensure(&t, 1);
    assert(s1 == 0);
    assert(ble_session_find(&t, 1) == s1);
    assert(ble_session_ensure(&t, 1) == s1);
    uint16_t h;
    uint32_t g1, g2;
    uint16_t mtu;
    assert(ble_session_snapshot(&t, s1, &h, &g1, &mtu));
    assert(h == 1 && g1 != 0 && mtu == BLE_SESSION_MTU_DEFAULT);

    ble_session_evt_t evt;
    assert(!ble_session_ready_connect(&t, s1, &evt));
    assert(ble_session_set_subscribed(&t, s1, 1, true));
    assert(!ble_session_ready_connect(&t, s1, &evt)); /* MTU 23 */
    assert(ble_session_set_mtu(&t, s1, 1, BLE_SESSION_MTU_REQUIRED - 1));
    assert(!ble_session_ready_connect(&t, s1, &evt));
    assert(!ble_session_set_mtu(&t, s1, 999, 247)); /* wrong handle */
    assert(ble_session_set_mtu(&t, s1, 1, BLE_SESSION_MTU_REQUIRED));
    assert(ble_session_ready_connect(&t, s1, &evt));
    assert(evt.type == BLE_SESSION_EVT_CONNECT && evt.slot == s1 &&
           evt.conn_handle == 1 && evt.generation == g1 &&
           evt.mtu == BLE_SESSION_MTU_REQUIRED);
    assert(!ble_session_ready_connect(&t, s1, &evt)); /* once until unsub */

    ble_session_link_t link;
    memset(&link, 0, sizeof(link));
    uint16_t emtu = 0;
    assert(ble_session_apply_connect_event(&t, &evt, &link, &emtu));
    assert(emtu == BLE_SESSION_MTU_REQUIRED);
    assert(link.connected && link.slot == s1 && link.conn_handle == 1 &&
           link.generation == g1);

    /* Reused slot: a queued connect event for the old generation is stale. */
    bool notify = false;
    ble_session_evt_t disc;
    assert(ble_session_free_slot(&t, s1, 1, &notify, &disc));
    assert(notify && disc.type == BLE_SESSION_EVT_DISCONNECT &&
           disc.generation == g1);
    int s2 = ble_session_ensure(&t, 2);
    assert(s2 == 0);
    assert(ble_session_snapshot(&t, s2, &h, &g2, NULL));
    assert(h == 2 && g2 != g1);
    ble_session_evt_t stale = evt;
    ble_session_link_t fresh;
    memset(&fresh, 0, sizeof(fresh));
    assert(!ble_session_apply_connect_event(&t, &stale, &fresh, NULL));
    assert(!fresh.connected);
}

static void test_clear_preserves_generation_uniqueness(void)
{
    ble_session_table_t t;
    ble_session_init(&t);
    int s1 = ble_session_ensure(&t, 5);
    uint32_t g1 = 0;
    assert(s1 == 0 && ble_session_snapshot(&t, s1, NULL, &g1, NULL));
    ble_session_evt_t evt;
    assert(ble_session_set_subscribed(&t, s1, 5, true));
    assert(ble_session_set_mtu(&t, s1, 5, 203));
    assert(ble_session_ready_connect(&t, s1, &evt));

    /* Host reset/clear must not reuse the generation of an event that may
     * still be queued from before the reset. */
    ble_session_clear(&t);
    assert(ble_session_find(&t, 5) == -1);
    int s2 = ble_session_ensure(&t, 5);
    uint32_t g2 = 0;
    assert(s2 == 0 && ble_session_snapshot(&t, s2, NULL, &g2, NULL));
    assert(g2 != g1);
    assert(!ble_session_apply_connect_event(&t, &evt, &(ble_session_link_t){0},
                                            NULL));
}

static void test_unsolicited_conn_update_keeps_policy_retryable(void)
{
    /* An unsolicited central/controller update on a fresh slot must not be
     * treated as proof that our desired low-power interval was applied. */
    ble_session_table_t t;
    ble_session_init(&t);
    int s = ble_session_ensure(&t, 33);
    assert(s >= 0);
    uint16_t rh = 0;
    bool rf = true;
    assert(!ble_session_conn_update(&t, s, 33, 0, &rh, &rf));
    uint16_t h = 0;
    bool fast = true;
    assert(ble_session_begin_params(&t, s, &h, &fast));
    assert(h == 33 && fast == false);

    /* Same while fast-link is desired: the unsolicited update is not proof
     * of fast parameters either. */
    ble_session_table_t t2;
    ble_session_init(&t2);
    int s2 = ble_session_ensure(&t2, 44);
    ble_session_set_fast(&t2, s2, true);
    rh = 0;
    rf = false;
    assert(ble_session_conn_update(&t2, s2, 44, 0, &rh, &rf));
    assert(rh == 44 && rf == true);
    assert(ble_session_begin_params(&t2, s2, &h, &fast));
    assert(h == 44 && fast == true);
}

static void test_unsubscribe_resets_interval_policy(void)
{
    ble_session_table_t t;
    ble_session_init(&t);
    ble_session_link_t link;
    memset(&link, 0, sizeof(link));
    int slot = 0;
    setup_ready_slot(&t, 12, &slot, &link);
    uint16_t h = 0;
    bool fast = false;
    assert(ble_session_begin_params(&t, slot, &h, &fast));
    assert(h == 12 && !fast);
    ble_session_params_submitted(&t, slot, 12);
    uint16_t rh = 0;
    bool rf = false;
    assert(!ble_session_conn_update(&t, slot, 12, 0, &rh, &rf));
    ble_session_set_fast(&t, slot, true);
    assert(ble_session_begin_params(&t, slot, &h, &fast));
    assert(fast);
    ble_session_params_submitted(&t, slot, 12);
    assert(!ble_session_conn_update(&t, slot, 12, 0, &rh, &rf));
    assert(t.slots[slot].fast_applied);

    /* Unsubscribe ends the epoch and must not leak the fast policy into the
     * next subscription session. */
    ble_session_evt_t disc;
    assert(ble_session_unsubscribe(&t, slot, 12, &disc));
    assert(ble_session_set_subscribed(&t, slot, 12, true));
    assert(ble_session_set_mtu(&t, slot, 12, 203));
    ble_session_evt_t re;
    assert(ble_session_ready_connect(&t, slot, &re));
    assert(ble_session_begin_params(&t, slot, &h, &fast));
    assert(h == 12 && !fast);
}

static void test_apply_and_disconnect_validation(void)
{
    ble_session_table_t t;
    ble_session_init(&t);
    ble_session_link_t link;
    memset(&link, 0, sizeof(link));
    int slot = 0;
    setup_ready_slot(&t, 10, &slot, &link);
    uint16_t h;
    uint32_t gen;
    assert(ble_session_snapshot(&t, slot, &h, &gen, NULL));

    /* Disconnect event for another connection does not clear the link. */
    ble_session_evt_t bad = {
        .type = BLE_SESSION_EVT_DISCONNECT, .slot = (uint8_t)slot,
        .conn_handle = 99, .generation = gen,
    };
    assert(!ble_session_apply_disconnect_event(&bad, &link));
    assert(link.connected);
    bad.conn_handle = 10;
    bad.generation = gen + 1;
    assert(!ble_session_apply_disconnect_event(&bad, &link));
    assert(link.connected);

    /* Unsubscribe emits a disconnect with the old generation and invalidates
     * that session epoch; resubscribe yields a new generation. */
    ble_session_evt_t disc;
    assert(ble_session_unsubscribe(&t, slot, 10, &disc));
    assert(disc.type == BLE_SESSION_EVT_DISCONNECT &&
           disc.conn_handle == 10 && disc.generation == gen);
    uint32_t new_gen = 0;
    assert(ble_session_snapshot(&t, slot, NULL, &new_gen, NULL));
    assert(new_gen != gen);
    assert(ble_session_apply_disconnect_event(&disc, &link));
    assert(!link.connected);
    /* Replaying the same disconnect is rejected. */
    assert(!ble_session_apply_disconnect_event(&disc, &link));

    /* Old queued connect event cannot revive the session after resubscribe. */
    assert(ble_session_set_subscribed(&t, slot, 10, true));
    assert(ble_session_set_mtu(&t, slot, 10, 247));
    ble_session_evt_t re;
    assert(ble_session_ready_connect(&t, slot, &re));
    assert(re.generation == new_gen && re.mtu == 247);
    ble_session_evt_t stale = re;
    stale.generation = gen;
    ble_session_link_t fresh;
    memset(&fresh, 0, sizeof(fresh));
    assert(!ble_session_apply_connect_event(&t, &stale, &fresh, NULL));
    uint16_t mtu = 0;
    assert(ble_session_apply_connect_event(&t, &re, &fresh, &mtu));
    assert(mtu == 247 && fresh.generation == new_gen);

    /* Sending requires the live slot to match the accepted app link. */
    assert(ble_session_send_ok(&t, &fresh, slot, 10, new_gen, 200));
    assert(ble_session_send_ok(&t, &fresh, slot, 10, new_gen, 244));
    assert(!ble_session_send_ok(&t, &fresh, slot, 10, new_gen, 245));
    assert(!ble_session_send_ok(&t, &fresh, slot, 10, gen, 200));
    assert(!ble_session_send_ok(&t, &fresh, slot, 11, new_gen, 200));
    ble_session_set_mtu(&t, slot, 10, 203);
    assert(ble_session_send_ok(&t, &fresh, slot, 10, new_gen, 200));
    assert(!ble_session_send_ok(&t, &fresh, slot, 10, new_gen, 201));
    /* A slot that is not subscribed cannot send even if the app link says
     * connected. */
    ble_session_evt_t ignored;
    assert(ble_session_unsubscribe(&t, slot, 10, &ignored));
    assert(!ble_session_send_ok(&t, &fresh, slot, 10, new_gen, 200));
}

static void test_rx_validation(void)
{
    ble_session_table_t t;
    ble_session_init(&t);
    ble_session_link_t link;
    memset(&link, 0, sizeof(link));
    int slot = 0;
    setup_ready_slot(&t, 7, &slot, &link);
    uint32_t gen = link.generation;
    assert(ble_session_rx_valid(&link, (uint8_t)slot, 7, gen));
    assert(!ble_session_rx_valid(&link, (uint8_t)slot, 8, gen));
    assert(!ble_session_rx_valid(&link, (uint8_t)slot, 7, gen + 1));
    assert(!ble_session_rx_valid(&link, (uint8_t)(slot + 1), 7, gen));
    link.connected = false;
    assert(!ble_session_rx_valid(&link, (uint8_t)slot, 7, gen));
}

static void test_interval_policy_and_retries(void)
{
    ble_session_table_t t;
    ble_session_init(&t);
    int s0 = ble_session_ensure(&t, 20);
    int s1 = ble_session_ensure(&t, 21);
    assert(s0 == 0 && s1 == 1);

    /* Initial low-power request. */
    uint16_t handle = 0;
    bool fast = true;
    assert(ble_session_begin_params(&t, s0, &handle, &fast));
    assert(handle == 20 && !fast);
    assert(!ble_session_begin_params(&t, s0, &handle, &fast));
    ble_session_params_submitted(&t, s0, 20);
    uint16_t retry_h = 0;
    bool retry_fast = true;
    assert(!ble_session_conn_update(&t, s0, 20, 0, &retry_h, &retry_fast));
    assert(!ble_session_begin_params(&t, s0, &handle, &fast));

    /* Only the selected connection gets fast-link policy. */
    ble_session_set_fast(&t, s0, true);
    assert(ble_session_begin_params(&t, s0, &handle, &fast));
    assert(handle == 20 && fast);
    ble_session_params_submitted(&t, s0, 20);
    /* Slot 1 requests its own initial low-power parameters, independent of
     * the fast-link policy requested for slot 0. */
    assert(ble_session_begin_params(&t, s1, &handle, &fast));
    assert(handle == 21 && !fast);
    ble_session_params_submitted(&t, s1, 21);
    assert(!ble_session_conn_update(&t, s1, 21, 0, &retry_h, &retry_fast));
    assert(!ble_session_conn_update(&t, s0, 20, 0, &retry_h, &retry_fast));
    assert(!ble_session_begin_params(&t, s0, &handle, &fast));

    /* Toggling desired while a request is in flight: caller requests the new
     * mode immediately; if the old request was a controller no-op that never
     * emits an update event the new mode still goes out. */
    {
        ble_session_table_t t2;
        ble_session_init(&t2);
        int s = ble_session_ensure(&t2, 42);
        uint16_t h = 0;
        bool f = true;
        assert(ble_session_begin_params(&t2, s, &h, &f));
        assert(h == 42 && !f);
        ble_session_params_submitted(&t2, s, 42);
        /* No conn_update event ever arrives for that initial request. */
        ble_session_set_fast(&t2, s, true);
        assert(ble_session_begin_params(&t2, s, &h, &f));
        assert(h == 42 && f);
        ble_session_params_submitted(&t2, s, 42);
        assert(!ble_session_conn_update(&t2, s, 42, 0, &retry_h, &retry_fast));
        assert(t2.slots[s].fast_applied);
        assert(!ble_session_begin_params(&t2, s, &h, &f));
    }

    /* Changing desired back to the already-applied mode while a request is in
     * flight does not issue a redundant request. */
    {
        ble_session_table_t t3;
        ble_session_init(&t3);
        int s = ble_session_ensure(&t3, 7);
        uint16_t h = 0;
        bool f = true;
        assert(ble_session_begin_params(&t3, s, &h, &f));
        ble_session_params_submitted(&t3, s, 7);
        assert(!ble_session_conn_update(&t3, s, 7, 0, &retry_h, &retry_fast));
        ble_session_set_fast(&t3, s, true);
        assert(ble_session_begin_params(&t3, s, &h, &f));
        assert(f);
        ble_session_set_fast(&t3, s, false);
        assert(!ble_session_begin_params(&t3, s, &h, &f));
    }

    /* Failure for the currently desired mode is surfaced once (no tight
     * retry loop), while a later trigger can retry it. */
    {
        ble_session_table_t t4;
        ble_session_init(&t4);
        int s = ble_session_ensure(&t4, 9);
        uint16_t h = 0;
        bool f = true;
        assert(ble_session_begin_params(&t4, s, &h, &f));
        ble_session_params_submitted(&t4, s, 9);
        assert(!ble_session_conn_update(&t4, s, 9, 0, &retry_h, &retry_fast));
        ble_session_set_fast(&t4, s, true);
        assert(ble_session_begin_params(&t4, s, &h, &f));
        assert(f);
        ble_session_params_submitted(&t4, s, 9);
        assert(!ble_session_conn_update(&t4, s, 9, 0x3b,
                                        &retry_h, &retry_fast));
        /* Failure did not mark fast applied, so a later trigger retries. */
        assert(ble_session_begin_params(&t4, s, &h, &f));
        assert(f);
        ble_session_params_submitted(&t4, s, 9);
        assert(!ble_session_conn_update(&t4, s, 9, 0x3b,
                                        &retry_h, &retry_fast));
    }

    /* A rejected overlapping request (EALREADY) leaves no submitted request;
     * the concurrent procedure completes unsolicited and fast desired asks
     * for a fresh fast request. */
    {
        ble_session_table_t t5;
        ble_session_init(&t5);
        int s = ble_session_ensure(&t5, 11);
        uint16_t h = 0;
        bool f = true;
        assert(ble_session_begin_params(&t5, s, &h, &f));
        ble_session_params_submitted(&t5, s, 11);
        assert(!ble_session_conn_update(&t5, s, 11, 0, &retry_h, &retry_fast));
        ble_session_set_fast(&t5, s, true);
        assert(ble_session_begin_params(&t5, s, &h, &f));
        assert(f);
        ble_session_params_failed(&t5, s, 11, true);
        assert(ble_session_conn_update(&t5, s, 11, 0,
                                       &retry_h, &retry_fast));
        assert(retry_h == 11 && retry_fast);
        assert(ble_session_begin_params(&t5, s, &h, &f));
        assert(f);
    }

    /* EALREADY while low-power is still desired also retries after the old
     * procedure completes instead of silently staying uninitialized. */
    {
        ble_session_table_t t5b;
        ble_session_init(&t5b);
        int s = ble_session_ensure(&t5b, 13);
        uint16_t h = 0;
        bool f = true;
        assert(ble_session_begin_params(&t5b, s, &h, &f));
        assert(!f);
        ble_session_params_failed(&t5b, s, 13, true);
        assert(ble_session_conn_update(&t5b, s, 13, 0,
                                       &retry_h, &retry_fast));
        assert(retry_h == 13 && !retry_fast);
        assert(ble_session_begin_params(&t5b, s, &h, &f));
        assert(!f);
        ble_session_params_submitted(&t5b, s, 13);
        assert(!ble_session_conn_update(&t5b, s, 13, 0,
                                        &retry_h, &retry_fast));
        assert(!t5b.slots[s].fast_applied);
    }

    /* A completion arriving before the controller accepted the request must
     * not mark the desired mode applied; it triggers a retry. */
    {
        ble_session_table_t t7;
        ble_session_init(&t7);
        int s = ble_session_ensure(&t7, 14);
        uint16_t h = 0;
        bool f = false;
        assert(ble_session_begin_params(&t7, s, &h, &f));
        assert(!f);
        /* No ble_session_params_submitted() before the completion. */
        assert(ble_session_conn_update(&t7, s, 14, 0,
                                       &retry_h, &retry_fast));
        assert(retry_h == 14 && !retry_fast);
        assert(!t7.slots[s].params_initialized);
        assert(!t7.slots[s].fast_applied);
        assert(ble_session_begin_params(&t7, s, &h, &f));
        ble_session_params_submitted(&t7, s, 14);
        assert(!ble_session_conn_update(&t7, s, 14, 0,
                                        &retry_h, &retry_fast));
        assert(t7.slots[s].params_initialized);

        ble_session_table_t t7f;
        ble_session_init(&t7f);
        s = ble_session_ensure(&t7f, 15);
        ble_session_set_fast(&t7f, s, true);
        assert(ble_session_begin_params(&t7f, s, &h, &f));
        assert(f);
        assert(ble_session_conn_update(&t7f, s, 15, 0,
                                       &retry_h, &retry_fast));
        assert(retry_h == 15 && retry_fast);
        assert(!t7f.slots[s].fast_applied);
        assert(ble_session_begin_params(&t7f, s, &h, &f));
        assert(f);
    }

    /* Returning desired to the already-applied mode while a request for the
     * other mode is in flight keeps tracking that request: its completion
     * records the actual fast mode and requests a low-power correction. */
    {
        ble_session_table_t t6;
        ble_session_init(&t6);
        int s = ble_session_ensure(&t6, 12);
        uint16_t h = 0;
        bool f = true;
        assert(ble_session_begin_params(&t6, s, &h, &f));
        assert(h == 12 && !f);
        ble_session_params_submitted(&t6, s, 12);
        assert(!ble_session_conn_update(&t6, s, 12, 0, &retry_h, &retry_fast));
        ble_session_set_fast(&t6, s, true);
        assert(ble_session_begin_params(&t6, s, &h, &f));
        assert(h == 12 && f);
        ble_session_params_submitted(&t6, s, 12);
        ble_session_set_fast(&t6, s, false);
        assert(!ble_session_begin_params(&t6, s, &h, &f));
        assert(ble_session_conn_update(&t6, s, 12, 0, &retry_h, &retry_fast));
        assert(retry_h == 12 && !retry_fast);
        assert(ble_session_begin_params(&t6, s, &h, &f));
        assert(h == 12 && !f);
        ble_session_params_submitted(&t6, s, 12);
        assert(!ble_session_conn_update(&t6, s, 12, 0, &retry_h, &retry_fast));
        assert(!t6.slots[s].fast_applied && t6.slots[s].params_initialized);
    }

    /* Unknown handle/slot never mutates another slot. */
    assert(!ble_session_conn_update(&t, s0, 21, 0, &retry_h, &retry_fast));
    assert(!ble_session_begin_params(&t, 9, &handle, &fast));
}

static void test_generation_wrap_and_full_table(void)
{
    ble_session_table_t t;
    ble_session_init(&t);
    t.next_generation = 0xFFFFFFFFu;
    int s = ble_session_ensure(&t, 1);
    uint32_t g = 0;
    assert(ble_session_snapshot(&t, s, NULL, &g, NULL) && g == 0xFFFFFFFFu);
    ble_session_free_slot(&t, s, 1, NULL, NULL);
    s = ble_session_ensure(&t, 2);
    assert(ble_session_snapshot(&t, s, NULL, &g, NULL) && g == 1);
    for (uint16_t h = 3; h <= 5; h++)
        assert(ble_session_ensure(&t, h) >= 0);
    assert(ble_session_find(&t, 1) == -1);
    assert(ble_session_ensure(&t, 6) == -1);
}

int main(void)
{
    test_slot_allocation_and_connect_gating();
    test_clear_preserves_generation_uniqueness();
    test_unsolicited_conn_update_keeps_policy_retryable();
    test_unsubscribe_resets_interval_policy();
    test_apply_and_disconnect_validation();
    test_rx_validation();
    test_interval_policy_and_retries();
    test_generation_wrap_and_full_table();
    printf("BLE_SESSION_TESTS_PASSED\n");
    return 0;
}
