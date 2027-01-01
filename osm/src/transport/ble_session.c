#include "ble_session.h"

#include <string.h>

static bool valid_slot(int slot)
{
    return slot >= 0 && slot < BLE_SESSION_MAX_CLIENTS;
}

static void fill_event(const ble_session_slot_t *slot, int idx,
                       ble_session_evt_type_t type, ble_session_evt_t *evt)
{
    memset(evt, 0, sizeof(*evt));
    evt->type = (uint8_t)type;
    evt->slot = (uint8_t)idx;
    evt->conn_handle = slot->conn_handle;
    evt->generation = slot->generation;
    evt->mtu = slot->mtu;
}

static uint32_t next_generation(ble_session_table_t *table)
{
    uint32_t gen = table->next_generation++;
    if (gen == 0) {
        table->next_generation = 2;
        gen = 1;
    }
    return gen;
}

void ble_session_init(ble_session_table_t *table)
{
    if (!table) return;
    memset(table, 0, sizeof(*table));
    for (int i = 0; i < BLE_SESSION_MAX_CLIENTS; i++) {
        table->slots[i].conn_handle = BLE_SESSION_HANDLE_NONE;
        table->slots[i].mtu = BLE_SESSION_MTU_DEFAULT;
    }
    table->next_generation = 1;
}

void ble_session_clear(ble_session_table_t *table)
{
    if (!table) return;
    /* Keep the generation high-water mark so events queued before a host
     * reset cannot validate against a new session that reuses the slot. */
    uint32_t next = table->next_generation ? table->next_generation : 1;
    memset(table, 0, sizeof(*table));
    for (int i = 0; i < BLE_SESSION_MAX_CLIENTS; i++) {
        table->slots[i].conn_handle = BLE_SESSION_HANDLE_NONE;
        table->slots[i].mtu = BLE_SESSION_MTU_DEFAULT;
    }
    table->next_generation = next;
}

int ble_session_find(const ble_session_table_t *table, uint16_t conn_handle)
{
    if (!table || conn_handle == BLE_SESSION_HANDLE_NONE) return -1;
    for (int i = 0; i < BLE_SESSION_MAX_CLIENTS; i++) {
        if (table->slots[i].used &&
            table->slots[i].conn_handle == conn_handle)
            return i;
    }
    return -1;
}

int ble_session_ensure(ble_session_table_t *table, uint16_t conn_handle)
{
    if (!table || conn_handle == BLE_SESSION_HANDLE_NONE) return -1;
    int existing = ble_session_find(table, conn_handle);
    if (existing >= 0) return existing;
    for (int i = 0; i < BLE_SESSION_MAX_CLIENTS; i++) {
        ble_session_slot_t *slot = &table->slots[i];
        if (slot->used) continue;
        memset(slot, 0, sizeof(*slot));
        slot->used = true;
        slot->conn_handle = conn_handle;
        slot->generation = next_generation(table);
        slot->mtu = BLE_SESSION_MTU_DEFAULT;
        return i;
    }
    return -1;
}

bool ble_session_snapshot(const ble_session_table_t *table, int slot,
                          uint16_t *conn_handle, uint32_t *generation,
                          uint16_t *mtu)
{
    if (!table || !valid_slot(slot) || !table->slots[slot].used) return false;
    const ble_session_slot_t *s = &table->slots[slot];
    if (conn_handle) *conn_handle = s->conn_handle;
    if (generation) *generation = s->generation;
    if (mtu) *mtu = s->mtu;
    return true;
}

bool ble_session_set_mtu(ble_session_table_t *table, int slot,
                         uint16_t conn_handle, uint16_t mtu)
{
    if (!table || !valid_slot(slot)) return false;
    ble_session_slot_t *s = &table->slots[slot];
    if (!s->used || s->conn_handle != conn_handle) return false;
    s->mtu = mtu;
    return true;
}

bool ble_session_set_subscribed(ble_session_table_t *table, int slot,
                                uint16_t conn_handle, bool subscribed)
{
    if (!table || !valid_slot(slot)) return false;
    ble_session_slot_t *s = &table->slots[slot];
    if (!s->used || s->conn_handle != conn_handle) return false;
    s->subscribed = subscribed;
    return true;
}

bool ble_session_ready_connect(ble_session_table_t *table, int slot,
                               ble_session_evt_t *evt)
{
    if (!table || !evt || !valid_slot(slot)) return false;
    ble_session_slot_t *s = &table->slots[slot];
    if (!s->used || s->connected_notified || !s->subscribed ||
        s->mtu < BLE_SESSION_MTU_REQUIRED)
        return false;
    s->connected_notified = true;
    fill_event(s, slot, BLE_SESSION_EVT_CONNECT, evt);
    return true;
}

bool ble_session_unsubscribe(ble_session_table_t *table, int slot,
                             uint16_t conn_handle, ble_session_evt_t *evt)
{
    if (!table || !evt || !valid_slot(slot)) return false;
    ble_session_slot_t *s = &table->slots[slot];
    if (!s->used || s->conn_handle != conn_handle) return false;
    bool notify = false;
    if (s->connected_notified) {
        fill_event(s, slot, BLE_SESSION_EVT_DISCONNECT, evt);
        notify = true;
    }
    bool was_active = s->subscribed || s->connected_notified;
    s->subscribed = false;
    s->connected_notified = false;
    if (was_active) {
        /* Subscriptions restart a new session epoch on the same ACL link so
         * already-queued connect/RX events for the previous epoch cannot be
         * applied after a resubscribe. Per-epoch link policy resets too so a
         * fast firmware-transfer interval never leaks into the next epoch. */
        s->generation = next_generation(table);
        s->fast_desired = false;
        s->fast_applied = false;
        s->params_initialized = false;
        s->params_requested = false;
        s->params_submitted = false;
        s->params_retry = false;
        s->params_fast = false;
    }
    return notify;
}

bool ble_session_free_slot(ble_session_table_t *table, int slot,
                           uint16_t conn_handle, bool *notify,
                           ble_session_evt_t *evt)
{
    if (notify) *notify = false;
    if (!table || !valid_slot(slot)) return false;
    ble_session_slot_t *s = &table->slots[slot];
    if (!s->used || s->conn_handle != conn_handle) return false;
    if (s->connected_notified && evt) {
        fill_event(s, slot, BLE_SESSION_EVT_DISCONNECT, evt);
        if (notify) *notify = true;
    } else if (s->connected_notified && notify) {
        *notify = true;
    }
    uint32_t generation = s->generation;
    memset(s, 0, sizeof(*s));
    s->conn_handle = BLE_SESSION_HANDLE_NONE;
    s->mtu = BLE_SESSION_MTU_DEFAULT;
    s->generation = generation;
    return true;
}

bool ble_session_apply_connect_event(const ble_session_table_t *table,
                                     const ble_session_evt_t *evt,
                                     ble_session_link_t *link,
                                     uint16_t *mtu_out)
{
    if (!table || !evt || !link ||
        evt->type != BLE_SESSION_EVT_CONNECT ||
        !valid_slot(evt->slot))
        return false;
    const ble_session_slot_t *s = &table->slots[evt->slot];
    if (!s->used || !s->connected_notified || !s->subscribed ||
        s->mtu < BLE_SESSION_MTU_REQUIRED ||
        s->conn_handle != evt->conn_handle ||
        s->generation != evt->generation ||
        evt->mtu < BLE_SESSION_MTU_REQUIRED)
        return false;
    link->connected = true;
    link->slot = evt->slot;
    link->conn_handle = evt->conn_handle;
    link->generation = evt->generation;
    if (mtu_out) *mtu_out = evt->mtu;
    return true;
}

bool ble_session_apply_disconnect_event(const ble_session_evt_t *evt,
                                        ble_session_link_t *link)
{
    if (!evt || !link || evt->type != BLE_SESSION_EVT_DISCONNECT) return false;
    if (!link->connected || link->conn_handle != evt->conn_handle ||
        link->generation != evt->generation)
        return false;
    link->connected = false;
    return true;
}

bool ble_session_rx_valid(const ble_session_link_t *link,
                          uint8_t slot, uint16_t conn_handle,
                          uint32_t generation)
{
    return link && link->connected && link->slot == (int)slot &&
           link->conn_handle == conn_handle &&
           link->generation == generation;
}

bool ble_session_send_ok(const ble_session_table_t *table,
                         const ble_session_link_t *link,
                         int slot, uint16_t conn_handle,
                         uint32_t generation, size_t wire_len)
{
    if (!table || !link || !valid_slot(slot)) return false;
    const ble_session_slot_t *s = &table->slots[slot];
    if (!s->used || !s->subscribed || !s->connected_notified ||
        s->conn_handle != conn_handle || s->generation != generation)
        return false;
    if (wire_len > BLE_SESSION_WRITE_MAX ||
        wire_len + 3u > (size_t)s->mtu)
        return false;
    return ble_session_rx_valid(link, (uint8_t)slot, conn_handle,
                                generation);
}

void ble_session_set_fast(ble_session_table_t *table, int slot, bool enable)
{
    if (!table || !valid_slot(slot) || !table->slots[slot].used) return;
    ble_session_slot_t *s = &table->slots[slot];
    if (s->fast_desired == enable) return;
    s->fast_desired = enable;
    /* When desired changes to a mode different from the last applied mode
     * while an older-mode request is pending, abandon that logical request so
     * request_conn_params() can immediately ask for the new mode (the
     * controller rejects a truly overlapping procedure with EALREADY, and the
     * completion event still retries). If desired returns to the already
     * applied mode while the opposite mode is in flight, keep tracking the
     * request: its CONN_UPDATE records the actual applied mode and then asks
     * for a correction back to the desired mode. */
    if (s->params_requested && s->params_fast != enable &&
        enable != s->fast_applied) {
        s->params_requested = false;
        s->params_submitted = false;
        s->params_retry = false;
    }
}

bool ble_session_begin_params(ble_session_table_t *table, int slot,
                              uint16_t *conn_handle, bool *fast)
{
    if (!table || !valid_slot(slot)) return false;
    ble_session_slot_t *s = &table->slots[slot];
    if (!s->used || s->params_requested) return false;
    if (s->params_initialized && s->fast_applied == s->fast_desired)
        return false;
    s->params_requested = true;
    s->params_submitted = false;
    s->params_retry = false;
    s->params_fast = s->fast_desired;
    if (conn_handle) *conn_handle = s->conn_handle;
    if (fast) *fast = s->params_fast;
    return true;
}

void ble_session_params_submitted(ble_session_table_t *table, int slot,
                                  uint16_t conn_handle)
{
    if (!table || !valid_slot(slot)) return;
    ble_session_slot_t *s = &table->slots[slot];
    if (s->used && s->conn_handle == conn_handle && s->params_requested)
        s->params_submitted = true;
}

void ble_session_params_failed(ble_session_table_t *table, int slot,
                               uint16_t conn_handle, bool procedure_active)
{
    if (!table || !valid_slot(slot)) return;
    ble_session_slot_t *s = &table->slots[slot];
    if (!s->used || s->conn_handle != conn_handle) return;
    s->params_requested = false;
    s->params_submitted = false;
    if (procedure_active) s->params_retry = true;
}

bool ble_session_conn_update(ble_session_table_t *table, int slot,
                             uint16_t conn_handle, int status,
                             uint16_t *retry_handle, bool *retry_fast)
{
    if (!table || !valid_slot(slot)) return false;
    ble_session_slot_t *s = &table->slots[slot];
    if (!s->used || s->conn_handle != conn_handle) return false;
    bool had_request = s->params_requested && s->params_submitted;
    bool unissued = s->params_requested && !s->params_submitted;
    if (s->params_requested) {
        s->params_requested = false;
        s->params_submitted = false;
    }
    if (unissued) {
        /* A completion cannot satisfy a controller request that was never
         * accepted by ble_gap_update_params(). Treat it as an old procedure
         * completion and re-request the current desired mode. */
        s->params_initialized = false;
        s->params_retry = true;
    } else if (status == 0) {
        if (had_request) {
            s->params_initialized = true;
            s->fast_applied = s->params_fast;
        } else {
            /* An unsolicited central/controller update does not prove our
             * desired interval is applied; keep the policy uninitialized so
             * the next begin_params() can request it. */
            s->params_initialized = false;
            s->fast_applied = false;
        }
    }
    bool retry;
    if (status == 0)
        retry = s->fast_applied != s->fast_desired;
    else
        retry = had_request && s->params_fast != s->fast_desired &&
                s->fast_applied != s->fast_desired;
    if (s->params_retry || unissued) {
        s->params_retry = false;
        retry = true;
    }
    if (retry) {
        if (retry_handle) *retry_handle = s->conn_handle;
        if (retry_fast) *retry_fast = s->fast_desired;
    }
    return retry;
}
