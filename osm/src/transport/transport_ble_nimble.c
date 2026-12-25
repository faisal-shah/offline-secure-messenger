/**
 * BLE transport — NimBLE GATT server for the ESP32-S3 OSM firmware.
 *
 * Implements the same GATT service and fragmentation protocol as the desktop
 * BlueZ backend and the Companion App:
 *   Service 0xFE00
 *     TX     0xFE02  Notify               OSM -> CA
 *     RX     0xFE03  Write / WriteNoRsp   CA -> OSM
 *     STATUS 0xFE04  Read
 *     INFO   0xFE05  Read (device name)
 *
 * NimBLE callbacks run in the NimBLE host task.  They never touch the app or
 * LVGL directly: connection/subscription/MTU changes and inbound fragments
 * are queued and drained by transport_poll() in the UI task.
 */
#include "transport.h"
#include "../hal/hal_log.h"
#include "../hal/hal_coop.h"
#include "ble_services.h"
#include "usb_composite.h"

#include <string.h>
#include <stdio.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "esp_err.h"

#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "nimble/nimble_npl.h"
#include "host/ble_hs.h"
#include "host/ble_gap.h"
#include "host/util/util.h"
#include "host/ble_store.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "os/os_mbuf.h"

#define TAG "Transport"

/* 128-bit Bluetooth SIG base UUIDs 0000FE0x-0000-1000-8000-00805F9B34FB */
static const ble_uuid128_t s_svc_uuid = BLE_UUID128_INIT(
    0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
    0x00, 0x10, 0x00, 0x00, 0x00, 0xfe, 0x00, 0x00);
static const ble_uuid128_t s_tx_uuid = BLE_UUID128_INIT(
    0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
    0x00, 0x10, 0x00, 0x00, 0x02, 0xfe, 0x00, 0x00);
static const ble_uuid128_t s_rx_uuid = BLE_UUID128_INIT(
    0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
    0x00, 0x10, 0x00, 0x00, 0x03, 0xfe, 0x00, 0x00);
static const ble_uuid128_t s_fw_uuid = BLE_UUID128_INIT(
    0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
    0x00, 0x10, 0x00, 0x00, 0x06, 0xfe, 0x00, 0x00);
static const ble_uuid128_t s_status_uuid = BLE_UUID128_INIT(
    0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
    0x00, 0x10, 0x00, 0x00, 0x04, 0xfe, 0x00, 0x00);
static const ble_uuid128_t s_info_uuid = BLE_UUID128_INIT(
    0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
    0x00, 0x10, 0x00, 0x00, 0x05, 0xfe, 0x00, 0x00);

/* Minimum ATT MTU for our 200-byte protocol fragments + 3-byte notification opcode/handle */
#define BLE_REQUIRED_MTU (TRANSPORT_MTU + 3)
/* Largest ATT write payload at our preferred 247-byte MTU. */
#define BLE_WRITE_MAX 244

#define BLE_EVT_CONNECT    1
#define BLE_EVT_DISCONNECT 2
#define BLE_EVT_RX         3
#define BLE_EVT_STREAM     4

/* State events use a separate small queue so connect/disconnect are never
 * lost behind a flood of RX writes (dropped RX only affects one message and
 * the host retries after reconnect). Each event carries the connection handle
 * so data queued for an old connection cannot be applied to a reused slot. */
typedef struct {
    uint8_t  type;
    uint8_t  slot;
    uint16_t conn_handle;
    uint32_t generation;
} ble_state_evt_t;

typedef struct {
    uint8_t  type;
    uint8_t  slot;
    uint16_t conn_handle;
    uint32_t generation;
    uint16_t len;
    uint8_t  data[BLE_WRITE_MAX];
} ble_evt_t;

typedef struct {
    bool     used;
    uint16_t conn_handle;
    uint32_t generation;
    uint16_t mtu;
    bool     subscribed;
    bool     connected_notified;
    bool     params_requested;
} ble_slot_t;

static transport_t *s_transport;
static QueueHandle_t s_evt_q;
static QueueHandle_t s_state_q;
static ble_slot_t s_slots[TRANSPORT_BLE_MAX_CLIENTS];
static uint16_t s_client_handle[TRANSPORT_BLE_MAX_CLIENTS];
static uint32_t s_client_generation[TRANSPORT_BLE_MAX_CLIENTS];
static uint16_t s_fw_val_handle;
static uint32_t s_next_generation = 1;
static volatile bool s_state_dirty;
static uint8_t s_own_addr_type;
static uint16_t s_tx_val_handle;
static bool s_running;
static bool s_fast_link;

void ble_store_config_init(void);

/* ---- helpers ---- */

static int slot_for_conn(uint16_t conn_handle)
{
    for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
        if (s_slots[i].used && s_slots[i].conn_handle == conn_handle) return i;
    }
    return -1;
}

static int alloc_slot(uint16_t conn_handle)
{
    for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
        if (!s_slots[i].used) {
            memset(&s_slots[i], 0, sizeof(s_slots[i]));
            s_slots[i].used = true;
            s_slots[i].conn_handle = conn_handle;
            s_slots[i].generation = s_next_generation++;
            if (s_next_generation == 0) s_next_generation = 1;
            s_slots[i].mtu = 23;
            return i;
        }
    }
    return -1;
}

/* GAP connect/subscribe/MTU callbacks and GATT writes can arrive in any
 * order. In particular a central with cached GATT handles may negotiate MTU
 * or subscribe to TX before NimBLE delivers BLE_GAP_EVENT_CONNECT (which for
 * a peripheral fires only after the remote version/feature reads complete).
 * Allocate the slot on first sight of the connection handle so early
 * MTU/subscribe/write events are never dropped. */
static int slot_ensure(uint16_t conn_handle)
{
    int slot = slot_for_conn(conn_handle);
    if (slot >= 0) return slot;
    return alloc_slot(conn_handle);
}

static void queue_state_evt(uint8_t type, int slot, uint16_t conn_handle,
                            uint32_t generation)
{
    if (slot < 0 || slot >= TRANSPORT_BLE_MAX_CLIENTS) return;
    ble_state_evt_t evt = {
        .type = type,
        .slot = (uint8_t)slot,
        .conn_handle = conn_handle,
        .generation = generation,
    };
    if (!s_state_q ||
        xQueueSend(s_state_q, &evt, pdMS_TO_TICKS(20)) != pdTRUE) {
        __atomic_store_n(&s_state_dirty, true, __ATOMIC_RELEASE);
    }
}

static void queue_data_evt(uint8_t type, int slot, uint16_t conn_handle,
                           uint32_t generation,
                           const uint8_t *data, size_t len)
{
    if (!s_evt_q || slot < 0 || slot >= TRANSPORT_BLE_MAX_CLIENTS ||
        !data || len == 0 || len > BLE_WRITE_MAX)
        return;
    ble_evt_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = type;
    evt.slot = (uint8_t)slot;
    evt.conn_handle = conn_handle;
    evt.generation = generation;
    evt.len = (uint16_t)len;
    memcpy(evt.data, data, len);
    (void)xQueueSend(s_evt_q, &evt, 0);
}

static void request_conn_params(int slot)
{
    if (slot < 0 || slot >= TRANSPORT_BLE_MAX_CLIENTS ||
        !s_slots[slot].used || s_slots[slot].params_requested)
        return;
    struct ble_gap_upd_params params;
    memset(&params, 0, sizeof(params));
    if (s_fast_link) {
        /* 7.5-15 ms interval while a firmware transfer is active. BLE 4.0
         * centrals without Data Length Extension deliver only a few LL
         * packets per interval, so the low-power 80-120 ms interval turns a
         * 1.4 MB signed update into an hour-long transfer. */
        params.itvl_min = 6;   /* 7.5 ms */
        params.itvl_max = 12;  /* 15 ms */
    } else {
        /* 80-120 ms connection interval: keeps web-app traffic responsive
         * while cutting radio/CPU wakeups to ~8-12 Hz when connected. */
        params.itvl_min = BLE_GAP_CONN_ITVL_MS(80);
        params.itvl_max = BLE_GAP_CONN_ITVL_MS(120);
    }
    params.latency = 0;
    params.supervision_timeout = BLE_GAP_SUPERVISION_TIMEOUT_MS(4000);
    params.min_ce_len = 0;
    params.max_ce_len = 0;
    int rc = ble_gap_update_params(s_slots[slot].conn_handle, &params);
    if (rc == 0 || rc == BLE_HS_EALREADY) {
        s_slots[slot].params_requested = true;
        char msg[64];
        snprintf(msg, sizeof(msg), "BLE %s conn params (slot %d)",
                 s_fast_link ? "fast" : "low-power", slot);
        hal_log(TAG, msg);
    } else {
        char msg[64];
        snprintf(msg, sizeof(msg), "BLE conn update failed rc=%d (slot %d)",
                 rc, slot);
        hal_log(TAG, msg);
    }
}

void transport_set_fast_link(transport_t *t, bool enable)
{
    (void)t;
    if (s_fast_link == enable) return;
    s_fast_link = enable;
    for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
        if (!s_slots[i].used || !s_slots[i].subscribed) continue;
        s_slots[i].params_requested = false;
        request_conn_params(i);
        if (enable) {
            /* Prefer LE 2M PHY when the central supports it; BLE 4.0
             * centrals reject the LL PHY request and stay on 1M. */
            int rc = ble_gap_set_prefered_le_phy(
                s_slots[i].conn_handle, BLE_GAP_LE_PHY_2M_MASK,
                BLE_GAP_LE_PHY_2M_MASK, 0);
            char msg[64];
            if (rc == 0) {
                snprintf(msg, sizeof(msg),
                         "BLE fast PHY request 2M (slot %d)", i);
            } else {
                snprintf(msg, sizeof(msg),
                         "BLE fast PHY request failed rc=%d (slot %d)", rc, i);
            }
            hal_log(TAG, msg);
        }
    }
}

static void maybe_notify_connected(int slot)
{
    if (slot < 0 || !s_slots[slot].used) return;
    if (s_slots[slot].connected_notified) return;
    if (!s_slots[slot].subscribed) return;
    if (s_slots[slot].mtu < BLE_REQUIRED_MTU) return;
    s_slots[slot].connected_notified = true;
    queue_state_evt(BLE_EVT_CONNECT, slot, s_slots[slot].conn_handle,
                    s_slots[slot].generation);
}

static void notify_disconnected(int slot)
{
    if (slot < 0) return;
    if (s_slots[slot].connected_notified) {
        s_slots[slot].connected_notified = false;
        s_slots[slot].params_requested = false;
        queue_state_evt(BLE_EVT_DISCONNECT, slot, s_slots[slot].conn_handle,
                        s_slots[slot].generation);
    }
    s_slots[slot].subscribed = false;
}

/* Any valid RX write proves the ACL link is usable. Queue the transport
 * connect event before the first RX event so an early protocol message is
 * never processed before its client slot is marked connected. */
static void force_notify_connected(int slot)
{
    if (slot < 0 || !s_slots[slot].used) return;
    if (s_slots[slot].connected_notified) return;
    s_slots[slot].connected_notified = true;
    queue_state_evt(BLE_EVT_CONNECT, slot, s_slots[slot].conn_handle,
                    s_slots[slot].generation);
}

static void advertise(void);

static int gap_event_cb(struct ble_gap_event *event, void *arg)
{
    (void)arg;

    ble_services_on_gap_event(event);
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT: {
        if (event->connect.status != 0) {
            /* For a peripheral connection NimBLE reports this event after
             * reading the peer's remote features; some centrals (e.g. older
             * CSR/BlueZ stacks) fail that optional exchange with status 0x1a
             * even though the ACL link is established and usable. Accept the
             * link whenever the host connection object exists. */
            struct ble_gap_conn_desc desc;
            int rc = ble_gap_conn_find(event->connect.conn_handle, &desc);
            char emsg[80];
            snprintf(emsg, sizeof(emsg),
                     "BLE connect status=0x%x link=%s",
                     (unsigned)event->connect.status,
                     rc == 0 ? "active" : "absent");
            hal_log(TAG, emsg);
            if (rc != 0) {
                int early = slot_for_conn(event->connect.conn_handle);
                if (early >= 0) {
                    notify_disconnected(early);
                    s_slots[early].used = false;
                    s_slots[early].subscribed = false;
                    s_slots[early].connected_notified = false;
                    s_slots[early].mtu = 23;
                    s_slots[early].conn_handle = BLE_HS_CONN_HANDLE_NONE;
                }
                advertise();
                break;
            }
        }
        int slot = slot_ensure(event->connect.conn_handle);
        if (slot < 0) {
            hal_log(TAG, "BLE no free slots, rejecting connection");
            ble_gap_terminate(event->connect.conn_handle, BLE_ERR_REM_USER_CONN_TERM);
            break;
        }
        char msg[64];
        snprintf(msg, sizeof(msg), "BLE connected (slot %d, handle %u)",
                 slot, event->connect.conn_handle);
        hal_log(TAG, msg);
        /* MTU is negotiated by the central OS stack (Chrome/Android/BlueZ);
         * the client is accepted once TX is subscribed and MTU >= 203. */
        maybe_notify_connected(slot);
        request_conn_params(slot);
        advertise();   /* keep accepting other companions on free slots */
        break;
    }
    case BLE_GAP_EVENT_DISCONNECT: {
        uint16_t ch = event->disconnect.conn.conn_handle;
        int slot = slot_for_conn(ch);
        if (slot >= 0) {
            notify_disconnected(slot);
            s_slots[slot].used = false;
            s_slots[slot].subscribed = false;
            s_slots[slot].connected_notified = false;
            s_slots[slot].params_requested = false;
            s_slots[slot].mtu = 23;
            s_slots[slot].conn_handle = BLE_HS_CONN_HANDLE_NONE;
            char msg[64];
            snprintf(msg, sizeof(msg), "BLE disconnected (slot %d, reason 0x%x)",
                     slot, event->disconnect.reason);
            hal_log(TAG, msg);
        }
        advertise();
        break;
    }
    case BLE_GAP_EVENT_SUBSCRIBE: {
        if (event->subscribe.attr_handle == s_tx_val_handle) {
            int slot = slot_ensure(event->subscribe.conn_handle);
            if (slot < 0) break;
            if (event->subscribe.cur_notify) {
                s_slots[slot].subscribed = true;
                char msg[48];
                snprintf(msg, sizeof(msg), "BLE TX subscribed (slot %d)", slot);
                hal_log(TAG, msg);
                maybe_notify_connected(slot);
                request_conn_params(slot);
            } else {
                notify_disconnected(slot);
            }
        }
        break;
    }
    case BLE_GAP_EVENT_MTU: {
        int slot = slot_ensure(event->mtu.conn_handle);
        if (slot >= 0) {
            s_slots[slot].mtu = event->mtu.value;
            char msg[64];
            snprintf(msg, sizeof(msg), "BLE MTU %u (slot %d)",
                     event->mtu.value, slot);
            hal_log(TAG, msg);
            maybe_notify_connected(slot);
            request_conn_params(slot);
        }
        break;
    }
    case BLE_GAP_EVENT_ADV_COMPLETE:
        if (s_running) advertise();
        break;
    case BLE_GAP_EVENT_ENC_CHANGE:
        /* OSM transport remains usable without pairing; HID/FIDO GATT
         * characteristics enforce encrypted bonded links in ble_services. */
        break;
    case BLE_GAP_EVENT_REPEAT_PAIRING: {
        struct ble_gap_conn_desc desc;
        if (ble_gap_conn_find(event->repeat_pairing.conn_handle, &desc) == 0)
            ble_store_util_delete_peer(&desc.peer_id_addr);
        return BLE_GAP_REPEAT_PAIRING_RETRY;
    }
    case BLE_GAP_EVENT_PASSKEY_ACTION: {
        char msg[64];
        snprintf(msg, sizeof(msg), "BLE passkey action %u",
                 (unsigned)event->passkey.params.action);
        hal_log(TAG, msg);
        break;
    }
    case BLE_GAP_EVENT_PHY_UPDATE_COMPLETE: {
        char msg[64];
        snprintf(msg, sizeof(msg),
                 "BLE PHY update status=0x%x tx=%u rx=%u",
                 (unsigned)event->phy_updated.status,
                 (unsigned)event->phy_updated.tx_phy,
                 (unsigned)event->phy_updated.rx_phy);
        hal_log(TAG, msg);
        break;
    }
    default:
        break;
    }
    return 0;
}

static void advertise(void)
{
    if (!s_running) return;

    /* If all client slots are occupied there is no point advertising. */
    bool free_slot = false;
    bool any_connected = false;
    for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
        if (s_slots[i].used) any_connected = true;
        else free_slot = true;
    }
    if (!free_slot) {
        ble_gap_adv_stop();
        return;
    }
    /* Restart advertising so an interval change (connected vs idle) applies. */
    ble_gap_adv_stop();

    const char *name = (s_transport && s_transport->device_name[0])
        ? s_transport->device_name : "OSM";
    size_t name_len = strlen(name);
    if (name_len > 8) name_len = 8;  /* flags + 128-bit UUID leave 10 bytes for name */

    struct ble_hs_adv_fields fields;
    memset(&fields, 0, sizeof(fields));
    static const ble_uuid16_t adv_uuids[] = {
        BLE_UUID16_INIT(0xFE00),
        BLE_UUID16_INIT(0x1812),
        BLE_UUID16_INIT(0xFFFD),
    };
    fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    fields.uuids16 = adv_uuids;
    fields.num_uuids16 = 3;
    fields.uuids16_is_complete = 1;
    fields.name = (const uint8_t *)name;
    fields.name_len = (uint8_t)name_len;
    fields.name_is_complete = (name_len == strlen(name)) ? 1 : 0;

    int rc = ble_gap_adv_set_fields(&fields);
    if (rc != 0) {
        char msg[48];
        snprintf(msg, sizeof(msg), "adv_set_fields failed rc=%d", rc);
        hal_log(TAG, msg);
        return;
    }

    /* Full device name in scan response (for active scanners / Android) */
    struct ble_hs_adv_fields rsp;
    memset(&rsp, 0, sizeof(rsp));
    const char *full = (s_transport && s_transport->device_name[0])
        ? s_transport->device_name : "OSM";
    rsp.name = (const uint8_t *)full;
    rsp.name_len = (uint8_t)strlen(full);
    rsp.name_is_complete = 1;
    ble_gap_adv_rsp_set_fields(&rsp);

    struct ble_gap_adv_params params;
    memset(&params, 0, sizeof(params));
    params.conn_mode = BLE_GAP_CONN_MODE_UND;
    params.disc_mode = BLE_GAP_DISC_MODE_GEN;
    /* Keep the radio discoverable with a low duty cycle. First-companion
     * discovery is faster; once a host is connected, additional pairings are
     * rare and use a slower cadence to save radio/CPU wakeups. */
    if (any_connected) {
        params.itvl_min = BLE_GAP_ADV_ITVL_MS(500);
        params.itvl_max = BLE_GAP_ADV_ITVL_MS(750);
    } else {
        params.itvl_min = BLE_GAP_ADV_ITVL_MS(150);
        params.itvl_max = BLE_GAP_ADV_ITVL_MS(250);
    }
    rc = ble_gap_adv_start(s_own_addr_type, NULL, BLE_HS_FOREVER,
                           &params, gap_event_cb, NULL);
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        char msg[48];
        snprintf(msg, sizeof(msg), "adv_start failed rc=%d", rc);
        hal_log(TAG, msg);
    }
}

/* ---- GATT server ---- */

static int gatt_access_cb(uint16_t conn_handle, uint16_t attr_handle,
                          struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)attr_handle;
    (void)arg;

    if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        if (ble_uuid_cmp(ctxt->chr->uuid, &s_info_uuid.u) == 0) {
            const char *name = (s_transport && s_transport->device_name[0])
                ? s_transport->device_name : "OSM";
            int rc = os_mbuf_append(ctxt->om, name, strlen(name));
            return rc == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
        }
        if (ble_uuid_cmp(ctxt->chr->uuid, &s_status_uuid.u) == 0) {
            uint8_t status = 0;
            for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
                if (s_slots[i].used && s_slots[i].connected_notified) status++;
            }
            int rc = os_mbuf_append(ctxt->om, &status, 1);
            return rc == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
        }
        return BLE_ATT_ERR_UNLIKELY;
    }

    if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
        bool is_rx = ble_uuid_cmp(ctxt->chr->uuid, &s_rx_uuid.u) == 0;
        bool is_fw = ble_uuid_cmp(ctxt->chr->uuid, &s_fw_uuid.u) == 0;
        if (!is_rx && !is_fw)
            return BLE_ATT_ERR_UNLIKELY;

        int slot = slot_ensure(conn_handle);
        if (slot < 0) return BLE_ATT_ERR_UNLIKELY;
        maybe_notify_connected(slot);

        uint16_t len = OS_MBUF_PKTLEN(ctxt->om);
        if (len == 0) return 0;
        uint16_t max_len = is_fw ? BLE_WRITE_MAX : TRANSPORT_MTU;
        if (len > max_len) return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
        force_notify_connected(slot);

        uint8_t payload[BLE_WRITE_MAX];
        if (ble_hs_mbuf_to_flat(ctxt->om, payload, sizeof(payload), NULL) != 0)
            return BLE_ATT_ERR_UNLIKELY;
        queue_data_evt(is_fw ? BLE_EVT_STREAM : BLE_EVT_RX, slot, conn_handle,
                       s_slots[slot].generation, payload, len);
        return 0;
    }

    return BLE_ATT_ERR_UNLIKELY;
}

static const struct ble_gatt_svc_def s_svcs[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &s_svc_uuid.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &s_tx_uuid.u,
                .access_cb = gatt_access_cb,
                .flags = BLE_GATT_CHR_F_NOTIFY,
                .val_handle = &s_tx_val_handle,
            }, {
                .uuid = &s_rx_uuid.u,
                .access_cb = gatt_access_cb,
                .flags = BLE_GATT_CHR_F_WRITE_NO_RSP | BLE_GATT_CHR_F_WRITE,
            }, {
                .uuid = &s_fw_uuid.u,
                .access_cb = gatt_access_cb,
                .flags = BLE_GATT_CHR_F_WRITE_NO_RSP | BLE_GATT_CHR_F_WRITE,
                .val_handle = &s_fw_val_handle,
            }, {
                .uuid = &s_status_uuid.u,
                .access_cb = gatt_access_cb,
                .flags = BLE_GATT_CHR_F_READ,
            }, {
                .uuid = &s_info_uuid.u,
                .access_cb = gatt_access_cb,
                .flags = BLE_GATT_CHR_F_READ,
            }, {
                0,
            },
        },
    }, {
        0,
    },
};

static int gatt_svr_init(void)
{
    ble_svc_gap_init();
    ble_svc_gatt_init();
    int rc = ble_gatts_count_cfg(s_svcs);
    if (rc != 0) return rc;
    rc = ble_gatts_add_svcs(s_svcs);
    if (rc != 0) return rc;
    return ble_services_gatt_add();
}

/* ---- NimBLE host lifecycle ---- */

static void on_reset(int reason)
{
    char msg[48];
    snprintf(msg, sizeof(msg), "NimBLE reset, reason=%d", reason);
    hal_log(TAG, msg);
}

static void on_sync(void)
{
    int rc = ble_hs_util_ensure_addr(0);
    if (rc != 0) {
        hal_log(TAG, "ensure_addr failed");
        return;
    }
    rc = ble_hs_id_infer_auto(0, &s_own_addr_type);
    if (rc != 0) {
        hal_log(TAG, "infer_auto addr failed");
        return;
    }
    advertise();
    hal_log(TAG, "BLE advertising");
}

static struct ble_npl_callout s_host_wdt_callout;
static bool s_host_wdt_callout_ready;

static void host_wdt_callout_cb(struct ble_npl_event *ev)
{
    (void)ev;
    if (!s_host_wdt_callout_ready) return;
    hal_wdt_feed();
    ble_npl_callout_reset(&s_host_wdt_callout,
                          ble_npl_time_ms_to_ticks32(2000));
}

static void host_task(void *param)
{
    (void)param;
    /* NimBLE's host task owns the event loop and radio callbacks. Subscribe it
     * to the Task WDT and arm a periodic callout so a deadlocked/hung host
     * task cannot leave BLE wedged forever without resetting the MCU. The
     * 2 s callout is only a liveness feed; it yields/resets nothing else. */
    struct ble_npl_eventq *evq = nimble_port_get_dflt_eventq();
    if (evq &&
        ble_npl_callout_init(&s_host_wdt_callout, evq,
                             host_wdt_callout_cb, NULL) == 0) {
        s_host_wdt_callout_ready = true;
        hal_wdt_subscribe_current();
        ble_npl_callout_reset(&s_host_wdt_callout,
                              ble_npl_time_ms_to_ticks32(2000));
    }
    nimble_port_run();
    if (s_host_wdt_callout_ready) {
        s_host_wdt_callout_ready = false;
        ble_npl_callout_stop(&s_host_wdt_callout);
        ble_npl_callout_deinit(&s_host_wdt_callout);
        hal_wdt_unsubscribe_current();
    }
    nimble_port_freertos_deinit();
}

/* ---- transport_t interface ---- */

void transport_init(transport_t *t, uint16_t port)
{
    (void)port;
    memset(t, 0, sizeof(*t));
    s_transport = t;
    s_running = false;
    s_fast_link = false;
    memset(s_slots, 0, sizeof(s_slots));
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++)
        t->clients[i].state = CLIENT_DISCONNECTED;
    for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
        s_slots[i].conn_handle = BLE_HS_CONN_HANDLE_NONE;
        s_client_handle[i] = BLE_HS_CONN_HANDLE_NONE;
        s_client_generation[i] = 0;
    }
    usb_osm_init(t, TRANSPORT_USB_CLIENT_IDX);
    if (!s_evt_q) s_evt_q = xQueueCreate(48, sizeof(ble_evt_t));
    if (!s_state_q) s_state_q = xQueueCreate(16, sizeof(ble_state_evt_t));
    s_state_dirty = false;
}

bool transport_start(transport_t *t)
{
    if (s_running) return true;

    esp_err_t err = nimble_port_init();
    if (err != ESP_OK) {
        hal_log(TAG, "nimble_port_init failed");
        return false;
    }

    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    ble_hs_cfg.sm_io_cap = BLE_HS_IO_NO_INPUT_OUTPUT;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 0;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_sc_only = 0;
    ble_hs_cfg.sm_our_key_dist =
        BLE_HS_KEY_DIST_ENC_KEY | BLE_HS_KEY_DIST_ID_KEY;
    ble_hs_cfg.sm_their_key_dist =
        BLE_HS_KEY_DIST_ENC_KEY | BLE_HS_KEY_DIST_ID_KEY;
    ble_services_reset();

    if (gatt_svr_init() != 0) {
        hal_log(TAG, "GATT service registration failed");
        (void)nimble_port_deinit();
        return false;
    }

    const char *name = t->device_name[0] ? t->device_name : "OSM";
    ble_svc_gap_device_name_set(name);
    ble_store_config_init();

    s_running = true;
    nimble_port_freertos_init(host_task);
    return true;
}

void transport_stop(transport_t *t)
{
    if (!t) return;
    usb_osm_stop(t, TRANSPORT_USB_CLIENT_IDX);
    if (!s_running) {
        for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++)
            t->clients[i].state = CLIENT_DISCONNECTED;
        return;
    }
    s_running = false;
    ble_gap_adv_stop();
    for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
        if (s_slots[i].used) {
            ble_gap_terminate(s_slots[i].conn_handle, BLE_ERR_REM_USER_CONN_TERM);
            s_slots[i].used = false;
            s_slots[i].subscribed = false;
            s_slots[i].connected_notified = false;
        }
        t->clients[i].state = CLIENT_DISCONNECTED;
        t->clients[i].rx_active = false;
        t->clients[i].rx_len = 0;
    }
    /* Stop the NimBLE host task/controller before NVS or flash is erased,
     * and so a refused erase can restart the stack cleanly. */
    int stop_rc = nimble_port_stop();
    if (stop_rc == 0) {
        esp_err_t deinit_rc = nimble_port_deinit();
        if (deinit_rc != ESP_OK) {
            char msg[48];
            snprintf(msg, sizeof(msg), "NimBLE deinit failed rc=%d", (int)deinit_rc);
            hal_log(TAG, msg);
        }
    } else {
        char msg[48];
        snprintf(msg, sizeof(msg), "NimBLE stop failed rc=%d", stop_rc);
        hal_log(TAG, msg);
    }
    if (s_evt_q) xQueueReset(s_evt_q);
    if (s_state_q) xQueueReset(s_state_q);
    ble_services_reset();
    for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
        s_client_handle[i] = BLE_HS_CONN_HANDLE_NONE;
        s_client_generation[i] = 0;
        t->clients[i].state = CLIENT_DISCONNECTED;
    }
    for (int i = TRANSPORT_BLE_MAX_CLIENTS; i < TRANSPORT_MAX_CLIENTS; i++)
        t->clients[i].state = CLIENT_DISCONNECTED;
    __atomic_store_n(&s_state_dirty, false, __ATOMIC_RELEASE);
}

static void apply_state_evt(transport_t *t, const ble_state_evt_t *evt)
{
    int slot = evt->slot;
    if (!t || slot < 0 || slot >= TRANSPORT_BLE_MAX_CLIENTS) return;
    if (evt->type == BLE_EVT_CONNECT) {
        if (t->clients[slot].state == CLIENT_CONNECTED) {
            if (s_client_handle[slot] == evt->conn_handle &&
                s_client_generation[slot] == evt->generation)
                return;
            if (t->callbacks.on_disconnect) t->callbacks.on_disconnect(slot);
            t->clients[slot].rx_active = false;
            t->clients[slot].rx_len = 0;
        }
        s_client_handle[slot] = evt->conn_handle;
        s_client_generation[slot] = evt->generation;
        t->clients[slot].state = CLIENT_CONNECTED;
        size_t mtu = s_slots[slot].mtu;
        size_t max_frame = mtu > 3 ? mtu - 3 : TRANSPORT_MTU;
        if (max_frame > BLE_WRITE_MAX) max_frame = BLE_WRITE_MAX;
        if (max_frame < TRANSPORT_MTU) max_frame = TRANSPORT_MTU;
        t->clients[slot].stream_max_frame = max_frame;
        t->clients[slot].stream_window =
            max_frame >= BLE_WRITE_MAX ? 8192u : 4096u;
        snprintf(t->clients[slot].name, sizeof(t->clients[slot].name),
                 "BLE-%d", slot);
        if (t->callbacks.on_connect) t->callbacks.on_connect(slot);
    } else if (evt->type == BLE_EVT_DISCONNECT) {
        if (s_client_handle[slot] == BLE_HS_CONN_HANDLE_NONE ||
            s_client_handle[slot] != evt->conn_handle ||
            s_client_generation[slot] != evt->generation)
            return;
        if (t->clients[slot].state == CLIENT_CONNECTED &&
            t->callbacks.on_disconnect) {
            t->callbacks.on_disconnect(slot);
        }
        t->clients[slot].state = CLIENT_DISCONNECTED;
        t->clients[slot].rx_active = false;
        t->clients[slot].rx_len = 0;
        t->clients[slot].stream_max_frame = 0;
        t->clients[slot].stream_window = 0;
        s_client_handle[slot] = BLE_HS_CONN_HANDLE_NONE;
        s_client_generation[slot] = 0;
    }
}

static void reconcile_state(transport_t *t)
{
    for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
        bool active = s_slots[i].used && s_slots[i].connected_notified;
        uint16_t handle = s_slots[i].conn_handle;
        uint32_t generation = s_slots[i].generation;
        ble_state_evt_t evt = { .slot = (uint8_t)i };
        if (active) {
            if (t->clients[i].state == CLIENT_CONNECTED &&
                s_client_handle[i] == handle &&
                s_client_generation[i] == generation)
                continue;
            evt.type = BLE_EVT_CONNECT;
            evt.conn_handle = handle;
            evt.generation = generation;
            apply_state_evt(t, &evt);
        } else if (t->clients[i].state == CLIENT_CONNECTED ||
                   s_client_handle[i] != BLE_HS_CONN_HANDLE_NONE) {
            evt.type = BLE_EVT_DISCONNECT;
            evt.conn_handle = s_client_handle[i];
            evt.generation = s_client_generation[i];
            apply_state_evt(t, &evt);
        }
    }
}

void transport_poll(transport_t *t)
{
    ble_services_poll();
    if (!s_evt_q) return;

    ble_state_evt_t se;
    while (s_state_q && xQueueReceive(s_state_q, &se, 0) == pdTRUE)
        apply_state_evt(t, &se);
    if (__atomic_exchange_n(&s_state_dirty, false, __ATOMIC_ACQ_REL))
        reconcile_state(t);

    ble_evt_t evt;
    /* Bound RX work per poll. Each completed envelope can trigger a durable
     * full-history save; draining an unbounded burst in one LVGL tick would
     * stall UI/ACK handling. Leftover fragments drain on the next 20 ms tick
     * (24 events/tick = 1200 fragments/s, far above BLE throughput). */
    for (int drained = 0; drained < 24; drained++) {
        if (xQueueReceive(s_evt_q, &evt, 0) != pdTRUE) break;
        int slot = evt.slot;
        if (slot < 0 || slot >= TRANSPORT_BLE_MAX_CLIENTS) continue;
        if (evt.type != BLE_EVT_RX && evt.type != BLE_EVT_STREAM) continue;
        if (t->clients[slot].state != CLIENT_CONNECTED) continue;
        if (s_client_handle[slot] != evt.conn_handle ||
            s_client_generation[slot] != evt.generation) continue;
        if (evt.type == BLE_EVT_STREAM)
            transport_process_stream(t, slot, CHAR_UUID_FW,
                                     evt.data, evt.len);
        else
            transport_process_fragment(t, slot, CHAR_UUID_RX,
                                       evt.data, evt.len);
        hal_cooperate();
    }
    usb_osm_poll(t, TRANSPORT_USB_CLIENT_IDX);
}

bool transport_send_raw(transport_t *t, int client_idx,
                        uint16_t char_uuid,
                        const uint8_t *data, size_t len)
{
    if (client_idx == TRANSPORT_USB_CLIENT_IDX)
        return usb_osm_send_raw(t, client_idx, char_uuid, data, len);
    if (!s_running) return false;
    if (char_uuid != CHAR_UUID_TX) return false;
    if (client_idx < 0 || client_idx >= TRANSPORT_BLE_MAX_CLIENTS) return false;
    if (t->clients[client_idx].state != CLIENT_CONNECTED) return false;
    if (!s_slots[client_idx].used || !s_slots[client_idx].subscribed) return false;
    if (!s_slots[client_idx].connected_notified) return false;
    if (len > TRANSPORT_MTU) return false;
    if (s_slots[client_idx].mtu < len + 3) return false;

    uint16_t conn_handle = s_slots[client_idx].conn_handle;
    struct os_mbuf *om = ble_hs_mbuf_from_flat(data, (uint16_t)len);
    if (!om) {
        char msg[64];
        snprintf(msg, sizeof(msg), "BLE notify mbuf alloc failed free=%d",
                 (int)os_msys_num_free());
        hal_log(TAG, msg);
        return false;
    }

    int rc = ble_gatts_notify_custom(conn_handle, s_tx_val_handle, om);
    if (rc != 0) {
        char msg[64];
        snprintf(msg, sizeof(msg), "BLE notify failed rc=%d slot=%d free=%d",
                 rc, client_idx, (int)os_msys_num_free());
        hal_log(TAG, msg);
        return false;
    }
    return true;
}

/* transport_common.c supplies send_message, broadcast, connected_count,
 * set_callbacks, compute_msg_id, send_ack and process_fragment. */

bool transport_can_send(transport_t *t, int client_idx, size_t wire_bytes)
{
    if (!t || client_idx < 0 || client_idx >= TRANSPORT_MAX_CLIENTS)
        return false;
    if (client_idx == TRANSPORT_USB_CLIENT_IDX)
        return usb_osm_can_send(t, client_idx, wire_bytes);
    if (client_idx >= TRANSPORT_BLE_MAX_CLIENTS) return false;
    (void)wire_bytes;
    return t->clients[client_idx].state == CLIENT_CONNECTED;
}
