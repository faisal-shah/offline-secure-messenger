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
#include "ble_session.h"
#include "../hal/hal_log.h"
#include "../hal/hal_coop.h"
#include "ble_services.h"
#include "peer_ble_nimble.h"
#include "usb_composite.h"

#include <string.h>
#include <stdio.h>

#include "esp_attr.h"

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "esp_err.h"
#include "esp_task_wdt.h"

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
/* Deep RX queue absorbs bursty write-without-response traffic while the app
 * task is busy with a bounded storage/crypto operation; full-queue writes are
 * reported as ATT insufficient-resource errors instead of silently dropped. */
#define BLE_EVT_QUEUE_LEN 128

#define BLE_EVT_CONNECT    1
#define BLE_EVT_DISCONNECT 2
#define BLE_EVT_RX         3
#define BLE_EVT_STREAM     4

/* State events use a separate small queue so connect/disconnect are never
 * lost behind a flood of RX writes (dropped RX only affects one message and
 * the host retries after reconnect). Each event carries the connection handle,
 * generation and MTU snapshot so data or state queued for an old connection
 * can never be applied to a reused slot. */
typedef struct {
    uint8_t  type;
    uint8_t  slot;
    uint16_t conn_handle;
    uint32_t generation;
    uint16_t len;
    uint8_t  data[BLE_WRITE_MAX];
} ble_evt_t;

static transport_t *s_transport;
static QueueHandle_t s_evt_q;
static QueueHandle_t s_state_q;
/* Place the large RX event ring in PSRAM so the deeper queue does not reduce
 * the ESP32-S3 internal heap margin needed by BLE/USB/display buffers. */
static EXT_RAM_BSS_ATTR ble_evt_t
    s_evt_storage[BLE_EVT_QUEUE_LEN] __attribute__((aligned(8)));
static StaticQueue_t s_evt_q_struct;
static ble_session_table_t s_sessions;
static ble_session_link_t s_links[TRANSPORT_BLE_MAX_CLIENTS];
static uint16_t s_fw_val_handle;
static volatile bool s_state_dirty;
static uint8_t s_own_addr_type;
static uint16_t s_tx_val_handle;
static volatile bool s_running;
static TaskHandle_t s_host_task;
static volatile bool s_host_parked;
static struct ble_npl_event s_host_park_ev;
static bool s_host_park_ev_inited;
/* Screen-off power-saving profile: slow advertising, or no advertising while
 * no paired host exists to reconnect. */
static volatile bool s_power_saving;
static volatile bool s_adv_enabled = true;
/* Protects the session table and app link state shared between the NimBLE host task
 * (GAP/GATT callbacks) and the LVGL/app task (poll/send/stop). Critical
 * sections only copy or update plain fields; NimBLE calls stay outside. */
static portMUX_TYPE s_slot_mux = portMUX_INITIALIZER_UNLOCKED;
/* Serializes connection-parameter submissions from the app task with
 * completion callbacks on the NimBLE host task so a completed old procedure
 * cannot be mistaken for a newly armed request. */
static SemaphoreHandle_t s_param_mux;

void ble_store_config_init(void);

/* ---- helpers ---- */

static int slot_for_conn(uint16_t conn_handle)
{
    int found = -1;
    taskENTER_CRITICAL(&s_slot_mux);
    found = ble_session_find(&s_sessions, conn_handle);
    taskEXIT_CRITICAL(&s_slot_mux);
    return found;
}

/* GAP connect/subscribe/MTU callbacks and GATT writes can arrive in any
 * order. In particular a central with cached GATT handles may negotiate MTU
 * or subscribe to TX before NimBLE delivers BLE_GAP_EVENT_CONNECT (which for
 * a peripheral fires only after the remote version/feature reads complete).
 * Allocate the slot on first sight of the connection handle so early
 * MTU/subscribe/write events are never dropped. */
static int slot_ensure(uint16_t conn_handle)
{
    int slot = -1;
    taskENTER_CRITICAL(&s_slot_mux);
    slot = ble_session_ensure(&s_sessions, conn_handle);
    taskEXIT_CRITICAL(&s_slot_mux);
    return slot;
}

static void queue_state_evt(const ble_session_evt_t *evt)
{
    if (!evt || evt->slot >= TRANSPORT_BLE_MAX_CLIENTS) return;
    if (!s_state_q || xQueueSend(s_state_q, evt, pdMS_TO_TICKS(20)) != pdTRUE)
        __atomic_store_n(&s_state_dirty, true, __ATOMIC_RELEASE);
}

static bool queue_data_evt(uint8_t type, int slot, uint16_t conn_handle,
                           uint32_t generation,
                           const uint8_t *data, size_t len)
{
    if (!s_evt_q || slot < 0 || slot >= TRANSPORT_BLE_MAX_CLIENTS ||
        !data || len == 0 || len > BLE_WRITE_MAX)
        return false;
    ble_evt_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = type;
    evt.slot = (uint8_t)slot;
    evt.conn_handle = conn_handle;
    evt.generation = generation;
    evt.len = (uint16_t)len;
    memcpy(evt.data, data, len);
    return xQueueSend(s_evt_q, &evt, 0) == pdTRUE;
}

static void request_conn_params(int slot)
{
    if (s_param_mux) xSemaphoreTake(s_param_mux, portMAX_DELAY);
    uint16_t conn_handle = BLE_HS_CONN_HANDLE_NONE;
    bool fast = false;
    taskENTER_CRITICAL(&s_slot_mux);
    bool proceed = ble_session_begin_params(&s_sessions, slot,
                                             &conn_handle, &fast);
    taskEXIT_CRITICAL(&s_slot_mux);
    if (!proceed) {
        if (s_param_mux) xSemaphoreGive(s_param_mux);
        return;
    }

    struct ble_gap_upd_params params;
    memset(&params, 0, sizeof(params));
    if (fast) {
        /* 7.5 ms interval while a firmware transfer is active. BLE 4.0
         * centrals without Data Length Extension deliver only a few LL
         * packets per interval, so the low-power 80-120 ms interval turns a
         * 1.4 MB signed update into an hour-long transfer. Requesting the
         * BLE minimum lets centrals that would otherwise pick the upper bound
         * of a range sustain the fast binary stream. */
        params.itvl_min = 6;   /* 7.5 ms */
        params.itvl_max = 6;   /* 7.5 ms */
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
    int rc = ble_gap_update_params(conn_handle, &params);
    taskENTER_CRITICAL(&s_slot_mux);
    if (rc == 0)
        ble_session_params_submitted(&s_sessions, slot, conn_handle);
    else
        ble_session_params_failed(&s_sessions, slot, conn_handle,
                                  rc == BLE_HS_EALREADY);
    taskEXIT_CRITICAL(&s_slot_mux);
    if (s_param_mux) xSemaphoreGive(s_param_mux);
    char msg[64];
    snprintf(msg, sizeof(msg), "BLE %s conn params rc=%d (slot %d)",
             fast ? "fast" : "low-power", rc, slot);
    hal_log(TAG, msg);
}

void transport_set_fast_link(transport_t *t, int client_idx, bool enable)
{
    if (!t || client_idx < 0 || client_idx >= TRANSPORT_BLE_MAX_CLIENTS) return;
    if (t->clients[client_idx].state != CLIENT_CONNECTED) return;
    uint16_t handle = BLE_HS_CONN_HANDLE_NONE;
    bool active = false;
    taskENTER_CRITICAL(&s_slot_mux);
    const ble_session_link_t *link = &s_links[client_idx];
    if (link->connected && link->slot == client_idx) {
        int slot = ble_session_find(&s_sessions, link->conn_handle);
        uint16_t live_handle = BLE_SESSION_HANDLE_NONE;
        uint32_t live_gen = 0;
        if (slot == client_idx &&
            ble_session_snapshot(&s_sessions, slot, &live_handle, &live_gen,
                                 NULL) &&
            live_handle == link->conn_handle &&
            live_gen == link->generation) {
            ble_session_set_fast(&s_sessions, client_idx, enable);
            active = true;
            handle = live_handle;
        }
    }
    taskEXIT_CRITICAL(&s_slot_mux);
    if (!active) return;
    request_conn_params(client_idx);
    if (enable) {
        /* Prefer LE 2M PHY only for the transfer-initiating connection; BLE
         * 4.0 centrals reject the LL PHY request and stay on 1M. */
        int rc = ble_gap_set_prefered_le_phy(
            handle, BLE_GAP_LE_PHY_2M_MASK, BLE_GAP_LE_PHY_2M_MASK, 0);
        char msg[64];
        if (rc == 0) {
            snprintf(msg, sizeof(msg), "BLE fast PHY request 2M (slot %d)",
                     client_idx);
        } else {
            snprintf(msg, sizeof(msg),
                     "BLE fast PHY request failed rc=%d (slot %d)",
                     rc, client_idx);
        }
        hal_log(TAG, msg);
    }
}

static void maybe_notify_connected(int slot)
{
    ble_session_evt_t evt;
    bool notify = false;
    taskENTER_CRITICAL(&s_slot_mux);
    notify = ble_session_ready_connect(&s_sessions, slot, &evt);
    taskEXIT_CRITICAL(&s_slot_mux);
    if (notify) queue_state_evt(&evt);
}

static void notify_unsubscribed(int slot, uint16_t conn_handle)
{
    ble_session_evt_t evt;
    bool notify = false;
    taskENTER_CRITICAL(&s_slot_mux);
    notify = ble_session_unsubscribe(&s_sessions, slot, conn_handle, &evt);
    taskEXIT_CRITICAL(&s_slot_mux);
    if (notify) queue_state_evt(&evt);
}

static void free_connection_slot(int slot, uint16_t conn_handle)
{
    if (slot < 0 || slot >= TRANSPORT_BLE_MAX_CLIENTS) return;
    ble_session_evt_t evt;
    bool notify = false;
    bool found = false;
    taskENTER_CRITICAL(&s_slot_mux);
    found = ble_session_free_slot(&s_sessions, slot, conn_handle,
                                  &notify, &evt);
    taskEXIT_CRITICAL(&s_slot_mux);
    if (found && notify) queue_state_evt(&evt);
}

static void advertise(void);

static int gap_event_cb(struct ble_gap_event *event, void *arg)
{
    (void)arg;

    ble_services_on_gap_event(event);
    peer_ble_on_gap_event(event);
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
                if (early >= 0)
                    free_connection_slot(early, event->connect.conn_handle);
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
            free_connection_slot(slot, ch);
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
            uint16_t ch = event->subscribe.conn_handle;
            /* Only allocate a slot for an actual subscribe; an unsubscribe
             * arriving after disconnect teardown must not resurrect a slot. */
            int slot = event->subscribe.cur_notify
                ? slot_ensure(ch) : slot_for_conn(ch);
            if (slot < 0) break;
            if (event->subscribe.cur_notify) {
                bool ok = false;
                taskENTER_CRITICAL(&s_slot_mux);
                ok = ble_session_set_subscribed(&s_sessions, slot, ch, true);
                taskEXIT_CRITICAL(&s_slot_mux);
                if (!ok) break;
                char msg[48];
                snprintf(msg, sizeof(msg), "BLE TX subscribed (slot %d)", slot);
                hal_log(TAG, msg);
                maybe_notify_connected(slot);
                request_conn_params(slot);
            } else {
                notify_unsubscribed(slot, ch);
            }
        }
        break;
    }
    case BLE_GAP_EVENT_MTU: {
        uint16_t ch = event->mtu.conn_handle;
        int slot = slot_ensure(ch);
        if (slot >= 0) {
            bool ok = false;
            taskENTER_CRITICAL(&s_slot_mux);
            ok = ble_session_set_mtu(&s_sessions, slot, ch,
                                     event->mtu.value);
            taskEXIT_CRITICAL(&s_slot_mux);
            if (!ok) break;
            char msg[64];
            snprintf(msg, sizeof(msg), "BLE MTU %u (slot %d)",
                     event->mtu.value, slot);
            hal_log(TAG, msg);
            maybe_notify_connected(slot);
            request_conn_params(slot);
        }
        break;
    }
    case BLE_GAP_EVENT_CONN_UPDATE: {
        uint16_t ch = event->conn_update.conn_handle;
        int slot = slot_for_conn(ch);
        if (slot >= 0) {
            uint16_t retry_handle = BLE_HS_CONN_HANDLE_NONE;
            bool retry_fast = false;
            bool retry = false;
            if (s_param_mux) xSemaphoreTake(s_param_mux, portMAX_DELAY);
            taskENTER_CRITICAL(&s_slot_mux);
            retry = ble_session_conn_update(&s_sessions, slot, ch,
                                            event->conn_update.status,
                                            &retry_handle, &retry_fast);
            taskEXIT_CRITICAL(&s_slot_mux);
            if (s_param_mux) xSemaphoreGive(s_param_mux);
            char msg[80];
            snprintf(msg, sizeof(msg),
                     "BLE conn update status=0x%x slot=%d retry=%d",
                     (unsigned)event->conn_update.status, slot,
                     retry ? 1 : 0);
            hal_log(TAG, msg);
            if (retry) request_conn_params(slot);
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

void transport_ble_resume_advertising(void)
{
    if (s_running) advertise();
}

static void advertise(void)
{
    if (!s_running) return;
    if (!s_adv_enabled) {
        ble_gap_adv_stop();
        return;
    }

    /* If all client slots are occupied there is no point advertising. */
    bool free_slot = false;
    bool any_connected = false;
    taskENTER_CRITICAL(&s_slot_mux);
    for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
        if (s_sessions.slots[i].used) any_connected = true;
        else free_slot = true;
    }
    taskEXIT_CRITICAL(&s_slot_mux);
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
    size_t full_len = strlen(full);
    size_t rsp_len = full_len > 29 ? 29 : full_len; /* 31 B AD limit */
    rsp.name = (const uint8_t *)full;
    rsp.name_len = (uint8_t)rsp_len;
    rsp.name_is_complete = (rsp_len == full_len) ? 1 : 0;
    int rsp_rc = ble_gap_adv_rsp_set_fields(&rsp);
    if (rsp_rc != 0) {
        char msg[48];
        snprintf(msg, sizeof(msg), "adv_rsp_set_fields failed rc=%d", rsp_rc);
        hal_log(TAG, msg);
    }

    struct ble_gap_adv_params params;
    memset(&params, 0, sizeof(params));
    params.conn_mode = BLE_GAP_CONN_MODE_UND;
    params.disc_mode = BLE_GAP_DISC_MODE_GEN;
    /* Keep the radio discoverable with a low duty cycle. First-companion
     * discovery is faster; once a host is connected, additional pairings are
     * rare and use a slower cadence to save radio/CPU wakeups. While the
     * display is off, drop to a much slower cadence so idle light sleep is
     * dominated by ~1-2 s wakeups instead of constant radio events. */
    if (s_power_saving) {
        params.itvl_min = BLE_GAP_ADV_ITVL_MS(1500);
        params.itvl_max = BLE_GAP_ADV_ITVL_MS(2000);
    } else if (any_connected) {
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

void transport_set_power_saving(transport_t *t, bool enabled, bool adv_enable)
{
    (void)t;
    bool changed = (enabled != s_power_saving) ||
                   (adv_enable != s_adv_enabled);
    s_power_saving = enabled;
    s_adv_enabled = adv_enable;
    if (changed && s_running)
        advertise();
}

void transport_refresh_device_name(transport_t *t)
{
    if (!t || !s_running) return;
    const char *name = t->device_name[0] ? t->device_name : "OSM";
    ble_svc_gap_device_name_set(name);
    advertise();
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
            taskENTER_CRITICAL(&s_slot_mux);
            for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
                if (s_sessions.slots[i].used &&
                    s_sessions.slots[i].connected_notified) status++;
            }
            taskEXIT_CRITICAL(&s_slot_mux);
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

        uint16_t len = OS_MBUF_PKTLEN(ctxt->om);
        if (len == 0) return 0;
        uint16_t max_len = is_fw ? BLE_WRITE_MAX : TRANSPORT_MTU;
        if (len > max_len) return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;

        int slot = slot_ensure(conn_handle);
        if (slot < 0) return BLE_ATT_ERR_UNLIKELY;
        maybe_notify_connected(slot);

        uint8_t payload[BLE_WRITE_MAX];
        if (ble_hs_mbuf_to_flat(ctxt->om, payload, sizeof(payload), NULL) != 0)
            return BLE_ATT_ERR_UNLIKELY;
        uint32_t generation = 0;
        uint16_t slot_handle = BLE_HS_CONN_HANDLE_NONE;
        bool ok = false;
        taskENTER_CRITICAL(&s_slot_mux);
        ok = ble_session_snapshot(&s_sessions, slot, &slot_handle, &generation,
                                  NULL);
        taskEXIT_CRITICAL(&s_slot_mux);
        if (!ok || slot_handle != conn_handle) return BLE_ATT_ERR_UNLIKELY;
        if (!queue_data_evt(is_fw ? BLE_EVT_STREAM : BLE_EVT_RX, slot,
                            conn_handle, generation, payload, len))
            return BLE_ATT_ERR_INSUFFICIENT_RES;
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
    rc = ble_services_gatt_add();
    if (rc != 0) return rc;
    return peer_ble_gatt_add();
}

/* ---- NimBLE host lifecycle ---- */

static void on_reset(int reason)
{
    peer_ble_on_reset();
    taskENTER_CRITICAL(&s_slot_mux);
    ble_session_clear(&s_sessions);
    taskEXIT_CRITICAL(&s_slot_mux);
    /* The host reset dropped every HID/FIDO link and any active FIDO owner;
     * clear stale connection slots and let the app poll cancel FIDO BLE. */
    ble_services_on_reset();
    /* The host reset drops all links; let the app poll reconcile/disconnect
     * any accepted app-side client sessions from the session table. */
    __atomic_store_n(&s_state_dirty, true, __ATOMIC_RELEASE);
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
    peer_ble_on_sync();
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
                          ble_npl_time_ms_to_ticks32(3000));
}

static void host_task(void *param)
{
    (void)param;
    /* NimBLE's host task owns the event loop and radio callbacks. Subscribe it
     * to the Task WDT and arm a periodic callout so a deadlocked/hung host
     * task cannot leave BLE wedged forever without resetting the MCU. The
     * 3 s callout is only a liveness feed (under the 5 s TWDT); it yields/
     * resets nothing else. */
    struct ble_npl_eventq *evq = nimble_port_get_dflt_eventq();
    if (evq &&
        ble_npl_callout_init(&s_host_wdt_callout, evq,
                             host_wdt_callout_cb, NULL) == 0) {
        s_host_wdt_callout_ready = true;
        hal_wdt_subscribe_current();
        ble_npl_callout_reset(&s_host_wdt_callout,
                              ble_npl_time_ms_to_ticks32(3000));
    }
    nimble_port_run();
    /* transport_stop() parks and deletes this task after quiescing BLE, so
     * this path is only a fallback if the event loop ever exits on its own. */
    if (s_host_wdt_callout_ready) {
        s_host_wdt_callout_ready = false;
        ble_npl_callout_stop(&s_host_wdt_callout);
        ble_npl_callout_deinit(&s_host_wdt_callout);
        hal_wdt_unsubscribe_current();
    }
    s_host_task = NULL;
    vTaskDelete(NULL);
}

/* Runs on the NimBLE host task at a top-level event-loop point (no NimBLE
 * locks held, no callout callback in flight). Suspending here gives
 * transport_stop() a race-free point to tear the stack down: core 0 cannot
 * process a queued host-timer event while the app core deinitializes it. */
static void host_park_cb(struct ble_npl_event *ev)
{
    (void)ev;
    s_host_parked = true;
    vTaskSuspend(NULL);
}

/* ---- transport_t interface ---- */

static void reset_ble_links(void)
{
    for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
        memset(&s_links[i], 0, sizeof(s_links[i]));
        s_links[i].slot = i;
    }
}

void transport_init(transport_t *t, uint16_t port)
{
    (void)port;
    memset(t, 0, sizeof(*t));
    s_transport = t;
    t->running = false;
    s_running = false;
    s_power_saving = false;
    s_adv_enabled = true;
    taskENTER_CRITICAL(&s_slot_mux);
    ble_session_init(&s_sessions);
    reset_ble_links();
    taskEXIT_CRITICAL(&s_slot_mux);
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++)
        t->clients[i].state = CLIENT_DISCONNECTED;
    usb_osm_init(t, TRANSPORT_USB_CLIENT_IDX);
    if (!s_evt_q)
        s_evt_q = xQueueCreateStatic(BLE_EVT_QUEUE_LEN, sizeof(ble_evt_t),
                                     (uint8_t *)s_evt_storage, &s_evt_q_struct);
    if (!s_state_q) s_state_q = xQueueCreate(16, sizeof(ble_session_evt_t));
    if (!s_param_mux) s_param_mux = xSemaphoreCreateMutex();
    __atomic_store_n(&s_state_dirty, false, __ATOMIC_RELEASE);
}

static bool ble_any_connection(void)
{
    struct ble_gap_conn_desc desc;
    /* ESP32-S3 NimBLE peripheral handles stay within the max-connection
     * range, but scan a small window to cover controller allocation. */
    for (uint16_t h = 0; h < 16; h++) {
        if (ble_gap_conn_find(h, &desc) == 0) return true;
    }
    return false;
}

static void ble_terminate_connections(void)
{
    struct ble_gap_conn_desc desc;
    for (uint16_t h = 0; h < 16; h++) {
        if (ble_gap_conn_find(h, &desc) == 0)
            (void)ble_gap_terminate(h, BLE_ERR_REM_USER_CONN_TERM);
    }
}

static bool wait_ble_connections_clear(uint32_t timeout_ms)
{
    TickType_t start = xTaskGetTickCount();
    while (ble_any_connection()) {
        if ((xTaskGetTickCount() - start) >= pdMS_TO_TICKS(timeout_ms))
            return false;
        ble_terminate_connections();
        hal_cooperate_force();
    }
    return true;
}

static void wait_host_parked(void)
{
    /* Bounded by the 5 s Task WDT: both tasks are subscribed and a wedged
     * NimBLE host task stops feeding its callout, so the MCU resets instead
     * of freeing the park event while it is still queued. */
    while (!s_host_parked) hal_cooperate_force();
    /* host_park_cb sets the flag immediately before vTaskSuspend(NULL);
     * make sure the task has actually left the running state before the app
     * task touches NimBLE internals or deletes it. */
    while (eTaskGetState(s_host_task) != eSuspended) hal_cooperate_force();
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

    s_host_parked = false;
    s_running = true;
    t->running = true;
    peer_ble_on_transport_start();
    BaseType_t created = xTaskCreatePinnedToCore(
        host_task, "nimble_host", NIMBLE_HS_STACK_SIZE,
        NULL, configMAX_PRIORITIES - 4, &s_host_task, NIMBLE_CORE);
    if (created != pdPASS) {
        s_running = false;
        t->running = false;
        s_host_task = NULL;
        peer_ble_on_transport_stop();
        hal_log(TAG, "nimble host task create failed");
        (void)nimble_port_deinit();
        return false;
    }
    return true;
}

bool transport_stop(transport_t *t)
{
    if (!t) return false;
    t->running = false;
    peer_ble_on_transport_stop();
    usb_osm_stop(t, TRANSPORT_USB_CLIENT_IDX);
    if (!s_running) {
        taskENTER_CRITICAL(&s_slot_mux);
        ble_session_clear(&s_sessions);
        reset_ble_links();
        taskEXIT_CRITICAL(&s_slot_mux);
        for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++)
            t->clients[i].state = CLIENT_DISCONNECTED;
        return true;
    }
    s_running = false;

    /* Quiesce app-level state before touching NimBLE. Advertising must not
     * restart from GAP callbacks while disconnecting. */
    ble_gap_adv_stop();
    taskENTER_CRITICAL(&s_slot_mux);
    ble_session_clear(&s_sessions);
    reset_ble_links();
    taskEXIT_CRITICAL(&s_slot_mux);
    for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
        t->clients[i].state = CLIENT_DISCONNECTED;
        t->clients[i].rx_active = false;
        t->clients[i].rx_len = 0;
        t->clients[i].stream_max_frame = 0;
        t->clients[i].stream_window = 0;
    }
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++)
        t->clients[i].state = CLIENT_DISCONNECTED;

    ble_terminate_connections();
    bool conns_clear = wait_ble_connections_clear(2000);
    if (!conns_clear)
        hal_log(TAG, "NimBLE connections did not terminate before stop");

    bool ok = true;
    if (!s_host_task) {
        s_running = false;
        return true; /* never started */
    }

    /* Park the NimBLE host task at a top-level event boundary. Deinitializing
     * the host timer while the host task is running races queued timer events
     * against callout teardown in ESP-IDF's NimBLE port. */
    s_host_parked = false;
    ble_npl_event_init(&s_host_park_ev, host_park_cb, NULL);
    s_host_park_ev_inited = true;
    struct ble_npl_eventq *evq = nimble_port_get_dflt_eventq();
    if (!evq) {
        ble_npl_event_deinit(&s_host_park_ev);
        s_host_park_ev_inited = false;
        hal_log(TAG, "NimBLE event queue unavailable");
        return false;
    }
    ble_npl_eventq_put(evq, &s_host_park_ev);
    wait_host_parked();

    if (s_host_wdt_callout_ready) {
        s_host_wdt_callout_ready = false;
        ble_npl_callout_stop(&s_host_wdt_callout);
        ble_npl_callout_deinit(&s_host_wdt_callout);
    }
    (void)esp_task_wdt_delete(s_host_task);

    /* With no live connections, ble_hs_stop() completes synchronously on
     * this task; it performs the host-timer stop/deinit with the host task
     * parked. If a link refused to disconnect, controller deinit below tears
     * it down instead. */
    if (conns_clear) {
        int hs_rc = ble_hs_stop(NULL, NULL, NULL);
        if (hs_rc != 0) {
            char msg[48];
            snprintf(msg, sizeof(msg), "ble_hs_stop rc=%d", hs_rc);
            hal_log(TAG, msg);
        }
    }

    vTaskDelete(s_host_task);
    s_host_task = NULL;
    if (s_host_park_ev_inited) {
        ble_npl_event_deinit(&s_host_park_ev);
        s_host_park_ev_inited = false;
    }
    esp_err_t deinit_rc = nimble_port_deinit();
    if (deinit_rc != ESP_OK) {
        char msg[48];
        snprintf(msg, sizeof(msg), "NimBLE deinit failed rc=%d",
                 (int)deinit_rc);
        hal_log(TAG, msg);
        ok = false;
    }
    if (s_evt_q) xQueueReset(s_evt_q);
    if (s_state_q) xQueueReset(s_state_q);
    ble_services_reset();
    peer_ble_on_transport_stop();
    __atomic_store_n(&s_state_dirty, false, __ATOMIC_RELEASE);
    s_running = false;
    return ok;
}

static void apply_state_evt(transport_t *t, const ble_session_evt_t *evt)
{
    int slot = evt->slot;
    if (!t || slot < 0 || slot >= TRANSPORT_BLE_MAX_CLIENTS) return;
    if (evt->type == BLE_SESSION_EVT_CONNECT) {
        uint16_t mtu = 0;
        bool ok = false;
        bool duplicate = false;
        taskENTER_CRITICAL(&s_slot_mux);
        duplicate = s_links[slot].connected &&
                    s_links[slot].conn_handle == evt->conn_handle &&
                    s_links[slot].generation == evt->generation &&
                    t->clients[slot].state == CLIENT_CONNECTED;
        if (!duplicate) {
            ok = ble_session_apply_connect_event(&s_sessions, evt,
                                                 &s_links[slot], &mtu);
        }
        taskEXIT_CRITICAL(&s_slot_mux);
        if (duplicate || !ok) return;
        if (t->clients[slot].state == CLIENT_CONNECTED) {
            if (t->callbacks.on_disconnect) t->callbacks.on_disconnect(slot);
            t->clients[slot].rx_active = false;
            t->clients[slot].rx_len = 0;
        }
        t->clients[slot].state = CLIENT_CONNECTED;
        size_t payload = mtu > 3 ? (size_t)mtu - 3u : 0u;
        size_t max_frame = payload;
        if (max_frame > BLE_WRITE_MAX) max_frame = BLE_WRITE_MAX;
        if (max_frame < TRANSPORT_MTU) max_frame = TRANSPORT_MTU;
        t->clients[slot].stream_max_frame = max_frame;
        t->clients[slot].stream_window =
            max_frame >= BLE_WRITE_MAX ? 8192u : 4096u;
        snprintf(t->clients[slot].name, sizeof(t->clients[slot].name),
                 "BLE-%d", slot);
        if (t->callbacks.on_connect) t->callbacks.on_connect(slot);
    } else if (evt->type == BLE_SESSION_EVT_DISCONNECT) {
        bool ok = false;
        taskENTER_CRITICAL(&s_slot_mux);
        ok = ble_session_apply_disconnect_event(evt, &s_links[slot]);
        taskEXIT_CRITICAL(&s_slot_mux);
        if (!ok) return;
        if (t->clients[slot].state == CLIENT_CONNECTED &&
            t->callbacks.on_disconnect) {
            t->callbacks.on_disconnect(slot);
        }
        t->clients[slot].state = CLIENT_DISCONNECTED;
        t->clients[slot].rx_active = false;
        t->clients[slot].rx_len = 0;
        t->clients[slot].stream_max_frame = 0;
        t->clients[slot].stream_window = 0;
    }
}

static void drop_app_client_link(transport_t *t, int slot)
{
    if (!t || slot < 0 || slot >= TRANSPORT_BLE_MAX_CLIENTS) return;
    taskENTER_CRITICAL(&s_slot_mux);
    s_links[slot].connected = false;
    taskEXIT_CRITICAL(&s_slot_mux);
    if (t->clients[slot].state == CLIENT_CONNECTED &&
        t->callbacks.on_disconnect)
        t->callbacks.on_disconnect(slot);
    t->clients[slot].state = CLIENT_DISCONNECTED;
    t->clients[slot].rx_active = false;
    t->clients[slot].rx_len = 0;
    t->clients[slot].stream_max_frame = 0;
    t->clients[slot].stream_window = 0;
}

static void reconcile_state(transport_t *t)
{
    for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
        bool ready = false;
        uint16_t handle = BLE_HS_CONN_HANDLE_NONE;
        uint32_t generation = 0;
        uint16_t mtu = BLE_SESSION_MTU_DEFAULT;
        taskENTER_CRITICAL(&s_slot_mux);
        const ble_session_slot_t *sl = &s_sessions.slots[i];
        ready = sl->used && sl->connected_notified && sl->subscribed &&
                sl->mtu >= BLE_SESSION_MTU_REQUIRED;
        handle = sl->conn_handle;
        generation = sl->generation;
        mtu = sl->mtu;
        taskEXIT_CRITICAL(&s_slot_mux);
        if (ready) {
            if (t->clients[i].state == CLIENT_CONNECTED &&
                s_links[i].connected &&
                s_links[i].conn_handle == handle &&
                s_links[i].generation == generation)
                continue;
            ble_session_evt_t evt = {
                .type = BLE_SESSION_EVT_CONNECT,
                .slot = (uint8_t)i,
                .conn_handle = handle,
                .generation = generation,
                .mtu = mtu,
            };
            apply_state_evt(t, &evt);
        } else if (t->clients[i].state == CLIENT_CONNECTED ||
                   s_links[i].connected) {
            if (s_links[i].connected) {
                ble_session_evt_t evt = {
                    .type = BLE_SESSION_EVT_DISCONNECT,
                    .slot = (uint8_t)i,
                    .conn_handle = s_links[i].conn_handle,
                    .generation = s_links[i].generation,
                };
                apply_state_evt(t, &evt);
            } else {
                drop_app_client_link(t, i);
            }
        }
    }
}

void transport_poll(transport_t *t)
{
    if (!t) return;
    /* While stopped (locked device) keep the dev composite CDC debug mux
     * responsive without exposing the OSM protocol or touching NimBLE. */
    if (!s_running) {
        usb_osm_poll(t, TRANSPORT_USB_CLIENT_IDX);
        return;
    }
    ble_services_poll();
    if (!s_evt_q) return;

    ble_session_evt_t se;
    while (s_state_q && xQueueReceive(s_state_q, &se, 0) == pdTRUE)
        apply_state_evt(t, &se);
    if (__atomic_exchange_n(&s_state_dirty, false, __ATOMIC_ACQ_REL))
        reconcile_state(t);
    if (!s_running || !t->running) return;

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
        if (!ble_session_rx_valid(&s_links[slot], evt.slot, evt.conn_handle,
                                  evt.generation))
            continue;
        if (evt.type == BLE_EVT_STREAM)
            transport_process_stream(t, slot, CHAR_UUID_FW,
                                     evt.data, evt.len);
        else
            transport_process_fragment(t, slot, CHAR_UUID_RX,
                                       evt.data, evt.len);
        if (!s_running || !t->running) return;
        hal_cooperate();
    }
    if (s_running && t->running)
        usb_osm_poll(t, TRANSPORT_USB_CLIENT_IDX);
}

bool transport_send_raw(transport_t *t, int client_idx,
                        uint16_t char_uuid,
                        const uint8_t *data, size_t len)
{
    if (!t || !t->running) return false;
    if (client_idx == TRANSPORT_USB_CLIENT_IDX)
        return usb_osm_send_raw(t, client_idx, char_uuid, data, len);
    if (!s_running || !t) return false;
    if (char_uuid != CHAR_UUID_TX) return false;
    if (client_idx < 0 || client_idx >= TRANSPORT_BLE_MAX_CLIENTS) return false;
    if (t->clients[client_idx].state != CLIENT_CONNECTED) return false;
    if (!data || len == 0 || len > TRANSPORT_MTU) return false;
    uint16_t conn_handle = BLE_HS_CONN_HANDLE_NONE;
    bool ready = false;
    taskENTER_CRITICAL(&s_slot_mux);
    const ble_session_link_t *link = &s_links[client_idx];
    if (link->connected) {
        ready = ble_session_send_ok(&s_sessions, link, client_idx,
                                    link->conn_handle, link->generation, len);
        if (ready) conn_handle = link->conn_handle;
    }
    taskEXIT_CRITICAL(&s_slot_mux);
    if (!ready) return false;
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

bool transport_ble_debug_state(char *out, size_t out_len)
{
    if (!out || out_len == 0) return false;
    size_t pos = 0;
    int n = snprintf(out, out_len, "running=%d,transport=%d",
                     s_running ? 1 : 0,
                     (s_transport && s_transport->running) ? 1 : 0);
    if (n < 0 || (size_t)n >= out_len) return false;
    pos = (size_t)n;
    taskENTER_CRITICAL(&s_slot_mux);
    for (int i = 0; i < TRANSPORT_BLE_MAX_CLIENTS; i++) {
        const ble_session_slot_t *s = &s_sessions.slots[i];
        if (!s->used) continue;
        n = snprintf(out + pos, out_len - pos,
                     ";s%d:h=%u,g=%lu,mtu=%u,sub=%d,rdy=%d,fd=%d,fa=%d,pi=%d,pr=%d,pf=%d,link=%d",
                     i, (unsigned)s->conn_handle,
                     (unsigned long)s->generation, (unsigned)s->mtu,
                     s->subscribed ? 1 : 0, s->connected_notified ? 1 : 0,
                     s->fast_desired ? 1 : 0, s->fast_applied ? 1 : 0,
                     s->params_initialized ? 1 : 0,
                     s->params_requested ? 1 : 0,
                     s->params_fast ? 1 : 0,
                     s_links[i].connected ? 1 : 0);
        if (n < 0 || (size_t)n >= out_len - pos) {
            taskEXIT_CRITICAL(&s_slot_mux);
            return false;
        }
        pos += (size_t)n;
    }
    taskEXIT_CRITICAL(&s_slot_mux);
    return true;
}

/* transport_common.c supplies send_message, broadcast, connected_count,
 * set_callbacks, compute_msg_id, send_ack and process_fragment. */

bool transport_can_send(transport_t *t, int client_idx, size_t wire_bytes)
{
    if (!t || !t->running || client_idx < 0 ||
        client_idx >= TRANSPORT_MAX_CLIENTS)
        return false;
    if (client_idx == TRANSPORT_USB_CLIENT_IDX)
        return usb_osm_can_send(t, client_idx, wire_bytes);
    if (client_idx >= TRANSPORT_BLE_MAX_CLIENTS) return false;
    (void)wire_bytes;
    return t->clients[client_idx].state == CLIENT_CONNECTED;
}
