/* Direct device-to-device BLE transport for nearby contact exchange.
 *
 * Peripheral side: registers a primary service (UUID 0xFE10) with one
 * read/write characteristic (0xFE11). A central writes a fixed 104-byte
 * peer_wire_t request; the characteristic's read value is stored per
 * connection and exposes a status-only PENDING/BAD frame until the app task
 * publishes the final response (identity is included only in an approved OK
 * response). Terminal responses are kept per connection without blocking a
 * new requester.
 *
 * Central side: scans for OSM advertisers (service 0xFE00), connects as BLE
 * central to a selected device, negotiates MTU, discovers the peer service/
 * characteristic, writes the request, and polls reads until a final response
 * or disconnect. Host-task callbacks tag every event with an attempt/scan
 * generation and queue control events separately from lossy scan reports;
 * peer_platform_poll() drains them on the app task.
 */
#include "peer_ble_nimble.h"
#include "peer.h"
#include "ble_services.h"

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"

#include "host/ble_hs.h"
#include "host/ble_gap.h"
#include "host/ble_gatt.h"
#include "host/ble_att.h"
#include "host/util/util.h"
#include "os/os_mbuf.h"
#include "services/gatt/ble_svc_gatt.h"

#include "hal/hal_log.h"

#include <stdio.h>
#include <string.h>

#define PEER_ADV_SVC_UUID16 0xFE00
/* ATT write request carries 3 bytes of opcode/handle overhead. */
#define PEER_MIN_MTU        (PEER_WIRE_SIZE + 3)
#define PEER_SEEN_MAX       16
#define PEER_CTRL_QUEUE_LEN 16
#define PEER_SCAN_QUEUE_LEN 16
#define PEER_SRV_SLOTS      4

static const ble_uuid128_t s_peer_svc_uuid = BLE_UUID128_INIT(
    0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
    0x00, 0x10, 0x00, 0x00, 0x10, 0xfe, 0x00, 0x00);
static const ble_uuid128_t s_peer_chr_uuid = BLE_UUID128_INIT(
    0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
    0x00, 0x10, 0x00, 0x00, 0x11, 0xfe, 0x00, 0x00);

enum {
    PEER_EVT_SCAN_DONE = 1,
    PEER_EVT_CONNECT,
    PEER_EVT_READY,
    PEER_EVT_WRITE_DONE,
    PEER_EVT_READ_RESULT,
    PEER_EVT_DISCONNECTED,
    PEER_EVT_REQUEST,
};

typedef struct {
    uint32_t scan_id;
    uint8_t addr_type;
    uint8_t name_complete;
    int8_t rssi;
    uint8_t pad;
    uint8_t addr[6];
    char name[PEER_WIRE_NAME_FIELD];
} peer_scan_evt_t;

typedef struct {
    uint8_t type;
    uint8_t ok;
    uint8_t busy;
    uint8_t pad;
    int status;
    uint16_t len;
    uint16_t conn_handle;
    uint32_t attempt;
    uint32_t scan_id;
    union {
        peer_wire_t wire;
        uint8_t raw[PEER_WIRE_SIZE];
    } u;
} peer_ctrl_evt_t;

/* One GATT response slot per connection handle. Protected by s_srv_mux. */
typedef struct {
    bool used;
    uint16_t conn_handle;
    uint8_t status;
    uint8_t valid;
    peer_wire_t resp;
} peer_srv_slot_t;

static QueueHandle_t s_ctrl_q;
static QueueHandle_t s_scan_q;
static uint16_t s_chr_val_handle;
static volatile bool s_transport_ready;
static volatile bool s_ble_synced;
static const char *volatile s_last_error;

/* Peripheral state shared between the NimBLE host task and app task. */
static portMUX_TYPE s_srv_mux = portMUX_INITIALIZER_UNLOCKED;
static peer_srv_slot_t s_slots[PEER_SRV_SLOTS];
static bool s_req_disc_flag;
static bool s_link_lost_flag;
static uint32_t s_scan_id;

/* Addresses seen advertising the OSM service during the current scan; used to
 * associate scan-response name reports with known OSM peripherals. */
static struct {
    uint8_t addr_type;
    uint8_t addr[6];
} s_seen[PEER_SEEN_MAX];
static size_t s_seen_count;

/* Central/initiator state shared between the host task and app task. */
static portMUX_TYPE s_cen_mux = portMUX_INITIALIZER_UNLOCKED;
static uint16_t s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
static uint32_t s_attempt_id;
static bool s_connect_wanted;
static ble_addr_t s_peer_addr;
static bool s_peer_addr_valid;
static volatile bool s_cancel_inflight;
static volatile bool s_deferred_scan;
static int s_deferred_scan_tries;

/* Central state owned only by the NimBLE host task. */
static uint16_t s_svc_start;
static uint16_t s_svc_end;
static bool s_svc_found;
static uint16_t s_chr_handle;
static volatile bool s_read_inflight;

static bool peer_queue_ctrl(const peer_ctrl_evt_t *evt)
{
    if (!s_ctrl_q) return false;
    return xQueueSend(s_ctrl_q, evt, 0) == pdTRUE;
}

static bool peer_queue_ctrl_simple(uint8_t type, bool ok, bool busy,
                                   uint32_t attempt)
{
    peer_ctrl_evt_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = type;
    evt.ok = ok ? 1 : 0;
    evt.busy = busy ? 1 : 0;
    evt.attempt = attempt;
    return peer_queue_ctrl(&evt);
}

static void peer_queue_ready(bool ok, uint32_t attempt, uint16_t handle)
{
    peer_ctrl_evt_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = PEER_EVT_READY;
    evt.ok = ok ? 1 : 0;
    evt.attempt = attempt;
    evt.conn_handle = handle;
    (void)peer_queue_ctrl(&evt);
}

static void peer_seen_reset(void)
{
    taskENTER_CRITICAL(&s_srv_mux);
    s_seen_count = 0;
    memset(s_seen, 0, sizeof(s_seen));
    taskEXIT_CRITICAL(&s_srv_mux);
}

static bool peer_seen_remember(uint8_t addr_type, const uint8_t addr[6])
{
    bool known = false;
    taskENTER_CRITICAL(&s_srv_mux);
    for (size_t i = 0; i < s_seen_count; i++) {
        if (s_seen[i].addr_type == addr_type &&
            memcmp(s_seen[i].addr, addr, 6) == 0) {
            known = true;
            break;
        }
    }
    if (!known && s_seen_count < PEER_SEEN_MAX) {
        s_seen[s_seen_count].addr_type = addr_type;
        memcpy(s_seen[s_seen_count].addr, addr, 6);
        s_seen_count++;
    }
    taskEXIT_CRITICAL(&s_srv_mux);
    return known;
}

static bool peer_seen_has(uint8_t addr_type, const uint8_t addr[6])
{
    bool known = false;
    taskENTER_CRITICAL(&s_srv_mux);
    for (size_t i = 0; i < s_seen_count; i++) {
        if (s_seen[i].addr_type == addr_type &&
            memcmp(s_seen[i].addr, addr, 6) == 0) {
            known = true;
            break;
        }
    }
    taskEXIT_CRITICAL(&s_srv_mux);
    return known;
}

static uint32_t peer_current_attempt(void)
{
    uint32_t a;
    taskENTER_CRITICAL(&s_cen_mux);
    a = s_attempt_id;
    taskEXIT_CRITICAL(&s_cen_mux);
    return a;
}

static bool peer_attempt_current(uint32_t attempt, uint16_t handle)
{
    bool ok;
    taskENTER_CRITICAL(&s_cen_mux);
    ok = attempt == s_attempt_id && s_connect_wanted &&
         s_conn_handle == handle && handle != BLE_HS_CONN_HANDLE_NONE;
    taskEXIT_CRITICAL(&s_cen_mux);
    return ok;
}

static void peer_central_clear(bool invalidate)
{
    taskENTER_CRITICAL(&s_cen_mux);
    s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    s_connect_wanted = false;
    if (invalidate) s_attempt_id++;
    taskEXIT_CRITICAL(&s_cen_mux);
    s_chr_handle = 0;
    s_read_inflight = false;
}

static uint32_t peer_scan_bump(void)
{
    uint32_t sid;
    taskENTER_CRITICAL(&s_srv_mux);
    s_scan_id++;
    if (s_scan_id == 0) s_scan_id = 1;
    sid = s_scan_id;
    taskEXIT_CRITICAL(&s_srv_mux);
    return sid;
}

static bool peer_scan_current(uint32_t sid)
{
    bool ok;
    taskENTER_CRITICAL(&s_srv_mux);
    ok = (sid != 0 && sid == s_scan_id);
    taskEXIT_CRITICAL(&s_srv_mux);
    return ok;
}

static int peer_srv_find_slot(uint16_t conn_handle)
{
    for (int i = 0; i < PEER_SRV_SLOTS; i++) {
        if (s_slots[i].used && s_slots[i].conn_handle == conn_handle)
            return i;
    }
    return -1;
}

static bool peer_srv_any_pending(void)
{
    for (int i = 0; i < PEER_SRV_SLOTS; i++) {
        if (s_slots[i].used && s_slots[i].status == PEER_STATUS_PENDING)
            return true;
    }
    return false;
}

static bool peer_srv_slot_pending(uint16_t conn_handle,
                                  const uint8_t nonce[8])
{
    if (!nonce) return false;
    bool match = false;
    taskENTER_CRITICAL(&s_srv_mux);
    int idx = peer_srv_find_slot(conn_handle);
    if (idx >= 0 && s_slots[idx].status == PEER_STATUS_PENDING &&
        memcmp(s_slots[idx].resp.nonce, nonce, 8) == 0)
        match = true;
    taskEXIT_CRITICAL(&s_srv_mux);
    return match;
}

static void peer_ble_clear_conn(uint16_t handle)
{
    if (handle == BLE_HS_CONN_HANDLE_NONE) return;
    taskENTER_CRITICAL(&s_srv_mux);
    int idx = peer_srv_find_slot(handle);
    if (idx >= 0) {
        if (s_slots[idx].status == PEER_STATUS_PENDING)
            s_req_disc_flag = true;
        memset(&s_slots[idx], 0, sizeof(s_slots[idx]));
    }
    taskEXIT_CRITICAL(&s_srv_mux);
}

static void peer_ble_reset_state(void)
{
    taskENTER_CRITICAL(&s_srv_mux);
    memset(s_slots, 0, sizeof(s_slots));
    s_req_disc_flag = false;
    s_link_lost_flag = false;
    s_seen_count = 0;
    memset(s_seen, 0, sizeof(s_seen));
    s_scan_id = 0;
    taskEXIT_CRITICAL(&s_srv_mux);
    peer_central_clear(true);
    taskENTER_CRITICAL(&s_cen_mux);
    s_peer_addr_valid = false;
    s_cancel_inflight = false;
    s_deferred_scan = false;
    s_deferred_scan_tries = 0;
    taskEXIT_CRITICAL(&s_cen_mux);
    s_svc_found = false;
    s_svc_start = 0;
    s_svc_end = 0;
    s_last_error = NULL;
    if (s_ctrl_q) xQueueReset(s_ctrl_q);
    if (s_scan_q) xQueueReset(s_scan_q);
}

/* ---- Peripheral GATT service ---- */

static int peer_gatt_access_cb(uint16_t conn_handle, uint16_t attr_handle,
                               struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)attr_handle;
    (void)arg;
    if (!ctxt || !s_transport_ready) return BLE_ATT_ERR_UNLIKELY;

    if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        uint8_t out[PEER_WIRE_SIZE];
        size_t len = 0;
        bool ok = false;
        taskENTER_CRITICAL(&s_srv_mux);
        int idx = peer_srv_find_slot(conn_handle);
        if (idx >= 0 && s_slots[idx].valid) {
            memcpy(out, &s_slots[idx].resp, sizeof(out));
            len = sizeof(out);
            ok = true;
        }
        taskEXIT_CRITICAL(&s_srv_mux);
        if (!ok) return BLE_ATT_ERR_UNLIKELY;
        int rc = os_mbuf_append(ctxt->om, out, (uint16_t)len);
        return rc == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
    }

    if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
        uint16_t len = (uint16_t)OS_MBUF_PKTLEN(ctxt->om);
        if (len != sizeof(peer_wire_t))
            return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
        uint8_t buf[PEER_WIRE_SIZE];
        uint16_t out_len = 0;
        if (ble_hs_mbuf_to_flat(ctxt->om, buf, sizeof(buf), &out_len) != 0 ||
            out_len != sizeof(peer_wire_t))
            return BLE_ATT_ERR_UNLIKELY;

        peer_wire_t req;
        memcpy(&req, buf, sizeof(req));
        bool valid_hdr = (req.magic[0] == PEER_WIRE_MAGIC0 &&
                          req.magic[1] == PEER_WIRE_MAGIC1 &&
                          req.version == PEER_WIRE_VERSION &&
                          req.type == PEER_TYPE_REQUEST && req.reserved == 0);

        peer_wire_t initial;
        peer_fill_response_wire(&initial,
                                valid_hdr ? PEER_STATUS_PENDING
                                          : PEER_STATUS_BAD,
                                req.nonce);

        taskENTER_CRITICAL(&s_srv_mux);
        int existing = peer_srv_find_slot(conn_handle);
        if (existing >= 0 &&
            s_slots[existing].status == PEER_STATUS_PENDING) {
            taskEXIT_CRITICAL(&s_srv_mux);
            return BLE_ATT_ERR_INSUFFICIENT_RES;
        }
        /* Only one prompt/unanswered request may be owned by the app at a
         * time; a second requester gets an ATT busy indication. */
        if (valid_hdr && peer_srv_any_pending()) {
            taskEXIT_CRITICAL(&s_srv_mux);
            return BLE_ATT_ERR_INSUFFICIENT_RES;
        }
        int slot = existing;
        if (slot < 0) {
            for (int i = 0; i < PEER_SRV_SLOTS; i++) {
                if (!s_slots[i].used) {
                    slot = i;
                    break;
                }
            }
        }
        if (slot < 0) {
            taskEXIT_CRITICAL(&s_srv_mux);
            return BLE_ATT_ERR_INSUFFICIENT_RES;
        }
        s_slots[slot].used = true;
        s_slots[slot].conn_handle = conn_handle;
        s_slots[slot].status = initial.status;
        s_slots[slot].valid = 1;
        s_slots[slot].resp = initial;
        taskEXIT_CRITICAL(&s_srv_mux);

        if (!valid_hdr) return 0;

        peer_ctrl_evt_t evt;
        memset(&evt, 0, sizeof(evt));
        evt.type = PEER_EVT_REQUEST;
        evt.conn_handle = conn_handle;
        evt.len = out_len;
        memcpy(evt.u.raw, buf, out_len);
        if (!peer_queue_ctrl(&evt)) {
            /* Never leave a connection waiting on a request the app never
             * sees; return BUSY synchronously instead. */
            peer_wire_t busy;
            peer_fill_response_wire(&busy, PEER_STATUS_BUSY, req.nonce);
            taskENTER_CRITICAL(&s_srv_mux);
            int idx = peer_srv_find_slot(conn_handle);
            if (idx >= 0 && s_slots[idx].status == PEER_STATUS_PENDING) {
                s_slots[idx].resp = busy;
                s_slots[idx].status = PEER_STATUS_BUSY;
            }
            taskEXIT_CRITICAL(&s_srv_mux);
        }
        return 0;
    }

    return BLE_ATT_ERR_UNLIKELY;
}

static const struct ble_gatt_svc_def s_peer_svcs[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &s_peer_svc_uuid.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &s_peer_chr_uuid.u,
                .access_cb = peer_gatt_access_cb,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_WRITE,
                .val_handle = &s_chr_val_handle,
            }, {
                0,
            },
        },
    }, {
        0,
    },
};

int peer_ble_gatt_add(void)
{
    if (!s_ctrl_q) {
        s_ctrl_q = xQueueCreate(PEER_CTRL_QUEUE_LEN, sizeof(peer_ctrl_evt_t));
        if (!s_ctrl_q) return BLE_HS_ENOMEM;
    }
    if (!s_scan_q) {
        s_scan_q = xQueueCreate(PEER_SCAN_QUEUE_LEN, sizeof(peer_scan_evt_t));
        if (!s_scan_q) return BLE_HS_ENOMEM;
    }
    int rc = ble_gatts_count_cfg(s_peer_svcs);
    if (rc != 0) return rc;
    return ble_gatts_add_svcs(s_peer_svcs);
}

void peer_ble_on_transport_start(void)
{
    peer_ble_reset_state();
    s_ble_synced = false;
    s_transport_ready = true;
}

void peer_ble_on_sync(void)
{
    s_ble_synced = true;
}

void peer_ble_on_reset(void)
{
    s_ble_synced = false;
    peer_ble_reset_state();
    /* The host reset drops any nearby link; tell the app task on its next
     * poll so pending prompts/initiations are failed cleanly. */
    taskENTER_CRITICAL(&s_srv_mux);
    s_req_disc_flag = true;
    s_link_lost_flag = true;
    taskEXIT_CRITICAL(&s_srv_mux);
}

void peer_ble_on_transport_stop(void)
{
    s_transport_ready = false;
    s_ble_synced = false;
    peer_ble_reset_state();
}

void peer_ble_on_gap_event(const struct ble_gap_event *event)
{
    if (!event || event->type != BLE_GAP_EVENT_DISCONNECT) return;
    peer_ble_clear_conn(event->disconnect.conn.conn_handle);
}

/* ---- Central scanner / GATT client ---- */

static int peer_scan_event_cb(struct ble_gap_event *event, void *arg)
{
    uint32_t sid = (uint32_t)(uintptr_t)arg;
    if (!event) return 0;
    if (event->type == BLE_GAP_EVENT_DISC) {
        if (!peer_scan_current(sid)) return 0;
        struct ble_hs_adv_fields fields;
        if (ble_hs_adv_parse_fields(&fields, event->disc.data,
                                    event->disc.length_data) != 0)
            return 0;
        bool ours = false;
        for (int i = 0; i < fields.num_uuids16; i++) {
            if (ble_uuid_u16(&fields.uuids16[i].u) == PEER_ADV_SVC_UUID16) {
                ours = true;
                break;
            }
        }
        bool is_scan_rsp =
            event->disc.event_type == BLE_HCI_ADV_RPT_EVTYPE_SCAN_RSP;
        bool relevant = false;
        if (ours) {
            (void)peer_seen_remember(event->disc.addr.type,
                                     event->disc.addr.val);
            relevant = true;
        } else if (is_scan_rsp) {
            relevant = peer_seen_has(event->disc.addr.type,
                                     event->disc.addr.val);
        }
        if (!relevant) return 0;
        if (!s_scan_q) return 0;
        peer_scan_evt_t evt;
        memset(&evt, 0, sizeof(evt));
        evt.scan_id = sid;
        evt.addr_type = event->disc.addr.type;
        memcpy(evt.addr, event->disc.addr.val, 6);
        evt.rssi = event->disc.rssi;
        evt.name_complete = fields.name_is_complete ? 1 : 0;
        if (fields.name && fields.name_len) {
            size_t n = fields.name_len;
            if (n >= sizeof(evt.name)) n = sizeof(evt.name) - 1;
            memcpy(evt.name, fields.name, n);
            evt.name[n] = '\0';
        }
        (void)xQueueSend(s_scan_q, &evt, 0);
        return 0;
    }
    if (event->type == BLE_GAP_EVENT_DISC_COMPLETE) {
        if (!peer_scan_current(sid)) return 0;
        peer_ctrl_evt_t evt;
        memset(&evt, 0, sizeof(evt));
        evt.type = PEER_EVT_SCAN_DONE;
        evt.ok = 1;
        evt.scan_id = sid;
        (void)peer_queue_ctrl(&evt);
    }
    return 0;
}

static int peer_mtu_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       uint16_t mtu, void *arg);
static int peer_svc_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       const struct ble_gatt_svc *service, void *arg);
static int peer_chr_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       const struct ble_gatt_chr *chr, void *arg);

static int peer_mtu_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       uint16_t mtu, void *arg)
{
    uint32_t attempt = (uint32_t)(uintptr_t)arg;
    (void)mtu;
    if (!peer_attempt_current(attempt, conn_handle)) return 0;
    if (!error || error->status != 0) {
        hal_log("Peer", "BLE peer MTU exchange failed");
        peer_queue_ready(false, attempt, conn_handle);
        return 0;
    }
    uint16_t neg = ble_att_mtu(conn_handle);
    if (neg < PEER_MIN_MTU) {
        char msg[48];
        snprintf(msg, sizeof(msg), "BLE peer MTU too small: %u",
                 (unsigned)neg);
        hal_log("Peer", msg);
        peer_queue_ready(false, attempt, conn_handle);
        return 0;
    }
    s_svc_found = false;
    s_svc_start = 0;
    s_svc_end = 0;
    s_chr_handle = 0;
    int rc = ble_gattc_disc_svc_by_uuid(conn_handle, &s_peer_svc_uuid.u,
                                        peer_svc_cb, arg);
    if (rc != 0) peer_queue_ready(false, attempt, conn_handle);
    return 0;
}

static int peer_svc_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       const struct ble_gatt_svc *service, void *arg)
{
    uint32_t attempt = (uint32_t)(uintptr_t)arg;
    if (!peer_attempt_current(attempt, conn_handle)) return 0;
    if (error && error->status == 0 && service != NULL) {
        s_svc_start = service->start_handle;
        s_svc_end = service->end_handle;
        s_svc_found = true;
        return 0;
    }
    if (error && error->status != 0 && error->status != BLE_HS_EDONE) {
        peer_queue_ready(false, attempt, conn_handle);
        return 0;
    }
    if (!s_svc_found) {
        peer_queue_ready(false, attempt, conn_handle);
        return 0;
    }
    int rc = ble_gattc_disc_all_chrs(conn_handle, s_svc_start, s_svc_end,
                                     peer_chr_cb, arg);
    if (rc != 0) peer_queue_ready(false, attempt, conn_handle);
    return 0;
}

static int peer_chr_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       const struct ble_gatt_chr *chr, void *arg)
{
    uint32_t attempt = (uint32_t)(uintptr_t)arg;
    if (!peer_attempt_current(attempt, conn_handle)) return 0;
    if (error && error->status == 0 && chr != NULL) {
        if (ble_uuid_cmp(&chr->uuid.u, &s_peer_chr_uuid.u) == 0) {
            if ((chr->properties & (BLE_GATT_CHR_PROP_READ |
                                    BLE_GATT_CHR_PROP_WRITE)) !=
                (BLE_GATT_CHR_PROP_READ | BLE_GATT_CHR_PROP_WRITE))
                return 0;
            s_chr_handle = chr->val_handle;
        }
        return 0;
    }
    if (error && error->status != 0 && error->status != BLE_HS_EDONE) {
        peer_queue_ready(false, attempt, conn_handle);
        return 0;
    }
    if (s_chr_handle == 0) {
        peer_queue_ready(false, attempt, conn_handle);
        return 0;
    }
    peer_queue_ready(true, attempt, conn_handle);
    return 0;
}

static int peer_write_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                         struct ble_gatt_attr *attr, void *arg)
{
    uint32_t attempt = (uint32_t)(uintptr_t)arg;
    (void)attr;
    if (!peer_attempt_current(attempt, conn_handle)) return 0;
    bool ok = !error || error->status == 0;
    bool busy = false;
    if (!ok && error) {
        int st = error->status;
        if (st == BLE_HS_ATT_ERR(BLE_ATT_ERR_WRITE_NOT_PERMITTED) ||
            st == BLE_HS_ATT_ERR(BLE_ATT_ERR_INSUFFICIENT_RES))
            busy = true;
    }
    peer_ctrl_evt_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = PEER_EVT_WRITE_DONE;
    evt.ok = ok ? 1 : 0;
    evt.busy = busy ? 1 : 0;
    evt.attempt = attempt;
    evt.conn_handle = conn_handle;
    (void)peer_queue_ctrl(&evt);
    return 0;
}

static int peer_read_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                        struct ble_gatt_attr *attr, void *arg)
{
    uint32_t attempt = (uint32_t)(uintptr_t)arg;
    if (!peer_attempt_current(attempt, conn_handle)) return 0;
    s_read_inflight = false;
    peer_ctrl_evt_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = PEER_EVT_READ_RESULT;
    evt.status = -1;
    evt.attempt = attempt;
    evt.conn_handle = conn_handle;
    if (error && error->status == 0 && attr && attr->om) {
        uint16_t len = (uint16_t)OS_MBUF_PKTLEN(attr->om);
        uint16_t out_len = 0;
        if (len == sizeof(peer_wire_t) &&
            ble_hs_mbuf_to_flat(attr->om, evt.u.raw, sizeof(evt.u.raw),
                                &out_len) == 0 &&
            out_len == sizeof(peer_wire_t)) {
            evt.len = out_len;
            evt.status = 0;
        }
    }
    (void)peer_queue_ctrl(&evt);
    return 0;
}

static int peer_central_gap_event(struct ble_gap_event *event, void *arg)
{
    uint32_t attempt = (uint32_t)(uintptr_t)arg;
    if (!event) return 0;
    /* Central-role links also share the local GATT server (HID/FIDO);
     * keep their connection/security/subscription table entries in sync. */
    ble_services_on_gap_event(event);
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT: {
        /* NimBLE's connect-failure events may zero-init the event or leave
         * conn_handle 0 (a valid live handle); never terminate a link unless
         * ownership was established for this attempt. */
        if (event->connect.status != 0 ||
            event->connect.conn_handle == BLE_HS_CONN_HANDLE_NONE) {
            bool current = false;
            taskENTER_CRITICAL(&s_cen_mux);
            if (attempt == s_attempt_id && s_connect_wanted) {
                s_connect_wanted = false;
                current = true;
            }
            taskEXIT_CRITICAL(&s_cen_mux);
            if (current) {
                int st = event->connect.status;
                if (st == BLE_HS_ETIMEOUT)
                    s_last_error = "Connection timed out";
                else if (st == BLE_HS_ENOMEM)
                    s_last_error = "Bluetooth busy - too many connections";
                else if (st == BLE_HS_EBUSY || st == BLE_HS_EALREADY)
                    s_last_error = "Bluetooth busy - try again";
                (void)peer_queue_ctrl_simple(PEER_EVT_CONNECT, false, false,
                                             attempt);
            }
            /* A failed/cancelled outgoing attempt frees the reserved slot;
             * restart advertising if all connections had stopped it. */
            transport_ble_resume_advertising();
            return 0;
        }
        uint16_t handle = event->connect.conn_handle;
        bool accepted = false;
        taskENTER_CRITICAL(&s_cen_mux);
        if (attempt == s_attempt_id && s_connect_wanted) {
            s_conn_handle = handle;
            accepted = true;
        }
        taskEXIT_CRITICAL(&s_cen_mux);
        if (!accepted) {
            (void)ble_gap_terminate(handle, BLE_ERR_REM_USER_CONN_TERM);
            transport_ble_resume_advertising();
            return 0;
        }
        s_svc_found = false;
        s_svc_start = 0;
        s_svc_end = 0;
        s_chr_handle = 0;
        s_read_inflight = false;
        if (!peer_queue_ctrl_simple(PEER_EVT_CONNECT, true, false, attempt)) {
            taskENTER_CRITICAL(&s_cen_mux);
            if (s_attempt_id == attempt && s_conn_handle == handle) {
                s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
                s_connect_wanted = false;
            }
            taskEXIT_CRITICAL(&s_cen_mux);
            (void)ble_gap_terminate(handle, BLE_ERR_REM_USER_CONN_TERM);
            return 0;
        }
        int rc = ble_gattc_exchange_mtu(handle, peer_mtu_cb,
                                        (void *)(uintptr_t)attempt);
        if (rc != 0) peer_queue_ready(false, attempt, handle);
        /* In a simultaneous-connect match, NimBLE routes a slave-role link
         * through this master callback and resets advertising; resume it so
         * other devices can still discover us. */
        struct ble_gap_conn_desc desc;
        if (ble_gap_conn_find(handle, &desc) == 0 &&
            desc.role == BLE_GAP_ROLE_SLAVE)
            transport_ble_resume_advertising();
        return 0;
    }
    case BLE_GAP_EVENT_REATTEMPT_COUNT: {
        uint16_t handle = event->reattempt_cnt.conn_handle;
        bool matches = false;
        taskENTER_CRITICAL(&s_cen_mux);
        if (attempt == s_attempt_id && s_connect_wanted &&
            handle != BLE_HS_CONN_HANDLE_NONE &&
            s_conn_handle == handle) {
            s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
            s_connect_wanted = false;
            matches = true;
        }
        taskEXIT_CRITICAL(&s_cen_mux);
        if (matches) {
            s_chr_handle = 0;
            s_read_inflight = false;
            (void)peer_queue_ctrl_simple(PEER_EVT_DISCONNECTED, false, false,
                                         attempt);
            transport_ble_resume_advertising();
        }
        return 0;
    }
    case BLE_GAP_EVENT_DISCONNECT: {
        uint16_t handle = event->disconnect.conn.conn_handle;
        bool matches = false;
        uint32_t cur_attempt = attempt;
        peer_ble_clear_conn(handle);
        taskENTER_CRITICAL(&s_cen_mux);
        if (attempt == s_attempt_id && s_connect_wanted &&
            handle != BLE_HS_CONN_HANDLE_NONE &&
            s_conn_handle == handle) {
            s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
            s_connect_wanted = false;
            cur_attempt = s_attempt_id;
            matches = true;
        }
        taskEXIT_CRITICAL(&s_cen_mux);
        if (matches) {
            s_chr_handle = 0;
            s_read_inflight = false;
            (void)peer_queue_ctrl_simple(PEER_EVT_DISCONNECTED, false, false,
                                         cur_attempt);
        }
        /* The outgoing link freed a connection slot even when the attempt was
         * already invalidated by cancel; resume inbound advertising. */
        transport_ble_resume_advertising();
        return 0;
    }
    default:
        return 0;
    }
}

static bool peer_event_uses_attempt(uint8_t type)
{
    return type == PEER_EVT_CONNECT || type == PEER_EVT_READY ||
           type == PEER_EVT_WRITE_DONE || type == PEER_EVT_READ_RESULT ||
           type == PEER_EVT_DISCONNECTED;
}

void peer_platform_poll(void)
{
    if (!s_ctrl_q || !s_scan_q) return;

    if (!s_transport_ready || !s_ble_synced) {
        s_cancel_inflight = false;
        s_deferred_scan = false;
    } else {
        if (s_cancel_inflight && !ble_gap_conn_active())
            s_cancel_inflight = false;
        if (s_deferred_scan && !ble_gap_conn_active()) {
            /* A scan requested immediately after cancelling a connect waits
             * for NimBLE's async cancel completion, then starts here. */
            s_deferred_scan = false;
            if (peer_platform_start_scan()) {
                s_deferred_scan_tries = 0;
            } else if (s_transport_ready && s_ble_synced &&
                       ++s_deferred_scan_tries < 10) {
                s_deferred_scan = true;
            } else {
                s_deferred_scan_tries = 0;
                peer_on_scan_failed(peer_platform_last_error());
            }
        }
    }

    /* A disconnect flag is sticky until observed here, so an answering
     * prompt cannot outlive its requester even if control events queue up. */
    bool disc = false;
    bool lost = false;
    taskENTER_CRITICAL(&s_srv_mux);
    disc = s_req_disc_flag;
    s_req_disc_flag = false;
    lost = s_link_lost_flag;
    s_link_lost_flag = false;
    taskEXIT_CRITICAL(&s_srv_mux);
    if (disc) peer_on_requester_disconnected();
    if (lost) peer_on_link_lost();

    peer_ctrl_evt_t evt;
    for (int drained = 0; drained < 32; drained++) {
        if (xQueueReceive(s_ctrl_q, &evt, 0) != pdTRUE) break;
        if (peer_event_uses_attempt(evt.type) &&
            evt.attempt != peer_current_attempt())
            continue;
        if (evt.type == PEER_EVT_SCAN_DONE &&
            !peer_scan_current(evt.scan_id))
            continue;
        switch (evt.type) {
        case PEER_EVT_SCAN_DONE: {
            /* Reports queued before DISC_COMPLETE belong to this scan; drain
             * them before finalizing the list so they are not dropped by the
             * SCANNING state check. */
            peer_scan_evt_t sev;
            for (int n = 0; n < 16; n++) {
                if (xQueueReceive(s_scan_q, &sev, 0) != pdTRUE) break;
                if (!peer_scan_current(sev.scan_id)) continue;
                peer_on_scan_result(sev.addr, sev.addr_type, sev.name,
                                    sev.rssi, sev.name_complete != 0);
            }
            peer_on_scan_complete();
            break;
        }
        case PEER_EVT_CONNECT:
            peer_on_connected(evt.ok != 0);
            break;
        case PEER_EVT_READY:
            peer_on_service_ready(evt.ok != 0);
            break;
        case PEER_EVT_WRITE_DONE:
            peer_on_write_done(evt.ok != 0, evt.busy != 0);
            break;
        case PEER_EVT_READ_RESULT:
            peer_on_read_result(evt.status, evt.u.raw, evt.len);
            break;
        case PEER_EVT_DISCONNECTED:
            peer_on_disconnected();
            break;
        case PEER_EVT_REQUEST:
            /* Discard a queued request whose exact originating slot/nonce is
             * no longer pending (requester disconnected/another took over). */
            if (peer_srv_slot_pending(evt.conn_handle, evt.u.wire.nonce))
                peer_on_remote_request(evt.u.raw, evt.len);
            break;
        default:
            break;
        }
    }
    peer_scan_evt_t sev;
    for (int drained = 0; drained < 16; drained++) {
        if (xQueueReceive(s_scan_q, &sev, 0) != pdTRUE) break;
        if (!peer_scan_current(sev.scan_id)) continue;
        peer_on_scan_result(sev.addr, sev.addr_type, sev.name, sev.rssi,
                            sev.name_complete != 0);
    }
}

bool peer_platform_available(void)
{
    return s_transport_ready && s_ble_synced;
}

const char *peer_platform_last_error(void)
{
    return s_last_error;
}

bool peer_platform_start_scan(void)
{
    s_last_error = NULL;
    if (!s_transport_ready || !s_ble_synced) {
        s_last_error = "Bluetooth unavailable";
        return false;
    }
    if (ble_gap_conn_active()) {
        if (s_cancel_inflight) {
            /* NimBLE clears the connect state asynchronously after cancel;
             * defer this scan until the completion callback runs. */
            s_deferred_scan = true;
            return true;
        }
        s_last_error = "Bluetooth busy - try again";
        return false;
    }
    s_deferred_scan = false;
    if (ble_gap_disc_active()) (void)ble_gap_disc_cancel();
    peer_seen_reset();
    uint8_t own_addr_type = 0;
    int rc = ble_hs_id_infer_auto(0, &own_addr_type);
    if (rc != 0) {
        s_last_error = "Bluetooth unavailable";
        return false;
    }
    struct ble_gap_disc_params params;
    memset(&params, 0, sizeof(params));
    params.itvl = BLE_GAP_SCAN_ITVL_MS(60);
    params.window = BLE_GAP_SCAN_ITVL_MS(30);
    params.passive = 0;
    params.filter_duplicates = 0;
    params.filter_policy = 0;
    uint32_t sid = peer_scan_bump();
    rc = ble_gap_disc(own_addr_type, 30000, &params, peer_scan_event_cb,
                      (void *)(uintptr_t)sid);
    if (rc != 0) {
        (void)peer_scan_bump();
        s_last_error = rc == BLE_HS_EBUSY ? "Bluetooth busy - try again"
                                          : "Could not start Bluetooth scan";
        return false;
    }
    return true;
}

void peer_platform_stop_scan(void)
{
    s_deferred_scan = false;
    s_deferred_scan_tries = 0;
    (void)peer_scan_bump();
    if (!s_transport_ready) return;
    if (ble_gap_disc_active()) (void)ble_gap_disc_cancel();
}

bool peer_platform_connect(const uint8_t addr[6], uint8_t addr_type)
{
    s_last_error = NULL;
    if (!addr) {
        s_last_error = "Could not connect to device";
        return false;
    }
    if (!s_transport_ready || !s_ble_synced) {
        s_last_error = "Bluetooth unavailable";
        return false;
    }
    peer_platform_disconnect();
    if (ble_gap_conn_active()) {
        /* Cancelling a pending connect completes asynchronously in NimBLE. */
        s_last_error = "Bluetooth busy - try again";
        return false;
    }
    if (ble_gap_disc_active()) (void)ble_gap_disc_cancel();
    (void)peer_scan_bump();
    uint8_t own_addr_type = 0;
    int rc = ble_hs_id_infer_auto(0, &own_addr_type);
    if (rc != 0) {
        s_last_error = "Bluetooth unavailable";
        return false;
    }
    ble_addr_t peer;
    memset(&peer, 0, sizeof(peer));
    peer.type = addr_type;
    memcpy(peer.val, addr, 6);
    s_svc_found = false;
    s_svc_start = 0;
    s_svc_end = 0;
    s_chr_handle = 0;
    s_read_inflight = false;
    uint32_t attempt;
    taskENTER_CRITICAL(&s_cen_mux);
    attempt = ++s_attempt_id;
    s_connect_wanted = true;
    s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    s_peer_addr = peer;
    s_peer_addr_valid = true;
    taskEXIT_CRITICAL(&s_cen_mux);
    rc = ble_gap_connect(own_addr_type, &peer, 12000, NULL,
                         peer_central_gap_event,
                         (void *)(uintptr_t)attempt);
    if (rc != 0) {
        taskENTER_CRITICAL(&s_cen_mux);
        if (s_attempt_id == attempt) s_connect_wanted = false;
        taskEXIT_CRITICAL(&s_cen_mux);
        if (rc == BLE_HS_ENOMEM)
            s_last_error = "Bluetooth busy - too many connections";
        else if (rc == BLE_HS_EBUSY || rc == BLE_HS_EALREADY)
            s_last_error = "Bluetooth busy - try again";
        else
            s_last_error = "Could not connect to device";
        return false;
    }
    return true;
}

void peer_platform_disconnect(void)
{
    uint16_t handle;
    ble_addr_t peer;
    bool have_peer;
    taskENTER_CRITICAL(&s_cen_mux);
    handle = s_conn_handle;
    peer = s_peer_addr;
    have_peer = s_peer_addr_valid;
    s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    s_connect_wanted = false;
    s_attempt_id++;
    taskEXIT_CRITICAL(&s_cen_mux);
    s_chr_handle = 0;
    s_read_inflight = false;
    if (!s_transport_ready) return;
    if (ble_gap_conn_active()) {
        s_cancel_inflight = true;
        (void)ble_gap_conn_cancel();
    }
    if (ble_gap_disc_active()) (void)ble_gap_disc_cancel();
    if (handle != BLE_HS_CONN_HANDLE_NONE) {
        /* Revalidate immediately before terminating: the original link may
         * have dropped and NimBLE may have reused the handle for another
         * connection in this window. */
        struct ble_gap_conn_desc desc;
        bool ours = have_peer &&
            ble_gap_conn_find(handle, &desc) == 0 &&
            (desc.role == BLE_GAP_ROLE_MASTER ||
             desc.role == BLE_GAP_ROLE_SLAVE) &&
            (memcmp(desc.peer_id_addr.val, peer.val, 6) == 0 ||
             memcmp(desc.peer_ota_addr.val, peer.val, 6) == 0);
        if (ours)
            (void)ble_gap_terminate(handle, BLE_ERR_REM_USER_CONN_TERM);
        else
            hal_log("Peer", "BLE central link gone/reused; skip terminate");
    }
}

bool peer_platform_write(const uint8_t *data, size_t len)
{
    if (!data || len != sizeof(peer_wire_t) || !s_transport_ready ||
        !s_ble_synced)
        return false;
    uint16_t handle;
    uint32_t attempt;
    taskENTER_CRITICAL(&s_cen_mux);
    handle = s_conn_handle;
    attempt = s_attempt_id;
    bool wanted = s_connect_wanted;
    taskEXIT_CRITICAL(&s_cen_mux);
    uint16_t chr = s_chr_handle;
    if (!wanted || handle == BLE_HS_CONN_HANDLE_NONE || chr == 0)
        return false;
    int rc = ble_gattc_write_flat(handle, chr, data, (uint16_t)len,
                                  peer_write_cb,
                                  (void *)(uintptr_t)attempt);
    return rc == 0;
}

bool peer_platform_read(void)
{
    if (!s_transport_ready || !s_ble_synced || s_read_inflight) return false;
    uint16_t handle;
    uint32_t attempt;
    taskENTER_CRITICAL(&s_cen_mux);
    handle = s_conn_handle;
    attempt = s_attempt_id;
    bool wanted = s_connect_wanted;
    taskEXIT_CRITICAL(&s_cen_mux);
    uint16_t chr = s_chr_handle;
    if (!wanted || handle == BLE_HS_CONN_HANDLE_NONE || chr == 0)
        return false;
    s_read_inflight = true;
    int rc = ble_gattc_read(handle, chr, peer_read_cb,
                            (void *)(uintptr_t)attempt);
    if (rc != 0) {
        s_read_inflight = false;
        return false;
    }
    return true;
}

bool peer_platform_set_response(const uint8_t *data, size_t len)
{
    if (!data || len != sizeof(peer_wire_t)) return false;
    peer_wire_t wire;
    memcpy(&wire, data, sizeof(wire));
    bool matched = false;
    taskENTER_CRITICAL(&s_srv_mux);
    /* Publish only into the pending slot whose request nonce matches; a
     * stale approval can never overwrite a newer connection's response. */
    for (int i = 0; i < PEER_SRV_SLOTS; i++) {
        if (s_slots[i].used &&
            s_slots[i].status == PEER_STATUS_PENDING &&
            memcmp(s_slots[i].resp.nonce, wire.nonce, 8) == 0) {
            s_slots[i].resp = wire;
            s_slots[i].status = wire.status;
            matched = true;
            break;
        }
    }
    taskEXIT_CRITICAL(&s_srv_mux);
    return matched;
}

bool peer_platform_requester_connected(const uint8_t nonce[8])
{
    if (!nonce) return false;
    bool connected = false;
    taskENTER_CRITICAL(&s_srv_mux);
    for (int i = 0; i < PEER_SRV_SLOTS; i++) {
        if (s_slots[i].used &&
            s_slots[i].status == PEER_STATUS_PENDING &&
            memcmp(s_slots[i].resp.nonce, nonce, 8) == 0) {
            connected = true;
            break;
        }
    }
    taskEXIT_CRITICAL(&s_srv_mux);
    return connected;
}
