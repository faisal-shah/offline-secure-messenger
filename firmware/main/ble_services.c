#include "ble_services.h"

#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "host/ble_hs.h"
#include "host/ble_gap.h"
#include "host/ble_gatt.h"
#include "os/os_mbuf.h"

#include "fido/fido.h"
#include "fido/fido_ble.h"
#include "hal/hal_coop.h"
#include "hal/hal_log.h"
#include "version.h"

/* ---- UUIDs ---- */

#define BLE_SVC_HID_UUID16       0x1812
#define BLE_SVC_DIS_UUID16       0x180A

static const ble_uuid16_t s_uuid_hid_svc = BLE_UUID16_INIT(BLE_SVC_HID_UUID16);
static const ble_uuid16_t s_uuid_dis_svc = BLE_UUID16_INIT(BLE_SVC_DIS_UUID16);
static const ble_uuid128_t s_uuid_fido_svc = BLE_UUID128_INIT(
    0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
    0x00, 0x10, 0x00, 0x00, 0xfd, 0xff, 0x00, 0x00);
static const ble_uuid128_t s_uuid_fido_cp = BLE_UUID128_INIT(
    0xbb, 0x23, 0xd6, 0x7e, 0xba, 0xc9, 0x2f, 0xb4,
    0xee, 0xec, 0xaa, 0xde, 0xf1, 0xff, 0xd0, 0xf1);
static const ble_uuid128_t s_uuid_fido_status = BLE_UUID128_INIT(
    0xbb, 0x23, 0xd6, 0x7e, 0xba, 0xc9, 0x2f, 0xb4,
    0xee, 0xec, 0xaa, 0xde, 0xf2, 0xff, 0xd0, 0xf1);
static const ble_uuid128_t s_uuid_fido_cp_len = BLE_UUID128_INIT(
    0xbb, 0x23, 0xd6, 0x7e, 0xba, 0xc9, 0x2f, 0xb4,
    0xee, 0xec, 0xaa, 0xde, 0xf3, 0xff, 0xd0, 0xf1);
static const ble_uuid128_t s_uuid_fido_rev = BLE_UUID128_INIT(
    0xbb, 0x23, 0xd6, 0x7e, 0xba, 0xc9, 0x2f, 0xb4,
    0xee, 0xec, 0xaa, 0xde, 0xf4, 0xff, 0xd0, 0xf1);

static const ble_uuid16_t s_uuid_hid_info = BLE_UUID16_INIT(0x2A4A);
static const ble_uuid16_t s_uuid_hid_report_map = BLE_UUID16_INIT(0x2A4B);
static const ble_uuid16_t s_uuid_hid_ctrl_pt = BLE_UUID16_INIT(0x2A4C);
static const ble_uuid16_t s_uuid_hid_report = BLE_UUID16_INIT(0x2A4D);
static const ble_uuid16_t s_uuid_hid_proto_mode = BLE_UUID16_INIT(0x2A4E);
static const ble_uuid16_t s_uuid_hid_boot_in = BLE_UUID16_INIT(0x2A22);
static const ble_uuid16_t s_uuid_hid_boot_out = BLE_UUID16_INIT(0x2A32);
static const ble_uuid16_t s_uuid_report_ref = BLE_UUID16_INIT(0x2908);
static const ble_uuid16_t s_uuid_dis_manufacturer = BLE_UUID16_INIT(0x2A29);
static const ble_uuid16_t s_uuid_dis_model = BLE_UUID16_INIT(0x2A24);
static const ble_uuid16_t s_uuid_dis_fw_rev = BLE_UUID16_INIT(0x2A26);

#define FIDO_CP_MAX_FRAGMENT 20
#define FIDO_RX_QUEUE_LEN 32
#define BLE_SVC_MAX_CONNS 6

/* ---- HID report descriptor (16-bit usage page, no report IDs) ---- */
static const uint8_t s_hid_report_map[] = {
    0x05, 0x01,        /* Usage Page (Generic Desktop) */
    0x09, 0x06,        /* Usage (Keyboard) */
    0xA1, 0x01,        /* Collection (Application) */
    0x05, 0x07,        /* Usage Page (Key Codes) */
    0x19, 0xE0, 0x29, 0xE7, /* Usage Min/Max (modifier keys) */
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02,
    0x95, 0x01, 0x75, 0x08, 0x81, 0x01, /* reserved */
    0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05,
    0x91, 0x02,        /* 5 LED bits */
    0x95, 0x01, 0x75, 0x03, 0x91, 0x01, /* LED padding */
    0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65, 0x05, 0x07,
    0x19, 0x00, 0x29, 0x65, 0x81, 0x00, /* 6-key array */
    0xC0
};
static const uint8_t s_hid_info_data[4] = { 0x11, 0x01, 0x00, 0x02 };
static const uint8_t s_report_ref_in[2] = { 0x00, 0x01 };
static const uint8_t s_report_ref_out[2] = { 0x00, 0x02 };
static const uint8_t s_fido_supported_rev = 0x20; /* FIDO2 rev 1 */
static const uint8_t s_fido_cp_len_value[2] = {
    (uint8_t)FIDO_CP_MAX_FRAGMENT, 0x00
};

/* ---- state ---- */

typedef struct {
    bool used;
    bool link_confirmed;
    uint16_t conn_handle;
    uint32_t generation;
    bool encrypted;
    bool bonded;
    bool boot_in_sub;
    bool report_in_sub;
    bool fido_status_sub;
} svc_conn_t;

static svc_conn_t s_conns[BLE_SVC_MAX_CONNS];
/* Protects s_conns and HID/FIDO link state shared between the NimBLE host
 * task (GAP/GATT callbacks) and the LVGL/app task (poll/HID/FIDO). NimBLE
 * API calls are made outside the critical section. */
static portMUX_TYPE s_svc_mux = portMUX_INITIALIZER_UNLOCKED;
static QueueHandle_t s_fido_q;
static uint32_t s_conn_generation = 1;
/* FIDO BLE requests are bound to one owning connection (handle+generation)
 * from first fragment through prompt/response so another bonded connection
 * cannot inject fragments, cancel the prompt, or receive its responses. */
static uint16_t s_fido_owner_handle = BLE_HS_CONN_HANDLE_NONE;
static uint32_t s_fido_owner_gen;
static bool s_fido_owner_busy;
static uint32_t s_fido_enqueue_pending;
static volatile bool s_fido_link_lost;
static uint8_t s_hid_leds;
static uint8_t s_hid_protocol_mode = 1; /* 1 = report mode */

typedef struct {
    uint16_t conn_handle;
    uint32_t generation;
    uint16_t len;
    uint8_t data[64];
} fido_rx_evt_t;

static uint16_t s_hid_info_handle;
static uint16_t s_hid_map_handle;
static uint16_t s_hid_ctrl_handle;
static uint16_t s_hid_proto_handle;
static uint16_t s_hid_boot_in_handle;
static uint16_t s_hid_boot_out_handle;
static uint16_t s_hid_report_in_handle;
static uint16_t s_hid_report_out_handle;
static uint16_t s_fido_cp_handle;
static uint16_t s_fido_status_handle;
static uint16_t s_fido_cp_len_handle;
static uint16_t s_fido_rev_handle;
static uint16_t s_dis_mfr_handle;
static uint16_t s_dis_model_handle;
static uint16_t s_dis_fw_handle;

static const char s_dis_mfr[] = "OSM";
static const char s_dis_model[] = "OSM Security Key";
static char s_dis_fw[48];

/* ---- helper ---- */

static int conn_index(uint16_t handle)
{
    int found = -1;
    taskENTER_CRITICAL(&s_svc_mux);
    for (int i = 0; i < BLE_SVC_MAX_CONNS; i++) {
        if (s_conns[i].used && s_conns[i].conn_handle == handle) {
            found = i;
            break;
        }
    }
    taskEXIT_CRITICAL(&s_svc_mux);
    return found;
}

static int conn_ensure(uint16_t handle)
{
    int found = -1;
    taskENTER_CRITICAL(&s_svc_mux);
    for (int i = 0; i < BLE_SVC_MAX_CONNS; i++) {
        if (s_conns[i].used && s_conns[i].conn_handle == handle) {
            found = i;
            break;
        }
    }
    if (found < 0) {
        for (int i = 0; i < BLE_SVC_MAX_CONNS; i++) {
            if (!s_conns[i].used) {
                memset(&s_conns[i], 0, sizeof(s_conns[i]));
                s_conns[i].used = true;
                s_conns[i].conn_handle = handle;
                s_conn_generation++;
                if (s_conn_generation == 0) s_conn_generation = 1;
                s_conns[i].generation = s_conn_generation;
                found = i;
                break;
            }
        }
    }
    taskEXIT_CRITICAL(&s_svc_mux);
    return found;
}

static void conn_refresh_security(int i)
{
    uint16_t handle = BLE_HS_CONN_HANDLE_NONE;
    bool used = false;
    taskENTER_CRITICAL(&s_svc_mux);
    if (i >= 0 && i < BLE_SVC_MAX_CONNS && s_conns[i].used) {
        used = true;
        handle = s_conns[i].conn_handle;
    }
    taskEXIT_CRITICAL(&s_svc_mux);
    if (!used) return;
    struct ble_gap_conn_desc desc;
    bool enc = false, bonded = false;
    if (ble_gap_conn_find(handle, &desc) == 0) {
        enc = desc.sec_state.encrypted != 0;
        bonded = desc.sec_state.bonded != 0;
    }
    taskENTER_CRITICAL(&s_svc_mux);
    if (s_conns[i].used && s_conns[i].conn_handle == handle) {
        s_conns[i].encrypted = enc;
        s_conns[i].bonded = bonded;
    }
    taskEXIT_CRITICAL(&s_svc_mux);
}

static int hid_active_conn(uint16_t *out_handle, bool *use_boot)
{
    for (int i = 0; i < BLE_SVC_MAX_CONNS; i++) {
        conn_refresh_security(i);
        bool found = false;
        bool boot = false;
        uint16_t handle = BLE_HS_CONN_HANDLE_NONE;
        taskENTER_CRITICAL(&s_svc_mux);
        svc_conn_t *c = &s_conns[i];
        if (c->used && c->encrypted && c->bonded) {
            bool proto_boot = (s_hid_protocol_mode == 0);
            /* Prefer the active protocol-mode input characteristic, but
             * accept a host that subscribed only the other one. */
            if (proto_boot && c->boot_in_sub) {
                found = true; boot = true; handle = c->conn_handle;
            } else if (!proto_boot && c->report_in_sub) {
                found = true; boot = false; handle = c->conn_handle;
            } else if (c->report_in_sub) {
                found = true; boot = false; handle = c->conn_handle;
            } else if (c->boot_in_sub) {
                found = true; boot = true; handle = c->conn_handle;
            }
        }
        taskEXIT_CRITICAL(&s_svc_mux);
        if (found) {
            *out_handle = handle;
            *use_boot = boot;
            return 0;
        }
    }
    return -1;
}

/* ---- HID access ---- */

static int hid_access_cb(uint16_t conn_handle, uint16_t attr_handle,
                         struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)attr_handle;
    (void)arg;
    if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        int rc = 0;
        if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_hid_info.u) == 0) {
            rc = os_mbuf_append(ctxt->om, s_hid_info_data,
                                sizeof(s_hid_info_data));
        } else if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_hid_report_map.u) == 0) {
            rc = os_mbuf_append(ctxt->om, s_hid_report_map,
                                sizeof(s_hid_report_map));
        } else if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_hid_proto_mode.u) == 0) {
            uint8_t v;
            taskENTER_CRITICAL(&s_svc_mux);
            v = s_hid_protocol_mode;
            taskEXIT_CRITICAL(&s_svc_mux);
            rc = os_mbuf_append(ctxt->om, &v, 1);
        } else if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_hid_boot_in.u) == 0) {
            uint8_t report[8] = {0};
            rc = os_mbuf_append(ctxt->om, report, sizeof(report));
        } else if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_hid_boot_out.u) == 0) {
            uint8_t v;
            taskENTER_CRITICAL(&s_svc_mux);
            v = s_hid_leds;
            taskEXIT_CRITICAL(&s_svc_mux);
            rc = os_mbuf_append(ctxt->om, &v, 1);
        } else if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_hid_report.u) == 0) {
            if (ctxt->chr->val_handle == &s_hid_report_out_handle) {
                uint8_t v;
                taskENTER_CRITICAL(&s_svc_mux);
                v = s_hid_leds;
                taskEXIT_CRITICAL(&s_svc_mux);
                rc = os_mbuf_append(ctxt->om, &v, 1);
            } else {
                uint8_t report[8] = {0};
                rc = os_mbuf_append(ctxt->om, report, sizeof(report));
            }
        } else {
            return BLE_ATT_ERR_UNLIKELY;
        }
        return rc == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
    }
    if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
        if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_hid_proto_mode.u) == 0) {
            uint8_t v = 0;
            if (ble_hs_mbuf_to_flat(ctxt->om, &v, 1, NULL) != 0 || v > 1)
                return BLE_ATT_ERR_UNLIKELY;
            taskENTER_CRITICAL(&s_svc_mux);
            s_hid_protocol_mode = v;
            taskEXIT_CRITICAL(&s_svc_mux);
            return 0;
        }
        if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_hid_ctrl_pt.u) == 0) {
            uint8_t v = 0;
            if (ble_hs_mbuf_to_flat(ctxt->om, &v, 1, NULL) != 0)
                return BLE_ATT_ERR_UNLIKELY;
            (void)conn_handle;
            return 0;
        }
        if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_hid_boot_out.u) == 0 ||
            (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_hid_report.u) == 0 &&
             ctxt->chr->val_handle == &s_hid_report_out_handle)) {
            uint8_t v = 0;
            if (ble_hs_mbuf_to_flat(ctxt->om, &v, 1, NULL) != 0)
                return BLE_ATT_ERR_UNLIKELY;
            taskENTER_CRITICAL(&s_svc_mux);
            s_hid_leds = v;
            taskEXIT_CRITICAL(&s_svc_mux);
            return 0;
        }
        return BLE_ATT_ERR_UNLIKELY;
    }
    return BLE_ATT_ERR_UNLIKELY;
}

static int report_ref_access_cb(uint16_t conn_handle, uint16_t attr_handle,
                                struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn_handle;
    (void)attr_handle;
    const uint8_t *ref = (const uint8_t *)arg;
    if (ctxt->op != BLE_GATT_ACCESS_OP_READ_DSC || !ref)
        return BLE_ATT_ERR_UNLIKELY;
    int rc = os_mbuf_append(ctxt->om, ref, 2);
    return rc == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
}

/* ---- FIDO access ---- */

static int fido_access_cb(uint16_t conn_handle, uint16_t attr_handle,
                          struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)attr_handle;
    (void)arg;
    if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_fido_cp_len.u) == 0) {
            int rc = os_mbuf_append(ctxt->om, s_fido_cp_len_value, 2);
            return rc == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
        }
        if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_fido_rev.u) == 0) {
            int rc = os_mbuf_append(ctxt->om, &s_fido_supported_rev, 1);
            return rc == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
        }
        return BLE_ATT_ERR_UNLIKELY;
    }
    if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
        if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_fido_cp.u) == 0) {
            uint16_t len = OS_MBUF_PKTLEN(ctxt->om);
            if (len == 0 || len > FIDO_CP_MAX_FRAGMENT || !s_fido_q)
                return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
            fido_rx_evt_t evt;
            memset(&evt, 0, sizeof(evt));
            evt.conn_handle = conn_handle;
            evt.len = len;
            if (ble_hs_mbuf_to_flat(ctxt->om, evt.data, sizeof(evt.data),
                                    NULL) != 0)
                return BLE_ATT_ERR_UNLIKELY;
            int ci = conn_ensure(conn_handle);
            if (ci < 0) return BLE_ATT_ERR_INSUFFICIENT_RES;
            conn_refresh_security(ci);
            uint32_t gen = 0;
            bool secure = false;
            bool other_busy = false;
            bool claimed = false;
            taskENTER_CRITICAL(&s_svc_mux);
            svc_conn_t *c = &s_conns[ci];
            if (c->used && c->conn_handle == conn_handle &&
                c->encrypted && c->bonded) {
                gen = c->generation;
                if (s_fido_owner_busy) {
                    if (s_fido_owner_handle != conn_handle ||
                        s_fido_owner_gen != gen)
                        other_busy = true;
                    else
                        secure = true;
                } else {
                    s_fido_owner_handle = conn_handle;
                    s_fido_owner_gen = gen;
                    s_fido_owner_busy = true;
                    claimed = true;
                    secure = true;
                }
                if (secure) s_fido_enqueue_pending++;
            }
            taskEXIT_CRITICAL(&s_svc_mux);
            if (other_busy) return BLE_ATT_ERR_INSUFFICIENT_RES;
            if (!secure) return BLE_ATT_ERR_INSUFFICIENT_AUTHEN;
            evt.generation = gen;
            bool sent = xQueueSend(s_fido_q, &evt, 0) == pdTRUE;
            taskENTER_CRITICAL(&s_svc_mux);
            if (s_fido_enqueue_pending > 0) s_fido_enqueue_pending--;
            if (!sent && claimed && s_fido_owner_handle == conn_handle &&
                s_fido_owner_gen == gen) {
                s_fido_owner_handle = BLE_HS_CONN_HANDLE_NONE;
                s_fido_owner_gen = 0;
                s_fido_owner_busy = false;
            }
            taskEXIT_CRITICAL(&s_svc_mux);
            return sent ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
        }
        if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_fido_rev.u) == 0) {
            uint16_t len = OS_MBUF_PKTLEN(ctxt->om);
            if (len == 0 || len > 8) return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
            uint8_t val[8] = {0};
            if (ble_hs_mbuf_to_flat(ctxt->om, val, sizeof(val), NULL) != 0)
                return BLE_ATT_ERR_UNLIKELY;
            bool one = false;
            for (uint16_t i = 0; i < len; i++) {
                if (val[i] == 0) continue;
                if ((val[i] & (val[i] - 1)) != 0) return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
                if (val[i] & ~s_fido_supported_rev)
                    return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
                if (one) return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
                one = true;
            }
            if (!one) return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
            return 0;
        }
        return BLE_ATT_ERR_UNLIKELY;
    }
    return BLE_ATT_ERR_UNLIKELY;
}

/* ---- DIS access ---- */

static int dis_access_cb(uint16_t conn_handle, uint16_t attr_handle,
                         struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn_handle;
    (void)attr_handle;
    (void)arg;
    if (ctxt->op != BLE_GATT_ACCESS_OP_READ_CHR) return BLE_ATT_ERR_UNLIKELY;
    const char *s = NULL;
    if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_dis_manufacturer.u) == 0)
        s = s_dis_mfr;
    else if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_dis_model.u) == 0)
        s = s_dis_model;
    else if (ble_uuid_cmp(ctxt->chr->uuid, &s_uuid_dis_fw_rev.u) == 0)
        s = s_dis_fw;
    if (!s) return BLE_ATT_ERR_UNLIKELY;
    int rc = os_mbuf_append(ctxt->om, s, (uint16_t)strlen(s));
    return rc == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
}

/* ---- GATT definitions ---- */

static const struct ble_gatt_dsc_def s_dsc_report_in[] = {
    {
        .uuid = &s_uuid_report_ref.u,
        .access_cb = report_ref_access_cb,
        .att_flags = BLE_ATT_F_READ,
        .arg = (void *)s_report_ref_in,
    }, { 0 },
};
static const struct ble_gatt_dsc_def s_dsc_report_out[] = {
    {
        .uuid = &s_uuid_report_ref.u,
        .access_cb = report_ref_access_cb,
        .att_flags = BLE_ATT_F_READ,
        .arg = (void *)s_report_ref_out,
    }, { 0 },
};

static const struct ble_gatt_svc_def s_services[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &s_uuid_hid_svc.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &s_uuid_hid_info.u,
                .access_cb = hid_access_cb,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC,
                .val_handle = &s_hid_info_handle,
            }, {
                .uuid = &s_uuid_hid_report_map.u,
                .access_cb = hid_access_cb,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC,
                .val_handle = &s_hid_map_handle,
            }, {
                .uuid = &s_uuid_hid_ctrl_pt.u,
                .access_cb = hid_access_cb,
                .flags = BLE_GATT_CHR_F_WRITE_NO_RSP |
                         BLE_GATT_CHR_F_WRITE_ENC,
                .val_handle = &s_hid_ctrl_handle,
            }, {
                .uuid = &s_uuid_hid_proto_mode.u,
                .access_cb = hid_access_cb,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC |
                         BLE_GATT_CHR_F_WRITE_NO_RSP |
                         BLE_GATT_CHR_F_WRITE_ENC,
                .val_handle = &s_hid_proto_handle,
            }, {
                .uuid = &s_uuid_hid_boot_in.u,
                .access_cb = hid_access_cb,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC |
                         BLE_GATT_CHR_F_NOTIFY |
                         BLE_GATT_CHR_F_NOTIFY_INDICATE_ENC,
                .val_handle = &s_hid_boot_in_handle,
            }, {
                .uuid = &s_uuid_hid_boot_out.u,
                .access_cb = hid_access_cb,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC |
                         BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC |
                         BLE_GATT_CHR_F_WRITE_NO_RSP,
                .val_handle = &s_hid_boot_out_handle,
            }, {
                .uuid = &s_uuid_hid_report.u,
                .access_cb = hid_access_cb,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC |
                         BLE_GATT_CHR_F_NOTIFY |
                         BLE_GATT_CHR_F_NOTIFY_INDICATE_ENC,
                .val_handle = &s_hid_report_in_handle,
                .descriptors = (struct ble_gatt_dsc_def *)s_dsc_report_in,
            }, {
                .uuid = &s_uuid_hid_report.u,
                .access_cb = hid_access_cb,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC |
                         BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC |
                         BLE_GATT_CHR_F_WRITE_NO_RSP,
                .val_handle = &s_hid_report_out_handle,
                .descriptors = (struct ble_gatt_dsc_def *)s_dsc_report_out,
            }, {
                0,
            },
        },
    },
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &s_uuid_fido_svc.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &s_uuid_fido_cp.u,
                .access_cb = fido_access_cb,
                .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC |
                         BLE_GATT_CHR_F_WRITE_NO_RSP,
                .val_handle = &s_fido_cp_handle,
            }, {
                .uuid = &s_uuid_fido_status.u,
                .access_cb = fido_access_cb,
                .flags = BLE_GATT_CHR_F_NOTIFY |
                         BLE_GATT_CHR_F_NOTIFY_INDICATE_ENC,
                .val_handle = &s_fido_status_handle,
            }, {
                .uuid = &s_uuid_fido_cp_len.u,
                .access_cb = fido_access_cb,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC,
                .val_handle = &s_fido_cp_len_handle,
            }, {
                .uuid = &s_uuid_fido_rev.u,
                .access_cb = fido_access_cb,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC |
                         BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC,
                .val_handle = &s_fido_rev_handle,
            }, {
                0,
            },
        },
    },
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &s_uuid_dis_svc.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &s_uuid_dis_manufacturer.u,
                .access_cb = dis_access_cb,
                .flags = BLE_GATT_CHR_F_READ,
                .val_handle = &s_dis_mfr_handle,
            }, {
                .uuid = &s_uuid_dis_model.u,
                .access_cb = dis_access_cb,
                .flags = BLE_GATT_CHR_F_READ,
                .val_handle = &s_dis_model_handle,
            }, {
                .uuid = &s_uuid_dis_fw_rev.u,
                .access_cb = dis_access_cb,
                .flags = BLE_GATT_CHR_F_READ,
                .val_handle = &s_dis_fw_handle,
            }, {
                0,
            },
        },
    }, {
        0,
    },
};

/* ---- public API ---- */

int ble_services_gatt_add(void)
{
    if (!s_fido_q) s_fido_q = xQueueCreate(FIDO_RX_QUEUE_LEN, sizeof(fido_rx_evt_t));
    if (!s_fido_q) return BLE_HS_ENOMEM;
    snprintf(s_dis_fw, sizeof(s_dis_fw), "%s-%s", osm_get_version(),
             osm_get_build_id());
    int rc = ble_gatts_count_cfg(s_services);
    if (rc != 0) return rc;
    rc = ble_gatts_add_svcs(s_services);
    if (rc == 0) fido_ble_set_max_frag(FIDO_CP_MAX_FRAGMENT);
    return rc;
}

static void reset_state(bool mark_link_lost)
{
    taskENTER_CRITICAL(&s_svc_mux);
    memset(s_conns, 0, sizeof(s_conns));
    s_conn_generation = 1;
    s_hid_leds = 0;
    s_hid_protocol_mode = 1;
    s_fido_owner_handle = BLE_HS_CONN_HANDLE_NONE;
    s_fido_owner_gen = 0;
    s_fido_owner_busy = false;
    s_fido_enqueue_pending = 0;
    s_fido_link_lost = mark_link_lost;
    taskEXIT_CRITICAL(&s_svc_mux);
    if (s_fido_q) xQueueReset(s_fido_q);
}

void ble_services_reset(void)
{
    reset_state(false);
}

void ble_services_on_reset(void)
{
    reset_state(true);
}

static void conn_remove(uint16_t handle)
{
    taskENTER_CRITICAL(&s_svc_mux);
    for (int i = 0; i < BLE_SVC_MAX_CONNS; i++) {
        if (s_conns[i].used && s_conns[i].conn_handle == handle) {
            uint32_t gen = s_conns[i].generation;
            memset(&s_conns[i], 0, sizeof(s_conns[i]));
            if (s_fido_owner_handle == handle &&
                s_fido_owner_gen == gen) {
                s_fido_owner_handle = BLE_HS_CONN_HANDLE_NONE;
                s_fido_owner_gen = 0;
                s_fido_owner_busy = false;
                s_fido_link_lost = true;
            }
        }
    }
    taskEXIT_CRITICAL(&s_svc_mux);
}

void ble_services_on_gap_event(const struct ble_gap_event *event)
{
    if (!event) return;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT: {
        uint16_t handle = event->connect.conn_handle;
        if (event->connect.status != 0) {
            /* Early cached-handle GATT events can allocate a slot before the
             * CONNECT event; if the link failed (and no live connection owns
             * that handle), drop the stale slot and FIDO owner state. */
            if (handle != BLE_HS_CONN_HANDLE_NONE) {
                struct ble_gap_conn_desc desc;
                if (ble_gap_conn_find(handle, &desc) != 0)
                    conn_remove(handle);
            }
            break;
        }
        int i = conn_ensure(handle);
        if (i >= 0) {
            taskENTER_CRITICAL(&s_svc_mux);
            svc_conn_t *c = &s_conns[i];
            if (c->used && c->conn_handle == handle) {
                if (c->link_confirmed) {
                    /* Handle reused without a recorded disconnect: start a
                     * fresh session epoch so queued FIDO fragments from the
                     * old link cannot validate, and drop the stale FIDO
                     * owner/pending state. */
                    uint32_t old_gen = c->generation;
                    s_conn_generation++;
                    if (s_conn_generation == 0) s_conn_generation = 1;
                    if (s_conn_generation == old_gen) {
                        s_conn_generation++;
                        if (s_conn_generation == 0) s_conn_generation = 1;
                    }
                    c->generation = s_conn_generation;
                    if (s_fido_owner_handle == handle &&
                        s_fido_owner_gen == old_gen) {
                        s_fido_owner_handle = BLE_HS_CONN_HANDLE_NONE;
                        s_fido_owner_gen = 0;
                        s_fido_owner_busy = false;
                        s_fido_link_lost = true;
                    }
                    c->boot_in_sub = false;
                    c->report_in_sub = false;
                    c->fido_status_sub = false;
                    c->encrypted = false;
                    c->bonded = false;
                }
                c->link_confirmed = true;
            }
            taskEXIT_CRITICAL(&s_svc_mux);
            conn_refresh_security(i);
        }
        break;
    }
    case BLE_GAP_EVENT_DISCONNECT: {
        uint16_t handle = event->disconnect.conn.conn_handle;
        conn_remove(handle);
        break;
    }
    case BLE_GAP_EVENT_ENC_CHANGE: {
        uint16_t handle = event->enc_change.conn_handle;
        int i = conn_ensure(handle);
        if (i >= 0) conn_refresh_security(i);
        break;
    }
    case BLE_GAP_EVENT_SUBSCRIBE: {
        uint16_t handle = event->subscribe.conn_handle;
        uint16_t attr = event->subscribe.attr_handle;
        bool cur = event->subscribe.cur_notify != 0;
        /* Only a subscribe may allocate a slot. An unsubscribe delivered
         * after DISCONNECT must not resurrect a stale used entry (which
         * would pin the app tick or leak connection slots). */
        int i = cur ? conn_ensure(handle) : conn_index(handle);
        if (i < 0) break;
        conn_refresh_security(i);
        taskENTER_CRITICAL(&s_svc_mux);
        svc_conn_t *c = &s_conns[i];
        if (c->used && c->conn_handle == handle) {
            if (attr == s_hid_boot_in_handle) c->boot_in_sub = cur;
            else if (attr == s_hid_report_in_handle) c->report_in_sub = cur;
            else if (attr == s_fido_status_handle) c->fido_status_sub = cur;
        }
        taskEXIT_CRITICAL(&s_svc_mux);
        break;
    }
    default:
        break;
    }
}

void ble_services_poll(void)
{
    bool link_lost = false;
    taskENTER_CRITICAL(&s_svc_mux);
    if (s_fido_link_lost) {
        s_fido_link_lost = false;
        link_lost = true;
    }
    taskEXIT_CRITICAL(&s_svc_mux);
    if (link_lost) fido_ble_reset();
    if (!s_fido_q) return;
    fido_rx_evt_t evt;
    for (int drained = 0; drained < 16; drained++) {
        if (xQueueReceive(s_fido_q, &evt, 0) != pdTRUE) break;
        int i = conn_index(evt.conn_handle);
        if (i < 0) continue;
        conn_refresh_security(i);
        bool secure = false;
        taskENTER_CRITICAL(&s_svc_mux);
        svc_conn_t *c = &s_conns[i];
        secure = c->used && c->conn_handle == evt.conn_handle &&
                 c->generation == evt.generation &&
                 c->encrypted && c->bonded &&
                 s_fido_owner_busy &&
                 s_fido_owner_handle == evt.conn_handle &&
                 s_fido_owner_gen == evt.generation;
        taskEXIT_CRITICAL(&s_svc_mux);
        if (!secure) continue;
        fido_ble_on_fragment(evt.data, evt.len);
        hal_cooperate();
    }
    bool idle = !fido_ble_rx_active() && !fido_has_active_session();
    if (idle)
        idle = s_fido_q && uxQueueMessagesWaiting(s_fido_q) == 0;
    if (!idle) return;
    taskENTER_CRITICAL(&s_svc_mux);
    if (s_fido_owner_busy && s_fido_enqueue_pending == 0 &&
        s_fido_q && uxQueueMessagesWaiting(s_fido_q) == 0) {
        s_fido_owner_handle = BLE_HS_CONN_HANDLE_NONE;
        s_fido_owner_gen = 0;
        s_fido_owner_busy = false;
    }
    taskEXIT_CRITICAL(&s_svc_mux);
}

bool ble_hid_ready(void)
{
    uint16_t handle = 0;
    bool boot = false;
    return hid_active_conn(&handle, &boot) == 0;
}

bool ble_hid_send_report(const uint8_t report[8])
{
    if (!report) return false;
    uint16_t handle = 0;
    bool use_boot = false;
    if (hid_active_conn(&handle, &use_boot) != 0) return false;
    uint16_t attr = use_boot ? s_hid_boot_in_handle : s_hid_report_in_handle;
    struct os_mbuf *om = ble_hs_mbuf_from_flat(report, 8);
    if (!om) return false;
    int rc = ble_gatts_notify_custom(handle, attr, om);
    return rc == 0;
}

bool ble_hid_caps_lock(void)
{
    uint8_t leds;
    taskENTER_CRITICAL(&s_svc_mux);
    leds = s_hid_leds;
    taskEXIT_CRITICAL(&s_svc_mux);
    return (leds & 0x02u) != 0;
}

bool ble_fido_send_frag(const uint8_t *frag, size_t len)
{
    if (!frag || len == 0 || len > FIDO_CP_MAX_FRAGMENT) return false;
    uint16_t handle = BLE_HS_CONN_HANDLE_NONE;
    taskENTER_CRITICAL(&s_svc_mux);
    if (s_fido_owner_busy && s_fido_owner_handle != BLE_HS_CONN_HANDLE_NONE) {
        for (int k = 0; k < BLE_SVC_MAX_CONNS; k++) {
            svc_conn_t *c = &s_conns[k];
            if (c->used && c->conn_handle == s_fido_owner_handle &&
                c->generation == s_fido_owner_gen &&
                c->encrypted && c->bonded && c->fido_status_sub) {
                handle = c->conn_handle;
                break;
            }
        }
    }
    taskEXIT_CRITICAL(&s_svc_mux);
    if (handle == BLE_HS_CONN_HANDLE_NONE) return false;
    struct os_mbuf *om = ble_hs_mbuf_from_flat(frag, (uint16_t)len);
    if (!om) return false;
    int rc = ble_gatts_notify_custom(handle, s_fido_status_handle, om);
    return rc == 0;
}

bool ble_fido_available(void)
{
    bool ok = false;
    taskENTER_CRITICAL(&s_svc_mux);
    for (int i = 0; i < BLE_SVC_MAX_CONNS; i++) {
        svc_conn_t *c = &s_conns[i];
        bool owner = s_fido_owner_busy &&
                     s_fido_owner_handle == c->conn_handle &&
                     s_fido_owner_gen == c->generation;
        if (c->used && c->encrypted && c->bonded &&
            (c->fido_status_sub || owner)) {
            ok = true;
            break;
        }
    }
    taskEXIT_CRITICAL(&s_svc_mux);
    return ok;
}

bool ble_services_connected(void)
{
    bool any = false;
    taskENTER_CRITICAL(&s_svc_mux);
    for (int i = 0; i < BLE_SVC_MAX_CONNS; i++) {
        if (s_conns[i].used) {
            any = true;
            break;
        }
    }
    taskEXIT_CRITICAL(&s_svc_mux);
    return any;
}

bool ble_services_fast_tick_needed(void)
{
    bool active = false;
    taskENTER_CRITICAL(&s_svc_mux);
    active = s_fido_owner_busy || s_fido_enqueue_pending > 0;
    taskEXIT_CRITICAL(&s_svc_mux);
    if (!active && s_fido_q && uxQueueMessagesWaiting(s_fido_q) > 0)
        active = true;
    if (!active && (fido_ble_rx_active() || fido_has_active_session()))
        active = true;
    return active;
}

bool ble_services_secure_peer_count(uint32_t *out_count)
{
    uint32_t n = 0;
    for (int i = 0; i < BLE_SVC_MAX_CONNS; i++) {
        conn_refresh_security(i);
        taskENTER_CRITICAL(&s_svc_mux);
        if (s_conns[i].used && s_conns[i].encrypted && s_conns[i].bonded)
            n++;
        taskEXIT_CRITICAL(&s_svc_mux);
    }
    if (out_count) *out_count = n;
    return n > 0;
}
