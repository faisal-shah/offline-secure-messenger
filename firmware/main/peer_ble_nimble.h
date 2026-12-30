#ifndef PEER_BLE_NIMBLE_H
#define PEER_BLE_NIMBLE_H

#include <stdbool.h>

struct ble_gap_event;

/* Register the direct peer-exchange GATT service (call before NimBLE host starts). */
int peer_ble_gatt_add(void);
/* Reset peer transport state when the NimBLE transport starts/stops/syncs/resets. */
void peer_ble_on_transport_start(void);
void peer_ble_on_transport_stop(void);
void peer_ble_on_sync(void);
void peer_ble_on_reset(void);
/* Forward peripheral GAP events (used to clear an active request on disconnect). */
void peer_ble_on_gap_event(const struct ble_gap_event *event);
/* Host / transport glue (implemented in osm/src/transport/transport_ble_nimble.c):
 * restart peripheral advertising after an outgoing central link closes or is
 * cancelled, freeing a connection slot while all slots were busy. */
void transport_ble_resume_advertising(void);

#endif /* PEER_BLE_NIMBLE_H */
