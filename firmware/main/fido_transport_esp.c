/* Bind shared FIDO transport sinks to firmware backends. QEMU builds have no
 * NimBLE transport or USB-OTG device stack, so the hooks are inert there. */
#include "fido_transport_esp.h"
#include "sdkconfig.h"

#if !CONFIG_OSM_QEMU_TEST
#include "ble_services.h"
#endif

bool fw_fido_ble_send_frag(const uint8_t *frag, size_t len)
{
#if !CONFIG_OSM_QEMU_TEST
    return ble_fido_send_frag(frag, len);
#else
    (void)frag;
    (void)len;
    return false;
#endif
}

bool fw_fido_hid_send_report(const uint8_t report[64])
{
    (void)report;
    return false;
}

void fw_transport_poll(void)
{
}
