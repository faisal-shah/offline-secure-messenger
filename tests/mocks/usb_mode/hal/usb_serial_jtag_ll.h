#ifndef MOCK_USB_SERIAL_JTAG_LL_H
#define MOCK_USB_SERIAL_JTAG_LL_H
#include <stdbool.h>
void usb_serial_jtag_ll_phy_enable_external(bool enable);
void usb_serial_jtag_ll_phy_enable_pad(bool enable);
void usb_serial_jtag_ll_disable_intr_mask(unsigned mask);
void usb_serial_jtag_ll_clr_intsts_mask(unsigned mask);
#define USB_SERIAL_JTAG_LL_INTR_MASK 0u
#endif
