#ifndef MOCK_USB_SERIAL_JTAG_LL_H
#define MOCK_USB_SERIAL_JTAG_LL_H
#include <stdbool.h>
#include <stdint.h>
void usb_serial_jtag_ll_phy_enable_external(bool enable);
void usb_serial_jtag_ll_phy_enable_pad(bool enable);
uint32_t usb_serial_jtag_ll_get_intr_ena_status(void);
void usb_serial_jtag_ll_disable_intr_mask(uint32_t mask);
void usb_serial_jtag_ll_ena_intr_mask(uint32_t mask);
void usb_serial_jtag_ll_clr_intsts_mask(uint32_t mask);
#define USB_SERIAL_JTAG_LL_INTR_MASK 0x7ffffu
#endif
