#ifndef FIDO_HID_H
#define FIDO_HID_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FIDO_HID_PACKET_SIZE 64

/* CTAPHID transport: 64-byte report framing, channel allocation, request
 * reassembly, response fragmentation and dispatch to the FIDO core.
 * The transport is a singleton owned by the single app/UI task. */
typedef void (*fido_hid_send_report_fn)(void *ctx,
                                        const uint8_t report[FIDO_HID_PACKET_SIZE]);

void fido_hid_init(fido_hid_send_report_fn send_report, void *ctx);
void fido_hid_reset(void);
void fido_hid_on_report(const uint8_t report[FIDO_HID_PACKET_SIZE]);

#endif /* FIDO_HID_H */
