#pragma once
#include "transport/transport.h"

void qemu_transport_test_connect(transport_t *t, int slot);
void qemu_transport_test_disconnect(transport_t *t, int slot);
void qemu_transport_test_inject(transport_t *t, int slot, const char *envelope);
void qemu_transport_test_inject_stream(transport_t *t, int slot,
                                        const uint8_t *data, size_t len);
void qemu_transport_test_ack(transport_t *t, int slot, const char *envelope);
bool qemu_transport_test_pop_tx(transport_t *t, int slot, char *out, size_t out_len);
