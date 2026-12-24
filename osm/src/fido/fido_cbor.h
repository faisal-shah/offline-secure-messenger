#ifndef FIDO_CBOR_H
#define FIDO_CBOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Minimal definite-length CBOR encoder/decoder for CTAP2.
 * Indefinite lengths, tags and non-boolean simple values are rejected by the
 * decoder (CTAP2 requires definite-length canonical CBOR). */

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    bool ok;
} cbor_writer_t;

void cbor_writer_init(cbor_writer_t *w, uint8_t *buf, size_t cap);
void cbor_write_uint(cbor_writer_t *w, uint64_t value);
void cbor_write_negint(cbor_writer_t *w, int64_t value); /* value < 0 */
void cbor_write_int(cbor_writer_t *w, int64_t value);
void cbor_write_bytes(cbor_writer_t *w, const uint8_t *data, size_t len);
void cbor_write_text(cbor_writer_t *w, const char *text);
void cbor_write_bool(cbor_writer_t *w, bool value);
void cbor_write_null(cbor_writer_t *w);
void cbor_write_array(cbor_writer_t *w, size_t count);
void cbor_write_map(cbor_writer_t *w, size_t count);
bool cbor_writer_ok(const cbor_writer_t *w);

typedef enum {
    CBOR_TYPE_NONE = 0,
    CBOR_TYPE_UINT,
    CBOR_TYPE_NEG,
    CBOR_TYPE_BYTES,
    CBOR_TYPE_TEXT,
    CBOR_TYPE_ARRAY,
    CBOR_TYPE_MAP,
    CBOR_TYPE_BOOL,
    CBOR_TYPE_NULL,
    CBOR_TYPE_OTHER,
    CBOR_TYPE_INVALID,
} cbor_type_t;

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t pos;
} cbor_reader_t;

typedef struct {
    cbor_type_t type;
    uint64_t u;           /* uint value, negative magnitude, or item count */
    bool b;
    const uint8_t *data;  /* bytes/text payload */
    size_t size;
} cbor_item_t;

void cbor_reader_init(cbor_reader_t *r, const uint8_t *buf, size_t len);
bool cbor_read_item(cbor_reader_t *r, cbor_item_t *item);
bool cbor_skip(cbor_reader_t *r);
/* Consume the nested contents of an item whose head was already read with
 * cbor_read_item(). Scalar items need no additional bytes. */
bool cbor_skip_item(cbor_reader_t *r, const cbor_item_t *item);
/* Recursively validate one CBOR document: definite lengths, depth/count
 * limits, UTF-8 text, and no duplicate map keys. */
bool cbor_validate(const uint8_t *buf, size_t len);
bool cbor_read_uint(cbor_reader_t *r, uint64_t *out);
bool cbor_read_int(cbor_reader_t *r, int64_t *out);
bool cbor_read_bytes(cbor_reader_t *r, const uint8_t **data, size_t *len);
bool cbor_read_text(cbor_reader_t *r, const uint8_t **data, size_t *len);
bool cbor_read_bool(cbor_reader_t *r, bool *out);
bool cbor_read_array(cbor_reader_t *r, size_t *count);
bool cbor_read_map(cbor_reader_t *r, size_t *count);
bool cbor_reader_at_end(const cbor_reader_t *r);

#endif /* FIDO_CBOR_H */
