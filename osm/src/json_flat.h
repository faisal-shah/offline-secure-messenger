#ifndef JSON_FLAT_H
#define JSON_FLAT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Strict parser for the flat JSON documents written by the device stores:
 * a top-level array of objects whose values are unescaped strings or signed
 * integers. Escapes, nested values, duplicate fields and trailing data are
 * rejected by the field callbacks. Values point into the caller's buffer and
 * are not NUL-terminated. */
typedef enum {
    JSON_FLAT_STRING = 0,
    JSON_FLAT_NUMBER,
} json_flat_value_type_t;

typedef struct {
    const char *key;
    size_t key_len;
    const char *value;
    size_t value_len;
    json_flat_value_type_t type;
} json_flat_field_t;

#define JSON_FLAT_MAX_FIELDS 16

typedef bool (*json_flat_object_cb)(void *ctx,
                                    const json_flat_field_t *fields,
                                    size_t field_count);

/* Parse exactly one object from buf[0..len). */
bool json_flat_parse_object(const char *buf, size_t len,
                            json_flat_object_cb cb, void *ctx);

/* Parse exactly one top-level array of objects from buf[0..len). */
bool json_flat_parse_array(const char *buf, size_t len,
                           json_flat_object_cb cb, void *ctx);

/* Find a field by exact key. Returns NULL if absent. */
const json_flat_field_t *json_flat_get(const json_flat_field_t *fields,
                                       size_t field_count, const char *key);

/* Convert a JSON_FLAT_NUMBER field to unsigned/signed integers strictly. */
bool json_flat_to_u32(const json_flat_field_t *field, uint32_t *out);
bool json_flat_to_i64(const json_flat_field_t *field, int64_t *out);

/* Decode a JSON_FLAT_STRING field (including JSON escapes) into a
 * NUL-terminated buffer. Rejects embedded NULs and overflow. */
bool json_flat_decode_string(const json_flat_field_t *field,
                             char *out, size_t cap, size_t *out_len);

#endif /* JSON_FLAT_H */
