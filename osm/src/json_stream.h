#ifndef JSON_STREAM_H
#define JSON_STREAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Buffered JSON fragment emitter for streaming stores. Writes only when the
 * 256-byte buffer fills, stops after the first sink failure, and wipes its
 * buffer in json_stream_finish(). */
typedef bool (*json_stream_write_fn)(void *ctx, const char *data, size_t len);

typedef struct {
    char buf[256];
    size_t len;
    json_stream_write_fn write;
    void *ctx;
    bool ok;
} json_stream_t;

void json_stream_init(json_stream_t *s, json_stream_write_fn write, void *ctx);
void json_stream_flush(json_stream_t *s);
void json_stream_finish(json_stream_t *s);
void json_stream_putn(json_stream_t *s, const char *data, size_t len);
void json_stream_puts(json_stream_t *s, const char *str);
void json_stream_putc(json_stream_t *s, char c);
void json_stream_u64(json_stream_t *s, uint64_t v);
void json_stream_i64(json_stream_t *s, int64_t v);
/* Emit a quoted, RFC 8259 escaped JSON string. */
void json_stream_string(json_stream_t *s, const char *str);

#endif /* JSON_STREAM_H */
