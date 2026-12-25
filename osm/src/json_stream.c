#include "json_stream.h"
#include "crypto.h"
#include <stdio.h>
#include <string.h>

void json_stream_init(json_stream_t *s, json_stream_write_fn write, void *ctx)
{
    if (!s) return;
    memset(s, 0, sizeof(*s));
    s->write = write;
    s->ctx = ctx;
    s->ok = true;
}

void json_stream_flush(json_stream_t *s)
{
    if (!s || s->len == 0) return;
    if (s->ok && !s->write(s->ctx, s->buf, s->len)) s->ok = false;
    s->len = 0;
}

void json_stream_finish(json_stream_t *s)
{
    if (!s) return;
    json_stream_flush(s);
    crypto_wipe(s->buf, sizeof(s->buf));
    s->len = 0;
}

void json_stream_putn(json_stream_t *s, const char *data, size_t len)
{
    if (!s || !data) return;
    while (s->ok && len > 0) {
        size_t space = sizeof(s->buf) - s->len;
        size_t take = len < space ? len : space;
        memcpy(s->buf + s->len, data, take);
        s->len += take;
        data += take;
        len -= take;
        if (s->len == sizeof(s->buf)) json_stream_flush(s);
    }
}

void json_stream_puts(json_stream_t *s, const char *str)
{
    if (str) json_stream_putn(s, str, strlen(str));
}

void json_stream_putc(json_stream_t *s, char c)
{
    json_stream_putn(s, &c, 1);
}

void json_stream_u64(json_stream_t *s, uint64_t v)
{
    char b[24];
    int n = snprintf(b, sizeof(b), "%llu", (unsigned long long)v);
    if (n > 0 && (size_t)n < sizeof(b)) json_stream_putn(s, b, (size_t)n);
}

void json_stream_i64(json_stream_t *s, int64_t v)
{
    char b[24];
    int n = snprintf(b, sizeof(b), "%lld", (long long)v);
    if (n > 0 && (size_t)n < sizeof(b)) json_stream_putn(s, b, (size_t)n);
}

void json_stream_string(json_stream_t *s, const char *str)
{
    static const char hex[] = "0123456789abcdef";
    json_stream_putc(s, '"');
    if (str) {
        for (const unsigned char *p = (const unsigned char *)str; *p && s->ok; p++) {
            switch (*p) {
            case '"':  json_stream_putn(s, "\\\"", 2); break;
            case '\\': json_stream_putn(s, "\\\\", 2); break;
            case '\n': json_stream_putn(s, "\\n", 2); break;
            case '\r': json_stream_putn(s, "\\r", 2); break;
            case '\t': json_stream_putn(s, "\\t", 2); break;
            default:
                if (*p < 0x20) {
                    char esc[6] = { '\\', 'u', '0', '0',
                                    hex[(*p >> 4) & 0x0f], hex[*p & 0x0f] };
                    json_stream_putn(s, esc, sizeof(esc));
                } else {
                    json_stream_putc(s, (char)*p);
                }
                break;
            }
        }
    }
    json_stream_putc(s, '"');
}
