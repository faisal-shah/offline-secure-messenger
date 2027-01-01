#include "json_flat.h"

#include <limits.h>
#include <string.h>

typedef struct {
    const char *p;
    const char *end;
} jp_t;

static void skip_ws(jp_t *j)
{
    while (j->p < j->end) {
        char c = *j->p;
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') break;
        j->p++;
    }
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_hex4(jp_t *j, unsigned *out)
{
    if ((size_t)(j->end - j->p) < 4) return false;
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_digit(j->p[i]);
        if (h < 0) return false;
        v = (v << 4) | (unsigned)h;
    }
    j->p += 4;
    *out = v;
    return true;
}

/* Skip over a JSON string body after the opening quote. Escapes are
 * validated (including UTF-16 surrogate pairing) and left raw in the field;
 * callers that need decoded text use json_flat_decode_string(). */
static bool parse_string(jp_t *j, const char **start, size_t *len)
{
    if (j->p >= j->end || *j->p != '"') return false;
    j->p++;
    const char *s = j->p;
    while (j->p < j->end) {
        unsigned char c = (unsigned char)*j->p;
        if (c == '"') {
            *start = s;
            *len = (size_t)(j->p - s);
            j->p++;
            return true;
        }
        if (c < 0x20) return false;
        if (c != '\\') {
            j->p++;
            continue;
        }
        j->p++;
        if (j->p >= j->end) return false;
        char esc = *j->p++;
        switch (esc) {
        case '"': case '\\': case '/': case 'b': case 'f':
        case 'n': case 'r': case 't':
            break;
        case 'u': {
            unsigned cp = 0;
            if (!parse_hex4(j, &cp)) return false;
            if (cp >= 0xD800u && cp <= 0xDBFFu) {
                if ((size_t)(j->end - j->p) < 2 ||
                    j->p[0] != '\\' || j->p[1] != 'u')
                    return false;
                j->p += 2;
                unsigned low = 0;
                if (!parse_hex4(j, &low) ||
                    low < 0xDC00u || low > 0xDFFFu)
                    return false;
            } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                return false;
            }
            break;
        }
        default:
            return false;
        }
    }
    return false;
}

static bool parse_key(jp_t *j, const char **start, size_t *len)
{
    if (!parse_string(j, start, len) || *len == 0) return false;
    for (size_t i = 0; i < *len; i++) {
        unsigned char c = (unsigned char)(*start)[i];
        if (c < 0x21 || c > 0x7e || c == '"' || c == '\\') return false;
    }
    return true;
}

static bool parse_number(jp_t *j, const char **start, size_t *len)
{
    const char *s = j->p;
    if (j->p < j->end && *j->p == '-') j->p++;
    const char *digits = j->p;
    while (j->p < j->end && *j->p >= '0' && *j->p <= '9') j->p++;
    if (j->p == digits) return false;
    *start = s;
    *len = (size_t)(j->p - s);
    return true;
}

static bool parse_object_body(jp_t *j, json_flat_object_cb cb, void *ctx)
{
    if (j->p >= j->end || *j->p != '{') return false;
    j->p++;
    json_flat_field_t fields[JSON_FLAT_MAX_FIELDS] = { 0 };
    size_t count = 0;
    skip_ws(j);
    if (j->p < j->end && *j->p == '}') {
        j->p++;
        return cb ? cb(ctx, fields, 0) : false;
    }
    for (;;) {
        const char *key = NULL, *value = NULL;
        size_t key_len = 0, value_len = 0;
        json_flat_value_type_t type;
        if (!parse_key(j, &key, &key_len)) return false;
        skip_ws(j);
        if (j->p >= j->end || *j->p != ':') return false;
        j->p++;
        skip_ws(j);
        if (j->p < j->end && *j->p == '"') {
            if (!parse_string(j, &value, &value_len)) return false;
            type = JSON_FLAT_STRING;
        } else {
            if (!parse_number(j, &value, &value_len)) return false;
            type = JSON_FLAT_NUMBER;
        }
        if (count >= JSON_FLAT_MAX_FIELDS) return false;
        fields[count].key = key;
        fields[count].key_len = key_len;
        fields[count].value = value;
        fields[count].value_len = value_len;
        fields[count].type = type;
        count++;
        skip_ws(j);
        if (j->p >= j->end) return false;
        if (*j->p == ',') {
            j->p++;
            skip_ws(j);
            if (j->p >= j->end || *j->p == '}') return false;
            continue;
        }
        if (*j->p == '}') {
            j->p++;
            break;
        }
        return false;
    }
    return cb ? cb(ctx, fields, count) : false;
}

bool json_flat_parse_object(const char *buf, size_t len,
                            json_flat_object_cb cb, void *ctx)
{
    if (!buf || len == 0 || !cb) return false;
    jp_t j = { buf, buf + len };
    skip_ws(&j);
    if (!parse_object_body(&j, cb, ctx)) return false;
    skip_ws(&j);
    return j.p == j.end;
}

bool json_flat_parse_array(const char *buf, size_t len,
                           json_flat_object_cb cb, void *ctx)
{
    if (!buf || len == 0 || !cb) return false;
    jp_t j = { buf, buf + len };
    skip_ws(&j);
    if (j.p >= j.end || *j.p != '[') return false;
    j.p++;
    skip_ws(&j);
    if (j.p < j.end && *j.p == ']') {
        j.p++;
        skip_ws(&j);
        return j.p == j.end;
    }
    uint32_t objects = 0;
    for (;;) {
        if (++objects > 256) return false;
        if (!parse_object_body(&j, cb, ctx)) return false;
        skip_ws(&j);
        if (j.p >= j.end) return false;
        if (*j.p == ',') {
            j.p++;
            skip_ws(&j);
            if (j.p >= j.end || *j.p == ']') return false;
            continue;
        }
        if (*j.p == ']') {
            j.p++;
            skip_ws(&j);
            return j.p == j.end;
        }
        return false;
    }
}

const json_flat_field_t *json_flat_get(const json_flat_field_t *fields,
                                       size_t field_count, const char *key)
{
    if (!fields || !key) return NULL;
    size_t key_len = strlen(key);
    for (size_t i = 0; i < field_count; i++) {
        if (fields[i].key_len == key_len &&
            memcmp(fields[i].key, key, key_len) == 0)
            return &fields[i];
    }
    return NULL;
}

bool json_flat_to_u32(const json_flat_field_t *field, uint32_t *out)
{
    if (!field || !out || field->type != JSON_FLAT_NUMBER ||
        field->value_len == 0 || field->value_len > 10)
        return false;
    uint64_t v = 0;
    for (size_t i = 0; i < field->value_len; i++) {
        char c = field->value[i];
        if (c < '0' || c > '9') return false;
        v = v * 10u + (uint64_t)(c - '0');
        if (v > UINT32_MAX) return false;
    }
    *out = (uint32_t)v;
    return true;
}

bool json_flat_to_i64(const json_flat_field_t *field, int64_t *out)
{
    if (!field || !out || field->type != JSON_FLAT_NUMBER ||
        field->value_len == 0 || field->value_len > 20)
        return false;
    size_t i = 0;
    bool neg = false;
    if (field->value[i] == '-') {
        neg = true;
        i++;
    }
    if (i >= field->value_len) return false;
    uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;
    uint64_t v = 0;
    for (; i < field->value_len; i++) {
        char c = field->value[i];
        if (c < '0' || c > '9') return false;
        uint64_t d = (uint64_t)(c - '0');
        if (v > (limit - d) / 10u) return false;
        v = v * 10u + d;
    }
    if (neg) {
        if (v == (uint64_t)INT64_MAX + 1u) *out = INT64_MIN;
        else *out = -(int64_t)v;
    } else {
        *out = (int64_t)v;
    }
    return true;
}

static bool emit_utf8(char *out, size_t cap, size_t *pos, unsigned cp)
{
    unsigned char buf[4];
    size_t n = 0;
    if (cp <= 0x7Fu) {
        buf[n++] = (unsigned char)cp;
    } else if (cp <= 0x7FFu) {
        buf[n++] = (unsigned char)(0xC0u | (cp >> 6));
        buf[n++] = (unsigned char)(0x80u | (cp & 0x3Fu));
    } else if (cp <= 0xFFFFu) {
        buf[n++] = (unsigned char)(0xE0u | (cp >> 12));
        buf[n++] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
        buf[n++] = (unsigned char)(0x80u | (cp & 0x3Fu));
    } else if (cp <= 0x10FFFFu) {
        buf[n++] = (unsigned char)(0xF0u | (cp >> 18));
        buf[n++] = (unsigned char)(0x80u | ((cp >> 12) & 0x3Fu));
        buf[n++] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
        buf[n++] = (unsigned char)(0x80u | (cp & 0x3Fu));
    } else {
        return false;
    }
    if (*pos + n >= cap) return false;
    memcpy(out + *pos, buf, n);
    *pos += n;
    return true;
}

bool json_flat_decode_string(const json_flat_field_t *field,
                             char *out, size_t cap, size_t *out_len)
{
    if (!field || !out || cap == 0 || field->type != JSON_FLAT_STRING)
        return false;
    jp_t j = { field->value, field->value + field->value_len };
    size_t pos = 0;
    while (j.p < j.end) {
        unsigned char c = (unsigned char)*j.p++;
        if (c != '\\') {
            if (pos + 1 >= cap) return false;
            out[pos++] = (char)c;
            continue;
        }
        if (j.p >= j.end) return false;
        char esc = *j.p++;
        switch (esc) {
        case '"': c = '"'; break;
        case '\\': c = '\\'; break;
        case '/': c = '/'; break;
        case 'b': c = '\b'; break;
        case 'f': c = '\f'; break;
        case 'n': c = '\n'; break;
        case 'r': c = '\r'; break;
        case 't': c = '\t'; break;
        case 'u': {
            unsigned cp = 0;
            if (!parse_hex4(&j, &cp)) return false;
            if (cp >= 0xD800u && cp <= 0xDBFFu) {
                if ((size_t)(j.end - j.p) < 2 ||
                    j.p[0] != '\\' || j.p[1] != 'u')
                    return false;
                j.p += 2;
                unsigned low = 0;
                if (!parse_hex4(&j, &low) ||
                    low < 0xDC00u || low > 0xDFFFu)
                    return false;
                cp = 0x10000u + ((cp - 0xD800u) << 10) + (low - 0xDC00u);
            }
            if (cp == 0) return false; /* cannot store embedded NUL */
            if (!emit_utf8(out, cap, &pos, cp)) return false;
            continue;
        }
        default:
            return false;
        }
        if (pos + 1 >= cap) return false;
        out[pos++] = (char)c;
    }
    out[pos] = '\0';
    if (out_len) *out_len = pos;
    return true;
}
