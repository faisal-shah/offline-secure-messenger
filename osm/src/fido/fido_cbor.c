#include "fido_cbor.h"
#include "../text_util.h"

#include <string.h>

/* ---- Encoder ---- */

static void cbor_put(cbor_writer_t *w, uint8_t v)
{
    if (!w->ok) return;
    if (w->len + 1 > w->cap) {
        w->ok = false;
        return;
    }
    w->buf[w->len++] = v;
}

static void cbor_put_bytes(cbor_writer_t *w, const uint8_t *p, size_t n)
{
    if (!w->ok) return;
    if (n > w->cap - w->len) {
        w->ok = false;
        return;
    }
    if (n) memcpy(w->buf + w->len, p, n);
    w->len += n;
}

static void cbor_put_head(cbor_writer_t *w, uint8_t major, uint64_t value)
{
    uint8_t m = (uint8_t)(major << 5);
    if (value < 24) {
        cbor_put(w, (uint8_t)(m | value));
    } else if (value <= 0xFF) {
        cbor_put(w, (uint8_t)(m | 24));
        cbor_put(w, (uint8_t)value);
    } else if (value <= 0xFFFF) {
        cbor_put(w, (uint8_t)(m | 25));
        cbor_put(w, (uint8_t)(value >> 8));
        cbor_put(w, (uint8_t)value);
    } else if (value <= 0xFFFFFFFFULL) {
        cbor_put(w, (uint8_t)(m | 26));
        cbor_put(w, (uint8_t)(value >> 24));
        cbor_put(w, (uint8_t)(value >> 16));
        cbor_put(w, (uint8_t)(value >> 8));
        cbor_put(w, (uint8_t)value);
    } else {
        cbor_put(w, (uint8_t)(m | 27));
        for (int i = 7; i >= 0; i--)
            cbor_put(w, (uint8_t)(value >> (i * 8)));
    }
}

void cbor_writer_init(cbor_writer_t *w, uint8_t *buf, size_t cap)
{
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->ok = (buf != NULL);
}

void cbor_write_uint(cbor_writer_t *w, uint64_t value)
{
    cbor_put_head(w, 0, value);
}

void cbor_write_negint(cbor_writer_t *w, int64_t value)
{
    if (value >= 0) {
        w->ok = false;
        return;
    }
    cbor_put_head(w, 1, (uint64_t)(-1 - value));
}

void cbor_write_int(cbor_writer_t *w, int64_t value)
{
    if (value >= 0) cbor_write_uint(w, (uint64_t)value);
    else cbor_write_negint(w, value);
}

void cbor_write_bytes(cbor_writer_t *w, const uint8_t *data, size_t len)
{
    if (!data && len > 0) {
        w->ok = false;
        return;
    }
    cbor_put_head(w, 2, len);
    cbor_put_bytes(w, data, len);
}

void cbor_write_text(cbor_writer_t *w, const char *text)
{
    if (!text) text = "";
    size_t len = strlen(text);
    cbor_put_head(w, 3, len);
    cbor_put_bytes(w, (const uint8_t *)text, len);
}

void cbor_write_bool(cbor_writer_t *w, bool value)
{
    cbor_put(w, value ? 0xF5 : 0xF4);
}

void cbor_write_null(cbor_writer_t *w)
{
    cbor_put(w, 0xF6);
}

void cbor_write_array(cbor_writer_t *w, size_t count)
{
    cbor_put_head(w, 4, count);
}

void cbor_write_map(cbor_writer_t *w, size_t count)
{
    cbor_put_head(w, 5, count);
}

bool cbor_writer_ok(const cbor_writer_t *w)
{
    return w && w->ok;
}

/* ---- Decoder ---- */

void cbor_reader_init(cbor_reader_t *r, const uint8_t *buf, size_t len)
{
    r->buf = buf;
    r->len = len;
    r->pos = 0;
}

static bool read_byte(cbor_reader_t *r, uint8_t *out)
{
    if (r->pos >= r->len) return false;
    *out = r->buf[r->pos++];
    return true;
}

static bool read_n(cbor_reader_t *r, size_t n, uint64_t *out)
{
    if (n > 8 || n > r->len - r->pos) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++)
        v = (v << 8) | r->buf[r->pos++];
    *out = v;
    return true;
}

static bool read_head(cbor_reader_t *r, uint8_t *major, uint8_t *ai,
                      uint64_t *value)
{
    uint8_t b;
    if (!read_byte(r, &b)) return false;
    *major = b >> 5;
    *ai = b & 0x1F;
    if (*ai < 24) {
        *value = *ai;
        return true;
    }
    bool ok = false;
    if (*ai == 24) ok = read_n(r, 1, value);
    else if (*ai == 25) ok = read_n(r, 2, value);
    else if (*ai == 26) ok = read_n(r, 4, value);
    else if (*ai == 27) ok = read_n(r, 8, value);
    else return false; /* 28-30 reserved, 31 indefinite rejected */
    if (!ok) return false;
    /* CTAP2 uses deterministic CBOR (preferred serialization). Reject
     * non-minimal integer/length encodings: besides being non-canonical,
     * they let the same map key appear twice with different raw bytes and
     * bypass duplicate-key rejection. Major 7 float/simple payloads are
     * not length-like values. */
    if (*major <= 6) {
        if (*ai == 24 && *value < 24u) return false;
        if (*ai == 25 && *value <= 0xFFu) return false;
        if (*ai == 26 && *value <= 0xFFFFu) return false;
        if (*ai == 27 && *value <= 0xFFFFFFFFULL) return false;
    }
    return true;
}

bool cbor_read_item(cbor_reader_t *r, cbor_item_t *item)
{
    memset(item, 0, sizeof(*item));
    item->type = CBOR_TYPE_INVALID;
    uint8_t major, ai;
    uint64_t value = 0;
    if (!r || !read_head(r, &major, &ai, &value)) return false;

    switch (major) {
    case 0:
        item->type = CBOR_TYPE_UINT;
        item->u = value;
        return true;
    case 1:
        item->type = CBOR_TYPE_NEG;
        item->u = value; /* actual = -1 - value */
        return true;
    case 2:
    case 3:
        if (value > (uint64_t)(r->len - r->pos)) return false;
        item->type = (major == 2) ? CBOR_TYPE_BYTES : CBOR_TYPE_TEXT;
        item->data = r->buf + r->pos;
        item->size = (size_t)value;
        r->pos += (size_t)value;
        return true;
    case 4:
        item->type = CBOR_TYPE_ARRAY;
        item->u = value;
        return true;
    case 5:
        item->type = CBOR_TYPE_MAP;
        item->u = value;
        return true;
    case 6:
        /* CBOR tags are not used by CTAP2 requests. */
        return false;
    case 7:
        if (ai == 20 || ai == 21) {
            item->type = CBOR_TYPE_BOOL;
            item->b = (ai == 21);
            return true;
        }
        if (ai == 22 || ai == 23) {
            item->type = CBOR_TYPE_NULL;
            return true;
        }
        if (ai == 25) {
            /* float16 payload already consumed by read_head */
            item->type = CBOR_TYPE_OTHER;
            return true;
        }
        if (ai == 26 || ai == 27) {
            item->type = CBOR_TYPE_OTHER;
            return true;
        }
        if (ai == 24) {
            /* One-byte simple value encoding must be >= 32; 0..23 are encoded
             * inline and 24..31 are reserved. The payload byte was consumed
             * by read_head. */
            if (value < 32) return false;
            item->type = CBOR_TYPE_OTHER;
            return true;
        }
        /* Unassigned simple values 0..19 not meaningful. */
        return false;
    default:
        return false;
    }
}

static bool skip_depth(cbor_reader_t *r, int depth);

static bool skip_item_depth(cbor_reader_t *r, const cbor_item_t *item,
                            int depth)
{
    if (!r || !item || depth > 8) return false;
    if (item->type == CBOR_TYPE_ARRAY) {
        if (item->u > 1024) return false;
        for (uint64_t i = 0; i < item->u; i++)
            if (!skip_depth(r, depth + 1)) return false;
    } else if (item->type == CBOR_TYPE_MAP) {
        if (item->u > 1024) return false;
        for (uint64_t i = 0; i < item->u; i++) {
            if (!skip_depth(r, depth + 1)) return false;
            if (!skip_depth(r, depth + 1)) return false;
        }
    }
    return true;
}

static bool skip_depth(cbor_reader_t *r, int depth)
{
    if (depth > 8) return false;
    cbor_item_t item;
    if (!cbor_read_item(r, &item)) return false;
    return skip_item_depth(r, &item, depth);
}

bool cbor_skip(cbor_reader_t *r)
{
    return skip_depth(r, 0);
}

bool cbor_skip_item(cbor_reader_t *r, const cbor_item_t *item)
{
    return skip_item_depth(r, item, 0);
}

static bool validate_item(cbor_reader_t *r, int depth)
{
    if (!r || depth > 6) return false;
    cbor_item_t item;
    if (!cbor_read_item(r, &item)) return false;
    if (item.type == CBOR_TYPE_TEXT) {
        if (!osm_utf8_valid((const char *)item.data, item.size)) return false;
    } else if (item.type == CBOR_TYPE_ARRAY) {
        if (item.u > 1024) return false;
        for (uint64_t i = 0; i < item.u; i++)
            if (!validate_item(r, depth + 1)) return false;
    } else if (item.type == CBOR_TYPE_MAP) {
        if (item.u > 64) return false;
        struct key_span { uint32_t off; uint32_t len; } keys[64];
        size_t nkeys = 0;
        for (uint64_t i = 0; i < item.u; i++) {
            size_t ks = r->pos;
            if (!validate_item(r, depth + 1)) return false;
            size_t ke = r->pos;
            size_t klen = ke - ks;
            if (ks > UINT32_MAX || klen > UINT32_MAX) return false;
            for (size_t j = 0; j < nkeys; j++) {
                if (keys[j].len == klen &&
                    memcmp(r->buf + keys[j].off, r->buf + ks, klen) == 0)
                    return false;
            }
            keys[nkeys].off = (uint32_t)ks;
            keys[nkeys].len = (uint32_t)klen;
            nkeys++;
            if (!validate_item(r, depth + 1)) return false;
        }
    }
    return true;
}

bool cbor_validate(const uint8_t *buf, size_t len)
{
    if (!buf && len > 0) return false;
    cbor_reader_t r;
    cbor_reader_init(&r, buf, len);
    if (!validate_item(&r, 0)) return false;
    return r.pos == r.len;
}

bool cbor_read_uint(cbor_reader_t *r, uint64_t *out)
{
    cbor_item_t item;
    if (!cbor_read_item(r, &item) || item.type != CBOR_TYPE_UINT) return false;
    *out = item.u;
    return true;
}

bool cbor_read_int(cbor_reader_t *r, int64_t *out)
{
    cbor_item_t item;
    if (!cbor_read_item(r, &item)) return false;
    if (item.type == CBOR_TYPE_UINT) {
        if (item.u > INT64_MAX) return false;
        *out = (int64_t)item.u;
        return true;
    }
    if (item.type == CBOR_TYPE_NEG) {
        if (item.u > (uint64_t)INT64_MAX) return false;
        *out = -1 - (int64_t)item.u;
        return true;
    }
    return false;
}

bool cbor_read_bytes(cbor_reader_t *r, const uint8_t **data, size_t *len)
{
    cbor_item_t item;
    if (!cbor_read_item(r, &item) || item.type != CBOR_TYPE_BYTES) return false;
    if (data) *data = item.data;
    if (len) *len = item.size;
    return true;
}

bool cbor_read_text(cbor_reader_t *r, const uint8_t **data, size_t *len)
{
    cbor_item_t item;
    if (!cbor_read_item(r, &item) || item.type != CBOR_TYPE_TEXT) return false;
    if (data) *data = item.data;
    if (len) *len = item.size;
    return true;
}

bool cbor_read_bool(cbor_reader_t *r, bool *out)
{
    cbor_item_t item;
    if (!cbor_read_item(r, &item) || item.type != CBOR_TYPE_BOOL) return false;
    *out = item.b;
    return true;
}

bool cbor_read_array(cbor_reader_t *r, size_t *count)
{
    cbor_item_t item;
    if (!cbor_read_item(r, &item) || item.type != CBOR_TYPE_ARRAY) return false;
    if (item.u > SIZE_MAX) return false;
    *count = (size_t)item.u;
    return true;
}

bool cbor_read_map(cbor_reader_t *r, size_t *count)
{
    cbor_item_t item;
    if (!cbor_read_item(r, &item) || item.type != CBOR_TYPE_MAP) return false;
    if (item.u > SIZE_MAX) return false;
    *count = (size_t)item.u;
    return true;
}

bool cbor_reader_at_end(const cbor_reader_t *r)
{
    return r && r->pos == r->len;
}
