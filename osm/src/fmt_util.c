#include "fmt_util.h"
#include <stdio.h>
#include <string.h>

static size_t u64_digits(uint64_t v, char *rev, size_t cap)
{
    size_t n = 0;
    do {
        if (n < cap) rev[n] = (char)('0' + (unsigned)(v % 10u));
        n++;
        v /= 10u;
    } while (v);
    return n;
}

void osm_u64_to_dec(uint64_t v, char *out, size_t out_len)
{
    if (!out || out_len == 0) return;
    char rev[24];
    size_t n = u64_digits(v, rev, sizeof(rev));
    if (n >= out_len) n = out_len - 1;
    for (size_t i = 0; i < n; i++) out[i] = rev[n - 1 - i];
    out[n] = '\0';
}

void osm_i64_to_dec(int64_t v, char *out, size_t out_len)
{
    if (!out || out_len == 0) return;
    if (v >= 0) {
        osm_u64_to_dec((uint64_t)v, out, out_len);
        return;
    }
    if (out_len < 2) { out[0] = '\0'; return; }
    out[0] = '-';
    uint64_t mag = (uint64_t)(-(v + 1)) + 1u;
    osm_u64_to_dec(mag, out + 1, out_len - 1);
}

bool osm_parse_u64(const char *s, uint64_t *out, const char **end)
{
    if (!s || !out) return false;
    const char *p = s;
    if (*p < '0' || *p > '9') return false;
    uint64_t v = 0;
    while (*p >= '0' && *p <= '9') {
        unsigned d = (unsigned)(*p - '0');
        if (v > (UINT64_MAX - d) / 10u) return false;
        v = v * 10u + d;
        p++;
    }
    *out = v;
    if (end) *end = p;
    return true;
}

bool osm_parse_i64(const char *s, int64_t *out, const char **end)
{
    if (!s || !out) return false;
    const char *p = s;
    bool neg = false;
    if (*p == '-') { neg = true; p++; }
    else if (*p == '+') { p++; }
    uint64_t mag = 0;
    const char *q = NULL;
    if (!osm_parse_u64(p, &mag, &q) || !q || q == p) return false;
    if (neg) {
        if (mag > (uint64_t)INT64_MAX + 1u) return false;
        *out = (mag == (uint64_t)INT64_MAX + 1u) ? INT64_MIN : -(int64_t)mag;
    } else {
        if (mag > (uint64_t)INT64_MAX) return false;
        *out = (int64_t)mag;
    }
    if (end) *end = q;
    return true;
}

void osm_format_size(uint64_t bytes, uint32_t base, unsigned decimals,
                     const char *unit, char *out, size_t out_len)
{
    if (!out || out_len == 0) return;
    if (!base) base = 1024u;
    if (decimals > 3) decimals = 3;
    uint64_t scale = 1;
    for (unsigned i = 0; i < decimals; i++) scale *= 10u;
    if (bytes > (UINT64_MAX - base / 2u) / scale) {
        osm_u64_to_dec(bytes, out, out_len);
        return;
    }
    uint64_t scaled = (bytes * scale + base / 2u) / base;
    uint64_t whole = scaled / scale;
    uint64_t frac = scaled % scale;
    if (whole > UINT32_MAX) {
        osm_u64_to_dec(bytes, out, out_len);
        return;
    }
    if (decimals == 0) {
        snprintf(out, out_len, "%u%s", (unsigned)whole, unit ? unit : "");
    } else {
        snprintf(out, out_len, "%u.%0*u%s", (unsigned)whole,
                 (int)decimals, (unsigned)frac, unit ? unit : "");
    }
}
