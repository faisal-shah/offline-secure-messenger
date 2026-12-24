#include "text_util.h"
#include <stdint.h>
#include <string.h>

bool osm_utf8_valid(const char *s, size_t n)
{
    if (!s && n > 0) return false;
    const unsigned char *p = (const unsigned char *)s;
    size_t i = 0;
    while (i < n) {
        unsigned char c = p[i];
        if (c < 0x80) { i++; continue; }
        size_t need;
        uint32_t cp;
        if ((c & 0xE0) == 0xC0) { need = 1; cp = c & 0x1F; }
        else if ((c & 0xF0) == 0xE0) { need = 2; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { need = 3; cp = c & 0x07; }
        else return false;
        if (i + need >= n) return false;
        for (size_t k = 1; k <= need; k++) {
            unsigned char cc = p[i + k];
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (uint32_t)(cc & 0x3F);
        }
        if (need == 1 && cp < 0x80) return false;
        if (need == 2 && cp < 0x800) return false;
        if (need == 3 && cp < 0x10000) return false;
        if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        i += need + 1;
    }
    return true;
}

size_t osm_utf8_copy(char *out, size_t out_cap, const char *src)
{
    if (!out || out_cap == 0) return 0;
    out[0] = '\0';
    if (!src) return 0;
    size_t n = 0;
    while (src[n]) {
        unsigned char c = (unsigned char)src[n];
        size_t seq;
        if (c < 0x80) seq = 1;
        else if ((c & 0xE0) == 0xC0) seq = 2;
        else if ((c & 0xF0) == 0xE0) seq = 3;
        else if ((c & 0xF8) == 0xF0) seq = 4;
        else break;
        if (n + seq >= out_cap) break;
        if (!osm_utf8_valid(src + n, seq)) break;
        memcpy(out + n, src + n, seq);
        n += seq;
    }
    out[n] = '\0';
    return n;
}
