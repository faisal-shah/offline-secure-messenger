#ifndef TEXT_UTIL_H
#define TEXT_UTIL_H

#include <stdbool.h>
#include <stddef.h>

/* Strict UTF-8 validation (no overlongs, surrogates or out-of-range code
 * points) for untrusted storage/protocol/UI text. */
bool osm_utf8_valid(const char *s, size_t n);

/* Copy at most out_cap-1 bytes of valid UTF-8 without splitting a code point
 * and NUL-terminate. Returns the copied byte length. */
size_t osm_utf8_copy(char *out, size_t out_cap, const char *src);

#endif /* TEXT_UTIL_H */
