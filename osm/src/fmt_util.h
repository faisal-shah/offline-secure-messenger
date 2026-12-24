#ifndef FMT_UTIL_H
#define FMT_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* 64-bit decimal formatting/parsing for newlib nano printf/scanf, which
 * omits the ll length modifier and floating-point conversions. */

/* Write the decimal representation of v (NUL-terminated) into out. */
void osm_u64_to_dec(uint64_t v, char *out, size_t out_len);
void osm_i64_to_dec(int64_t v, char *out, size_t out_len);

/* Parse a decimal integer at s; on success store value and, when end is not
 * NULL, the first unconsumed character pointer. Allows a leading '-'. */
bool osm_parse_u64(const char *s, uint64_t *out, const char **end);
bool osm_parse_i64(const char *s, int64_t *out, const char **end);

/* Integer-based human size formatting (avoids newlib nano's missing %f):
 * binary (1024) or decimal (1000) base, with fixed decimals. Rounds half up. */
void osm_format_size(uint64_t bytes, uint32_t base, unsigned decimals,
                     const char *unit, char *out, size_t out_len);

#endif /* FMT_UTIL_H */
