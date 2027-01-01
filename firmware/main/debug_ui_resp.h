/* Bounded debug-console response buffer helpers.
 *
 * Kept free of ESP-IDF/RTOS dependencies so the reply-cap and newline
 * invariants can be host-tested without building firmware. */
#ifndef OSM_DEBUG_UI_RESP_H
#define OSM_DEBUG_UI_RESP_H

#include <stdarg.h>
#include <stddef.h>

/* Large enough for a full-capacity CMD:STATE line (32 contacts with max
 * names/keys, 8 paired hosts with max names, 32 outbox entries). */
#define DEBUG_UI_RESP_BUF_SIZE 8192

/* Append formatted text, reserving room for a trailing newline and NUL.
 * Truncates at DEBUG_UI_RESP_BUF_SIZE - 2 content bytes. */
void debug_ui_resp_vappend(char *buf, size_t cap, size_t *len,
                           const char *fmt, va_list ap);

/* Ensure the response ends with exactly one terminating newline and NUL. */
void debug_ui_resp_finish(char *buf, size_t cap, size_t *len);

#endif
