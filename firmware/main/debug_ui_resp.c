#include "debug_ui_resp.h"

#include <stdio.h>

void debug_ui_resp_vappend(char *buf, size_t cap, size_t *len,
                           const char *fmt, va_list ap)
{
    if (!buf || !len || !fmt || cap < 2) return;
    const size_t max_content = cap - 2; /* one byte for '\n', one for NUL */
    if (*len > max_content) *len = max_content;
    if (*len >= max_content) return;
    int n = vsnprintf(buf + *len, max_content - *len + 1, fmt, ap);
    if (n > 0) {
        size_t avail = max_content - *len;
        *len += ((size_t)n < avail) ? (size_t)n : avail;
        buf[*len] = '\0';
    }
}

void debug_ui_resp_finish(char *buf, size_t cap, size_t *len)
{
    if (!buf || !len || cap < 2) return;
    const size_t max_content = cap - 2;
    if (*len > max_content) {
        *len = max_content;
        buf[*len] = '\0';
    }
    if (*len == 0 || buf[*len - 1] != '\n') {
        buf[(*len)++] = '\n';
        buf[*len] = '\0';
    }
}
