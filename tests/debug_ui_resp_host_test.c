/* Host-side tests for the bounded debug-console response buffer. Compiled
 * and run by tests/ble_session_test.py without ESP-IDF/RTOS dependencies. */
#include "debug_ui_resp.h"

#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static void append(char *buf, size_t cap, size_t *len, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    debug_ui_resp_vappend(buf, cap, len, fmt, ap);
    va_end(ap);
}

int main(void)
{
    char buf[DEBUG_UI_RESP_BUF_SIZE];
    size_t len = 0;

    /* Normal response ends with a newline. */
    buf[0] = '\0';
    append(buf, sizeof(buf), &len, "CMD:PONG:%s", "ok");
    debug_ui_resp_finish(buf, sizeof(buf), &len);
    assert(len == strlen("CMD:PONG:ok\n"));
    assert(strcmp(buf, "CMD:PONG:ok\n") == 0);

    /* Exactly filling the reserved content cap must still leave the trailing
     * newline and NUL terminator; the old implementation dropped the newline
     * when the line reached the cap. */
    const size_t cap = 64;
    len = 0;
    char small[64];
    small[0] = '\0';
    char huge[400];
    memset(huge, 'A', sizeof(huge) - 1);
    huge[sizeof(huge) - 1] = '\0';
    append(small, cap, &len, "%s", huge);
    assert(len == cap - 2);
    debug_ui_resp_finish(small, cap, &len);
    assert(len == cap - 1);
    assert(small[len - 1] == '\n');
    assert(small[len] == '\0');
    assert(small[0] == 'A');

    /* A full-capacity CMD:STATE-style line with 32 long contacts, 8 long
     * hosts and 32 outbox entries fits the production buffer and terminates
     * with a newline. */
    len = 0;
    buf[0] = '\0';
    append(buf, sizeof(buf), &len,
           "CMD:STATE:contacts=32,pending=8,outbox=32,hosts=8,"
           "connected_hosts=5,active_host=0123456789abcdef0123456789abcdef0123,"
           "storage_error=0,storage_full=0,battery_valid=1,battery_pct=100,"
           "battery_mv=4200,sd_mounted=1,sd_total=18253611008,"
           "sd_free=18253611008");
    for (int i = 0; i < 32; i++) {
        char name[64];
        memset(name, 'A' + (i % 26), 63);
        name[63] = '\0';
        append(buf, sizeof(buf), &len, ";contact:%s:2:44", name);
    }
    for (int i = 0; i < 8; i++) {
        char host_id[40];
        memset(host_id, 'a' + i, 39);
        host_id[39] = '\0';
        char host_name[64];
        memset(host_name, 'A' + i, 63);
        host_name[63] = '\0';
        append(buf, sizeof(buf), &len, ";host:%s:%s:1", host_id, host_name);
    }
    for (int i = 0; i < 32; i++) {
        append(buf, sizeof(buf), &len,
               ";outbox:0123456789abcdef0123456789abcdef0123:0:2047:"
               "0123456789abcdef0123456789abcdef");
    }
    debug_ui_resp_finish(buf, sizeof(buf), &len);
    assert(len < sizeof(buf));
    assert(len > 3072); /* would have overflowed/truncated the old buffer */
    assert(buf[len - 1] == '\n');
    assert(buf[len] == '\0');
    assert(strstr(buf, ";outbox:0123456789abcdef") != NULL);

    /* Even an impossible oversized append always leaves a newline. */
    len = 0;
    buf[0] = '\0';
    char giant[10000];
    memset(giant, 'Z', sizeof(giant) - 1);
    giant[sizeof(giant) - 1] = '\0';
    append(buf, sizeof(buf), &len, "%s", giant);
    assert(len == sizeof(buf) - 2);
    debug_ui_resp_finish(buf, sizeof(buf), &len);
    assert(len == sizeof(buf) - 1);
    assert(buf[len - 1] == '\n');
    assert(buf[len] == '\0');

    printf("DEBUG_UI_RESP_TESTS_PASSED\n");
    return 0;
}
