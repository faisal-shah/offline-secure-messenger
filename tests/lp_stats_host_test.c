/* Host-side concurrency stress test for low-power sleep statistics. */
#include "lp_stats.h"

#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

#define WRITERS 4
#define ITERS 50000

static volatile int g_stop;
static volatile int g_reset_thread;

static void *writer_main(void *arg)
{
    int tid = (int)(intptr_t)arg;
    uint64_t expected = 0;
    uint64_t actual = 0;
    int zeros = 0;
    for (int i = 0; i < ITERS; i++) {
        int64_t sleep_us = 1000 + (int64_t)((i + tid) % 50);
        int64_t slept_us = ((i + tid) % 17 == 0) ? 0 : sleep_us;
        lp_stats_enter(sleep_us);
        expected += (uint64_t)sleep_us;
        if (slept_us == 0) {
            zeros++;
        } else {
            actual += (uint64_t)slept_us;
        }
        lp_stats_exit(slept_us);
    }
    (void)expected;
    (void)actual;
    (void)zeros;
    return NULL;
}

static void *resetter_main(void *arg)
{
    (void)arg;
    while (!g_stop) {
        lp_stats_reset();
    }
    return NULL;
}

int main(void)
{
    lp_stats_reset();
    lp_counters_t c = lp_stats_snapshot();
    assert(c.entries == 0 && c.exits == 0 && c.expected_us == 0 &&
           c.actual_us == 0 && c.min_us == 0 && c.max_us == 0);

    /* Writers add consistent enter/exit pairs while the reader snapshots
     * continuously. Every snapshot must observe whole-pair-consistent data. */
    pthread_t writers[WRITERS];
    g_stop = 0;
    g_reset_thread = 0;
    for (int i = 0; i < WRITERS; i++)
        assert(pthread_create(&writers[i], NULL, writer_main,
                              (void *)(intptr_t)i) == 0);
    int snapshots = 0;
    while (1) {
        lp_counters_t s = lp_stats_snapshot();
        assert(s.entries >= s.exits);
        assert(s.exits >= s.zero_exits);
        assert(s.expected_us >= s.actual_us);
        assert(s.ge1ms <= s.exits - s.zero_exits + 1);
        assert(s.min_us <= s.max_us);
        snapshots++;
        /* Break after a bounded snapshot phase or once the final total is
         * visible; writers are joined immediately after the loop. */
        if (snapshots >= 200000) break;
        /* Detect completion by checking a known final total barrier. */
        if (s.entries >= (uint64_t)WRITERS * ITERS) break;
    }
    for (int i = 0; i < WRITERS; i++)
        assert(pthread_join(writers[i], NULL) == 0);

    c = lp_stats_snapshot();
    assert(c.entries == (uint64_t)WRITERS * ITERS);
    assert(c.exits == c.entries);
    assert(c.expected_us >= c.actual_us);
    assert(c.max_us >= c.min_us && c.max_us >= 1000 && c.max_us <= 1049);
    assert(c.expected_max_us >= 1000 && c.expected_max_us <= 1049);
    assert(c.ge1ms == c.exits - c.zero_exits);
    assert(c.ge5ms == 0 && c.ge10ms == 0);

    /* Deterministic threshold accounting. */
    lp_stats_reset();
    lp_stats_enter(1000);
    lp_stats_exit(1000);
    lp_stats_enter(5000);
    lp_stats_exit(5000);
    lp_stats_enter(10000);
    lp_stats_exit(0);
    lp_stats_enter(12000);
    lp_stats_exit(12000);
    c = lp_stats_snapshot();
    assert(c.entries == 4 && c.exits == 4 && c.zero_exits == 1);
    assert(c.expected_us == 28000 && c.actual_us == 18000);
    assert(c.expected_max_us == 12000);
    assert(c.min_us == 1000 && c.max_us == 12000);
    assert(c.ge1ms == 3 && c.ge5ms == 2 && c.ge10ms == 1);

    /* Concurrent reset/snapshot/writer stress must not deadlock or corrupt. */
    lp_stats_reset();
    pthread_t resetter;
    assert(pthread_create(&resetter, NULL, resetter_main, NULL) == 0);
    for (int i = 0; i < WRITERS; i++)
        assert(pthread_create(&writers[i], NULL, writer_main,
                              (void *)(intptr_t)i) == 0);
    for (int i = 0; i < 2000; i++) {
        lp_counters_t s = lp_stats_snapshot();
        assert(s.zero_exits <= s.exits);
    }
    g_stop = 1;
    assert(pthread_join(resetter, NULL) == 0);
    for (int i = 0; i < WRITERS; i++)
        assert(pthread_join(writers[i], NULL) == 0);
    lp_stats_reset();
    c = lp_stats_snapshot();
    assert(c.entries == 0 && c.exits == 0 && c.actual_us == 0);

    printf("LP_STATS_TESTS_PASSED\n");
    return 0;
}
