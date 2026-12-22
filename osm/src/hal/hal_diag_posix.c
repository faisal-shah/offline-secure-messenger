/* Desktop diagnostics snapshot for the simulator. */
#include "hal_diag.h"
#include "hal_storage.h"
#include "hal_time.h"
#include <malloc.h>
#include <stdio.h>
#include <stdbool.h>
#include <string.h>

void hal_diag_get(hal_diag_stats_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    snprintf(out->reset_reason, sizeof(out->reset_reason), "Simulator");
    static uint32_t start_ms;
    static bool start_set;
    if (!start_set) {
        start_ms = hal_get_ms();
        start_set = true;
    }
    out->uptime_s = (hal_get_ms() - start_ms) / 1000u;

    struct mallinfo2 mi = mallinfo2();
    out->heap_total = (uint32_t)(mi.arena + mi.hblkhd);
    out->heap_free = (uint32_t)(mi.fordblks + mi.hblkhd);
    out->heap_min_free = out->heap_free;

    uint32_t used = 0, total = 0;
    if (hal_storage_get_usage(&used, &total)) {
        out->storage_used = used;
        out->storage_total = total;
    }

    out->task_count = 1;
    snprintf(out->tasks[0].name, sizeof(out->tasks[0].name), "host");
    out->tasks[0].stack_free = 0;
    out->tasks[0].stack_total = 0;
    out->tasks[0].priority = 0;
}
