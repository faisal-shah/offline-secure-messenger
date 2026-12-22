#ifndef HAL_DIAG_H
#define HAL_DIAG_H

#include <stdint.h>

#define HAL_DIAG_MAX_TASKS 16

typedef struct {
    char     name[16];
    uint32_t stack_free;   /* minimum free stack high-water mark (bytes) */
    uint32_t stack_total;  /* total stack bytes if known, else 0 */
    uint8_t  priority;
} hal_diag_task_t;

typedef struct {
    char     reset_reason[32];
    uint32_t uptime_s;
    uint32_t heap_free;
    uint32_t heap_min_free;
    uint32_t heap_total;
    uint32_t psram_free;
    uint32_t psram_total;
    uint32_t storage_used;
    uint32_t storage_total;
    uint32_t app_used;
    uint32_t app_total;
    uint32_t task_count;
    hal_diag_task_t tasks[HAL_DIAG_MAX_TASKS];
} hal_diag_stats_t;

/* Snapshot system diagnostics (heap, flash, tasks, reset reason). */
void hal_diag_get(hal_diag_stats_t *out);

#endif /* HAL_DIAG_H */
