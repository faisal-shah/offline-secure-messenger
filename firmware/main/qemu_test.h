#pragma once

#include "lvgl.h"

/* Runs on the QEMU firmware test profile, exercising real ESP-IDF + app
 * storage/crypto/lock/transport paths. Phase 1 reboots via esp_restart();
 * phase 2 verifies persisted state and prints OSM_QEMU_TEST:RESULT:... */
void qemu_test_run(lv_display_t *disp, lv_group_t *group);
