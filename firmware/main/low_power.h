#ifndef LOW_POWER_H
#define LOW_POWER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Dev-only low-power diagnostics (CONFIG_OSM_DEBUG_UI).
 * - Registers light-sleep callbacks to count automatic light-sleep entries
 *   and actual sleep durations.
 * - Formats ESP-IDF PM lock/mode profiling (CMD:PM:STATS).
 * - Runs a bounded two-phase screen-on/off self-test that stores its result
 *   in NVS and reboots so the USB-Serial/JTAG console recovers after sleep
 *   (CMD:LP:TEST / CMD:LP:RESULT).
 * - With CONFIG_OSM_LP_TEST, arms recovery reboot timers so a bench board
 *   cannot be stranded with a dead USB-Serial/JTAG link after light sleep. */
void low_power_init(void);
void low_power_reset_stats(void);
void low_power_note_activity(void);
bool low_power_format_stats(char *out, size_t out_len);
bool low_power_format_pm_stats(char *out, size_t out_len);
bool low_power_format_pm_raw(char *out, size_t out_len);
bool low_power_start_test(uint32_t off_ms, char *err, size_t err_len);
bool low_power_format_result(char *out, size_t out_len);
void low_power_clear_result(void);
bool low_power_serial_quiet(void);

#endif /* LOW_POWER_H */
