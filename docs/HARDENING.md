# Embedded Reliability and Watchdog Hardening

Current-state design for the ESP32-S3 firmware reliability requirements:

- **Self-recovering against hangs:** interrupt, task and bootloader watchdogs
  reset the MCU when execution stops making progress.
- **No false resets during legitimate work:** crypto, storage, SD, BLE drain and
  OTA work are cooperatively sliced and feed watchdogs only at real progress
  boundaries.
- **Bounded data loss and fail-closed corruption:** inbound data is
  acknowledged only after durable storage; corrupt vault/lock/inbox files are
  never silently overwritten; interrupted format/erase recovers on reboot;
  corrupt lock/storage offers an explicit on-device recovery wipe.

Related documents: [Architecture](ARCHITECTURE.md),
[Decisions](DECISIONS.md), [Production Provisioning](PRODUCTION_PROVISIONING.md),
[User Guide](USER_GUIDE.md), [Firmware README](../firmware/README.md),
[System Design](../osm/DESIGN.md).

## 1. Watchdog and reset configuration

| Mechanism | Configuration / implementation | Behavior |
|---|---|---|
| Interrupt WDT | `CONFIG_ESP_INT_WDT=y`, 800 ms, both cores | Panic/reset on ISR spin or an interrupt-disabled/cache-disabled window longer than 800 ms |
| Task WDT | `CONFIG_ESP_TASK_WDT_EN=y`, `CONFIG_ESP_TASK_WDT_INIT=y`, 5 s timeout, `CONFIG_ESP_TASK_WDT_PANIC=y`, idle CPU0/CPU1 checks enabled | Panic/reset when an idle task or any subscribed task fails to reset within 5 s |
| LVGL/app task | `app_tick_cb()` calls `hal_wdt_subscribe_current()`; `hal_wdt_feed()` runs at each 20/100 ms tick and cooperative feed points | A blocked/hung UI, crypto, storage, SD or OTA callback resets instead of wedging |
| Boot main task | Subscribed in normal `app_main()` before NVS/storage/display/app init; fed at progress boundaries; unsubscribed before the 300 s idle sleep loop | Boot hangs reset; the sleeping runtime main task is not falsely monitored |
| Bootloader RTC WDT | `CONFIG_BOOTLOADER_WDT_ENABLE=y`, 9 s | Protects bootloader/startup before app code runs |
| Panic policy | `CONFIG_ESP_SYSTEM_PANIC_PRINT_REBOOT=y`, reboot delay 0, no GDB stub panic by default | Panic prints a backtrace and immediately reboots |
| Brownout | `CONFIG_ESP_BROWNOUT_DET=y`, level 7, interrupt enabled, flash brownout reset enabled | Brownout resets the chip; reset reason is reported by `hal_diag_esp.c` |
| Battery | Voltage/percent telemetry on GPIO8/ADC1_CH7 with shared Li-ion curve | Informational only; no charger-status/charge-control input and no low-battery shutdown policy |

The NimBLE host task is not independently subscribed. A CPU-starved host task
is caught by the core-0 idle check; a task blocked on a semaphore leaves the UI
alive but BLE unavailable, and `nimble_port_stop()` during factory/recovery
erase runs on the subscribed LVGL task so an indefinite vendor wait resets the
MCU and boot recovery retries (see Section 4).

## 2. Cooperative slicing

`osm/src/hal/hal_coop.h` defines the shared contract:

- `hal_cooperate()` yields for one FreeRTOS tick at most every ~50 ms and
  resets the current task's TWDT slot when the task is subscribed.
- `hal_cooperate_force()` always yields and resets at an explicit phase
  boundary.
- `hal_wdt_subscribe_current()` / `hal_wdt_unsubscribe_current()` /
  `hal_wdt_feed()` wrap the platform Task WDT; desktop builds compile to
  no-ops (`hal_coop_posix.c`).

Firmware implementation is `firmware/main/hal_coop_esp.c`. Feeds occur only
from the task doing the work; there is no timer/ISR/helper-task blind feeder.

| Operation | Cooperative point |
|---|---|
| PIN KDF (`crypto_pbkdf2_sha512_ex`) | `hal_cooperate()` after each 128-iteration HMAC block (~75 ms of pure-C SHA-512 per block on the ESP32-S3) before progress callback |
| OSM2 encrypted read/write (`secure_storage.c`) | `hal_cooperate()` per 4 KB chunk, covering internal LittleFS and microSD mirror writes/reads |
| LittleFS block backend (`hal_storage_flash.c`) | `hal_cooperate()` in `bd_read`/`bd_prog`/`bd_erase`, covering mount, format, reads/writes and renames |
| Flash erase/verify (`hal_storage_flash.c`) | Partition erase in 64 KB slices with yield between slices; blank/verification scans yield each 256 B block |
| Signed OTA (`hal_ota_esp.c`) | Yields after `esp_ota_begin`, after every `esp_ota_write` chunk, and around `esp_ota_end` validation |
| microSD format (`hal_sd_esp.c`) | `fmt_write()` calls `hal_cooperate()` on every write independently of progress percent, so the post-95% FAT/metadata tail also yields; explicit yield before `f_fdisk` |
| JSON parse/serialize | `hal_cooperate()` in message/contact/pending-key/outbox/locked-inbox loops and outbox/contact saves |
| BLE RX drain (`transport_ble_nimble.c`) | At most 24 queued fragments processed per 20 ms transport poll; leftover fragments drain next tick (well above BLE throughput) |
| Status/UI tick (`main.c`) | `app_transport_poll()` runs every 20 ms (100 ms screen off); `hal_wdt_feed()` at the tick boundary |

Desktop simulator builds use the no-op HAL, so slip tests and sanitizer runs
see the same application logic without RTOS delays.

## 3. Durable state and crash consistency

### 3.1 Save/ACK ordering

Persistence helpers return success/failure (`bool`): `messages_save`,
`contacts_save`, `locked_inbox_save`, `app_pending_keys_save`,
`app_outbox_save`, `hosts_save`, `device_save`, `identity_save`. Failed saves
set `storage_error` (and `storage_full` for `LFS_ERR_NOSPC`).

| Inbound / state transition | Ordering |
|---|---|
| Unlocked `OSM:MSG` | Decrypt, add message, increment unread, save messages + contacts; `on_ca_message` returns true (transport ACK) only if both saves succeed. On failure RAM retains the message and returns false so the host keeps and retries it; duplicate-ciphertext retries re-attempt persistence and ACK only after success |
| Pending `OSM:KEY` | Add pending key, save pending keys; return false (no ACK) on failure. Duplicate retry re-saves and refreshes Assign Key before ACKing |
| Locked `OSM:MSG`/`OSM:KEY` | Add to locked inbox, save device-tier inbox; on failure roll back the in-memory addition and return false so the retry adds once. Duplicate ciphertext on unlock is ignored after durable save |
| Pairing approval | Persist host record/token (`hosts_save`) before sending `PAIR_OK`; if save fails prompt stays retryable and no token is issued. If sending `PAIR_OK` fails, RAM is rolled back and disk restore is attempted |
| Host rename / unpair | Rename saves before auth proceeds and reverts on failure. Unpair removes + persists before notifying or clearing sessions; failure restores the exact host array order so session indices remain valid |
| Outbox ACK / manual drop | Removal is persisted; on save failure outbox reloads from disk so a reboot cannot resend an ACKed envelope or leave RAM/disk divergent |
| Send message | Local encrypted history saves durably before the envelope is queued/sent; if either history or outbox save fails, the history entry is rolled back and the draft stays in the composer with an error |
| Contact delete | Dependent message and outbox deletions persist before the contact record is deleted, preventing orphaned rows/ID reuse; message save failure aborts the delete and reloads messages |
| Lock failure/cooldown | Counter/cooldown persists on each failure; boot re-arms cooldown from persisted state. Save failure is logged (residual gap below) |

### 3.2 Fail-closed loading and recovery

- Vault loaders distinguish missing files from unreadable/corrupt/malformed
  data (`contacts_load`, `messages_load`, `app_pending_keys_load`,
  `app_outbox_load`). A corrupt internal message history recovers from a valid
  newer/available microSD mirror and repairs internal storage; with no valid
  mirror it fails closed. Any corrupt vault file marks `storage_corrupt`,
  clears the in-memory vault/key, refuses unlock and does not overwrite files.
- The lock screen shows a red **Erase and recover** action only when
  `app_recovery_available()` is true (corrupt lock config or vault/storage
  load failure). It hides PIN entry, requires explicit confirmation in a modal
  warning that microSD is untouched, then runs `app_recovery_erase()`:
  transport stop, SD unmount, `hal_storage_erase_all()` (storage + NVS),
  RAM/UI/key wipe and reboot to Setup. Ordinary locked devices never expose
  this path; a normal locked device still requires the PIN.
- A corrupt device-tier locked inbox refuses overwrite while locked; after a
  successful PIN unlock the unreadable inbox file is removed, logged and
  recreated empty so an intact vault remains usable.
- `hal_storage_erase_all()` works for both mounted and unmounted/corrupt
  storage, writes the NVS `osmstore/erase_pending` marker before erasing,
  erases in slices, verifies all `0xFF`, and erases NVS last. Boot recovery
  (`hal_storage_boot_recover()`) completes and verifies an interrupted erase
  before LittleFS mounts.
- First-boot LittleFS format writes NVS `osmfmt/format_pending` before
  `lfs_format()`, clears it only after a successful mount, and resumes format
  when mount fails with that marker present. A corrupt non-blank partition
  without the marker still fails closed.
- `nvs_init_or_recover()` erases NVS only for `ESP_ERR_NVS_NO_FREE_PAGES` or
  `ESP_ERR_NVS_NEW_VERSION_FOUND`, retries/restarts on other init failures
  instead of unconditionally erasing the device root/markers, and retries boot
  erase recovery before restarting. No blind NVS erase occurs on arbitrary
  errors.

## 4. Residual reliability gaps

- **NimBLE host task liveness:** the host task is not a TWDT subscriber and
  `nimble_port_stop()` has no vendor timeout. A deadlocked host blocks
  factory/recovery erase until the subscribed LVGL task's 5 s TWDT panic
  resets the MCU; boot recovery then retries. Add host-task liveness/watchdog
  integration when a supported NimBLE hook is available.
- **Blocked main task during boot:** the boot task is subscribed only during
  normal firmware initialization; QEMU and bootloader early phases rely on
  bootloader RTC WDT/idle checks. Long boot scans in QEMU test helpers should
  call `hal_cooperate()` if they grow beyond the 5 s task-WDT budget.
- **No persistent crash counter/safe mode:** a confirmed image that crashes
  after `hal_ota_boot_complete()` restarts in a loop; bootloader rollback only
  protects an unconfirmed OTA. A persistent abnormal-reset counter and
  recovery/safe mode remain a future addition.
- **Aggressive failures remain fail-closed:** RNG self-test failure logs but
  continues; display/touch initialization errors can leave `app_main()`
  returning or abort. No runtime display recovery loop exists.
- **Battery is telemetry-only:** no charger-status signal is wired on the
  ES3C35P; no low-battery warning, OTA/erase gating or graceful shutdown is
  implemented.
- **Memory safety:** FreeRTOS stack canaries and task high-water diagnostics
  are enabled, but compiler stack protection, firmware ASan/UBSan and
  allocator-failure coverage are not enabled. Several 1–2 KB staging buffers
  remain on task stacks; stack-depth tests and static analysis are future work.
- **Storage capacity/wear:** the 4 MB FH4R2 production layout has 61,440 B OTA
  headroom for the signed production image and 1 MiB LittleFS; LittleFS
  headroom/reserved-space refusal and SD `.tmp`/`.bak` orphan cleanup are not
  automated.
- **Power-cut HIL matrix:** QEMU covers erase failure/recovery and A/B OTA/
  boot confirmation; physical power-cut at every finish/commit/format point
  and forced-rollback hardware tests require a controllable power fixture.

## 5. Validation

Validation is layered; commands write isolated logs/screenshots under
`/tmp/osm-dev-$UID/test-runs/latest/`.

- **Simulator suites (final):** tooling 10, Node protocol/transport/firmware
  21, bridge 5, built-in 99 checks + 33 screenshots, touch UI 26/26 (including
  corrupt vault fail-closed/recovery-erase modal; 67.9 s, 78.0 s under ASan),
  firmware update 7, fuzz/soak 4, E2E 59 (343.5 s), ASan/UBSan suite passed
  in 190.9 s (built-in, 26 touch, 4 critical E2E, firmware update, fuzz), and
  Playwright web UI passed (8.4 s).
- **ESP32-S3 QEMU:** 122/122 checks across three boots (`RESULT:PASS pass=122
  fail=0`) cover real NVS/LittleFS, PSRAM, crypto, PIN vault, locked inbox,
  raw-flash plaintext scans, full storage/NVS erase, injected erase failures
  and boot recovery, factory erase, and real A/B OTA copy/commit/confirmation
  under the panic-enabled Task WDT and cooperative slicing (no false resets).
- **Physical dev board (final dev build `0x152710`, 1,386,256 B):** UI/touch/
  lock fresh-setup and PBKDF2 under Task WDT panic (2 passed in 73.68 s),
  storage/persistence (1 passed in 45.78 s), browser web-app E2E (1 passed in
  32.81 s), and full two-way signed BLE OTA over the Companion App (`ota_0`→
  `ota_1`→`ota_0`, boot-confirmation resets, HELLO reconnect, unpair; 1 passed
  in 1422.22 s = 23:42, transfers 616.6 s / 624.3 s on the BLE 4.0 bench
  adapter within the 15 min per-transfer budget); see
  [Firmware README](../firmware/README.md) and [Development](DEVELOPMENT.md)
  for commands and test-state side effects. Battery telemetry was read on
  hardware (GPIO8 ADC/curve/Diagnostics card; 4.124-4.164 V / 92-96% on USB
  power, Companion top-bar/Device tab matching), with a physical cell/charging
  test pending.
- **Not executed:** deliberate hang/WDT-panic injection (reset path relies on
  IDF Task WDT semantics; legitimate-work runs confirm no false resets),
  hardware power-cut at every save/format/erase/OTA point, forced-rollback
  hardware fixture, and production eFuse/Secure Boot/flash-encryption
  provisioning.

## 6. Operating and tuning notes

- Keep `CONFIG_ESP_TASK_WDT_PANIC=y` and idle checks on both cores. Do not
  feed the watchdogs from timers, ISRs or helper tasks; add
  `hal_cooperate()`/`hal_wdt_feed()` only at real progress boundaries in the
  worker task that performs the long operation.
- `hal_cooperate()` uses a ~50 ms slice; one 1 ms tick yield per slice keeps
  overhead low while bounding the maximum no-yield gap far below the 5 s WDT.
- If a new long operation can block for seconds, slice it and call
  `hal_cooperate()` in its loop; if it calls a blocking vendor API, yield
  immediately before/after with `hal_cooperate_force()` and measure its worst
  case in QEMU/hardware.
- Recovery and factory erase deliberately fail closed: never bypass
  `hal_storage_erase_all()` marker/verification ordering or overwrite corrupt
  vault files; use the recovery screen or QEMU failure-injection tests.
