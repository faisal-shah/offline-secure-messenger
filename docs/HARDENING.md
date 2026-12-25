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
| NimBLE host task | Subscribes in `host_task()` (`transport_ble_nimble.c`) and runs a 2 s periodic `ble_npl_callout` on NimBLE's default event queue that calls `hal_wdt_feed()` | A blocked/deadlocked BLE host event loop stops feeding and resets via the 5 s Task WDT instead of leaving BLE wedged |
| LVGL/app task | `app_tick_cb()` calls `hal_wdt_subscribe_current()`; `hal_wdt_feed()` runs at each 20/100 ms tick and cooperative feed points | A blocked/hung UI, crypto, storage, SD or OTA callback resets instead of wedging |
| Boot main task | Subscribed in normal `app_main()` before NVS/storage/display/app init; fed at progress boundaries; unsubscribed before the 300 s idle sleep loop | Boot hangs reset; the sleeping runtime main task is not falsely monitored |
| Bootloader RTC WDT | `CONFIG_BOOTLOADER_WDT_ENABLE=y`, 9 s | Protects bootloader/startup before app code runs |
| Panic policy | `CONFIG_ESP_SYSTEM_PANIC_PRINT_REBOOT=y`, reboot delay 0, no GDB stub panic by default | Panic prints a backtrace and immediately reboots |
| Brownout | `CONFIG_ESP_BROWNOUT_DET=y`, level 7, interrupt enabled, flash brownout reset enabled | Brownout resets the chip; reset reason is reported by `hal_diag_esp.c` |
| Battery | Voltage/percent telemetry on GPIO8/ADC1_CH7 with shared Li-ion curve; low-battery state at <=15% | Diagnostics warning note and red status gauge; blocks firmware-update approval (`FW_ERROR:low_battery`), re-checks every 2 s while receiving and aborts before further flash writes if low, and blocks normal factory erase when a battery is reported (missing battery does not block); no charger-status/charge-control input, no graceful shutdown; recovery erase stays available |
| Crash guard / safe mode | `hal_boot_guard_begin()` runs in `app_init()` after NVS init; NVS `osmcrash/count` counts consecutive abnormal resets (panic, Int/Task/RTC WDT, CPU lockup, power glitch), clears on normal reset reasons, and clears after 30 s healthy uptime (`HAL_BOOT_GUARD_STABLE_UPTIME_MS`) | Threshold 3 enters a minimal pre-storage/pre-BLE safe screen (`screens/scr_safe.c`) with Retry (clear count + reboot) and confirmed Erase all data (`hal_storage_erase_all()` + marker/recovery; microSD/eFuse untouched). Diagnostics include `crash_count`, `crash_limit`, `safe_mode`; dev-only `CMD:TEST_HANG[:ms]` blocks the subscribed LVGL task to exercise Task WDT panic/reset/counter on hardware |

`nimble_port_stop()` during factory/recovery erase runs on the subscribed LVGL
task; the vendor call has no timeout, so an indefinite wait resets via the
LVGL task's Task WDT and boot recovery retries (see Section 4).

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
| PIN KDF (`crypto_pbkdf2_sha512_ex`) | Precomputes HMAC-SHA512 inner/outer pad states once per password; ESP32-S3 runs two compression blocks per iteration directly on the SHA accelerator with one hardware lock per 128-iteration batch (~2.3 s for 96,000 iterations), while desktop/QEMU use the same pad reuse through mbedTLS; `hal_cooperate()` after each 128-iteration block before progress callback |
| OSM2 encrypted read/write (`secure_storage.c`) | `hal_cooperate()` per 4 KB chunk; whole-file and streaming writer/reader APIs cover internal LittleFS and microSD mirror writes/reads with bounded 4 KiB chunk buffers |
| LittleFS block backend (`hal_storage_flash.c`) | `hal_cooperate()` in `bd_read`/`bd_prog`/`bd_erase`, covering mount, format, reads/writes and renames |
| Flash erase/verify (`hal_storage_flash.c`) | Partition erase in 64 KB slices with yield between slices; blank/verification scans yield each 256 B block |
| Signed OTA (`hal_ota_esp.c`) | Image-sized inactive-region erase up front via block erases (measured ~3.3 s for 1.6 MB on dev hardware, under the 5 s Task WDT; flash driver yields between erase blocks); yields before/after `esp_ota_begin`, after every `esp_ota_write` write and around `esp_ota_end` validation |
| microSD format (`hal_sd_esp.c`) | `fmt_write()` calls `hal_cooperate()` on every write independently of progress percent, so the post-95% FAT/metadata tail also yields; explicit yield before `f_fdisk` |
| JSON parse/serialize | `hal_cooperate()` in message/contact/pending-key/outbox/locked-inbox loops and outbox/contact saves |
| BLE RX drain (`transport_ble_nimble.c`) | At most 24 queued fragments/stream frames processed per 20 ms transport poll; leftover events drain next tick (well above BLE throughput) |
| HID typing / USB CDC TX (`hal_hid_esp.c`, `usb_composite.c`) | `hal_hid_type_text()` calls `hal_cooperate()` after each key (~16 ms pacing); USB CDC/HID readiness wait loops call `hal_cooperate()` so long field typing or a stalled CDC host cannot trip the 5 s Task WDT |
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
| Pairing approval | Persist host record/token (`hosts_save`) before sending `PAIR_OK2`; if save fails prompt stays retryable and no token is issued. If sending `PAIR_OK2` fails, RAM is rolled back and disk restore is attempted |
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
  The SD mirror's revision line is read from the first authenticated chunk
  before deciding whether to adopt it; adoption parses/authenticates the full
  archive once and repairs internal storage only (no SD rewrite/card wear),
  and a stale SD archive is ignored without decrypting every chunk.
- Device-tier loaders fail closed without overwriting: unreadable/corrupt
  `data_device.json` or `data_hosts.json`, or a missing `data_lock.json` while
  vault files exist, marks `storage_corrupt` and boots locked to the recovery
  screen; save helpers suppress writes to the corrupt device/host file. A
  valid empty hosts array (`[ ]` after unpairing all hosts) is accepted.
  Outbox load/enqueue reject non-envelope characters (visible ASCII without
  quotes or backslash), and corrupt outbox/TOTP/password/contact/FIDO stores
  fail closed. Locked inbox corruption keeps the existing fail-closed queue
  behavior (discarded only after a valid PIN unlock).
- UI edits that persist fail closed: contact add/rename, unread clearing, key
  assignment/exchange state, and single/thread message deletion roll back the
  in-memory change (and reload messages where needed) when the save fails
  instead of claiming success. Diagnostic task JSON appends are size-checked
  and always close the object.
- The lock screen shows a red **Erase and recover** action only when
  `app_recovery_available()` is true (corrupt lock config or vault/storage
  load failure, including device-tier corruption). It hides PIN entry,
  requires explicit confirmation in a modal warning that microSD is untouched,
  then runs `app_recovery_erase()`:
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

- **NimBLE host task / stop timeout:** the host task is subscribed and its
  event loop feeds through a NimBLE callout, so a deadlocked host resets via
  the Task WDT. `nimble_port_stop()` has no vendor timeout: a wedge inside that
  call blocks factory/recovery erase until the subscribed LVGL task's 5 s TWDT
  panic resets the MCU, then boot recovery retries.
- **Blocked main task during boot:** the boot task is subscribed only during
  normal firmware initialization; QEMU and bootloader early phases rely on
  bootloader RTC WDT/idle checks. Long boot scans in QEMU test helpers should
  call `hal_cooperate()` if they grow beyond the 5 s task-WDT budget.
- **Crash-guard limits:** safe mode triggers after 3 consecutive abnormal
  resets that occur before 30 s of healthy runtime; a confirmed image that
  only crashes after >30 s uptime clears the reset streak each time and can
  still restart repeatedly without entering safe mode. Brownout/power-on/
  software resets clear the streak, and a corrupt display/touch init can still
  prevent the minimal safe screen from appearing. Hardware recovery coverage
  exercises Task WDT panic/reset, counter increment/clear, safe-screen render,
  Retry and confirmed safe-mode Erase all data back to fresh Setup; shared
  HAL/QEMU/simulator tests cover injected erase failures during recovery.
- **Aggressive failures remain fail-closed:** RNG self-test failure logs but
  continues; display/touch initialization errors can leave `app_main()`
  returning or abort. No runtime display recovery loop exists.
- **Battery policy is conservative voltage gating:** no charger-status or
  charge-current signal is wired on the ES3C35P, so charging state cannot be
  reported and voltage-only sensing cannot distinguish a full cell, charging
  voltage or a charger rail on USB. A reported battery <=15% shows the warning
  and blocks OTA approval, re-checks every 2 s while receiving (aborting the
  inactive-slot write before further writes when low), and blocks normal
  factory erase (recovery erase remains available so a corrupt unit stays
  recoverable); missing battery does not block. There is no graceful
  low-battery shutdown. The owner observed the device continuing to run
  normally on battery after unplugging USB (no charging indicator); voltage
  telemetry was read only while USB-powered (4.110-4.204 V / 91-100% while
  rising), so battery-only discharge/charge voltage characterization still
  needs a bench measurement while powered from the cell alone.
- **Memory safety:** GCC stack-canary protection
  (`CONFIG_COMPILER_STACK_CHECK_MODE_NORM=y`) and FreeRTOS task stack
  high-water diagnostics are enabled in dev, QEMU and production builds; the
  hardware recovery test asserts internal `heap_min >= 32 KiB` and every task
  high-water mark `>= 256 B`. Firmware ASan/UBSan, allocator-failure injection
  and stack-depth stress tests are not enabled (sanitizers run on the
  simulator only); several 1–2 KB staging buffers remain on task stacks. GCC
  `-fanalyzer` runs in CI via `tools/ci/static_analysis.py` over the 64
  first-party simulator C sources and 25 firmware C sources (`firmware/main`
  plus the `osm_board` component; vendored TweetNaCl excluded), with 0
  findings under GCC 13/15.2 and ESP-IDF Xtensa GCC 14.2. Allocator-failure
  injection and stack-depth stress remain unenabled.
- **Storage capacity/wear:** the 4 MB FH4R2 production layout has ~188 KiB
  raw OTA headroom for the `-Os` signed production image (1,314,816 B /
  `0x141000` in a `0x170000` slot) and 1 MiB LittleFS; current dev image is
  1,601,648 B (`0x187070`), over the optional dev 4 MB slot. Leftover `.tmp`
  files are ignored/replaced and a stale SD `.bak` is removed after a
  successful POSIX rename; LittleFS headroom/reserved-space refusal is not
  automated.
- **Power-cut HIL matrix:** QEMU covers erase failure/recovery and A/B OTA/
  boot confirmation; hub-powered dev-board cuts cover BLE/USB mid-OTA,
  post-final-ACK verify/commit, post-commit cold boot, in-app factory-erase
  interruption/recovery, PBKDF2 vault-creation interruption, pairing prompt,
  TOTP persistence and persisted PIN cooldown. Every save/format point is not
  injected, and forced-rollback plus production-provisioned downgrade tests
  remain open.

## 5. Validation

Validation is layered; commands write isolated logs/screenshots under
`/tmp/osm-dev-$UID/test-runs/latest/`.

- **Simulator/current suites:** protocol v2 + auth test site + USB composite
  work passed locally: tooling 21 (5.0 s), Node 43 (0.3 s), bridge 7 (2.8 s),
  built-in 100 checks + 33 screenshots (4.8 s), touch 52 (146.7 s), storage 12
  (87.1 s), firmware update 14 (27.5 s), fuzz/soak 5 (21.0 s), FIDO2 18
  (22.8 s), E2E 20 (31.3 s), Playwright web UI 17 flows + 7 TOTP/QR flows
  (13.5 s), authsite 3 (3.1 s); ASan/UBSan suite passed in 264.3 s (built-in
  100, touch/Home 30, storage 12, 4 critical E2E, firmware update 14, fuzz 5,
  FIDO2 18). Extended 120-iteration fuzz/soak runs passed on seeds `0x5eed`
  (23.31 s normal, 24.90 s under ASan) and `0xC0FFEE` (23.45 s normal). CI runs
  `tools/ci/static_analysis.py` with GCC `-fanalyzer` over first-party sources
  (0 findings on 64 simulator + 25 firmware sources).
- **ESP32-S3 QEMU:** 123/123 checks across three boots in 64.8 s
  (`RESULT:PASS pass=123 fail=0`) cover real NVS/LittleFS, PSRAM, crypto and a
  PBKDF2-HMAC-SHA512 known-answer vector, PIN
  vault, locked inbox, protocol v2 PAIR2/AUTH pair+reconnect and locked
  denial, raw-flash plaintext scans, full storage/NVS erase, injected erase
  failures and boot recovery, factory erase, and real A/B OTA
  copy/commit/confirmation under the panic-enabled Task WDT and cooperative
  slicing (no false resets). QEMU app binary is 1,023,248 B (`0xf9d10`,
  25,328 B / ~2.4% free in its 1 MB factory slot; QEMU uses software mbedTLS
  crypto and a 12288-B main test stack).
- **Physical dev board (final dev build `0x187070`, 1,601,648 B, stack
  protection enabled, no eFuses burned):**
  - Signed two-way BLE browser OTA (`OSM_HARDWARE_OTA_TEST=1 ...
    firmware_ota_test.py`) passed 1/1 in 410.18 s (6:50; transfers 143.3 s
    and 144.9 s, ~10.8-10.9 KB/s on a BLE 4.0 CSR adapter),
    including browser guards, device denial/cancel, bad
    signature/metadata/image rejection, reset mid-transfer, boot confirmation
    across resets, reconnect and unpair.
  - USB composite (`OSM_HARDWARE_USB_TEST=1 ...
    usb_composite_hardware_test.py`) passed 4/4 in 53.58 s with CDC protocol
    v2 pairing/auth/TOTP/debug mux, FIDO HID against the auth test site
    (resident + U2F-style), HID keyboard evdev capture (`OSMtest123`), and
    signed USB OTA over `0xFE06` (`max_frame=1024`, `window=32768`) in 19.91 s
    stream / 20.82 s stream+verify/install (75.1 KB/s) with reboot into the
    inactive slot.
  - Power-fault (`OSM_HARDWARE_POWER_FAULT_TEST=1
    OSM_HARDWARE_POWER_FAULT_ERASE=1 ... hardware_power_fault_test.py`)
    passed 10/10 in 368.10 s (9 non-destructive tests without the ERASE gate)
    covering one-shot timeout recovery, cold power-cycle recovery from
    composite, power cuts mid-BLE/USB OTA preserving running slot/hosts/storage,
    power cuts after final image ACK (verify/commit) and after `FW_INSTALLED`
    before cold boot (new slot confirmed), persisted PIN cooldown across a
    cold cut, pairing-prompt loss, TOTP persistence, power cut during in-app
    factory erase (boot recovery completes the wipe to Setup) and during
    PBKDF2 vault creation (no partial PIN config), followed by normal Setup
    and unlock.
  - UI erase/fresh-setup (`OSM_HARDWARE_UI_TEST=1
    OSM_HARDWARE_UI_ERASE=1 ... firmware_ui_test.py`) passed 2/2 in 50.15 s
    (PBKDF2 known-answer/96,000-iteration bench 2,295 ms, hardware KDF progress,
    large scrambled digit-only PIN keypad re-shuffle and opaque setup modal,
    keyboard callout, contact gestures, PIN mismatch/busy feedback, lock
    screen); storage (`OSM_HARDWARE_STORAGE_TEST=1 ...
    firmware_storage_test.py`) passed 1/1 in 21.01 s; features
    (`OSM_HARDWARE_FEATURES_TEST=1 ... firmware_features_test.py`) passed 1/1
    in 26.04 s; browser web-app E2E with BLE proxy/TOTP provisioning
    (`OSM_HARDWARE_WEBAPP_TEST=1 ... firmware_webapp_test.py`) passed 1/1 in
    26.02 s; recovery/WDT/safe-mode (`OSM_HARDWARE_RECOVERY_TEST=1 ...
    firmware_recovery_test.py`) passed 1/1 in 70.20 s (destructive erase
    skipped) with `reset=Task WDT, crash_count=1`, safe mode after 3 hangs,
    and Retry preserving lock/storage; the gated destructive
    `OSM_HARDWARE_RECOVERY_ERASE=1` safe-mode erase test passed 1/1 in
    31.15 s (fresh Setup with no PIN/vault).
  - Final diagnostics: `heap_free=83,923`, `heap_min=51,596`
    (`heap_total=338,251`,
    `psram_free=7,836,704` of
    `7,891,304`), `crash_count=0`, main/taskLVGL stack-free
    6,044/6,828 B. Battery telemetry was read on hardware with a
    connected cell while USB was attached (GPIO8 ADC/curve/Diagnostics card;
    4.110-4.204 V / 91-100% while rising to full, Companion top-bar/Device tab
    matching), consistent with charging; the owner observed the device running
    normally on battery after unplugging USB. Voltage telemetry while
    battery-only still needs a bench measurement because the USB host cannot
    cut VBUS.
- **Not executed:** exhaustive power-cut injection at every save/format point;
  forced-rollback hardware fixture and production-key/downgrade refusal on a
  provisioned sample; production eFuse/Secure Boot/flash-encryption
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
