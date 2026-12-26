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
| Pairing approval | Persist host record/token (`hosts_save`) before sending `PAIR_OK2`; if save fails the host change is rolled back in RAM, prompt stays retryable and no token is issued. If sending `PAIR_OK2` fails, RAM is rolled back and the compensating `hosts_save()` persists the restored list; if that compensating write also fails, `hosts_load()` reloads the disk state and sets `storage_error` while leaving the prompt retryable. `CMD:PAIR_APPROVE` returns `pair_failed` on failure |
| Host rename / unpair | Rename via HELLO saves before auth proceeds and reverts on failure (`HELLO_ERR:storage`). Unpair removes + persists before notifying or clearing sessions; failure restores the exact host array order so session indices remain valid. Removing the active host persists a fallback active host; a save failure logs, marks `storage_error`, and updates the in-memory fallback so new outbox entries do not target the removed host |
| Outbox ACK / manual drop | Removal is persisted; on save failure outbox reloads from disk so a reboot cannot resend an ACKed envelope or leave RAM/disk divergent |
| Send message | Local encrypted history saves durably before the envelope is queued/sent; if either history or outbox save fails, the history entry is rolled back and the draft stays in the composer with an error |
| Contact delete | `app_delete_contact()` returns bool. Dependent message and outbox deletions persist before the contact record is deleted, preventing orphaned rows/ID reuse; a message save failure aborts before other changes and reloads messages; an outbox save failure reloads the persisted queue and aborts; a contacts save failure restores the row at its original array index so RAM matches disk. `CMD:DELETE` returns `delete_failed` and the Contacts UI shows a `Delete failed` modal on false |
| Outbox routing | `app_outbox_flush()` assigns the active host to legacy/unrouted queued entries and persists `data_outbox.json` before transmitting any envelope; on save failure it reloads the persisted queue and sends nothing. Pairing, reconnect, active-host selection and periodic poll flushes share this ordering |
| Setup vault | `app_setup_device_pin()` creates the vault/lock config, then saves identity. If identity save fails it removes `data_lock.json` and wipes lock material (staying on Setup for retry); if removing the lock config also fails it calls `app_vault_fail_closed()` (marks corruption, locks, navigates to recovery). Fault injection covers both the rollback and rollback-failure paths |
| Lock failure/cooldown | Counter/cooldown persists on each failure; boot re-arms cooldown from persisted state. A failed save sets `s_save_pending`: `lock_unlock()`/`lock_change_pin()` retry the pending save before verifying the PIN and return `LOCK_STORAGE_ERROR` until it succeeds. A clean unlock with no failure/cooldown skips rewriting `data_lock.json`; if clearing an existing failure/cooldown streak cannot be persisted, the prior failed/cooldown state is restored, the verified vault key is discarded (`secure_storage_lock`) and unlock fails closed with `LOCK_STORAGE_ERROR`. UI reports `Storage error - try again`; debug `CMD:UNLOCK` returns `CMD:ERR:storage_fault` |
| Lock fault injection | `secure_storage_test_fail_next/add()` hooks the OSM2 writer chunk flush and `secure_storage_remove()` by file and operation (`write`/`remove`/`any`), error (`LFS_ERR_IO`/`LFS_ERR_NOSPC`), optional skip count and repeat count; debug `CMD:TEST_FAIL_STORAGE:<file>:<op>:<err>[:skip[:count]]` / `CLEAR` manages up to four rules. The old lock/FIDO-specific save hooks are removed; all persistence rollback tests use the storage boundary |
| Change PIN | `lock_change_pin()` rejects while a cooldown is active, validates the new 6-12 digit PIN, verifies the current PIN under the same failure/cooldown rules (wrong current or invalid-format current increments `failed`, clears modal fields and can arm a cooldown), unwraps the existing random `K_vault`, generates fresh 16-byte salt + 24-byte nonce, derives the replacement wrap at `max(96,000, stored_iterations)` (never lowering a higher stored count), seals the same `K_vault`, and saves `data_lock.json` atomically. On save failure it restores the prior salt, nonce, wrapped key, iteration count, failure count and cooldown state; vault files, identity, contacts, messages, hosts and the SD mirror are never rewritten. Success resets the failure counter/cooldown. Internal `derive_wrap_key()` failures return `LOCK_ERROR` without incrementing the failure counter (same in `lock_unlock()`), so device KDF errors do not consume PIN attempts. PBKDF2 runs under the busy overlay with cooperative slicing. Fault injection arms `data_lock.json` save/remove failures through `CMD:TEST_FAIL_STORAGE` for rollback/pending-save tests |
| Persisted screen timeouts | `device_set_screen_timeouts()` accepts 100..86,400,000 ms with `off_ms >= dim_ms`, saves `screen_dim_ms`/`screen_off_ms` into `data_device.json` and restores the previous in-memory values if the save fails. The Settings SCREEN TIMEOUT row shows `Could not save timeout` and refreshes back to the stored values. `device_load()` requires every field written by `device_save()` (`id`, `name`, `active_host`, `brightness`, `screen_dim_ms`, `screen_off_ms`) and validates the ranges/order; a missing or invalid field marks storage corrupt and fails closed to the recovery screen without rewriting the file. The saved values drive `app_screen_poll()` dim/off transitions. Desktop `OSM_SCREEN_DIM_MS`/`OSM_SCREEN_OFF_MS` overrides apply after persisted load and stay in-memory; firmware `CMD:POWER:TIMEOUT` is likewise a runtime debug override. Factory erase resets defaults |
| Other device settings | `device_set_name()`, `device_set_brightness()` and `device_set_active_host()` return bool and restore the previous field when `device_save()` fails; brightness UI restores slider/label/output, device-name modal shows `Could not save device name`, active-host selection logs and refreshes, and auto-lock save failure leaves the prior interval with a log. `lock_set_auto_lock_minutes()` reverts on failure; `CMD:SET_AUTO_LOCK` returns `auto_lock_save`. `app_set_active_host()`/`device_set_*`/persistence APIs are compiler-checked with `OSM_WARN_UNUSED_RESULT` (`osm/src/attributes.h`) |
| Clock persistence | Firmware writes epoch/UTC offset to NVS `osmclock` immediately on set and periodically; NVS open/set/commit failures are checked and logged (`Could not persist clock state`), and `hal_time_set_tz_offset_minutes()` restores the previous offset and returns false when persistence fails. Desktop writes its offset/timezone override to `device_clock.json` in the simulator data directory via temp-file+rename and validates the parsed offset/timezone on load (offset ±4,102,444,800 s, tz ±840 min, tz_set 0/1; malformed/out-of-range JSON is ignored with defaults); a failed timezone save restores the previous override and logs `Could not persist timezone override`. Settings → TIME exposes the stored offset (`utc_offset_btn`) and a modal editor (`UTC+`/`UTC-`, `HH:MM`, range ±840 min, live preview, Cancel/Save); `app_set_utc_offset_minutes()` returns false and the modal shows `Could not save UTC offset` on persistence failure, while valid saves refresh status bar/Settings/Date & Time. Manual changes and authenticated `OSM:TIME` sync survive simulator restarts; host sync still updates both epoch and offset |
| Lock-screen warning/countdown | The attempt warning and cooldown countdown are derived read-only from persisted `failed`/cooldown state (`lock_failed_attempts()`, `lock_cooldown_remaining_s()`, `lock_next_cooldown_seconds()`): 1-4 failures show `N failed attempts - X left before lockout`; an active cooldown shows `Too many attempts. Wait Ns` in `lock_error` from boot, refreshed once per second by `scr_lock_tick()` and preserved while typing; expiry shows the next-wait warning; successful unlock clears the failure state. Displaying them never changes the counter, threshold (5), 30 s doubling or 5 min cap |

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
  `data_device.json` or `data_hosts.json`, a `data_device.json` missing or
  invalidating any field written by `device_save()`, or a missing
  `data_lock.json` while vault files exist, marks `storage_corrupt` and boots
  locked to the recovery screen; save helpers suppress writes to the corrupt
  device/host file. A valid empty hosts array (`[ ]` after unpairing all hosts)
  is accepted. `lock_init()` rejects lock configs with `iter` below the current
  `LOCK_KDF_ITERATIONS` (96,000) or above 1,000,000 as corrupt; there is no
  low-iteration config migration.
  Outbox load/enqueue reject non-envelope characters (visible ASCII without
  quotes or backslash), and corrupt outbox/TOTP/password/contact/FIDO stores
  fail closed. FIDO additionally fails closed on a corrupt/missing mandatory
  counter file (`data_fido_counters.dat`, required once credentials exist), an
  old `OSMFIDO 1` store (never migrated; erase/re-provision internal data), or
  corrupt `data_fido_pin.dat` (independent FIDO PIN verifier); lock/erase wipes
  FIDO credentials, PIN, retry session/token keys and counters from RAM, while
  PIN retries/zero-block persist on disk and the 3-mismatch power-cycle block
  persists across lock/unlock but clears on real reboot. FIDO assertions write
  only the small counter file (not the credential store), keeping signature
  counters monotonic across reboots. Locked inbox corruption keeps the existing
  fail-closed queue behavior (discarded only after a valid PIN unlock).
- UI edits that persist fail closed: contact add/rename/delete, unread
  clearing, key assignment/exchange state, device settings and single/thread
  message deletion roll back the in-memory change (and reload messages/outbox
  where needed) when the save fails instead of claiming success. Diagnostic
  task JSON appends are size-checked and always close the object.
- Capacity visibility reports `used/total` counts from the in-memory bounded
  stores through `app_capacity_get()`/`app_capacity_near_full()`/
  `app_capacity_warning_summary()` (near-full is the last 10% of capacity
  with a minimum of one slot; used is clamped to total). Contextual
  warning/error messages format totals from those shared capacity/max
  constants instead of hardcoded literals (including the Password Manager
  `MAX_PM_FIELDS` 8-field limit), the Hosts capacity hint refreshes in place
  after pair/unpair (`update_hosts_hint()` from `scr_hosts_refresh()`), and
  Diagnostics updates capacity label colors only when the computed color
  changes. Counts and cleanup hints are display/guidance only and add no new
  persistent state; full stores still reject additions or return transient
  no-ACK rejections, and the Conversation composer keeps the draft when a
  full message list refuses a send.
- Date & Time host sync: `scr_time_is_editing()` (`s_time_dirty`, set by
  textarea `VALUE_CHANGED` or AM/PM toggle, cleared by fill/leave) blocks
  host `OSM:TIME` from refreshing the fields even after the keyboard is
  hidden; saving applies the edited time and leaving/reopening picks up the
  synced clock.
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
  normally on battery after unplugging USB (no charging indicator); the final
  0.6.2 bench state with USB attached read battery 94% / 4.15 V, while
  battery-only discharge/charge voltage characterization still needs a bench
  measurement while powered from the cell alone.
- **Memory safety:** GCC stack-canary protection
  (`CONFIG_COMPILER_STACK_CHECK_MODE_NORM=y`) and FreeRTOS task stack
  high-water diagnostics are enabled in dev, QEMU and production builds; the
  hardware recovery test asserts internal `heap_min >= 32 KiB` and every task
  high-water mark `>= 256 B`. Firmware ASan/UBSan, allocator-failure injection
  and stack-depth stress tests are not enabled (sanitizers run on the
  simulator only); several 1–2 KB staging buffers remain on task stacks. GCC
  `-fanalyzer` runs in CI via `tools/ci/static_analysis.py` over the 66
  first-party simulator C sources and 25 firmware C sources (`firmware/main`
  plus the `osm_board` component; vendored TweetNaCl excluded), with 0
  findings under GCC 13/15.2 and ESP-IDF Xtensa GCC 14.2. Allocator-failure
  injection and stack-depth stress remain unenabled.
- **Storage capacity/wear:** the 16 MB ES3C35P layout has two 2 MB OTA slots.
  The 0.6.2 release snapshot dev image is 1,648,592 B (`0x1927d0`), leaving `0x6d830` B
  (448,560 B / ~21.4%) free in each slot; the locally built signed Secure Boot
  production image is 1,380,352 B (`0x151000`; 1,376,256 B / `0x150000`
  unsigned + 4 KiB signature), leaving `0xaf000` B (716,800 B / ~34%) free.
  Leftover `.tmp` files are ignored/replaced and a stale SD `.bak` is removed
  after a successful POSIX rename; LittleFS headroom/reserved-space refusal is
  not automated.
- **Capacity guidance limits:** count/warning surfaces and cleanup hints do
  not add archive/export, larger tiers or preemptive storage reservation;
  near-full thresholds are compile-time (`total/10`, min 1) and full queues
  still reject additions/return transient no-ACK.
- **Power-cut HIL matrix:** QEMU covers erase failure/recovery and A/B OTA/
  boot confirmation; hub-powered dev-board cuts cover BLE/USB mid-OTA,
  post-final-ACK verify/commit, post-commit cold boot, in-app factory-erase
  interruption/recovery, PBKDF2 vault-creation interruption, pairing prompt,
  TOTP persistence and persisted PIN cooldown. Fault-injection rules cover
  secure-storage OSM2 writes/removes (not raw NVS writes or every LittleFS
  metadata operation), every save/format point is not injected, and
  forced-rollback plus production-provisioned downgrade tests remain open.
- **BLE multi-link hardware fixture:** per-slot generation/MTU validation,
  unsubscribe epoch invalidation and per-client desired/applied fast-link
  policy are covered by `tests/ble_session_host_test.c` and the firmware OTA
  hardware flow exercises a real BLE transfer; the bench has one host BLE
  adapter, so two simultaneous central links and independent per-link
  connection-interval telemetry are not directly measured on hardware.

## 5. Validation

Validation is layered; commands write isolated logs/screenshots under
`/tmp/osm-dev-$UID/test-runs/latest/`. Sizes, build IDs and timings below are
snapshots of the validated 0.6.2 working tree (dev build `d1701f8-dirty`,
1,648,592 B / `0x1927d0`; signed production `0x151000`), not current-tree
measurements.

- **0.6.2 release snapshot validation (dev build `d1701f8-dirty`, 1,648,592 B /
  `0x1927d0`, no eFuses burned, production never flashed):** all simulator,
  QEMU and gated hardware suites below passed. FIDO2 suite `tests/fido2_test.py`
  contains **29 tests** and passed in the final standard run (`31.89 s`) plus
  29/29 under ASan/UBSan (`38.13 s`), covering clientPIN protocol 1/2,
  retry/lockout/power-cycle rules, credential management/account picker,
  counter-store separation, mandatory missing-counter fail-closed, command
  `0x0A` only (`0x41` returns `INVALID_COMMAND` `0x01`), PIN-save storage
  fault, reset PIN-first order, Security Key UI
  delete-by-credential-ID/reset, corrupt PIN/counter fail-closed
  behavior and prior CTAPHID/BLE/CTAP2/U2F/prompt tests. The final dev app is
  1,648,592 B (`0x1927d0`, `0x6d830` B / 448,560 B / ~21.4% free in each 2 MB
  ES3C35P OTA slot; `app_used=1,648,592 B` on hardware); the locally built
  Secure Boot-signed production image (local signing key, not flashed, no
  eFuses burned) is 1,380,352 B (`0x151000`; `0x150000` unsigned + 4 KiB
  signature), leaving 716,800 B (`0xaf000`, ~34%) free in each 2 MB ES3C35P
  slot; a `.osmfw` package adds the 256-byte header (1,380,608 B total), and
  CI publishes production packages only when repository update-signing
  secrets are configured. GCC `-fanalyzer` static analysis passed over 66
  simulator + 25 firmware first-party sources with 0 findings;
  `./dev firmware qemu-test` passed **125/125** checks across 3 boots
  (`RESULT:PASS pass=125 fail=0`) in **74.5 s**, QEMU app 934,240 B
  (`0xe4160`, 114,336 B / `0x1bea0`, ~10.9% free in its 1 MB factory slot;
  `CONFIG_COMPILER_OPTIMIZATION_SIZE=y` in `sdkconfig.qemu.defaults`;
  regenerate stale `sdkconfig.qemu` with `--fresh-config` after QEMU default
  changes).
- **0.6.2 hardening coverage:** storage tests (20 total) cover lock
  pending-save/clean-unlock skip, contact-delete rollback, pairing/host-rename
  rollback, setup rollback/fail-closed and outbox routing persistence using
  the uniform `secure_storage_test_fail_next/add()` boundary injection
  (`CMD:TEST_FAIL_STORAGE`); touch tests (62 total) cover storage-failure UI
  rollbacks (contact delete, device name, brightness, screen timeouts) and the
  browser UI suite (`webui`) adds ACK withholding on failed localStorage
  save/rollback/resend and stale Web Bluetooth link cleanup. Tooling (25
  tests) includes pure `ble_session.c` host tests for generation/MTU/
  unsubscribe epoch invalidation and per-slot fast-link policy; QEMU phase 2
  adds lock-config save-failure/pending-save checks (125 total). The USB
  composite hardware run includes the composite-CDC debug `CMD:RESET`
  reply-flush/one-shot flag/USJ recovery test (5/5).
- **Work-queue items 1-6:** coverage lives in `tests/ui_touch_test.py` (touch
  suite 62 tests), `tests/firmware_features_test.py` (3 gated hardware tests)
  and `companion-app/tests/pwa_test.py` (wired into `./dev test webui` as
  `pwa-webui`; covers manifest link/three icon entries and `any`/`maskable`
  purposes, stalled shell-request timeout cache fallback, offline reload,
  cache versioning and blocked/unavailable service-worker tolerance). Final
  standard `touch` passed 62 tests in 194.81 s and `webui` passed in 20.5 s
  (18 UI flows + 7 TOTP/QR flows + `pwa-webui`); final hardware features
  suite passed 3/3 in 200.42 s.
- **Simulator/QEMU suites (final 0.6.2 run):** `./dev test standard --no-build`
  passed all 12 groups: tooling 25 (5.35 s), Node 47 (0.5 s), bridge 7 (2.58 s),
  built-in 100 checks + 33 screenshots (4.8 s), touch 62 (194.81 s), storage 20
  (21.97 s), firmware_update 14 (23.56 s), fuzz 5 (14.74 s), FIDO2 29 (31.89 s),
  E2E 20 (26.39 s), webui 20.5 s (18 UI flows + 7 TOTP/QR flows + `pwa-webui`),
  authsite 3 (2.83 s). `./dev test asan --no-build` passed in **287.8 s**:
  built-in 100, touch/Home **40** tests (38 touch + 2 Home) in 147.49 s, 4
  critical E2E in 16.67 s, firmware_update 14 in 26.61 s, fuzz 5 in 15.60 s,
  storage 20 in 29.58 s, FIDO2 **29** in 38.13 s. Extended 120-iteration soak
  (`OSM_SOAK_ITERS=120`, `tests/fuzz_soak_test.py`, 5 passed each): seed
  `0x5eed` **17.27 s** normal and **18.08 s** under ASan/UBSan; seed `0xC0FFEE`
  **17.31 s** normal. CI runs `tools/ci/static_analysis.py` with GCC
  `-fanalyzer` over first-party sources: final 66 simulator + 25 firmware
  sources, 0 findings.
- **ESP32-S3 QEMU (final 0.6.2 run):** **125/125** checks (47 + 66 + 12)
  across three boots in **74.5 s** (`RESULT:PASS pass=125 fail=0`) cover real
  NVS/LittleFS, PSRAM,
  crypto and a PBKDF2-HMAC-SHA512 known-answer vector, PIN vault, locked
  inbox, protocol v2 PAIR2/AUTH pair+reconnect and locked denial, raw-flash
  plaintext scans, full storage/NVS erase, injected erase failures and boot
  recovery, lock-config save-failure/pending-save fail-closed checks, factory
  erase, and real A/B OTA copy/commit/confirmation under the
  panic-enabled Task WDT and cooperative slicing (no false resets). QEMU app
  binary is **934,240 B (`0xe4160`)**, **114,336 B (`0x1bea0`, ~10.9%) free** in
  its 1 MB factory slot; the profile builds with
  `CONFIG_COMPILER_OPTIMIZATION_SIZE=y` (software mbedTLS crypto and a
  12288-B main test stack in `sdkconfig.qemu.defaults`; delete/regenerate a
  stale `firmware/sdkconfig.qemu` with `--fresh-config` after QEMU default
  changes).
- **Physical dev board (final 0.6.2 dev build `d1701f8-dirty`, 1,648,592 B,
  stack protection enabled, no eFuses burned, production never flashed):**
  - Signed two-way BLE browser OTA (`OSM_HARDWARE_OTA_TEST=1 ...
    firmware_ota_test.py`) passed 1/1 in **701.34 s (11:41)**, starting on
    `ota_0` (fw 0.6.2, image 1,648,592 B): transfers **277.7 s** and
    **279.9 s** (~5.9 KB/s) over a BLE 4.0 CSR adapter, slots
    `ota_0 -> ota_1 -> ota_0`, boot confirmation across an extra reset,
    HELLO reconnect with stored host token, and rejection/reset/cancel/unpair
    checks passed.
  - USB composite (`OSM_HARDWARE_USB_TEST=1 ...
    usb_composite_hardware_test.py`) passed **5/5 in 72.29 s** with CDC
    protocol v2 pairing/auth/TOTP/debug mux, FIDO HID against the auth test
    site (resident + U2F-style), HID keyboard evdev capture (`OSMtest123`),
    signed USB OTA over `0xFE06` (`max_frame=1024`, `window=32768`, image
    1,648,592 B: **20.50 s** stream / **21.41 s** stream+verify/install,
    **75.1 KB/s**; version 0.6.2 build `usb-hardware`), and the composite-CDC
    debug `CMD:RESET` reply-flush/reboot-to-USJ test (one-shot flag cleared,
    lock/data state preserved); leaves the board in USJ mode.
  - Power-fault (`OSM_HARDWARE_POWER_FAULT_TEST=1
    OSM_HARDWARE_POWER_FAULT_ERASE=1 ... hardware_power_fault_test.py`)
    passed **10/10 in 360.63 s (6:00)** (9 tests without the destructive ERASE
    gate) covering one-shot timeout recovery, cold power-cycle recovery from
    composite, power cuts mid-BLE/USB OTA preserving running slot/hosts/storage,
    cuts after final image ACK (verify/commit) and after `FW_INSTALLED` before
    cold boot, persisted PIN cooldown, pairing-prompt loss, TOTP persistence,
    interrupted in-app factory erase (boot recovery completes wipe to Setup)
    and interrupted PBKDF2 vault creation (no partial PIN config), then normal
    Setup/unlock; leaves the board provisioned locked with PIN `123456`.
  - UI erase/fresh-setup (`OSM_HARDWARE_UI_TEST=1
    OSM_HARDWARE_UI_ERASE=1 ... firmware_ui_test.py`) passed **2/2 in
    53.29 s**: PBKDF2 KAT `vectors_ok`/`bench_ok`, 96,000-iteration bench
    2,295 ms, hardware KDF ~2.3 s, unlock ~3.1 s, fresh erase/flash/setup,
    large CSPRNG-scrambled numeric PIN keypad re-shuffle/opaque setup modal,
    KDF progress, contact gestures, PIN mismatch/busy feedback and lock screen.
  - Features (`OSM_HARDWARE_FEATURES_TEST=1 ...
    firmware_features_test.py`) passed **3/3 in 200.42 s**: original Home
    launcher tiles/edge swipe, Security Key screen, Password Manager CRUD/HID
    feedback, local TOTP add/delete, plus 12-hour clock/Date & Time across
    reset, persisted timeout buttons and dim/off/wake, Settings → TIME UTC
    offset row visibility/edit (`UTC-06:30`) + persistence across reset +
    restore, Change PIN mismatch/wrong current/success/reboot/old-PIN
    rejection, Device/Diagnostics capacity rows/warnings, and lock-attempt
    warnings/cooldown countdown/reboot/expiry/unlock recovery; leaves board
    locked with original PIN/UTC offset/default timeouts restored, temporary
    contacts deleted and failure counter cleared.
  - Storage (`OSM_HARDWARE_STORAGE_TEST=1 ... firmware_storage_test.py`)
    passed **1/1 in 18.56 s**; browser web-app E2E over BLE
    (`OSM_HARDWARE_WEBAPP_TEST=1 ... firmware_webapp_test.py`) passed **1/1 in
    45.25 s**; auth-site BLE hardware (`OSM_HARDWARE_AUTH_SITE_TEST=1 ...
    auth_site_hardware_test.py`) passed **3/3 in 57.96 s**; BLE HOGP HID
    keyboard (`OSM_HARDWARE_BLE_HID_TEST=1 ... ble_hid_hardware_test.py`)
    passed **1/1 in 29.92 s** (bench CSR/BlueZ links are OS-bonded; full-chip
    erase removes the board-side bond, recreate it before BLE tests).
  - Recovery/WDT/safe-mode (`OSM_HARDWARE_RECOVERY_TEST=1
    OSM_HARDWARE_RECOVERY_ERASE=1 ... firmware_recovery_test.py`) passed
    **2/2 in 104.46 s**: real Task WDT panic reset, `reset=Task WDT`,
    `crash_count=1`, `crash_limit=3`, 30 s healthy clear, three quick hangs
    enter safe mode, Retry clears counter (`reset=Software, crash_count=0,
    safe_mode=0`) preserving lock/storage, and confirmed safe-mode erase
    reaches fresh Setup (`pin=0, identity=0, locked=0`); heap/stack floor
    assertions passed (`heap_min=50,420 B >=32 KiB`, all task stack-free
    marks `>=256 B`).
  - Final bench state after re-provisioning with the final UI erase/fresh-setup
    run: locked on `LOCK`, PIN `123456`, hosts 0, contacts 0, messages 0,
    identity 0 (locked), corrupt 0, failed 0, cooldown 0, SD mounted, UTC
    offset `-360` (`UTC-06:00`, local time shown), battery
    94% / 4.15 V, `crash_count=0`, `safe_mode=0`, `screen_dim_ms=20000`,
    `screen_off_ms=60000`, fw 0.6.2 build `d1701f8-dirty`, slot `ota_0`,
    reset reason USB; no eFuses burned. Final board-side BLE bond was removed by erase; recreate
    the OS bond before the next BLE test.
  - Final hardware diagnostics: `heap_free=82,711 B` (~80.8 KiB),
    `heap_min=50,420 B` (~49.2 KiB), `heap_total=337,091 B`;
    `psram_free=7,836,368 B` of `7,891,292 B`; `storage_used=73,728 B` of
    `2,097,152 B`; `app_used=1,648,592 B`. Task stack-free bytes: taskLVGL
    6,756, main 6,080, debug_ui 2,280, nimble_host 3,448, ipc1 548, IDLE0 584,
    IDLE1 576, esp_timer 3,180, btController 2,036, ipc0 448, Tmr Svc 1,384
    (all >=256 B; `heap_min >=32 KiB`). Battery telemetry was verified with a
    connected cell while USB was attached (GPIO8 ADC/curve/Diagnostics card,
    matched by status bar and Companion top bar/Device tab); the owner
    observed the device running normally on battery after unplugging USB.
    Voltage telemetry while battery-only still needs a bench measurement
    because the USB host cannot cut VBUS.
- **Not executed / remaining gaps:** production eFuse/Secure Boot/flash-
  encryption provisioning and production hardware sample acceptance;
  production-key package installation and DLE/2M hardware timings; forced-
  rollback hardware fixture and production-provisioned downgrade refusal;
  exhaustive power-cut injection at every save/format point; battery-only
  discharge/charge voltage characterization; firmware ASan/UBSan and
  allocator-failure/stack-depth tests; hardware-in-the-loop CI.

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
