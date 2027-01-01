# Embedded Reliability and Watchdog Hardening

Current-state design for the ESP32-S3 firmware reliability requirements:

- **Self-recovering against hangs:** interrupt, task and bootloader watchdogs
  reset the MCU when execution stops making progress.
- **No false resets during legitimate work:** crypto, storage, SD, BLE drain and
  OTA work are cooperatively sliced and feed watchdogs only at real progress
  boundaries.
- **Bounded data loss and fail-closed corruption:** inbound data is
  acknowledged only after durable storage; corrupt vault/lock/legacy inbox
  files are never silently overwritten; interrupted format/erase recovers on
  reboot; corrupt lock/storage offers an explicit on-device recovery wipe.
- **Locked unreachable/power cutoff:** locking stops BLE and OSM USB CDC,
  unmounts microSD (SDMMC host deinitialized; card rail has no controllable switch), ignores locked input and remounts the card on
  unlock only if previously mounted.

Related documents: [Architecture](ARCHITECTURE.md),
[Decisions](DECISIONS.md), [Production Provisioning](PRODUCTION_PROVISIONING.md),
[User Guide](USER_GUIDE.md), [Firmware README](../firmware/README.md),
[System Design](../osm/DESIGN.md).

## 1. Watchdog and reset configuration

| Mechanism | Configuration / implementation | Behavior |
|---|---|---|
| Interrupt WDT | `CONFIG_ESP_INT_WDT=y`, 800 ms, both cores | Panic/reset on ISR spin or an interrupt-disabled/cache-disabled window longer than 800 ms |
| Task WDT | `CONFIG_ESP_TASK_WDT_EN=y`, `CONFIG_ESP_TASK_WDT_INIT=y`, 5 s timeout, `CONFIG_ESP_TASK_WDT_PANIC=y`, idle CPU0/CPU1 checks enabled | Panic/reset when an idle task or any subscribed task fails to reset within 5 s |
| NimBLE host task | Subscribes in `host_task()` (`transport_ble_nimble.c`) and runs a 3 s periodic `ble_npl_callout` on NimBLE's default event queue that calls `hal_wdt_feed()` | A blocked/deadlocked BLE host event loop stops feeding and resets via the 5 s Task WDT instead of leaving BLE wedged |
| LVGL/app task | `app_tick_cb()` calls `hal_wdt_subscribe_current()`; `hal_wdt_feed()` runs at each 20 ms active / 100 ms screen-off-with-USB-or-client / 1 s idle on-battery tick and cooperative feed points | A blocked/hung UI, crypto, storage, SD or OTA callback resets instead of wedging |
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
| microSD format (`hal_sd_esp.c`) | `fmt_write()` calls `hal_cooperate()` on every write independently of progress percent, so the post-95% FAT/metadata tail also yields; `fmt_read()` yields per read and the mounted-volume diskio wrapper yields/feeds on every FAT read/write so stale-FSInfo `f_getfree()` scans cannot trip the Task WDT; explicit yield before `f_fdisk` |
| Debug UI synthetic gestures (`debug_ui.c`) | Swipe and long-press loops call `hal_cooperate()` so maximum-length `CMD:SWIPE`/`CMD:LONGPRESS` commands stay under the Task WDT |
| Touch reads (`osm_board_touch.c`) | Transient ST7123 I2C read failures silently return `ESP_OK` with cleared touch points instead of reaching LVGL's `ESP_ERROR_CHECK` abort path (no console log, avoiding interleaving with debug-command responses on USB-Serial/JTAG) |
| JSON parse/serialize | `hal_cooperate()` in message/contact/pending-key/outbox/legacy locked-inbox loops and outbox/contact saves |
| BLE RX drain (`transport_ble_nimble.c`) | At most 24 queued fragments/stream frames processed per 20 ms transport poll; leftover events drain next tick (well above BLE throughput) |
| HID typing / USB CDC TX (`hal_hid_esp.c`, `usb_composite.c`) | `hal_hid_type_text()` calls `hal_cooperate()` after each key (~16 ms pacing); USB CDC/HID readiness wait loops call `hal_cooperate()` so long field typing or a stalled CDC host cannot trip the 5 s Task WDT |
| Status/UI tick (`main.c`) | `app_transport_poll()` and `debug_ui_poll()` run together in `app_tick_cb()` every 20 ms active, 100 ms screen off while USB/connected client needs responsiveness, and 1 s idle on battery; `hal_wdt_feed()` at the tick boundary |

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
| Locked state (all envelopes/streams) | Locking stops the host transports, clears app sessions/outbox sent flags and pairing prompts, unmounts microSD and clears/zeroizes vault state; `on_ca_message()`/`on_ca_stream()` ignore anything delivered while locked without ACK/response. `data_locked_inbox.json` is only read/processed after a valid PIN unlock for legacy entries from older firmware (duplicate ciphertext ignored after durable save); no new entries are accepted while locked |
| Pairing approval | Persist host record/token (`hosts_save`) before sending `PAIR_OK2`; if save fails the host change is rolled back in RAM, prompt stays retryable and no token is issued. If sending `PAIR_OK2` fails, RAM is rolled back and the compensating `hosts_save()` persists the restored list; if that compensating write also fails, `hosts_load()` reloads the disk state and sets `storage_error` while leaving the prompt retryable. `CMD:PAIR_APPROVE` returns `pair_failed` on failure |
| Host rename / unpair | Rename via HELLO saves before auth proceeds and reverts on failure (`HELLO_ERR:storage`). Unpair removes + persists before notifying or clearing sessions; failure restores the exact host array order so session indices remain valid. Removing the active host persists a fallback active host; a save failure logs, marks `storage_error`, and updates the in-memory fallback so new outbox entries do not target the removed host |
| Outbox ACK / manual drop | Removal is persisted; on save failure outbox reloads from disk so a reboot cannot resend an ACKed envelope or leave RAM/disk divergent |
| Send message | Local encrypted history saves durably before the envelope is queued/sent; if either history or outbox save fails, the history entry is rolled back and the draft stays in the composer with an error |
| Contact delete | `app_delete_contact()` returns bool. Dependent message and outbox deletions persist before the contact record is deleted, preventing orphaned rows/ID reuse; a message save failure aborts before other changes and reloads messages; an outbox save failure reloads the persisted queue and aborts; a contacts save failure restores the row at its original array index so RAM matches disk. `CMD:DELETE` returns `delete_failed` and the Contacts UI shows a `Delete failed` modal on false |
| Outbox routing | `app_outbox_flush()` assigns the active host to legacy/unrouted queued entries and persists `data_outbox.json` before transmitting any envelope; on save failure it reloads the persisted queue and sends nothing. Pairing, reconnect, active-host selection and periodic poll flushes share this ordering |
| Setup vault | `app_setup_device_pin()` creates the vault/lock config, then saves identity. If identity save fails it removes `data_lock.json` and wipes lock material (staying on Setup for retry); if removing the lock config also fails it calls `app_vault_fail_closed()` (marks corruption, locks, navigates to recovery). Fault injection covers both the rollback and rollback-failure paths |
| Lock failure/cooldown | Counter/cooldown persists on each failure; boot re-arms cooldown from persisted state. A failed save sets `s_save_pending`: `lock_unlock()`/`lock_change_pin()` retry the pending save before verifying the PIN and return `LOCK_STORAGE_ERROR` until it succeeds. A clean unlock with no failure/cooldown skips rewriting `data_lock.json`; if clearing an existing failure/cooldown streak cannot be persisted, the prior failed/cooldown state is restored, the verified vault key is discarded (`secure_storage_lock`) and unlock fails closed with `LOCK_STORAGE_ERROR`. UI reports `Storage error - try again`; debug `CMD:UNLOCK` returns `CMD:ERR:storage_fault` |
| Lock fault injection | `secure_storage_test_fail_next/add()` hooks the OSM2 writer chunk flush and `secure_storage_remove()` by file and operation (`write`/`remove`/`read`/`any`), error (`LFS_ERR_IO`/`LFS_ERR_NOSPC`), optional skip count and repeat count; debug `CMD:TEST_FAIL_STORAGE:<file>:<op>:<err>[:skip[:count]]` / `CLEAR` manages up to four rules. The old lock/FIDO-specific save hooks are removed; all persistence rollback tests use the storage boundary |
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
  counters monotonic across reboots. Legacy locked inbox corruption keeps the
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
- A corrupt device-tier legacy locked inbox refuses overwrite while locked;
  after a successful PIN unlock the unreadable inbox file is removed, logged
  and recreated empty so an intact vault remains usable.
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

### 3.3 Nearby BLE exchange reliability

- **Bounded wire validation:** `peer_parse_wire()` requires exact magic,
  version, type, reserved=0, nonzero lengths below field capacity, no embedded
  NULs, zero padding after both fixed-length fields, valid contact/name and
  device-ID characters, nonzero pubkey, and rejects the local device ID or
  pubkey; requests must carry status 0. `peer_wire_t` is `_Static_assert`ed to
  remain 104 bytes. Only an approved
  `OK` response and established-duplicate `EXISTS` response carry responder
  identity; `PENDING`, `BAD`, `BUSY`, `FULL`, `DENIED`, `STORAGE`, and
  `TIMEOUT` are built by `peer_fill_response_wire()` with status+nonce only
  (zero name/id lengths and zero pubkey).
- **Storage ordering and rollback:** responder approval and initiator response
  commit call `contacts_save()` before reporting success; save failure deletes
  a newly added row (or restores the previous status) and returns `STORAGE`.
  Duplicate keys are matched by decoded 32-byte public key rather than base64
  string spelling; an existing non-established key prompts and is upgraded with
  rollback on save failure; name collisions get deterministic unique suffixes.
  Initiator full capacity is refused before sending (no one-sided responder
  save); initiator storage failure warns that the other device may have added
  the contact. Both success screens show a six-digit comparison code derived
  from `SHA-512(min(pubA,pubB) || max(pubA,pubB))` so users can verify both
  sides persisted the same keys (success modal stays until OK; failure modal
  auto-dismisses after 10 s). A confirmed commit removes matching queued
  pending keys by decoded pubkey and stale `OSM:KEY` outbox envelopes for the
  saved name, and a same-name `PENDING_SENT` contact holding the local
  own-key placeholder is upgraded in place (restoring status and placeholder
  key if OK publication fails and the commit is rolled back). Established
  duplicate replies use identity-bearing `EXISTS`; initiator copy
  distinguishes an already-present contact from one added from the other
  device's existing entry. An initiator that has already sent its request
  commits a valid `OK`/`EXISTS` even if a transient local FIDO prompt opens
  while waiting (lock/corruption/update still abort), avoiding a responder
  save with no local commit.
- **Per-connection response slots / nonce correlation:** firmware registers
  one peer GATT service and keeps a 4-slot response table keyed by connection
  handle. The write callback initializes the readable response to status-only
  `PENDING` (or status-only `BAD` for a malformed header without queueing an
  app event) and queues valid requests to the app task; a second valid
  requester while one is pending gets an ATT busy error, while terminal
  responses remain readable per connection without blocking new requesters.
  Final responses are published only into the pending slot whose request nonce
  matches and report whether a slot matched; approval re-checks that slot for
  liveness (`peer_platform_requester_connected(nonce)`), so a disconnected
  requester is refused (`Requester disconnected`) and a stale approval cannot
  overwrite a newer connection's response. If publication fails after the
  local commit, the commit is undone (new contact removed / pending upgrade
  status restored) and the result reports `Requester disconnected`; if the
  rollback save also fails, the local contact is kept and the modal explicitly
  reports local-only save without a code. The initiator accepts final
  responses only with its request nonce, and handles `EXISTS` (established
  duplicate) with `Matched existing contact` rather than an uncomparable code.
  Prompt Approve/Deny clicks are bound to the prompt sequence captured on
  press, so replacing prompt A with prompt B under a held finger cannot
  approve B. Queued request events verify their exact slot handle+nonce is
  still pending before dispatch (dropping ghosts from a disconnected
  requester). Requester disconnect sets a sticky flag checked before event
  draining; host reset additionally sets a link-lost flag that fails active
  scanning/initiation (`Bluetooth reset - try again`) instead of leaving a
  stale scan. Reports queued before `SCAN_DONE` are drained before the scan is
  finalized; candidate names preserve completeness flags and prefer the
  longer shortened report (never marking a first short advertisement
  complete); stable discovery order avoids row rebuild on scan completion;
  outgoing central link end/failure/cancel resumes peripheral advertising when
  connection slots had stopped it.
- **Queues and stale-event filtering:** host-task callbacks use a 16-entry
  control queue and a separate 16-entry lossy scan queue (drained up to 32
  control and 16 scan events per `peer_poll()` on every 20 ms/1 s app tick);
  host-task code never mutates app/contact/UI state. Scan callbacks/events
  carry a monotonically bumped scan ID and are discarded once cancelled or a
  new scan starts; central callbacks/events carry an attempt ID and live
  handle, and connect/publication plus cancellation clear/publish handles under
  the same mutex. A connect failure event with an unverified handle never calls
  `ble_gap_terminate()`, so it cannot kill an unrelated Companion handle 0.
  Transport stop resets peer slots/queues/state before host-task creation and
  again after `nimble_port_deinit()`; routing reset raises link-lost. Both
  peripheral and central GAP callbacks clear peer slots for a disconnect
  handle (including simultaneous-connect master-match links routed through
  the central callback), accepted slave-role match links and central
  disconnect/failure/cancel resume peripheral advertising, and reattempt
  events fail the current operation instead of leaving a stale connection
  state. Cancelling a connect marks cancel-in-flight so an immediate scan is
  deferred until NimBLE clears `M_CONN`; connect shows `Bluetooth busy - try
  again`. Central teardown revalidates handle role/peer address with
  `ble_gap_conn_find()` immediately before `ble_gap_terminate()` to avoid
  killing a reused handle.
- **Cancellation and lifecycle:** lock, factory erase, leave/Back/Home swipe,
  and firmware updates cancel scans/connections and clear pending prompts
  before draining platform events; the NimBLE connect attempt is bounded and
  cancelled on disconnect/timeout. Both kill points cancel in-flight
  scanning/connections before transport teardown. Success result modals stay
  until explicit **OK** (so the comparison code cannot vanish); failure
  results auto-dismiss after 10 s (`OSM_PEER_RESULT_MS` desktop override), and
  new requests are rejected busy until dismissed/expired.
- **Timeouts, wake and coexistence:** 30 s scan, 30 s responder approval
  prompt, 36 s initiator response wait (longer than prompt timeout so TIMEOUT
  is delivered cleanly), 14 s connect, 9 s discovery, 5 s write, 250 ms read
  poll. Explicit Nearby scan/exchange screens follow normal display timeouts;
  a remote request may wake an off/dimmed display once between local user
  interactions via `app_screen_wake_passive()` (screen on without refreshing
  the vault auto-lock timestamp; repeated request/disconnect cycles cannot
  refresh display time or flash prompts, and local activity re-arms one
  wake), so incoming requests cannot postpone auto-lock or hold the panel
  awake. Successful initiator commits continue in the background if a
  transient FIDO/other local prompt opens while waiting, preventing a
  responder-saved/initiator-aborted split. Incoming requests are answered busy while locked,
  unprovisioned/Setup, during firmware update, with an open pairing/FIDO/
  keyboard/modal/busy overlay, another pending/result prompt, or an active
  initiator exchange; host pairing is rejected while nearby is active/prompting.
  Active firmware updates abort nearby prompts and cancel initiators before
  queue draining so no queued OK can commit in the update tick.
- **Testing hooks:** desktop builds use simulated transport hooks and
  env overrides (`OSM_PEER_SCAN_MS`, `OSM_PEER_RESPONSE_TIMEOUT_MS`,
  `OSM_PEER_PROMPT_TIMEOUT_MS`, `OSM_PEER_RESULT_MS`), plus `CMD:PEER_SIM_RSSI`,
  `CMD:PEER_SIM_NAME`, `CMD:PEER_SIM_REQLINK`, `CMD:PEER_SIM_RESP_FAIL`,
  `CMD:PEER_SIM_LINK_LOST`, `CMD:PEER_SIM_FOUND` complete flag, and
  `CMD:SIM_IDLE`; test hooks validate full strings/ranges and percent-escape
  comma/equals fields. Hardware
  builds replace stubs with `firmware/main/peer_ble_nimble.c` GATT
  server/central code and expose `CMD:PEER_STATE` in the dev debug console.
  `tests/ui_nearby_test.py` (14 tests) covers the shared state machine/UI
  (including prompt-generation guard, `EXISTS`, publish-failure rollback and
  local-only fallback, pending-key/contact reconciliation, passive-wake rate
  limit, result persistence and failure auto-dismiss); the gated
  `tests/firmware_nearby_test.py` drives the
  real 0xFE10/0xFE11 GATT responder with BLE and the debug console using
  unique test contact names, status-only rejection parsing, `EXISTS`
  duplicate handling, terminal-slot reuse on the same connection, requester
  disconnect prompt cancellation, pending-slot ATT busy handling, and
  created-only cleanup. The gated two-board test
  `tests/firmware_nearby_dual_test.py` drives board A's real NimBLE central
  against board B's real GATT responder over BLE, and uses the host BlueZ
  adapter as a second simultaneous central to verify cross-connection response
  slots coexist independently.

## 4. Residual reliability gaps

- **NimBLE host task / stop timeout:** the host task is subscribed and its
  event loop feeds through a NimBLE callout, so a deadlocked host resets via
  the Task WDT. `transport_stop()` quiesces advertising/connections, parks the
  host task at a top-level event boundary and waits up to 2 s for it; if the
  host task wedges, stop returns false (erase aborts before touching flash/NVS)
  and the subscribed LVGL task's 5 s TWDT reset/boot recovery remains the
  fallback.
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
  0.6.2 bench state with USB attached read battery 94% / 4.15 V. Locked
  screen-off power was measured on the current dev build by cutting VBUS:
  over ~60 s the PM counters recorded 127 light-sleep entries/exits, 0 aborted
  entries, ~61.0 s sleep / ~61.0 s expected (100% duty, max sleep ~911 ms)
  and battery telemetry changed only from 64% / 3910 mV to 62% / 3898 mV over
  ~68 s boot-to-boot uptime with reset reason USB (no reboot). A 30 h
  battery-only UART suite then measured locked screen-off light-sleep duty,
  brightness currents and voltage drift (see §5.1); charger status/current
  sense and charge characterization remain unavailable on the ES3C35P.
- **Locked-state reachability and SD power:** locking quiesces app state
  before `transport_stop()` so disconnect callbacks cannot create prompts or
  wake the screen; BLE NimBLE is stopped/deinitialized (no advertising,
  connections, HOGP or FIDO), OSM USB CDC is disabled (dev composite keeps the
  debug-only console mux and discards binary OSM frames; production compiles
  it out), a simulator TCP listener closes, and microSD is unmounted and the SDMMC host is deinitialized
  (card rail has no controllable power switch). Unlock restarts transport and remounts a previously mounted card;
  explicit user eject stays unmounted. A locked boot starts with transport
  stopped and SD unmounted. Legacy locked-inbox entries are processed only
  after unlock; corrupt legacy data is discarded on valid unlock. Defense-
  in-depth `on_ca_message()`/`on_ca_stream()` guards ignore all locked input.
- **Memory safety:** GCC stack-canary protection
  (`CONFIG_COMPILER_STACK_CHECK_MODE_NORM=y`) and FreeRTOS task stack
  high-water diagnostics are enabled in dev, QEMU and production builds; the
  hardware recovery test asserts internal `heap_min >= 32 KiB` and every task
  high-water mark `>= 256 B`. Firmware ASan/UBSan, allocator-failure injection
  and stack-depth stress tests are not enabled (sanitizers run on the
  simulator only); several 1–2 KB staging buffers remain on task stacks. GCC
  `-fanalyzer` runs in CI via `tools/ci/static_analysis.py` (real `-c`
  compilation to a temporary object; `-fsyntax-only` skips the analyzer)
  over the 69 first-party simulator C sources and 28 firmware C sources
  (`firmware/main` plus the `osm_board` component, including `peer.c`,
  `scr_nearby.c`, `peer_ble_nimble.c`, `debug_ui_resp.c` and `lp_stats.c`;
  vendored TweetNaCl excluded), with 0 findings under GCC 13/15.2 and
  ESP-IDF Xtensa GCC 14.2. Allocator-failure injection and stack-depth
  stress remain unenabled.
- **Storage capacity/wear:** the 16 MB ES3C35P layout has two 2 MB OTA slots.
  Current 0.7.5 dev app is 1,720,352 B (`0x1a4020`, 376,800 B / `0x5bfe0`,
  ~18.0% free in each slot); the current QEMU profile app is 957,456 B
  (`0xe9c10`, 91,120 B / `0x163f0`, ~8.7% free in its 1 MB factory slot).
  The 0.6.2 release snapshot dev image was 1,648,592 B (`0x1927d0`),
  leaving `0x6d830` B (448,560 B / ~21.4%) free in each slot; the current
  locally built signed Secure Boot production image is 1,445,888 B
  (`0x161000`; 1,441,792 B / `0x160000` unsigned + 4 KiB signature), leaving
  `0x9f000` B (651,264 B / ~31.1%) free.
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
snapshots of each recorded working tree; the current 0.7.5 figures use dev
build `35f7956` (1,720,352 B / `0x1a4020`, QEMU 957,456 B / `0xe9c10`).
Historical 0.6.2 figures use dev build `d1701f8-dirty` (1,648,592 B /
`0x1927d0`; signed production `0x151000`).

### 5.1 Battery power characterization (UART suite, Dec 2026)

A battery-only measurement suite ran on the ES3C35P bench board (BLE address
`CC:68:C7:8D:F3:BE`) with **no USB/VBUS attached**. A temporary bench firmware
(not part of the product tree) kept the locked screen-off state, optionally
emitted the non-connectable 2 s BLE battery beacon, forced screen on at fixed
brightness, and appended 20-byte samples every 5 min to LittleFS
(`power_suite.log`). The external 3.3 V UART0 adapter (TX GPIO43 / RX GPIO44 /
GND, 115200 8N1) only carried the measurement console and never supplied VBUS.
Host BLE CSV rows for phases 0–3 and the internal log agree on all 72 unique
samples. Phase 4 (`locked_off_noble`, screen off, NimBLE never initialized)
contributed 290 clean entries over 24.103 h from the recovery boot
`2026-12-30T13:48:51Z`; final status confirmed `phase=4/4`, `screen=off`,
`ble_cfg=0`, `adv=0`, `locked=1`, `usb=0`, `elapsed_s=86980` (≥ 86400),
`log_entries=422`, `err=-`. The 60 earlier phase-4 entries from the mid-run
panic/safe-mode/reboot investigation (reset reasons 3/4 and uptime resets) are
excluded from all fits. All 422 entries were dumped over UART in 24-entry
chunks; the raw dump and analysis CSV/JSON are in the bench artifacts
(`/tmp/opencode/power_suite_*`).

Fits are ordinary least squares (OLS) over time; **steady** drops the first
5-min sample after each load step to exclude the immediate IR sag. Currents
use the Ecker2015 NCO/graphite OCV curve and an assumed **1000 mAh** cell
(absolute mA scale linearly with cell capacity); the firmware display curve is
shown only as a cross-check because it is not an electrochemical OCV and
produces a non-monotonic phase-3 value. PWM duty is
`(brightness_percent / 100)^2` from `osm_board_display.c`.

| Locked state, no host | Window | V start → end | Slope (mV/h) | Ecker2015 mA @1000 mAh | Display-curve mA | Sleep duty |
|---|---:|---:|---:|---:|---:|---:|
| 0: Screen off + 2 s BLE beacon | 1.835 h steady (n=23) | 4040 → 4036 mV | −1.71 ± 0.98 | 1.8 | 2.6 | 92.4% (1.95 wakes/s) |
| 1: Screen on 10% (PWM 1.00%) + BLE | 1.334 h steady (n=17) | 4024 → 3998 mV | −18.12 ± 1.35 | 17.6 | 27.2 | 0% (screen stays awake) |
| 2: Screen on 65% (PWM 42.25%) + BLE | 1.334 h steady (n=17) | 3970 → 3862 mV | −80.92 ± 1.36 | 106.0 | 121.4 | 0% |
| 3: Screen on 100% (PWM 100%) + BLE | 0.834 h steady (n=11) | 3840 → 3798 mV | −49.08 ± 1.41 | 125.1 | 73.6 | 0% |
| 4: Screen off, BLE off (instrumented) | 24.019 h steady (n=289) | 3836 → 3782 mV | −2.24 ± 0.03 | 5.9 (upper bound) | 3.4 | 99.76% (1.02 wakes/s) |

All-sample phase-4 fit (n=290, including boot): 3828 → 3782 mV,
−2.23 ± 0.03 mV/h, RMSE 3.15 mV, Ecker SOC 57.6% → 44.9%, overall sleep duty
99.72% (88,739 entries, 86,524 s asleep of 86,770 s). Window slopes 0–6 h,
6–12 h, 12–18 h and 18–24 h were −1.54, −2.14, −2.16 and −3.19 mV/h; the slow
start reflects voltage relaxation/hysteresis and the flat 3.8 V OCV region,
not a constant-current estimate. Earlier probe-v1 reference measurement
(locked, screen off, 2 s BLE beacon, 24 h before the suite) over its steady
6 h+ window gave 4078 → 4040 mV, −2.13 ± 0.02 mV/h (Ecker 1.85 mA, display
curve 2.10 mA). The 2 mV ADC step, cell-specific OCV uncertainty, relaxation
and the instrumented UART console dominate the ≤6 mA region: phase-4's Ecker
current (5.9 mA) exceeds phase-0's off+BLE current (1.8 mA), which cannot be a
physical BLE delta. Treat phase-4 as a conservative locked/no-BLE upper bound
rather than a precise production current; the BLE beacon increment is not
resolvable below roughly 4 mA from voltage slope alone. A coulomb counter is
required to tighten locked-state production runtime.

**Display contribution** (increment over the screen-off + BLE baseline,
Ecker2015 model):

| Brightness | PWM duty | Total current (+BLE) | Screen/display increment |
|---:|---:|---:|---:|
| 10% | 1.00% | 17.6 mA | +15.8 mA |
| 65% | 42.25% | 106.0 mA | +104.2 mA |
| 100% | 100.00% | 125.1 mA | +123.3 mA |

A three-point linear fit of display increment versus duty is
`I_display_inc ≈ 31.6 + 103.8 × duty` mA (R² 0.81), but residuals at
10/65/100% are −16.8/+28.8/−12.0 mA, so PWM duty is not a reliable linear
predictor across the whole range; the exact three-point quadratic
`12.9 + 293.5×d − 183.1×d²` is interpolation only. Use the measured table (or
piecewise interpolation between its points). Measured takeaway: 10% brightness
cuts screen-on current about 6× versus 65% and about 7× versus 100%; 65% to
100% adds only about 18% in this model. Any active messaging/radio transfer
workload adds current beyond these idle/lock-screen states and was not
measured by this suite.

**Runtime calculator.** For a cell of capacity `C_mAh` and states with
average currents `I_i` occupied for fractions `f_i` (Σ f_i = 1):

```
I_avg(mA)  = Σ f_i × I_i
Runtime_h  = C_mAh × (SOC_start − SOC_low) / I_avg
Full → 15% = 0.85 × C_mAh / I_avg
1 h/day at brightness b + 23 h locked/off:
  I_avg = (I_screen(b)×1 + I_locked×23) / 24
```

For `C = 1000 mAh`, the measured/modeled states (usable 850 mAh to the 15%
warning/gating threshold) give:

| State | I_avg (mA) | Runtime full → 15% |
|---|---:|---:|
| Screen on 10% + BLE | 17.6 | 48.4 h (2.0 days) |
| Screen on 65% + BLE | 106.0 | 8.0 h |
| Screen on 100% + BLE | 125.1 | 6.8 h |
| Locked/off, no BLE, phase-4 conservative upper bound | 5.9 | 144 h (6.0 days) |
| Locked/off, no BLE, display-curve cross-check | 3.4 | 252 h (10.5 days) |
| Locked/off, 2 s BLE beacon (phase 0 Ecker) | 1.8 | 482 h (20.1 days; low-load OCV caveat above) |
| 1 h/day at 10% + 23 h locked/off (conservative 5.9 mA) | 6.38 | 5.6 days |
| 1 h/day at 65% + 23 h locked/off (conservative 5.9 mA) | 10.06 | 3.5 days |

Currents above are per 1000 mAh; multiply by `C_actual / 1000` when using a
different cell capacity, or scale the measured current values accordingly.
SOC-derived runtime from an OCV curve is independent of assumed capacity when
the same capacity is used for both current and charge. Remaining gaps:
charger status/current is not wired on ES3C35P (charging behavior cannot be
characterized), temperature was not logged, the cell chemistry/capacity is not
identified, and production locked/no-BLE runtime and active-radio workloads
still need a coulomb-counter or power-profiler measurement.

- **Current-tree two-board Nearby and battery-free power-fault validation
  (0.7.0 dev build `b1d9ba4-dirty`, 1,701,360 B; both boards USB-only on hub
  `1-1.3` ports 3 and 1, battery removed from board F3:BC):**
  - `tests/firmware_nearby_dual_test.py` passed **3/3 in 109.64 s** after both
    boards were on the current dev app: board A central/board B responder
    real BLE scan/connect, Deny, Approve with matching six-digit codes and
    ESTABLISHED contacts on both sides, duplicate `EXISTS` without prompt,
    responder hub power cut while its prompt was pending, contacts surviving
    cold hub power cycles of both boards, and host BlueZ + board A holding
    simultaneous connections to board B with independent per-connection OK
    responses. Leaves both boards locked with only test contacts removed.
  - `tests/firmware_nearby_test.py` passed **1/1 in 86.05 s** on board B
    (serial `CC:68:C7:8D:06:38`, BLE name `OSM-0638`) after flashing the
    current 0.7.0 dev app over USB at `0x20000` (it previously ran the 0.6.2
    `7699db1-dirty` build).
  - `tests/hardware_power_fault_test.py` passed **9/9 in 365.35 s** (the
    destructive `OSM_HARDWARE_POWER_FAULT_ERASE=1` test skipped) on the
    battery-free board A while board B remained attached on another hub port,
    using serial/devpath target selection: one-shot timeout recovery, cold
    composite power cycle, mid-BLE and mid-USB OTA cuts, post-transfer
    verify/commit cut, post-commit boot of the new slot, pairing-prompt loss,
    TOTP persistence and PIN cooldown persistence. Board A ended locked with
    PIN `123456`, no hosts/contacts/TOTP entries, `fw_slot=ota_1` (same 0.7.0
    dev image installed by the OTA cuts).
- **0.7.5 validation (dev app 1,720,352 B / `0x1a4020`, QEMU 957,456 B /
  `0xe9c10`):** `./dev test standard --no-build` passed all 12 groups (tooling
  44 in 6.80 s, Node 57 in 0.5 s, bridge 9 in 2.70 s, builtin 100 + 33
  screenshots in 4.3 s, touch 103 in 250.02 s, storage 40 in 47.08 s,
  firmware_update 20 in 32.34 s, fuzz 5 in 14.13 s, FIDO2 41 in 38.73 s, E2E 25
  in 28.99 s, webui 40.2 s, authsite 3 in 2.87 s); `./dev test asan --no-build`
  passed in 395.8 s (builtin 100, touch/Home/Nearby 76 in 199.83 s, storage 40
  in 63.68 s, 4 critical E2E in 17.86 s, firmware_update 20 in 36.10 s, fuzz 5
  in 15.29 s, FIDO2 41 in 48.19 s); GCC `-fanalyzer` passed 69 simulator + 28
  firmware sources with 0 findings; QEMU fresh-config 128/128 checks across 3
  boots (app 957,456 B / `0xe9c10`, 91,120 B / `0x163f0`, ~8.7% free). Gated
  hardware validation on dev firmware build `35f7956` (1,720,352 B, boards on
  hub `1-1.3`, F3:BC on port 3, 06:38 on port 1) passed:
  `tests/firmware_features_test.py` 3/3 in 241.38 s,
  `tests/firmware_nearby_test.py` 2/2 in 135.67 s (including BLE rename/GAP
  refresh), `tests/usb_composite_hardware_test.py` 6/6 in 93.65 s (including
  malformed CDC frame-header resync; USB OTA 1,720,352 B, `max_frame=1024`,
  `window=32768`, stream 21.31 s, stream+verify/install 22.24 s, 75.5 KB/s)
  and two-board `tests/firmware_nearby_dual_test.py` 3/3 in 121.46 s with
  `OSM_SERIAL_A=...06:38`, `OSM_SERIAL_B=...F3:BC` (host BlueZ targets F3:BC;
  06:38 stays untrusted). Both boards were left locked with PIN `123456` in
  USJ mode on `ota_0`, hosts/contacts/messages 0, corrupt 0, failed/cooldown
  0, no eFuses burned and production never flashed. Simulator and firmware
  builds now regenerate `osm_build_id.h` via `tools/ci/write_build_id.cmake`
  on every build so HEAD/dirty changes appear without stale configure caches.
- **0.7.4 validation (historical snapshot; dev app 1,719,840 B / `0x1a3e20`, QEMU 957,200 B /
  `0xe9b10`):** `./dev test standard --no-build` passed all 12 groups (tooling
  43 in 6.94 s, Node 57 in 0.5 s, bridge 9 in 2.8 s, builtin 100 + 33
  screenshots in 4.6 s, touch 103 in 238.63 s, storage 40 in 46.41 s,
  firmware_update 19 in 30.20 s, fuzz 5 in 14.14 s, FIDO2 40 in 38.65 s, E2E 25
  in 29.21 s, webui 33.6 s, authsite 3 in 2.9 s); `./dev test asan --no-build`
  passed in 379.5 s (builtin 100, touch/Home/Nearby 76 in 195.52 s, storage 40
  in 63.79 s, 4 critical E2E in 17.62 s, firmware_update 19 in 34.09 s, fuzz 5
  in 15.15 s, FIDO2 40 in 47.33 s); GCC `-fanalyzer` passed 69 simulator + 28
  firmware sources with 0 findings; QEMU fresh-config 128/128 checks across 3
  boots (app 957,200 B / `0xe9b10`, 91,376 B / `0x164f0`, ~8.7% free). Gated
  hardware validation on the dev firmware build `363a1ab` (same firmware C in
  0.7.4; 1,719,840 B, boards on hub `1-1.3`, F3:BC on port 3, 06:38 on port
  1) passed: `tests/firmware_features_test.py` 3/3 in 240.93 s,
  `tests/firmware_nearby_test.py` 2/2 in 128.47 s (including BLE rename/GAP
  refresh), `tests/usb_composite_hardware_test.py` 6/6 in 93.64 s (including
  malformed CDC frame-header resync; USB OTA 1,719,840 B, `max_frame=1024`,
  `window=32768`, stream 21.31 s, stream+verify/install 22.13 s, 75.5 KB/s)
  and two-board `tests/firmware_nearby_dual_test.py` 3/3 in 112.60 s with
  `OSM_SERIAL_A=...06:38`, `OSM_SERIAL_B=...F3:BC` (host BlueZ targets F3:BC;
  06:38 stays untrusted). Two early feature runs hit dropped USB-Serial/JTAG
  debug-console responses after read-only queries; `tools/osm_dev/hw_ui.py`
  now retries idempotent read-only queries (three attempts; side-effecting
  commands are never replayed), after which features passed 3/3. Both boards
  were left locked with PIN `123456`, no eFuses burned and production never
  flashed.
- **0.7.3 validation (dev app 1,718,752 B / `0x1a39e0`, QEMU 956,768 B /
  `0xe9960`):** historical snapshot: `./dev test standard --no-build` passed
  all 12 groups (tooling 42 in 7.2 s, Node 52 in 0.4 s, touch 100 in 241.3 s,
  storage 39, firmware_update 17, fuzz 5, FIDO2 38, E2E 25, webui 31.9 s);
  ASan/UBSan in 370.6 s; static analyzer 0 findings; QEMU 128/128 (956,768 B /
  `0xe9960`); hardware build `7934ee1` passed features 3/3 (231.66 s), BLE
  nearby responder 1/1 (90.29 s), USB composite 6/6 (94.09 s) and two-board
  dual nearby 3/3.
- **0.7.2 validation (dev app 1,718,096 B / `0x1a3750`, QEMU 956,784 B /
  `0xe9970`):** `./dev test standard --no-build` passed all 12 groups (tooling
  36 in 6.7 s, Node 51 in 0.4 s, bridge 7 in 2.8 s, builtin 100 + 33
  screenshots in 4.4 s, touch 100 in 240.2 s, storage 39 in 47.1 s,
  firmware_update 17 in 24.8 s, fuzz 5 in 14.5 s, FIDO2 38 in 38.2 s, E2E 25
  in 30.9 s, webui 28.7 s, authsite 3 in 3.1 s); `./dev test asan --no-build`
  passed in 364.8 s (builtin 100, touch/Home/Nearby 73 in 193.07 s, storage
  39 in 61.35 s, 4 critical E2E in 17.66 s, firmware_update 17 in 26.80 s,
  fuzz 5 in 15.07 s, FIDO2 38 in 45.06 s); GCC `-fanalyzer` passed 69
  simulator + 28 firmware sources with 0 findings; QEMU passed 128/128 checks
  across 3 boots. Gated hardware validation on the clean 0.7.2 dev build
  `31b2c9b` (1,718,096 B, board F3:BC) passed:
  `tests/firmware_features_test.py` 3/3 in 233.73 s,
  `tests/firmware_nearby_test.py` 1/1 in 89.65 s (an initial attempt on
  06:38 timed out connecting through BlueZ and passed on F3:BC after that
  board was left locked), and `tests/usb_composite_hardware_test.py` 6/6 in
  94.76 s (USB OTA 1,718,096 B, `max_frame=1024`, `window=32768`, stream
  21.15 s, stream+verify/install 22.08 s, 76.0 KB/s). Both boards were left
  locked with PIN `123456`, no eFuses burned and production never flashed.
- **Post-hardening validation (0.7.0 dev app 1,704,224 B / `0x1a0120`):**
  - Standard simulator/browser suite passed all 12 groups: tooling 5.8 s,
    node 0.3 s, bridge 2.8 s, builtin 100 in 4.7 s, touch 75 in 216.5 s,
    storage 24 in 27.2 s, firmware_update 15 in 22.8 s, fuzz 5 in 14.5 s,
    fido2 29 in 33.1 s, E2E 20 in 27.2 s, webui 24.2 s, authsite 3 in 2.8 s.
    GCC static analysis passed 69 simulator + 26 firmware sources with 0
    findings; dev firmware built at 1,704,224 B (`0x1a0120`).
  - `tests/hardware_power_fault_test.py` with
    `OSM_HARDWARE_POWER_FAULT_ERASE=1` passed **10/10 in 381.49 s** on
    battery-free board A (serial `CC:68:C7:8D:F3:BC`, BLE `OSM-F3BC`, hub
    `1-1.3` port 3) while board B stayed attached on port 1, using
    serial/devpath target selection and a freshly recreated OS BLE bond (the
    prior destructive erase removes board-side NVS bonds while BlueZ keeps
    the old one, which causes GATT discovery to fail until re-paired). The
    final destructive erase/PIN-setup recovery re-provisioned and left board A
    locked with PIN `123456`; both boards ended locked on USJ with no
    contacts/hosts and `corrupt=0`.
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
    Battery-only locked screen-off light-sleep duty and voltage drift were
    measured separately (127 entries, ~100% sleep duty, 64%/3910 mV to
    62%/3898 mV over ~68 s), and the 30 h UART suite measured brightness
    currents and 24.1 h locked/no-BLE drain (see §5.1); charger
    status/current and charge characterization remain unavailable.
- **Direct nearby BLE exchange and hardware verification validation (earlier
  0.7.0 tree):** simulator/UI coverage in `tests/ui_nearby_test.py` passed 11/11 in
  21.55 s within the **73-test** touch suite (`73 passed in 207.14 s`,
  `touch passed` in 207.4 s), and 11/11 under the ASan/UBSan build (23.80 s);
  the sanitizer build is clean. The remaining standard groups passed on the
  same tree (tooling 25 in 5.7 s, Node 47, bridge 7, builtin 100 + 33
  screenshots, storage 20, firmware_update 14, fuzz 5, FIDO2 29, E2E 20,
  webui 23.5 s, authsite 3). Dev firmware builds at 1,700,752 B (`0x19f390`,
  ~18.9% free per 2 MB slot; touch/UI fix builds at 1,701,360 B /
  `0x19f5f0`) and QEMU at 943,408 B (`0xe6530`, ~10.0% free in
  its 1 MB slot) with QEMU **128/128** checks across 3 boots
  (`RESULT:PASS pass=128 fail=0`) and GCC `-fanalyzer` 0 findings over
  **68** simulator + **26** firmware first-party sources. On a second ES3C35P
  dev board (serial `CC:68:C7:8D:06:38`, device OSM-0638, fresh Setup PIN
  `123456`), the gated hardware tests passed on `05a4f55-dirty`:
  `tests/firmware_nearby_test.py`
  (`OSM_HARDWARE_NEARBY_TEST=1 OSM_BLE_NAME=OSM-0638 OSM_PORT=/dev/ttyACM0`)
  1/1 in 91.52 s (real `0xFE10`/`0xFE11` responder: status-only
  PENDING/denials, prompt/approve, six-digit code, `EXISTS` duplicate,
  terminal-slot reuse, malformed/padding/self rejections, pending ATT busy,
  requester disconnect prompt clear, locked unreachable, created-only
  cleanup), and `tests/firmware_webapp_test.py` 1/1 in 27.81 s (Companion BLE
  proxy bridge pairing approval, diagnostics, TOTP provisioning, encrypted
  hardware-to-web queue and web-to-hardware decrypt/ACK chat, host unpair,
  locked BLE stop/disconnect; SD-chip assertion conditional for a cardless
  board). Cross-connection slot coexistence and the initiator central path
  remain two-adapter/two-board manual checks; the battery-experiment board
  was untouched (UART only). Physical touch on the same bench board also
  exposed repeated key clicks in the event-driven ST7123 path: LVGL event
  mode resumes its read timer while pressed, and reads between touch reports
  were treated as releases. `osm_board_touch.c` now latches the last report
  unless `With Coord` is set (with a 100 ms stale fallback), and the rebuilt
  dev firmware (`7699db1-dirty` plus the fix, 1,701,152 B / `0x19f520`) was
  verified on the bench lock screen with single-tap, hold, and backspace
  checks. Locally signed production firmware compiles with
  NimBLE central/observer/GATT-client roles at 1,445,888 B (`0x161000`;
  1,441,792 B / `0x160000` unsigned + 4 KiB signature, 651,264 B / `0x9f000`
  ~31.1% free; not flashed, no eFuses burned; `.osmfw` 1,446,144 B).
- **Previous locked-state/power validation (pre-nearby tree):** QEMU passed
  128/128 checks across 3 boots (47 + 69 + 12) in 121.1 s (`RESULT:PASS
  pass=128 fail=0`) with the locked boot transport-stopped guard, injected
  locked input ignored and legacy locked-inbox processing on unlock; app
  934,176 B (`0xe4120`, 114,400 B / `0x1bee0`, ~10.9% free). GCC `-fanalyzer`
  (`tools/ci/static_analysis.py`) passed over 66 first-party simulator + 25
  firmware C sources with 0 findings. `./dev test standard --no-build` passed
  all 12 groups on that tree: tooling 25 (16.0 s), Node 47 (0.6 s),
  bridge 7 (2.6 s), builtin 100 + 33 screenshots (4.9 s), touch 62 (188.0 s),
  storage 20 (19.9 s), firmware_update 14 (22.5 s), fuzz 5 (14.5 s), FIDO2 29
  (32.1 s), E2E 20 (29.5 s), webui 29.3 s (18 UI flows + 7 TOTP/QR flows +
  `pwa-webui`), authsite 3 (4.1 s). `./dev test asan --no-build` passed in
  289.6 s: builtin 100, touch/Home 40 in 146.67 s, 4 critical E2E in 19.46 s,
  firmware_update 14 in 25.48 s, fuzz 5 in 15.10 s, storage 20 in 26.21 s,
  FIDO2 29 in 38.98 s. Hardware on the working-tree dev build
  (`d1701f8-dirty`, 1,653,616 B, no eFuses burned, production never flashed):
  - `firmware_features_test.py`: 3/3 passed in 220.13 s on the locked-state
    build, asserting `LOCK_STATE` `locked=1,sd=0,transport=0` / unlock
    `sd=1,transport=1`, BLE `running=0`, screen-off `CMD:TOUCH_STATE`
    `smart_wake=1,low_power=1` and `low_power=0` after a synthetic-tap wake,
    plus existing clock/Change PIN/timeout/capacity/lock-warning coverage
    (physical GPIO47 Smart Wake/light-sleep wake still requires a bench tap;
    battery-only sleep duty is measured separately).
  - `firmware_webapp_test.py`: 1/1 passed in 33.06 s, including lock stopping
    transport/SD/BLE, proxy disconnect, browser unlock/connection guidance,
    local queue retention, console unlock + BLE reconnect + delivery, unpair
    and cleanup.
  - `firmware_ota_test.py`: 1/1 passed in 684.09 s (11:24), transfer+install
    278.9 s (`ota_1 -> ota_0`) and 278.5 s (`ota_0 -> ota_1`) on the
    1,653,760 B working-tree image; after each OTA or reset boot the board
    verified locked (`transport=0,sd=0`, BLE stopped), unlocked via console,
    reconnected BLE proxy, confirmed boot/HELLO/unpair. The subsequent final
    1,653,616 B image (shorter stop-poll failure-path code) was reflashed and
    passed a 6-cycle lock/unlock BLE stress smoke + final locked-state check.
  - `firmware_storage_test.py`: 1/1 passed in 25.89 s; `firmware_recovery_test.py`
    non-destructive test 1/1 passed in 68.27 s (1 skipped without
    `OSM_HARDWARE_RECOVERY_ERASE=1`); `usb_composite_hardware_test.py`: 6/6
    passed in 91.65 s (1,653,616 B image stream 20.32 s,
    stream+verify/install 21.24 s, 76.0 KB/s, plus a locked-USB test asserting
    FIDO HID gets no reply while locked, CDC binary-frame newline/CMD payloads
    are discarded without executing, and unlock restores FIDO; leaves board in
    USJ mode).
  - `hardware_power_fault_test.py`: with the bench Li-ion battery connected,
    a VBUS cut only disconnects/re-enumerates USB without resetting the MCU,
    so the hub cold-power-cut cases cannot run in that configuration; the
    one-shot inactivity timeout test passed and the destructive ERASE case
    skipped. The 10/10 snapshot run above remains the last completed full
    power-cut matrix (battery-free bench condition).
  - Non-power-loss reset paths: along with the standard/features/storage/OTA/
    USB suites' `CMD:RESET` software resets (including mid-OTA transfer and
    post-install confirmation) and `firmware_recovery_test.py`'s Task WDT
    panic resets, a JTAG/OpenOCD reset (`halt`, `reset halt`, `resume`) on the
    locked board rebooted cleanly to `reset=Software` (uptime 13) with PIN/
    lock state preserved, hosts/contacts/messages 0, `sd=0`, `transport=0`,
    BLE `running=0`, `crash_count=0`, `safe_mode=0`, and USJ console
    responsive. This is still not equivalent to sudden VBUS loss during
    flash writes.
  - Earlier benchmark state after the 0.6.2 flash/smoke: USJ mode
    (`CMD:USB_STATE` active=0, one_shot=0, armed=0), locked on `LOCK`
    (`LOCK_STATE` locked=1, pin=1, corrupt=0, inbox=0, failed=0, cooldown=0,
    hosts=0, contacts=0, messages=0, `sd=0`, `transport=0`; BLE
    `running=0`), `app_used=1,653,616 B`, slot `ota_0`, battery
    95% / 4156 mV, `crash_count=0`, `safe_mode=0`, default 20 s / 60 s
    timeouts; no eFuses burned and production never flashed. Screen-off
    touch Smart Wake/low-power state was verified earlier in the same runs.
- **Not executed / remaining gaps:** production eFuse/Secure Boot/flash-
  encryption provisioning and production hardware sample acceptance;
  production-key package installation and DLE/2M hardware timings; forced-
  rollback hardware fixture and production-provisioned downgrade refusal;
  exhaustive power-cut injection at every save/format point; charger
  status/current and charge characterization (ES3C35P has no charger signal;
  the 30 h battery-only UART suite measured locked/off light-sleep duty,
  brightness currents and voltage drift in §5.1); coulomb-counter validation
  of production locked/off and active-radio runtime; physical GPIO47 touch wake from
  light sleep (wake harness uses synthetic touch; low-power state handoff is
  asserted); QEMU locked/receive tests inject through app callbacks rather
  than exercising transport TX/ACK frames end-to-end; firmware ASan/UBSan and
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
