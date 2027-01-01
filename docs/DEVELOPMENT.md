# Development Guide

For usage instructions see [`USER_GUIDE.md`](USER_GUIDE.md); for system and
security diagrams see [`ARCHITECTURE.md`](ARCHITECTURE.md).

Everything in this repository is driven by one executable at the repo root:

```bash
./dev --help
```

It wraps simulator builds, the web companion session, tests (including
sanitizers and ESP32-S3 QEMU), firmware builds/flashing, and USB-JTAG
debugging. No scripts need to be assembled by hand.

## One-time setup

```bash
# 1. Initialize the LVGL submodule if you cloned without --recurse-submodules
./dev setup submodules

# 2. Check compiler, SDL2, Node, ESP-IDF, OpenOCD/GDB, QEMU, USB rules
./dev doctor

# 3. Linux only: install the ESP32-S3 USB-Serial/JTAG udev rule (one sudo)
./dev setup udev
```

`./dev doctor` auto-detects the local ESP-IDF v5.5.5 install and toolchains
(`~/opt/esp-idf-v5.5.5` and `~/opt/esp-idf-tools`, or `IDF_PATH` /
`IDF_TOOLS_PATH`) and a local SDL2 prefix at `~/opt/sdl2`. If a required
dependency is missing it prints the exact fix.

`./dev setup udev` installs `tools/udev/99-osm-esp32s3.rules` to
`/etc/udev/rules.d/99-osm-esp32s3.rules` and reloads udev. The rule grants
`plugdev` access and systemd `uaccess` to Espressif VID `303a` PIDs `1001`
(USB-Serial/JTAG) and `1002` for the `/dev/ttyACM*` serial port and USB
device node used by OpenOCD, plus PID `8053` (USB-OTG composite) for its
`/dev/ttyACM*`, `/dev/hidraw*` and `/dev/input/event*` nodes. Replug the
board's USB-C cable after adding the rule. `./dev setup udev --dry-run`
prints the exact commands if you prefer to run them manually.

## Simulation workflow

### Build the simulator

```bash
./dev build                 # default: TCP simulator -> osm/build/
./dev build debug asan ble  # debugging, sanitizers, BlueZ BLE
./dev build firmware        # ESP-IDF dev firmware -> firmware/build/
./dev build --clean sim     # wipe and reconfigure a build directory
```

Build variants live side by side:

| Variant | Directory | Purpose |
|---|---|---|
| `sim` | `osm/build/` | TCP simulator used by tests and the web bridge |
| `debug` | `osm/build-debug/` | full `-g` debug build for GDB |
| `asan` | `osm/build-asan/` | AddressSanitizer + UBSan |
| `firmware` | `firmware/build/` | ESP-IDF v5.5.5 dev build (no eFuse burn) |

Both simulator and firmware builds run `tools/ci/write_build_id.cmake` through
a custom target on every build to refresh `osm_build_id.h` (git short hash
plus `-dirty`) used by `version.c`. The header is rewritten only when its
content changes, so HEAD/dirty changes update diagnostics and OTA metadata
without a full CMake reconfigure or rebuild; unchanged builds do not recompile
`version.c`.

### Launch the complete interactive experience

```bash
./dev up
```

Starts two simulators (Alice on the first free port in 19200–19209, Bob on the
next), the local web companion bridge (default `http://127.0.0.1:8787/`), opens
the web app in your browser when a desktop session is available, and follows all
logs in the foreground. Press **Ctrl+C** to stop everything cleanly.

Useful variations:

```bash
./dev up --reset              # wipe simulator data and start at first-run Setup
./dev up --count 3            # Alice, Bob, Carol
./dev up --detach             # background session; then ./dev status / logs / down
./dev up --headless --no-open # no windows; drive via tests/bridge only
./dev up --no-web             # simulators only
./dev up --port-base 19204    # explicit TCP port range
./dev up --web-port 8899      # explicit web port (must not equal a simulator port; incompatible with --no-web)
```

Commands for a background (or any) session:

```bash
./dev status
./dev logs alice -n 80
./dev logs -f                 # follow all logs with prefixes
./dev down
```

Runtime data and logs live outside the repo under
`/tmp/osm-dev-$UID/` (override with `OSM_DEV_STATE_DIR`):

```
/tmp/osm-dev-$UID/
├── session.json                    # active session PIDs/ports
├── devices/alice/                  # osm_data.img, device_root.bin, device_clock.json, sdcard/, screenshots/
├── devices/bob/
├── logs/alice.log, bob.log, web.log
└── test-runs/latest/               # test logs + generated screenshots
```

Device state persists between `./dev up` runs, including the PIN, contacts,
paired hosts, persisted screen timeout settings and the clock offset/timezone
override in `device_clock.json` (manual Date & Time changes, the Settings →
TIME UTC offset editor and host `OSM:TIME` sync survive simulator restarts,
matching firmware NVS `osmclock`).
A malformed or out-of-range `device_clock.json` is ignored on load; save
failures log `Could not persist clock state`/timezone without changing the
in-memory clock. Use `--reset` (or delete `/tmp/osm-dev-$UID/devices/`) for a
brand-new Setup flow.

### Simulated end-to-end walkthrough

1. On Alice and Bob, tap **Generate Keypair**, then **Continue**, and set a
   6–12 digit PIN (confirm it) on each simulator.
2. In the web app, click **Pair** next to each simulator. Approve the
   **Pair new host?** prompt on the simulator touchscreen.
3. On Alice add contact **Bob**: pass `OSM:KEY:` ciphertext through the web
   queue/your channel to Bob's simulator, assign the pending key on Bob, then
   complete the exchange.
4. Compose on either simulator; recipient-tagged `OSM:MSG:` envelopes appear
   in that device's web **Queue**. Copy the ciphertext into the other browser's
   **Send** tab to deliver it to the destination simulator.
5. Lock a simulator (**Device & Hosts → Settings → Lock now** or **Auto-lock** presses),
   verify the lock screen (`Locked - connections off`), try a wrong PIN,
   inspect cooldown feedback, confirm the web session disconnects/refuses
   local connections and keeps its queued envelope locally, then unlock with
   the PIN and confirm the transport/SD recover and the web app reconnects and
   delivers the queued envelope.
6. Rename the device, change the active host, add a second host, and unpair
   from either side; inspect **Diagnostics** and **Outbox** from the Device tab
   of Device & Hosts (or tap the status-bar outbox badge to review/drop queued
   envelopes).
7. microSD emulation lives in each device's `sdcard/` directory
   (`osm_messages.dat`). Delete/corrupt it or set `OSM_SD_DISABLE=1` to verify
   internal fallback; reboot and confirm the authenticated revision wins.
8. Exercise **Device & Hosts → Settings → RESET → Erase all data**: Cancel
   leaves contact/host/outbox state and the microSD card intact; confirming on
   the desktop simulator erases `osm_data.img` and exits cleanly, and the next
   launch shows fresh Setup with no contacts/hosts/outbox (the desktop
   simulator generates a new random device ID). On firmware the MAC-derived
   device ID persists; it erases the `storage` partition and NVS then restarts
   to Setup; eFuse keys and the microSD card are untouched. An interrupted
   firmware erase leaves an NVS pending marker and finishes on next boot.
9. Corrupt-vault recovery is reproducible in the simulator: run
   `CMD:TEST_CORRUPT:data_contacts.json` (desktop test hook writing garbage to
   that LittleFS file), restart, and attempt unlock with the PIN. The device
   stays locked and shows **Erase and recover** (hiding PIN entry);
   `CMD:RECOVERY_STATE` reports `available=1,storage=1`; cancel leaves data
   intact, while confirming erases `osm_data.img` and restarts to fresh Setup.
10. Desktop-only persistence rollback hook:
    `CMD:TEST_FAIL_STORAGE:data_lock.json:write:io` arms one lock-config save
    failure (`CMD:OK:test_fail_storage`), so the next Change PIN save returns
    an error and restores the previous salt/nonce/wrap/iterations/failure
    state before a retry succeeds (see `tests/ui_touch_test.py`). Use
    `CMD:TEST_FAIL_STORAGE:<file>:<write|remove|read|any>:<io|nospc>[:skip[:count]]`
    to compose up to four storage rules and `CMD:TEST_FAIL_STORAGE:CLEAR` to
    reset them. `CMD:TEST_FAIL_SEND:<0|1>` injects outbound send failure for
    pairing-rollback tests, and `CMD:TEST_REMOVE:<file>` deletes a device- or
    vault-tier file for missing-file fail-closed fixtures.

The same full UX is exercised automatically by `./dev test ui` (touch UI +
browser) and `./dev test standard` (plus protocol E2E).

### Single simulator and GDB

```bash
./dev run --name Alice --port 19200
./dev run --data-dir /tmp/my-device --reset
./dev run --ble                 # BlueZ BLE simulator
./dev run --asan                # sanitizer build

./dev debug                     # GDB with osm/build-debug/secure_communicator
./dev debug --break send_reply_cb   # stop at a function and run
./dev debug --port 19205 --name Debug
```

`./dev run` uses `/tmp/osm-dev-$UID/run` unless `--data-dir` is given. The
simulator itself also supports `--help`, `--version`, `--data-dir`, `--port`,
`--name`, `--zoom` and `--test` (see `osm/README.md` for the `CMD:` test/
introspection protocol and widget names).

### Simulator environment hooks

| Variable | Effect |
|---|---|
| `OSM_SIM_BINARY` | Override simulator binary used by Python test helpers (sanitizer runs) |
| `OSM_SCREENSHOT_DIR` | Redirect touch/browser test screenshots (default `tests/screenshots/` (gitignored)) |
| `SDL_VIDEODRIVER=dummy` | Headless SDL (tests and `--headless`) |
| `OSM_AUTO_PAIR=1` | Test-only auto-approve pairing |
| `OSM_AUTO_UNLOCK_PIN=123456` | Test-only create/unlock vault with PIN |
| `OSM_SD_DISABLE=1` / `OSM_SD_ROOT=DIR` | Disable or relocate microSD emulation |
| `OSM_SIM_HID=0` | Start the desktop fake HID keyboard sink disconnected (default connected); `CMD:HID_STATE`, `CMD:HID_CONNECT:0\|1`, `CMD:HID_RESET` inspect/control it |
| `OSM_BATTERY_PERCENT=0..100` / `OSM_BATTERY_MV=2500..4600` | Simulator battery telemetry override for status-bar/web tests; the desktop HAL uses the same Li-ion curve as firmware, and `OSM_BATTERY_MV` alone derives percent from the curve |
| `OSM_SCREEN_POWER=1` | Enable shared display dim/off state machine on the simulator (no physical backlight) |
| `OSM_SCREEN_DIM_MS` / `OSM_SCREEN_OFF_MS` | In-memory simulator timeout overrides applied after persisted `data_device.json` `screen_dim_ms`/`screen_off_ms` (defaults 20 s / 60 s; accepted ms 100..86400000, off >= dim, off bumped if below dim). They are not persisted; outside tests the Settings SCREEN TIMEOUT buttons drive the persisted values |
| `OSM_FW_PROMPT_TIMEOUT_MS` / `OSM_FW_RECV_TIMEOUT_MS` / `OSM_FW_TRANSFER_TIMEOUT_MS` | Override firmware-update prompt (120 s), receive-inactivity (30 s) and absolute transfer (900 s) timeouts in desktop tests |
| `OSM_PEER_SCAN_MS` / `OSM_PEER_RESPONSE_TIMEOUT_MS` / `OSM_PEER_PROMPT_TIMEOUT_MS` / `OSM_PEER_RESULT_MS` | Override nearby-exchange scan (30 s), initiator response wait (36 s), responder prompt (30 s) and failure-result auto-dismiss (10 s) timers in desktop tests (100..600000 ms) |
| `OSM_FIDO_BLE_RX_TIMEOUT_MS` | Override the BLE FIDO partial multi-fragment reassembly inactivity timeout (default 5000 ms; accepted 50..60000 ms) in desktop tests |
| `OSM_OTA_SLOT_SIZE` | Override desktop update slot size limit (default 2 MiB) |
| `OSM_OTA_FAIL_BEGIN` / `OSM_OTA_FAIL_FINISH` / `OSM_OTA_FAIL_COMMIT` | Inject desktop OTA HAL failures at begin/finish/commit |
| `OSM_OTA_FAIL_WRITE_AT` | Inject a desktop OTA write failure at the given byte offset |
| `OSM_FUZZ_SEED` / `OSM_SOAK_ITERS` | Deterministic fuzz seed and reconnect/fuzz soak iterations for `tests/fuzz_soak_test.py` |

Desktop simulator clock offset/timezone persists in `device_clock.json` in the
device data directory (`{"offset":...,"tz_min":...,"tz_set":...}` written via
temp file+rename; load validates offset ±4,102,444,800 s, timezone ±840 min
and `tz_set` 0/1, ignoring malformed/out-of-range JSON; epoch save failures
log `Could not persist clock state` without changing the in-memory epoch, and
failed timezone override saves restore the previous override and log
`Could not persist timezone override`). Device & Hosts → Settings → TIME
exposes the stored offset and its `UTC+`/`UTC-` + `HH:MM` editor; Save
persists via `app_set_utc_offset_minutes()` and rolls back on failure.
`CMD:DIAG` JSON includes `screen_dim_ms`/`screen_off_ms`.
Desktop-only test hooks include
`CMD:TEST_FAIL_STORAGE:<file>:<write|remove|read|any>:<io|nospc>[:skip[:count]]`
(arms up to four secure-storage write/remove/read failure rules,
`CMD:OK:test_fail_storage`; `CMD:TEST_FAIL_STORAGE:CLEAR` clears them),
`CMD:TEST_FAIL_SEND:<0|1>`, `CMD:TEST_REMOVE:<file>`,
`CMD:TEST_CORRUPT:<file>`,
`CMD:TEST_WRITE:<file>:<b64url>` (writes base64url content to a device-tier OSM2
fixture file, e.g. a `data_device.json` missing a current-writer field or a
low-iteration `data_lock.json`) and `CMD:RECOVERY_STATE`. Nearby-exchange
simulator hooks are `CMD:PEER_STATE`, `CMD:PEER_SIM_FOUND:<name>:<rssi>[:<complete>]`,
`CMD:PEER_SIM_SCAN_DONE`,
`CMD:PEER_SIM_PEER:<status>:<name>:<id>:<b64pub>`,
`CMD:PEER_SIM_REQUEST:<name>:<id>:<b64pub>`, `CMD:PEER_SIM_RESPONSE`,
`CMD:PEER_SIM_FAIL:<connect_fail>:<ready_fail>`,
`CMD:PEER_SIM_DISCONNECT:initiator|requester`,
`CMD:PEER_SIM_RSSI:<idx>:<rssi>`,
`CMD:PEER_SIM_NAME:<idx>:<name>:<complete>`, `CMD:PEER_SIM_REQLINK:<0|1>`,
`CMD:PEER_SIM_RESP_FAIL:<0|1>`, `CMD:PEER_SIM_LINK_LOST`, and
`CMD:SIM_IDLE:<ms>`.

## Testing

```bash
./dev test                    # default "standard" suite set
./dev test --list             # show suites and groups
./dev test quick              # tooling + node + bridge + built-in + FIDO2
./dev test ui                 # built-in + touch + browser UI
./dev test all                # standard + ASan/UBSan + QEMU firmware
./dev test e2e --keep-going   # run remaining suites even if one fails

# CI static analysis over first-party simulator and firmware C sources
./dev build sim && python3 tools/ci/static_analysis.py --scope simulator
./dev firmware build && python3 tools/ci/static_analysis.py --scope firmware
```

| Suite | Coverage |
|---|---|
| `tooling` | 44 tests (`tests/dev_tool_test.py` + `tests/ble_session_test.py`): CLI, simulator CLI, session lifecycle/ownership/race and start-lock, web-port validation, USB tty scanning/dynamic candidates and identity-pinned console wait, read-only hardware-console query retry after dropped response, udev rule, firmware helpers/flash/probe cache, QEMU marker counts/extra-args, `.osmfw` tools including explicit `--key-file` precedence, release tag/version guard and notes, release catalog builder (including mandatory `SHA256SUMS`, pagination, token-authenticated API asset downloads with cross-host redirect auth stripping, header SHA-512/size/OTA-slot validation and atomic out-dir/publication guards), signing-key PEM secret redaction, shared output guards protecting `.git`/root entries, symlink-rejecting static web/firmware staging guards, static-analysis helpers, docs/version snapshot consistency, generated build-identity header updates (unchanged identity preserves header mtime; tracked edits add `-dirty`), and host tests for BLE session/MTU/generation/interval policy, transport-qemu, debug response buffer, low-power stats and USB-mode watchdog boundary races |
| `node` | 57 tests: 41 protocol/transport (incl. ACK-after-acceptance/rollback/ordering, old-link cleanup, shared-GATT replacement, Web Serial shutdown barriers, mid-envelope send cancellation, deferred disconnect final-batch delivery, deliberate-close cancellation, post-disconnect message ignore, and host-name all-space/lone-surrogate rejection) + 7 firmware-package/catalog + 9 TOTP/RFC/QR unit tests (incl. invisible leading-space title rejection) (`node --test protocol.test.mjs firmware.test.mjs totp.test.mjs`) |
| `bridge` | 9 local bridge HTTP API tests (static allowlist, validation, origin/host checks, session cap, overflow) |
| `builtin` | 100 built-in simulator checks + 33 screenshots, size/set persistence validation |
| `touch` | 103 tests: 57 touch-driven device UI suites (all screens/flows + unified 12-hour clock/Date & Time entry + host-sync/wake dirty-edit guard and restart persistence + Settings TIME UTC offset row/modal sign+HH:MM edit, validation, cancel, host-sync refresh of unedited modal/preservation of unsaved modal edits, and restart persistence + Change PIN validation/cooldown/reboot persistence/failed-save rollback + storage-failure rollback and visible feedback for contact add/delete/device name/brightness/timeouts/conversation delete + send/rename/assign rollback fail-closed + complete-exchange contact-save-first ordering and rollback fail-closed + pending-key locked-inbox unlock opening Assign Key + incoming pending-key modal/draft/dirty-time preservation + blank/short-unlock local validation + pending-key Dismiss Key rollback/refill + persisted screen timeout settings and dim/off/wake transitions + lock attempt warnings/cooldown countdown/reboot/expiry/recovery + capacity visibility for contacts/messages/outbox/hosts/pending keys/legacy locked inbox/passwords/authenticator + locked transport/SD stop+restore/legacy inbox fixture + brightness + screen power + erase-all-data/recovery erase + tap release/slop guard + safe-mode Retry/erase) + 3 Home launcher (tiles/swipe/clock/badge/modal blocking) + 16 nearby exchange (initiator scan/list/connect/back/cancel/Home swipe + responder approve/deny/status-only responses/duplicates/EXISTS/pending-key prompt/suffixes/self/malformed/storage rollback/stale Assign Key row/rollback and cleanup reload fail-closed/requester-disconnect approval/prompt-generation guard/publish-failure rollback/local-only fallback/pending-key and pending-contact reconciliation + pending key during scan/prompt/result preserves nearby flow and safety code + scan/response/prompt timeout/connect/service/disconnect/link-lost failures + contacts-full/lock/restart + RSSI/name updates during held touch and scan completion + modal/keyboard/Setup/unprovisioned busy + pairing-busy/firmware-update-busy/screen-off wake + auto-lock not postponed + passive-wake rate limit + result persistence/auto-dismiss) + 9 password-manager (UI/HID ASCII validation/RAM wipe/entry resume/lock-wipe + encrypted data) + 9 TOTP authenticator/protocol/data/RFC/entry-resume/lock-wipe + protocol v2 (3) + USB CDC client/multiplexer (6) suites |
| `storage` | 40 tests (`tests/storage_data_test.py`): multi-chunk OSM2 roundtrip/SD adoption, tamper/truncate/append/reorder rejection, `.tmp`/`.bak` handling, corrupt device/host/legacy locked-inbox fail-closed behavior, missing device/hosts records fail-closed, required current-writer device fields and KDF-iteration floor fail-closed, JSON escaping/Unicode/control roundtrips, lock pending-save/clean-unlock skip, contact delete rollback and reload-fail-closed RAM wipe, inbound message rollback fail-closed, pairing/host-rename rollback and pairing reload fail-closed, unprovisioned Setup pairing/auth rejection, setup rollback/fail-closed, locked-inbox clear/partial-trim fail-closed, locked-inbox handler fail-closed halting and preserving remaining entries, outbox persist-routing-before-send, and outbox reassignment across write failure |
| `firmware_update` | 20 signed firmware update protocol/security/UI tests (`tests/fw_update_test.py`, including binary window pipelining/client isolation, frame-gap rejection, duplicate-offset/mid-transfer lock abort, host unpair/replacement prompt/transfer abort and result cleanup, hidden/installed reboot-failure session cleanup, approval/mid-transfer low-battery refusal, whole-KB progress, and pairing/FIDO/nearby prompt mutual exclusion) |
| `fuzz` | 5 deterministic parser/protocol/random-header/stream-frame/TOTP-URI fuzz, reconnect soak and lock-cooldown persistence tests |
| `e2e` | 25 consolidated TCP protocol / adversarial / lock / SD integration tests (locked boot/device unreachable, transport/SD stop+restore, explicit eject preserved, legacy locked inbox, Companion guidance, stale auth nonce expired response, send without valid peer key fails closed, low-order X25519 key rejection, invalid-UTF-8 message drop) |
| `fido2` | 41 FIDO2/U2F tests (`tests/fido2_test.py`): CTAP2 clientPIN/UV protocol 1/2, retry/lockout/power-cycle rules, malformed `pinHashEnc` not consuming retries, credential management (command `0x0A` only; `0x41` returns `INVALID_COMMAND` `0x01`; RP-restricted tokens), reserved `u2f:` CTAP2 RP prefix rejection, multi-account picker, counter-store separation, mandatory missing-counter fail-closed, PIN-save storage fault, reset credential-first order preserving PIN/credentials on failed credential save, host/local reset failure and PIN-modal storage-error refresh, corrupt PIN/counter fail-closed behavior, Security Key UI (host CM refresh/stale-modal close, blank/short current PIN without retry, delete by credential ID), pairing/FIDO/firmware-update prompt and update result-modal mutual exclusion, nearby success-code retention, BLE reassembly timeout and malformed-start partial discard, and prior protocol/crypto/CTAPHID/BLE framing/UP-prompt coverage |
| `webui` | Playwright browser flows against live simulators (pairing, messages, stale bridge-refresh discard, failed device-switch selection/draft rollback, in-flight send draft preservation/double-click dedupe, signed firmware update with final-ACK cancel removal, unpair concurrency guard, Authenticator provisioning/QR including pending-send form lock, late QR-decode discard and invalid-QR input preservation) plus `pwa-webui`: `companion-app/tests/pwa_test.py` (prints `PWA TEST PASSED` on success) covering manifest link/three icon entries and `any`/`maskable` purposes, service-worker registration/shell cache boundary (version read dynamically from `sw.js`), stalled shell-request/body timeout fallback to cache, HTTP-error cache fallback, runtime shell fetch bypassing cacheable HTTP headers (`cache: no-store`), offline reload with localStorage queue, catalog-refresh network update and package passthrough, version bump/cache invalidation and blocked/unavailable service workers |
| `authsite` | Local password/TOTP/WebAuthn test site browser flows with Playwright virtual authenticator (`tests/auth_site_test.py`) |
| `asan` | ASan/UBSan build: built-in + touch/Home + storage + critical SD/lock/validation E2E subset + firmware update + fuzz + FIDO2 |
| `qemu` | Real ESP-IDF firmware boot/storage/lock/protocol tests on ESP32-S3 QEMU |

Groups: `quick` (tooling/node/bridge/builtin/fido2), `ui` (builtin/touch/webui),
`standard` (tooling/node/bridge/builtin/touch/storage/firmware_update/fuzz/
fido2/e2e/webui/authsite), `all` (standard + asan + qemu).

0.7.5 validation: `./dev test standard --no-build` passed all 12 groups
(tooling 44 in 7.07 s, Node 57 in 0.5 s, bridge 9 in 2.70 s, builtin 100 + 33
screenshots in 4.3 s, touch 103 in 248.27 s, storage 40 in 46.81 s,
firmware_update 20 in 31.89 s, fuzz 5 in 14.17 s, FIDO2 41 in 39.31 s, E2E 25
in 29.08 s, webui 39.4 s, authsite 3 in 2.69 s); `./dev test asan --no-build`
passed in 395.8 s (builtin 100, touch/Home/Nearby 76 in 200.16 s, storage 40
in 63.31 s, 4 critical E2E in 17.83 s, firmware_update 20 in 36.44 s, fuzz 5
in 14.98 s, FIDO2 41 in 48.41 s); GCC `-fanalyzer` passed 69 simulator + 28
firmware sources with 0 findings; QEMU fresh-config passed 128/128 checks
across 3 boots (dev app 1,720,336 B / `0x1a4010`; QEMU app 957,424 B /
`0xe9bf0`, 91,152 B / `0x16410` ~8.7% free). Hardware validation on the dev
firmware build `695c2d3` passed features 3/3 in 240.21 s, BLE nearby
responder 2/2 in 144.80 s (including BLE rename/GAP refresh), USB composite
6/6 in 93.38 s (including malformed CDC frame-header resync; USB OTA
1,720,336 B, `max_frame=1024`, `window=32768`, stream 21.20 s,
stream+verify/install 22.12 s, 75.9 KB/s) and the two-board dual nearby tests
3/3 in 119.95 s (with `OSM_SERIAL_A=...06:38`, `OSM_SERIAL_B=...F3:BC`),
leaving both boards locked with PIN `123456`; see HARDENING.md.

Recorded 0.6.2 validation results below are snapshots of the validated
working tree for dev build `d1701f8-dirty` (1,648,592 B / `0x1927d0`, signed
production 1,380,352 B / `0x151000`), not current-tree measurements.
The 0.6.2 validation on the dev build (`d1701f8-dirty`,
1,648,592 B / `0x1927d0`): `./dev test standard --no-build` passed all 12 groups (tooling
25 in 5.35 s, Node 47 in 0.5 s, bridge 7 in 2.58 s, builtin 100 + 33 screenshots
in 5.0 s, touch 62 in 194.81 s, storage 20 in 21.97 s, firmware_update 14 in
23.56 s, fuzz 5 in 14.74 s, FIDO2 29 in 31.89 s, E2E 20 in 26.39 s, webui 20.5 s
[18 UI flows + 7 TOTP/QR flows + `pwa-webui`], authsite 3 in 2.83 s).
`./dev test asan --no-build` passed in 287.8 s (builtin 100, touch/Home 40 in
147.49 s, storage 20 in 29.58 s, 4 critical E2E in 16.67 s, firmware_update 14
in 26.61 s, fuzz 5 in 15.60 s, FIDO2 29 in 38.13 s). Extended 120-iteration
fuzz soak (`OSM_SOAK_ITERS=120`, 5 passed each): seed `0x5eed` 17.27 s normal
and 18.08 s under ASan/UBSan; seed `0xC0FFEE` 17.31 s normal. GCC `-fanalyzer`
static analysis: 66 first-party simulator + 25 firmware sources, 0 findings.
QEMU (earlier 0.7.1-era working tree): 128/128 checks across 3 boots in 121.1 s
(`RESULT:PASS pass=128 fail=0`; 47+69+12), app 934,176 B (`0xe4120`,
114,400 B / `0x1bee0`, ~10.9% free in its 1 MB factory slot); the historical
0.6.2 release snapshot was 125/125 in 74.5 s with app 934,240 B (`0xe4160`).
Earlier validation with the direct nearby BLE exchange feature and bug-hunt
fixes (dev firmware 1,700,752 B / `0x19f390`, QEMU 943,408 B / `0xe6530`):
`./dev test standard --no-build` passed all 12 groups (tooling 25 in 5.7 s,
Node 47 in 0.4 s, bridge 7 in 2.8 s, builtin 100 + 33 screenshots in 4.4 s,
touch **73 passed in 207.14 s** including `tests/ui_nearby_test.py` 11 passed
in 21.55 s, storage 20 in 18.9 s, firmware_update 14 in 21.4 s, fuzz 5 in
14.3 s, FIDO2 29 in 30.9 s, E2E 20 in 27.1 s, webui 23.5 s [18 UI flows + 7
TOTP/QR flows + `pwa-webui`], authsite 3 in 2.9 s). The nearby suite also
passed 11/11 under the ASan/UBSan build (`osm/build-asan`, 23.80 s);
`./dev firmware qemu-test` passed **128/128** checks across 3 boots
(`RESULT:PASS pass=128 fail=0`); GCC `-fanalyzer` passed over **68**
simulator + **26** firmware first-party sources with 0 findings; the locally
signed production build compiles with NimBLE roles at 1,445,888 B
(`0x161000`; not flashed, no eFuses burned). On a second ES3C35P dev board
(OSM-0638, current dev build `05a4f55-dirty`, fresh Setup PIN `123456`),
gated `tests/firmware_nearby_test.py` passed 1/1 in 91.52 s and
`tests/firmware_webapp_test.py` passed 1/1 in 27.81 s (real BLE nearby
responder exchange plus Companion BLE pairing/diagnostics/TOTP/encrypted
bidirectional chat/unpair/locked cutoff). Gated hardware suites previously
passed on the 0.6.2 dev board (UI erase/fresh-setup 2/2 in 53.29 s, features
3/3 in 200.42 s, storage 1/1 in 18.56 s, web-app E2E 1/1 in 45.25 s,
auth-site BLE 3/3 in 57.96 s, BLE HOGP HID keyboard 1/1 in 29.92 s, USB
composite 5/5 in 72.29 s, power-fault 10/10 in 360.63 s, recovery +
safe-mode erase 2/2 in 104.46 s, signed BLE OTA 1/1 in 701.34 s). Detailed
hardware coverage and final bench state are in
[`HARDENING.md`](HARDENING.md) and the hardware sections below.

Companion browser suites can also be run directly:

```bash
SDL_VIDEODRIVER=dummy uv run --with playwright --with pynacl --with pillow \
    --no-project python companion-app/tests/ui_test.py
SDL_VIDEODRIVER=dummy uv run --with playwright --with cryptography --with pillow \
    --no-project python companion-app/tests/totp_ui_test.py
uv run --with playwright --with pynacl --no-project \
    python companion-app/tests/pwa_test.py          # also runs via ./dev test webui (pwa-webui)
```

Each run writes logs and screenshots under
`/tmp/osm-dev-$UID/test-runs/<timestamp>/` (symlinked as `latest/`) so tests do
not dirty the local `tests/screenshots/` directory. Build directories are updated
incrementally unless `--no-build` is passed. Sanitizer runs use the
`osm/build-asan/` binary and disable leak checking for SDL/LVGL process
teardown (`ASAN_OPTIONS=detect_leaks=0`) while keeping UBSan fatal.

## Continuous integration

`.github/workflows/ci.yml` runs on pushes to `master`/`main` and `v*` tags,
pull requests and `workflow_dispatch`:

- `web`: stages the fourteen static app files (including `totp.js`,
  `manifest.webmanifest`, `sw.js`, `icons/icon-192.png`,
  `icons/icon-512.png` and vendored `vendor/jsQR.js`/license) + runs Node
  protocol/firmware/TOTP/QR tests and bridge API tests.
- `simulator`: runs `./dev test quick storage firmware_update fuzz`, then
  `python3 tools/ci/static_analysis.py --scope simulator --build-dir osm/build`
  (real `-c` compilation with GCC `-fanalyzer` over the first-party simulator
  C sources; `-fsyntax-only` is not used because it skips the analyzer).
- `firmware`: builds ESP-IDF v5.5.5 dev firmware, runs
  `python3 tools/ci/static_analysis.py --scope firmware --build-dir firmware/build`
  over the first-party firmware C sources, stages images and packs
  `osm_firmware-dev.osmfw` with the checked-in dev key; when
  `OSM_PRODUCTION_SIGNING_KEY` (Secure Boot v2 PEM) is set it also builds and
  stages production firmware, and when `OSM_FW_SIGNING_KEY` (Ed25519 seed hex)
  is set it packs `osm_firmware-prod.osmfw` after checking the app descriptor
  version/secure version.
- `release` (`v*` tags): `tools/ci/make_release.py` requires the tag to match
  `vMAJOR.MINOR.PATCH` and equal the repo `VERSION` before writing assets,
  notes and `SHA256SUMS`, adds the FIDO `OSMFIDO 1` erase/re-provision upgrade
  note, publishes the GitHub Release, then dispatches `catalog.yml` on the
  default branch.
- `.github/workflows/catalog.yml` (master/main push + dispatch): stages the
  static app, runs `tools/ci/build_release_catalog.py` to list stable GitHub
  Releases (`vX.Y.Z`, non-draft/non-prerelease), download each
  `osm_firmware-<profile>.osmfw`, require the release `SHA256SUMS` asset and a
  matching checksum entry for every package, verify its header (board,
  version, SHA-512 of the image, nonzero image size within the 2 MB OTA slot),
  copy it under `firmware/releases/<tag>/` and atomically replace
  `firmware/manifest.json` (schema 2, newest release first; failed refreshes
  leave the previous catalog intact), then deploys GitHub Pages. The Companion App's **Check latest** flow lists all stable
  releases for the device's board/update key and defaults to the newest; local
  and owner-signed custom builds still use **Choose file**. GitHub release
  asset downloads do not send CORS headers, so the Pages workflow makes
  same-origin copies. Drafts/prereleases and unreleased master builds are not
  shown; the newest 20 stable releases are kept.

`.github/workflows/soak.yml` runs the fuzz/soak suite every 6 hours and on
demand with `OSM_SOAK_ITERS=120` and a rotating deterministic seed. Production
builds compile and sign binaries only; they never burn eFuses. See the README
CI / CD section for details and secrets. Local pre-flight checks:

```bash
python3 tools/ci/stage_web.py --out /tmp/osm-site
uv run --with pynacl --no-project python3 tools/ci/pack_firmware.py \
    --profile dev --image firmware/build/osm_firmware.bin --out /tmp/osm-dev.osmfw
python3 tools/ci/make_release.py --tag v0.2.0 --staged /tmp/stage --out /tmp/release
python3 tools/ci/build_release_catalog.py --releases-file /tmp/releases.json \
    --out-dir /tmp/site/firmware   # usually invoked by catalog.yml with GITHUB_TOKEN
```

## ESP32-S3 hardware development

### What the USB-C port gives you

The ES3C35P's USB-C connector is wired to the ESP32-S3 native USB PHY
(GPIO19/20), shared by two firmware modes:

- **USB-Serial/JTAG** (`303a:1001`, dev default): firmware flashing
  (`esptool`/`idf.py flash`), serial console/monitor (`idf.py monitor`), and
  **JTAG debugging** via OpenOCD's `board/esp32s3-builtin.cfg` using the
  chip's built-in USB-JTAG adapter.
- **USB-OTG composite** (`303a:8053`, TinyUSB): CDC-ACM OSM protocol (Web
  Serial), HID keyboard and FIDO HID. Dev firmware enters it for one boot via
  a one-shot NVS flag armed from the debug console or
  `tools/osm_dev/usb_mode.py`; early boot consumes the flag so any reset or
  the host-inactivity timeout returns to USB-Serial/JTAG. Production builds
  set `CONFIG_OSM_USB_OTG_DEFAULT_ON=y` and boot composite every time. The
  composite holds NO_LIGHT_SLEEP while active. See
  [`USB_OTG_COMPOSITE.md`](USB_OTG_COMPOSITE.md) for descriptors, framing,
  recovery and hardware tests.

Development firmware permits JTAG. Production builds intentionally disable
JTAG/ROM download through eFuse policy, so USB-Serial/JTAG workflow applies to
dev boards only.

### Check readiness

```bash
./dev firmware doctor
```

Verifies ESP-IDF, Xtensa GCC/GDB, OpenOCD + `esp32s3-builtin.cfg`, QEMU,
`plugdev` membership, the udev rule, enumerated `303a:1001` USB device,
`/dev/ttyACM*` permissions and the dev `sdkconfig`. Without a board connected it
reports a warning and exits 0; once the board is plugged in, both the USB node
and serial port should show `rw`.

If the board is not enumerating, verify a data-capable USB-C cable and run
`lsusb | grep -i 303a`; hold **BOOT** (GPIO0), tap **RESET**, release **BOOT**
to force ROM download mode.

### One-shot USB-OTG composite (dev bench)

```bash
./dev firmware flash                 # ensure the composite-capable dev build is flashed
python3 tools/osm_dev/usb_mode.py status
python3 tools/osm_dev/usb_mode.py arm --seconds 300 --yes
lsusb | grep 303a                    # expect 303a:8053 OSM Security Key + /dev/ttyACM*
# NO_LIGHT_SLEEP is held while OTG owns the PHY; timeout/reset returns to USJ
python3 tools/osm_dev/usb_mode.py cancel            # only while still in USJ mode
```

Arming writes the one-shot NVS flag and resets the board. The device remains
reachable on `/dev/ttyACM*` as a CDC serial port for OSM protocol/Web Serial
tests, and dev builds also expose the `CMD:` debug console multiplexed on that
CDC stream; the USB-Serial/JTAG console is unavailable during that boot.
If the host stops USB/CDC/HID activity for the timeout (or the device resets),
early boot clears the flag and the next boot returns to USB-Serial/JTAG with
the PHY mux restored to USJ. If the board becomes unreachable, hold BOOT + tap
RESET for ROM download mode and reflash dev firmware. Never enable
`CONFIG_OSM_USB_OTG_DEFAULT_ON` on a dev board without a recovery path.

Automated composite hardware suite (arms a one-shot boot itself if the board is
in USJ mode; covers protocol v2 pairing/auth, TOTP provisioning, FIDO HID
against the local auth test site, HID keyboard output and real-image signed
OTA):

```bash
OSM_HARDWARE_USB_TEST=1 uv run --with pytest --with pyserial --with pynacl \
    --with cryptography --with pillow --with bleak --with pyusb --no-project \
    pytest tests/usb_composite_hardware_test.py -q -s
```

BLE host protocol / auth-site hardware tests and the local web test site are
documented in [`AUTH_TEST_SITE.md`](AUTH_TEST_SITE.md). Unit test
`tests/usb_cdc_client_test.py` runs in the standard touch suite.

### Switchable hub power control and power-fault tests

The bench Plugable USBC-HUB7BC exposes two cascaded VIA Labs hub stages per USB
speed (`2109:2817` USB2, `2109:0817` USB3). Its physical port VBUS is cut only
when PORT_POWER is cleared on both controllers of the matched hub stage, so
`tools/osm_dev/usb_power.py` resolves the board's hub/port from sysfs and
toggles the pair. The board's rail capacitors keep it alive for ~3 s after
VBUS drops; `cycle` defaults to a 6 s off window for a real power-on reset.
Install the hub udev rule once (user in `plugdev`):

```bash
sudo tee /etc/udev/rules.d/99-usb-hub-power.rules >/dev/null <<'EOF'
SUBSYSTEM=="usb", ATTR{idVendor}=="2109", ATTR{idProduct}=="2817", MODE="0660", GROUP="plugdev", TAG+="uaccess"
SUBSYSTEM=="usb", ATTR{idVendor}=="2109", ATTR{idProduct}=="0817", MODE="0660", GROUP="plugdev", TAG+="uaccess"
EOF
sudo udevadm control --reload-rules
sudo udevadm trigger --action=change --subsystem-match=usb
```

```bash
# List every attached OSM board with its tty, USB serial and hub port:
uv run --with pyusb --no-project python3 tools/osm_dev/usb_power.py list
# Target one board when two are attached (tty, USB serial or sysfs devpath):
uv run --with pyusb --no-project python3 tools/osm_dev/usb_power.py status --tty /dev/ttyACM1
uv run --with pyusb --no-project python3 tools/osm_dev/usb_power.py cycle \
    --serial CC:68:C7:8D:F3:BC
# Explicit hub/port works while that port is powered off (e.g. 1-1.3 port 3).
uv run --with pyusb --no-project python3 tools/osm_dev/usb_power.py status \
    --hub-path 1-1.3 --port 3
# With two OSM boards attached, status/off/on/cycle without a target errors
# instead of guessing. With one board attached, auto-detection still works.
uv run --with pyusb --no-project python3 tools/osm_dev/usb_power.py cycle
OSM_HARDWARE_POWER_FAULT_TEST=1 OSM_BOARD_SERIAL=CC:68:C7:8D:F3:BC \
    OSM_BLE_NAME=OSM-F3BC uv run --with pytest --with pyserial \
    --with pynacl --with cryptography --with pillow --with bleak --with pyusb \
    --no-project pytest tests/hardware_power_fault_test.py -q -s
# Also cut power during the in-app factory erase and PIN vault creation
# (destructive; ends by provisioning the board again with PIN 123456):
OSM_HARDWARE_POWER_FAULT_TEST=1 OSM_HARDWARE_POWER_FAULT_ERASE=1 \
    uv run --with pytest --with pyserial --with pynacl \
    --with cryptography --with pillow --with bleak --with pyusb \
    --no-project pytest tests/hardware_power_fault_test.py -q -s
```

Current-tree note: with a Li-ion battery connected, cutting VBUS through the
hub disconnects/re-enumerates USB without resetting the MCU, so the
cold-power-cut tests require the battery-free bench condition documented in
the test docstring. A battery-attached current-tree attempt passed the
one-shot inactivity timeout test but could not exercise true power loss
(skipped the ERASE-gated test); the full 10/10 and recovery/erase runs below
are 0.6.2 release snapshot hardware results.

The power-fault suite verifies one-shot inactivity timeout recovery (30 s
minimum), cold power-cycle recovery from composite mode, cutting power
mid-OTA over BLE and USB composite (running slot and host records remain
intact), power cuts after the final image ACK (verify/commit) and after package
commit (bootloader boots and confirms the new slot on the cold boot),
persisted PIN-cooldown survival across a cold power cut, power loss during a
pairing prompt, TOTP entry persistence, and with
`OSM_HARDWARE_POWER_FAULT_ERASE=1` interrupted factory-erase boot recovery and
interrupted PIN-setup recovery (the test completes normal Setup and unlock
afterwards, restoring PIN `123456`). Only run it with the battery disconnected
(or on a board whose 3.3 V rail drops with VBUS). Final 0.6.2 run: **10 passed
in 360.63 s (6:00)** (9 tests without the destructive ERASE gate), leaving the
board provisioned locked with PIN `123456`; final board state after the last
UI erase/re-provision is recorded in `HARDENING.md`.

### Build, flash, monitor

```bash
./dev firmware build              # dev profile -> firmware/build/osm_firmware.{bin,elf}
./dev firmware flash --monitor    # incremental build, auto-detect port, flash, monitor
./dev firmware monitor            # reopen monitor (Ctrl+] exits)
./dev firmware flash-monitor
./dev firmware size               # idf.py size breakdown
./dev firmware erase --yes        # erase entire flash (app + NVS + LittleFS), no fuses
./dev firmware menuconfig         # interactive menuconfig for the dev build
```

`--port /dev/ttyACM0` overrides auto-detection. Without `OSM_PORT`, `./dev`
and the hardware harness resolve the USB-Serial/JTAG tty from sysfs VID/PID
`303a:1001/1002` (not merely the first `/dev/ttyACM*`) and report every
detected OSM port when none is usable; `tools/osm_dev/hw_ui.py` retries opens
with the stored VID/PID/serial/interface identity so a renamed `/dev/ttyACM*`
after reset/re-enumeration is reopened automatically. The first flash over a different
firmware image should be followed by a physical USB-C unplug/replug: the LCD
reset is tied to `CHIP_PU`, and a USB reset alone can leave the panel dark.
Later reflashes work without replugging. Normal flash writes bootloader,
partition table, otadata and app but preserves NVS/LittleFS; `./dev firmware
erase --yes` runs `idf.py erase-flash` and erases the whole flash (app + NVS +
LittleFS), without touching eFuses (reflash firmware afterwards). On a booted
device the UI **Device & Hosts → Settings → RESET → Erase all data** erases the
`storage` partition and NVS, including dev root/clock, and restarts to Setup;
neither path removes eFuse keys.

### Debug touch console (dev builds only)

The same USB-C port exposes the ESP32-S3 USB-Serial/JTAG console (UART-like
stdin/stdout) on `/dev/ttyACM0`. Dev builds enable `CONFIG_OSM_DEBUG_UI` by
default; `sdkconfig.production.defaults` and `sdkconfig.qemu.defaults`
explicitly disable it, and the debug source is compiled only for dev builds.
It never burns fuses and must not be enabled in production images.

While enabled, `firmware/main/debug_ui.c` creates a synthetic LVGL pointer
input device and reads line-oriented commands from stdin. Commands are queued
to an LVGL timer so taps, long-presses, swipes and their UI callbacks execute
on the LVGL task with the same stack and timing path as real touch input.
Responses start with `CMD:` and can be interleaved with normal ESP_LOG lines;
`debug_ui.c` retries response writes across transient USB-Serial/JTAG
disconnect windows, and `tools/osm_dev/hw_ui.py` retries idempotent read-only
queries if a response is still dropped.
In a one-shot USB-OTG composite boot the same commands are multiplexed on the
OSM CDC interface (dev builds only): the host sends plain `CMD:...\n` lines and
receives plain `CMD:...\n` replies, while protocol frames still start with
their `0x00` length byte. `tests/usb_cdc_client.py` (`CdcMuxSocket`) separates
the two streams and `tools/osm_dev/hw_ui.py` exposes `RemoteDebugUi` over it,
so composite-mode unlock, pairing/FIDO/update prompt approval and UI tests run
automatically without the USB-Serial/JTAG console.

| Command | Effect / response |
|---|---|
| `CMD:PING` | `CMD:PONG:debug_ui:<build-id>` |
| `CMD:HELP` | one-line command list |
| `CMD:TAP:x:y` | press + release tap at panel coordinates (`0..319`, `0..479`) |
| `CMD:TOUCH_DOWN:x:y`, `CMD:TOUCH_MOVE:x:y`, `CMD:TOUCH_UP` | raw gesture primitives (callout, slide-to-correct, drag) |
| `CMD:LONGPRESS:x:y[:ms]` | hold at point for 650 ms by default (100-5000 ms) |
| `CMD:SWIPE:x1:y1:x2:y2[:steps[:step_ms]]` | interpolated swipe, default 8 steps x 8 ms |
| `CMD:TAP_OBJ:name`, `CMD:TAP_KEY:key` | resolve a named widget or keyboard key, then tap its centre |
| `CMD:FIND_NAME:name`, `CMD:FIND_SUB:q`, `CMD:FIND:text` | `CMD:RECT:cx:cy:x1:y1:x2:y2` or `CMD:ERR:not_found` (hidden objects excluded) |
| `CMD:KEYPOS:key` | keyboard key rectangle by legend (`a`, `1`, `Shift`, `Space`, `BKSP`, `ENTER`, ...); on the scrambled PIN keypad digits resolve to their current scrambled slots |
| `CMD:TEXT:name` | textarea/label/button text (`CMD:TEXT:...`) |
| `CMD:UI_STATE` | `CMD:UI:screen=...,keyboard=...,ta=...,text=...,modals=...,locked=...,busy=...,busy_pct=...` |
| `CMD:LOCK_STATE` | lock/PIN/corrupt/legacy-inbox/failed/contacts/messages/identity/hosts/connected_hosts/cooldown plus `sd` mounted and `transport` running flags |
| `CMD:IDENTITY` | device identity public key (`CMD:IDENTITY:<base64>`) |
| `CMD:PBKDF2_KAT` | Run PBKDF2-HMAC-SHA512 known-answer vectors plus a timed 96,000-iteration KDF (`CMD:PBKDF2_KAT:vectors_ok=1,bench_ok=1,ms=<n>`) |
| `CMD:ADD_CONTACT:<name>:<status>:<pubkey>` | test setup: add contact (status `0` pending sent, `1` pending received, `2` established) |
| `CMD:SEND:<name>:<text>` | encrypt and queue a message to an established contact |
| `CMD:RECV_COUNT:<name>` | count received messages for a contact (`CMD:OK:recv_count:<name>:<n>`) |
| `CMD:DELETE:<name>` | delete a contact, its messages, and its queued outbound envelopes |
| `CMD:PEER_STATE` | nearby exchange initiator/prompt/candidate state (`CMD:PEER:state=...,prompt=...,prompt_status=...,candidates=...,scanning=...,result=...,error=...`) |
| `CMD:PEER_SIM_RSSI` / `CMD:PEER_SIM_NAME` / `CMD:PEER_SIM_REQLINK` / `CMD:PEER_SIM_RESP_FAIL` / `CMD:PEER_SIM_LINK_LOST` / `CMD:SIM_IDLE` | nearby test hooks (strict full-string integer/0/1 validation, percent-escaped name/result fields): update a candidate's RSSI/name/name-complete flag in place, toggle simulated responder requester-link liveness, inject final response publication failure, inject a host link-lost/reset event, and age the auto-lock idle origin for auto-lock tests |
| `CMD:LOCK` | lock the device (PIN vault must exist) |
| `CMD:UNPAIR_ALL` | remove all paired host records (`CMD:OK:unpair_all`) |
| `CMD:SIM_BATTERY:<0-100|off>` | Desktop simulator-only battery override (overrides env, refreshes telemetry; `off` clears the override); used by mid-transfer low-battery OTA test |
| `CMD:STATE` | one-line state summary with contacts/hosts/outbox/active host/storage flags and battery (`contacts=...,battery_pct=...;contact:...;host:...;outbox:...`) |
| `CMD:BATTERY` | `CMD:BATTERY:valid=0/1,pct=<0-100>,mv=<millivolts>` (forces a fresh ADC read) |
| `CMD:SD` | `CMD:SD:mounted=0/1,total=<bytes>,free=<bytes>` |
| `CMD:POWER` | `CMD:POWER:state=on/dim/off,level=<effective 0..100>,set=<configured 5..100>,dim_ms=...,off_ms=...,supported=0/1,overlay=0/1` (effective active timeouts from persisted settings or runtime override) |
| `CMD:POWER:BRIGHTNESS:<5..100>` | Persist and apply active brightness (`CMD:OK:brightness:<pct>`, out-of-range -> `CMD:ERR:brightness_range`) |
| `CMD:POWER:ON`, `CMD:POWER:DIM`, `CMD:POWER:OFF` | Force display state (`CMD:OK:power:<state>`) |
| `CMD:POWER:TIMEOUT:<dim_ms>:<off_ms>` | Runtime-only screen dim/off timeout override for hardware tests (`100..86400000`, `off_ms >= dim_ms`); does not persist, so next boot/read uses `data_device.json` persisted settings |
| `CMD:PM` | `CMD:PM:ok=1,max_mhz=160,min_mhz=80,light_sleep=1` (ESP-IDF PM configuration) |
| `CMD:PM:STATS`, `CMD:PM:RAW` | Parsed PM lock/time-in-mode statistics or raw `esp_pm_dump_locks` output (dev PM profiling) |
| `CMD:TOUCH_STATE` | ST7123 present/Smart Wake/low-power/INT level/registers/max-touches/read result |
| `CMD:LP:STATS`, `CMD:LP:RESET`, `CMD:LP:TEST:<ms>`, `CMD:LP:RESULT`, `CMD:LP:CLEAR` | Dev low-power bench light-sleep counters/self-test result (`CONFIG_PM_LIGHT_SLEEP_CALLBACKS`; `LP:TEST` reboots and stores result in NVS) |
| `CMD:FW_STATE` | Firmware-update engine state (`state=...` (7 pre-erase), `received` durable bytes, `queued` ring bytes, `size`, `window`, `max_frame`, `version`, `build`, `error`) |
| `CMD:BLE_STATE` | NimBLE session diagnostics (`running=0/1`, `transport=0/1`; per used slot `s<i>:h=<conn_handle>,g=<generation>,mtu=<att_mtu>,sub=,rdy=,fd=<fast_desired>,fa=<fast_applied>,pi=<params_initialized>,pr=<params_requested>,pf=<params_fast>,link=`) |
| `CMD:USB_STATE` | USB mode state (`active`, `one_shot`, `timeout_s`, `armed`) |
| `CMD:USB_OTG:<30..3600>` / `CMD:USB_OTG:CANCEL` | Arm one-shot USB-OTG composite for N seconds then reset / clear a pending flag |
| `CMD:DIAG` | `CMD:DIAG:<json>` snapshot (heap/PSRAM/reset reason/SD/battery/screen/`screen_dim_ms`/`screen_off_ms`/configured brightness/`screen_level`/board/OTA support/slot/update key/crash guard; forces a fresh battery read) |
| `CMD:RESET` | reply `CMD:OK:reset` (USJ: fsync + 500 ms; composite debug mux: flush `tud_cdc_write_flush()` + 500 ms), then `esp_restart()` (does not erase storage; use Settings → RESET → Erase all data for a full wipe) |
| `CMD:TEST_HANG[:ms]` | Dev-only deliberate hang: block the subscribed LVGL task (default 10 s, range 6-60 s) without replies so the 5 s Task WDT panics/resets; used by `tests/firmware_recovery_test.py` to exercise crash counter/safe mode |
| `CMD:BUSY`, `CMD:RESET_BUSY` | last busy-overlay telemetry (`shows`, `max_pct`, label, duration) and stats reset |

`CMD:TAP` and `CMD:TOUCH_*` behave like real touches: while the display is
fully off the first touch wakes it and is consumed; `CMD:TAP_OBJ` and
`CMD:TAP_KEY` first wake the screen so named-widget automation keeps working
after an idle timeout. Dev firmware builds hold automatic light sleep off while
a USB host is attached (`CONFIG_USJ_NO_AUTO_LS_ON_CONNECTION=y`) so this
console remains responsive; on battery/unplugged the lock is released and
automatic light sleep resumes when the screen is off.

`ui_busy_show()` / `ui_busy_show_progress()` / `ui_busy_progress()` feed the
debug telemetry so a host can confirm the progress overlay appeared and moved
during PIN-vault work without looking at the panel (the overlay reports 100%;
see `HARDENING.md` for the measured hardware PBKDF2 and unlock times).

Low-power bench measurements use the dev-only `low_power.c` commands
(`CMD:PM:STATS`, `CMD:LP:TEST:<ms>`, `CMD:LP:RESULT`, etc.) described in
[`../firmware/README.md`](../firmware/README.md#power-management-and-screen-timeout).
Normal dev boards hold `CONFIG_USJ_NO_AUTO_LS_ON_CONNECTION` so USB-Serial/JTAG
stays usable; the bench-only `sdkconfig.lptest.defaults` overlay disables that
guard (and arms recovery reboot timers) to observe automatic light sleep while
USB is attached, so a bench build may need a physical USB replug afterwards.
Never layer it into normal dev or production builds. Use
`./dev firmware monitor` and type `CMD:...` lines directly, or drive the board
from a script with the stdlib helper:

```bash
python3 tools/osm_dev/hw_ui.py state
python3 tools/osm_dev/hw_ui.py tap-obj lock_pin_input
python3 tools/osm_dev/hw_ui.py type 123456
python3 tools/osm_dev/hw_ui.py tap-obj unlock_btn
python3 tools/osm_dev/hw_ui.py busy
python3 tools/osm_dev/hw_ui.py cmd 'CMD:UI_STATE'
```

The helper mirrors the simulator's touch helpers (`tap_obj`, `open_textarea`,
`type_text`, `key_pos`, `find_rect`, `text`, `ui_state`, `touch_down/move/up`,
`swipe`, `long_press_obj`) and adds `power()` (parses `CMD:POWER` state/level/
timeouts/overlay) and `tap_obj_scroll()` (scrolls a flex panel until a named
widget fits the visible viewport before tapping it, used for Settings rows
such as `change_pin_btn` and timeout buttons). Hardware UI tests use it directly:

```bash
# Queries only (no destructive boot flow)
OSM_HARDWARE_UI_TEST=1 uv run --with pytest --no-project \
    pytest tests/firmware_ui_test.py -v

# Full fresh-setup flow: rebuilds dev firmware, erases NVS/LittleFS (no eFuses),
# flashes, then drives setup/PIN mismatch/large scrambled PIN keypad/PIN
# progress/keyboard callout/contact long-press+swipe delete/PIN unlock
# progress, ending on the lock screen with PIN 123456 set.
OSM_HARDWARE_UI_TEST=1 OSM_HARDWARE_UI_ERASE=1 \
    uv run --with pytest --no-project pytest tests/firmware_ui_test.py -v
```

`OSM_PORT=/dev/ttyACM0` overrides port auto-detection (otherwise the
VID/PID-matched USJ tty is reopened dynamically after resets). Hardware
mutating commands use an 8 s response timeout so occasional LittleFS/SD card
write stalls do not fail the harness. If the console does not answer
`CMD:PING`, rebuild with `./dev firmware build --fresh-config` so the new
Kconfig symbol is applied. Final 0.6.2 run on the dev board (build
`d1701f8-dirty`, 1,648,592 B, no fuses burned): 2 passed in 53.29 s; PBKDF2
known-answer `vectors_ok`/`bench_ok`, 96,000-iteration bench 2,295 ms, hardware
KDF ~2.3 s, unlock ~3.1 s.

Reset/persistence hardware test (provisioned board, non-destructive to existing
data; creates and removes `ResetPeer`, resets twice, verifies locked-boot,
vault restore, and deletion persistence; 0.6.2 snapshot run 1 passed in
18.56 s, current-tree locked-state build passed 1/1 in 25.89 s; leaves
unlocked Contacts):

```bash
OSM_HARDWARE_STORAGE_TEST=1 uv run --with pytest --no-project \
    pytest tests/firmware_storage_test.py -v
```

Feature UI and work-queue hardware tests (`tests/firmware_features_test.py`,
3 tests; provisioned board; leaves the board locked with the original PIN and
UTC offset restored, default 20 s / 60 s timeouts restored, temporary contacts
deleted and lock failure counter cleared). The original test covers Home launcher tiles,
Security Key screen, Password Manager create/edit/HID-stub feedback/persistence/
delete and TOTP local add/lock/unlock/delete. The two work-queue tests cover:
12-hour Date & Time entry and status/Home/lock display across reset; Settings
TIME UTC offset view/edit (`UTC-06:30`) with persistence across reset and
restoration of the original offset; persisted timeout buttons driving
dim/off/wake over the overlay; Change PIN mismatch, wrong current (failure
counter), success, reboot unlock with the new PIN and old-PIN rejection;
Device/Diagnostics capacity rows and near-full/full warnings; plus
lock-screen attempt warnings (1-4 failures), 5th-attempt
cooldown countdown, typing/correct-PIN rejection during cooldown, immediate
countdown at boot after reset, expiry warning (`5 failed attempts - next wrong
PIN waits 60s`), unlock recovery and clean re-lock. They also assert the
locked-state power cutoff (`LOCK_STATE` `sd=0,transport=0`, BLE stopped,
`CMD:TOUCH_STATE` Smart Wake/low power with INT wake, screen-off light sleep)
and that unlock restores `sd=1,transport=1` and BLE advertising. 0.6.2
snapshot run: 3 passed in 200.42 s; current-tree locked-state build passed
3/3 in 220.13 s (leaves the board locked with original PIN and default 20 s / 60 s
timeouts restored, temporary contacts deleted and failure counter cleared):

```bash
OSM_HARDWARE_FEATURES_TEST=1 OSM_PORT=/dev/ttyACM0 \
    uv run --with pytest --with pyserial --no-project \
    pytest tests/firmware_features_test.py -v
```

Nearby-exchange responder hardware test (`tests/firmware_nearby_test.py`,
gated by `OSM_HARDWARE_NEARBY_TEST=1`; requires the peer GATT service in the
flashed dev firmware and a host BlueZ adapter; drives the board's
`0xFE10`/`0xFE11` service with the real 104-byte peer wire frame, approves and
denies on the touch UI, checks duplicates/self rejection/locked BLE
unreachability, removes temporary contacts and leaves the board locked on its
original PIN; restart/`CMD:SYNC` or recreate the OS BLE bond if a full-chip
erase removed the board-side bond before connecting):

```bash
OSM_HARDWARE_NEARBY_TEST=1 OSM_PORT=/dev/ttyACM0 \
    uv run --with pytest --with pynacl --with bleak --no-project \
    pytest tests/firmware_nearby_test.py -v
```

Two-board Nearby hardware test (`tests/firmware_nearby_dual_test.py`, gated by
`OSM_HARDWARE_NEARBY_DUAL_TEST=1`) drives both real boards over their
USB-Serial/JTAG consoles: board A's NimBLE central initiates against board B's
real `0xFE10`/`0xFE11` GATT responder, covering real scan/connect/request,
on-device Deny, Approve with matching six-digit codes on both screens, contact
commit/status, duplicate `EXISTS` without a prompt, hub power-cycle tests
(responder power cut while its prompt is pending plus both-board persistence
after a successful exchange), and cross-connection slot coexistence (host
BlueZ and board A hold simultaneous connections to board B; both per-
connection responses remain independently readable):
```bash
OSM_HARDWARE_NEARBY_DUAL_TEST=1 \
OSM_SERIAL_A=CC:68:C7:8D:F3:BC OSM_SERIAL_B=CC:68:C7:8D:06:38 \
    uv run --with pytest --with pyserial --with pyusb --with bleak \
    --no-project pytest tests/firmware_nearby_dual_test.py -v
```
Both boards must be battery-free/USB-powered on the switchable hub for real
power cuts; pass `OSM_PORT_A`/`OSM_PORT_B` instead of serials if desired.
`usb_power.py list` shows attached boards, ttys, serials and hub ports, and
`--tty`/`--serial`/`--devpath` selects a target when two boards are attached.

The console reports textarea contents (including PIN entry) and widget state
over USB and is intended only for development boards; dev builds also leave
JTAG and the NVS device root available. Production config disables it and
compiles `debug_ui.c` out entirely.

### Hardware web-app E2E (BLE proxy + browser)

`tools/osm_dev/ble_tcp_proxy.py` exposes the board's real BLE GATT peripheral
as a virtual local simulator endpoint (`127.0.0.1:19200-19209`). Fragment
frames written over TCP are forwarded to the BLE RX characteristic and TX
notifications are returned as framed fragments. Because it looks like a local
simulator to `companion-app/run_local.py`, the actual static Companion web app
runs unchanged in Chromium against real hardware (the sidebar labels it
`OSM simulator :<port>`).

`tests/firmware_webapp_test.py` drives the full browser → bridge → BLE →
firmware path while approving pairing on the real touchscreen through the
debug console:

```bash
OSM_HARDWARE_WEBAPP_TEST=1 uv run --with pytest --with playwright \
    --with pynacl --with cryptography --with bleak --no-project \
    pytest tests/firmware_webapp_test.py -v
```

It verifies pairing approval, hardware diagnostics in the Device tab
(firmware/build/PSRAM/flash/LittleFS/battery), encrypted Authenticator TOTP
provisioning from the Companion app with live on-device code verification and
touch-screen deletion, device→web queue metadata + clipboard copy, web→device
encrypted message delivery/decrypt/ACK, unpair from the web app removing the
hardware host, and locking the board: the transport/SD stop (`LOCK_STATE`
`sd=0,transport=0`, BLE `running=0`), the BLE proxy disconnects, the browser
shows the locked/unlocked guidance and queues locally with no pairing prompt,
and after console unlock + BLE reconnect the queued envelope can be delivered.
It leaves the board locked and cleans up its test contact and TOTP entry.
Current-tree locked-state build passed 1/1 in 33.06 s (0.6.2 snapshot run:
45.25 s); the bench CSR/BlueZ link
was OS-bonded, and full-chip/erase removes the board-side bond, so recreate it
before BLE tests. The board must already be provisioned with PIN + identity
(`OSM_HW_PIN` defaults to `123456`); `OSM_BLE_NAME` defaults to `OSM-F3BC`. The
test does not modify NVS/LittleFS flash layout.

### Hardware signed-update OTA E2E (BLE, browser, real slots)

`tests/firmware_ota_test.py` drives the same browser → bridge → BLE → firmware
path through the real signed-update engine using the current dev build
(`firmware/build/osm_firmware.bin`) and real Ed25519 `.osmfw` packages. It is
gated and slow on BLE 4.0 hardware:

```bash
OSM_HARDWARE_OTA_TEST=1 OSM_PORT=/dev/ttyACM0 \
    uv run --with pytest --with playwright --with pynacl --with cryptography --with bleak \
    --no-project pytest tests/firmware_ota_test.py -v -s
```

It covers browser-side image-hash/board guards; device prompt metadata plus
device denial and web cancellation; device-side bad signature, package/image
metadata mismatch and invalid ESP image rejection over real BLE; a reset
mid-transfer leaving the running slot selected (rebooted board locks/stops
BLE, the test reopens the console, verifies `transport=0`/`sd=0`, unlocks and
waits for the BLE proxy to reconnect); and full signed updates across both A/B slots
(`ota_0` → `ota_1` → `ota_0` in the final run) through the web app, including
automatic reboot, boot confirmation surviving a further `CMD:RESET`, and
authenticated reconnection with the stored host token after each locked boot
is unlocked. It leaves hosts removed and the board unlocked. The firmware
requests a 7.5 ms connection interval and
LE 2M PHY during the transfer, restores 80-120 ms after failures, and raises
the absolute transfer budget to 15 minutes (30 s receive inactivity still
aborts stalls). On the BLE 4.0 CSR adapter used for final 0.6.2 bench tests,
the 1,648,592 B dev image (`d1701f8-dirty`) started on `ota_0` (fw 0.6.2) and
completed the two signed transfers in 277.7 s and 279.9 s (~5.9 KB/s; whole
two-way test 701.34 s / 11:41); a modern DLE/2M adapter should be substantially
faster. Current-tree locked-state build passed 1/1 in 684.09 s (11:24) (run on the
preceding 1,653,760 B working-tree image; final 1,653,616 B smoke-tested with
6 lock/unlock cycles), with transfer+install 278.9 s (`ota_1 -> ota_0`) and
278.5 s (`ota_0 -> ota_1`) and lock/unlock+BLE-reconnect after every reset. The board
must be running the dev firmware with the debug console and already
provisioned with PIN `123456` (`OSM_HW_PIN` override).

For simulated firmware nodes + the simulated web app, `./dev test webui`
already runs the equivalent Playwright flow against two live simulators
through `companion-app/run_local.py` and `tests/osm_touch_helpers.py`, along
with the TOTP/QR browser flow and `pwa-webui`
(`companion-app/tests/pwa_test.py`: manifest link/three icon purposes, stalled
shell-request timeout cache fallback, offline shell reload, cache
boundary/versioning and blocked-service-worker tolerance).

### Local password/TOTP/WebAuthn test site

BLE HOGP keyboard notifications are exercised by
`OSM_HARDWARE_BLE_HID_TEST=1 uv run --with pytest --with bleak --with pyserial
--with pillow --with cryptography --no-project pytest
tests/ble_hid_hardware_test.py -q` (board in USJ mode, Password Manager field
sent over the real HID Report notify characteristic and decoded from GATT
notifications; final 0.6.2 run 1 passed in 29.92 s).

[`AUTH_TEST_SITE.md`](AUTH_TEST_SITE.md) documents the loopback password +
TOTP + WebAuthn test harness (`tools/auth_test_site/`, also run by
`./dev test authsite`) and its hardware tests: BLE FIDO over the real GATT
service (`OSM_HARDWARE_AUTH_SITE_TEST=1 pytest tests/auth_site_hardware_test.py`;
0.6.2 release snapshot run 3 passed in 57.96 s) and USB composite
FIDO/HID/CDC/OTA/reset (`OSM_HARDWARE_USB_TEST=1 pytest
tests/usb_composite_hardware_test.py`; includes a composite-CDC debug
`CMD:RESET` test verifying the reply reaches the host before reboot, the
one-shot flag is cleared and the board returns to USB-Serial/JTAG with
lock/data state preserved). 0.6.2 release snapshot run: 5 passed in 72.29 s,
image 1,648,592 B, `max_frame=1024`, `window=32768`, USB OTA stream 20.50 s,
stream+verify/install 21.41 s, 75.1 KB/s, version 0.6.2 build `usb-hardware`,
leaves board in USJ mode; 0.6.2 results are in `HARDENING.md`. Current-tree
locked-state build passed 6/6 in 91.65 s (image 1,653,616 B, stream 20.32 s,
stream+verify/install 21.24 s, 76.0 KB/s, leaves board in USJ mode).

### Hardware watchdog, crash counter and safe-mode test

`tests/firmware_recovery_test.py` is gated by
`OSM_HARDWARE_RECOVERY_TEST=1` and uses the dev-only `CMD:TEST_HANG:10000`
command. It waits for the 5 s Task WDT panic/reset, verifies the reset reason
reported by `CMD:DIAG` (`Task WDT`) and `crash_count`, lets a healthy boot run
30 s to confirm the counter clears, then triggers three quick hangs to enter
safe mode, checks the safe screen text, taps **Retry boot**, and confirms the
counter clears without erasing storage/lock state. It also checks hardware
`heap_min >= 32 KiB` and task stack high-water marks `>= 256 B`:

```bash
OSM_HARDWARE_RECOVERY_TEST=1 OSM_PORT=/dev/ttyACM0 \
    uv run --with pytest --no-project pytest tests/firmware_recovery_test.py -v -s
```

Current-tree locked-state build passed the non-destructive test 1/1 in
68.27 s (1 skipped without the erase gate). The destructive safe-mode erase
path is also covered by the simulator
safe-mode test and shared `hal_storage_erase_all()` QEMU tests. On the bench
board it is verified with `OSM_HARDWARE_RECOVERY_ERASE=1` (with the test
file; 0.6.2 snapshot run 2 passed in 104.46 s including the non-destructive test):
the device enters safe mode via three hangs, taps **Erase all data** ->
confirm, reboots to fresh Setup with no PIN/vault, and generates a fresh
identity; then re-provision the board with
`OSM_HARDWARE_UI_TEST=1 OSM_HARDWARE_UI_ERASE=1`. This wipes internal data and
NVS (microSD/eFuse untouched).

### Real Chrome Web Bluetooth pairing

To test the actual Web Bluetooth path (no proxy/bridge), serve
`companion-app/` over `http://localhost:<port>/` (or GitHub Pages), open it in
Chrome with `--enable-experimental-web-platform-features`, click **Pair** and
select the `OSM-...` chooser entry, then approve **Pair new host?** on the
device. Successful serial logs show `BLE connect ... link=active`,
`BLE connected`, `BLE MTU`, `BLE TX subscribed`, `Client 0 connected`, and
`Paired host 'Web App'`; the browser stores the host record and shows
Connected. Test both a fresh browser profile and re-pairing in the same tab /
persistent profile after unpairing on the device (Chromium keeps delivering
notifications to the first TX characteristic wrapper across reconnects; the app
routes them to the active link). If pairing times out, the device logs
`Pairing failed: PAIR_OK2 not delivered` and keeps the prompt retryable instead
of persisting a host the browser never received a token for. Contacts still
Pending sent` contacts keep their user-facing stage (`Key queued (not sent)` /
`Sending key...` / `Waiting for key reply`), are re-emitted on
pairing/reconnect/unlock and can be resent from the Key Exchange screen; the
web app processes consecutive notifications
in order so `OSM:KEY` follows `PAIR_OK2` into the queue.

### JTAG debugging with GDB

```bash
./dev firmware gdb                # build dev firmware, start OpenOCD, stop at app_main
./dev firmware gdb --tui          # same, with GDB TUI
./dev firmware gdb --no-break     # attach without a temporary app_main breakpoint
./dev firmware gdb --no-reset     # attach without monitor reset/halt
./dev firmware gdb --elf firmware/build-prod/osm_firmware.elf
```

By default `gdb` runs an incremental dev build, starts OpenOCD in the
background with `board/esp32s3-builtin.cfg` (log in
`/tmp/osm-dev-$UID/logs/openocd.log`), connects GDB to `localhost:3333`, issues
`monitor reset halt`, sets a temporary breakpoint at `app_main`, and continues.
When you exit GDB, the OpenOCD instance it started is stopped. If OpenOCD is
already listening on port 3333 (for example from another terminal), `gdb`
attaches to it and leaves it running.

Run OpenOCD yourself for an IDE debugger or a split setup:

```bash
./dev firmware openocd --check   # verify tools/rules/board without connecting
./dev firmware openocd           # foreground OpenOCD on :3333
```

Useful GDB commands: `bt`, `info threads`, `thread 1`, `monitor reset halt`,
`thbreak send_reply_cb`, `continue`, `x/16wx &g_app.locked`.

Wiring notes: `firmware/sdkconfig.defaults` already selects
`CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG=y` and the target `esp32s3`; no extra
OpenOCD config is required. The same USB-C device provides `/dev/ttyACM0` for
`idf.py monitor` and the USB-JTAG endpoint used by OpenOCD. If a flash operation
or OpenOCD attach gets stuck, close the monitor and unplug/replug USB-C or use
BOOT+RESET to enter download mode.

### Production build check

```bash
./dev firmware build --prod --signing-key /secure/path/osm_signing.pem
```

Layers `sdkconfig.production.defaults` (Secure Boot v2, flash encryption release
mode, eFuse HMAC_UP root requirement, eFuse anti-rollback with
`CONFIG_BOOTLOADER_APP_SECURE_VERSION` matching `SECURITY_VERSION`, production
partition table at `0x10000`, production Ed25519 update pubkey via
`OSM_FW_USE_PROD_KEY`, debug UI/serial console/application logging compiled
out, stack protection per `sdkconfig.defaults`) into `firmware/build-prod/`
with `firmware/sdkconfig.prod`. The command only builds; it never burns fuses.
The merged production app uses `CONFIG_COMPILER_OPTIMIZATION_SIZE=y` (plus
USB-OTG composite and `TINYUSB_DEBUG_LEVEL=0`) and is signed at `0x151000`
(1,380,352 B; 1,376,256 B `0x150000` unsigned + 4 KiB signature), leaving
716,800 B (`0xaf000`, ~34%) free in each 2 MB ES3C35P OTA slot. The
Secure Boot-signed production image was built locally with a local signing
key (not flashed, no eFuses burned); a `.osmfw` package adds the 256-byte
header (1,380,608 B total), and CI publishes production packages only when
repository update-signing secrets are configured. The current working-tree dev
image (`d1701f8-dirty`, including locked transport/SD cutoff and screen-off
power work) is 1,653,616 B (`0x193b70`, `0x6c490` B = 443,536 B / ~21.1% free
in each 2 MB ES3C35P OTA slot); the current QEMU profile app is 934,176 B
(`0xe4120`, 114,400 B / `0x1bee0`, ~10.9% free in its 1 MB factory slot;
`CONFIG_COMPILER_OPTIMIZATION_SIZE=y` in `sdkconfig.qemu.defaults`,
regenerate stale `sdkconfig.qemu` with `--fresh-config`; 128/128 checks
(47 + 69 + 12)). CMake rejects a `--prod` configure/build unless
`CONFIG_OSM_REQUIRE_EFUSE_ROOT=y`, Secure Boot v2, release flash encryption,
anti-rollback, `CONFIG_SECURE_DISABLE_ROM_DL_MODE=y`,
`CONFIG_ESP_CONSOLE_NONE=y`, `CONFIG_LOG_DEFAULT_LEVEL_NONE=y`,
`CONFIG_COMPILER_STACK_CHECK=y`, no `CONFIG_OSM_DEBUG_UI`, and the matching
`CONFIG_BOOTLOADER_APP_SECURE_VERSION` are present. Production `.osmfw`
packages are built separately with `tools/ci/pack_firmware.py --profile prod`
using `OSM_FW_SIGNING_KEY` or `--key-file`; the script checks the signing seed
against the built-in production table (or `--update-keys-file` for custom
keys) and enforces the 2 MB ES3C35P OTA slot limit (`0x200000`). CI publishes
production `.osmfw` packages only when repository update-signing secrets are
configured. Never use the
checked-in dev key for production. Provisioning, eFuse key burning, signed updates, threat model
and first-boot acceptance are in
[`PRODUCTION_PROVISIONING.md`](PRODUCTION_PROVISIONING.md). Never commit
private signing keys or flash a production build onto a dev board.

## ESP32-S3 firmware in QEMU

Espressif's QEMU fork (`qemu-system-xtensa -M esp32s3`) is installed with ESP-IDF
tools and wired into the dev CLI. QEMU emulates the ESP32-S3 CPU, flash, NVS,
PSRAM, UART and timers, but not the ST77922/ST7123 display/touch, microSD slot or
BLE radio. The firmware therefore has a dedicated **headless QEMU test
profile** (`CONFIG_OSM_QEMU_TEST`, `firmware/sdkconfig.qemu.defaults`):

- UART0 console (QEMU does not model the USB-Serial/JTAG peripheral),
- single-core FreeRTOS and DIO flash mode for reliable QEMU SPI-flash reads,
- power management, tickless idle, ESP_PHY MAC/BB power-down and BLE modem
  sleep disabled for deterministic timing (the hardware dev/default profile
  enables 80/160 MHz DFS, automatic light sleep and BLE modem sleep),
- `partitions_qemu.csv`: 1 MB factory + two 2 MB OTA slots + 2 MB LittleFS
  at `0x620000` so QEMU exercises real A/B OTA switching, boot confirmation
  and rollback-enabled boot; the shared dev defaults enable
  `CONFIG_ESP_TASK_WDT_PANIC=y` (5 s) and cooperative `hal_cooperate()` slices,
  so the 128-check run validates PBKDF2, saves, erase/format recovery and OTA
  copying without false watchdog resets,
- `CONFIG_COMPILER_OPTIMIZATION_SIZE=y` in `sdkconfig.qemu.defaults` keeps the
  app inside the 1 MB factory partition; delete/regenerate a stale
  `firmware/sdkconfig.qemu` with `./dev firmware build --qemu --fresh-config`
  after QEMU default changes,
- headless LVGL display buffer (screens are created lazily on navigation; timers
  run) and an in-memory loopback transport harness,
- real ESP-IDF NVS + LittleFS storage backend on the emulated flash image.

Run the automated firmware test:

```bash
./dev firmware qemu-test
```

The tool builds `firmware/build-qemu/` and runs QEMU with `-m 8M` PSRAM to match
the ES3C35P's 8 MB PSRAM (ESP-IDF's default `idf.py qemu` uses 32 MB, which can
exhaust the flash MMU address range on this firmware). Each run generates a
fresh 16 MB flash image, then the firmware runs three boot phases joined by
software `esp_restart()` calls (RTC retention tracks phase/counts):

- **Phase 1 (fresh flash):** Setup screen, device ID, PSRAM/LittleFS/task
  diagnostics, RNG, X25519 encrypt/decrypt/tamper rejection, PIN vault creation,
  contact validation/storage, message encryption/revisioned save, pending key,
  device-side pairing approval, challenge-response re-auth, DIAG JSON, rename
  broadcast, `OSM:TIME` clock/timezone sync, fragmented `OSM:MSG` transmit plus
  host ACK clearing the outbox, pre-staging a legacy locked-inbox envelope via
  `locked_inbox_add()/save()` for upgrade coverage, and streaming/copying the
  running factory image into `ota_0` through the real ESP-IDF OTA HAL with
  boot-slot commit (47 phase-1 checks).
- **Phase 2 (after reboot):** boots committed `ota_0`, PIN persisted, device
  boots locked, vault absent from RAM, device-tier name/host persisted, NVS
  clock/timezone restored, transport stopped while locked
  (`transport.running=0`), injected auth/pair/DIAG/TIME/ciphertext envelopes
  are ignored with no response or ACK, wrong PIN rejected, correct PIN unlocks,
  processes the legacy locked-inbox entry, restarts the transport, original
  messages/contacts/pending key/host survive, raw storage-partition bytes
  contain no `QEMU_LOCKED_SECRET` / message/contact/device-name plaintext, real
  `hal_storage_erase_all()` leaves the entire `storage` and NVS partitions all
  `0xFF` and blank LittleFS remounts, an interrupted erase is completed by
  `hal_storage_boot_recover()`, injected partition/NVS erase failures return
  `FAILED`/false while preserving the pending marker for retry, lock-config
  save failures exercise pending-save/storage-error fail-closed persistence, a
  second real OTA copy selects `ota_1`, and `app_factory_erase()` performs a
  real erase + reboot (69 phase-2 checks).
- **Phase 3 (after app factory erase):** fresh Setup with no PIN, vault key or
  RAM state, hardware device ID and committed `ota_1` slot preserved, old
  vault/device files and NVS namespace/marker gone, no old plaintext in flash
  storage, and storage writable with a regenerated dev root (12 phase-3
  checks; 128 total).

`./dev test qemu` runs the same test as part of the test runner and archives
the log. `./dev firmware qemu` launches the QEMU image interactively (serial
console; Ctrl+C exits). `./dev firmware build --qemu --fresh-config` rebuilds
the QEMU profile from defaults if that profile's sdkconfig is stale. QEMU does not replace hardware validation for display,
touch, microSD, BLE radio behavior or production fuses; use the desktop
simulator for UI/protocol UX and the hardware checklist in
[`../firmware/README.md`](../firmware/README.md) on real boards.

## Cleanup and troubleshooting

```bash
./dev clean              # sim build dirs + runtime state/test artifacts
./dev clean --sim        # only simulator builds
./dev clean --firmware   # firmware/build*, firmware/sdkconfig*
./dev clean --state      # /tmp/osm-dev-$UID (session, data, test logs)
./dev clean --all
```

| Symptom | Fix |
|---|---|
| `No active OSM dev session` | `./dev up` first |
| Port 19200/8787 busy | `./dev up` auto-selects free ports; or pass `--port-base` / `--web-port` |
| Web app says Web Bluetooth unavailable | Local simulator mode uses the bridge and works in any Chromium browser; click Pair in the Simulator list |
| No display in SSH/CI | `./dev up --headless --no-open` or `./dev test` |
| `ESP-IDF export.sh failed` | `./dev doctor`; verify IDF tools path (`IDF_TOOLS_PATH`) |
| Permission denied on `ttyACM*`/USB | `./dev setup udev`, then unplug/replug USB-C or join `plugdev` |
| OpenOCD can't find adapter | `./dev firmware doctor`; check `lsusb` for `303a:1001`; `./dev firmware openocd --check` |
| `firmware qemu-test` times out | First run can take ~1 min to build; use `--no-build` after a successful build; ensure QEMU is installed (`./dev doctor`) |
