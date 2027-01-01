# AGENTS.md — AI Context for Offline Secure Messenger

## Repository Overview

Two-component secure messaging system:

- **OSM** — C11 firmware + desktop simulator. Shared app/UI/crypto/data/
  transport code in `osm/src/`; desktop simulator builds it with LVGL 9.4 +
  SDL2 (`osm/`); ESP32-S3 firmware builds the same code under ESP-IDF v5.5
  (`firmware/`).
- **OSM Companion** — static web app in `companion-app/` (vanilla JS/CSS, no
  build step). Uses Web Bluetooth (BLE GATT), Web Serial (USB composite CDC),
  and a local Python bridge (`companion-app/run_local.py`) to the simulator
  TCP transport. Protocol v2 encrypts pairing secrets with ephemeral P-256
  ECDH, authenticates reconnects with HMAC-SHA256 challenge-response, and
  grants an independent TOTP key. A PWA offline shell (`manifest.webmanifest`,
  `sw.js`, `icons/`) caches only versioned static shell assets in
  `osm-companion-shell-<SHELL_VERSION>` (network-first with a 3 s
  `AbortController` timeout before cache fallback; manifest declares three
  icon entries: 192 `any`, 512 `any`, 512 `maskable`; firmware
  catalog/packages, bridge `/api/*` and `localStorage` are never cached;
  `SHELL_VERSION` is manual). Published from this repo by
  `.github/workflows/ci.yml` (stages the 14 static files including `totp.js`,
  `vendor/jsQR.js`, `manifest.webmanifest`, `sw.js`, `icons/` and the signed
  firmware catalog).

Plaintext never leaves the OSM. The web app handles ciphertext envelopes
plus pairing metadata, clock sync, diagnostics, and (for the Authenticator
feature) locally parsed TOTP provisioning that is AES-256-GCM encrypted under
the paired host token before sending; pasted/QR TOTP secrets are not persisted
in the browser. Its only persistent state is
`localStorage["osm.companion.v1"]` (host identity + per-device records,
tokens, queues, diagnostics snapshot); the service worker's Cache Storage
bucket holds only the named static shell assets, not app state or firmware. At-rest storage is encrypted on-device
and on microSD; access is gated by a device PIN whose wrapped vault key is
bound to the device root secret. Development builds burn no eFuses;
factory/customer provisioning is documented in
`docs/PRODUCTION_PROVISIONING.md`. User-facing documentation lives in
`docs/USER_GUIDE.md`; architecture diagrams are in `docs/ARCHITECTURE.md`;
self-owned builds and key/eFuse ownership are covered in `docs/OWNERSHIP.md`.

## Quick Start / Cheat Sheet

```bash
# One-time setup / readiness
./dev setup submodules                 # git submodule update --init --recursive
./dev setup udev                       # Linux: install tools/udev/99-osm-esp32s3.rules (sudo; replug USB-C)
./dev doctor                           # compiler/SDL2/Node/uv/ESP-IDF/OpenOCD/GDB/QEMU/udev/board checks

# Desktop simulator (TCP default; LVGL 9.4 + SDL2; 320x480 portrait)
./dev build [sim|debug|asan|ble|firmware|all] [--clean] [--jobs N]
./dev run [--variant sim|debug|asan|ble] [--port 19200] [--name Alice] [--data-dir DIR] [--reset] [--headless]
./dev up [--count N] [--reset] [--detach] [--headless] [--no-open] [--no-web] [--web-port P] [--port-base P] [--no-build]
./dev status
./dev logs [service] [-f] [-n N]
./dev down
./dev debug [--break SYMBOL] [--port P] [--name NAME] [--data-dir DIR] [--reset] [--headless] [--no-build]

# Tests (default group: standard; logs/screenshots under /tmp/osm-dev-$UID/test-runs/latest/)
./dev test --list                      # authoritative suite/group list + descriptions
./dev test                             # standard: tooling node bridge builtin touch storage firmware_update fuzz fido2 e2e webui authsite
./dev test quick                       # tooling node bridge builtin fido2
./dev test ui                          # builtin touch webui (incl. pwa-webui)
./dev test all                         # standard asan qemu
./dev test webui                       # browser UI + TOTP/QR + PWA offline shell (pwa-webui)
./dev test storage firmware_update fuzz  # individual suites (see --list)
./dev test e2e --keep-going            # continue after failures

# Firmware (ESP-IDF v5.5.5 auto-detected at ~/opt/esp-idf-v5.5.5 + ~/opt/esp-idf-tools)
./dev firmware doctor
./dev firmware build [--prod --signing-key PATH | --qemu] [--update-keys-file PATH] [--clean] [--fresh-config] [--verbose]
./dev firmware flash [--port /dev/ttyACM0] [--monitor] [--no-build]   # incremental dev build + flash
./dev firmware flash-monitor | monitor | size | menuconfig
./dev firmware erase --yes             # erase whole flash (app+NVS+LittleFS), no eFuses
./dev firmware openocd [--check] | gdb [--tui] [--no-reset] [--no-break] [--elf PATH] [--no-build]
./dev firmware qemu-test [--no-build] [--fresh-config] [--timeout 180]   # 128 checks across 3 boots
./dev firmware qemu [--no-build] [--fresh-config] [--qemu-extra-args ...]
python3 tools/osm_dev/usb_mode.py arm --seconds 300 --yes   # dev one-shot USB-OTG composite (recovers on timeout/reset)

# Hardware tests (real ES3C35P; skip unless gated; dev firmware with CONFIG_OSM_DEBUG_UI=y)
OSM_HARDWARE_UI_TEST=1 uv run --with pytest --no-project \
    pytest tests/firmware_ui_test.py -v
OSM_HARDWARE_UI_TEST=1 OSM_HARDWARE_UI_ERASE=1 uv run --with pytest --no-project \
    pytest tests/firmware_ui_test.py -v
OSM_HARDWARE_STORAGE_TEST=1 uv run --with pytest --no-project \
    pytest tests/firmware_storage_test.py -v
OSM_HARDWARE_WEBAPP_TEST=1 uv run --with pytest --with playwright --with pynacl --with cryptography --with bleak \
    --no-project pytest tests/firmware_webapp_test.py -v
OSM_HARDWARE_OTA_TEST=1 OSM_PORT=/dev/ttyACM0 uv run --with pytest --with playwright \
    --with bleak --with pynacl --with cryptography --no-project pytest tests/firmware_ota_test.py -v -s
OSM_HARDWARE_USB_TEST=1 OSM_USB_PORT=/dev/ttyACM0 uv run --with pytest --with pyserial \
    --with pynacl --with cryptography --with pillow --with bleak --with pyusb --no-project \
    pytest tests/usb_composite_hardware_test.py -q -s

# Production build + signed package (build/sign only; never touches the board or burns fuses)
# See docs/PRODUCTION_PROVISIONING.md, docs/OWNERSHIP.md for one-way provisioning.
./dev firmware build --prod --signing-key /secure/path/osm_signing.pem [--update-keys-file PATH]
uv run --with pynacl --no-project python3 tools/ci/pack_firmware.py --profile prod \
    --image firmware/build-prod/osm_firmware.bin --key-file /secure/path/key.hex \
    --out /path/osm_firmware-prod.osmfw
```

- Dev builds, `./dev firmware flash`, and `./dev firmware erase --yes` never burn eFuses. Production provisioning is separate and one-way; see [Current State and Scope](#current-state-and-scope) and `docs/PRODUCTION_PROVISIONING.md`.
- `./dev up` defaults to Alice + Bob simulators plus the web bridge at
  `127.0.0.1:8787` (auto-selects free simulator ports in 19200-19209 and web
  port 8787+). State/logs live under `/tmp/osm-dev-$UID/`
  (`OSM_DEV_STATE_DIR` overrides); `--reset` wipes simulator device state for
  fresh Setup. `-d` detaches; Ctrl+C stops a foreground session.
- Exact test coverage, hardware test side effects, and env-var defaults are in
  [Environment Variables](#environment-variables) and
  [Running Tests](#running-tests).

## Repository Map

| Path | Contents / entry points |
|---|---|
| `dev`, `tools/osm_dev/` | Single `./dev` entry point and modules: `cli.py`, `build.py` (simulator variants), `session.py` (`up/run/status/logs/down`), `test_runner.py`, `firmware.py` (ESP-IDF build/flash/JTAG/QEMU), `doctor.py`, `util.py`, `hw_ui.py` (hardware debug console helper incl. `power()`, `tap_obj_scroll()` and read-only query retries after dropped USB-Serial responses), `ble_tcp_proxy.py` (BLE GATT <-> virtual TCP simulator port), `fw_pack.py` (`.osmfw` pack/keygen/inspect), `owner_init.py` (owner key bundle). |
| `tools/ci/` | `stage_web.py`, `stage_firmware.py`, `pack_firmware.py`, `firmware_assets.py`, `gen_update_keys.py`, `write_build_id.cmake`, `build_release_catalog.py` (stable GitHub Releases → Pages schema 2 catalog; requires release `SHA256SUMS` and an entry per package), `make_release.py` (requires `vX.Y.Z` tag matching `VERSION`, emits FIDO upgrade note), `build_product_guide.py` (renders `docs/product-guide.html` + `docs/guide-assets/` to `docs/OSM-Product-Guide.pdf` via headless Chrome); `tools/udev/99-osm-esp32s3.rules`. |
| `.github/workflows/` | `ci.yml` (web/node/bridge, simulator quick+firmware_update+fuzz, firmware dev/prod builds+signing, tag Release publication + catalog workflow dispatch), `catalog.yml` (master/main push + dispatch: stage web app, fetch stable GitHub Releases, verify SHA256SUMS, publish Pages), and `soak.yml` (scheduled fuzz/reconnect soak). |
| `osm/src/` | Shared C11 app/UI/crypto/data/transport compiled by both simulator and firmware: `main.c` (desktop main + stdin `CMD:` protocol), `app.c/.h` (state, routing, transport poll, lock/erase flow, diagnostics JSON, nearby wiring/CMD hooks), `peer.c/.h` (direct nearby BLE contact-exchange state machine, fixed 104-byte wire frame, validation, commit/rollback, timeouts, simulator hooks), `crypto.c/.h` + `tweetnacl.*`, `fw_update.c/.h`, `fw_update_pubkey.h`, `version.c/.h`. |
| `osm/src/screens/` | LVGL 9 screens/widgets: `scr_home` (Apps launcher tiles, live 12-hour clock, unread badge, bottom-edge swipe return), `scr_contacts` (header `back_btn` to Home, 88x44 outlined `nearby_btn` with Wi-Fi icon + **Nearby** label, and `add_contact_btn`), `scr_nearby` (Nearby Devices scan/result list with stable rows + `nearby_action_btn` and global top-layer `peer_prompt_*` request/result modal with labeled **Deny**/**Approve**/**OK**), `scr_conversation` (near-full message banner, draft preserved at full), `scr_inbox`, `scr_key_exchange`, `scr_assign_key` (pending-key capacity warning + **Dismiss Key** with save rollback), `scr_hosts` (Device/Settings/Hosts tabs: Device capacity card + entries, Settings Change PIN + brightness + SCREEN TIMEOUT + TIME UTC offset row/modal, pairing/lock/reset controls, Hosts capacity hint refreshed in place on pair/unpair), `scr_passwords` (encrypted entry list + capacity warning), `scr_pm_entry` (entry context resume), `scr_totp` (TOTP list + capacity warning), `scr_totp_entry` (entry context resume), `scr_entry_resume.h` (captures PM/Authenticator entry ID + edit mode before navigating via status-bar clock/host/outbox and reopens it on Back), `scr_fido` (Security Key status/capacity/FIDO PIN/credential list + delete/reset modals), `scr_fido_prompt` (top-layer UP/account-picker prompts), `scr_setup`, `scr_lock` (12-hour clock, near/full waiting line, `lock_attempt_warning`, live cooldown in `lock_error`, local blank/partial PIN rejection `Enter 6-12 digits` without consuming an attempt), `scr_safe`, `scr_sd`, `scr_outbox` (summary capacity warning), `scr_diag` (capacity card; label colors updated only when changed), `scr_time` (12-hour `H:MM` entry + AM/PM toggle, dirty-edit guard preserved across host sync and screen wake; local display uses the stored UTC offset), `scr_update`, plus `ui_common.c/.h` (metrics, keyboard, modals, status bar, `ui_format_clock_12h`, tap guard + bottom-edge Home swipe). App screens are created on demand by `app_navigate_to()` and the previous screen is wiped/destroyed on the next LVGL timer tick (`scr_*_destroy()` resets static widget pointers; status bars unregister on delete); top-layer pairing/update/FIDO/nearby prompts stay global (the update, FIDO and nearby overlays are created on first use). |
| `osm/src/data/`, `security/` | `device.c` (`data_device.json` incl. brightness + `screen_dim_ms`/`screen_off_ms`), `contacts.c`, `messages.c`, `identity.c`, `locked_inbox.c`, `passwords.c` (vault-tier password entries, fail-closed JSON), `totp_store.c` (vault-tier `data_totp.json` entries, fail-closed JSON); `totp.c` (RFC 6238/4226 TOTP, Base32, otpauth URI parser, AES-GCM provisioning crypto via mbedTLS); `lock.c` (PIN KDF/wrap/backoff/auto-lock + `lock_change_pin` atomic rewrap/rollback), `secure_storage.c` (`OSM2` chunked encryption with streaming writer/reader and line reader), `json_stream.c/.h` (buffered JSON fragment emitter shared by streaming stores). |
| `osm/src/fido/` | FIDO2/U2F core: `fido.c/.h` (CTAP2/U2F commands, clientPIN/UV protocol 1/2, credential management, account picker state, UP prompts), `fido_cbor.c`, `fido_crypto.c`, `fido_x509.c` (self-attestation), `fido_store.c` (vault credential store + separate `data_fido_counters.dat`), `fido_pin.c/.h` (independent FIDO PIN verifier/retry/lockout/key agreement), `fido_hid.c`/`fido_ble.c` transports. |
| `osm/src/transport/` | `transport.h` (5 client slots: 4 BLE + 1 USB CDC), `transport_common.c` (fragmentation/ACK/broadcast/routing + raw stream dispatch), `transport_tcp.c`, `transport_ble_bluez.c`, `ble_session.c/.h` (pure BLE session/generation/MTU/interval policy state machine shared with host tests), plus firmware-only `transport_ble_nimble.c` (`0xFE06` binary firmware stream characteristic, MTU-sized writes, 4/8 KiB window). |
| `osm/src/hal/` | Platform HAL headers and desktop implementations (`hal_storage_filebd.c`, `hal_secret_posix.c`, `hal_sd_posix.c`, `hal_power_posix.c`, `hal_ota_posix.c`, `hal_time_posix.c`+`hal_time_util.c` [simulator clock offset/timezone persist in `device_clock.json`], `hal_battery_posix.c`, `hal_diag_posix.c`, `hal_id_posix.c`, `hal_rng_posix.c`, `hal_log_posix.c`, `hal_coop_posix.c`, `hal_hid.h` + `hal_hid_sim.c` fake keyboard sink). Cooperative slicing/Task WDT interface in `hal_coop.h`; firmware implementation `firmware/main/hal_coop_esp.c`; firmware HID routing `firmware/main/hal_hid_esp.c` (BLE HOGP + USB HID). `security/proto_crypto.c/.h` implements shared P-256 ECDH, HMAC-SHA256 and AES-256-GCM for protocol v2. |
| `osm/` | Desktop simulator CMake (`CMakeLists.txt`), LVGL/LittleFS submodules, `osm/README.md`, `osm/DESIGN.md`. Build dirs: `osm/build*` (gitignored). |
| `firmware/` | ESP-IDF v5.5.5 project: `main/` (`main.c`, `debug_ui.c/.h` incl. `CMD:PEER_STATE`, `usb_mode.c/.h`, `usb_composite.c/.h`, `ble_services.c/.h`, `peer_ble_nimble.c/.h` [0xFE10/0xFE11 nearby GATT server + central scan/connect/read polling]), `fido_transport_esp.c/.h`, `low_power.c/.h`, `qemu_test.c/.h`, `transport_qemu.c/.h`, board HALs `hal_*_esp.c`, `hal_storage_flash.c`, `Kconfig.projbuild`, `idf_component.yml`, `CMakeLists.txt`; `components/osm_board/` (ST77922 QSPI display, ST7123 touch, I2C reset, WS2812); `sdkconfig*.defaults` (NimBLE peripheral+central+observer+GATT client enabled); `partitions*.csv`; `firmware/README.md`. |
| `companion-app/` | Static no-build web app: `index.html` (manifest/apple-touch-icon links), `styles.css`, `app.js` (best-effort `./sw.js` registration after boot), `protocol.js`, `transports.js` (Web Bluetooth, Web Serial CDC, local bridge), `firmware.js`, `totp.js`, `manifest.webmanifest` (standalone, relative start/scope, three icon entries: 192 `any`, 512 `any`, 512 `maskable`), `sw.js` (`SHELL_VERSION` manual versioned shell cache, network-first with `cache: "no-store"` and 3 s `AbortController` timeout/cache fallback, update/activate/claim + old-cache purge, no firmware/API caching), `icons/icon-192.png` + `icon-512.png`; vendored `vendor/jsQR.js` (jsQR 1.4.0, Apache-2.0 + license/README); `run_local.py` (127.0.0.1 static server allowlisting the 14 staged files + TCP simulator bridge); `README.md`; `tests/` (`protocol.test.mjs`, `firmware.test.mjs`, `totp.test.mjs`, `bridge_api_test.py`, `ui_test.py` incl. mock Web Serial CDC pairing/TOTP/OTA, stale bridge-refresh discard, failed device-switch selection/draft rollback, in-flight send draft preservation/double-click dedupe, final-ACK firmware cancel removal/drain and unpair concurrency, `totp_ui_test.py` incl. pending-send form lock, late QR-decode discard and invalid-QR input preservation, `protocol.test.mjs` deferred disconnect/deliberate-close/post-disconnect and host-name validation coverage, `totp.test.mjs` invisible-title rejection, `pwa_test.py` offline-shell/cache-boundary/cache-version test wired into `webui` as `pwa-webui`, stalls a shell request to verify cache fallback, checks manifest link/icon purposes, offline reload, runtime no-store bypass of cacheable HTTP headers, cache versioning and blocked-SW tolerance, `make_qr_fixtures.py`, generated `fixtures/*.png`). Persistent state key `localStorage["osm.companion.v1"]`; Cache Storage holds only versioned static shell assets. |
| `tests/` | `e2e_test.py` (25 consolidated TCP protocol/adversarial/lock/SD tests, incl. low-order X25519 key rejection and invalid-UTF-8 message rejection), `storage_data_test.py` (40 OSM2 multi-chunk/corruption/SD-adoption/JSON-escaping/fail-closed, current-writer device-field/KDF-floor, and storage-fault rollback/fail-closed tests including missing device/hosts, pairing reload, inbox trim, locked-inbox handler fail-closed early halt preserving remaining entries, and unprovisioned Setup pairing checks), `protocol_v2_test.py` + `proto_v2_helpers.py` (3 encrypted pairing/auth/replay/locked tests), `usb_cdc_client.py` + `usb_cdc_client_test.py` (6 framing/mux tests), `ui_nearby_test.py` (16 nearby-exchange touch/protocol tests: initiator scan/list/connect/back/Home-swipe/cancel; responder approve/deny/status-only responses/duplicates/pending-key prompt/name suffixes/self/malformed/storage rollback; stale Assign Key row after nearby upgrade; rollback/cleanup reload fail-closed; scan/response/prompt timeouts, connect/discovery/disconnect failures; RSSI/name updates during held touch; pending-key delivery during scan/prompt/result preserves nearby flow and safety code; contacts-full/lock/restart/persistence; modal/keyboard/Setup/unprovisioned busy; pairing-busy/firmware-update-busy/screen-off wake; requester-disconnect approval liveness; auto-lock not postponed; simulator `CMD:PEER_SIM_*` hooks with `OSM_PEER_*` timeout overrides), `ui_touch_test.py` (57 touch UI test functions; touch suite totals 103 with Home/Nearby/PM/TOTP/protocol v2/USB CDC — 9 work-queue tests cover unified 12h clock/Date & Time/restart, Change PIN validation/cooldown/reboot/rollback, persisted screen timeout settings + transitions/wake, Settings UTC offset view/edit/validation/cancel/host-sync refresh/persistence (`test_clock_sync_from_companion`), lock warnings/cooldown/reboot/expiry/recovery, and 3 capacity visibility suites; plus storage-failure rollback of contact delete/device name/brightness/timeouts, blank/short PIN local validation, wake preserving dirty Date & Time edits, conversation delete feedback after refresh, add-contact rollback refresh, complete-exchange contact-save-first ordering and rollback fail-closed, pending-key locked-inbox unlock opening Assign Key, pending-key Dismiss Key rollback/refill and safe-mode Retry/confirmed erase), `ui_home_test.py` (3 Home launcher tile/swipe/clock/badge tests), `fido2_test.py` + `fido2_helpers.py` (41 FIDO2/U2F tests incl. clientPIN protocol 1/2, retry/lockout/power-cycle, malformed `pinHashEnc` not consuming retries, credential management/account picker (`0x0A` only; `0x41` returns `INVALID_COMMAND` `0x01`), reserved `u2f:` RP prefix rejection without store poisoning, counter store, missing-counter fail-closed, PIN-save storage fault, reset credential-first order preserving PIN/credentials on failed save, Security Key UI refresh/stale-modal close on host CM delete, host/local reset failure refresh, PIN modal storage-error status refresh, blank/short current PIN local rejection and credential-ID delete, pairing/FIDO/update prompt and update result-modal mutual exclusion, nearby success code retention vs failure replacement, CTAPHID response abort on transport report failure, BLE partial reassembly timeout and malformed-start discard, corrupt PIN/counter, prior protocol/crypto/CTAPHID/BLE framings/prompts), `usb_hid_helpers.py`, `ui_password_manager_test.py` + `password_manager_data_test.py` + `pm_test_helpers.py` (9 tests), `ui_totp_test.py` + `totp_data_test.py` + `totp_protocol_test.py` + `totp_test_helpers.py` (9 tests), `fw_update_test.py` (20; includes prompt/transfer abort and UI cleanup on host unpair or replacement), `fuzz_soak_test.py` (5), `dev_tool_test.py` (43), `ble_session_host_test.c` + `ble_session_test.py` (pure BLE session/MTU/generation/per-slot interval policy host tests plus transport-qemu, debug-response-buffer, low-power-stats and USB-mode watchdog host tests), `osm_touch_helpers.py`; hardware-gated `firmware_ui_test.py`, `firmware_storage_test.py`, `firmware_webapp_test.py`, `firmware_ota_test.py`, `firmware_recovery_test.py`, `firmware_features_test.py` (3 tests: original Home/Security Key/PM/TOTP + work-queue clock/Change PIN/timeouts/capacity + lock warnings/cooldown/reboot/expiry), `firmware_nearby_test.py` (2 tests: BLE responder exchange/prompt/status-only frames/duplicate `EXISTS`/terminal-slot reuse on same connection/pending ATT busy/deny/self/malformed/disconnect/lock-unreachable over 0xFE10/0xFE11, plus BLE rename/GAP refresh), `firmware_nearby_dual_test.py` (3 tests on two real boards: real central/responder deny/approve/matching codes/EXISTS/established contacts; responder hub power cut mid-prompt plus contact persistence across cold power cycles; host BlueZ + board A simultaneous cross-connection response slots), `hardware_power_fault_test.py` (serial/devpath target selection on multi-board benches), `usb_composite_hardware_test.py` (6 tests incl. malformed CDC frame-header resync), `ble_hid_hardware_test.py`, `auth_site_hardware_test.py`; screenshots in gitignored `tests/screenshots/`. |
| `docs/` | `DEVELOPMENT.md` (full CLI/hardware workflow), `ARCHITECTURE.md` (runtime/security/protocol v2/update/outbox/web/CI diagrams), `FIRMWARE_UPDATE.md` (dedicated binary firmware data plane, windowed flow control, transport limits), `USB_OTG_COMPOSITE.md` (USB composite CDC/HID/FIDO, one-shot activation/recovery, Web Serial, host harnesses), `USER_GUIDE.md` (end-user behavior/limits), `OSM-Product-Guide.pdf` (17-page visual product guide generated from `product-guide.html` + `guide-assets/`, opening with a conceptual architecture diagram, hostile-host threat-model page and target production hardware security architecture page, then a four-page Alice ↔ Bob copy/paste walkthrough with realistic phone-screen captures), `WORK_QUEUE.md` (completed user-facing work queue with validation coverage), `PRODUCTION_PROVISIONING.md`, `OWNERSHIP.md`, `HARDENING.md`, `DECISIONS.md`, `SECURITY_ROADMAP.md`, `PASSWORD_MANAGER_EXPLORATION.md`, `FIDO2_TOKEN_EXPLORATION.md`, `TOTP_AUTHENTICATOR_EXPLORATION.md`; `docs/media/`. |
| Root metadata | `VERSION` (`0.7.6`), `SECURITY_VERSION` (`1`), `README.md`, `AGENTS.md`, `LICENSE`, `COMPETITIVE_ANALYSIS.md`; gitignored runtime files `osm_data.img`, `device_root.bin`, `sdcard/`, `screenshots/` can appear in the repo cwd when running the simulator directly. |

## Current State and Scope

- **Versions:** `VERSION` = `0.7.6`; `SECURITY_VERSION` = `1` (compiled as
  `OSM_APP_SECURE_VERSION`, update/anti-rollback policy version); the latest
  recorded 0.6.2 release validation snapshot used dev build `d1701f8-dirty`
  (historical; re-measure the current source tree). The 0.7.6 tree
  (locked transport/SD cutoff + screen-off power + direct nearby BLE exchange
  + Companion/console hardening) builds dev app 1,720,352 B (`0x1a4020`,
  376,800 B / `0x5bfe0`, ~18.0% free per 2 MB OTA slot) and QEMU app
  957,456 B (`0xe9c10`, 91,120 B / `0x163f0`, ~8.7% free in its 1 MB factory
  slot) with QEMU 128/128 checks across 3 boots (47+69+12).
- **User-facing work-queue features (implemented, items 1-7 done):** unified
  12-hour `H:MM AM/PM` clock/display/input (`ui_format_clock_12h`) across
  status bar, Home, lock, Date & Time (`H:MM` + `time_ampm_btn`),
  conversation bubbles and Inbox; simulator clock offset/timezone persisted in
  `device_clock.json` (firmware NVS `osmclock`), malformed/out-of-range JSON
  ignored on load and save failures logged without changing the in-memory
  clock; unsaved Date & Time edits (typed input or AM/PM toggle, even with the
  keyboard hidden) are not overwritten by host `OSM:TIME` until save/leave;
  Change PIN in Device & Hosts
  → Settings (current-PIN verification under failure/cooldown rules, fresh
  salt/nonce, rewrap same `K_vault` at `max(96k, stored_iterations)`, atomic
  save/rollback, storage-boundary fault hook
  `CMD:TEST_FAIL_STORAGE`; internal KDF failure
  returns an error without consuming an attempt, same for unlock); shared
  `app_capacity_*` counts/warnings (Device `device_capacity_row:0..3` +
  `device_capacity_warning`, Diagnostics `diag_capacity:0..7` +
  `diag_capacity_warning`, contextual guidance formatted from shared
  capacity totals/max constants incl. 8-field PM limit; Hosts hint refreshes
  in place on pair/unpair; Diagnostics only updates capacity label colors
  when changed); persisted
  `screen_dim_ms`/`screen_off_ms` in `data_device.json` with Settings
  SCREEN TIMEOUT `dim_timeout_btn`/`off_timeout_btn` and runtime desktop env /
  firmware `CMD:POWER:TIMEOUT` overrides; Settings **TIME → UTC offset**
  `utc_offset_btn` shows `UTC±HH:MM` and opens a modal with `UTC+`/`UTC-`
  sign toggle, `HH:MM` numeric field and live preview (`UTC-14:00` to
  `UTC+14:00`; Save persists via `app_set_utc_offset_minutes()` with rollback
  on failure, Cancel discards; host `OSM:TIME` also updates the offset and
  refreshes an unedited open modal while preserving unsaved modal edits);
  lock-screen attempt warning and live
  cooldown countdown (`lock_attempt_warning`, `lock_error`, `scr_lock_tick`);
  offline/PWA Companion shell (`manifest.webmanifest` three icon entries,
  `sw.js` 3 s network timeout/cache fallback, `icons/`, `SHELL_VERSION`,
  cache boundary, `pwa-webui`); FIDO2 practical depth
  (`fido_pin.c`, independent FIDO PIN/UV, credential management/account
  picker (`0x0A` only; `0x41` returns `INVALID_COMMAND` `0x01`), separate
  counter store with mandatory counter file, PIN storage-fault state, reset
  credential-first order (failed credential save preserves PIN/credentials;
  detailed malformed/blank PIN input does not consume retries), CTAP2 RP IDs
  reject the reserved `u2f:` synthetic namespace, pairing, FIDO and firmware
  update prompt/result overlays are mutually exclusive, failed host/local
  resets and PIN storage errors refresh Security Key status, Security Key
  list/delete-by-credential-ID/reset; only
  `OSMFIDO 2` stores
  are accepted — old `OSMFIDO 1` prototype stores are rejected without
  migration and require erasing/re-provisioning; see
  `docs/FIDO2_TOKEN_EXPLORATION.md`). 0.6.2 release
  validation snapshot is complete:
  standard, ASan/UBSan, extended soak, static analysis, QEMU 125/125 and all
  gated hardware suites passed (details below). Recorded 0.6.2 sizes, build
  IDs and timings are snapshots of the validated working tree (dev build
  `d1701f8-dirty`, 1,648,592 B; signed production build `0x151000`,
  1,380,352 B), not current-tree measurements. 0.7.6 validation:
  `./dev test standard --no-build` passed all 12 groups (tooling 44 in 6.80 s,
  Node 57 in 0.5 s, bridge 9 in 2.70 s, builtin 100 + 33 screenshots in 4.3 s,
  touch **103** in 250.02 s, storage 40 in 47.08 s, firmware_update 20 in
  32.34 s, fuzz 5 in 14.13 s, FIDO2 41 in 38.73 s, E2E 25 in 28.99 s, webui
  40.2 s, authsite 3 in 2.87 s); `./dev test asan --no-build` passed in
  395.8 s (builtin 100, touch/Home/Nearby 76 in 199.83 s, storage 40 in
  63.68 s, 4 critical E2E in 17.86 s, firmware_update 20 in 36.10 s, fuzz 5
  in 15.29 s, FIDO2 41 in 48.19 s); QEMU fresh-config 128/128 checks across
  3 boots (957,456 B / `0xe9c10`, 91,120 B / `0x163f0`, ~8.7% free); GCC
  analyzer 69 simulator + 28 firmware sources, 0 findings; dev firmware
  1,720,352 B / `0x1a4020` (376,800 B / `0x5bfe0` free). Gated hardware
  validation on the dev firmware build `35f7956` (1,720,352 B, battery-free
  boards on hub `1-1.3`, F3:BC on port 3, 06:38 on port 1) passed features
  3/3 (241.38 s), BLE nearby responder 2/2 (135.67 s, including BLE
  rename/GAP refresh), USB composite 6/6 (93.65 s, including malformed CDC
  frame header resync; USB OTA 1,720,352 B, stream 21.31 s, stream+verify/
  install 22.24 s, 75.5 KB/s) and the two-board dual nearby tests 3/3
  (121.46 s with `OSM_SERIAL_A=...06:38` and `OSM_SERIAL_B=...F3:BC`),
  leaving both boards locked with PIN `123456`. Earlier 0.7.4 hardware
  validation on the dev firmware build `363a1ab` (1,719,840 B) passed
  features 3/3 (240.93 s), nearby 2/2 (128.47 s), USB composite 6/6
  (93.64 s) and dual 3/3 (112.60 s).
  Earlier hardware validation on the clean 0.7.3 dev build `7934ee1` passed
  features 3/3 (231.66 s), BLE nearby responder 1/1 (90.29 s), USB composite
  6/6 (94.09 s) and the two-board dual nearby 3/3.
  Earlier hardware validation on a second ES3C35P dev board (OSM-0638, build
  `05a4f55-dirty`, fresh Setup PIN `123456`) passed
  `tests/firmware_nearby_test.py` 1/1 in 91.52 s and
  `tests/firmware_webapp_test.py` 1/1 in 27.81 s (Companion BLE
  pairing/TOTP/encrypted bidirectional chat/unpair/lock cutoff); the battery
  experiment board stayed UART-only/untouched. Earlier
  locked/power hardware validation (0.6.2 snapshot): features 3/3 220.13 s,
  web-app E2E 1/1 33.06 s, storage 1/1 25.89 s, recovery non-destructive 1/1
  68.27 s, USB composite 6/6 91.65 s, signed BLE OTA 1/1 684.09 s (transfers
  278.9 s / 278.5 s with locked-boot unlock and BLE reconnect after each
  reset; final 1,653,616 B build smoke-tested with 6 lock/unlock cycles).
  Full power-fault hub cuts require a
  battery-free board (attached Li-ion keeps the MCU alive across VBUS cuts;
  one-shot timeout test passed, historical snapshot matrix remains 10/10).
  Details are recorded in `docs/HARDENING.md`. Non-power-loss reset paths
  included software `CMD:RESET` (storage/features/OTA mid-transfer/post-install/
  USB composite), Task WDT panic resets (`firmware_recovery_test.py`), and a
  JTAG/OpenOCD `halt; reset halt; resume` on the locked board, which rebooted
  to `reset=Software` with PIN/lock state preserved, `sd=0,transport=0`, BLE
  stopped, `crash_count=0`, `safe_mode=0`. Final locked-state bench state
  after those hardware reruns: USJ mode (`active=0,one_shot=0,armed=0`),
  locked on `LOCK`, PIN `123456`, hosts/contacts/messages 0, corrupt 0,
  failed/cooldown 0, `sd=0`, `transport=0`, BLE `running=0`, slot `ota_0`,
  battery 95% / 4156 mV, `crash_count=0`, `safe_mode=0`, default 20 s / 60 s
  timeouts; no eFuses burned and production never flashed.
- **Locked unreachable + screen-off power (implemented):** `osm/src/app.c`
  owns `s_transport_managed`/`s_transport_active`/`s_sd_resume_on_unlock`.
  `app_lock_device()`/`app_vault_fail_closed()` call `fw_update_on_lock()`,
  wipe vault/RAM/UI, clear app sessions/outbox sent flags/pairing prompts via
  `app_clear_client_sessions_for_lock()` before `transport_stop()`
  (`app_quiesce_for_lock()`), capture whether microSD was mounted then
  `hal_sd_unmount()`, and navigate to `SCR_LOCK` (`Locked - connections off`).
  `hal_sd_unmount()` deinitializes the SDMMC host via the FATFS unmount and
  logs errors; the ES3C35P has no software-controlled card-power rail, so the
  card is unmounted rather than rail-powered-down. Locked boots start with
  transport stopped and microSD unmounted. Unlock reloads the vault, remounts
  microSD only if it was mounted before lock (or first unlock of a locked
  boot; explicit Eject stays unmounted), restarts transport via
  `app_start_transport_if_unlocked()`, processes any legacy
  `data_locked_inbox.json` entries from older firmware, then navigates
  Contacts/Assign Key. `on_ca_message()`/`on_ca_stream()` ignore all locked
  input without ACK/response. Backends: NimBLE `transport_stop()` returns bool
  and quiesces advertising/connections, parks the host task at a top-level
  event boundary (suspending it while the app core runs `ble_hs_stop` and
  deletes it before `nimble_port_deinit`), stops the host watchdog callout and
  deinitializes the controller (no advertising, connections, HOGP or BLE
  FIDO); this avoids ESP-IDF's host-timer teardown race and cleanly reports
  teardown errors so factory erase aborts before touching flash/NVS if stop
  fails. `transport_start()` re-inits and resumes; `transport.t.running` gates
  poll/send/can-send; stopped poll services only the dev USB debug-only CDC
  mux (`usb_dbg_only_poll`/`feed`, printable `CMD:` lines accepted, complete
  length-prefixed binary OSM frames discarded so embedded newline/text cannot
  become commands, no client/session), while production drains/discards CDC
  RX while locked and compiles the debug mux out; the OSM parser consumes each
  frame before dispatching callbacks so a fail-closed lock inside a receive
  callback cannot underflow parser state. TCP closes its listener;
  BlueZ/QEMU no-op adapt at compile/platform level. `CMD:LOCK_STATE` adds `sd=`/`transport=`;
  `CMD:BLE_STATE` adds `running=`/`transport=`. Desktop-only
  `CMD:TEST_LOCKED_INBOX:<n>` stages legacy entries; touch/UI tests verify
  lock screen capacity warnings until unlock. Screen-off power hardening:
  ST77922 DISPOFF then SLPIN (SLPOUT 20 ms wait then DISPON on wake);
  ST7123 INT GPIO47 event-driven reads + low-power Smart Wake (reg `0xF1` bit
  7 / `0x02` bit 1) with INT low-level-armed as light-sleep GPIO wake source
  and `app_screen_wake()` callback; LVGL display refresh + animation timers
  paused; BLE advertising slowed to 1500-2000 ms via
  `transport_set_power_saving(t, true, true)`; `app_tick_cb()` 20 ms active,
  100 ms screen-off if USB composite/USB-Serial/JTAG/connected client active,
  else 1 s idle on battery; `debug_ui_poll()` folded into `app_tick_cb` (the
  old 10 ms debug timer removed). `CMD:TOUCH_STATE` reports driver state.
  Locked/battery-only 60 s hardware measurement: 127 light-sleep entries/
  exits, 0 aborted, ~61.0 s sleep/~61.0 s expected (~100% duty, max ~911 ms),
  battery 64%/3910 mV → 62%/3898 mV over ~68 s (dev ~2 entries/s from debug
  serial task's independent 1 s sleep; production compiles debug UI out).
  Battery-only UART suite (Dec 2026): clean 24.1 h locked/no-BLE phase-4 run
  (290 samples, boot 2026-12-30T13:48:51Z) gave −2.24 ± 0.03 mV/h (3828/3836 →
  3782 mV), 88,739 sleep entries / 86,524 s asleep over 86,770 s = 99.72% sleep
  duty (~1.02 wakes/s), Ecker2015 upper-bound ~5.9 mA vs display-curve ~3.4 mA
  (1000 mAh assumed; instrumented UART-console build); screen-on + BLE phases
  gave 17.6 / 106.0 / 125.1 mA at 10 / 65 / 100% brightness (PWM 1 / 42.25 /
  100%), i.e. +15.8 / +104.2 / +123.3 mA over the off+BLE baseline; full
  table/equation in `docs/HARDENING.md` §5.1.
- **Direct nearby BLE contact exchange (implemented):** `osm/src/peer.c/.h` +
  `scr_nearby.c/.h` + firmware `main/peer_ble_nimble.c/.h` let two unlocked
  devices add each other as `ESTABLISHED` contacts with no Companion App/USB.
  Contacts header gains an outlined **Nearby** `nearby_btn` (Wi-Fi icon + label) opening
  `SCR_NEARBY`; initiator scans `0xFE00` advertisers (30 s, max 12 candidates,
  complete-name preference, in-place row updates, stable discovery order),
  connects as NimBLE central, negotiates MTU >=107, discovers service
  `0xFE10`/characteristic `0xFE11`, writes a fixed 104-byte `peer_wire_t`
  request (magic `OP`, version 1, type, status, name/id lengths, 8-byte nonce,
  32-byte pubkey, 32-byte name, 24-byte device ID), then polls 250 ms reads
  until a final status (36 s timeout). Responder GATT write keeps a 4-slot
  per-connection response table and seeds a status-only nonce-matching
  `PENDING` frame (status-only `BAD` for malformed headers); only one request
  may be pending (second requester gets ATT busy), terminal responses remain
  readable without blocking new requesters, and responses are published only
  into the pending slot matching the request nonce and returns whether it
  matched; if publication fails after a commit, the responder rolls the
  commit back (reporting `Requester disconnected`) or, if rollback save also
  fails, explicitly reports local-only save. Prompt Approve/Deny clicks are
  bound to the prompt sequence captured on press so a replaced prompt cannot
  be approved under a held finger. Only approved `OK` and established-duplicate
  `EXISTS` responses carry the responder's name/ID/pubkey; all other statuses
  are status+nonce only. Validation rejects self/malformed payloads; locked,
  Setup/unprovisioned, firmware-update, pairing/FIDO/keyboard/modal/busy,
  pending/result-prompt, active-initiator states answer `BUSY`/`BAD` (or are
  ignored when locked); 32 contacts answer `FULL`; established duplicates
  compare decoded pubkey bytes (idempotent OK without prompt), non-established
  duplicates still prompt and upgrade with rollback. New peers show top-layer
  `Nearby Contact Request` (`peer_prompt_*`, name + ID, labeled Deny/Approve,
  30 s timeout) with Approve checking nonce-matched requester liveness,
  committing/saving before OK and showing a success result modal (kept until
  explicit OK; failure results auto-dismiss) with saved name and six-digit
  safety code (`SHA-512` of sorted pubkeys), matching the initiator's code/ID
  on success. Deny answers `DENIED`, save failure rolls
  back and returns `STORAGE`; requester disconnect/host reset fail/cancel
  cleanly. Unique suffix ` (2)`..` (99)` handles name collisions. Initiator
  full is refused before sending; response parses nonce/self/name/id/pubkey,
  commits with save rollback (storage error warns other device may have added
  you), and shows success (`Done`) or error with `Scan again`. Incoming
  requests wake the screen passively (`app_screen_wake_passive`) without
  refreshing auto-lock and do not hold the display awake; result modals are
  not replaced by new requests. Lock/factory erase cancel peer state and hide
  the prompt; leaving Nearby via Back/Home swipe/Cancel cancels;
  `peer_is_busy()` rejects host pairing while nearby is active/prompting;
  firmware update aborts a pending peer prompt and cancels initiator before
  draining events. Firmware scan IDs, attempt IDs, handle mutex, sticky
  disconnect/link-lost flags, separate control/scan queues, slave-role match
  advertising resume, reattempt failure handling, deferred scan after
  connect-cancel, handle revalidation before terminate, and no
  connect-failure terminate hardening protect stale/racing callbacks.
  Desktop simulator uses `CMD:PEER_*` hooks (`CMD:PEER_SIM_RSSI/NAME/REQLINK`,
  `CMD:SIM_IDLE`) and `OSM_PEER_*` timeout env overrides; firmware NimBLE
  central/observer/GATT client roles are enabled within the 4-connection
  budget and `debug_ui` exposes `CMD:PEER_STATE`. Pending keys arriving during
  an active Nearby scan, responder prompt or success-code result never
  navigate away from `SCR_NEARBY` or cancel the exchange. `tests/ui_nearby_test.py`
  (16 tests) covers the shared state/UI; gated `tests/firmware_nearby_test.py`
  drives the real 0xFE10/0xFE11 responder over BLE and the debug console, and
  the gated two-board `tests/firmware_nearby_dual_test.py` drives board A's
  real central against board B's responder plus host BlueZ as a simultaneous
  second central. Current-tree dual-board run on the battery-free bench pair
  (dev firmware build `35f7956` in 0.7.6 on hub `1-1.3` ports 3 and 1;
  battery board F3:BC on port 3, test board 06:38 on port 1):
  `firmware_nearby_dual_test.py` 3/3 passed in 121.46 s (real central
  deny/approve/matching codes/EXISTS, responder power cut mid-prompt and
  contact persistence across both boards' cold power cycles, and host BlueZ +
  board A cross-connection response slots); `firmware_nearby_test.py` 2/2
  passed in 135.67 s on F3:BC, including BLE rename/GAP advertisement
  refresh.
  The earlier 0.6.2 second-board validation (`05a4f55-dirty`) passed
  `firmware_nearby_test.py` 1/1 in 91.52 s and `firmware_webapp_test.py` 1/1
  in 27.81 s. Current dev firmware `firmware/build/osm_firmware.bin`
  (1,720,352 B / `0x1a4020`), QEMU (128/128 checks, 957,456 B / `0xe9c10`) and
  locally signed production image (not flashed, no eFuses) build with 69
  simulator + 28 firmware static-analysis sources clean.
- **Signed firmware updates (implemented over BLE and USB CDC):** `osm/src/fw_update.c/.h` +
  `scr_update.c/.h` verify a 256-byte signed `.osmfw` header and Ed25519
  signature, stream the raw app image directly into the inactive OTA slot (no
  microSD required), validate the ESP app descriptor, select the slot, and
  reboot; `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y` keeps an unconfirmed boot
  pending until `app_init()` finishes critical init and calls
  `hal_ota_boot_complete()`.
  - During an approved transfer, `fw_update_user_approve()` calls
    `transport_set_fast_link(&g_app.transport, true)` after `hal_ota_begin()`
    succeeds; `fail_update()`/`clear_session()` call
    `transport_set_fast_link(..., false)` on failure, cancel, lock, timeout,
    disconnect or session teardown. The NimBLE slot table and `ble_services.c`
    HID/FIDO connection state are shared between the NimBLE host task and the
    LVGL task; short `portMUX` critical sections copy/update plain fields while
    NimBLE API calls stay outside the lock. NimBLE switches connected slots to
    7.5 ms (`itvl_min=6`, `itvl_max=6`), requests LE 2M PHY, and restores
    80-120 ms low-power intervals afterwards.
  - BLE 4.0 CSR-style adapters reject 2M PHY (`BLE_ERR_UNSUPP_REM_FEATURE`,
    rc 538; logged `BLE fast PHY request failed rc=538`) and stay on 1M while
    still accepting the faster 7.5 ms interval. NimBLE requests Data Length
    Extension automatically after connect; modern centrals negotiate it, older
    ones ignore it. Other transports (`transport_tcp.c`,
    `transport_ble_bluez.c`, `transport_qemu.c`) implement
    `transport_set_fast_link` as a no-op.
  - Transfer timing: prompt timeout 120 s, receive-inactivity timeout
    30 s, absolute transfer deadline 15 min (`FW_TRANSFER_TIMEOUT_MS = 900000`),
    installed reboot delay 1.5 s. An installed session whose result overlay
    is hidden by lock (or was already hidden) when the reboot attempt fails is
    cleared so it cannot keep the screen awake or block later updates. On a
    BLE 4.0 CSR adapter the final 0.6.2
    dev image (1,648,592 B, `0x1927d0`) completed full signed transfers in
    277.7 s and 279.9 s (~5.9 KB/s) at the 7.5 ms interval;
    DLE/2M-capable centrals are much faster.
  - NimBLE `CONFIG_BT_NIMBLE_MSYS_1_BLOCK_COUNT=48` in
    `firmware/sdkconfig.defaults` (upstream default 12) prevents burst
    diagnostics/update notifications from exhausting mbufs (each 200-byte
    notification consumes a data mbuf plus ATT header mbuf).
    `transport_send_raw` logs free mbuf count and rc on allocation/TX failure.
    Regenerate sdkconfig (`--fresh-config` or delete the profile's generated
    sdkconfig) after changing defaults.
- **Hardware signed OTA test (implemented):** `tests/firmware_ota_test.py` is
  gated by `OSM_HARDWARE_OTA_TEST=1` and drives the Companion web app in
  Chromium through `run_local.py` -> `ble_tcp_proxy.py` -> real board BLE GATT
  while driving touch prompts/results via the debug console. It covers browser
  SHA-512/board guards; device prompt metadata, denial and web cancellation;
  device-side `bad_signature`, `bad_image` (package/descriptor mismatch) and
  `ota_failed` (invalid ESP image); reset mid-transfer leaving the old running
  slot; full signed transfers across both A/B slots; boot confirmation across
  an extra reset; HELLO reconnect with the stored host token; and web-app
  unpair. After any reboot/reset the board boots locked with transport/SD
  stopped (`LOCK_STATE sd=0,transport=0`), so the updated test reopens the
  console, verifies locked state, unlocks over the console and waits for the
  BLE proxy reconnect before continuing. On BLE 4.0 the 0.6.2 snapshot run was
  701.34 s (11:41; transfers 277.7 s / 279.9 s ~5.9 KB/s); current-tree run
  results are recorded in `docs/HARDENING.md`. It starts by removing
  hosts/unlocking/resetting to a clean update-engine state, and leaves the
  board unlocked with hosts removed. The bench board currently uses PIN
  `123456` (`OSM_HW_PIN` default). Final 0.6.2 snapshot bench run on build
  `d1701f8-dirty` (1,648,592 B / `0x1927d0`): the
  two-way test passed 1/1 in 701.34 s (11:41), starting on `ota_0` (fw 0.6.2)
  with transfers 277.7 s and 279.9 s (~5.9 KB/s on BLE 4.0), slots
  `ota_0 -> ota_1 -> ota_0`, boot confirmation across an extra reset,
  reconnect with stored token, and rejection/reset/cancel/unpair checks all
  passed. Final 0.6.2 snapshot hardware summaries (same dev build unless noted): UI
  erase/fresh-setup 2/2 in 53.29 s (PBKDF2 KAT vectors_ok/bench_ok, 96,000
  iterations 2,295 ms; hardware KDF ~2.3 s, unlock ~3.1 s); features 3/3 in
  200.42 s; storage 1/1 in 18.56 s; Companion web-app E2E over BLE 1/1 in
  45.25 s (bench CSR/BlueZ link OS-bonded; full-chip erase removes the
  board-side bond, recreate it before BLE tests); auth-site BLE 3/3 in
  57.96 s; BLE HOGP HID keyboard 1/1 in 29.92 s; USB composite 5/5 in
  72.29 s (USB OTA stream 20.50 s / stream+verify+install 21.41 s, 75.1 KB/s;
  version 0.6.2 build `usb-hardware`; leaves board in USJ mode); power-fault
  10/10 in 360.63 s (6:00; 9 tests without `OSM_HARDWARE_POWER_FAULT_ERASE=1`);
  recovery + safe-mode erase 2/2 in 104.46 s. No eFuses were burned;
  production was never flashed.
- **Static analysis (implemented):** `tools/ci/static_analysis.py` runs GCC
  `-fanalyzer` with each build's compile flags over the 69 first-party
  simulator C sources (`--scope simulator`, vendored TweetNaCl excluded,
  including `fido_pin.c`, `peer.c` and `scr_nearby.c`) and 28 firmware C
  sources (`--scope firmware`: `firmware/main` including
  `peer_ble_nimble.c`, `debug_ui_resp.c` and `lp_stats.c`, plus the
  `osm_board` component). Each file is really compiled (`-c -o <temp.o>`)
  because GCC `-fsyntax-only` silently skips `-fanalyzer`; wired into the
  `simulator` job after `quick firmware_update fuzz` and the `firmware` job
  after the dev build. Only analyzer diagnostics and compile errors fail.
  Local GCC 13/15.2 and Xtensa GCC 14.2 runs: 0 findings. Allocator-failure and stack-depth
  tests remain future work.
- **Embedded reliability (implemented):** firmware sets
  `CONFIG_ESP_TASK_WDT_PANIC=y` (5 s Task WDT, idle CPU0/CPU1 checks) alongside
  the 800 ms Interrupt WDT and bootloader RTC WDT. The LVGL/app task
  subscribes in `app_tick_cb()` and the normal boot main task subscribes around
  NVS/storage/display/`app_init()` before being unsubscribed for its 300 s
  sleep loop. `hal_cooperate()` (`osm/src/hal/hal_coop.h`,
  `firmware/main/hal_coop_esp.c`) yields one tick at most every ~50 ms and
  feeds the calling subscribed task only at real progress points; desktop is a
  no-op (`hal_coop_posix.c`). Slices cover PBKDF2 per 128-iteration block,
  OSM2 chunks, LittleFS block callbacks, 64 KB erase/verify slices, per-chunk
  OTA writes/begin/end, SD format writes independent of percent, JSON loops and
  a 24-fragment BLE RX drain cap per poll. The NimBLE host task subscribes to
  the Task WDT and arms a 3 s NimBLE callout (`ble_npl_callout`) that feeds
  the slot only while its event loop is responsive, so a blocked host task
  panics/resets instead of leaving BLE wedged. Compiler stack protection
  (`CONFIG_COMPILER_STACK_CHECK_MODE_NORM=y`) is enabled in dev, QEMU and
  production builds. Persistent boot guard (`hal_boot_guard.h`; ESP NVS
  namespace `osmcrash`, key `count`; desktop env `OSM_SIM_SAFE_MODE=1`):
  `app_init()` counts consecutive abnormal reset reasons (panic/Int/Task/RTC
  WDT/CPU lockup/power glitch), clears stale count on normal resets, and clears
  the count after 30 s healthy uptime; 3 consecutive abnormal resets enter a
  minimal pre-storage/pre-BLE safe screen (`scr_safe.c`) with Retry (clear
  count + reboot) and confirmed Erase all data (`hal_storage_erase_all()`),
  with `crash_count/crash_limit/safe_mode` in diagnostics. Dev debug console
  has `CMD:TEST_HANG[:ms]` (blocks LVGL task to trigger Task WDT
  panic/reset; used by hardware recovery test). Low battery is re-checked
  during OTA receiving (<=2 s interval) and aborts `low_battery`. Saves return `bool`; inbound
  MSG/KEY/legacy-locked-inbox/pending-key/pairing/unpair/HELLO/outbox-ACK
  paths persist before ACK or state success, duplicate retries re-save, and
  failed sends/outbox changes roll back/reload. Locked input is ignored;
  legacy `data_locked_inbox.json` is processed only after valid PIN unlock.
  Vault loaders fail closed on corrupt files (valid SD message mirror may
  repair internal history); the lock screen shows confirmed **Erase and
  recover** (`app_recovery_erase()`) only for corrupt lock/vault/storage;
  corrupt legacy locked inbox refuses overwrite while locked then is discarded
  after valid PIN unlock. First-boot format stages
  `osmfmt/format_pending`; factory erase stages `osmstore/erase_pending`;
  NVS init erases only for `NO_FREE_PAGES`/`NEW_VERSION_FOUND` and boot
  recovery retries/restarts. Full details/gaps in `docs/HARDENING.md`.
- **USB-OTG composite (implemented):** TinyUSB CDC-ACM (OSM protocol) + HID
  keyboard + FIDO HID on `303a:8053`; protocol v2 only (PAIR2 ECDH/AES-GCM,
  AUTH_REQ challenge/HMAC, HELLO_OK2 encrypted TOTP grant); BLE HOGP/FIDO
  require bonded encrypted links while OSM GATT uses protocol v2 app-layer
  security over unbonded links. While locked the OSM transport is stopped:
  OSM CDC binary frames are discarded, `usb_osm_send_raw`/`can_send` refuse,
  and no client/session is created; on dev composite builds the CDC stream
  remains a debug-only line console (printable `CMD:` accepted), while
  production compiles that mux out. USB HID/FIDO functions stay enumerated but
  FIDO HID input is dropped with no responses, the FIDO report queue/channel
  state is cleared at lock, keyboard HID output is refused, and FIDO vault
  operations remain denied while locked. Dev builds
  default to USB-Serial/JTAG and enter USB composite via a one-shot NVS flag
  with timeout/reset recovery (`usb_mode_disarm()` reports failure rather than
  cancelling if the watchdog callback already committed to `esp_restart()`);
  production defaults to composite. See
  `docs/USB_OTG_COMPOSITE.md`.
- **Not implemented / current scope limits:**
  - No signed resource/font packs or asset updates; no WebUSB (Web Serial CDC
    only). Production defaults compile out the debug UI, serial console and
    application logging (`CONFIG_ESP_CONSOLE_NONE`,
    `CONFIG_ESP_CONSOLE_SECONDARY_NONE`, `CONFIG_LOG_DEFAULT_LEVEL_NONE`).
  - No signed resource/font packs or asset update format. `.osmfw` carries
    only the raw ESP app image; fonts and UI assets are compiled into the
    firmware.
  - Production provisioning (eFuse HMAC_UP root, Secure Boot v2, flash
    encryption release mode, eFuse anti-rollback, ROM-download/debug lockdown)
    is documented in `docs/PRODUCTION_PROVISIONING.md` and enforced by
    production configure/build guards, but has not been tested on the dev
    board. Never burn eFuses or flash a production build onto a dev board (it
    fails closed without an HMAC_UP block); dev/default builds burn no fuses
    and use the NVS dev root (`osmdev/root`) or desktop `device_root.bin`.
- **Bench/test state:** hardware tests assume dev firmware with the debug
  console (default dev profile; production and QEMU profiles compile it out)
  and a board provisioned with PIN + identity where stated. Current bench PIN
  is `123456`. Test end states: `firmware_ui_test.py` full
  `OSM_HARDWARE_UI_ERASE=1` flow leaves the board locked on the lock screen
  with PIN `123456`; `firmware_storage_test.py` leaves it unlocked on
  Contacts; `firmware_webapp_test.py` leaves it locked with the test contact
  removed and test host unpaired; `firmware_ota_test.py` leaves it unlocked
  with hosts removed; `firmware_recovery_test.py` non-destructive run leaves
  it locked with PIN/data preserved, while the `OSM_HARDWARE_RECOVERY_ERASE=1`
  run leaves fresh Setup and requires re-provisioning with the UI erase flow.
  `firmware_features_test.py` (3 tests) also asserts locked-state
  `LOCK_STATE` `sd=0,transport=0`/BLE `running=0`, screen-off touch Smart
  Wake/low-power INT wake and light-sleep behavior, then unlock
  `sd=1,transport=1`/BLE running; it leaves the board locked with original
  PIN restored, default 20 s / 60 s timeouts restored, temporary contacts
  deleted and failure counter cleared. The `hardware_power_fault_test.py`
  destructive gate ends by completing normal Setup and leaves the board locked
  with PIN `123456`. BLE bench tests on this CSR/BlueZ host use an OS-bonded
  link; full-chip or in-app erase removes the board-side bond, so recreate it
  before BLE hardware tests. Final bench state after the last UI
  erase/re-provision run on the 0.6.2 dev build (`d1701f8-dirty`, 1,648,592 B,
  `app_used=1,648,592`): locked on `LOCK`, PIN `123456`, hosts 0, contacts 0,
  messages 0, identity 0 (locked), corrupt 0, failed 0, cooldown 0, microSD
  mounted, UTC offset `-360` (`UTC-06:00`), battery 94% / 4.15 V, `crash_count=0`, `safe_mode=0`,
  `screen_dim_ms=20000`, `screen_off_ms=60000`, reset reason USB; no eFuses
  burned and production was never flashed. The final board-side BLE bond was
  removed by erase; recreate the OS bond before the next BLE test.
  Final 0.6.2 simulator/QEMU validation: `./dev test standard --no-build`
  passed all 12 groups (tooling 25 in 5.35 s, Node 47 in 0.5 s, bridge 7 in
  2.58 s, builtin 100 + 33 screenshots in 4.8 s, touch 62 in 194.81 s, storage
  20 in 21.97 s, firmware_update 14 in 23.56 s, fuzz 5 in 14.74 s, FIDO2 29 in
  31.89 s, E2E 20 in 26.39 s, webui 20.5 s [18 UI flows + 7 TOTP/QR flows +
  `pwa-webui`], authsite 3 in 2.83 s); `./dev test asan --no-build` passed in
  287.8 s (builtin 100, touch/Home 40 in 147.49 s, storage 20 in 29.58 s, 4
  critical E2E in 16.67 s, firmware_update 14 in 26.61 s, fuzz 5 in 15.60 s,
  FIDO2 29 in 38.13 s). Extended 120-iteration fuzz soak (`OSM_SOAK_ITERS=120`,
  tests/fuzz_soak_test.py, 5 passed each): seed `0x5eed` 17.27 s normal and
  18.08 s under ASan/UBSan; seed `0xC0FFEE` 17.31 s normal. GCC static
  analysis (`-fanalyzer`): 69 simulator + 28 firmware sources, 0 findings.
  QEMU current working tree (`CONFIG_COMPILER_OPTIMIZATION_SIZE=y` in
  `firmware/sdkconfig.qemu.defaults`; regenerate any stale local
  `firmware/sdkconfig.qemu` with `--fresh-config` after default changes):
  128/128 checks across 3 boots (47+69+12, `RESULT:PASS pass=128 fail=0`),
  app 957,456 B (`0xe9c10`, 91,120 B / `0x163f0`, ~8.7% free in its 1 MB
  factory slot). The 0.6.2 release snapshot was 125/125 in 74.5 s with app
  934,240 B (`0xe4160`, 114,336 B / `0x1bea0`). Hardware results are listed
  above and in `docs/HARDENING.md`.
  The 0.7.6 dev app size is 1,720,352 B (`0x1a4020`,
  376,800 B / `0x5bfe0`, ~18.0% free in each 2 MB ES3C35P OTA slot).
  Current bench state after 0.7.6 validation on dev firmware build `35f7956`:
  both boards locked on `LOCK` with PIN `123456`, hosts/contacts/messages 0,
  corrupt 0, failed/cooldown 0, `sd=0`, `transport=0`, USJ mode, slot
  `ota_0`, crash/safe count 0, default 20 s / 60 s timeouts; no eFuses burned
  and production never flashed.
  The 0.6.2 release snapshot dev app size is 1,648,592 B (`0x1927d0`,
  `0x6d830` B = 448,560 B / ~21.4% free in each 2 MB ES3C35P OTA slot); the
  release snapshot locally built Secure Boot-signed production image is
  1,380,352 B (`0x151000`; 1,376,256 B / `0x150000` unsigned + 4 KiB
  signature), fitting each 2 MB ES3C35P OTA slot with 716,800 B (`0xaf000`,
  ~34%) free; a `.osmfw` package adds the 256-byte header (1,380,608 B total),
  and CI publishes production packages only when repository
  `OSM_PRODUCTION_SIGNING_KEY`/`OSM_FW_SIGNING_KEY` secrets are configured.
## Environment Variables

### Simulator and desktop test hooks (`!OSM_MCU_BUILD`)

| Variable | Default / effect |
|---|---|
| `OSM_DEV_STATE_DIR` | State root (default `/tmp/osm-dev-$UID`): `session.json`, `devices/<slug>/` (includes `device_clock.json` for simulator clock offset/timezone), `logs/`, `test-runs/`. |
| `SDL_VIDEODRIVER=dummy` | Headless SDL; set by `./dev up --headless`, `./dev run --headless`, and the test runner/desktop tests. |
| `OSM_SIM_BINARY` | Override simulator binary used by Python test helpers (the `asan` suite points at `osm/build-asan/secure_communicator`). |
| `OSM_SCREENSHOT_DIR` | Redirect touch/browser test screenshots; `./dev test` isolates artifacts per run instead of writing the local `tests/screenshots/` directory (gitignored). |
| `OSM_AUTO_PAIR=1` | Test-only auto-approve all pairing requests (non-zero truthy); real UI/firmware requires on-device approval. |
| `OSM_AUTO_UNLOCK_PIN=<6-12 digits>` | Test-only create vault (if none) or unlock vault at boot; invalid values are ignored with a stderr warning. `--test` with no PIN configured creates PIN `000000`. |
| `OSM_SD_DISABLE=1` / `OSM_SD_ROOT=DIR` | Disable or relocate desktop `./sdcard` emulation. |
| `OSM_BATTERY_PERCENT=0..100` / `OSM_BATTERY_MV=2500..4600` | Inject desktop battery telemetry using the shared Li-ion curve (3.3-4.2 V display curve; `OSM_BATTERY_MV` overrides millivolts when given, and alone derives percent from the curve). |
| `OSM_SCREEN_POWER=1` / `OSM_SCREEN_DIM_MS` / `OSM_SCREEN_OFF_MS` | Opt into desktop screen dim/off state machine (persisted `data_device.json` defaults 20 s / 60 s drive normal operation). `OSM_SCREEN_DIM_MS`/`OSM_SCREEN_OFF_MS` are in-memory test overrides applied after persisted load (ms 100..86400000, off bumped if below dim; not persisted; desktop has no physical backlight). |
| `OSM_SIM_HID=0` / `OSM_SIM_HID=1` | Desktop simulator fake HID keyboard sink starts disconnected (`0`, default connected) or connected; runtime test commands `CMD:HID_CONNECT:0|1`, `CMD:HID_STATE`, `CMD:HID_RESET`. |
| `OSM_FW_PROMPT_TIMEOUT_MS` / `OSM_FW_RECV_TIMEOUT_MS` / `OSM_FW_TRANSFER_TIMEOUT_MS` | Desktop-only update timeout overrides in ms; defaults 120000 / 30000 / 900000. Parser accepts 50..600000 ms (`OSM_FW_TRANSFER_TIMEOUT_MS` values above 600000 are ignored, leaving the 900000 default). |
| `OSM_OUTBOX_RETRY_MS` | Desktop-only outbox ACK retry timeout in ms (100..60000, default 8000) used when a sent envelope is not ACKed on a live connection. |
| `OSM_DIAG_UPDATE_KEY` | Desktop-only diagnostics test hook overriding the reported `update_key` label (`dev`, `prod` or `custom`); the firmware trust table is unchanged. |
| `OSM_PEER_SCAN_MS` / `OSM_PEER_RESPONSE_TIMEOUT_MS` / `OSM_PEER_PROMPT_TIMEOUT_MS` / `OSM_PEER_RESULT_MS` | Desktop-only nearby exchange timeout overrides in ms; defaults 30000 / 36000 / 30000 / 10000 (failure-result auto-dismiss); accepted 100..600000 (out-of-range ignored). |
| `OSM_OTA_SLOT_SIZE` | Desktop OTA slot byte limit (default 2 MiB; values >=1024 accepted). |
| `OSM_OTA_FAIL_BEGIN` / `OSM_OTA_FAIL_FINISH` / `OSM_OTA_FAIL_COMMIT` | Desktop OTA HAL failure injection (non-empty, not `0`). |
| `OSM_OTA_FAIL_WRITE_AT=<byte offset>` | Desktop OTA write failure at the given byte offset. |
| `OSM_FUZZ_SEED` / `OSM_SOAK_ITERS` | `tests/fuzz_soak_test.py` deterministic PRNG seed (default `0x0f0f`) and reconnect/fuzz soak iterations (default 20; scheduled soak workflow uses 120). |

Desktop-only test hooks: `CMD:TEST_FAIL_STORAGE:<file>:<write|remove|read|any>:<io|nospc>[:skip[:count]]`
arms up to four file/operation-scoped secure-storage failure rules
(`CMD:OK:test_fail_storage`); `CMD:TEST_FAIL_STORAGE:CLEAR` clears them;
`CMD:TEST_FAIL_SEND:<0|1>` injects outbound envelope send failure (pairing
rollback tests); `CMD:TEST_REMOVE:<file>` deletes a device- or vault-tier file
for missing-file fail-closed fixtures; `CMD:DIAG` includes
`screen_dim_ms`/`screen_off_ms`; simulator clock
offset/timezone persists in `device_clock.json` in the device data directory.
`CMD:TEST_CORRUPT:<file>` and `CMD:RECOVERY_STATE` remain as described under
Lock/PIN. Nearby exchange test hooks: `CMD:PEER_STATE` (state/prompt/status/
candidates/scanning/result/error), `CMD:PEER_SIM_FOUND:<name>:<rssi>`,
`CMD:PEER_SIM_SCAN_DONE`,
`CMD:PEER_SIM_PEER:<status>:<name>:<id>:<b64pub>`,
`CMD:PEER_SIM_REQUEST:<name>:<id>:<b64pub>`, `CMD:PEER_SIM_RESPONSE`,
`CMD:PEER_SIM_FAIL:<connect_fail>:<ready_fail>`,
`CMD:PEER_SIM_DISCONNECT:initiator|requester`,
`CMD:PEER_SIM_RSSI:<idx>:<rssi>`, `CMD:PEER_SIM_NAME:<idx>:<name>:<complete>`,
`CMD:PEER_SIM_REQLINK:<0|1>`, `CMD:PEER_SIM_RESP_FAIL:<0|1>`,
`CMD:PEER_SIM_LINK_LOST`, and `CMD:SIM_IDLE:<ms>` (auto-lock test hook).
`OSM_FIDO_BLE_RX_TIMEOUT_MS` (50..60000, desktop only; default 5000) overrides
the BLE FIDO fragment reassembly inactivity timeout.

### Hardware test variables (real ES3C35P board)

| Variable | Default / effect |
|---|---|
| `OSM_HARDWARE_UI_TEST=1` | Gate for `tests/firmware_ui_test.py` (debug-console queries and setup-UI tests). |
| `OSM_HARDWARE_UI_ERASE=1` | Additionally allow the destructive fresh-setup flow: rebuilds/flashes dev firmware, runs full-chip erase (app+NVS+LittleFS, no eFuses), then flashes; leaves board locked with PIN `123456`. |
| `OSM_HARDWARE_STORAGE_TEST=1` | Gate for `tests/firmware_storage_test.py` (provisioned board; creates/removes `ResetPeer` across software resets; leaves unlocked Contacts). |
| `OSM_HARDWARE_WEBAPP_TEST=1` | Gate for `tests/firmware_webapp_test.py` (provisioned board; browser -> bridge -> BLE proxy -> board; includes locked transport/SD/BLE stop, proxy disconnect, queue retain, unlock/console reconnect and delivery; leaves locked, `WebPeer` removed, host unpaired). |
| `OSM_HARDWARE_NEARBY_TEST=1` | Gate for `tests/firmware_nearby_test.py` (provisioned unlocked board with dev debug console + host BlueZ adapter; drives the real `0xFE10`/`0xFE11` GATT responder with the 104-byte peer wire frame: unique test contact names, status-only PENDING/deny/self/malformed parsing, prompt/approve establish contact + six-digit code copy, duplicate EXISTS with identity and no prompt, terminal slot reuse by a new request on the same connection, self/malformed BAD, pending-slot ATT busy write rejected while prompt stays, deny DENIED, requester disconnect clears prompt, created-only contact cleanup, exact BLE name/address matching, lock stops advertising/unreachable; leaves locked with original PIN and only test-created contacts removed; `OSM_BLE_ADDR` optionally targets an address). |
| `OSM_HARDWARE_NEARBY_DUAL_TEST=1` | Gate for `tests/firmware_nearby_dual_test.py` (two provisioned battery-free USB boards on the switchable hub, selected with `OSM_SERIAL_A`/`OSM_SERIAL_B` or `OSM_PORT_A`/`OSM_PORT_B`; needs `bleak` for the host-connection cross test; board A's real central scans/connects to board B's real responder: deny, approve with matching six-digit codes and ESTABLISHED contacts on both sides, duplicate EXISTS without prompt, responder hub power cut while prompt pending, contacts surviving cold power cycles of both boards, and host BlueZ + board A simultaneous connections to board B with independent per-connection OK responses; removes only test contacts and leaves both boards locked with original PIN). Current-tree run on F3:BC/06:38: 3 passed in 109.64 s). |
| `OSM_HARDWARE_FEATURES_TEST=1` | Gate for `tests/firmware_features_test.py` (3 tests on a provisioned board: original Home/Security Key/Password Manager/TOTP features plus work-queue 12-hour Date & Time/status/Home/lock across reset, persisted timeout buttons + dim/off/wake, Change PIN mismatch/wrong/success/reboot/old-PIN rejection, Device/Diagnostics capacity rows/warnings, lock attempt warnings/cooldown countdown/reboot/expiry/unlock recovery, and locked-state `LOCK_STATE` `sd=0,transport=0`/BLE `running=0`/touch Smart Wake/low-power/light-sleep assertions with unlock restoring `sd=1,transport=1`; leaves board locked with original PIN/default timeouts restored, test contacts deleted and failure counter cleared). |
| `OSM_HARDWARE_OTA_TEST=1` | Gate for `tests/firmware_ota_test.py` (provisioned board; signed A/B OTA + resets over browser/BLE; boot-locked reboots verify transport/SD off, unlock via console and wait for BLE proxy reconnect; leaves unlocked with hosts removed). |
| `OSM_HARDWARE_RECOVERY_TEST=1` | Gate for `tests/firmware_recovery_test.py` (provisioned board; Task WDT hang resets via `CMD:TEST_HANG`, crash counter/30 s clear, safe mode via 3 hangs, Retry; heap/stack margin assertions; leaves normal boot locked with PIN/data preserved). |
| `OSM_HARDWARE_RECOVERY_ERASE=1` | Additionally run the destructive safe-mode erase test in `tests/firmware_recovery_test.py` (3 hangs → safe mode → confirmed Erase all data → Setup with no PIN/vault); re-provision with UI erase flow afterwards. |
| `OSM_HARDWARE_USB_TEST=1` | Gate for `tests/usb_composite_hardware_test.py` (provisioned board; one-shot composite CDC protocol v2/TOTP/debug mux, FIDO HID auth-site flows, HID keyboard evdev capture and signed USB OTA; `OSM_USB_PORT` selects the tty). |
| `OSM_HARDWARE_POWER_FAULT_TEST=1` | Gate for `tests/hardware_power_fault_test.py` (hub-powered power cuts: one-shot timeout recovery, cold composite cycle, mid-BLE/USB OTA, post-final-ACK verify/commit cut, post-commit cut, PIN cooldown persistence, pairing prompt, TOTP persistence; 9 tests run by default). With multiple boards attached select the target with `OSM_BOARD_SERIAL`/`OSM_SERIAL` or `OSM_PORT`; the current-tree battery-free run on F3:BC passed 9/9 in 365.35 s (1 destructive ERASE test skipped) while board 06:38 stayed attached. |
| `OSM_HARDWARE_POWER_FAULT_ERASE=1` | Additionally run the destructive power-cut erase + interrupted PIN-setup recovery test (cuts VBUS during in-app factory erase and PBKDF2 vault creation, then completes normal Setup and unlock; ends provisioned locked with PIN `123456`). |
| `OSM_HARDWARE_AUTH_SITE_TEST=1` / `OSM_HARDWARE_BLE_HID_TEST=1` | Optional BLE bonded-link hardware tests (`tests/auth_site_hardware_test.py`, `tests/ble_hid_hardware_test.py`); see `docs/AUTH_TEST_SITE.md` and `firmware/README.md`. |
| `OSM_PORT` | Serial port for hardware tests and `hw_ui.py`; default first `/dev/ttyACM*`. |
| `OSM_HW_PIN` | Board unlock PIN for hardware tests; default `123456` (current bench board PIN). |
| `OSM_BLE_NAME` | BLE peripheral name filter for `ble_tcp_proxy.py`, webapp and OTA tests; default `OSM-F3BC`. |
| `OSM_FW_IMAGE` | Dev firmware image packaged by `firmware_ota_test.py`; default `firmware/build/osm_firmware.bin`. |
| `OSM_SCREENSHOT_DIR` | Optional screenshot output directory for webapp/OTA browser tests. |

### Build, signing and CI

| Variable | Default / effect |
|---|---|
| `IDF_PATH` / `IDF_TOOLS_PATH` | Override auto-detected ESP-IDF (`~/opt/esp-idf-v5.5.5`) and tools (`~/opt/esp-idf-tools`). `./dev` sources `export.sh` internally; manual IDF shells set `IDF_TOOLS_PATH` before sourcing `export.sh`. |
| `OSM_FW_UPDATE_KEYS_FILE` | CMake configure input for a custom `label=64-hex` public update-key table (max 8 keys); generates `osm_fw_update_keys_generated.h`, defines `OSM_FW_UPDATE_KEYS_CUSTOM`, reports `update_key: "custom"`. CLI equivalent: `./dev firmware build --update-keys-file PATH`. |
| `OSM_PRODUCTION_SIGNING_KEY` | Path to the Secure Boot v2 PEM signing key for a `--prod` build when `--signing-key` is not passed. |
| `OSM_FW_SIGNING_KEY` | 32-byte Ed25519 update signing seed in hex (CI secret); used by `tools/osm_dev/fw_pack.py`/`tools/ci/pack_firmware.py` for production packages. `tools/ci/pack_firmware.py --key-file PATH` takes precedence; never commit it. |
| `SOURCE_DATE_EPOCH` | Timestamp source for reproducible production `OSM_BUILD_DATE` (otherwise git commit time). |
| `PKG_CONFIG_PATH` / `LD_LIBRARY_PATH` | `./dev` prepends `$HOME/opt/sdl2/lib/pkgconfig` and `$HOME/opt/sdl2/lib` when present so local SDL2 builds run. |
| CI secrets/inputs | `OSM_PRODUCTION_SIGNING_KEY` (PEM contents in CI) gates production firmware build; `OSM_FW_SIGNING_KEY` gates production `.osmfw` packaging; `OSM_SOAK_ITERS` (default 120 in soak workflow) and rotating `OSM_FUZZ_SEED`. |

## Target Hardware (ES3C35P / Hosyond ESP32-S3 3.5")

Amazon ASIN `B0H28X8SQ4`, sold as "Hosyond ESP32-S3 Touchscreen Module, 3.5"
320x480 IPS LCD ... Capacitive Touch" (the listing title's 240x320 is wrong).
Board reference: <https://github.com/jlmeredith/ES3C35P>.

| Item | Detail |
|---|---|
| MCU | ESP32-S3R8, 240 MHz, 16 MB QSPI flash, 8 MB octal PSRAM |
| Panel | ST77922 QSPI, **320x480 native portrait**, RGB565, 40 MHz, inverted colours, 4-px draw align |
| Panel pins | CS 10, CLK 12, D0-D3 11/13/14/9; reset tied to CHIP_PU; backlight GPIO41 active HIGH (LEDC 25 kHz) |
| Touch | Sitronix ST7123 TDDI, I2C `0x55`, SDA 38 / SCL 39 (shared bus), reset GPIO48, active-low INT 47 (event-driven reads and screen-off Smart Wake/low-power scan, light-sleep GPIO wake source); factory-calibrated capacitive touch, no user calibration mode |
| LED | WS2812 RGB GPIO40 GRB |
| USB | Native USB-Serial/JTAG, USB-C |
| Identity | Unique `OSM-<12 hex>` from eFuse base MAC (`hal_id_esp.c`); desktop persists random UID in `data_device.json` |
| Clock | No battery-backed RTC; ESP32-S3 internal RTC via `settimeofday()` + NVS `osmclock` on firmware; desktop simulator persists offset/timezone in `device_clock.json` in its data dir; all device surfaces use 12-hour `H:MM AM/PM` |
| Battery | Single-cell Li-ion sense on GPIO8 (ADC1_CH7) through 100K/100K divider (ratio 2:1); compact vertical fill gauge + percent shown on device status bar, chip on web top bar, Device tab and diagnostics; no charger status line |
| Other | ES8311 audio I2C 0x18, speaker amp GPIO1 (active LOW), microSD 4-bit SDMMC CLK 5/CMD 4/D0 6/D1 7/D2 2/D3 3 used for encrypted message mirror |

**Orientation is portrait 320x480** on every target (native panel
orientation, no rotation). UI is **touch-only**: text entry uses the custom
full-width on-screen keyboard (208 px on `lv_layer_top()`), while digit-only
PIN fields use a dedicated large 3x4 numeric keypad with CSPRNG-scrambled
digits; the simulator maps the mouse to the touch digitizer.

## Architecture

```mermaid
sequenceDiagram
    participant W as Web Companion (Chrome/Edge or local bridge)
    participant OSM as OSM (BLE peripheral / TCP server)
    W->>OSM: Subscribe TX (0xFE02), MTU >= 203, read INFO (0xFE05)
    W->>OSM: OSM:PAIR2:<host_id>:<name_b64url>:<host_pub65>
    OSM->>OSM: Prompt on touch UI: Pair new host?
    OSM-->>W: OSM:PAIR_OK2:<device/name/ver/build/host/pub/nonce/cipher>
    W->>OSM: OSM:AUTH_REQ:<host_id>:<name_b64url> (reconnect)
    OSM-->>W: OSM:AUTH_CHALLENGE:<device_id>:<host_id>:<nonce>
    W->>OSM: OSM:AUTH_RESPONSE:<host_id>:<nonce>:<hmac>
    OSM-->>W: OSM:HELLO_OK2:<device/name/ver/build/host/grant>
    W->>OSM: OSM:TIME:<epoch>:<tz_min>, OSM:DIAG_REQ
    OSM-->>W: OSM:DIAG:<json>, recipient-tagged OSM:MSG:/OSM:KEY:
    W->>OSM: OSM:MSG:<cipher> / OSM:KEY:<pubkey> / OSM:UNPAIR:<host>
```

### GATT Service Definition

| UUID | Name | Properties | Direction | Description |
|---|---|---|---|---|
| `0000fe00-…` | Service | — | — | Custom OSM service |
| `0000fe02-…` | TX | Notify | OSM → host | Outbound envelopes + ACKs |
| `0000fe03-…` | RX | Write / Write Without Response | host → OSM | Inbound envelopes + ACKs |
| `0000fe04-…` | STATUS | Read | OSM → host | Connected client count (1 byte) |
| `0000fe05-…` | INFO | Read | host ← OSM | Device name string |
| `0000fe06-…` | FW stream | Write / Write Without Response | host → OSM | Binary firmware data plane (≤244 B at MTU 247, unfragmented) |
| `0000fe10-…` | Nearby service | — | — | Direct device-to-device nearby contact exchange primary service |
| `0000fe11-…` | Nearby frame | Read / Write | peer ↔ OSM | Fixed 104-byte `peer_wire_t` request/response (`PENDING` then final; per-connection slots, non-OK status+nonce only); unbonded TOFU with on-device prompt and post-approval six-digit code |

Full 128-bit UUIDs use the Bluetooth SIG base:
`0000XXXX-0000-1000-8000-00805f9b34fb`.

### Nearby exchange protocol

Two unlocked OSM devices exchange identity public keys over BLE with no host
pairing: `osm/src/peer.c/.h` owns the shared state machine and
`firmware/main/peer_ble_nimble.c` supplies the NimBLE transport (central
scanner/connector/GATT client + `0xFE10`/`0xFE11` peripheral server; NimBLE
central/observer/GATT-client roles are enabled in `sdkconfig.defaults` within
the 4-connection budget). The fixed packed wire struct (104 bytes, static-
asserted) is `magic 'OP'` (2), version 1, type (request 1/response 2), status,
name_len, id_len, reserved=0, nonce (8), X25519 pubkey (32), name field (32,
NUL-padded), device_id field (24, NUL-padded). Response statuses: `OK=0`,
`DENIED=1`, `BUSY=2`, `FULL=3`, `STORAGE=4`, `BAD=5`, `TIMEOUT=6`,
`PENDING=7`, `EXISTS=8`. Only `OK` and established-duplicate `EXISTS` carry
responder identity (name/ID/pubkey); `PENDING` and every other non-OK status
are status+nonce only (zero name/id lengths and zero pubkey). Initiator scans
active `0xFE00` advertisers 30 s (up to 12 candidates, correlating
scan-response names by address, complete-name preference, longer-fragment
preference when both reports are shortened, rows updated in place in stable
discovery order), connects,
negotiates MTU >=107, discovers `0xFE10`/`0xFE11`, writes the request and
polls 250 ms reads until final status or 36 s timeout. Responder keeps four
per-connection response slots keyed by conn handle: write callback seeds
status-only `PENDING` + request nonce (or status-only `BAD` for a malformed
header without queueing), queues the request to the app task, rejects a second
requester while one is pending with an ATT busy error, and keeps terminal
responses readable per connection without blocking new requesters. Queued
request events verify their exact slot/nonce is still pending before
dispatch, and reports queued before `SCAN_DONE` are drained before completing
the scan; a host reset fails an active scan/initiation (`Bluetooth reset -
try again`) and an outgoing link end/failure/cancel resumes peripheral
advertising if slots had stopped it. Validation checks
magic/lengths/NUL/name/id/nonzero pubkey/self rejection/status=0, rejects
locked/Setup/unprovisioned/fw-update/pairing-prompt/open-modal/keyboard/
FIDO/pending-or-result-prompt/active-initiator busy states and 32-contact full
without prompting, and established duplicate public keys (decoded byte
comparison) return identity-bearing `EXISTS` without prompting (non-established
duplicates prompt and upgrade with save rollback). New peers show the
top-layer `Nearby Contact Request` prompt (30 s; name + ID, labeled
Deny/Approve, click bound to prompt sequence); Approve verifies the
nonce-matched requester slot is live (else `Requester disconnected`), commits
an established contact with unique suffix ` (2)`..` (99)` on name collision
and save rollback, publishes `OK` (rolling back the commit if publication no
longer reaches the pending slot, or reporting local-only if rollback save
fails), and shows a success result modal (until explicit OK; failure results
auto-dismiss after 10 s) with saved name and six-digit code derived from
sorted pubkeys; the initiator shows the same code and responder ID (or
`Added: ... (existing contact on other device)` / `Already in contacts` for
`EXISTS`). Nearby commits also reconcile queued pending keys by pubkey, remove
stale `OSM:KEY` envelopes for the saved name, and upgrade a same-name
`PENDING_SENT` contact holding the own-key placeholder in place (restoring it
on rollback). Deny sends `DENIED`;
malformed/self send `BAD`; requester disconnect sets a sticky flag and clears
a pending prompt; host reset sets link-lost; prompt
timeout sends `TIMEOUT`; firmware update aborts a pending prompt and cancels
an initiator before draining events; lock/factory erase cancel all peer state.
Incoming requests wake the display passively without resetting vault auto-lock
and do not keep the screen awake; result modals are not replaced by new
requests. `peer_is_busy()` rejects new host pairing while nearby is active or
prompting (and nearby rejects while a pairing prompt is open). Simulator hooks
and timeout env overrides are documented below; the dev debug console exposes
`CMD:PEER_STATE`.

### Fragmentation Protocol

Fragments fit a 200-byte MTU (wire format little-endian):

```
[flags:1][seq:2][total_len:2 (START only)][payload:N]
```

Flags: `START=0x01`, `END=0x02`, `ACK=0x04`. ACK msg_id = first 8 bytes of
SHA-512 of the reassembled payload. Max reassembled message 4096 bytes.
The web app and bridge implement the same framing/ACK logic (`protocol.js`,
`transports.js`). The dedicated `0xFE06` firmware data plane bypasses this
transport reassembly: each write is `[u32 LE image_offset][raw image bytes]`
and is dispatched as a raw stream frame (up to the transport's advertised
`max_frame`; BLE 244 B/8 KiB window at MTU 247, USB/TCP 1024 B/32 KiB).

### Envelopes & Host Auth

| Envelope | Direction | Notes |
|---|---|---|
| `OSM:PAIR2:<host_id>:<name_b64url>:<host_p256_pub65_b64url>` | host → OSM | New pairing request (device UI prompt); test-only `OSM_AUTO_PAIR=1` auto-approves |
| `OSM:PAIR_OK2:<device/name/ver/build/host/pub/nonce/cipher>` | OSM → host | Approved; AES-256-GCM encrypted `token:totp_key` |
| `OSM:PAIR_DENIED:<reason>` / `OSM:PAIR_FULL` | OSM → host | Rejection (`denied`, `locked` handler-level/legacy, `busy` while an update is active) / 8-host limit; locked devices stop transports so pairing requires unlock/reconnect |
| `OSM:AUTH_REQ:<host_id>:<name_b64url>` / `OSM:AUTH_CHALLENGE:<device_id>:<host_id>:<nonce>` / `OSM:AUTH_RESPONSE:<host_id>:<nonce>:<mac>` | host ↔ OSM | Reconnect challenge/HMAC-SHA256 exchange (10 s nonce) |
| `OSM:HELLO_OK2:<device_id>:<name_b64>:<ver>:<build>:<host_id>:<grant>` | OSM → host | Authenticated; encrypted independent TOTP key grant |
| `OSM:HOST_NAME:<name_b64url>` | host → OSM | Authenticated host rename |
| `OSM:UNPAIR:<host_id>` / `OSM:UNPAIRED:<host_id>:<reason>` | host ↔ OSM | Authenticated host unpair / removal notification or failed-auth rejection (reasons `ok`, `removed`, `expired`, `unknown`) |
| `OSM:DEV_NAME:<name_b64url>` | OSM → all hosts | Device rename broadcast |
| `OSM:FW_BEGIN:<header_b64url>` / `OSM:FW_ABORT` | host → OSM | Signed firmware update request (256-byte header), cancel |
| `0xFE06` binary frame `[u32 LE offset][raw bytes]` | host → OSM | Firmware image stream (≤ advertised max_frame/window); no base64/text |
| `OSM:FW_STATUS:<stage>[:<pct>]` / `OSM:FW_READY:2:<max_frame>:<window>:<size>` / `OSM:FW_ACK:<processed>` | OSM → host | Prompt/verifying/installing progress, binary stream caps/window, cumulative durable bytes written+hashed; device detail shows whole-KB received/total (`1367 KB`) |
| `OSM:FW_INSTALLED:<version>:<build>` / `OSM:FW_DENIED:<reason>` / `OSM:FW_ERROR:<code>` | OSM → host | Installed/reboot, refusal (`locked`,`busy`,`board`,`security`,`size`,`format`,`unsupported`,`user`,`cancelled`), failure (`hash_mismatch`,`bad_signature`,`bad_image`,`bad_frame`,`ota_failed`,`low_battery`,`timeout`,`disconnected`,`aborted`,`locked`,`not_receiving`,`unknown`) |
| `OSM:LOCKED` | OSM → host | Best-effort notice sent to authenticated hosts immediately before locking/stopping transports; the companion closes the link/offline while retaining queued envelopes |
| `OSM:TIME:<epoch>:<tz_minutes>` | host → OSM | Clock sync (requires auth) |
| `OSM:DIAG_REQ` / `OSM:DIAG:<json>` | host ↔ OSM | Diagnostics request / snapshot (requires auth) |
| `OSM:MSG:<recipient_b64url>:<cipher_b64>` | OSM → host | Message with recipient contact name |
| `OSM:KEY:<recipient_b64url>:<pubkey_b64>` | OSM → host | KEX key with recipient contact name |
| `OSM:MSG:<cipher_b64>` / `OSM:KEY:<pubkey_b64>` | host → OSM | Host inbound; parser also accepts metadata form by taking text after first colon |

Auth rules in `on_ca_message` (`osm/src/app.c`): while locked, all envelopes
are ignored without ACK/response (defense-in-depth; transports are stopped and
`on_ca_stream` ignores firmware stream frames too). When unlocked, `PAIR2`,
`AUTH_*` and `UNPAIR` are handled before auth; all other envelopes require
`session_is_authed()` (`CLIENT_SESS_AUTHED` + matching host record). Pair
requests queue (`CLIENT_SESS_PAIR_QUEUED` → `PROMPT`), prompt via top-layer
modal in `scr_hosts.c`, and only approve/deny through the UI or test commands.
`OSM:PAIR_DENIED:locked` remains handler-level/legacy defense-in-depth; a
locked device is not advertising/connectable, so pairing requires unlocking
and reconnecting. Max 8 paired hosts; one connection per host (new auth kicks
old session). Desktop simulator tests set `OSM_AUTO_PAIR=1` (or
`CMD:AUTO_PAIR:1`).

### Lock, PIN Vault & Encrypted Storage

- Modules: `osm/src/security/lock.c` (PIN config/KDF/wrapping/backoff/
  auto-lock, `lock_change_pin`), `osm/src/security/secure_storage.c` (chunked
  authenticated encryption over LittleFS + SD), `osm/src/data/locked_inbox.c`
  (device-tier ciphertext queue), `osm/src/hal/hal_secret*.c` (device root
  secret), `osm/src/hal/hal_sd*.c` (microSD mount/usage),
  `osm/src/screens/scr_lock.c` (attempt warning/live cooldown countdown),
  `scr_setup.c` PIN modal, `scr_hosts.c` lock/Change PIN/reset controls.
- **Key hierarchy:** device root (eFuse HMAC_UP in production; development
  random key in NVS `osmdev/root`; desktop `device_root.bin`) →
  `K_device = SHA-512("osm-device-store-v1"\0 || root)` for device-tier files;
  `K_wrap` = `SHA-512("osm-pin-wrap-v1" || base || PBKDF2-HMAC-SHA512(PIN, salt,
  96000))` with 16-byte salt, 6–12 digit numeric PIN; random 32-byte `K_vault`
  wrapped by XSalsa20-Poly1305 under `K_wrap` in `data_lock.json`. Unlock
  authenticates the unwrap; `lock_init()` rejects configs whose `iter` is
  below the current `LOCK_KDF_ITERATIONS` (96,000) or above 1,000,000 as
  corrupt (no low-iteration migration); five wrong PINs start a 30 s persisted
  cooldown doubling per extra failure up to 5 min, and `lock_init()` re-arms
  the computed cooldown from the persisted failed count at boot so
  power-cycling cannot clear it. A failed lock-config save leaves
  `s_save_pending` set: subsequent unlock/change-PIN attempts retry the save
  before verifying the PIN and return `LOCK_STORAGE_ERROR` until persistence
  succeeds; a clean unlock with no failure/cooldown streak skips rewriting
  `data_lock.json`; failing to persist clearing a failure streak restores the
  stricter failed/cooldown state, discards the verified vault key and fails
  closed. `lock_create_vault()` failure rolls back; Setup removes the new
  lock config if identity saving fails and calls `app_vault_fail_closed()` if
  that removal also fails. UI provides setup PIN, unlock (including
  `Storage error - try again`), auto-lock cycle and Lock now. `crypto_pbkdf2_sha512_ex` precomputes the HMAC-SHA512 inner/outer pad
  states once per password so each iteration hashes only the changing block;
  the ESP32-S3 build runs those blocks directly on the SHA accelerator with
  one hardware lock per 128-iteration batch (~2.3 s for 96,000 iterations),
  while desktop/QEMU use the same pad reuse through mbedTLS. The busy progress
  overlay renders every percent change at most once per 100 ms and always
  reaches 100%; full unlock takes about 3.1 s including vault load.
- **Change PIN:** Device & Hosts → Settings `change_pin_btn` opens the
  `change_pin_*` modal (three masked numeric fields on dedicated scrambled
  keypads: `change_pin_current`, `change_pin_new`, `change_pin_confirm`,
  `change_pin_save_btn`/`change_pin_cancel_btn`/`change_pin_error`).
  `lock_change_pin()` rejects while a cooldown is active, validates new
  6–12 digit PIN, verifies current PIN under the same failure/cooldown rules
  (wrong current or invalid-format current registers a failure and clears
  fields; internal `derive_wrap_key()` failures return `LOCK_ERROR` without
  calling `register_failure()`, as does `lock_unlock()`), unwraps existing
  `K_vault`, generates fresh 16-byte salt + 24-byte nonce, rewraps at
  `max(96000, stored_iterations)` (never lowering a higher iteration count),
  saves `data_lock.json` atomically, and restores the prior salt/nonce/wrap/
  iterations/failed count/cooldown on save failure. Success resets
  failed/cooldown and shows `PIN updated` in `change_pin_status`; vault data,
  identity, contacts, messages, hosts and SD mirror are untouched. Desktop-only
  `CMD:TEST_FAIL_STORAGE:data_lock.json:write:io` arms one save failure for
  rollback tests.
- **Lock-screen input validation:** the unlock button rejects a blank or
  partial PIN (not 6–12 digits) locally with `Enter 6-12 digits` (or the
  active cooldown message) without calling `lock_unlock()` or consuming a
  failed-attempt/cooldown increment.
- **Lock-screen warning/countdown:** `scr_lock_refresh()` calls
  `lock_failed_attempts()`, `lock_cooldown_remaining_s()` and
  `lock_next_cooldown_seconds()` read-only: 1–4 failures show amber
  `lock_attempt_warning` (`N failed attempt(s) - X left before lockout`); an
  active persisted cooldown shows `Too many attempts. Wait Ns` in `lock_error`
  immediately at boot, refreshed every second by `scr_lock_tick()` even while
  typing; after expiry the warning reads `N failed attempts - next wrong PIN
  waits 60s` (or doubled wait); successful unlock clears failure/cooldown.
  Threshold 5, 30 s doubling to 5 min cap and boot re-arm semantics are
  unchanged; displaying warnings never mutates counters.
- **File format (`OSM2`):** 32-byte header `magic|version u32|random salt 16|
  random 8`, then sealed 4096-byte plaintext chunks (`4112 B` each). Chunk
  plaintext = `total_len u32 LE || payload (up to 4092 B) || zeros`; nonce =
  `salt || chunk idx LE`; every chunk authenticates total length so
  truncation/reorder/tamper fails closed. Header exposes no plaintext length;
  writes use temp file + rename; plaintext/cipher buffers are zeroed before
  free. Max file 2 MB. Whole-file helpers and large JSON stores share
  streaming OSM2 writer/reader APIs (exact total length up front, 4 KiB
  plaintext/sealed chunk buffers, buffered line reader; `reader_finish()`
  drains/authenticates unread chunks), so message history, outbox, locked
  inbox and password save/load peak heap is bounded by chunk/line buffers
  instead of full-file JSON size. Message history JSON carries an
  authenticated revision; load chooses the newest authenticated internal/SD
  copy (internal on ties). LittleFS auto-formats only an
  erased/blank partition or when NVS `osmfmt/format_pending` marks an
  interrupted first-boot format (written before `lfs_format`, cleared only
  after post-format mount); a corrupt non-blank image without that marker
  fails closed. Vault loaders return failure on unreadable/malformed/tampered
  files (valid SD mirror may repair messages); corrupt load marks
  `storage_corrupt`, refuses unlock and preserves files. Device-tier loads
  also fail closed: a corrupt `data_device.json`/`data_hosts.json`, a
  `data_device.json` missing or invalidating any field written by
  `device_save()` (`id`, `name`, `active_host`, `brightness`, `screen_dim_ms`,
  `screen_off_ms`), or a missing `data_lock.json` while vault data exists,
  marks `storage_corrupt`
  (without overwriting the corrupt file) and boots to the recovery screen; a
  valid empty hosts array after unpairing all hosts is accepted. Device root
  read failures never fall back to a freshly generated key (production eFuse
  HMAC failure, corrupt NVS dev root, or malformed `device_root.bin` all fail
  closed).
- **Tiers:** DEVICE (`K_device`): `data_device.json` (id, name, active_host,
  brightness 5–100, `screen_dim_ms`, `screen_off_ms`), `data_hosts.json`,
  `data_lock.json`, `data_locked_inbox.json` — readable for boot/lock recovery
  and legacy upgrade data; no host transport runs while locked so nothing is
  delivered/decrypted. VAULT (`K_vault`, only while unlocked):
  `data_identity.json`, `data_contacts.json`, `data_messages.json`,
  `data_outbox.json`, `data_pending_keys.json`, `data_passwords.json`,
  `data_totp.json`, `data_fido.dat`, `data_fido_counters.dat`,
  `data_fido_pin.dat`. Internal files live in LittleFS; `osm_messages.dat` on
  `/sdcard` is the encrypted vault mirror.
  `message_t` stores plaintext + a 16-byte SHA-512/128 ciphertext digest
  (no ciphertext copy); sent/received send paths compute ciphertext/
  digest (`messages_make_ciphertext`), the digest is persisted as optional
  `"ch":"<32 hex>"` in message JSON, and replay/outbox resend dedupe works
  across reloads. Outbox, legacy locked inbox and password stores stream their JSON
  through the same writer/reader APIs; `app_send_diag_to_client()` allocates
  its 2 KiB envelope on the heap (`app_build_diag_json()` bounds appended task
  items and always closes the JSON object), and `fw_update.c` parses the
  transport receive slice directly via `crypto_b64url_decode_n()` (no static
  4 KiB envelope copy). Outbox load/enqueue reject non-envelope characters
  (visible ASCII without quotes/backslash) so malformed data cannot break JSON
  saves; corrupt vault saves roll back or reload and UI edits (contact
  add/rename/delete, unread clear, key assignment, message/thread delete)
  revert on save failure. `app_outbox_flush()` persists active-host routing
  for legacy/unrouted entries before transmitting anything;
  `app_delete_contact()` returns bool, persists message/outbox removal before
  the contact row, reloads messages/outbox on failed dependent saves, restores
  the contact at its original index if `contacts_save()` fails, and the
  Contacts UI shows a `Delete failed` modal. Device-tier setters
  (`device_set_name`, `device_set_brightness`, `device_set_screen_timeouts`,
  `device_set_active_host`) return false and roll back in-memory fields on
  save failure; UI name/brightness/timeout controls surface the failure or
  restore prior values, and host/pair/unpair paths log or reload. Persistence
  APIs carry `OSM_WARN_UNUSED_RESULT` (`osm/src/attributes.h`) so ignored
  failures are compiler-checked.
- **Lifecycle:** `lock_init()` loads config; if a PIN exists the UI boots on
  `SCR_LOCK` with transport stopped and microSD unmounted. `app_lock_device()`
  calls `fw_update_on_lock()`, wipes vault structs (`app_clear_vault`),
  masks/clears text buffers and UI lists/modals, zeroes `K_vault` via
  `secure_storage_lock()`, clears app sessions/outbox sent flags/pairing
  prompts (`app_clear_client_sessions_for_lock()`), stops host transports and
  unmounts microSD (`app_quiesce_for_lock()`, capturing
  `s_sd_resume_on_unlock`; quiesce calls `peer_on_lock()` and
  `scr_nearby_prompt_hide()` first so nearby scans/connections/prompts clear
  before BLE teardown; `app_erase_impl()` also cancels peer state before
  erasing), and navigates to Lock. `app_unlock_device(pin)`
  unlocks `K_vault`, loads vault files, remounts microSD if `s_sd_resume_on_unlock`
  and not already mounted (explicit Eject leaves it unmounted), clears
  `g_app.locked`, restarts transport (`app_start_transport_if_unlocked()`),
  processes any legacy `data_locked_inbox.json` entries, and navigates Contacts
  (or Assign Key when inbox delivers a pending key). Lock screen normally shows
  12-hour clock/date, `Locked - connections off` (legacy waiting-ciphertext
  count + near/full capacity guidance from 29/32 only if old entries exist),
  numeric PIN field, `lock_error` (including live cooldown countdown) and
  `lock_attempt_warning`; when `app_recovery_available()` (corrupt lock
  config or vault/storage load failure) it hides PIN controls and shows
  confirmed **Erase and recover** (`recovery_erase_btn` → modal →
  `app_recovery_erase()`), which stops transport, unmounts SD, wipes
  mounted/unmounted storage + NVS, wipes keys/UI and reboots to Setup. A
  corrupt device-tier legacy locked inbox (`locked_inbox_corrupt`) refuses
  overwrite while locked and is cleared after a valid PIN unlock. Auto-lock
  uses `g_app.last_activity_ms` updated by pointer events/synthetic touch and
  checked in `app_transport_poll()` (`lock_auto_lock_minutes()`, default 5,
  `0` = off, selectable 1/5/15/off in Device & Hosts → Settings).
- **Locked unreachable / legacy inbox:** no host transport runs while locked;
  `on_ca_message()`/`on_ca_stream()` ignore all incoming data without
  ACK/response. `data_locked_inbox.json` is loaded at boot and processed only
  after a valid PIN unlock for legacy entries queued by older firmware
  (`locked_inbox_add`/`locked_inbox_save` still route through the capacity
  count and `CMD:TEST_LOCKED_INBOX` stages fixtures; no new entries are
  accepted while locked). If a handler fails closed during replay, inbox
  processing halts immediately and the persisted queue is left intact for
  recovery; a pending key queued from the inbox opens Assign Key after touch
  unlock completes. Unlocked inbound MSG/KEY saves messages+contacts or
  pending keys before ACK (failure keeps RAM state and withholds ACK;
  duplicate retry re-saves before ACK). Incoming plaintext/secret logs are
  redacted (`[plaintext redacted]`); diagnostics expose only counts/status.
- **Data erase / release:** `app_factory_erase()` (`app.h`/`app.c`) refuses
  while locked, `!secure_storage_vault_ready()`, `fw_update_is_active()`,
  `fw_update_keeps_screen_awake()`, or when a reported battery is at/below
  15% (`app_battery_refresh()`/`app_battery_is_low()`, `APP_BATTERY_FLASH_MIN_PCT`
  in `app.h`); recovery erase is not battery-gated so a corrupt device stays
  recoverable. `app_recovery_erase()` is the separate
  confirmed lock-screen path allowed only while `app_recovery_available()`
  (corrupt lock/vault/storage). Both call `app_erase_impl()`; it shows busy
  `Erasing device data...`/`Erasing corrupted data...` and calls
  `hal_storage_erase_all()` (`OK` / `UNCHANGED` / `FAILED`).
  `UNCHANGED` hides busy, logs `Factory erase unavailable; storage unchanged`
  and returns false (UI shows `Battery too low - connect power before erasing.`
  when low battery caused the refusal, otherwise `Could not erase device data.`).
  `FAILED` has
  already started destructive work and always fails closed: the app stops
  transport, clears client sessions, wipes RAM/UI text and lock/storage keys,
  sets `factory_erased`, and reboots/exits for NVS-marker boot recovery.
  Firmware `firmware/main/hal_storage_flash.c`: stages NVS marker
  `osmstore/erase_pending` before touching storage, works whether LittleFS is
  mounted or corrupt/unmounted, erases the entire 2 MB `storage` partition in
  64 KB cooperative slices and verifies it is `0xFF`, then retries
  `nvs_flash_erase()` (3×) last so dev NVS root (`osmdev/root`), clock, NVS
  files and the marker are removed. `hal_storage_boot_recover()` runs after
  NVS init in `main.c` and finishes any pending erase (partition + NVS erase
  + NVS reinit) before LittleFS mounts; `main.c` retries/restarts fail-closed
  if recovery fails, and only erases NVS on `ESP_ERR_NVS_NO_FREE_PAGES` /
  `ESP_ERR_NVS_NEW_VERSION_FOUND` (other init errors retry/restart without
  discarding root/markers). Desktop `hal_storage_filebd.c`: unlinks
  `osm_data.img` while open before unmounting so a failed unlink leaves
  mounted storage usable (`UNCHANGED`); also removes a corrupt unmounted
  `osm_data.img` on recovery; keeps `device_root.bin` as the one-way-root
  analog. On OK/FAILED the app sets
  `g_app.factory_erased` (so `app_deinit()` skips all
  vault/device/host/legacy-locked-inbox saves), sets `locked`, resets screen timeout
  values to defaults (20 s / 60 s), wipes RAM
  legacy locked inbox/hosts/active-host/outbox/device ID/name/vault, wipes every
  screen/top-layer text tree and modal via `ui_wipe_text_tree()`/
  `hide_modals_rec()`, zeroizes static vault/device keys with
  `secure_storage_wipe_keys()` and lock material with
  `lock_wipe_sensitive()`, stops transport, unmounts microSD, then calls
  `hal_ota_reboot()` (firmware `esp_restart()`) or sets `g_app.quit` on
  desktop for a clean exit (`main.c` checks quit before further polls). eFuse
  HMAC_UP/Secure Boot/flash-encryption keys are untouched (one-way); microSD
  is untouched; fresh boot recreates empty storage and Setup with a new
  identity/PIN (firmware eFuse-MAC device ID persists; desktop generates a new
  random ID).
- **microSD:** optional encrypted history mirror (never required). Firmware
  updates stream directly into the inactive OTA slot. The firmware mounts an
  existing FAT volume on SDMMC slot 1
  (CLK 5/CMD 4/D0 6/D1 7/D2 2/D3 3,
  `/sdcard`, no auto-format at boot; desktop `./sdcard/` via `OSM_SD_ROOT`,
  `OSM_SD_DISABLE=1` disables). FatFs LFN heap is enabled
  (`CONFIG_FATFS_LFN_HEAP=y`) for `osm_messages.dat`; a persistent 2 KiB
  internal DMA bounce buffer and `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=0`
  leave 82,711 B (~80.8 KiB) internal heap free, 50,420 B (~49.2 KiB)
  minimum, and 337,091 B heap total on the final 0.6.2 dev build
  (`d1701f8-dirty`, 1,648,592 B; `app_used` 1,648,592 B on hardware) so
  runtime remount/format and SD writes work; PSRAM had 7,836,368 B free of
  7,891,292 B. The 0.6.2 release snapshot dev build was 1,648,592 B
  (`0x1927d0`, `0x6d830` B = 448,560 B / ~21.4% free in each 2 MB ES3C35P OTA
  slot); the locally built signed `-Os` production app was 1,380,352 B
  (`0x151000`; 1,376,256 B / `0x150000` unsigned + 4 KiB signature), with
  716,800 B (`0xaf000`, ~34%) free in each 2 MB ES3C35P slot. `messages_save()`
  always writes the internal vault copy first and also streams
  `osm_messages.dat` under `K_vault`; if the SD archive is valid and newer at
  boot, `messages_load()` adopts it and immediately copies it back to internal
  storage (single source of truth). The Device tab
  microSD Card row (`sd_btn` + live mount/free `sd_btn_status`) and Outbox
  row (`outbox_btn` + live `outbox_btn_count`) open `SCR_SD` / `SCR_OUTBOX`
  (`scr_sd.c` / `scr_outbox.c`) — card status/free space,
  Mount/Remount (syncs current history to the card), Eject safely (card
  removed, history remains internal), and destructive Format card (FAT32)
  with an explicit erases-ALL warning, step-progress overlay
  (`hal_sd_format`: probe -> partition table -> explicit FAT32 f_mkfs with
  capacity-sized clusters -> remount -> sync), yielding during long writes so
  the task watchdog stays quiet, plus `CMD:SD`/`CMD:DIAG`/`CMD:STATE` status.
  SD holds no identity/host data and card removal/swap does not unlock
  anything.
- **Production vs dev:** production builds set
  `CONFIG_OSM_REQUIRE_EFUSE_ROOT=y` (Kconfig `firmware/main/Kconfig.projbuild`,
  preset in `firmware/sdkconfig.production.defaults`), requiring eFuse HMAC_UP
  and failing closed without it. Production defaults also compile out the
  debug UI, serial console and application logs into `.bss`; production CMake
  rejects any configure with `CONFIG_OSM_DEBUG_UI=y` or missing console/log/
  stack-protection/Secure-Boot/anti-rollback flags. Development/default builds
  use the NVS fallback with no fuse burn. Full factory/eFuse/Secure Boot v2/
  flash encryption/debug lockdown procedure: `docs/PRODUCTION_PROVISIONING.md`.
- **Desktop test hooks:** `OSM_AUTO_UNLOCK_PIN=<pin>` creates/unlocks the
  vault at boot; with no PIN configured `--test` creates PIN `000000` in test
  mode. `OSM_SD_DISABLE=1` disables emulated SD; `OSM_SD_ROOT=<dir>` points at
  a custom directory. `OSM_BATTERY_PERCENT=<0..100>` (and optional
  `OSM_BATTERY_MV=<2500..4600>`) injects simulator battery telemetry for UI
  tests using the same Li-ion curve as firmware. `OSM_SCREEN_POWER=1` opts
  into the shared screen dim/off state machine on desktop (no-op display);
  persisted `data_device.json` timeout values drive normal behavior while
  `OSM_SCREEN_DIM_MS` / `OSM_SCREEN_OFF_MS` are in-memory overrides applied
  after persisted load (ms 100..86400000, off bumped if below dim; not
  persisted). `device_root.bin` stores the emulated root key; simulator clock
  offset/timezone persists in `device_clock.json` in the device data dir
  (`{"offset":...,"tz_min":...,"tz_set":...}` via temp file + rename;
  validated offset ±4,102,444,800 s, tz ±840 min and tz_set 0/1;
  malformed/out-of-range JSON is ignored; save failures log `Could not persist
  clock state`/`Could not persist timezone override` without changing the
  in-memory clock; firmware uses NVS `osmclock`). Desktop test-driver stdin
  commands include
  `CMD:TEST_FAIL_STORAGE:<file>:<write|remove|read|any>:<io|nospc>[:skip[:count]]`
  / `CMD:TEST_FAIL_STORAGE:CLEAR` (uniform storage-boundary fault injection
  used for lock pending-save, setup/pairing rollback, contact deletion,
  device settings and FIDO PIN save-failure tests; up to four rules),
  `CMD:TEST_CORRUPT:<file>` (writes garbage to a LittleFS file to exercise
  fail-closed load/recovery), `CMD:TEST_WRITE:<file>:<b64url>` (writes
  base64url content to a device-tier OSM2 file for malformed-field and
  low-iteration fixtures; replies `CMD:OK:test_write`) and
  `CMD:RECOVERY_STATE` (reports `app_recovery_available()` and corruption
  flags).

### Display power management

- Shared screen manager in `app.c` + `hal_power` HAL (`osm/src/hal/hal_power.h`,
  `hal_power_posix.c`, `firmware/main/hal_power_esp.c`): active backlight
  5–100% (default 65%, persisted as `"brightness"` in `data_device.json` and
  set by the draggable Settings-tab slider `brightness_slider`), dim after
  `screen_dim_ms` idle (default 20 s, persisted in `data_device.json`,
  validated 100..86400000 ms with off >= dim; existing device files missing
  or invalidating any current field fail closed to recovery without rewrite)
  at `(brightness*15+32)/65` clamped 2–15 and always below
  active (`hal_power_dim_brightness`), off after `screen_off_ms` (default
  60 s): backlight 0, ST77922 `DISPOFF` then `SLPIN` (QSPI-encoded; stops
  DC/DC, oscillator and scan; wake does `SLPOUT` 20 ms wait then `DISPON` +
  full redraw), and ST7123 low-power Smart Wake with INT GPIO47 low-level-armed
  as a light-sleep GPIO wake source. Settings `DISPLAY` has a
  `SCREEN TIMEOUT` row: `dim_timeout_btn` cycles 5/10/20/30 s and 1/2/5 min;
  `off_timeout_btn` cycles 10/20/30 s and 1/2/5/10 min; raising dim at/past
  off bumps off to next valid preset; save failure (`timeout_status` "Could
  not save timeout") rolls back in-memory values; `app_screen_set_timeout_settings()`
  calls `device_set_screen_timeouts()`. Desktop/QEMU auto-dim is disabled
  unless `OSM_SCREEN_POWER=1` (QEMU stub unsupported); desktop env overrides
  apply after persisted load in memory; hardware debug commands can force
  states, set brightness, and `CMD:POWER:TIMEOUT:<dim_ms>:<off_ms>` overrides
  timeouts at runtime without persisting (next boot uses data_device values).
- ST77922 power commands use the driver's 32-bit QSPI write encoding
  (`(0x02 << 24) | (reg << 8)`) for DISPOFF/SLPIN/SLPOUT/DISPON; panel output
  and sleep state are tracked separately so partial failures retry on the next
  wake. On wake from off the HAL brings up touch/panel with the backlight
  still dark, resumes/invalidates LVGL and calls `lv_refr_now()`, then applies
  backlight brightness; a failed touch or panel wake returns false, stays off,
  and remains retryable on the next tap/activity.
- `ui_wake_overlay` on `lv_layer_top()` is transparent, full-screen, clickable
  and shown only while the display is off. The touch driver registers
  `app_screen_wake` via `osm_board_touch_set_wake_callback()`; in Smart Wake
  low-power mode the read path clears the report, uses the Gesture byte to
  call `app_screen_wake()` on a tap and reports zero points, so the wake touch
  is consumed. Exiting touch low-power retries the control writes and waits
  for status Normal before clearing `s_low_power`/the GPIO wake source; on
  failure it stays in low-power (and the HAL keeps the screen off for retry).
  If Smart Wake is unsupported the controller stays in normal mode (INT still
  armed as a light-sleep wake source) and `ui_wake_overlay`
  consumes the first touch (`app_note_activity`; overlay hidden on press,
  active object remains the overlay); a touch on a dimmed screen wakes and
  activates normally. Pairing prompts call `app_screen_wake()` and reset the
  screen idle timer; nearby request prompts wake the screen via
  `app_note_activity()` and `peer_is_busy()` holds it awake during
  scanning/connecting/waiting/prompt states. `peer_poll()` runs in
  `app_transport_poll()` before the screen-off early return (so a screen-off
  request wakes the display) and `scr_nearby_tick()` syncs the top-layer
  prompt after it; `app_clear_ui_sensitive()`/lock/erase call
  `scr_nearby_prompt_hide()`/`peer_on_lock()`. Busy overlays
  (`ui_busy_show`/`progress`/`hide`) refresh `app_note_activity()` and
  `app_screen_poll()` skips timeout transitions while busy, so PBKDF2/SD
  format/long storage ops never dim, lock mid-operation, or immediately time
  out on completion.
- While off: LVGL display invalidation + refresh timer and animation refresher
  timer are paused (a display `LV_EVENT_REFR_REQUEST` callback re-pauses the
  refresh timer if LVGL tries to resume it on layout changes; `lv_anim_start()`
  resumes the animation timer when needed) and `app_transport_poll()` skips
  status-bar/lock/diag UI ticks (transport, battery, storage, firmware-update
  tick and auto-lock still run); BLE advertising slows to 1500-2000 ms through
  `transport_set_power_saving(t, true, true)`; touch indev read timer slows to
  50 ms (the hardware path uses INT/Smart Wake). `app_tick_cb()` runs
  `app_transport_poll()` + `debug_ui_poll()` + status LED at 20 ms active;
  when the screen is off it runs at 100 ms if a USB composite host is
  actually attached (`usb_mode_is_attached()`), USB-Serial/JTAG is connected,
  or any transport client is connected, else 1000 ms idle on battery (the
  separate 10 ms debug timer was removed). Production composite creates its
  USB NO_LIGHT_SLEEP lock but acquires it only while a host is attached, so a
  battery-only production unit without a host still enters light sleep; USB
  attach while already in light sleep still needs a touch wake/replug because
  the ESP32-S3 FSLS PHY cannot wake from light sleep on USB resume. Dev
  synthetic indev uses `LV_INDEV_MODE_EVENT` so its 33 ms poll timer does not
  wake light sleep. Widget state changes still occur in
  memory (status-bar refresh is skipped while off); wake re-enables rendering,
  advertising cadence, normal touch polling, refreshes all status bars plus
  Lock/Diagnostics if current, and invalidates the active screen/top/sys
  layers for a full redraw. Manual/auto lock while off keeps the display off
  and wake redraws the lock screen.
- Firmware HAL sets speaker amp shutdown GPIO1 HIGH (active-LOW amp off),
  controls backlight LEDC + panel `DISPOFF`/`SLPIN`/`SLPOUT`/`DISPON` +
  touch low-power, and holds an `ESP_PM_NO_LIGHT_SLEEP` lock whenever the
  display is ON or DIM so LEDC PWM/APB stay stable; it releases that lock when
  the display is fully off so light sleep runs until touch INT wake, slow BLE
  advertising, or the 1 s app tick. Status LED writes are cached in
  `osm_board_led.c` (no RMT refresh unless colour changes) and the LED is
  cleared while the display is off. Hardware PM config: DFS 80/160 MHz,
  tickless FreeRTOS/automatic light sleep, BLE modem sleep Mode 1 clocked from
  main XTAL, MAC/BB power-down; `USJ_NO_AUTO_LS_ON_CONNECTION` keeps the
  USB-Serial/JTAG debug console alive while a USB host is attached (releases
  lock on battery/no SOF). `PM_SLP_DISABLE_GPIO`/
  `ESP_SLEEP_GPIO_RESET_WORKAROUND` are disabled so QSPI/backlight/SD/I2C/amp
  pins are not floated in light sleep. Measured battery-only locked screen-off
  60 s: 127 light-sleep entries/exits, 0 aborted, ~61.0 s sleep/~61.0 s
  expected (~100% duty, max sleep ~911 ms), battery 64%/3910 mV → 62%/3898 mV
  over ~68 s (dev ~2/s due to debug serial task's independent 1 s sleep;
  production compiles debug UI out). The 30 h UART suite measured 99.72%
  locked/no-BLE sleep duty, −2.24 ± 0.03 mV/h locked/no-BLE drift and screen-on
  currents at 10/65/100% brightness (17.6/106.0/125.1 mA, Ecker2015/1000 mAh);
  see `docs/HARDENING.md` §5.1. Locking stops BLE/SD entirely.
- True deep sleep is not used during normal operation: RTC deep-sleep wake only
  works on GPIO0-21, while touch INT is GPIO47 (non-RTC, used as a light-sleep
  GPIO wake source via Smart Wake); deep sleep would reset-on-wake and break
  clock/touch UX. Screen-off light sleep with INT wake, slow unlocked BLE
  advertising and locked transport/SD cutoff is used instead.
- Dev low-power bench diagnostics (`firmware/main/low_power.c/.h`,
  `CONFIG_OSM_DEBUG_UI` only): PM callbacks count light-sleep entries/duration
  (`CMD:PM:STATS`/`PM:RAW`, `CMD:LP:STATS|RESET|TEST:<ms>|RESULT|CLEAR`), and
  `sdkconfig.lptest.defaults` disables the USJ auto-LS guard for bench runs
  with a recovery reboot timer (`CONFIG_OSM_LP_TEST`). Production/QEMU disable
  PM profiling/callbacks and compile out the debug console. A bench build with
  the USJ guard disabled can wedge USB-Serial/JTAG after light sleep; a
  physical USB replug recovers it.

### Device Identity, Names, Host Routing

- `data/device.c` owns `data_device.json` (`id`, `name`, `active_host`,
  `brightness` 5–100 default 65, `screen_dim_ms`/`screen_off_ms` default
  20000/60000 validated 100..86400000 with off >= dim). `device_load()`
  requires every field emitted by `device_save()` and fails closed to recovery
  without backfilling/rewriting if any is missing or invalid;
  `device_set_screen_timeouts()` persists atomically with rollback on save
  failure. `data_hosts.json` holds id, name, token, paired timestamp.
  Device names max 31 printable chars (no quotes/backslash); host names max 63.
- `SCR_SD` (`scr_sd.c`, opened from `sd_btn` on the Device tab of Device & Hosts):
  shows mounted/not mounted + card usage + internal message count, Mount/
  Remount (`sd_mount_btn`, syncs history via `messages_save()`), Format card
  FAT32 (`sd_format_btn` + destructive confirmation modal
  `sd_format_warning`/`sd_format_confirm_btn`, busy progress with step labels
  via `ui_busy_set_message`/`ui_busy_progress`, then syncs history), Eject
  (`sd_eject_btn`, ensures internal copy then `hal_sd_unmount`). SD is always
  optional; no-SD operation uses internal encrypted storage only. Locking
  captures whether SD was mounted then unmounts it (SDMMC host deinitialized; card rail always powered); unlock remounts
  only if it was mounted (or first unlock of a locked boot); explicit Eject
  stays unmounted across lock/unlock.
- `SCR_OUTBOX` (`scr_outbox.c`, opened from `status_outbox_badge` on any screen
  or the Device tab `outbox_btn`): header "Outbox" + Back; scrollable body with
  summary card (`outbox_summary` + queue policy note + `outbox_capacity_warning`
  near-full/full guidance from 29/32), `outbox_list` rows
  (`outbox_row:<i>`, `outbox_title:<i>`, `outbox_detail:<i>`,
  `outbox_remove:<i>`) showing Message/Key exchange type, decoded recipient
  name, envelope size, target-host/active-host/no-target routing and Queued
  or Sent-awaiting-ACK state without decoding payloads; row trash opens the
  compact `outbox_remove_prompt` modal
  (`outbox_remove_cancel_btn`/`outbox_remove_confirm_btn`) and
  `app_outbox_remove(msg_id)` drops that persisted entry, refreshes status/KEX
  UI and the live list; empty state `outbox_empty`.
  `scr_outbox_refresh_if_active()` hooks enqueue/flush/ACK/disconnect/host
  reassignment/removal; locking clears RAM outbox and refreshes rows to
  empty, unlocking reloads persisted entries and re-queues pending key
  exchanges for pending contacts.
- `scr_hosts.c` is the **Device & Hosts** screen (`SCR_HOSTS`), split into
  three tabs (`hosts_tab_device`/`hosts_tab_settings`/`hosts_tab_hosts`,
  panels toggled by `hosts_select_tab()`). **Device** tab: device card
  (editable name, full ID, firmware version/build), `CAPACITY` card
  (`device_capacity_card`: four rows `device_capacity_row:0..3` plus amber/red
  `device_capacity_warning`, counts for contacts/messages, outbox/legacy locked
  inbox, pending keys/hosts, passwords/authenticator), Diagnostics row (`diag_btn`),
  Outbox row (`outbox_btn` with live `outbox_btn_count`), microSD Card row
  (`sd_btn` with mount/free `sd_btn_status`) and Device-tab entries for
  Password Manager (`password_manager_btn`) and Authenticator (`totp_btn`).
  **Settings** tab: `SECURITY` section (`lock_section`: red Lock now +
  Auto-lock cycle + Change PIN `change_pin_btn`/`change_pin_status`, hidden
  when no PIN exists), `DISPLAY` section (brightness slider + `SCREEN TIMEOUT`
  caption and `timeout_row` with side-by-side `dim_timeout_btn` "Dim after: …"
  and `off_timeout_btn` "Screen off: …" 146x44, plus `timeout_status`), then
  the always-visible-without-scroll 300x44 `utc_offset_btn` "UTC offset:
  UTC±HH:MM" (no separate caption); tapping opens `utc_offset_modal` card
  300x218 at y=14 with
  title "UTC Offset", 72x46 `utc_offset_sign_btn` (`UTC+`/`UTC-`), 192x46
  `utc_offset_input` (`HH:MM` numeric, cursor-end), `utc_offset_preview`,
  `utc_offset_hint` "Range UTC-14:00 to UTC+14:00", `utc_offset_error`,
  `utc_offset_cancel_btn` and `utc_offset_save_btn`; fits above keyboard) and
  `RESET` section (`reset_section`): `RESET` caption and red
  `erase_device_btn` "Erase all data" 300x44, hidden unless `lock_has_pin()`
  and `secure_storage_vault_ready()`. Opening it shows the 300x232 modal at
  y=124 "Erase all device data?" with red title, warning
  `erase_device_warning` (erases identity, PIN, contacts, messages, hosts,
  queued envelopes and settings, restarts to Setup, microSD not erased,
  cannot be undone), error `erase_device_error`, icon cancel
  `erase_device_cancel_btn` and red trash confirm `erase_device_confirm_btn`;
  confirm calls `app_factory_erase()`. Change PIN modal card 300x248 at y=8:
  title "Change Device PIN", fields `change_pin_current`, `change_pin_new`,
  `change_pin_confirm`, `change_pin_error`, `change_pin_cancel_btn` and
  `change_pin_save_btn`; success closes modal and shows `PIN updated`.
  **Hosts** tab: hint `hosts_hint` includes `Paired hosts N/8` with amber/red
  near-full/full wording, paired host rows (tap selects active; trash opens
  compact confirm). The Home Settings tile opens on Settings; the status-bar
  host pill opens on Hosts (`scr_hosts_open_hosts()`); approving a pair
  request while on the screen switches to Hosts. Includes the top-layer
  **Pair new host?** approval modal (`pair_host_name`, `pair_host_id`
  shortened to `8 chars...4`, approve/deny).
- Active host (`g_app.active_host_id`) determines routing of new outbound
  `OSM:*` envelopes: `app_outbox_enqueue` stores `host_id`; `app_outbox_flush`
  assigns untargeted entries (empty `host_id`) to the active host and sends
  only through the authenticated client for that host. Outbox ACKs are
  accepted only from the
  matching host. `app_transport_poll()`/test state expose active host and
  connected flags. If active host goes offline, messages queue for it (no
  silent switch); user can select another host in Device & Hosts. The Outbox
  screen's confirmed per-row drop calls `app_outbox_remove(msg_id)` (refuses
  while locked, compacts and persists the queue, refreshes KEX/status/screen);
  dropping a key-exchange envelope leaves the pending contact, which is
  re-queued on the next unlock/pairing.
- `app_set_device_name()` persists, updates transport INFO string, broadcasts
  `OSM:DEV_NAME` to authed clients, refreshes UI. Host rename propagates via
  `OSM:HELLO` (web app sends it on save; device updates stored host name).
- Unpairing: `app_unpair_host()` removes record (+ reindexes sessions), sends
  `OSM:UNPAIRED:<id>:removed` to that host, reassigns its unacked outbox
  entries to empty target, and picks a remaining active host; `handle_unpair_request`
  validates token, sends `:ok`, then calls same removal. Desktop `CMD:UNPAIR_HOST`.
- Transport ACKs are sent only after `on_ca_message()` accepts/handles an
  envelope; locked devices ignore all input and stop transports, so COMPANION
  queues locally until unlock/reconnect; while unlocked, transient rejections
  (pending key queue full, message list full) return false so the host keeps
  the outbox item and retries after reconnect instead of silently dropping it.
- Key exchange: adding a contact creates `PENDING_SENT` with the device's own
  pubkey and enqueues `OSM:KEY:<name_b64url>:<pubkey>` in the outbox. Pending
  keys received from a host go to `pending_keys`/Assign Key; assigning changes
  the contact to `ESTABLISHED`. Complete Exchange persists `ESTABLISHED`
  before queueing the return public key; an outbox save failure rolls the
  contact back to `PENDING_RECEIVED`, and a failed rollback save locks
  fail-closed. `PENDING_SENT` contacts are requeued on
  pairing, HELLO and unlock (and via the Key Exchange `Resend key` button), so
  a pending key cannot be stranded if the app missed it; `app_outbox_enqueue`
  dedupes identical key envelopes and retargets them to the active host.
  Assign Key also offers **Dismiss Key** (`assign_dismiss_btn`): it removes the
  current pending entry, persists with load/fail-closed rollback on save
  failure (showing the storage error), and returns to Contacts when the queue
  becomes empty. `app_contact_kex_state()` derives user-facing stages from
  outbox presence:
  `APP_KEX_QUEUED` ("Key queued (not sent)"), `APP_KEX_SENDING` ("Sending
  key...") and `APP_KEX_AWAITING_REPLY` ("Waiting for key reply"); both the
  Contacts row (`contact_status:<name>`) and Key Exchange screen (`kex_step`)
  show the stage.
- Deleting a contact (`app_delete_contact()`, used by the Contacts inline
  delete and `CMD:DELETE`) removes its messages and queues, purges queued
  outbox entries addressed to its base64url recipient name for both
  `OSM:MSG:...` and `OSM:KEY:...` envelopes, persists the outbox, and
  refreshes the status bar/UI; unrelated entries and host routing are kept.

### Diagnostics & Version

- `version.c/h` exposes `osm_get_version()` from repo `VERSION` (`0.7.6`),
  `osm_get_build_id()` (git short hash + `-dirty` from the generated
  `osm_build_id.h`, rewritten by `tools/ci/write_build_id.cmake` on every
  simulator/firmware build via a custom target only when the identity
  changes; standalone compiles fall back to `OSM_BUILD_ID` or `"dev"`),
  `osm_get_build_date()` (`OSM_BUILD_DATE` from
  `SOURCE_DATE_EPOCH`/git commit time in reproducible production builds,
  otherwise `__DATE__ " " __TIME__`).
  `SECURITY_VERSION` (`1`) feeds `OSM_APP_SECURE_VERSION` and update/rollback
  policy.
- `hal_diag.h` + `hal_diag_posix.c` / `firmware/main/hal_diag_esp.c`:
  reset reason (`esp_reset_reason()`), uptime, internal heap free/min/total,
  PSRAM free/total, LittleFS storage used/total, app partition used
  (`esp_image_get_metadata`) / total, and task min-free stack snapshots via
  `uxTaskGetSystemState` (requires `CONFIG_FREERTOS_USE_TRACE_FACILITY=y`;
  stack high-water marks are bytes on ESP-IDF). Desktop reports simulator
  host, process heap via `mallinfo2`, LittleFS usage and a placeholder task.
- `app_build_diag_json()` builds the `OSM:DIAG:<json>` object:
  `fw,build,built,reset,uptime,heap_free,heap_min,heap_total,psram_free,
  psram_total,storage_used,storage_total,app_used,app_total,locked,screen,
  screen_dim_ms,screen_off_ms,brightness,screen_level,board,ota_supported,
  fw_slot,update_key,sd_mounted,sd_total,sd_free,battery_valid,battery_pct,
  battery_mv,tasks[{name,stack_free,stack_total,prio}]`. `screen` is
  `on`/`dim`/`off`; `screen_dim_ms`/`screen_off_ms` are effective configured
  timeouts; `brightness` is the configured active %, `screen_level` the
  effective output %, `update_key` is `dev`/`prod`/`custom`.
  `OSM:DIAG_REQ` responses refresh battery telemetry first and go directly to
  the requesting client (not outbox).
- `scr_diag.c` (`SCR_DIAG`) shows the same snapshot on device (auto-refresh
  every 1 s via `scr_diag_tick()` in `app_transport_poll`, compact cards),
  plus the Capacity card: `diag_capacity_title`, `diag_capacity_warning`
  (summary), and `diag_capacity:0..7` rows in order Contacts (32), Messages
  (256), Outbox (32), Legacy locked inbox (32), Pending keys (8), Hosts (8),
  Passwords (16), Authenticator (16) with used/total/remaining counts and
  cleanup hints (amber near full, red full; text via `label_set_if_changed()`
  and colors via `label_set_color_hex()` only touch the style when changed).
- **Capacity reporting:** `app_capacity_get()`/`app_capacity_is_full()`/
  `app_capacity_near_full()`/`app_capacity_any_full()`/
  `app_capacity_warning_summary()` in `app.c/.h` compute counts from bounded
  RAM state (no new persisted fields; `used` clamped to `total`). Near-full is
  the last ~10% (minimum one slot); warnings appear in Device/Diagnostics
  cards plus `scr_contacts`/`scr_assign_key` modals, `scr_conversation`
  feedback (draft preserved at full), `scr_outbox` summary, legacy lock-screen
  waiting line, Hosts hint and Password Manager/Authenticator lists/modals.
  Contextual warning/error strings format totals from `app_capacity_get()`
  and the shared max constants (contacts, pending keys, message/outbox/locked
  inbox totals, `MAX_PM_ENTRIES`, `MAX_PM_FIELDS` field limit) rather than
  hardcoded literals; `update_hosts_hint()` refreshes the Hosts tab hint in
  place after pair/unpair via `scr_hosts_refresh()`.
- Web app shows v/build/reset/heap/PSRAM/flash/lock state/microSD/battery/tasks
  in **Device** tab and stores the last snapshot; Diagnostics refresh button
  re-requests. The top bar shows a mounted-only microSD icon chip and a battery
  chip (percent + tooltip voltage) from the selected device's latest
  diagnostics snapshot, refreshed every 30 s while connected. The Device tab
  microSD card reports mounted/not mounted, total, used, free and the
  encrypted-mirror role.

### Device Clock

- `hal_time.h` exposes monotonic ms plus wall clock:
  `hal_time_init/tick/now/set_epoch`, `hal_time_tz_offset_minutes`,
  `hal_time_set_tz_offset_minutes` (bool; validates -840..+840, persists with
  the clock state and restores the previous offset on save failure),
  `hal_time_localtime` / `hal_time_mktime_local` (shared `hal_time_util.c`,
  independent of host `TZ`), `hal_time_is_set()`.
  `app_utc_offset_minutes()` / `app_set_utc_offset_minutes()` wrap the HAL for
  UI settings and refresh status bar/Settings/Date & Time surfaces.
- Firmware uses internal RTC via `settimeofday()`; no battery-backed RTC.
  `hal_time_esp.c` persists epoch + UTC offset in NVS `osmclock` (on set and
  every 15 min, with failed periodic persists backing off to the same 15-min
  retry cadence instead of retrying every second) and restores at boot;
  `clock_persist()` checks NVS open/set/
  commit results and `hal_time_set_tz_offset_minutes()` rolls back on failure.
  Desktop uses host time plus a settable offset and timezone override persisted
  in `device_clock.json` in the simulator data directory
  (`{"offset":...,"tz_min":...,"tz_set":...}` via temp file + rename,
  validated offset ±4,102,444,800 s, timezone ±840 min and tz_set 0/1;
  malformed/out-of-range JSON is ignored with defaults; saves are synchronous
  on epoch/timezone set; `hal_time_set_tz_offset_minutes()` restores the prior
  override and logs `Could not persist timezone override` when saving fails;
  epoch save failures log `Could not persist clock state` without altering the
  in-memory epoch), so manual changes and host `OSM:TIME` sync survive
  restarts. Manual settings are in Device & Hosts → Settings → TIME, while
  host `OSM:TIME` (`handle_time_msg`) always updates epoch and offset and
  refreshes the Settings row if active.
- Shared `ui_format_clock_12h()` (`ui_common.c/.h`) formats all 12-hour
  surfaces: status bar `status_clock` (`--:--` if unset), Home
  `home_clock_tile`, lock screen `lock_clock`, Date & Time `time_display`,
  conversation `bubble_time:<id>` and Inbox `inbox_meta:<name>` (via
  `ui_format_timestamp`).
- Tap status-bar clock to open **Date & Time** (`scr_time.c`, `SCR_TIME`):
  `time_input` accepts 12-hour `H:MM` (1–12 hour, 2 minute digits) on the
  numeric keyboard, `time_ampm_btn` toggles AM/PM, `date_input` is
  `YYYY-MM-DD`; validation requires 2000-2099 and valid calendar dates,
  Save shows `Clock updated`, Back returns to origin. Both display and entry
  use the same 12-hour convention. `s_time_dirty` is set by textarea
  `VALUE_CHANGED` (typed input) or the AM/PM toggle and cleared by
  `fill_inputs()`/`scr_time_leave()`; `handle_time_msg()` only calls
  `scr_time_refresh()` when on `SCR_TIME`, keyboard hidden and
  `!scr_time_is_editing()`, so host sync cannot overwrite a dirty edit (even
  after the keyboard is dismissed), Save applies the edited time, and leaving
  and reopening picks up the synced clock.
- Web app sends `OSM:TIME` automatically after auth, using host epoch and
  `-getTimezoneOffset()` minutes. `handle_time_msg` validates epoch/offset and
  refreshes UI (subject to the dirty-edit guard above).
- Message/contact timestamps use `hal_time_now()`. Conversation bubbles show
  `bubble_time:<id>` (`H:MM AM/PM` today, `D Mon H:MM AM/PM` same year,
  `D Mon YYYY` older); Inbox rows show `inbox_meta:<name>` with the same
  12-hour format. Inbox sorts descending by timestamp, array index tie-break.
- Battery telemetry (`hal_battery.h`) is refreshed every 10 s while the display
  is lit in `app_transport_poll()` (every 30 s while off; forced fresh for
  `OSM:DIAG_REQ` and debug `CMD:BATTERY`/`CMD:DIAG`) into
  `g_app.battery_valid/pct/mv` and exposed in `OSM:DIAG`
  (`battery_valid`, `battery_pct`, `battery_mv`, plus `crash_count`,
  `crash_limit`, `safe_mode` from `hal_boot_guard_get()`), the device status bar as a
  compact vertical gauge (`status_battery_icon` with
  `status_battery_terminal`/`status_battery_body`/`status_battery_fill`) plus
  `status_battery` percent label (amber <=35%, red <=15%), Diagnostics battery
  card (`diag_battery`, `diag_battery_note`; percent/voltage or `not detected`,
  note `Low battery; GPIO8 ADC; charging unavailable` when <=15% else `GPIO8
  ADC; charging state unavailable`), debug `CMD:BATTERY`/`CMD:DIAG`/`CMD:STATE`,
  and the web app top-bar battery chip + Device tab card.
  `hal_battery_mv_to_percent()`/`hal_battery_percent_to_mv()` in
  `hal_battery.h` are shared by firmware and desktop. No charger-status signal
  is connected on the documented ES3C35P pin map; voltage-only sensing cannot
  distinguish a full cell, charging voltage or a charger-driven BAT+ rail on
  USB; readings outside 2.5-4.6 V report not detected. A reported battery at or
  below 15% blocks firmware-update approval (`FW_ERROR:low_battery`) and normal
  factory erase (`app_battery_is_low()`), while a missing battery does not
  block either; recovery erase remains available.

### Transport Source Structure

```
osm/src/transport/
├── transport.h             # API, constants, UUIDs, flags, transport_t
├── transport_common.c      # fragmentation, reassembly, ACK, device_name
├── transport_tcp.c         # desktop TCP backend (TRANSPORT_TCP)
├── transport_ble_bluez.c   # desktop BlueZ GATT server (D-Bus, TRANSPORT_BLE)
└── transport_ble_nimble.c  # ESP32-S3 NimBLE GATT server (firmware only)
```

Only one backend is compiled per target; `transport_common.c` is always used.
App-level targeted sending uses `transport_send_message(&g_app.transport,
client_idx, ...)`; app envelopes are sent per host from the outbox. NimBLE
specifics:
- `ble_session.c/.h` is the pure host-testable session model used by
  `transport_ble_nimble.c` under `s_slot_mux`: per-slot `conn_handle`,
  monotonic `generation`, ATT `mtu`, subscribed/notified state and per-slot
  connection-interval desired/applied state. Slots allocate on first sight of
  a handle (cached GATT handles may deliver MTU/subscribe/RX before
  `BLE_GAP_EVENT_CONNECT`). A client is accepted only when TX is subscribed
  and MTU ≥ 203; the CONNECT event snapshots handle, generation and MTU, and
  `apply_state_evt()` rejects stale/not-live events instead of using the
  reused slot's current MTU. Unsubscribe/disconnect clears subscription and
  bumps the generation so queued events from the previous session epoch are
  invalid; disconnect frees the slot but retains the last generation for
  rejection checks. RX/stream events validate app-link handle+generation.
  Failed `PAIR_OK2` delivery rolls back the in-memory host record and keeps
  the pair prompt retryable with a red hint.
- NimBLE callbacks enqueue RX fragments in a 128-entry static queue whose ring
  storage lives in PSRAM (`xQueueCreateStatic`) so the deeper buffer preserves
  the internal heap margin, and state
  notifications in a separate 16-entry state queue so state events cannot be
  lost behind a write flood; each event carries slot, handle, generation and
  MTU. A full data queue makes the GATT write return
  `BLE_ATT_ERR_INSUFFICIENT_RES` instead of silently dropping a fragment
  (write-without-response bursts rely on the deeper queue). A fallback
  reconcile pass (`s_state_dirty`) runs if the state queue overflows.
  `transport_poll()` drains state events first, drops RX/stream events not
  matching the app link, and runs on the LVGL task.
- `transport_send_raw()` revalidates the live slot under lock against the app
  link identity, subscription, notified state and `len + 3 <= mtu` before
  notifying. `transport_set_fast_link(t, client_idx, enable)` applies only to
  the firmware-update initiator's slot (USB/TCP/BlueZ/QEMU no-op): desired is
  tracked separately from applied, `BLE_GAP_EVENT_CONN_UPDATE` records
  success/failure and retries only when a newly desired mode still differs
  (returning desired to the last applied mode while the opposite-mode request
  is in flight keeps tracking that request so its completion requests a
  correction back to low power), and LE 2M PHY preference is requested only
  for that connection. Parameter requests are serialized with host-task
  completions and require successful submission; completions before submission
  cannot mark fast applied, and EALREADY defers a retry until the prior
  procedure completes. On a NimBLE host reset, `on_reset()` clears the
  session table and calls `ble_services_on_reset()` so stale HID/FIDO
  connection slots and FIDO ownership are dropped (with `ble_services_poll`
  cancelling any in-progress BLE FIDO request); an unsubscribe event never
  allocates a new connection slot after disconnect.
- `transport_stop(&g_app.transport)` sets `t->running=false`, calls
  `usb_osm_stop()`, stops advertising/terminates BLE connections, stops and
  deinitializes NimBLE (`nimble_port_stop`/`deinit`), resets event/state
  queues and slot state (`ble_session_clear`, all clients disconnected).
  `transport_start()` re-initializes NimBLE/GATT/name/power state and starts
  the host task. While stopped, `transport_poll()` services only the dev USB
  debug-only CDC mux (printable `CMD:` lines; binary OSM frames discarded;
  no OSM client/session) and does not touch NimBLE; send/can-send reject.
  `transport_set_power_saving(t, enabled, advertise)` slows unlocked BLE
  advertising to 1500-2000 ms while the screen is off (no-op on non-NimBLE
  backends). Renaming the device refreshes the GAP name and restarts
  advertising so scans and GAP reads see the new name immediately.
  `transport.c` adds `t->running` (`transport.h`). BLE FIDO
  partial-reassembly requests time out after 5 s (desktop test override
  `OSM_FIDO_BLE_RX_TIMEOUT_MS` 50..60000 ms) so a stalled bonded peer cannot
  hold the FIDO owner slot indefinitely.
- `transports.js` keeps the first TX characteristic listener alive per
  Bluetooth device and routes notifications to the active `WebBluetoothLink`.
  Chromium continues delivering `characteristicvaluechanged` to the first
  characteristic wrapper after a reconnect even though a freshly retrieved
  wrapper must be used for `startNotifications()`/writes. On disconnect it
  clears `activeLink` without removing that first listener; closing an old
  link does not clear a newer active link. Complete messages are hashed and
  processed strictly in arrival order (`inboundChain`: hash -> await
  `onEnvelope` acceptance/save -> ACK). If `onEnvelope` returns false/throws,
  the connection closes/disconnects or localStorage save fails, the browser
  withholds the transport ACK and rolls back the unsaved queue/diag/name
  update so the device keeps the envelope queued for retry/reconnect.
- Pending key exchanges are recoverable: `ensure_pending_kex_queued()` queues
  every `PENDING_SENT` contact's `OSM:KEY:<name>:<own_pubkey>` on pairing,
  HELLO reconnect and unlock (deduped in the outbox; the web app dedupes cards
  by message ID). The Key Exchange screen's `Resend key` button requeues the
  key on demand.
- Up to 4 concurrent BLE connections (`CONFIG_BT_NIMBLE_MAX_CONNECTIONS=4`);
  paired hosts up to 8 persisted.
- Host clients are accepted after TX subscribe and ATT MTU >= 203 (the OS
  central negotiates MTU for host links; the firmware transport itself does
  not initiate an MTU exchange for them). NimBLE central/observer/GATT-client
  roles are enabled for nearby exchange: the initiator performs its own MTU
  exchange (>=107) and discovers `0xFE10`/`0xFE11` on its separate connection;
  the responder registers the nearby service alongside `0xFE00`/HOGP/FIDO, and
  all central+peripheral links share the 4-connection limit.
- Advertising includes 128-bit service UUID + up to 8-char name; full name in
  scan response; INFO read returns current device name. Advertising cadence is
  explicit: 150-250 ms when no slot is connected, 500-750 ms when a companion is
  already connected (slow extra pairing discovery to save radio wakeups) and
  1500-2000 ms while the display is off (`transport_set_power_saving`, screen
  off); locked devices stop the NimBLE stack entirely (no advertising or
  connections, so OSM GATT/HOGP/BLE FIDO are unavailable until unlock).
  On connection the peripheral requests an 80-120 ms connection interval
  (`ble_gap_update_params`, `BLE_GAP_CONN_ITVL_MS`) to reduce radio/CPU wakeups
  while keeping web app traffic responsive. `transport_set_fast_link(t,
  client_idx, enable)` is called by `fw_update.c` for the transfer-initiating
  client after `hal_ota_begin()` succeeds and restored by
  `fail_update()`/`clear_session()` on failure, cancel, lock, timeout,
  disconnect or session teardown. While receiving, only that BLE client's slot
  switches to 7.5 ms (`itvl_min=6`, `itvl_max=6`) and requests LE 2M PHY;
  other connected BLE clients stay on the low-power interval. BLE 4.0 centrals
  reject 2M PHY (`BLE_ERR_UNSUPP_REM_FEATURE`, rc 538; logged `BLE fast PHY
  request failed rc=538`) and stay on 1M while still accepting the faster
  interval. NimBLE requests Data Length Extension automatically after connect;
  modern centrals negotiate it, older ones ignore it.
  `CONFIG_BT_NIMBLE_MSYS_1_BLOCK_COUNT=48` in `firmware/sdkconfig.defaults`
  (upstream default 12) prevents burst diagnostics/update notifications from
  exhausting NimBLE mbufs (each 200-byte notification consumes a data + ATT
  header block); `transport_send_raw` logs free mbuf count and rc on failure.
  Other backends implement `transport_set_fast_link(t, client_idx, enable)` as
  a no-op (`transport_tcp.c`, `transport_ble_bluez.c`,
  `firmware/main/transport_qemu.c`).
- USB composite FIDO HID queues up to 48 reports (`USB_FIDO_QUEUE_LEN`, enough
  for a full `FIDO_MAX_MESSAGE` request; compile-time asserted) and drains the
  full queue each poll so multi-report CTAP2 requests are not dropped
  mid-flight. A failed report write aborts the remaining CTAPHID/HID/BLE
  response fragments instead of emitting a corrupt continuation sequence. The
  dev composite CDC debug/OSM mux aborts an incomplete debug line when a
  binary frame start (non-printable) arrives instead of swallowing the binary
  frame as command text, and ignores bare CR/LF lines at a frame boundary
  instead of treating them as a binary length header. Malformed six-byte CDC
  frame headers (zero/oversized length + UUID) are consumed completely before
  resynchronizing. `usb_osm_can_send()` requires TX FIFO space for the first
  fragment so a stalled USB host cannot block outbox flushing through repeated
  per-fragment waits. `ble_services` drops connection-table/FIDO-owner state
  for failed connects, bumps the session generation and clears stale FIDO
  ownership/state on a reused handle, and processes GAP events for
  central-role links; NimBLE connection-reattempt progress is informational
  and no longer fails a nearby connect early. Failed USB-OTG composite init
  restores the saved USB-Serial/JTAG interrupt-enable mask.
- `messages_make_ciphertext()` requires a valid identity, contact, and
  decodable peer public key; missing/corrupt keys return false so the
  conversation shows `Could not encrypt message` and no plaintext placeholder
  envelope is stored or queued. Message deletion/reset paths wipe slots with
  `crypto_wipe`.
## Developer Tooling (`./dev`)

One executable at repo root drives the full workflow (code in `tools/osm_dev/`):

```bash
./dev doctor                 # deps, SDL2, Node/uv, ESP-IDF, OpenOCD/GDB/QEMU, udev/board
./dev setup submodules       # git submodule update --init --recursive
./dev setup udev             # one-time sudo install of tools/udev/99-osm-esp32s3.rules
./dev build [sim|debug|asan|ble|firmware|all] [--clean]
./dev run [--variant ...] [--port 19200] [--name Alice] [--data-dir DIR] [--reset] [--headless]
./dev up [--count N] [--reset] [--detach] [--headless] [--no-open] [--no-web] [--web-port P] [--port-base P]
./dev status | logs [service] [-f] [-n N] | down
./dev debug [--break SYMBOL] [--port P] [--name NAME] [--reset] [--headless]
./dev test [quick|ui|standard|all|tooling|node|bridge|builtin|touch|storage|firmware_update|fuzz|fido2|e2e|webui|authsite|asan|qemu] [--list] [--keep-going] [--no-build]
./dev firmware doctor|build|flash|flash-monitor|monitor|erase|size|menuconfig|openocd|gdb|qemu|qemu-test
./dev clean [--sim|--firmware|--state|--all]
```

- `./dev firmware build` accepts `--prod --signing-key PATH` (Secure Boot v2
  signing key, or `OSM_PRODUCTION_SIGNING_KEY`), `--qemu`, `--update-keys-file
  PATH`, `--clean`, `--fresh-config`, `--verbose`. `--prod` and `--qemu` are
  mutually exclusive; `--prod` also requires a signing key. `flash` accepts
  `--port`, `--no-build`, `--monitor`; `erase` requires `--yes`; `qemu-test`
  accepts `--timeout` (default 180 s), `--no-build`, `--fresh-config`.

- Runtime state is isolated under `/tmp/osm-dev-$UID/` (`OSM_DEV_STATE_DIR`
  overrides): `session.json`, `devices/<slug>/` persistent simulator data
  (including `device_clock.json` clock offset/timezone), `logs/`, and
  `test-runs/latest/` logs/screenshots. `./dev up` runs foreground
  with live prefixed logs and Ctrl+C cleanup; `-d` detaches. Auto-selects free
  ports in 19200–19209 and 8787+; simulator state persists until `--reset`.
- Simulator build variants: `sim` -> `osm/build/` (RelWithDebInfo),
  `debug` -> `osm/build-debug/`, `asan` -> `osm/build-asan/`
  (`-DOSM_ENABLE_SANITIZERS=ON`, ASan+UBSan), `ble` -> `osm/build-ble/`.
  `./dev build` injects `PKG_CONFIG_PATH=$HOME/opt/sdl2/lib/pkgconfig` if
  present. CMake defaults `CMAKE_BUILD_TYPE` to RelWithDebInfo; simulator CLI
  supports `--help`, `--version`, `--data-dir DIR` (creates + chdirs).
- `./dev test` runs suites sequentially, streams logs into artifacts, parses
  built-in summaries, and redirects touch/web screenshots via
  `OSM_SCREENSHOT_DIR` so the local `tests/screenshots/` directory is not dirtied. Groups:
  `quick` = tooling,node,bridge,builtin,fido2; `ui` = builtin,touch,webui;
  `standard` (default) = tooling,node,bridge,builtin,touch,storage,
  firmware_update,fuzz,fido2,e2e,webui,authsite; `all` = standard,asan,qemu.
  `webui` includes browser UI + TOTP/QR plus `pwa-webui`
  (`companion-app/tests/pwa_test.py`, expects `PWA TEST PASSED`).
  `OSM_SIM_BINARY` points Python test helpers at
  `osm/build-asan/secure_communicator` for the sanitizer suite (built-in,
  touch/Home, 4 critical E2E tests, firmware update, fuzz, FIDO2 and storage).
  `.github/workflows/ci.yml` runs web/node/bridge, `./dev test quick
  storage firmware_update fuzz`, firmware builds/signing, Pages catalog/release;
  `.github/workflows/soak.yml` runs extended fuzz/soak every 6 hours.
  `tests/dev_tool_test.py` covers CLI/help, simulator CLI/data-dir, udev rule
  syntax, firmware helper defaults, catalog/staging/static-analysis helpers
  and a live two-simulator + web bridge session start/status/logs/stop.
- Firmware commands auto-detect `~/opt/esp-idf-v5.5.5` and
  `~/opt/esp-idf-tools` and source `export.sh` internally (manual shells must
  set `IDF_TOOLS_PATH=$HOME/opt/esp-idf-tools` before sourcing). Dev build
  uses `firmware/build/` + `firmware/sdkconfig`; production build uses
  `firmware/build-prod/` + `firmware/sdkconfig.prod` + generated
  `firmware/sdkconfig.prod.signing` holding `CONFIG_SECURE_BOOT_SIGNING_KEY`
  (pass `--prod --signing-key PATH` or `OSM_PRODUCTION_SIGNING_KEY`).
- Hardware dev/JTAG: ES3C35P USB-C is native USB-Serial/JTAG (`303a:1001`,
  console config `CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG=y`). `./dev firmware flash`
  auto-detects `/dev/ttyACM*` (sysfs VID/PID), checks rw access, builds dev
  incrementally, flashes and reminds about the post-first-flash physical
  replug. `./dev firmware openocd` runs OpenOCD with
  `board/esp32s3-builtin.cfg` (`OPENOCD_SCRIPTS` from export.sh);
  `./dev firmware gdb` starts OpenOCD if :3333 is closed, runs
  `monitor reset halt`, sets `thbreak app_main`, continues, and stops its own
  OpenOCD on exit (`--tui/--no-reset/--no-break/--elf/--no-build`). `--check`
  validates tools/rules/board. udev rule grants `plugdev` + `uaccess` to
  `303a:1001/1002` on `usb|tty`.
- QEMU firmware simulator: `CONFIG_OSM_QEMU_TEST` +
  `firmware/sdkconfig.qemu.defaults` build `firmware/build-qemu/` with UART0
  console, `CONFIG_FREERTOS_UNICORE=y`, `CONFIG_ESPTOOLPY_FLASHMODE_DIO=y`
  (QEMU SPI-flash reads fail under QIO; QEMU only emulates CPU0 reliably),
  `CONFIG_COMPILER_OPTIMIZATION_SIZE=y` to fit its 1 MB factory partition
  (delete/regenerate stale `firmware/sdkconfig.qemu` with `--fresh-config`
  after QEMU default changes), headless LVGL display in `main.c`, SDMMC stubbed
  in `hal_sd_esp.c`, `transport_qemu.c` in-memory loopback harness, and
  `qemu_test.c`.
  `./dev firmware qemu-test` builds then runs `idf.py qemu --qemu-extra-args
  "-m 8M"` (matches 8 MB PSRAM; idf's default 32 MB exhausts flash MMU
  mappings), captures `OSM_QEMU_TEST:` markers with timeout, requires
  `PHASE1_PASS`, `PHASE2_PASS`, `PHASE3_PASS` and cumulative `RESULT:PASS`
  (128 checks across three boots via RTC_NOINIT phase/count state; app
  957,456 B / `0xe9c10`). Phase 1
  (47 checks) covers fresh Setup, PSRAM/LittleFS/tasks, RNG/crypto, PIN vault,
  contacts/messages/revision/pending key, pairing approval, HELLO reauth, DIAG
  JSON, rename, `OSM:TIME`, fragmented `OSM:MSG` + host ACK clearing outbox,
  pre-staging a legacy locked-inbox entry via `locked_inbox_add()/save()` for
  upgrade coverage, and streaming/copying the running factory image into
  `ota_0` through the real `hal_ota_begin/write/finish/commit` HAL (selecting
  `ota_0` for reboot while the running slot stays factory); phase 2 (69
  checks after `esp_restart`) verifies booting from committed `ota_0` plus boot
  confirmation, lock screen/vault not loaded, erase refusal while locked,
  device-tier name/host, NVS clock/tz restore, transport stopped while locked
  (`transport.running=0`), injected locked auth/pair/DIAG/TIME/ciphertext
  envelopes ignored, wrong PIN, correct unlock processes the legacy inbox and
  restarts transport, lock-config storage faults (failed clearing failure
  streak fails closed, pending save blocks unlock until retried), restored
  vault data/host, raw storage-partition scans for plaintext sentinels, real
  `hal_storage_erase_all()` partition/NVS all-`0xFF` erase and remount,
  interrupted-erase marker recovery via `hal_storage_boot_recover()`, injected
  partition/NVS erase failures that return `FAILED`/false while preserving the
  marker until retried recovery succeeds, a second real OTA copy from `ota_0`
  to `ota_1`, then a probe and `app_factory_erase()`; phase 3 (12 checks after
  the real erase/reboot) verifies fresh Setup, no PIN/vault key, empty RAM
  state, persistent hardware device ID, committed `ota_1` slot preserved,
  removed old vault/device files and plaintext, removed old NVS namespace/
  marker, and writable storage with a regenerated dev root. Large buffers in
  `qemu_test.c` are static because the main task stack is 8 KB. `qemu` profile
  is supplemental; it does not emulate ST77922/ST7123, SD, BLE or fuses.
  `idf_tools.py install qemu-xtensa` installs QEMU.

### Signed firmware updates (shared + firmware)

- Shared engine `osm/src/fw_update.c/.h` + modal `osm/src/screens/scr_update.c/.h`:
  256-byte `.osmfw` header (`OSMFW1\0\0`, version, image size, secure version,
  flags, board/version/build ASCII, image SHA-512, reserved, Ed25519 signature
  over `SHA-512(header[0:192] || image)`), streaming SHA-512 (`crypto.c`),
  direct streaming into the inactive OTA slot (no microSD required), first 288
  image bytes retained for descriptor checks, hash + signature verification
  against the `OSM_FW_UPDATE_KEYS` trust table (`fw_update_pubkey.h`: dev key
  in dev builds, production table when `OSM_FW_USE_PROD_KEY`; multiple entries
  enable bridge-release key rotation without header changes), ESP app
  descriptor checks (magic `0xABCD5432`, project `osm_firmware`, version match,
  secure_version match — exact in production, dev allows descriptor 0),
  `hal_ota_finish()`/`hal_ota_commit()` (`esp_ota_end` image validation then
  `esp_ota_set_boot_partition`; `hal_ota_begin()` pre-erases the image-sized
  inactive region with block erases and calls `esp_ota_abort()` on the
  returned handle if `esp_ota_begin()` fails after allocating its ops entry).
- Protocol: `FW_BEGIN` -> prompt -> `FW_STATUS:preparing` -> `FW_READY:2:<max_frame>:<window>:<size>`
  -> binary `0xFE06` frames `[u32 LE offset][bytes]` within `window` ->
  cumulative `FW_ACK:<processed>` after durable flash/hash (4 KiB/100 ms) ->
  `FW_STATUS:verifying` -> `FW_STATUS:installing:100` -> `FW_INSTALLED` ->
  reboot; errors
  `FW_DENIED`/`FW_ERROR`; only the initiating authed host can drive a session,
  other hosts ignored, `PAIR_DENIED:busy` while active. Locking aborts an
  active update via `fw_update_on_lock()` (`FW_ERROR:locked` sent while the
  link is still up before transport stops and OTA handle abort); locked
  devices are otherwise unreachable and `FW_DENIED:locked` is handler-level
  defense-in-depth. Prompt timeout 120 s, receive 30 s (desktop env
  overrides `OSM_FW_PROMPT_TIMEOUT_MS`/`OSM_FW_RECV_TIMEOUT_MS`/`OSM_FW_TRANSFER_TIMEOUT_MS`),
  pump progress refreshes receive activity while draining buffered ring data,
  absolute transfer deadline 15 min (`FW_TRANSFER_TIMEOUT_MS=900000`), reboot
  1.5 s; abort on failure/timeout/disconnect/lock leaves running slot
  selected. On approval `fw_update_user_approve()` refreshes battery telemetry
  and fails with `FW_ERROR:low_battery` when a reported battery is <=15%
  (`APP_BATTERY_FLASH_MIN_PCT`), before enabling the BLE fast link after
  `hal_ota_begin()`; while receiving, the same check runs at most every 2 s
  (`FW_BATTERY_CHECK_MS`) before each write and aborts cleanly if the
  battery drops. `fail_update()`/`clear_session()` restore low-power link.
  Unpairing the requesting host or replacing its connection
  (`fw_update_on_host_removed()`) cancels a prompt/preparing/receiving update
  with `FW_ERROR:disconnected` (when still connected) and hides the update
  overlay; an installed result is hidden without cancelling its scheduled
  reboot.
  The binary stream uses BLE ATT-MTU-sized frames (2M/MTU 247 → 244 B,
  8 KiB window; lower MTU → 200 B, 4 KiB), USB/TCP 1 KiB frames and 32 KiB
  window; the app loop pumps up to 16 KiB/tick in 4 KiB writes and sends
  cumulative ACKs.
  USB CDC drains up to 16 KiB/poll (TinyUSB refills asynchronously); details in
  `docs/FIRMWARE_UPDATE.md`. Hardware verification:
  `tests/firmware_ota_test.py` (gated `OSM_HARDWARE_OTA_TEST=1`; browser hash/
  board guards, prompt deny/cancel, bad-signature/bad-image/ota_failed over
  BLE, reset mid-transfer, full A/B updates across both slots, boot
  confirmation resets, HELLO reconnect, unpair; rebooted/locked boots now
  verify transport/SD off, reopen console, unlock and wait for BLE proxy
  reconnect before continuing; 0.6.2 snapshot run 701.34 s (11:41) total,
  current-tree result in `docs/HARDENING.md`; leaves board unlocked with hosts
  removed; details in [Hardware tests](#hardware-tests-real-es3c35p-board)).
- Firmware HAL `firmware/main/hal_ota_esp.c` opens the inactive OTA slot with
  `esp_ota_begin(part, image_size, ...)` (block-erases the image-sized region
  up front), streams with `esp_ota_write`/`esp_ota_end` and commits with
  `esp_ota_set_boot_partition`; refuses update while running image is
  `ESP_OTA_IMG_PENDING_VERIFY`. `app_init()` calls `hal_ota_boot_complete()`
  (`esp_ota_mark_app_valid_cancel_rollback()`) only when `!g_app.storage_error`
  and `!lock_is_corrupt()`;
  `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y` rolls back boot if not confirmed.
  Production also sets `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK=y` +
  `CONFIG_BOOTLOADER_APP_SECURE_VERSION` matching `SECURITY_VERSION` (compile
  error if mismatched). Desktop HAL streams to `fw_slot_image.bin.tmp`,
  atomically commits to `fw_slot_image.bin`, supports env failure injection
  (`OSM_OTA_FAIL_BEGIN`, `OSM_OTA_FAIL_WRITE_AT`, `OSM_OTA_FAIL_FINISH`,
  `OSM_OTA_FAIL_COMMIT`), and `hal_ota_reboot()` returns false.
- Self-owned builds: `OSM_FW_UPDATE_KEYS_FILE` (configure) or
  `./dev firmware build --update-keys-file PATH` replaces the trust table with
  up to 8 keys via `tools/ci/gen_update_keys.py` ->
  `osm_fw_update_keys_generated.h`; `fw_update_key_type()` reports `custom`
  and dev/prod tables are excluded. `tools/osm_dev/owner_init.py --out DIR
  --label owner [--with-device-root-key]` generates an owner key bundle
  (update signing seed, trust table, optional Secure Boot PEM when
  `espsecure.py` is available, HMAC_UP template) without opening a serial
  port or burning eFuses. See `docs/OWNERSHIP.md`.
- Signing tooling: `tools/osm_dev/fw_pack.py` (`pack`/`keygen`/`inspect`,
  dev seed checked in, strict header validation; `keygen` creates mode-0600
  files with `O_EXCL` and refuses existing targets unless `--force`;
  `inspect` requires `--pubkey-hex`/`--dev-key` unless `--parse-only` and
  reports `signature_verified`). `tools/ci/pack_firmware.py` reads/validates
  the image once, enforces the 2 MB ES3C35P OTA slot limit (`0x200000`),
  validates
  app descriptor/version/secure version and checks the signing key belongs to
  the built-in or `--update-keys-file` trust table before signing; production
  seed via `OSM_FW_SIGNING_KEY` (hex seed in CI secret) or `--key-file PATH`
  (for example a local `~/.config/osm/fw_prod_signing_key.hex`; never
  committed); the locally built Secure Boot-signed production image (local
  signing key; not flashed, no eFuses burned) is 1,445,888 B / `0x161000`
  (unsigned 1,441,792 B / `0x160000` + 4 KiB signature; a `.osmfw` adds the
  256-byte header → 1,446,144 B total), while CI publishes production packages
  only when repository `OSM_PRODUCTION_SIGNING_KEY`/`OSM_FW_SIGNING_KEY`
  secrets are configured; `tools/ci/build_release_catalog.py` builds the Pages schema 2 stable-release
  catalog from GitHub Releases (downloads `osm_firmware-dev/prod.osmfw` assets,
  verifies release `SHA256SUMS`, stores them under
  `firmware/releases/<tag>/`, writes manifest newest release first, skips
  drafts/prereleases/non-v semver tags, validates header version == tag, caps
  the newest 20 stable releases). `catalog.yml` runs on master/main push and
  dispatch; `release` job dispatches it after creating/updating a tag release.
  CI/soak workflows cover tests/builds/releases.
- Storage erase: `hal_storage_erase_all()` returns `OK` / `UNCHANGED` /
  `FAILED`; firmware stages NVS marker `osmstore/erase_pending`, erases and
  verifies all-`0xFF` storage partition, retries NVS erase, and
  `hal_storage_boot_recover()` (returns bool) completes and verifies
  interrupted erases before mount; `nvs_init_or_recover()` in `main.c`
  retries/restarts fail-closed if recovery fails, and only erases NVS on
  `ESP_ERR_NVS_NO_FREE_PAGES`/`ESP_ERR_NVS_NEW_VERSION_FOUND` (other init
  errors retry/restart without discarding root/markers). Desktop unlinks `osm_data.img` while open and keeps `device_root.bin`
  (one-way-root analog). `app_factory_erase()` stops transport (NimBLE
  stop/deinit) and unmounts SD before erasing, re-starts/remounts on
  `UNCHANGED`, clears sessions, wipes vault/device/host/outbox/legacy
  locked-inbox/lock/static storage keys + UI text, sets
  `g_app.factory_erased` (deinit skips saves), and reboots/exits; `FAILED`
  still reboots fail-closed for boot
  recovery. Lock/storage init fails closed (`locked=1, corrupt=1`) when
  LittleFS or the device root is unavailable instead of showing Setup.
- Input/output bounds: the Companion App enforces the device envelope limit
  (`MAX_ENVELOPE_SIZE=2047` bytes, visible ASCII 0x21–0x7e without
  quotes/backslash)
  before queueing; contacts reject duplicate names; HELLO/UNPAIR token
  comparisons are constant-time; `app_load_vault()` fails closed on a
  corrupt/missing identity when vault data exists; lock/write/key buffers use
  volatile `crypto_wipe()`; duplicate `OSM:MSG` ciphertexts are ignored
  against stored messages via the persisted 128-bit SHA-512 digest
  (replay/outbox resend protection survives reloads). X25519 public keys are
  validated for a nonzero contributory shared secret (`crypto_pubkey_valid()`,
  rejecting all-zero and low-order points) on contact/host-key ingestion,
  contact/pending-key load, nearby wire validation, and again in
  `crypto_encrypt()`/`crypto_decrypt_raw()` (shared-secret check before box
  encryption). Message text must be valid UTF-8 on store load, `messages_add()`
  (UI/debug/inbound), and inbound decryption (invalid decrypted plaintext is
  dropped/ACKed and never persisted, so the next boot stays healthy).
- Tests: `tests/fw_update_test.py` (20; includes binary window pipelining/client isolation, irregular frame sizes, frame-gap rejection, commit preservation, duplicate-offset/mid-transfer lock abort, host unpair/replacement prompt/transfer abort and result cleanup, hidden/installed reboot-failure session cleanup, transfer deadline, approval/mid-transfer low-battery refusal and whole-KB progress),
  `tests/fuzz_soak_test.py` (5; parser + device FW/protocol + random header
  mutation fuzz, random malformed stream frames, TOTP URI parser fuzz,
  reconnect soak, lock cooldown persists across reboot),
  `companion-app/tests/firmware.test.mjs` (7), Node total 57, `tests/fido2_test.py` (41;
  clientPIN/UV protocol 1/2, retry/lockout/power-cycle, malformed/blank PIN
  input without retry consumption, credential management/account picker
  (`0x0A` only; `0x41` returns `INVALID_COMMAND` `0x01`), reserved `u2f:` RP
  prefix rejection, counter store separation, missing-counter fail-closed,
  PIN-save storage fault, reset credential-first order, failed reset/PIN
  modal refresh, Security Key list/PIN/delete-by-credential-ID/reset UI,
  pairing/FIDO/update-result prompt mutual exclusion, BLE reassembly timeout
  and malformed-start partial discard, corrupt PIN/counter, prior
  protocol/crypto/framing/prompts),
  `tests/ui_nearby_test.py` (16 nearby-exchange tests), `tests/ui_touch_test.py`
  (57 test functions; touch suite totals 103 with Home/Nearby/PM/TOTP/protocol
  v2/USB CDC; 9 work-queue tests cover unified 12h
  clock/Date & Time/restart, Change PIN validation/cooldown/reboot/rollback,
  persisted screen timeout settings + dim/off/wake/restart, lock
  warnings/cooldown countdown/reboot/expiry/recovery, and capacity visibility
  for contacts/messages/outbox, hosts/pending keys/legacy locked inbox, and
  passwords/authenticator; also locked-state transport/SD stop+restore,
  legacy locked-inbox display via `CMD:TEST_LOCKED_INBOX`, erase-all-data
  cancel/confirm, microSD untouched, fresh Setup with new desktop random ID,
  screen dim/off/wake behavior, tap release/slop guard, blank/short PIN local
  validation, wake preserving dirty Date & Time edits, conversation delete
  feedback, add-contact rollback refresh, pending-key Dismiss Key rollback and
  safe-mode Retry/confirmed erase),
  `tests/ui_home_test.py` (3; Home launcher tiles, bottom-edge swipe-up return
  and rejection on non-edge/partial/keyboard/modal swipes, Back-to-Home, Lock
  tile, live 12-hour clock/unread badge), `tests/ui_password_manager_test.py` +
  `tests/password_manager_data_test.py` (9; entry/field CRUD, view/edit,
  persistence, long-press HID typing/no-keyboard, UTF-8 rejection without
  partial typing, RAM wipe on edit/delete via `CMD:PM_RAM_CONTAINS`, entry
  resume after Date & Time/Hosts/Outbox, lock wipe, at-rest encryption,
  corrupt-store fail-closed/recovery and factory erase),
  `tests/ui_totp_test.py` + `tests/totp_data_test.py` +
  `tests/totp_protocol_test.py` (9; RFC 6238 vectors, otpauth/Base32 parser,
  live codes/countdown, rename/delete, entry resume after Date & Time,
  companion provisioning protocol success/denial/locked/unreachable/full,
  encrypted at-rest wipe/fail-closed/erase), web UI test flows (`ui_test.py`, `totp_ui_test.py`, `pwa_test.py`;
  locked-device disconnect/refused-bridge/unlock-reconnect coverage).

## Building & Running

### OSM — Desktop simulator (TCP default)

Needs SDL2 (`libsdl2-dev`, or local prefix `PKG_CONFIG_PATH=$HOME/opt/sdl2/lib/pkgconfig`,
runtime `LD_LIBRARY_PATH=$HOME/opt/sdl2/lib`). Prefer `./dev`; direct:

```bash
./dev run                                   # incremental build + persistent data dir
./dev up                                    # Alice + Bob + web companion
cd osm && mkdir -p build && cd build
cmake .. && make -j$(nproc)
./secure_communicator                       # 320x480, port 19200
./secure_communicator --help                # options/env
./secure_communicator --version
./secure_communicator --data-dir DIR        # state directory
./secure_communicator --zoom 2              # 640x960
./secure_communicator --name Bob --port 19201
./secure_communicator --test                # 100 built-in checks + 33 screenshots
```

### Web Companion

No build step. Production URL from GitHub Pages:
`https://faisal-shah.github.io/offline-secure-messenger/`.
Workflow `.github/workflows/catalog.yml` stages the 14 static files
(`index.html`, `styles.css`, `app.js`, `protocol.js`, `transports.js`,
`firmware.js`, `totp.js`, `manifest.webmanifest`, `sw.js`,
`icons/icon-192.png`, `icons/icon-512.png`, `vendor/jsQR.js`,
`vendor/JSQR_LICENSE.txt`, `vendor/README.md`) via `tools/ci/stage_web.py`,
then runs `tools/ci/build_release_catalog.py` to pull
all stable GitHub Releases (`osm_firmware-dev/prod.osmfw` + `SHA256SUMS`) into
`firmware/releases/<tag>/` and write `firmware/manifest.json` (schema 2), then
deploys with `actions/upload-pages-artifact` + `actions/deploy-pages` (Pages
source must be GitHub Actions; environment allows only the `master` branch, so
`ci.yml`'s tag `release` job dispatches `catalog.yml --ref <default-branch>` after
publishing a release). The Companion App shows stable releases for the
device's board/update key newest-first in a selectable list (`#fw-release-select`,
default latest; local/owner builds use local file selection). Unreleased master
builds are not published in the stable catalog. GitHub release asset downloads
lack CORS headers, so the browser downloads the server-built same-origin copies
under `./firmware/releases/...`. The offline/PWA shell: `index.html` links
`./manifest.webmanifest` and `./icons/icon-192.png`; `app.js` registers
`./sw.js` best-effort after boot with `updateViaCache: "none"` (failures in
insecure/blocked contexts ignored); `sw.js` uses manual `SHELL_VERSION`,
precaches only the named static shell assets into
`osm-companion-shell-<SHELL_VERSION>`, serves shell asset/navigation requests
network-first with cache fallback and cache refresh, activates with
`skipWaiting()`/`clients.claim()` and deletes old `osm-companion-shell-*`
caches; requests outside the worker scope, non-GET, `/firmware/*`, `/api/*`
pass to the network and are never cached; all URLs are relative for GitHub
Pages project subpaths. `run_local.py` allowlists the same 14 files with
manifest/JS MIME types + sim bridge on `127.0.0.1:8787`:

```bash
./dev up                                    # simulators + bridge + browser (Ctrl+C stops)
./dev up -d / ./dev down                    # background session
./companion-app/run_local.py                # direct: browse http://127.0.0.1:8787/
```

### OSM — ESP32-S3 firmware

Requires ESP-IDF v5.5.5 (`~/opt/esp-idf-v5.5.5`) and managed components pinned
in `firmware/components/osm_board/idf_component.yml` (LVGL 9.4.0,
esp_lvgl_port 2.9.0, esp_lcd_st77922 2.0.2, esp_lcd_touch_st7123 1.0.2,
led_strip 3.0.3). `firmware/main/CMakeLists.txt` compiles shared `osm/src`
with `OSM_MCU_BUILD`. Delete `firmware/sdkconfig` (or pass
`./dev firmware build --fresh-config`) when changing `sdkconfig.defaults`
(e.g. FreeRTOS trace facility).

```bash
./dev firmware doctor
./dev setup udev                            # one-time Linux USB permissions
./dev firmware build                        # firmware/build/
./dev firmware flash --monitor              # auto-port, incremental build, flash+monitor
./dev firmware gdb                          # OpenOCD + GDB via built-in USB-JTAG
./dev firmware qemu-test                    # ESP32-S3 QEMU boot/storage/lock/protocol tests
# direct alternative (must set IDF_TOOLS_PATH first):
export IDF_TOOLS_PATH=$HOME/opt/esp-idf-tools
. ~/opt/esp-idf-v5.5.5/export.sh
cd firmware && idf.py set-target esp32s3 && idf.py build
idf.py -p /dev/ttyACM0 flash monitor
```

**After the first flash over other firmware, physically unplug/replug USB-C.**
LCD reset is tied to CHIP_PU; USB reset does not reset the panel.
**Dev debug touch console:** `CONFIG_OSM_DEBUG_UI=y` in dev builds accepts
`CMD:TAP/TOUCH_*/LONGPRESS/SWIPE/UI_STATE/BUSY`, plus `CMD:UNPAIR_ALL`,
`CMD:RESET` (`esp_restart()`), `CMD:STATE` (contacts/hosts/outbox/active host/
storage/battery/SD summary), `CMD:DIAG` (heap/PSRAM/reset reason JSON),
`CMD:DIAG` includes `screen_dim_ms`/`screen_off_ms`; `CMD:BATTERY`, `CMD:SD`,
`CMD:POWER` (query state/level/configured brightness/effective timeouts/overlay;
`POWER:BRIGHTNESS:<5..100>`, `POWER:ON|DIM|OFF`,
`POWER:TIMEOUT:<dim_ms>:<off_ms>` runtime-only override that does not persist),
`CMD:PM:STATS`/`PM:RAW`,
`CMD:LP:STATS|RESET|TEST:<ms>|RESULT|CLEAR`, `CMD:FW_STATE`,
`CMD:PEER_STATE` (nearby exchange initiator/prompt/candidate state),
`CMD:BLE_STATE` (`running`/`transport` plus NimBLE slot generation/MTU/
subscription/fast-link state), `CMD:TOUCH_STATE` (ST7123 present/Smart Wake/
low-power/INT/registers), `CMD:LOCK_STATE` (includes `sd`/`transport`),
`CMD:PBKDF2_KAT` (PBKDF2-HMAC-SHA512 known-answer vectors plus timed
96,000-iteration KDF) and dev-only
`CMD:TEST_HANG[:ms]` (deliberately blocks the subscribed LVGL task for the
Task WDT reset/crash-counter/safe-mode hardware test) on the
USB-Serial/JTAG console for hardware UI automation, low-power bench and
reset/persistence checks
(`tools/osm_dev/hw_ui.py`,
`tests/firmware_ui_test.py`, `tests/firmware_storage_test.py`); disabled in
production and QEMU defaults. See `docs/DEVELOPMENT.md`.
`tools/osm_dev/ble_tcp_proxy.py` + `tests/firmware_webapp_test.py` drive the
static companion web app in Chromium against real hardware over BLE;
`tests/firmware_ota_test.py` additionally drives the signed BLE OTA flow
against the board's real A/B slots (`OSM_HARDWARE_OTA_TEST=1`, final run
701.34 s / 11:41 on BLE 4.0, leaves the board unlocked with hosts removed);
`tests/firmware_recovery_test.py` (`OSM_HARDWARE_RECOVERY_TEST=1`) exercises
deliberate Task WDT hang resets, crash counter, safe mode and Retry on
hardware; `OSM_HARDWARE_RECOVERY_ERASE=1` additionally verifies confirmed
safe-mode Erase all data back to fresh Setup (leaves board unprovisioned;
re-run the UI erase flow afterwards); `tests/firmware_features_test.py`
(`OSM_HARDWARE_FEATURES_TEST=1`, 3 tests) covers Home/Security Key/PM/TOTP
plus clock/Change PIN/timeouts/capacity and lock warnings/cooldown;
`tests/firmware_nearby_test.py` (`OSM_HARDWARE_NEARBY_TEST=1`) covers the real
nearby BLE responder (prompt/duplicate/deny/self/cleanup/locked
unreachable).
`./dev test webui` covers two simulated firmware nodes + simulated web app
plus the TOTP/QR and PWA offline-shell browser tests. All hardware-gated tests
and env vars are listed in [Hardware tests](#hardware-tests-real-es3c35p-board).
**JTAG caveat:** USB-C is the native USB-Serial/JTAG controller (`303a:1001`);
OpenOCD uses `board/esp32s3-builtin.cfg` no external probe. Dev builds allow
JTAG; production fuses disable it. Wiring `plugdev` + udev rule is required for
non-root access; diagnose with `./dev firmware doctor` / `openocd --check`.
Docs: [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md).

## Running Tests

Preferred unified runner (isolated artifacts, no repo churn):

```bash
./dev test                  # standard: tooling,node,bridge,builtin,touch,storage,firmware_update,fuzz,fido2,e2e,webui,authsite
./dev test quick            # tooling,node,bridge,builtin,fido2
./dev test storage          # 40 OSM2 multi-chunk/corruption/SD-adoption/JSON-escaping tests
./dev test firmware_update  # 20 signed firmware update protocol/policy/UI tests
./dev test fuzz             # 5 fuzz/soak/lock-cooldown regressions
./dev test asan             # sanitizer build + builtin/touch/storage/critical E2E/fw-update/fuzz/fido2
./dev test webui            # browser UI + TOTP/QR + PWA offline shell (pwa-webui)
./dev test qemu             # ESP-IDF firmware in ESP32-S3 QEMU
./dev test all              # standard + asan + qemu
```

Test env overrides: `OSM_SIM_BINARY` selects simulator binary for
`osm_touch_helpers.py`/`e2e_test.py`, `OSM_SCREENSHOT_DIR` redirects touch/web
screenshots. Artifacts/logs under `/tmp/osm-dev-$UID/test-runs/latest/`.

### Built-in simulator tests

```bash
cd osm/build && rm -f osm_data.img
SDL_VIDEODRIVER=dummy ./secure_communicator --test   # exit 0, 100 passed
```

`--test` writes 33 screenshots to `osm/build/screenshots/`; the runner
validates exit code, results, BMP sizes, exact screenshot set and persistence.

### Protocol E2E tests (TCP)

```bash
SDL_VIDEODRIVER=dummy uv run --with pytest --with pynacl --with cryptography --no-project \
    pytest tests/e2e_test.py -v          # 25 tests (~25 s)
```

Covers KEX, encryption, fragmentation, offline queue/ACK/reconnect, adversarial
frames, kill/restart persistence, active-host routing across two paired hosts,
pairing metadata/approval/denial, diagnostics query, auth gating, clock sync,
host unpair, recipient metadata, `CMD:UI_*` flows, at-rest encryption (no
plaintext in image/logs), locked boot/device unreachable (transport stopped,
TCP connection refused, legacy locked inbox processed after unlock,
`sd=0,transport=0` / unlock restore, explicit eject preserved), PIN
wrong/cooldown/boot-locked, encrypted microSD mirror + corrupt/absent
fallback. `TcpClient` performs pairing automatically on connect
(`OSM_AUTO_PAIR=1`); e2e processes inherit `OSM_AUTO_UNLOCK_PIN=123456` and
`OSM_SD_DISABLE=1` unless a test overrides them (lock/SD tests do). Reconnect
tests reuse the same `TcpClient` (token via HELLO) so host identity persists.
`tests/storage_data_test.py` (40 tests) covers multi-chunk OSM2
roundtrip, SD mirror adoption without rewriting the card, six tamper/truncate/
append/reorder variants rejected with internal fallback, leftover `.tmp`/`.bak`
handling, corrupt device/host/legacy locked-inbox files failing closed, JSON
escaping/Unicode/control-character roundtrips, required current-writer
device fields/KDF-iteration floor, lock pending-save/clean-unlock skip,
contact-delete rollback, pairing/host-rename rollback, setup rollback/
fail-closed and outbox persist-routing-before-send via
`CMD:TEST_FAIL_STORAGE`.

### Touch UI E2E tests (320x480)

```bash
SDL_VIDEODRIVER=dummy uv run --with pytest --with pynacl --with cryptography \
    --with pillow --no-project pytest tests/ui_touch_test.py \
    tests/ui_home_test.py tests/ui_nearby_test.py \
    tests/ui_password_manager_test.py \
    tests/password_manager_data_test.py tests/ui_totp_test.py \
    tests/totp_data_test.py tests/totp_protocol_test.py \
    tests/protocol_v2_test.py tests/usb_cdc_client_test.py \
    -v                                         # 103 tests
```

Drives real LVGL pointer path (`CMD:TAP`/`SWIPE`/`TOUCH_*` at widget rects,
on-screen keyboard via `CMD:KEYPOS`+`CMD:TAP`, callout/slide correction,
mode cycle, and large digit-only scrambled PIN keypad layout/re-shuffle
checks). `start_ready(auto_pair=True)` completes touch Setup (keygen +
PIN entry/confirm `123456`); restarts boot on `LOCK` and `unlock_via_ui()`
types the PIN. Pairing tests use `auto_pair=False` to exercise the approval
modal. Covers setup + PIN setup/lock screen/boot lock, lock screen wrong PIN
retry + unlock legacy-inbox processing/transport+SD restore, Device & Hosts tabs and Settings auto-lock
cycling/Lock now, Outbox inspection/drop/cancel/live refresh/persist, contacts
CRUD/icons/compact modals, KEX, Assign Key, messaging, Inbox,
delete/paging, offline outbox+ACK, status bar host/compact-battery/badges/SD
icon layout, clock manual 12-hour Date & Time/AM-PM entry + restart
persistence + home/lock/bubbles/inbox 12-hour surfaces + host sync, SD menu
format/mount/eject/no-card fallback, device ID/rename/diagnostics persistence,
manual pairing approval/deny, locked-state transport/SD cutoff and legacy
inbox capacity fixture (`CMD:TEST_LOCKED_INBOX`), multi-host active
routing/recipient metadata, wrong-token rejection, device-side and host-side
unpair, HELLO reconnect + host rename + device-name broadcast, brightness
slider clamping/persistence/dim scaling, screen timeout settings
cycle/persistence and persisted dim/off/wake/restart behavior, lock attempt
warnings/cooldown countdown/reboot/expiry/recovery, capacity visibility
(contacts/messages/outbox + Device/Diagnostics cards, hosts/pending keys/
legacy locked inbox, passwords/authenticator), Change PIN validation/wrong current/
cooldown/reboot persistence/failed-save rollback and contact-delete/device-setting fault rollbacks (`CMD:TEST_FAIL_STORAGE`),
erase-all-data cancel/confirm/fresh Setup (microSD untouched, desktop new
random ID, new PIN setup works), and screen dim/off/wake-overlay/pairing-wake
behavior (`OSM_SCREEN_POWER=1`), plus Password Manager encrypted
entries/fields view-edit-persistence, long-press HID send exact-text/`No
keyboard connected`, lock wipe, corrupt-store fail-closed/recovery and factory
erase, and Authenticator TOTP entries (device local add via Base32/otpauth
URI, live codes/countdown/progress, rename/delete, companion provisioning with
metadata/algorithms, lock wipe, corrupt-store fail-closed/recovery, factory
erase). Saves PNGs to `tests/screenshots/` (gitignored) when run raw
(`./dev test` isolates artifacts).

### Web app tests

```bash
node --test companion-app/tests/protocol.test.mjs companion-app/tests/firmware.test.mjs companion-app/tests/totp.test.mjs   # 57 tests
uv run --with pytest --no-project pytest companion-app/tests/bridge_api_test.py -q   # 9 bridge API tests
SDL_VIDEODRIVER=dummy uv run --with playwright --with pynacl --with pillow \
    --no-project python companion-app/tests/ui_test.py
SDL_VIDEODRIVER=dummy uv run --with playwright --with cryptography --with pillow \
    --no-project python companion-app/tests/totp_ui_test.py
uv run --with playwright --with pynacl --no-project \
    python companion-app/tests/pwa_test.py          # also in ./dev test webui (pwa-webui)
```

Browser UI test runs the static app against two real simulators through
`run_local.py`: bridge detection, pairing approval, host/device rename sync,
recipient-tagged queue, clipboard copy, localStorage reload + token reconnect,
paste/send validation + ACK, diagnostics + top-bar battery/microSD chips,
multiple devices/queues, second host routing, device unpair + Pair again,
host unpair, unsupported-browser banner. Saves `tests/screenshots/web_*.png` (gitignored). Requires `/usr/bin/google-chrome` or
Playwright Chromium; `uv` provides Playwright/PyNaCl/Pillow. Covers
locked-device unreachable behavior (device disappears, bridge port refused
with unlock guidance, rediscovery/reconnect after unlock) as well as the
pairing/queue/diag flow, and signed firmware file selection/upload/device
approval/install with slot image verification. `totp_ui_test.py` covers
Authenticator provisioning: pasted
`otpauth://` URI preview, raw Base32 metadata/defaults, QR image pick/drop/
paste decode with vendored jsQR and committed generated PNG fixtures, invalid
HOTP/non-QR feedback, encrypted send + device ACK verification, and lock
drops connection/disables send/unlock reconnect + ACK. `pwa_test.py` runs the staged app from a temporary static
server under a GitHub Pages project subpath: checks manifest link/three icon
entries and `any`/`maskable` purposes, service-worker registration/scope/control
and exact versioned shell cache contents (`osm-companion-shell-v*`), delays a
shell request to verify the 3 s timeout falls back to the cached copy, keeps
`/firmware/manifest.json` + package requests network-only with SHA-256
verification and never cached, reloads offline from cache with localStorage
queue intact, bumps `SHELL_VERSION` to verify old cache deletion and updated
offline content, and tolerates unavailable/blocked service workers.
`npm test` = `node --test companion-app/tests/protocol.test.mjs
companion-app/tests/firmware.test.mjs companion-app/tests/totp.test.mjs`.

### Tooling tests (`tests/dev_tool_test.py` + `tests/ble_session_test.py`)

```bash
./dev test tooling       # 44 tests: CLI/session lifecycle/udev/firmware/catalog/release/docs + build-identity, firmware/console-retry host tests
```

Covers CLI help/argument validation, session helpers and a live isolated
two-simulator + web bridge session (`up/status/logs/down`), simulator
CLI/data-dir, udev rule syntax, firmware helper defaults/flash invocation,
`.osmfw` keygen/pack/inspect, catalog header/manifest validation, static web
staging/static-analysis helpers (skips IDF-specific checks if IDF absent),
docs/version snapshot consistency, generated build-identity header updates (unchanged identity preserves the header mtime, tracked edits add `-dirty`), and pure `ble_session.c` host tests
(generation/MTU/unsubscribe epoch invalidation/per-slot fast-link policy).

### Hardware tests (real ES3C35P board)

All hardware tests skip unless their gate env var is `1`. They require:

- a dev firmware build with the USB-Serial/JTAG debug console
  (`CONFIG_OSM_DEBUG_UI=y`, default in `firmware/sdkconfig.defaults`; disabled
  in production/QEMU defaults), built/flashed via `./dev firmware build` /
  `./dev firmware flash`;
- Linux USB permissions (`./dev setup udev`; `/dev/ttyACM*` rw access) and an
  enumerated `303a:1001` board;
- a board already provisioned with PIN + identity where noted below. The
  current bench board PIN is `123456` (default `OSM_HW_PIN`).

```bash
# 1. Debug-console queries + full fresh-setup flow (full flow needs ERASE=1;
#    rebuilds/flashes dev firmware, full-chip erase app+NVS+LittleFS, no eFuses)
OSM_HARDWARE_UI_TEST=1 uv run --with pytest --no-project \
    pytest tests/firmware_ui_test.py -v
OSM_HARDWARE_UI_TEST=1 OSM_HARDWARE_UI_ERASE=1 uv run --with pytest --no-project \
    pytest tests/firmware_ui_test.py -v

# 2. Reset/persistence on a provisioned board (creates/removes ResetPeer;
#    leaves board unlocked on Contacts; does not erase NVS/LittleFS layout)
OSM_HARDWARE_STORAGE_TEST=1 uv run --with pytest --no-project \
    pytest tests/firmware_storage_test.py -v

# 2b. Feature/work-queue UI tests (clock, Change PIN, timeouts, capacity,
#     lock warnings/cooldown; leaves board locked with original PIN/timeouts)
OSM_HARDWARE_FEATURES_TEST=1 OSM_PORT=/dev/ttyACM0 uv run --with pytest --with pyserial --no-project \
    pytest tests/firmware_features_test.py -v

# 2c. Nearby BLE responder test (real 0xFE10/0xFE11 GATT; leaves locked)
OSM_HARDWARE_NEARBY_TEST=1 OSM_PORT=/dev/ttyACM0 uv run --with pytest --with pynacl --with bleak --no-project \
    pytest tests/firmware_nearby_test.py -v

# 2d. Two-board Nearby + hub power-cycle test (both boards battery-free USB)
OSM_HARDWARE_NEARBY_DUAL_TEST=1 \
OSM_SERIAL_A=CC:68:C7:8D:F3:BC OSM_SERIAL_B=CC:68:C7:8D:06:38 \
    uv run --with pytest --with pyserial --with pyusb --with bleak --no-project \
    pytest tests/firmware_nearby_dual_test.py -v

# 3. Companion web-app E2E: Chromium -> run_local.py bridge -> BLE/TCP proxy ->
#    real board BLE (creates/removes WebPeer; leaves board locked, host unpaired)
OSM_HARDWARE_WEBAPP_TEST=1 uv run --with pytest --with playwright --with pynacl --with cryptography --with bleak \
    --no-project pytest tests/firmware_webapp_test.py -v

# 4. Signed BLE OTA E2E: same browser/BLE path + real A/B slots, debug-console
#    prompts/resets, boot confirmation; slow (701.34 s / 11:41 on BLE 4.0)
OSM_HARDWARE_OTA_TEST=1 OSM_PORT=/dev/ttyACM0 uv run --with pytest --with playwright \
    --with bleak --with pynacl --with cryptography --no-project pytest tests/firmware_ota_test.py -v -s
OSM_HARDWARE_USB_TEST=1 OSM_USB_PORT=/dev/ttyACM0 uv run --with pytest --with pyserial \
    --with pynacl --with cryptography --with pillow --with bleak --with pyusb --no-project \
    pytest tests/usb_composite_hardware_test.py -q -s
```

| Test | Gate | Coverage | Leaves board |
|---|---|---|---|
| `tests/firmware_ui_test.py` | `OSM_HARDWARE_UI_TEST=1`; destructive flow also `OSM_HARDWARE_UI_ERASE=1` | Debug console state/lock/busy queries (`LOCK_STATE` includes `sd`/`transport`); with `ERASE=1`: fresh erase + dev build/flash, Setup keygen/PIN mismatch on the large scrambled numeric keypad (layout re-shuffle/opaque modal) and PIN busy progress, keyboard callout, contact long-press+swipe delete, wrong PIN/unlock busy progress | Query-only: unchanged; `ERASE=1`: locked on `LOCK`, PIN `123456` |
| `tests/firmware_storage_test.py` | `OSM_HARDWARE_STORAGE_TEST=1` | LittleFS vault writes, `CMD:RESET` twice, boot-locked/vault-absent, unlock restores contact/messages, deletion persists, `corrupt=0`; removes `ResetPeer` | Unlocked on Contacts; `ResetPeer` removed |
| `tests/firmware_features_test.py` | `OSM_HARDWARE_FEATURES_TEST=1` | 3 tests: original Home launcher tiles/edge swipe/Security Key screen/Password Manager CRUD/HID feedback/TOTP add-delete; work-queue clock 12-hour Date & Time/status/Home/lock across reset, persisted timeout buttons + dim/off/wake overlay, UTC offset row/view/edit (`UTC-06:30`) + persistence across reset + restore, Change PIN mismatch/wrong current/success/reboot/old-PIN rejection, Device/Diagnostics capacity rows/warnings; lock warnings for 1-4 failures, 5th-attempt cooldown countdown, typing/correct-PIN rejection during cooldown, immediate countdown after reset, expiry warning and clean unlock recovery; locked state `LOCK_STATE` `sd=0,transport=0`/BLE `running=0`/touch Smart Wake low-power/light sleep and unlock `sd=1,transport=1` | Locked with original PIN and UTC offset restored, default 20 s / 60 s timeouts restored, temporary contacts deleted, failure counter cleared |
| `tests/firmware_nearby_test.py` | `OSM_HARDWARE_NEARBY_TEST=1` | Real BLE responder through `0xFE10`/`0xFE11`: request -> top-layer prompt over Contacts -> approve -> OK identity response + established contact; duplicate pubkey OK without prompt; self pubkey BAD; deny DENIED; temp contact removed; lock stops BLE advertising/transport and scan finds no locked device; `CMD:PEER_STATE` idle | Locked on original PIN; temporary contacts removed |
| `tests/firmware_nearby_dual_test.py` | `OSM_HARDWARE_NEARBY_DUAL_TEST=1` | Two real boards: board A central scan/connect to board B responder, deny, approve with matching six-digit codes on both screens, established contacts both sides, duplicate EXISTS without prompt, hub power cut on responder while prompt pending, contacts persist across cold power cycles of both boards, host BlueZ + board A simultaneous connections with independent per-connection OK slots | Both boards locked with original PIN; test contacts removed |
| `tests/firmware_webapp_test.py` | `OSM_HARDWARE_WEBAPP_TEST=1` | Browser pairing approval via debug console, hardware diagnostics in Device tab, queue metadata/clipboard, encrypted message device->web and web->device with ACK, web-app unpair removes host; lock stops transport/SD/BLE, proxy disconnects, browser shows unlock guidance and retains queue, console unlock + reconnect delivers | Locked; `WebPeer` removed, hosts removed |
| `tests/firmware_ota_test.py` | `OSM_HARDWARE_OTA_TEST=1` | Browser SHA-512/board guards; device prompt host/version/board metadata, device denial and web cancel; device-side `bad_signature`, `bad_image` (descriptor mismatch), `ota_failed` (invalid ESP image); reset mid-transfer keeps old slot/pairing; full signed A/B transfers; boot confirmation across extra `CMD:RESET`; locked boots require console unlock/reconnect; HELLO reconnect with stored token; web-app unpair | Unlocked; hosts removed; running slot unchanged from initial (A->B->A) |
| `tests/firmware_recovery_test.py` | `OSM_HARDWARE_RECOVERY_TEST=1` | Dev console `CMD:TEST_HANG:10000` blocks subscribed LVGL task -> Task WDT panic/reset; verifies reset reason Task WDT, crash_count increment, 30 s healthy clear, three quick hangs -> safe_mode=1/safe screen, Retry clears counter and preserves storage/lock state; asserts heap_min >=32 KiB and task stack high-water >=256 B | Normal boot (locked/storage preserved); crash_count=0, safe_mode=0 |
| `tests/firmware_recovery_test.py` destructive erase | `OSM_HARDWARE_RECOVERY_ERASE=1` | Separate gated test: enters safe mode via 3 hangs, taps `safe_erase_confirm_btn`, verifies internal storage/NVS wipe and fresh Setup screen | Destructive: Setup with no PIN/vault; re-run `OSM_HARDWARE_UI_TEST=1 OSM_HARDWARE_UI_ERASE=1` to leave locked test state |
| `tests/hardware_power_fault_test.py` | `OSM_HARDWARE_POWER_FAULT_TEST=1` | Hub VBUS cuts: one-shot timeout recovery, cold power-cycle from composite, power cuts mid-BLE/USB OTA, after final image ACK (verify/commit), after `FW_INSTALLED` before cold boot, persisted PIN cooldown across power loss, pairing prompt, TOTP persistence | Normal: locked, PIN/data preserved, hosts removed; OTA cuts may switch the active slot |
| `tests/hardware_power_fault_test.py` destructive | `OSM_HARDWARE_POWER_FAULT_TEST=1 OSM_HARDWARE_POWER_FAULT_ERASE=1` | Power cut during in-app factory erase (boot recovery completes wipe to Setup) and during PIN vault PBKDF2 (no partial config), then normal Setup + unlock | Provisioned locked with PIN `123456`, hosts removed |

`firmware_ota_test.py` uses `OSM_FW_IMAGE` (default
`firmware/build/osm_firmware.bin`, current dev build), builds real Ed25519
`.osmfw` packages with `tools/osm_dev/fw_pack.py`, runs `ble_tcp_proxy.py`
(`--name $OSM_BLE_NAME`, default `OSM-F3BC`) and `run_local.py`/Chromium, and
drives prompts/state via `tools/osm_dev/hw_ui.py`. It starts by removing hosts,
unlocking if needed, and resetting the board to a clean update-engine state.
Final run on the 0.6.2 dev build (`d1701f8-dirty`, 1,648,592 B) took 701.34 s
(11:41) on a BLE 4.0 CSR adapter (277.7 s + 279.9 s full transfers, ~5.8-5.9
KB/s, plus negative/reset cases); treat only a completed fresh run log showing
every PASS step as a verified pass. The bench board currently uses PIN
`123456`.

Direct debug-console helper (same protocol as `hw_ui.py` in tests):

```bash
python3 tools/osm_dev/hw_ui.py --port /dev/ttyACM0 state
python3 tools/osm_dev/hw_ui.py tap-obj lock_pin_input
python3 tools/osm_dev/hw_ui.py type 123456
python3 tools/osm_dev/hw_ui.py tap-obj unlock_btn
python3 tools/osm_dev/hw_ui.py cmd 'CMD:UI_STATE'
python3 tools/osm_dev/hw_ui.py lock-state
python3 tools/osm_dev/hw_ui.py busy
```

Hardware test env overrides: `OSM_PORT`, `OSM_HW_PIN`, `OSM_BLE_NAME`,
`OSM_FW_IMAGE`, `OSM_SCREENSHOT_DIR` (see
[Environment Variables](#environment-variables)).

### Clearing persistent data

```bash
./dev down && ./dev clean --state      # session, device data, test artifacts
./dev clean                            # sim build dirs + state
./dev clean --firmware                 # firmware builds + sdkconfig variants
rm -rf osm_data.img device_root.bin sdcard screenshots   # direct simulator cwd
```

Protocol E2E tests set `OSM_AUTO_UNLOCK_PIN=123456` (and `OSM_SD_DISABLE=1`
except SD tests); both suites clean `device_root.bin`, `osm_data.img` and
`sdcard/` in their temporary working directories.

## Stdin Command Protocol (Desktop Simulator Only, `!OSM_MCU_BUILD`)

Newline-delimited stdin commands; stdout responses prefixed `CMD:`.

### Data / Device Commands

| Command | Description |
|---------|-------------|
| `CMD:STATE` | Dump state line `contacts=,pending=,outbox=,screen=,locked=,inbox=`, plus `CMD:ACTIVE_HOST:<id>`, `CMD:HOST:<idx>:<id>:<name_b64url>:<connected>:<active>`, contacts, unread, pending keys, messages, `CMD:MSGTS:<id>:<epoch>`; ends `CMD:STATE:END` |
| `CMD:KEYGEN` / `CMD:IDENTITY` / `CMD:PRIVKEY` / `CMD:SET_IDENTITY:<pub>:<priv>` | Identity |
| `CMD:ADD:<name>` / `CMD:ADD_CONTACT:<name>:<status>:<pubkey>` / `CMD:ASSIGN:<name>` / `CMD:CREATE:<name>` / `CMD:COMPLETE:<name>` | Contact/KEX setup |
| `CMD:SEND:<name>:<text>` / `CMD:RECV_COUNT:<name>` / `CMD:DELETE:<name>` / `CMD:DELETE_MSG:<text>` / `CMD:RENAME:<old>:<new>` | Messaging/contact ops |
| `CMD:DEVICE` | `CMD:DEVICE:<id>:<name_b64url>:<active_host_b64url>:<host_count>` |
| `CMD:SET_NAME:<name>` | Rename device (persists, broadcasts; `CMD:ERR:invalid_name` / `CMD:ERR:set_name_save`) |
| `CMD:SET_ACTIVE_HOST:<host_id>` | Select active send host (`CMD:ERR:host_not_found` / `CMD:ERR:set_active_host_save`) |
| `CMD:UNPAIR_HOST:<host_id>` | Device-side unpair (notifies connected host) |
| `CMD:DIAG` | `CMD:DIAG:<json>` snapshot (includes `locked`, SD mount/usage) |
| `CMD:LOCK` / `CMD:UNLOCK:<pin>` / `CMD:LOCK_STATE` | Lock, attempt unlock (`CMD:OK:unlock`, `CMD:ERR:wrong_pin`, `CMD:ERR:cooldown:<s>`, `CMD:ERR:storage_fault`), state `locked=,pin=,corrupt=,inbox=,failed=,cooldown=,auto_lock=,sd=,transport=,sd_total=,sd_free=` |
| `CMD:TEST_LOCKED_INBOX:<n>` | Desktop test hook: stage `n` (0..32) legacy locked-inbox dummy entries and persist `data_locked_inbox.json` (`CMD:OK:test_locked_inbox` / `CMD:ERR:test_locked_inbox`); exercises legacy lock-screen capacity warnings without making the locked device reachable |
| `CMD:SET_AUTO_LOCK:<0-60 minutes>` | Set auto-lock delay (`0` = off; `CMD:ERR:auto_lock_save` on save failure) |
| `CMD:AUTO_PAIR:0|1` / `CMD:PAIR_APPROVE` / `CMD:PAIR_DENY` | Pairing test controls (`PAIR_APPROVE` returns `CMD:ERR:pair_failed` when host persistence/delivery fails) |
| `CMD:TEST_FAIL_STORAGE:<file>:<write|remove|read|any>:<io|nospc>[:skip[:count]]` / `CMD:TEST_FAIL_STORAGE:CLEAR` | Desktop test hook: arm up to four storage-boundary failure rules (skip optional ignored matches, count failures) or clear; `CMD:OK:test_fail_storage` / `CMD:ERR:test_fail_storage` |
| `CMD:TEST_CORRUPT:<file>` | Desktop test hook: overwrite a LittleFS file with garbage (`CMD:OK:corrupt`) to exercise fail-closed load/recovery |
| `CMD:TEST_WRITE:<file>:<b64url>` | Desktop test hook: atomically write base64url content to a device-tier OSM2 file (`CMD:OK:test_write`) for malformed-field/KDF-floor fixtures |
| `CMD:TEST_FAIL_SEND:<0\|1>` | Desktop test hook: make outbound envelope sends fail while enabled (`CMD:OK:test_fail_send:<v>`) for pairing delivery-rollback tests |
| `CMD:TEST_REMOVE:<file>` | Desktop test hook: delete a device- or vault-tier file (or succeed if absent) (`CMD:OK:test_remove`) for missing-file fail-closed fixtures |
| `CMD:HID_STATE` / `CMD:HID_CONNECT:0\|1` / `CMD:HID_RESET` | Desktop simulator fake HID sink: report `CMD:OK:hid_state:available=,sink=,count=,typed_b64=,len=` (exact recorded text base64url), connect/disconnect, wipe record |
| `CMD:PM_STATE` | Password-manager RAM summary (counts only): `CMD:OK:pm_state:entries=,fields=,locked=,vault=`, used to verify lock wipe/fail-closed reload without exposing secrets |
| `CMD:TOTP_STATE` | Authenticator RAM summary (counts only): `CMD:OK:totp_state:entries=,locked=,vault=` |
| `CMD:PEER_STATE` | Nearby exchange state: `CMD:OK:peer_state:state=,prompt=,prompt_status=,candidates=,scanning=,result=,error=` (0 idle/1 scanning/2 scan done/3 connecting/4 discovering/5 sending/6 waiting/7 success/8 failed; prompt 0 none/1 pending/2 result) |
| `CMD:PEER_SIM_FOUND:<name>[:<rssi>[:<complete>]]` / `CMD:PEER_SIM_SCAN_DONE` | Desktop test hooks: add/update a simulated nearby candidate (complete flag defaults 1) and finish scan |
| `CMD:PEER_SIM_PEER:<status>:<name>:<id>:<b64pub>` | Simulated remote responder data for initiator exchange (empty/invalid key disables response so timeout applies) |
| `CMD:PEER_SIM_REQUEST:<name>:<id>:<b64pub>` | Inject a remote nearby request into the responder prompt path (malformed key -> BAD) |
| `CMD:PEER_SIM_RESPONSE` | `CMD:OK:peer_response:ok=,status=,name=,id=,own_key=` last responder response (non-OK responses are status+nonce only: empty name/id, own_key=0) |
| `CMD:PEER_SIM_FAIL:<connect_fail>:<ready_fail>` / `CMD:PEER_SIM_DISCONNECT:initiator\|requester` | Inject connect/discovery failure or async disconnect for timeout/failure coverage |
| `CMD:PEER_SIM_RSSI:<idx>:<rssi>` / `CMD:PEER_SIM_NAME:<idx>:<name>:<complete>` | Update a simulated candidate's RSSI or name/name-complete flag (row updates in place) |
| `CMD:PEER_SIM_REQLINK:<0\|1>` | Toggle simulated responder requester-link liveness for approval-liveness tests |
| `CMD:PEER_SIM_RESP_FAIL:<0\|1>` | Simulate final responder response publication failure (commit rollback/local-only path tests) |
| `CMD:PEER_SIM_LINK_LOST` | Simulate a host reset/link-lost event (active scan/initiation fails cleanly) |
| `CMD:SIM_IDLE:<ms>` | Desktop test hook: age the vault auto-lock idle timestamp without touching display activity |
| `CMD:TOTP_CALC:<alg>:<digits>:<period>:<epoch>:<base32>` | Desktop test hook: compute TOTP via shared C code (`CMD:OK:totp_calc:<code>`; RFC vectors/invalid inputs) |
| `CMD:TOTP_URI_PARSE:<uri>` | Desktop test hook: parse otpauth Key URI through shared C parser (`CMD:OK:totp_uri:alg=,digits=,period=,issuer=<b64url>,account=<b64url>,secret_len=` or `CMD:ERR:totp_uri:<error>`; secret never echoed) |
| `CMD:RECOVERY_STATE` | `CMD:RECOVERY:available=...,storage=...,inbox=...,lock=...` recovery/corruption flags |
| `CMD:SIM_BATTERY:<0-100|off>` | Desktop battery override (`hal_battery_sim_set`), refreshes telemetry; used to drop battery mid-transfer |

### UI-Driven Commands

`CMD:UI_ADD_CONTACT:<name>`, `CMD:UI_COMPOSE:<name>:<text>`,
`CMD:UI_REPLY:<text>`, `CMD:UI_OPEN_CHAT:<name>`,
`CMD:UI_ASSIGN_PENDING:<name>`, `CMD:UI_NEW_FROM_PENDING:<name>`,
`CMD:UI_COMPLETE_KEX:<name>`.

### Touch / Introspection Commands

| Command | Description |
|---------|-------------|
| `CMD:TAP:x:y` / `CMD:TOUCH_DOWN:x:y` / `CMD:TOUCH_MOVE:x:y` / `CMD:TOUCH_UP` / `CMD:SWIPE:x1:y1:x2:y2[:steps]` | Synthetic pointer input through LVGL indev |
| `CMD:FIND:<text>` / `CMD:FIND_SUB:<text>` / `CMD:FIND_NAME:<name>` | Rect lookup (`CMD:RECT:cx:cy:x1:y1:x2:y2`) |
| `CMD:KEYPOS:<key>` | Keyboard key rect (`Shift`,`123`,`#+=`,`ABC`,`Space`, aliases `BKSP`,`ENTER`) |
| `CMD:TEXT:<name>` | Text of named label/textarea/button |
| `CMD:TIME` | `CMD:TIME:<epoch>:<YYYY-MM-DDTHH:MM:SS>:<tz_minutes>` |
| `CMD:UI_STATE` | `screen=...,keyboard=0/1,ta=<name>,text=...,modals=<n>` |
| `CMD:SCREENSHOT:<name>` | Save `screenshots/<name>.bmp` (320x480) |

Screens: `SETUP,CONTACTS,KEY_EXCHANGE,INBOX,CONVERSATION,ASSIGN_KEY,TIME,HOSTS,DIAG,SD,OUTBOX,PASSWORDS,PM_ENTRY,TOTP,TOTP_ENTRY,LOCK,HOME,FIDO,NEARBY`. Home launcher has `home_title`, `home_device_name`, `home_clock_tile`, `home_chats_badge`, `home_hint`, and tiles `home_app_{chats,contacts,settings,time,passwords,auth,security_key,lock}`; Contacts header has `back_btn` to Home, `add_contact_btn`, and `nearby_btn` (88x44 outlined pill with Wi-Fi icon + **Nearby** label); Nearby Devices has `nearby_status`, `nearby_list`, `nearby_empty`, `nearby_row:<i>`, `nearby_name:<i>`, `nearby_sub:<i>`, `nearby_action_btn` and the global top-layer prompt (`peer_prompt_title`, `peer_prompt_name`, `peer_prompt_id`, `peer_prompt_hint`, `peer_prompt_deny_btn`, `peer_prompt_approve_btn` labeled **Deny**/**Approve**/**OK**); Security Key screen has `fido_status`, `fido_counts`, `fido_transport`, `fido_pin_status`, `fido_pin_btn`, `fido_reset_btn`, `fido_empty`, credential rows `fido_cred_row:<i>` (`fido_cred_rp:<i>`, `fido_cred_badge:<i>`, `fido_cred_user:<i>`, `fido_cred_rpname:<i>`, `fido_cred_delete:<i>`), FIDO PIN modal (`fido_pin_prompt`, `fido_pin_modal_title`, `fido_pin_current_input`, `fido_pin_new_input`, `fido_pin_confirm_input`, `fido_pin_error`, `fido_pin_cancel_btn`, `fido_pin_save_btn`), delete modal (`fido_delete_prompt`/`title`/`text`/`error`/`cancel_btn`/`confirm_btn`), reset modal (`fido_reset_prompt`/`title`/`warning`/`error`/`cancel_btn`/`confirm_btn`), and prompt/picker widgets (`fido_card`, `fido_timeout_bar`, `fido_cancel_btn`, `fido_approve_btn`, `fido_picker_card`, `fido_picker_list`, `fido_picker_row:<u>`, `fido_picker_label:<u>`, `fido_picker_timeout_bar`, `fido_picker_cancel_btn`).
Stable widget names include `status_clock_btn`, `status_clock`,
`status_host_btn`, `status_host`, `status_host_slash`,
`status_battery_icon`, `status_battery_terminal`, `status_battery_body`,
`status_battery_fill`, `status_battery`, `status_sd_icon`,
`status_unread_badge`, `status_outbox_badge`, `status_pair_badge`,
`back_btn`, `nearby_btn`, `sd_btn`, `sd_btn_status`, `outbox_btn`,
`outbox_btn_count`, `outbox_summary`, `outbox_row:<i>`, `outbox_title:<i>`,
`outbox_detail:<i>`, `outbox_remove:<i>`, `outbox_empty`,
`outbox_remove_prompt`, `outbox_remove_cancel_btn`,
`outbox_remove_confirm_btn`, `outbox_capacity_warning`,
`hosts_tab_device`, `hosts_tab_settings`, `hosts_tab_hosts`,
`add_contact_btn`, `device_name_btn`, `device_name_value`, `device_id_value`,
`device_version_value`, `diag_btn`, `hosts_list`, `hosts_empty`,
`hosts_hint`, `device_capacity_card`, `device_capacity_title`,
`device_capacity_row:0..3`, `device_capacity_warning`,
`change_pin_btn`, `change_pin_status`, `change_pin_current`,
`change_pin_new`, `change_pin_confirm`, `change_pin_error`,
`change_pin_cancel_btn`, `change_pin_save_btn`, `timeout_row`,
`timeout_caption`, `dim_timeout_btn`, `off_timeout_btn`, `timeout_status`,
`utc_offset_btn`, `utc_offset_modal`,
`utc_offset_sign_btn`, `utc_offset_input`, `utc_offset_preview`,
`utc_offset_hint`, `utc_offset_error`, `utc_offset_cancel_btn`,
`utc_offset_save_btn`,
`host_row:<host_id>`, `host_select:<host_id>`, `host_name:<host_id>`,
`host_status:<host_id>`, `host_remove:<host_id>`,
`host_remove_prompt`, `host_remove_cancel_btn`, `host_remove_confirm_btn`,
`device_name_input`, `device_name_cancel_btn`, `device_name_save_btn`,
`pair_host_name`, `pair_host_id`, `pair_approve_btn`, `pair_deny_btn`,
`diag_fw`, `diag_built`, `diag_reset`, `diag_uptime`, `diag_heap`,
`diag_psram`, `diag_flash`, `diag_capacity_card`, `diag_capacity_title`,
`diag_capacity:0..7`, `diag_capacity_warning`, `diag_tasks_title`,
`diag_task:<i>`,
`sd_state`, `sd_usage`, `sd_history`, `sd_message`, `sd_note`,
`sd_mount_btn`, `sd_format_btn`, `sd_eject_btn`, `sd_format_warning`,
`sd_format_cancel_btn`, `sd_format_confirm_btn`,
`time_display`, `time_input`, `time_ampm_btn`, `date_input`, `time_save_btn`,
`time_message`, `contact_row:<name>`, `contact_name:<name>`,
`contact_status:<name>`, `contact_unread:<name>`,
`inline_delete_confirm_btn`, `inline_delete_cancel_btn`,
`assign:<name>`, `assign_badge`, `assign_info`, `kex_step`,
`pending_keys_badge`, `reply_input`, `send_btn`,
`back_btn`, `tab_contacts`, `tab_inbox`, `inbox_tab_badge`,
`inbox_row:<name>`, `inbox_meta:<name>`, `bubble:<id>`, `bubble_time:<id>`,
`delete_thread_btn`, `load_earlier_btn`, `modal_cancel_btn`, `modal_ok_btn`,
`rename_cancel_btn`, `msg_cancel_btn`, `msg_delete_btn`, `thread_cancel_btn`,
`thread_delete_btn`, `generate_keypair_btn`, `setup_continue_btn`,
`setup_pin_input`, `setup_pin_confirm`, `setup_pin_error`,
`setup_pin_cancel_btn`, `setup_pin_save_btn`, `lock_title`, `lock_clock`,
`lock_date`, `lock_inbox_count`, `lock_pin_input`, `lock_error`,
`lock_attempt_warning`, `unlock_btn`, `lock_now_btn`, `auto_lock_btn`,
`reset_section`,
`reset_caption`, `erase_device_btn`, `erase_device_warning`,
`erase_device_error`, `erase_device_cancel_btn`, `erase_device_confirm_btn`,
`display_card`, `brightness_slider`, `brightness_value`, `update_card`, `update_title`,
`update_host`, `update_version`, `update_meta`, `update_warning`,
`update_stage`, `update_percent`, `update_progress`, `update_detail`,
`update_install_btn`, `update_cancel_btn`, `update_close_btn`, `kb_popup`,
`kb_popup_label`. Password Manager (Device tab `password_manager_btn` → `SCR_PASSWORDS` → `SCR_PM_ENTRY`): `pm_empty`, `pm_add_entry_btn`, `pm_new_title_input`, `pm_new_title_error`, `pm_new_cancel_btn`, `pm_new_save_btn`, `pm_entry_row:<id>`, `pm_entry_title:<id>`, `pm_entry_meta:<id>`, `pm_entry_title`, `pm_entry_meta`, `pm_edit_btn`, `pm_done_btn`, `pm_send_status`, `pm_view_empty`, `pm_edit_empty`, `pm_add_field_btn`, `pm_field_row:<idx>`, `pm_field_type:<idx>`, `pm_field_value:<idx>`, `pm_field_question:<idx>`, `pm_field_send:<idx>`, `pm_edit_field_row:<idx>`, `pm_edit_field_type:<idx>`, `pm_edit_field_value:<idx>`, `pm_edit_field_question:<idx>`, `pm_field_edit:<idx>`, `pm_field_delete:<idx>`, `pm_type_{email,username,password,pin,security_question,note}_btn`, `pm_type_cancel_btn`, `pm_field_question_input`, `pm_field_value_input`, `pm_field_error`, `pm_field_cancel_btn`, `pm_field_save_btn`, `pm_rename_entry_btn`, `pm_delete_entry_btn`, `pm_rename_input`, `pm_rename_error`, `pm_rename_cancel_btn`, `pm_rename_save_btn`, `pm_delete_prompt`, `pm_delete_cancel_btn`, `pm_delete_confirm_btn`,
`pm_capacity_warning`. Authenticator (Device tab `totp_btn` → `SCR_TOTP` →
`SCR_TOTP_ENTRY`): `totp_empty`, `totp_add_btn`, `totp_entry_row:<id>`, `totp_entry_name:<id>`, `totp_entry_meta:<id>`, `totp_entry_code:<id>`, `totp_entry_remaining:<id>`, `totp_entry_progress:<id>`, `totp_new_title_input`, `totp_new_uri_input`, `totp_new_error`, `totp_new_cancel_btn`, `totp_new_save_btn`, `totp_entry_title`, `totp_entry_subtitle`, `totp_code`, `totp_progress`, `totp_remaining`, `totp_clock_warning`, `totp_meta`, `totp_issuer`, `totp_account`, `totp_secret_masked`, `totp_entry_hint`, `totp_edit_btn`, `totp_done_btn`, `totp_rename_entry_btn`, `totp_delete_entry_btn`, `totp_rename_input`, `totp_rename_error`, `totp_rename_cancel_btn`, `totp_rename_save_btn`, `totp_delete_prompt`, `totp_delete_cancel_btn`, `totp_delete_confirm_btn`,
`totp_capacity_warning`. Security Key (Home `home_app_security_key` →
`SCR_FIDO`) widgets are listed above. Use `ui_set_name()` /
`ui_set_name_fmt()` for new widgets.

## UI Conventions

- Tap semantics: `ui_touch_guard_attach()` (`ui_common.c/.h`) hooks every
  pointer indev (physical touch via `g_app.mouse`, desktop SDL mouse, debug and
  desktop synthetic indevs) before widget events. It records the press point
  and object, and on release blocks `CLICKED`/`SHORT_CLICKED` via
  `lv_indev_stop_processing()` when movement exceeds 12 px/`press_moved` or
  the release hit-test (sys/top/screen/bottom layers with
  `lv_indev_search_obj`) is not the pressed widget. Swipes/drags that start on
  a button therefore do not activate it; a small jitter still taps. Row
  long-press/swipe handlers stay on `PRESSED`/`PRESSING`/`LONG_PRESSED` so
  gestures are unaffected.
- Metrics (`osm/src/screens/ui_common.h`): status bar 32, header 48, tab bar
  56, row 68, keyboard 208 (top y=272).
- Status bar (dynamic layout in `ui_status_bar_refresh()`): device name is
  not shown (only in Device & Hosts); left starts at x=6 with measured
  notification pills (height 26, font 14, measured text+10, optically
  centered: `status_unread_badge` red envelope count,
  `status_outbox_badge` blue upload count tappable to Outbox,
  `pending_keys_badge` amber count tappable to Assign Key,
  `status_pair_badge` green Bluetooth when a pairing
  prompt is pending, `status_sd_icon` green microSD glyph font 14 when a card
  is mounted, hidden when absent/unmounted/ejected — mounted-only: no
  card-detect GPIO, and ejected cards remain physically inserted). Right
  group: `status_host_btn`/`status_host` (font 16, green Bluetooth glyph +
  active host name when connected, up to 150 px with 6 px padding and
  dynamically shrunk to avoid the left badges; glyph-only with
  `status_host_slash` diagonal line when offline/no active host; storage
  `FULL`/`STOR` warnings override; fixed 18 px label height for LVGL 9 DOTS
  ellipsis, vertically centered in the 32 px bar),
  `status_clock_btn`/`status_clock` (width 72, font 16, 12-hour `H:MM AM/PM`)
  in the middle-right, and a compact vertical battery gauge at far right
  (`status_battery_icon` 10x22 with `status_battery_terminal` 6x2,
  `status_battery_body` outline and proportional `status_battery_fill` 6 px
  wide / 15 px max; `status_battery` percent label font 16 measured width;
  both hidden when invalid; low amber <=35 / red <=15). Text rows share the
  same vertical center and y extents in the bar. Refreshed on clock minute,
  connected-host count, active host, pending keys, storage flags,
  outbox/unread/pairing changes and battery telemetry; clock formatting uses
  shared `ui_format_clock_12h()` (as do Home, lock, Date & Time and bubble/
  Inbox timestamp surfaces).
- LVGL 9 DOTS ellipsis requires **both fixed width and height**; wrap style
  silently expands height otherwise. All ellipsized labels set explicit
  height (22 px for 16 px font, 16-18 px for 12/14 px, etc.). Keep this rule
  for new labels.
- Confirmation actions are **icon-only**: Cancel `LV_SYMBOL_CLOSE`, Confirm
  `LV_SYMBOL_OK` (green) or `LV_SYMBOL_TRASH` (red). Use
  `ui_icon_button_create()` (64x44 modal buttons, 44x44 inline/header buttons).
  Delete message modal card is 292x118; delete-thread 292x136; unpair host
  292x124; rename/add-contact 300x166 — size modals tightly around content, no
  large empty vertical gaps.
- Device & Hosts: header "Device & Hosts" + Back; 52 px tab bar at y=80 with
  three 96x44 buttons (Device | Settings | Hosts), active primary; panels
  y=132..480 (320x348, vertically scrollable, 10 px padding). Device tab:
  device card 300x122 with editable name button, full ID,
  `v<fw> (build <id>)`; `CAPACITY` card (`device_capacity_card`, four 16 px
  rows `device_capacity_row:0..3` + wrapped amber/red `device_capacity_warning`);
  Diagnostics row 300x44 with chevron; Outbox row 300x44 with icon, live
  queued count and chevron; microSD Card row 300x54 with icon, mount/free
  subtitle and chevron; Password Manager/Authenticator rows. Settings tab:
  `SECURITY`/`DISPLAY`/`TIME`/`RESET` captions; lock section (flex column,
  hidden when no PIN) holds lock row 300x44 with red `Lock now` + Auto-lock
  cycle (`5 min/15 min/1 min/Off`, cycles 5→15→Off→1), `Change PIN` button
  (`change_pin_btn`, 300x44) and hidden `change_pin_status` line; DISPLAY has
  brightness card 300x54 with slider + percent, then `SCREEN TIMEOUT` caption
  + 300x44 flex row (`timeout_row`) with two 146x44 buttons `dim_timeout_btn`
  (`Dim after: …`) and `off_timeout_btn` (`Screen off: …`) + hidden
  `timeout_status` error line; the 300x44 `utc_offset_btn` ("UTC offset:
  UTC±HH:MM", visible without scrolling) opens `utc_offset_modal` card
  300x218 at y=14 with `utc_offset_sign_btn`, `utc_offset_input`,
  `utc_offset_preview`, `utc_offset_hint`, `utc_offset_error`,
  `utc_offset_cancel_btn`, `utc_offset_save_btn`); RESET section (`RESET`
  caption + red `erase_device_btn` 300x44, hidden unless PIN exists and vault
  is ready).
  Change PIN modal card 300x248 at y=8 with title, three 272x38 masked PIN
  fields (scrambled keypad), error line and 64x42 icon cancel/save. Timeout
  presets: dim 5/10/20/30 s, 1/2/5 min; off 10/20/30 s, 1/2/5/10 min; raising
  dim at/past off bumps off to next valid preset.
  Erase confirmation modal card 300x232 at y=124 with red 16 px title, wrapped
  14 px warning (272x90), 12 px error line (272x16, `erase_device_error`)
  and 64x44 icon cancel/confirm at y=174. Hosts tab: caption, `hosts_hint`
  (includes `Paired hosts N/8` capacity wording), host rows 300x58 with active
  border/status text and red trash button. Pairing prompt is a top-layer
  modal (`ui_modal_create(lv_layer_top())`) so it works over any screen,
  hides keyboard.
- Outbox screen (`scr_outbox.c`): header "Outbox" + Back; scrollable body at
  y=80 with summary card (300x~110: `OUTBOUND QUEUE`, `outbox_summary` count,
  muted policy note, hidden `outbox_capacity_warning` amber/red near-full/full
  line) and `outbox_list` rows 300x62 (title/recipient left,
  detail line size/target/status, red trash 44x44 right). Row trash opens
  compact drop modal (300x152 at y=164, `outbox_remove_prompt`,
  cancel/confirm icon buttons); empty state `outbox_empty` hint; screen
  refresh scrubs list text before rebuilding.
- Lock screen (`scr_lock.c`): title "Device Locked", large 12-hour clock
  (`lock_clock`), date or "Clock not set", waiting line `Locked - connections
  off` when `locked_inbox_count==0` (legacy waiting-ciphertext line amber when
  >0; from 29/32 amber near-full guidance, at 32/32 red full guidance),
  centered numeric password textarea `lock_pin_input` (6–12 digits),
  `lock_error` line (also displays live `Too many attempts. Wait Ns` cooldown
  countdown refreshed once per second by `scr_lock_tick()`), hidden
  `lock_attempt_warning` line (amber/red failed-attempt/next-wait warning),
  green `unlock_btn`. Fits above the keyboard (controls at y<=254; keyboard
  top 272).
  Setup PIN modal (`scr_setup.c`) is 300x228 at y=14 with two numeric password
  fields (`setup_pin_input`, `setup_pin_confirm`) on the dedicated large
  scrambled numeric PIN keypad, error line, icon cancel/save buttons, visible
  above the keyboard. Its modal backdrop is opaque `UI_COL_BG` so the
  underlying Setup screen/status bar/public key cannot show through the gap
  between the card and keyboard. Locking hides all modals, closes keyboard and
  wipes text/labels in sensitive lists.
- `ui_wipe_text_tree()` overwrites label/textarea buffers before rebuilding
  lists (`scr_contacts`, `scr_inbox`, `scr_conversation`, `scr_assign_key`) and
  `app_clear_ui_sensitive()` masks textareas/labels on live screens outside
  the keyboard/static chrome. On lock, `app_navigate_to(SCR_LOCK)`; unlock returns
  to Contacts unless a queued pending key sends the flow to Assign Key. Setup
  PIN modal saves via `app_setup_device_pin()` then navigates Contacts.
- Diagnostics screen: scrollable body with firmware card (version/build/built/
  reset/uptime), memory/flash card (heap, PSRAM, flash), battery card
  (`diag_battery`, `diag_battery_note`), Capacity card (`diag_capacity_title`,
  `diag_capacity_warning`, `diag_capacity:0..7` counts/cleanup hints), tasks
  card with fixed row labels `diag_task:0..15` toggled visible;
  `scr_diag_tick()` refreshes once per second while active.
- Date & Time (`scr_time.c`): `time_display` 12-hour date/time, `time_input`
  (`H:MM`, numeric keyboard), `time_ampm_btn` toggle, `date_input`
  (`YYYY-MM-DD`), `time_save_btn`, `time_message`; validates hour 1-12, minute 0-59 and calendar dates 2000-2099. `s_time_dirty` (set by
  textarea `VALUE_CHANGED` or AM/PM toggle, independent of keyboard
  visibility, cleared by `fill_inputs()`/`scr_time_leave()`) makes
  `scr_time_is_editing()` true so host `OSM:TIME` refreshes skip overwriting
  the fields; Save applies the edited time and leaving/reopening reloads the
  synced clock.
- On-screen keyboard: custom `lv_buttonmatrix` on `lv_layer_top()` built by
  `ui_keyboard_init()`. Text fields use three full-width rows + bottom function
  row `Shift | 123/#+=/ABC | Space | Backspace | Enter`; mode cycles
  letters→numbers→symbols→letters; numeric/symbol pages drop Shift and widen
  Space (~140 px). Numeric time/date fields call `ui_textarea_set_numeric()` so
  the keyboard opens on the num page. Opening the keyboard or switching to a
  different text field resets to that default page, while re-tapping the active
  text field keeps the current letters/numbers/symbols page (cursor placement
  does not discard the user's mode). Digit-only PIN fields call
  `ui_textarea_set_pin_keypad()` and show a dedicated 3x4 large-button keypad
  (3 ~103x48 px columns: 10 digit slots + Backspace bottom-left, Enter
  bottom-right; 24 px digits, no letters/mode/Space keys). The ten digits are
  Fisher-Yates shuffled with `hal_random_bytes()` CSPRNG randomness and with a
  guaranteed-different layout every time the keypad opens or switches PIN
  field (same-field retap keeps layout), spreading touch oils across slots.
  Keys commit on release (`CLICK_TRIG`), show an 84x84 magnified callout
  (`kb_popup`) above the finger, slide-to-correct and slide-off cancel. No
  arrows/hide key/checkmark key; Enter sends in Conversation or dismisses
  keyboard in one-line forms. Setup's PIN modal uses an opaque `UI_COL_BG`
  backdrop so no underlying Setup content/status bar shows around the card or
  keypad gap.
- Modals: `ui_modal_create/card/open/close`; backdrop blocks touches.
  Conversation shifts reply bar/message list via keyboard visibility callback.
- Conversation renders latest 20 messages (`MSG_WINDOW_STEP`) with Load earlier.
- Status bar refreshed live from `app_transport_poll()` on clock minute,
  connected-host count, active-host change, pending keys or storage flags;
  `hal_time_tick()` and `scr_diag_tick()` run there too.
- Before `lv_deinit()` on desktop, `main.c` calls `lv_group_delete(dev_group)`
  to avoid focus callbacks during teardown.

## Key Conventions

- C11, LVGL 9.4 API, TweetNaCl for crypto. New shared helpers:
  `crypto_b64url_encode/decode` (unpadded base64url for names/recipient fields),
  `ui_format_clock_12h` (shared 12-hour display; Date & Time input uses `H:MM`
  + AM/PM toggle), `app_capacity_*` (`app_capacity_get`/`_is_full`/
  `_near_full`/`_any_full`/`_warning_summary`), `hal_time_*` (clock),
  `hal_diag_*`, `hal_storage_get_usage`.
- Python tests: `python3`, `uv run --with ... --no-project`, PEP 723 metadata.
  Desktop tests set `SDL_VIDEODRIVER=dummy`.
- Persistent storage (LittleFS encrypted tiers): vault = `data_identity.json`,
  `data_contacts.json`, `data_messages.json` (optional `"ch"` 32-hex
  ciphertext digest), `data_outbox.json` (includes `"host"`),
  `data_pending_keys.json`, `data_passwords.json`, `data_totp.json`,
  `data_fido.dat`, `data_fido_counters.dat`, `data_fido_pin.dat`; device =
  `data_device.json` (includes `brightness`, `screen_dim_ms`, `screen_off_ms`),
  `data_hosts.json`, `data_lock.json`, `data_locked_inbox.json` (legacy
  entries from older firmware only; no new writes while locked). microSD
  encrypted mirror: `/sdcard/osm_messages.dat`; firmware updates stream
  directly into the inactive OTA slot. Firmware clock NVS namespace `osmclock`
  and dev root NVS `osmdev/root`; desktop simulator persists clock
  offset/timezone in `device_clock.json` in its device data directory and root
  key in `device_root.bin`.
- Desktop-only code guarded by `#ifndef OSM_MCU_BUILD`. Test-only env
  `OSM_AUTO_PAIR=1` auto-approves pair requests; `OSM_AUTO_UNLOCK_PIN` creates/
  unlocks vault at boot; `OSM_SD_DISABLE`/`OSM_SD_ROOT` control SD emulation;
  `OSM_SCREEN_DIM_MS`/`OSM_SCREEN_OFF_MS` are in-memory overrides applied
  after persisted timeout load; desktop stdin
  `CMD:TEST_FAIL_STORAGE:<file>:<write|remove|read|any>:<io|nospc>[:skip[:count]]`
  arms storage-boundary failures (`CLEAR` resets). Real UI/firmware always
  prompts and requires PIN unlock.
- On firmware `g_app` (481,576 B including the 32-entry legacy locked inbox) is in
  PSRAM via `EXT_RAM_BSS_ATTR`;
  shared sources use `-Wno-format` because xtensa newlib has 32-bit long/64-bit
  `time_t`. CMD stdin code excluded on MCU.
- Never burn eFuses on dev boards; production guide covers eFuse HMAC_UP root
  (`CONFIG_OSM_REQUIRE_EFUSE_ROOT`), Secure Boot v2, flash encryption release
  mode, debug lockdown and ES3C35P hardware notes.
- OSM default TCP port 19200 (scan range 19200–19209). Device ID stored
  separately from name; firmware derives ID from eFuse base MAC and persists
  user name active host in LittleFS.
- Web app code style: vanilla ES modules, no bundler; all asset URLs relative
  (`./...`) so GitHub Pages project subpath works; never inject user data via
  innerHTML (use textContent); localStorage versioned `osm.companion.v1`.
  `run_local.py` binds 127.0.0.1 only, serves static root safely, and bridges
  fragments over TCP with same 200-byte fragment framing. GitHub Actions Pages
  stages the 14 static app files (`index.html`, `styles.css`, `app.js`,
  `protocol.js`, `transports.js`, `firmware.js`, `totp.js`,
  `manifest.webmanifest`, `sw.js`, `icons/icon-192.png`,
  `icons/icon-512.png`, `vendor/jsQR.js`, `vendor/JSQR_LICENSE.txt`,
  `vendor/README.md`) plus the signed firmware catalog (tests/run_local not
  published). Service worker `sw.js` caches only those static shell assets in
  `osm-companion-shell-<SHELL_VERSION>` (network-first with a 3 s
  `AbortController` timeout + cache fallback, immediate activate/claim +
  old-cache purge); bump manual
  `SHELL_VERSION` when the shell asset list changes; never cache
  `/firmware/*`, `/api/*`, non-GET or `localStorage`; registration is
  best-effort (`./sw.js`, `updateViaCache: "none"`) and failures are ignored.
  `manifest.webmanifest` declares three icon entries (192 `any`, 512 `any`,
  512 `maskable`) rather than a combined `any maskable` purpose.
- No user touch calibration: ST7123 capacitive TDDI is factory calibrated and
  driver reports logical coordinates from controller max-X/Y; only verify
  orientation/edges on hardware.

## HAL

| Module | Header | Desktop Impl | Firmware Impl |
|---|---|---|---|
| Storage | `hal_storage.h` | `hal_storage_filebd.c` (1 MB file; usage via `lfs_fs_size`; `hal_storage_erase_all` unmounts/destroys and removes `osm_data.img`) | `firmware/main/hal_storage_flash.c` (2 MB flash partition; usage via `lfs_fs_size`; `hal_storage_erase_all` unmounts LittleFS, erases full partition, then `nvs_flash_erase()` last) |
| RNG | `hal_rng.h` | `hal_rng_posix.c` (`/dev/urandom`) | `firmware/main/hal_rng_esp.c` (`esp_fill_random`) |
| Log | `hal_log.h` | `hal_log_posix.c` (stderr) | `firmware/main/hal_log_esp.c` (`ESP_LOGI`) |
| Time | `hal_time.h` | `hal_time_posix.c` (host time + offset, persists offset/timezone in `device_clock.json`) + `hal_time_util.c` | `firmware/main/hal_time_esp.c` (`esp_timer` ticks, internal RTC + NVS `osmclock`) + `hal_time_util.c` |
| Device UID | `hal_id.h` | `hal_id_posix.c` (random, persisted in `data_device.json`) | `firmware/main/hal_id_esp.c` (eFuse base MAC via `esp_read_mac`) |
| Diagnostics | `hal_diag.h` | `hal_diag_posix.c` (`mallinfo2`, LittleFS usage, simulator host) | `firmware/main/hal_diag_esp.c` (reset reason, heap/PSRAM, app image via `esp_image_get_metadata`, tasks via `uxTaskGetSystemState`) |
| Device root secret | `hal_secret.h` | `hal_secret_posix.c` (`device_root.bin` in cwd) | `firmware/main/hal_secret_esp.c` (eFuse HMAC_UP via `esp_hmac_calculate`; dev fallback random NVS `osmdev/root`; fails closed with `CONFIG_OSM_REQUIRE_EFUSE_ROOT`) |
| Battery | `hal_battery.h` (shared Li-ion mv↔percent curve) | `hal_battery_posix.c` (`OSM_BATTERY_PERCENT`/`OSM_BATTERY_MV` test override using shared curve; else unavailable) | `firmware/main/hal_battery_esp.c` (ADC1_CH7/GPIO8 oneshot + curve/line calibration, 2:1 divider, shared Li-ion percent curve; QEMU stub unavailable) |
| microSD | `hal_sd.h` | `hal_sd_posix.c` (`./sdcard`, `OSM_SD_ROOT`, `OSM_SD_DISABLE`, simulated format) | `firmware/main/hal_sd_esp.c` (SDMMC slot 1 4-bit pins, FAT volume `/sdcard` with LFN heap, no auto-format at boot, 2 KiB persistent DMA bounce buffer, progress-aware `hal_sd_format` using f_fdisk/explicit FAT32 f_mkfs + custom diskio + progress callback yield + remount, `esp_vfs_fat_info` stats; mounted-volume diskio wrapper yields/feeds via `hal_cooperate()` on reads/writes so FAT free-cluster scans stay under the Task WDT; QEMU stub) |
| Display power | `hal_power.h` | `hal_power_posix.c` (state/brightness query, 5–100% active + scaled dim; persisted `screen_dim_ms`/`screen_off_ms` defaults 20 s / 60 s with in-memory env overrides; auto dim/off only when `OSM_SCREEN_POWER=1`; no-op panel) | `firmware/main/hal_power_esp.c` (backlight 5–100% active / scaled dim / 0% off, ST77922 `DISPOFF`+`SLPIN` / `SLPOUT`+`DISPON` with wake delay, ST7123 low-power Smart Wake + INT GPIO47 GPIO light-sleep wake, speaker amp GPIO1 shutdown HIGH, `ESP_PM_NO_LIGHT_SLEEP` lock while lit; persisted timeouts drive dim/off; `CMD:POWER:TIMEOUT` runtime-only override; QEMU stub unsupported) |
| HID keyboard | `hal_hid.h` | `hal_hid_sim.c` fake sink records exact text (`OSM_SIM_HID=0` starts disconnected; `CMD:HID_STATE`/`CONNECT`/`RESET`) | `firmware/main/hal_hid_esp.c` routes USB composite HID first when ready, else bonded BLE HOGP (`ble_services.c`); yields/feeds via `hal_cooperate()` between keys so long field values stay under the 5 s Task WDT; returns no sink otherwise |
| OTA/update | `hal_ota.h` | `hal_ota_posix.c` (atomic `fw_slot_image.bin`, slot size env) | `firmware/main/hal_ota_esp.c` (`esp_ota_*` inactive slot, validate, set boot partition, rollback confirmation) |
| Version | `version.h` | `version.c` with generated `osm_build_id.h` (git short hash + dirty, refreshed each build) | same shared `version.c` + generated `osm_build_id.h` |

## Firmware Notes (Critical)

- Display init table is ES3C35P vendor sequence; RGB order, invert on, 4-px
  rounder, 40 MHz QSPI.
- Touch reset GPIO48 happens in `osm_board_i2c_init()` before I2C bus setup;
  ST7123 uses INT GPIO47 (active-low/falling edge) for event-driven reads and
  low-power Smart Wake while the display is off; INT is armed as an ESP32-S3
  light-sleep GPIO wake source and the touch read path invokes
  `app_screen_wake()` on a tap gesture. Transient I2C read errors are reported
  silently as no-touch frames (`ESP_OK` with cleared points) instead of
  reaching LVGL's `ESP_ERROR_CHECK` abort path; logging there would race the
  debug-command response writer on the shared USB-Serial/JTAG console. No
  calibration API/need. `CMD:TOUCH_STATE` reports driver state. Debug UI
  synthetic swipe and long-press loops call `hal_cooperate()` so
  maximum-length gestures do not trip the 5 s Task WDT.
- `esp_lvgl_port` owns LVGL task (16 KB stack, core 1); `app_init()` and
  callbacks run under its lock. LVGL tick uses wall-clock `esp_timer_get_time()`
  (`osm_board_display.c`) with the esp_lvgl_port tick timer slowed to 60 s; the
  `app_tick_cb` polls transport + `debug_ui_poll()` + status LED at 20 ms
  active, 100 ms screen-off with USB composite/USB-Serial/JTAG/connected client
  active, and 1 s idle on battery. `app_screen_poll()` in
  `app_transport_poll()` owns dim/off timeouts; screen-off pauses display
  invalidation/refresh and animation timers, puts ST77922 in SLPIN and ST7123
  in low-power Smart Wake, slows unlocked BLE advertising to 1500-2000 ms,
  and slows the LVGL touch read timer to 50 ms. Locking stops BLE and
  unmounts microSD (SDMMC host deinitialized; card rail has no controllable switch); unlock restarts transport and remounts SD if
  previously mounted.
- `firmware/main/CMakeLists.txt` REQUIRES `osm_board lvgl bt nvs_flash
  esp_partition esp_timer esp_system heap esp_app_format bootloader_support
  sdmmc fatfs esp_driver_sdmmc esp_adc esp_pm esp_driver_usb_serial_jtag`,
  PRIV_REQUIRES `esp_hw_support esp_common
  app_update efuse spi_flash`; includes shared `data/device.c`,
  `data/locked_inbox.c`, `security/lock.c`, `security/secure_storage.c`,
  FIDO core sources including `fido/fido_pin.c`, `fw_update.c`,
  `hal_time_util.c`, `version.c`, screens `scr_hosts.c`,
  `scr_lock.c`, `scr_diag.c`, `scr_sd.c`, `scr_outbox.c`, `scr_update.c`, firmware
  `hal_id_esp.c`, `hal_secret_esp.c`, `hal_sd_esp.c`, `hal_diag_esp.c`,
  `hal_battery_esp.c`, `hal_power_esp.c`, `hal_ota_esp.c`, and dev-only
  `low_power.c`/`debug_ui.c` when `CONFIG_OSM_DEBUG_UI`; VERSION and
  SECURITY_VERSION are read at configure time into `OSM_VERSION_STR` and
  `OSM_APP_SECURE_VERSION`, and CMake configure aborts if either file is
  missing/empty. `osm_board` PRIV_REQUIRES `esp_timer` for the wall-clock LVGL
  tick.
  `Kconfig.projbuild` defines
  `OSM_REQUIRE_EFUSE_ROOT`, `OSM_QEMU_TEST` and `OSM_LP_TEST`. When
  `CONFIG_OSM_QEMU_TEST` is set, CMake swaps `transport_ble_nimble.c` for
  `transport_qemu.c` and adds `qemu_test.c` and uses `partitions_qemu.csv`
  (1 MB factory + two 2 MB OTA slots + 2 MB LittleFS at `0x620000`, so real
  A/B OTA and boot confirmation are exercised); `main.c` uses a headless LVGL
  display and `hal_sd_esp.c`/
  `hal_battery_esp.c` stub SDMMC/ADC.
  `sdkconfig.production.defaults` layers production security flags,
  `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK=y` with
  `CONFIG_BOOTLOADER_APP_SECURE_VERSION=1` (compile-error checked against
  `OSM_APP_SECURE_VERSION`), `CONFIG_PARTITION_TABLE_OFFSET=0x10000` and
  `partitions_production.csv` (Secure Boot v2 + flash encryption +
  anti-rollback bootloader is 0xa890 unsigned / 0xc000 signed, exceeding dev
  offset 0x8000), and production console/log/debug-UI removal
  (`CONFIG_ESP_CONSOLE_NONE=y`, `CONFIG_ESP_CONSOLE_SECONDARY_NONE=y`,
  `CONFIG_LOG_DEFAULT_LEVEL_NONE=y`);
  `sdkconfig.qemu.defaults` layers `OSM_QEMU_TEST`, UART0 console, unicore
  FreeRTOS and DIO flash for QEMU. Desktop `hal_secret_posix.c`/
  `hal_sd_posix.c` are excluded by ESP-IDF component discovery. QEMU tests are
  built/run by `./dev firmware qemu-test` (see Developer Tooling); QEMU build
  is not included in the memory numbers below (which are for the ES3C35P dev
  image).
- `CONFIG_FREERTOS_USE_TRACE_FACILITY=y` needed for task diagnostics;
  `CONFIG_ESP_MAIN_TASK_STACK_SIZE=8192`; NimBLE host stack 6144; LVGL fonts
  10/12/14/16/20/24/40; `CONFIG_COMPILER_STACK_CHECK_MODE_NORM=y` enables GCC
  stack-canary checks in all profiles.
- Power config in `sdkconfig.defaults`: CPU default/PM max 160 MHz, min 80 MHz;
  `CONFIG_PM_ENABLE=y`, `CONFIG_FREERTOS_USE_TICKLESS_IDLE=y`,
  `CONFIG_FREERTOS_IDLE_TIME_BEFORE_SLEEP=3`, `CONFIG_ESP_PHY_MAC_BB_PD=y`,
  `BT_CTRL_MODEM_SLEEP=y` Mode 1 with `BT_CTRL_LPCLK_SEL_MAIN_XTAL=y` and
  `BT_CTRL_MAIN_XTAL_PU_DURING_LIGHT_SLEEP=y`,
  `CONFIG_USJ_NO_AUTO_LS_ON_CONNECTION=y`; `PM_SLP_DISABLE_GPIO` and
  `ESP_SLEEP_GPIO_RESET_WORKAROUND` explicitly disabled. QEMU profile keeps
  `PM_ENABLE`/tickless/modem sleep off for deterministic emulation.
  `power_management_init()` in `main.c` calls `esp_pm_configure()` before board
  init; screen HAL holds NO_LIGHT_SLEEP while lit and releases it when off.
- `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=0` routes clib/LVGL/FatFs small
  allocations to PSRAM (with `CONFIG_SPIRAM_MALLOC_RESERVE_INTERNAL=32768` for
  internal/DMA needs); `CONFIG_FATFS_LFN_HEAP=y` enables long filenames for
  `osm_messages.dat`. Final hardware diagnostics on the 0.6.2 dev build
  (`d1701f8-dirty`, 1,648,592 B; stock ESP-IDF tasks, no extra PSRAM task
  stacks; stack protection enabled) on the ES3C35P dev board:
  `heap_free=82,711 B` (~80.8 KiB), `heap_min=50,420 B` (~49.2 KiB),
  `heap_total=337,091 B`; `psram_free=7,836,368 B` of `7,891,292 B`;
  `app_used=1,648,592 B`. Task stack-free high-water marks: taskLVGL 6,756,
  main 6,080, debug_ui 2,280, nimble_host 3,448, ipc1 548, IDLE0 584, IDLE1
  736, esp_timer 3,180, btController 2,036, ipc0 448, Tmr Svc 1,384 (all >=256
  B; `heap_min >=32 KiB`). The internal heap is healthy for this board
  (tasks/stacks ~50 KiB, NimBLE buffers, LVGL/driver allocations); PSRAM holds
  bulk data/UI allocations, not near OOM.
- Firmware build sizes (IDF 5.5.5, dev defaults with USB-OTG composite,
  protocol v2 crypto, crash guard/safe mode, password manager, FIDO2/U2F,
  TOTP authenticator, Home launcher, work-queue features, locked-state cutoff,
  screen-off power work and direct nearby BLE exchange with
  `CONFIG_COMPILER_STACK_CHECK_MODE_NORM=y`):
  0.7.6 dev app binary **1,720,352 B (`0x1a4020`, 376,800 B / `0x5bfe0`,
  ~18.0% free in each 2 MB ES3C35P OTA slot)**; current QEMU
  profile app **957,456 B (`0xe9c10`, 91,120 B / `0x163f0`, ~8.7% free in
  its 1 MB factory slot)**. The 0.6.2 release snapshot dev app binary was
  **1,648,592 B (`0x1927d0`, `0x6d830` B = 448,560 B / ~21.4% free)** and
  snapshot QEMU app was **934,240 B (`0xe4160`, 114,336 B / `0x1bea0`
  ~10.9% free; 125/125 checks in 74.5 s)**. Current QEMU runs with software
  crypto accelerators,
  `CONFIG_COMPILER_OPTIMIZATION_SIZE=y` in `sdkconfig.qemu.defaults`
  (regenerate stale `firmware/sdkconfig.qemu` with `--fresh-config` after
  QEMU default changes) and 12288-B main-task stack for deterministic
  protocol-v2 tests (128/128 checks across 3 boots); 2 KiB static
  internal DMA bounce buffer in `hal_sd_esp.c`; static `.ext_ram.bss` is
  497,316 B in PSRAM (`g_app` 481,576 B, 486 KiB total). On the ES3C35P
  (8 MB PSRAM) final diagnostics report 7,891,292 B allocator pool with
  7,836,368 B free, and the worst-case streaming `messages_save` transient is
  ~19 KB (~15 KB load) independent of message count. Production uses
  `CONFIG_COMPILER_OPTIMIZATION_SIZE=y` and `TINYUSB_DEBUG_LEVEL=0`
  (console/logging/debug UI compiled out); the 0.6.2 locally built signed
  production app is **1,380,352 B (`0x151000`)** (`1,376,256 B` /
  `0x150000` unsigned plus 4 KiB signature), fitting each 2 MB ES3C35P OTA
  slot with 716,800 B (`0xaf000`, ~34%) free; production signed bootloader
  0xc000 (49,152 B) fits below 0x10000. The Secure Boot-signed production
  image was built locally with a local signing key (not flashed; `.osmfw` adds
  the 256-byte header → 1,380,608 B total); CI publishes production packages
  only when repository update-signing secrets are configured. Update these lines if changing config.
- Hardware-only checks in `firmware/README.md`: power-cycle/`CMD:RESET`
  persistence, touch orientation/edges, real BLE/MTU with Chrome/Android Web
  Bluetooth, diagnostics values/reset reason, pairing persistence across
  reboot, locked transport/SD/BLE stop+restore, touch Smart Wake/low-power
  screen-off wake and battery-only light-sleep measurements.
- Production partition table at `0x10000` (secure bootloader `0xc000` =
  49,152 B <= `0x10000`); static PSRAM `.ext_ram.bss` 497,316 B (`g_app`
  481,576 B), final ES3C35P diagnostics `psram_free=7,836,368 B` of
  `7,891,292 B` and `heap_free=82,711 B` / `heap_min=50,420 B` /
  `heap_total=337,091 B`. See `firmware/README.md` and
  `docs/PRODUCTION_PROVISIONING.md`.
