# OSM — System Design & Resource Analysis

Current design for the Offline Secure Messenger on the **320x480 portrait
touch panel** (LCDwiki ES3C35P / Hosyond ESP32-S3 3.5" board on firmware;
pixel-identical SDL2 simulator on desktop) with the static web Companion App
(Web Bluetooth or localhost simulator bridge).

## Table of Contents

- [1. Hardware Targets](#1-hardware-targets)
- [2. UI Architecture](#2-ui-architecture)
- [3. Data Structures & RAM Footprint](#3-data-structures--ram-footprint)
- [4. Persistence](#4-persistence--encrypted-tiers)
- [5. Transport Layer & Host Pairing](#5-transport-layer--host-pairing)
- [6. Crypto](#6-crypto)
- [7. Firmware Resource Map & Diagnostics](#7-firmware-resource-map--diagnostics)
- [8. Test Strategy](#8-test-strategy)

---

## 1. Hardware Targets

| | Simulator (desktop) | Firmware (ES3C35P / Hosyond) |
|---|---|---|
| Display | SDL2 window 320x480 (1x default, `--zoom 2` optional) | ST77922 QSPI 320x480 RGB565, 40 MHz, backlight GPIO41 |
| Input | Mouse = touch digitizer; optional physical keyboard for convenience | ST7123 capacitive TDDI, I2C 0x55, reset GPIO48, active-low INT GPIO47; event-driven reads, screen-off low-power Smart Wake with INT light-sleep wake; factory-calibrated, no user calibration mode |
| MCU | host CPU | ESP32-S3R8, 240 MHz, 16 MB flash, 8 MB octal PSRAM |
| Transport | TCP (default) or BlueZ BLE (optional build); web app via `run_local.py` bridge | NimBLE GATT peripheral (BLE 5.0); Web Bluetooth central |
| Storage | LittleFS on `osm_data.img` (1 MB), encrypted `OSM2` files; `./sdcard/` emulated SD | LittleFS on 2 MB `storage` flash partition + 4-bit SDMMC FAT32 `/sdcard` (encrypted mirror) |
| Identity | Random device ID persisted in `data_device.json` | `OSM-<12 hex>` from eFuse base MAC + saved name |
| Clock | Host wall time + settable in-process offset | ESP32-S3 internal RTC via `settimeofday()`, epoch/offset in NVS `osmclock` (no battery-backed RTC), synced from web or Date & Time screen |
| RNG | `/dev/urandom` | ESP32-S3 hardware RNG (`esp_fill_random`) |
| Diagnostics | Process heap (`mallinfo2`), LittleFS usage, simulator reset | Reset reason, heap/PSRAM, app+storage flash usage, task stack high-water marks |
| LVGL | 9.4.0 submodule, 512 KB builtin pool, software renderer | managed `lvgl/lvgl` 9.4.0 via Kconfig, C library malloc (PSRAM-aware heap) |

## 2. UI Architecture

All screens created once at boot in `g_app.screens[]`; navigation via
`lv_screen_load()`. Fixed portrait metrics in `src/screens/ui_common.h`:

| Metric | Value |
|---|---|
| Resolution | 320x480 portrait (native orientation, no rotation) |
| Status bar | 32 px — notification badges, mounted-only microSD glyph, active-host connection glyph/name, 12-hour AM/PM clock, compact vertical battery fill gauge + % (no device name) |
| Header | 48 px — Back icon (44x44), title, per-screen actions |
| Device & Hosts tabs | 52 px bar at y=80 — three 96x44 buttons (Device/Settings/Hosts), panels y=132..480 |
| Tab bar | 56 px — Contacts / Inbox (148x46 buttons) |
| List row | 68 px (Contacts) / 72 px (Inbox) |
| On-screen keyboard | custom `lv_buttonmatrix`, 208 px on `lv_layer_top()` (top y=272), 3 full-width key rows + function row; PIN fields show a large 3x4 digit-only keypad with CSPRNG-scrambled digits |
| Touch targets | >= 44 px list/icon controls, 52-56 px primary buttons |

### Screens

`SETUP, CONTACTS, KEY_EXCHANGE, ASSIGN_KEY, INBOX, CONVERSATION, TIME, HOSTS,
DIAG, SD, OUTBOX, HOME, FIDO, NEARBY, LOCK` (`screen_id_t`). Device & Hosts
(`scr_hosts.c`) is reached from the Contacts gear icon (Device tab) or
status-bar host pill (Hosts tab); Diagnostics (`scr_diag.c`) and Outbox
(`scr_outbox.c`) from the Device tab, with Outbox also from the status-bar
outbox badge; Date & Time (`scr_time.c`) from the status-bar clock. Nearby
Devices (`scr_nearby.c`) opens from the Contacts header **Nearby** button
(`nearby_btn`), scans `0xFE00` advertisers and drives the shared `peer.c`
exchange (30 s scan, 36 s response timeout, top-layer `peer_prompt_*`
request/result modal on the responder with labeled Approve/Deny and a
six-digit comparison code; success adds an established contact).
Lock (`scr_lock.c`) appears at boot when a PIN exists and after Lock now/
auto-lock; Setup opens a PIN modal (`setup_pin_input`/`setup_pin_confirm`)
after Continue.

### Touch-only interaction model

- `ui_textarea_attach()` adds every textarea to input group, makes it
  click-focusable and opens shared keyboard on click/focus.
- Custom keyboard maps (`kb_map_*`, `kb_ctrl_*`) use full-width rows (10/9/7
  keys ~30/33/43 px), bottom function row `Shift | 123/#+=/ABC | Space |
  Backspace | Enter`; mode button cycles letters → numbers → symbols; numeric/
  symbol pages drop Shift and widen Space (~140 px). `CLICK_TRIG` commits on
  release; `kb_custom_event_cb` tracks hovered key, shows 84x84 magnified
  callout (40 px glyph, 24 px for multi-char labels) above finger, allows
  slide-to-correct, hides on release/loss; sliding off cancels.
- `ui_keyboard_set_visibility_cb()` lets Conversation move reply bar from y=420
  to y=212 and shrink message list. Numeric time/date fields use
  `ui_textarea_set_numeric()` to open the number page. Digit-only PIN fields
  use `ui_textarea_set_pin_keypad()`: `KB_MODE_PIN` renders three ~103 px
  columns x four ~48 px rows (24 px digits, Backspace/Enter fixed at bottom
  corners), and `kb_pin_build_map()` Fisher-Yates shuffles 0-9 with
  `hal_random_bytes()` on every fresh show/field switch (guaranteeing a
  different layout). The Setup PIN modal has an opaque `UI_COL_BG` backdrop so
  the underlying Setup screen/public key/status bar cannot show through the
  card/keypad gap.
- Modals: full-screen dimmed overlay `ui_modal_create` swallows touches;
  opening hides keyboard. Confirmation dialogs are **compact icon-only**:
  delete message card 292x118, delete thread 292x136, unpair host 292x124,
  rename/add-contact 300x166, pairing prompt 300x172, erase-all-data card
  300x232 at y=124 (wrapped warning text, error line, icon cancel/red trash
  confirm). Cancel `LV_SYMBOL_CLOSE`, confirm green `LV_SYMBOL_OK` or red
  `LV_SYMBOL_TRASH`.
- Device & Hosts is tabbed: **Device** (device card with editable name, full
  ID, `v<fw> (build <id>)`; Diagnostics row; Outbox row with live queued
  count; microSD Card row with mount/free summary), **Settings** (SECURITY
  caption + lock row with red Lock now and Auto-lock: 5/15/1 min/Off cycle,
  hidden until a PIN exists; DISPLAY caption + brightness card; RESET caption
  + red `Erase all data` button, hidden unless a PIN exists and the vault is
  ready; opens the confirmation modal and runs `app_factory_erase()`), **Hosts**
  (caption/hint + host rows: tap = active host, trash = compact confirm;
  status `Active, Connected`/`Connected`/`Offline`). The Contacts gear opens
  Device; the status-bar host pill opens Hosts. Includes top-layer
  `lv_layer_top()` pair prompt (`pair_host_name`, shortened `pair_host_id`,
  approve/deny) over any screen.
- Outbox screen (`scr_outbox.c`) lists queued encrypted envelopes without
  decoding payloads: title (`Message to <contact>` / `Key exchange to
  <contact>`), detail line (`Queued` or `Sent, waiting for ACK`, envelope
  size, target host/active host/no target host), summary count card and
  empty state. Row trash opens a compact confirmation modal; confirmed drop
  calls `app_outbox_remove()` (drops from RAM/disk, refreshes KEX/status/UI).
  Live list refresh hooks enqueue/flush/ACK/disconnect/host changes; lock
  wipes rows/empty and unlock reloads persisted entries (re-queueing pending
  key exchanges).
- Lock screen shows title, large clock, date/"Clock not set",
  `Locked - connections off` (legacy waiting-ciphertext count only if older
  queued entries exist), numeric password PIN field, error line and green
  Unlock button; fits above keyboard (y<=254). Setup PIN modal is 300x228 at y=14
  with two numeric password fields on the large scrambled numeric keypad and
  icon Cancel/Save; its backdrop is opaque `UI_COL_BG` so underlying Setup
  content/status bar cannot show through around the card or keypad gap.
- Diagnostics screen refreshes once per second while active
  (`scr_diag_tick()` from `app_transport_poll`), showing version/build/built,
  reset reason, uptime, heap min/free/total, PSRAM, app/storage flash usage and
  per-task minimum free stack rows (`diag_task:0..15`).
- Status bar (`ui_status_bar_refresh`): dynamic layout with no device name
  (shown only in Device & Hosts), measured notification pills
  (`status_unread_badge`, `status_outbox_badge`, `pending_keys_badge`,
  `status_pair_badge`, `status_sd_icon` mounted-only), host/connection
  indicator (`status_host`: font 16 green Bluetooth glyph + active host name
  when connected, width up to 150 px and shrunk as needed; slashed glyph with
  `status_host_slash` when offline/no host; storage FULL/STOR overrides),
  12-hour AM/PM clock (`status_clock`, width 72, font 16, between host and
  battery) and compact vertical battery gauge (`status_battery_icon` 10x22
  with terminal/outline/proportional `status_battery_fill`) + percent
  (`status_battery`, far right, font 16); all text rows vertically centered
  in the 32 px bar. Refreshed when clock minute, connected-host count, active
  host,
  pending keys, storage flags, outbox/unread/pairing changes or battery
  telemetry change; `hal_time_tick()` and `scr_diag_tick()` run in
  `app_transport_poll()`.
- Ellipsis: LVGL 9 `LV_LABEL_LONG_DOT` requires fixed width **and height**
  (otherwise it wraps/expands); all truncating labels set explicit height.
- Contacts rows have no buttons: tap navigates, long-press rename, swipe right
  inline delete confirm (deferred via `lv_async_call`). All Back/header actions
  are 44x44 icon buttons.
- Conversation renders newest 20 messages (`MSG_WINDOW_STEP`) + Load earlier.

## 3. Data Structures & RAM Footprint

`app_state_t` (`g_app`) in `src/app.h`:

| Field | Size | Notes |
|---|---|---|
| `messages[256]` (256 x 3092 B) | ~791 KB | plaintext 1 KB + ciphertext 2 KB |
| `outbox[32]` (32 x ~2100 B) | ~67 KB | envelope + ACK msg_id + target `host_id` |
| `contacts[32]` (32 x 340 B) | ~11 KB | name, status, pubkey, unread, created_at |
| `pending_keys[8]` (8 x 264 B) | ~2 KB | anonymous inbound pubkeys |
| `locked_inbox[32]` (32 x ~2324 B) | ~74 KB | legacy encrypted envelopes from older firmware (processed on unlock) + host id + ts |
| `hosts[8]` + device fields + `sessions[4]` | ~1.7 KB | paired hosts/tokens, active host, device ID/name, per-client auth state |
| `transport.clients[4]` buffers | ~33 KB (TCP) / ~16 KB (NimBLE) | reassembly per connection |
| other fields | ~1 KB | identity, navigation, flags, diagnostics |
| **Total `g_app`** | **~944 KB** | placed in PSRAM on firmware |

Desktop is static BSS; firmware uses `EXT_RAM_BSS_ATTR` in PSRAM.

### LVGL memory

- Desktop: `LV_MEM_SIZE` 512 KB (desktop only); conversation paging bounds
  widget count.
- Firmware: `LV_USE_CLIB_MALLOC` with PSRAM-aware heap; display buffers
  2 x 320x40 RGB565 ~51 KB in internal DMA RAM.

## 4. Persistence & Encrypted Tiers

All LittleFS files and the microSD archive use the `OSM2` authenticated
encrypted format (`xsalsa20-poly1305` 4096-byte chunks, random file salt,
nonce `salt || chunk index`, authenticated total length per chunk, 32-byte
header with no plaintext length, atomic temp+rename, zeroed buffers). Tiers:

| File | Tier / key | Contents | Writer |
|---|---|---|---|
| `data_identity.json` | Vault `K_vault` | 32-byte X25519 pubkey/privkey (base64) | Setup / import |
| `data_contacts.json` | Vault `K_vault` | contacts: names, status, peer pubkey, unread | CRUD/KEX |
| `data_messages.json` | Vault `K_vault` | message history (id, contact, direction, timestamp, text, ciphertext) | send/receive/delete |
| `data_outbox.json` | Vault `K_vault` | queued envelopes + ACK id + target host id + sent flag | enqueue/ACK/flush |
| `data_pending_keys.json` | Vault `K_vault` | inbound anonymous pubkeys awaiting assignment | KEX/assign |
| `data_device.json` | Device `K_device` | device id, user name, active_host | identity/rename/host select |
| `data_hosts.json` | Device `K_device` | paired hosts: id, name, token, paired timestamp | pair/rename/unpair |
| `data_lock.json` | Device `K_device` | PBKDF2 salt/iterations, wrapped `K_vault`, auto-lock, failed counter | lock setup/unlock/auto-lock |
| `data_locked_inbox.json` | Device `K_device` | legacy `OSM:MSG`/`OSM:KEY` envelopes from older firmware (max 32; no new writes while locked) | legacy upgrade / processed on unlock |
| `/sdcard/osm_messages.dat` | Vault `K_vault` | encrypted mirror of messages history | `messages_save()` / SD |

- **Device root:** `hal_device_root_key()` returns eFuse HMAC_UP-derived root
  in production (`CONFIG_OSM_REQUIRE_EFUSE_ROOT=y`), or dev random NVS root
  `osmdev/root`; desktop `device_root.bin`. `K_device` = `SHA-512` label
  derive; `K_wrap` = PBKDF2-HMAC-SHA512(PIN, salt, 96000) + device root;
  random `K_vault` wrapped by XSalsa20-Poly1305 in `data_lock.json`.
- **Lock lifecycle:** `app_lock_device()` calls `fw_update_on_lock()`, wipes
  vault structs with volatile writes, masks/clears text buffers/UI
  lists/modals, zeroes `K_vault`, clears app sessions/outbox sent flags/
  pairing prompts, stops the host transports (`transport_stop()`: NimBLE
  stack stopped/deinitialized, OSM USB CDC disabled with dev debug-only mux,
  simulator TCP listener closed), captures mounted microSD state then unmounts
  it, and shows `SCR_LOCK`. A locked boot keeps transport stopped and microSD
  unmounted. `app_unlock_device()` unwraps `K_vault`, loads vault files,
  remounts microSD if it was mounted before lock (or first unlock of a locked
  boot; explicit eject stays unmounted), restarts transport, processes any
  legacy locked-inbox entries, and navigates Contacts/Assign Key. Locked
  `on_ca_message`/`on_ca_stream` ignore all input as defense-in-depth. Five
  wrong PINs trigger 30 s cooldown doubling to 5 min max (persisted). Auto-lock
  checks `last_activity_ms` in `app_transport_poll()`, default 5 min.
- **microSD:** optional encrypted mirror (existing FAT volume mounted on
  unlocked boot; no auto-format; FatFs LFN heap + persistent 2 KiB DMA bounce
  buffer for hardware reliability; unmounted (SDMMC host deinitialized; card
  rail has no controllable switch) while locked and
  remounted on unlock only if previously mounted). SD menu (`SCR_SD`) provides
  destructive explicit FAT32 Format with confirmation + multi-step progress,
  Mount/Remount sync, and safe Eject. Missing/foreign/corrupt card falls back
  to internal; newer valid SD archive is synced back to internal immediately.
  SD holds no identity/host data and is not an identity vault/backup.
  Device-tier root is per-device, vault key requires PIN.
- **Erase all data:** `scr_hosts.c` Settings→RESET button (shown when PIN
  exists and vault ready) opens the 300x232 confirmation modal;
  `app_factory_erase()` refuses locked/vault-unready/update-active/update-modal
  states and calls `hal_storage_erase_all()` (`OK`/`UNCHANGED`/`FAILED`;
  firmware stages NVS `osmstore/erase_pending`, unmounts LittleFS, erases and
  verifies the whole `storage` partition all-`0xFF`, then retries
  `nvs_flash_erase()` last so dev NVS root/clock/marker are gone; desktop
  unlinks `osm_data.img` before unmount so failure leaves storage usable).
  `FAILED` fails closed through the same reboot path and
  `hal_storage_boot_recover()` verifies/finishes an interrupted erase on next
  boot and returns false on failure (main refuses to boot/retries on reset).
  The app sets `factory_erased` so `app_deinit()` skips saves, stops
  transport/unmounts SD, clears sessions, wipes RAM/UI text and
  outbox/hosts/legacy locked inbox/device ID/name/vault, zeroizes static storage/lock keys, then
  reboots (`hal_ota_reboot`/`esp_restart`) or exits simulator (`g_app.quit`).
  Fresh boot shows Setup with a new identity/PIN (firmware MAC device ID
  persists; desktop generates a new random ID); eFuse keys, desktop
  `device_root.bin` and microSD are untouched (erase/format card separately).
- Saves rewrite whole files; `messages_save()`/`app_outbox_save()` allocate
  output buffer on heap (~557 KB / ~70 KB) and zero/free after. Small files use
  stack buffers. LittleFS NOSPC sets `storage_full` (red `! FULL`); other
  errors set `storage_error` (amber `! STOR`), surfaced in status bar.
- Firmware clock epoch+UTC offset in NVS namespace `osmclock` immediately on
  set and at most every 15 minutes via `hal_time_tick()`, restored at boot.
- Desktop backing: `osm_data.img` 1 MB (4 KB blocks), `device_root.bin`,
  emulated `./sdcard/` (`OSM_SD_DISABLE`/`OSM_SD_ROOT`); firmware 2 MB partition
  at `0x420000` + SDMMC `/sdcard`.
- Web companion: `localStorage["osm.companion.v1"]` = host identity + per-device
  records (`name`, `token`, paired flag, transport binding, queues, diagnostics
  snapshot). No plaintext stored.

## 5. Transport Layer & Host Pairing

```
src/transport/
├── transport.h             # API, constants, UUIDs, flags, transport_t
├── transport_common.c      # fragmentation, reassembly, ACK, broadcast helper
├── transport_tcp.c         # desktop TCP server
├── transport_ble_bluez.c   # desktop BlueZ GATT server (D-Bus)
└── transport_ble_nimble.c  # ESP32-S3 NimBLE GATT server
```

Fragment header `[flags:1][seq:2]`, START adds `[total_len:2]` (LE), <=200
bytes, max reassembled 4096. Reassembly enforces START/seq/total bounds; on END
computes ACK id = first 8 bytes SHA-512, delivers envelope via `on_message`,
and sends ACK only if the app accepts/handles it (transient queue-full
rejections get no ACK so the host retries).

### Host sessions & pairing (app layer, `app.c`)

- Each transport client index has `client_session_t` (`NONE`, `PAIR_QUEUED`,
  `PAIR_PROMPT`, `AUTHED`, `DENIED`) with pending host id/name or `host_idx`.
- Incoming `OSM:PAIR2:<host_id>:<name_b64url>:<host_p256_pub65_b64url>`
  validates id/name/public key, checks 8-host limit, queues prompt unless
  `OSM_AUTO_PAIR=1` (desktop test env) or `CMD:AUTO_PAIR`. Approval generates
  32-hex token + 64-hex TOTP key, upserts host, selects it if no active host,
  kicks duplicate session, sends `OSM:PAIR_OK2` with `token:totp_key` sealed
  under the ECDH-derived key, resets outbox sent flags for that host, flushes.
- `OSM:AUTH_REQ:<host_id>:<name_b64url>` returns
  `OSM:AUTH_CHALLENGE:<device>:<host>:<nonce>`; a valid
  `OSM:AUTH_RESPONSE:<host>:<nonce>:<mac>` sets AUTHED and returns
  `OSM:HELLO_OK2` with an encrypted TOTP key grant. Unknown/bad/stale
  responses return `OSM:UNPAIRED:<id>:unknown|expired`.
- `OSM:UNPAIR:<host_id>` from the matching authenticated session →
  `OSM:UNPAIRED:<id>:ok` → host removed & sessions cleared. Device-side unpair
  sends `:removed` first.
- Only PAIR2/AUTH/UNPAIR are handled unauthenticated; all other envelopes from
  unauthed clients are ignored. ACKs only accepted from authentically matching
  host session.
- Outbound envelopes (`OSM:KEY`, `OSM:MSG`) include recipient name via
  unpadded base64url before payload; device→host always includes recipient,
  host→device accepts plain or metadata form. `app_outbox_enqueue` stamps
  target `host_id` from active host; `app_outbox_flush` sends only via that
  host's connected client (one connection per host; reconnect authenticates
  with AUTH_REQ/AUTH_RESPONSE).
- `OSM:TIME`, `OSM:DIAG_REQ`, `OSM:DIAG` require auth; DIAG response is sent
  directly to requesting client, not queued.
- Device rename persists + updates transport INFO name + broadcasts
  `OSM:DEV_NAME:<name_b64url>` to all authed clients.

### BLE specifics

NimBLE: service `0xFE00`; TX `0xFE02` notify; RX `0xFE03` write/write-no-rsp;
STATUS `0xFE04`; INFO `0xFE05` current device name. Direct nearby exchange
adds service `0xFE10` with read/write characteristic `0xFE11` carrying the
fixed 104-byte `peer_wire_t` request/response; per-connection response slots
return status-only `PENDING`/rejections and identity only on approved `OK`.
The initiator uses NimBLE central/observer/GATT-client roles (enabled in
`sdkconfig.defaults`) to scan `0xFE00` advertisers, connect, negotiate ATT
MTU >= 107, discover `0xFE10`/`0xFE11`, write a request and poll reads
(250 ms) until a final status. Host clients are accepted after TX subscribe +
ATT MTU >= 203 (central OS negotiates for host links). NimBLE callbacks queue
events to FreeRTOS control/scan queues drained by
`transport_poll`/`peer_platform_poll` on the LVGL task; scan/attempt
generations discard stale callbacks; peripheral+central links share the
4-connection limit. Advertising includes three 16-bit service UUIDs + up to
8-char name (derived from device name); full name scan response; advertising
continues for free slots. BlueZ desktop
backend provides the same host service over D-Bus; desktop nearby uses
deterministic `CMD:PEER_SIM_*` hooks instead of BLE.

Web Companion transport: `protocol.js` fragments/reassembles and computes
SHA-512/8 ACKs with Web Crypto; `transports.js` implements `WebBluetoothLink`
(RX write-without-response, TX notifications) and `LocalBridgeLink` (HTTP
long-poll + POST fragments to `run_local.py` which wraps frames to TCP RX and
returns TX fragments). Same `OsmConnection` and UI for both.

## 6. Crypto

- TweetNaCl X25519 (`crypto_box_keypair`, `crypto_box`, `crypto_box_open`),
  ciphertext = base64(24-byte nonce || box output); bounded stack buffers
  (~3.3 KB), zeroed after use.
- Base64url helpers (`crypto_b64url_encode/decode`) for name/recipient metadata
  (no padding, URL alphabet, colon-delimited fields safe).
- Private key zeroed on shutdown; RNG self-test at boot.
- Pairing tokens: 16 bytes from HAL RNG → 32 hex chars; compared in constant
  time with `token_equal()`.
- Host must authenticate before data/clock/diag envelopes; device approval
  physically authenticates new hosts. Plaintext never leaves OSM.
- At-rest security: `crypto_sealedbox_seal/open` (XSalsa20-Poly1305 with
  zero-padded TweetNaCl secretbox API), `crypto_pbkdf2_sha512` (HMAC-SHA512
  PBKDF2; hardware-accelerated on ESP32-S3, ~2.3 s for 96,000 iterations),
  per-file salts, chunk nonces, zeroized plaintext/key buffers. PIN
  numeric 6–12 digits; wrapped random vault key in device tier. Plaintext log
  lines are redacted. Locked devices stop BLE/OSM CDC transports, unmount
  microSD (SDMMC host deinitialized; card rail has no controllable switch),
  and ignore all envelopes as defense-in-depth (pairing/messages/
  diagnostics/updates require unlock and reconnect; legacy inbox processed on
  unlock only).
  Production uses eFuse HMAC_UP device root, Secure Boot v2, flash encryption
  and anti-rollback (`docs/PRODUCTION_PROVISIONING.md`); dev builds burn no
  fuses. Signed BLE firmware updates (`.osmfw`, Ed25519 + SHA-512 + ESP app
  descriptor, streamed directly into the inactive OTA slot with rollback and
  no microSD requirement) use the production public key table (multi-key
  bridge releases for key rotation) only in production builds; see
  `osm/src/fw_update.c` and `firmware/README.md`.

## 7. Firmware Resource Map & Diagnostics

Measured ESP-IDF v5.5.5 (historical 0.6.2 release snapshot; not current-tree measurements):

| Resource | Value |
|---|---|
| App binary (0.6.2 release snapshot) | 1,648,592 B (`0x1927d0`) -> ~21.4% free in each 2 MB OTA slot (signed production app 1,380,352 B / `0x151000`) |
| Static internal DIRAM | 157,735 / 341,760 B (46.2%, 184,025 B / ~179.7 KiB free before heap allocations for dev build with debug console) |
| `g_app` + static PSRAM | 497,316 B `.ext_ram.bss` (`g_app` 481,576 B; 7,836,368 B PSRAM free of 7,891,292 B) |
| Display draw buffers | ~51 KB internal DMA RAM (double-buffered 40 lines) |
| LVGL task stack | 16 KB (`esp_lvgl_port`), runs UI + `app_transport_poll` |
| Main task stack | 8 KB (`CONFIG_ESP_MAIN_TASK_STACK_SIZE`) |
| NimBLE host stack | 6 KB, max 4 conns, pref MTU 247 |
| BLE event queue | 48 x ~268 B (~13 KB internal) |
| Storage partition | 2 MB LittleFS (`0x420000..0x620000`) |

Boot flow (`firmware/main/main.c`):
1. NVS init, `power_management_init()` (DFS 80/160 MHz, tickless
   automatic light sleep, BLE modem sleep on main XTAL)
2. `osm_board_i2c_init()` — touch reset + I2C
3. `osm_board_display_init()` — QSPI panel init, backlight PWM, `esp_lvgl_port`
   with wall-clock LVGL tick
4. `osm_board_touch_init()` — ST7123 pointer indev
5. RGB LED init
6. Under `lvgl_port_lock`: input group, `app_init()` (`hal_time_init`, mounts
   LittleFS, mounts microSD only on an unlocked boot, initializes root
   key/encrypted storage, loads device/hosts/lock config/legacy locked inbox,
   unlocks vault if PIN configured/dev hook, loads vault, creates screens
   including `scr_lock`/`scr_update`, starts NimBLE only if unlocked, restores
   persisted active brightness 5–100% default 65%, enables display power with
   20 s dim / 60 s off timeouts, confirms any pending OTA image via
   `hal_ota_boot_complete()`), 20 ms `app_tick_cb` timer for
   `app_transport_poll()` + `debug_ui_poll()` + status LED (100 ms screen off
   with USB/client active, 1 s idle on battery)
7. Main task sleeps, logs heap every 300 s

Low-power notes: shared `app_screen_*` state machine scales dim with active
brightness, pauses LVGL invalidation/refresh and animation timers (re-pausing
on LVGL refresh requests) while the screen is off, slows unlocked BLE
advertising to 1.5-2.0 s, consumes the first off-touch via `wake_overlay`,
wakes on pairing prompts, and resets activity during busy progress overlays/
firmware updates. On screen off the panel enters ST77922 Sleep In (DISPOFF
then SLPIN) and ST7123 enters low-power Smart Wake with INT GPIO47 armed as a
GPIO light-sleep wake source, invoking `app_screen_wake()` on a tap gesture.
Dev low-power bench diagnostics live in `firmware/main/low_power.c` (not
compiled in production/QEMU). Firmware `hal_power_esp.c` drives backlight/panel
power, holds amp shutdown GPIO1 HIGH, and keeps `ESP_PM_NO_LIGHT_SLEEP` while
lit so LEDC PWM stays stable; it releases the lock when off so automatic light
sleep runs until the touch INT wake, slow BLE advertising event, or 1 s app
tick (USB-connected dev boards additionally hold NO_LIGHT_SLEEP via
`CONFIG_USJ_NO_AUTO_LS_ON_CONNECTION`). Deep sleep is not used because touch
INT GPIO47 is non-RTC, would reset-on-wake and break clock/touch UX; locking
stops BLE and unmounts microSD; the SDMMC host is deinitialized and the card
rail has no controllable switch.

### Clock & Diagnostics

- No battery-backed RTC. `hal_time_esp.c` uses internal RTC (`time()`/
  `settimeofday()`), restores NVS-saved epoch and UTC offset after reset.
  Until set, status bar shows `--:--`, Date & Time shows "Clock not set".
- `hal_time_util.c` pure civil-date/epoch conversion using stored offset (no
  TZ env dependency), including `tm_yday` for same-day formatting.
- `hal_diag_esp.c`: `esp_reset_reason()` mapped to strings (Power-on, Software,
  Panic, Interrupt/Task WDT, Watchdog, Brownout, ...), `esp_timer_get_time()`
  uptime, `heap_caps_get_*` internal (free/min/total) + PSRAM, LittleFS usage
  via `hal_storage_get_usage()`, running app image length via
  `esp_image_get_metadata()`, task list via `uxTaskGetSystemState()`
  (`CONFIG_FREERTOS_USE_TRACE_FACILITY=y`) with stack high-water mark bytes.
- Device Diagnostics screen and `OSM:DIAG:<json>` share
  `hal_diag_get()` + `version.c` (generated `osm_build_id.h`: git short hash
  + `-dirty`, refreshed each build by `tools/ci/write_build_id.cmake`; build
  date).

### Touch calibration finding

ST7123 is a factory-calibrated capacitive TDDI (not resistive); its driver
reads controller-reported logical coordinates with configured x_max/y_max
(320x480) and exposes no calibration registers/procedure. No user calibration
mode is needed; hardware bring-up should verify orientation and edge coverage
via normal touch interaction.

## 8. Test Strategy

`./dev test` runs the isolated suites (`quick` = tooling, Node, bridge,
built-in, FIDO2; `standard` = all host suites plus browser UI/auth-site tests;
`all` adds ASan/UBSan and ESP32-S3 QEMU). Commands, timings and hardware gates
are documented in `AGENTS.md` and `docs/DEVELOPMENT.md`.

1. **Built-in C tests** (`./secure_communicator --test`): 100 checks covering
   widgets/navigation/CRUD/crypto/transport; saves 33 screenshots at 320x480.
   `./dev test builtin` validates exit code, results, BMP sizes and LittleFS.
2. **Protocol E2E** (`tests/e2e_test.py`, 20 consolidated tests) over TCP:
   framing/reassembly and malformed-frame handling, input validation,
   protocol v2 diagnostics/reconnect, manual pairing approval/deny,
   KEX/outbox/persistence/ACK ordering, encrypted messaging and replay dedupe,
   active-host routing, contact/message CRUD/delete, locked transport/SD
   stop+restore and legacy locked inbox, encrypted SD mirror and fail-closed
   config guards.
3. **Storage/UI/touch suites**: `storage_data_test.py` (20 tests) covers
   multi-chunk OSM2, tamper/truncate/reorder rejection, SD adoption without
   rewriting the card, corrupt device/host/locked-inbox fail-closed behavior,
   JSON escaping and storage-boundary fault-injection rollback paths;
   `ui_touch_test.py` (38) drives real LVGL pointer events and on-screen
   keyboard across Setup/PIN, lock/cooldown, Device & Hosts, Outbox,
   brightness/screen power, pairings/unpair, erase/recovery, storage-failure
   rollbacks, etc.; `ui_home_test.py` (2), password-manager (6), TOTP (7),
   protocol v2 (3) and USB CDC client/mux (6) complete the 62-test touch
   suite. `tools/` tests total 25 (including `ble_session_test.py`), Node
   tests 47, and bridge tests 7.
4. **Firmware update & fuzz/soak** (`tests/fw_update_test.py`,
   `tests/fuzz_soak_test.py`): 14 signed-update protocol/policy/UI tests
   (binary stream window/ACK progress, client isolation, irregular frames,
   gap/duplicate-offset rejection, lock/mid-transfer abort, timeout/disconnect,
   low-battery refusal, whole-KB progress, negative signature/image/board
   cases) and 5 deterministic parser/protocol/random-header/stream-frame/TOTP
   URI fuzz, reconnect soak and lock-cooldown persistence tests; CI soak runs
   120 iterations every 6 hours.
5. **Companion tests**: Node (`protocol.test.mjs` 28, `firmware.test.mjs` 7,
   `totp.test.mjs` 8 = 43), `bridge_api_test.py` (7), `ui_test.py` (17
   Playwright flows through `run_local.py` and mock Web Serial CDC) and
   `totp_ui_test.py` (7 authenticator/QR flows); `auth_site_test.py` (3)
   exercises the local password/TOTP/WebAuthn site with a virtual authenticator.
6. **Firmware build validation**: cross-compiled ESP-IDF v5.5.5 esp32s3;
   partition/size verified for the 16 MB ES3C35P dual-OTA layout; GCC analyzer
   (`tools/ci/static_analysis.py`) over 66 simulator + 25 firmware sources (0
   findings); QEMU 128/128 checks (47+69+12, app 934,176 B / `0xe4120`) and
   gated hardware suites documented in `docs/DEVELOPMENT.md`,
   `docs/HARDENING.md` and `firmware/README.md`.
