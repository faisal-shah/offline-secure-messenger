# OSM — Offline Secure Messenger

Shared application, LVGL UI, crypto, data layer and transport stack for the
OSM device. The desktop simulator renders the **320x480 portrait** panel
pixel-for-pixel; the same `src/` code is compiled into the ESP32-S3 firmware
under `../firmware/`.

The Companion side is the static web app in [`../companion-app/`](../companion-app/):
Web Bluetooth for hardware, or `run_local.py` bridging this simulator's TCP
transport to the browser. User-facing instructions are in
[`../docs/USER_GUIDE.md`](../docs/USER_GUIDE.md); architecture diagrams are in
[`../docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md).

## Display and Input

- **Resolution**: 320x480 portrait (native ST77922 panel orientation). Simulator
  window is 320x480 at 1x zoom; `--zoom 2` gives 640x960.
- **Touch-only UI**: mouse clicks act as capacitive touch. Text fields open
  the custom full-width on-screen keyboard and keep the active field visible;
  PIN fields open the dedicated scrambled numeric keypad. Physical desktop
  keyboard is optional convenience, no workflow requires it.
- **Keyboard layout**: three full-width rows (`qwertyuiop` ~30 px keys,
  `asdfghjkl` ~33 px, `zxcvbnm` ~43 px) plus `Shift | 123/#+=/ABC | Space |
  Backspace | Enter`. One mode button cycles letters → numbers → symbols;
  numeric/symbol pages drop Shift so Space grows to ~140 px. Date/time fields
  open on the number page directly. PIN fields instead open a dedicated large
  3x4 numeric keypad (~103x47 px keys, 24 px digits, no letters/mode keys) with
  Backspace bottom-left and Enter bottom-right; all ten digits are randomly
  reshuffled into the ten digit slots with CSPRNG randomness on every open or
  field switch to spread smudges. Keys commit on release with a magnified
  callout above the fingertip, slide-to-correct and slide-off cancel.
- **Shared layout metrics** (`src/screens/ui_common.h`): status bar 32 px,
  header 48 px, tab bar 56 px, list row 68 px, keyboard 208 px (top y=272).
- Fixed-height ellipsis labels (`LV_LABEL_LONG_DOT` needs explicit height in
  LVGL 9); names and previews truncate cleanly with `...`.

## Screens

| Screen | Purpose |
|---|---|
| **Setup** | First-launch keypair generation wizard (gates other screens) |
| **Contacts** | `+` icon adds contact; labeled **Nearby** button opens **Nearby Devices**; gear icon opens Device & Hosts; tap row opens; long-press renames; swipe right shows inline delete confirmation (X cancel / trash delete); numeric unread badge; bottom tab bar |
| **Nearby** | Opened from the Contacts **Nearby** button. Initiator scans for nearby OSM advertisers for 30 s, lists devices with signal strength (rows update in place) and connects to the selected row; shows stage-specific progress/errors and opens Contacts after **Done**. Global top-layer **Nearby Contact Request** prompt (name, ID, labeled **Deny** / **Approve**) appears over any screen on the responder; success shows a six-digit code on both screens, Approve adds an established contact, and Deny/OK dismisses |
| **Key Exchange** | Guided Diffie-Hellman exchange (send → receive → establish); icon Back |
| **Assign Key** | Assign incoming anonymous public keys to a pending contact or create a new one; Later keeps keys pending; icon Back |
| **Inbox** | Conversation list sorted by recency with numeric unread badges, latest message time (`inbox_meta:<name>`) or `N msgs` if clock unset |
| **Conversation** | Chat bubbles with device-clock times (`bubble_time:<id>`), tap bubble to delete message, header trash deletes thread, reply bar + keyboard, paged history (20/page + Load earlier) |
| **Date & Time** | Opened from status-bar clock or Home tile; shows local date/time in 12-hour `H:MM AM/PM`, manual 12-hour `H:MM` entry + **AM/PM** toggle and `YYYY-MM-DD` on the numeric keyboard, validates hour 1-12/minute 0-59, dates 2000-2099 & calendar dates, saves via `hal_time_set_epoch`; Back returns to origin |
| **Device & Hosts** | Opened from Contacts gear icon (Device tab), Home Settings tile (Settings tab) or status-bar active-host pill (Hosts tab). Three tabs: **Device** (unique ID, editable device name, firmware version/build, CAPACITY card with eight used/total counts and near/full guidance, Diagnostics, Outbox row with live queued count, microSD Card row with mount/free summary), **Settings** (Lock now + Auto-lock cycle + Change PIN when a PIN exists, brightness slider, SCREEN TIMEOUT `Dim after` / `Screen off` buttons with persisted presets, and RESET section with destructive "Erase all data" after PIN/vault are ready: confirmed modal erases internal storage/NVS, leaves microSD/eFuse keys, restarts to Setup), **Hosts** (host capacity hint, paired host rows: tap = active host for sending; trash = unpair); top-layer "Pair new host?" approval modal |
| **Diagnostics** | Opened from the Device tab of Device & Hosts. Firmware version, build ID/date, reset reason, uptime, internal heap free/min/total, PSRAM, app/storage flash usage, battery, Capacity card (eight counts + cleanup hints), per-task minimum free stack; refreshes once per second while open |
| **Outbox** | Opened from the Device tab Outbox row or by tapping the status-bar outbox badge. Lists queued encrypted envelopes (Message to contact / Key exchange to contact, envelope size, target host/routing and queued vs sent-awaiting-ACK state) without showing payload text; near-full/full capacity warning in summary card; live-refreshes, drops one envelope after confirmation, shows empty state and persists across lock/unlock |
| **microSD Card** | Opened from the microSD Card row on the Device tab. Shows mounted/unmounted, card usage and internal message count; Mount/Remount syncs history to card, Eject safely leaves history internal, Format card (FAT32) requires explicit destructive confirmation and shows step progress; works without any card; locked devices unmount the card and deinitialize the SDMMC host and unlock remounts it only if previously mounted |
| **Lock** | Boot-locked with PIN, Lock now, or auto-lock: clock/date, `Locked - connections off` (legacy locked-inbox count only if old queued entries exist), numeric PIN keypad, error/cooldown countdown and attempt warning; locking wipes vault RAM/UI, stops BLE and OSM USB CDC, clears sessions/pairing prompts and unmounts microSD; unlock restarts transport/remounts SD and processes any legacy inbox; corrupt lock/vault shows confirmed Erase and recover instead of PIN entry |

### Blocking-operation feedback

- PIN setup and unlock derive the wrapping key with hardware-accelerated
  PBKDF2-HMAC-SHA512 (96,000 iterations, about 2.3 s for the KDF and 3.1 s
  end-to-end for unlock on the ESP32-S3). They show a top-layer dimmed busy
  overlay with a progress bar/percentage driven by chunked PBKDF2 callbacks
  (`crypto_pbkdf2_sha512_ex` + `lock_set_progress_callback`) so the screen
  visibly moves during derivation and taps are swallowed.
- Setup PIN mismatch shows entered digit counts when the fields differ in
  length (e.g. `PINs do not match (6 vs 5 digits)`); validation errors clear
  as soon as either field is edited. The active text field has a bright focus
  outline. Transient lock-screen errors clear as soon as a new PIN is typed;
  an active cooldown countdown (`Too many attempts. Wait Ns`) stays visible
  while typing and clears on expiry.
- All user-initiated flash commits show a compact busy card while encrypted
  storage updates run: sending a message, deleting a message/conversation, adding,
  renaming or deleting a contact, completing a key exchange/assigning a key,
  pairing/unpairing a host, and saving the device name. Opening a conversation
  with no unread messages no longer performs an unnecessary contacts rewrite.

All screens share the **status bar** (32 px): left notification pills for
unread messages, queued outbox envelopes (tap opens Outbox), pending keys (tap opens Assign Key),
pending pairing prompt, and a green microSD glyph (`status_sd_icon`) when a
card is mounted (hidden when absent, unmounted or ejected); right group host
connection glyph (Bluetooth + active host name in green when connected, up to
150 px; slashed glyph only when offline/no host; storage warnings override),
12-hour `H:MM AM/PM` clock (`status_clock_btn`, `--:--` until set), and a
compact vertical battery fill gauge (`status_battery_icon`/`status_battery_fill`)
with percent (`status_battery`, top right, hidden when unavailable). The
device name is not shown in the status bar (only in Device & Hosts).
Contacts/Inbox have the bottom **tab bar**; Conversation is full-screen.
Conversation bubbles and Inbox metadata also show 12-hour AM/PM times.

### Device identity and hosts

- Device ID: `OSM-<12 uppercase hex>` derived on firmware from the ESP32-S3
  eFuse base MAC (`hal_id_esp.c`); desktop generates/persists a random ID in
  `data_device.json`.
- Device name: editable in Device & Hosts, persisted, broadcast to connected
  hosts via `OSM:DEV_NAME:<name_b64url>`, reflected in BLE INFO/status bar.
- Paired hosts (`data_hosts.json`, max 8): id (UUID), name (max 63 printable),
  random 32-hex token, independent 64-hex TOTP key, paired timestamp. Pairing
  uses `OSM:PAIR2` with an ephemeral P-256 public key, shows a "Pair new
  host?" modal on top of any screen, requires Approve/Deny on the device, and
  returns `OSM:PAIR_OK2` with `token:totp_key` encrypted under the
  ECDH-derived AES-256-GCM key. Reconnect uses `OSM:AUTH_REQ`, a 10-second
  device nonce challenge, HMAC-SHA256 `OSM:AUTH_RESPONSE`, and
  `OSM:HELLO_OK2` with an encrypted TOTP key grant. Existing host re-pair
  prompts and rotates the token/TOTP key.
- Active host: new `OSM:KEY`/`OSM:MSG` envelopes are queued with the active
  host ID and delivered only to that host's authenticated connection. Active
  host persists in `data_device.json`; messages wait if it is offline rather
  than silently switching. Selecting another host row makes it active.
- Unpairing:
  - authenticated host → device `OSM:UNPAIR:<id>` sends `OSM:UNPAIRED:id:ok`
    and removes; or device UI trash → confirm → `OSM:UNPAIRED:id:removed`.
  - Removing a host clears its session(s), shifts active host if needed, and
    clears the removed host target on unacked outbox entries; entries with no
    target then route to the current active host when next flushed.
  - Failed auth/challenge responses get `OSM:UNPAIRED:<id>:unknown`.

## Touch interactions

- Tap contact row: established → Conversation; pending → Key Exchange.
- Long-press contact row → rename modal. Swipe right → inline delete
  confirmation in same row (X cancel, trash delete); no per-row action buttons.
- Header `+`, Back, and all Cancel/Delete/OK confirmation actions are icon-only
  (`LV_SYMBOL_CLOSE`, `LV_SYMBOL_TRASH`, `LV_SYMBOL_OK`). Confirmation modals
  are compact: delete message 292x118, delete thread 292x136, unpair host
  292x124, contact rename/add 300x166, pairing prompt 300x172; no dead vertical
  space.
- Modals dim/block the screen; backdrop tap does not dismiss destructive
  confirms. Conversation reflows above the keyboard; pairing prompt is on
  `lv_layer_top()` and hides the keyboard.
- Lists/conversations scroll by drag/swipe; thread renders latest 20 messages.

## Encryption

TweetNaCl (X25519 + XSalsa20-Poly1305):
- Keypair generated on first launch, persisted in LittleFS
- Encrypt with `crypto_box()`, nonce prepended, base64-encoded
- Decrypt with `crypto_box_open()`; auth failure rejects
- Plaintext never crosses transport. Host sees ciphertext envelopes plus
  (unencrypted) recipient metadata, clock sync and diagnostics JSON.

## Persistent Storage (LittleFS)

| File | Contents |
|---|---|
| `data_identity.json` | Public/private keypair |
| `data_contacts.json` | Contact list with pubkeys and status |
| `data_messages.json` | Message history + timestamps |
| `data_outbox.json` | Queued outbound envelopes + ACK ID + target `host` |
| `data_pending_keys.json` | Incoming anonymous keys awaiting assignment |
| `data_device.json` | Unique device ID, name, active host ID, active brightness (5–100, default 65), persisted `screen_dim_ms`/`screen_off_ms` (default 20000/60000) |
| `data_hosts.json` | Paired hosts (host ID, name, token, paired time) |
| `data_lock.json` | PBKDF2 salt/iterations, wrapped `K_vault`, auto-lock, persisted failed attempts |
| `data_locked_inbox.json` | Legacy encrypted `OSM:MSG`/`OSM:KEY` envelopes from older firmware (max 32; no new writes while locked; processed on unlock) |

```bash
rm osm_data.img   # clear simulator data (1 MB image, auto-created)
```

Firmware stores LittleFS on the 2 MB `storage` partition; clock epoch/UTC
offset live in NVS namespace `osmclock` (immediate on set + up to every 15 min,
restored at boot). The desktop simulator persists its host-time offset and
timezone override in `device_clock.json` in the data directory (atomic
temp+rename) so manual changes and host `OSM:TIME` sync survive restarts.
**Settings → RESET → Erase all data** (confirmed, unlocked
with PIN/vault ready and no active update) erases the entire `storage`
partition and NVS (desktop removes `osm_data.img`), wipes RAM/UI
vault/device/host/outbox/legacy locked-inbox state and static keys, restarts to Setup
(desktop simulator exits cleanly), and leaves microSD and one-way eFuse keys
untouched. A failed/interrupted firmware erase fails closed and is completed
by NVS-marker boot recovery. The firmware device ID persists; the desktop
simulator generates a new random ID. Erase/format the microSD card separately.

## Transport Layer

Fragmented protocol shared by TCP, BlueZ, NimBLE and web app/bridge:

- **TCP (desktop default)**: simulator listens on 19200 (scan 19200-19209);
  frame `[4B len BE][2B uuid BE][fragment]`.
- **BlueZ BLE** (`-DTRANSPORT_BLE=ON`): GATT server via D-Bus.
- **NimBLE BLE** (firmware): GATT peripheral, up to 4 connections, accepts TX
  subscription + ATT MTU >= 203; INFO returns device name.
- **Web app**: Web Bluetooth writes/notifies RX/TX; `run_local.py` bridges the
  same fragments to simulator TCP. Both use 200-byte fragments and SHA-512/8
  ACKs.

Wire fragment: `[flags:1][seq:2][total_len:2 (START only)][payload:N]`;
flags `START=0x01`, `END=0x02`, `ACK=0x04`; ACK id = first 8 bytes SHA-512 of
reassembled payload; max message 4096 bytes.

### Message Envelope Protocol

| Prefix | Format | Direction | Purpose |
|---|---|---|---|
| `OSM:PAIR2:` | `OSM:PAIR2:<host_id>:<name_b64url>:<host_pub65_b64url>` | host → OSM | Request pairing (device approval) |
| `OSM:PAIR_OK2:` | encrypted pairing response carrying `token:totp_key` | OSM → host | Approved + encrypted credentials |
| `OSM:PAIR_DENIED:` / `PAIR_FULL` | reason / static | OSM → host | Denied / max 8 hosts |
| `OSM:AUTH_REQ:` / `OSM:AUTH_CHALLENGE:` / `OSM:AUTH_RESPONSE:` | host id/name → device nonce → HMAC-SHA256 | both | Reconnect challenge/response |
| `OSM:HELLO_OK2:` | encrypted TOTP key grant | OSM → host | Authenticated |
| `OSM:HOST_NAME:` | `OSM:HOST_NAME:<name_b64url>` | host → OSM | Authenticated host rename |
| `OSM:UNPAIR:` | `OSM:UNPAIR:<host_id>` | host → OSM | Authenticated host removes pairing |
| `OSM:UNPAIRED:` | `OSM:UNPAIRED:<host_id>:<reason>` | both | Unpaired / bad auth (`ok`,`removed`,`unknown`) |
| `OSM:DEV_NAME:` | `OSM:DEV_NAME:<name_b64url>` | OSM → hosts | Device renamed |
| `OSM:TIME:` | `OSM:TIME:<utc_epoch>:<tz_offset_minutes>` | host → OSM | Set clock (auth required; range 2000-2099, -840..+840 min) |
| `OSM:DIAG_REQ` / `OSM:DIAG:` | `OSM:DIAG:<json>` | host ↔ OSM | Diagnostics snapshot (auth required) |
| `OSM:MSG:` | `OSM:MSG:<recipient_b64url>:<cipher_b64>` | OSM → host | Encrypted message tagged with contact name |
| `OSM:MSG:` | `OSM:MSG:<cipher_b64>` | host → OSM | Message to decrypt (recipient metadata form also accepted) |
| `OSM:KEY:` | `OSM:KEY:<recipient_b64url>:<pubkey_b64>` / `<pubkey_b64>` | both | Key exchange |

Auth: only PAIR2/HELLO/UNPAIR are handled before authentication; all other
envelopes from unauthenticated connections are ignored. `OSM:DIAG:<json>`
fields: `fw, build, built, reset, uptime, heap_free, heap_min, heap_total,
psram_free, psram_total, storage_used, storage_total, app_used, app_total,
locked, screen, screen_dim_ms, screen_off_ms, brightness, screen_level, board,
ota_supported, fw_slot, update_key, sd_mounted, sd_total, sd_free,
battery_valid, battery_pct, battery_mv, tasks[{name, stack_free, stack_total,
prio}]`.

Key exchange flow:
1. Alice adds "Bob" → OSM sends `OSM:KEY:<bob_b64>:<alice_pubkey>` to active host.
2. Web app shows "Key exchange for Bob"; user copies `OSM:KEY:<alice_pubkey>`
   into their channel to Bob's web app, which sends it to Bob's OSM.
3. Bob's OSM queues pending key, opens Assign Key; Create New Contact → PENDING_RECEIVED → Complete Exchange sends Bob's key.
4. Alice assigns pending key to Bob → ESTABLISHED; messages then flow as
   recipient-tagged `OSM:MSG:` envelopes with outbox+ACK.

## Building & Running

Recommended: `./dev run` (builds incrementally and launches in
`/tmp/osm-dev-$UID/run`; add `--zoom`, `--port`, `--name`, `--data-dir`,
`--reset`), `./dev up` for a two-device + web session, and `./dev debug` for
GDB. Direct simulator invocation works too:

```bash
cd osm
mkdir -p build && cd build
cmake ..
make -j$(nproc)

./secure_communicator                              # port 19200, 320x480
./secure_communicator --help                       # all CLI options
./secure_communicator --version
./secure_communicator --data-dir /tmp/osm-device   # state directory
./secure_communicator --zoom 2                     # 640x960
./secure_communicator --port 19201 --name Bob
```

Use mouse as finger; click text fields for on-screen keyboard. For the web
Companion app, use `./dev up` / `./dev run` (or the direct equivalent
`../companion-app/run_local.py`). Full developer
tooling, JTAG and QEMU instructions are in
[`../docs/DEVELOPMENT.md`](../docs/DEVELOPMENT.md).

### Built-in self-test

```bash
./dev test builtin                 # 100 checks + screenshots, isolated
# or directly:
cd osm/build
rm -f osm_data.img
SDL_VIDEODRIVER=dummy ./secure_communicator --test
```

Runs 100 built-in checks, saves 33 screenshots to `osm/build/screenshots/`,
exits 0. Python suites:

- `tests/e2e_test.py` — protocol/adversarial integration tests
- `tests/ui_touch_test.py` — touch-driven UI suites including unified 12-hour
  clock/Date & Time, Change PIN/rollback, persisted screen timeouts, lock
  warnings/cooldown countdown, capacity visibility, brightness, Outbox flows,
  settings tabs, and erase-all-data release flow (screenshots use
  `OSM_SCREENSHOT_DIR` when set)
- `tests/firmware_features_test.py` (gated) — hardware feature/work-queue
  checks including clock/Change PIN/timeouts/capacity and lock clarity
- `tests/fw_update_test.py` — signed firmware update protocol/policy/UI tests
- `tests/fuzz_soak_test.py` — fuzz/soak/lock-cooldown tests (`OSM_SOAK_ITERS`
  extends the soak loop)
- `tests/dev_tool_test.py` — developer CLI/session/firmware helper tests
- `companion-app/tests/*.test.mjs` — Node unit tests
- `companion-app/tests/ui_test.py` — browser UI E2E against simulators (includes
  signed firmware update flow)
- `companion-app/tests/pwa_test.py` — PWA offline shell/cache-boundary test
  (also run via `./dev test webui` as `pwa-webui`)
- `./dev test asan` / `./dev test qemu` — sanitizer and ESP32-S3 QEMU firmware suites

## Project Structure

```
osm/
├── CMakeLists.txt           # desktop build; injects version + generated build-id header
├── lv_conf.h                # 320x480 SDL2 LVGL config
├── lvgl/                    # LVGL 9.4 submodule
├── littlefs/                # LittleFS + filebd/rambd backends
├── src/
│   ├── main.c               # SDL window/input; lv_group_delete before lv_deinit
│   ├── app.h / app.c        # state, init, transport glue, CMD protocol, test driver
│   ├── version.h / version.c
│   ├── crypto.h / crypto.c  # TweetNaCl + base64 + base64url
│   ├── tweetnacl.h/c
│   ├── hal/
│   │   ├── hal_storage.h / hal_storage_filebd.c
│   │   ├── hal_rng_posix.c, hal_log_posix.c
│   │   ├── hal_time.h, hal_time_posix.c, hal_time_util.c
│   │   ├── hal_id.h, hal_id_posix.c
│   │   ├── hal_power.h, hal_power_posix.c
│   │   └── hal_diag.h, hal_diag_posix.c
│   ├── transport/ (transport.h, transport_common.c, transport_tcp.c,
│   │               transport_ble_bluez.c, transport_ble_nimble.c)
│   ├── data/ (contacts, messages, identity, device)
│   ├── peer.c/.h (nearby BLE exchange state machine + simulator hooks)
│   └── screens/ (ui_common, scr_setup, scr_contacts, scr_nearby, scr_key_exchange,
│                 scr_assign_key, scr_inbox, scr_conversation, scr_time,
│                 scr_hosts, scr_diag)
```

## Test / Automation Command Protocol (Desktop)

Simulator reads newline-delimited commands on stdin; responses prefixed `CMD:`.

Data/device commands: `CMD:STATE` (includes `CMD:ACTIVE_HOST`, `CMD:HOST`,
`CMD:UNREAD`, `CMD:MSGTS` lines), `CMD:KEYGEN`, `CMD:IDENTITY`, `CMD:PRIVKEY`,
`CMD:SET_IDENTITY:<pub>:<priv>`, `CMD:ADD:<name>`, `CMD:ADD_CONTACT:<name>:<status>:<pubkey>`,
`CMD:ASSIGN:<name>`, `CMD:CREATE:<name>`, `CMD:COMPLETE:<name>`, `CMD:SEND:<name>:<text>`,
`CMD:RECV_COUNT:<name>`, `CMD:DELETE:<name>`, `CMD:DELETE_MSG:<text>`, `CMD:RENAME:<old>:<new>`,
`CMD:DEVICE`, `CMD:SET_NAME:<name>`, `CMD:SET_ACTIVE_HOST:<host_id>`,
`CMD:UNPAIR_HOST:<host_id>`, `CMD:DIAG`, `CMD:AUTO_PAIR:0|1`,
`CMD:PAIR_APPROVE`, `CMD:PAIR_DENY`, `CMD:TIME`, plus `CMD:UI_*` flows
(`UI_ADD_CONTACT`, `UI_COMPOSE`, `UI_REPLY`, `UI_OPEN_CHAT`,
`UI_ASSIGN_PENDING`, `UI_NEW_FROM_PENDING`, `UI_COMPLETE_KEX`).

Touch/introspection commands:

| Command | Description |
|---|---|
| `CMD:TAP:x:y` | Inject pointer press/release via synthetic LVGL indev |
| `CMD:TOUCH_DOWN:x:y` / `CMD:TOUCH_MOVE:x:y` / `CMD:TOUCH_UP` | Split touch phases (callout, slide-to-correct) |
| `CMD:SWIPE:x1:y1:x2:y2[:steps]` | Drag gesture |
| `CMD:FIND:<text>` / `FIND_SUB` / `FIND_NAME` | Rect lookup |
| `CMD:KEYPOS:<key>` | Keyboard key rect |
| `CMD:TEXT:<name>` | Text of named label/textarea/button |
| `CMD:TIME` | `CMD:TIME:<epoch>:<YYYY-MM-DDTHH:MM:SS>:<tz_minutes>` |
| `CMD:UI_STATE` | `screen=...,keyboard=0/1,ta=<name>,text=...,modals=<n>` |
| `CMD:SCREENSHOT:<name>` | Save `screenshots/<name>.bmp` (320x480) |

## Technical Decisions

- **Portrait touch UI**: phone-like 320x480 layout, 40-56 px touch targets,
  16-20 px primary text.
- **On-screen keyboard shared across screens**: custom `lv_buttonmatrix` on
  `lv_layer_top()`, release-commit + magnified callout + slide correction;
  Conversation shifts reply bar above it. Digit-only PIN fields open a large
  3x4 numeric keypad with Backspace/Enter and no letters or mode keys; the
  ten digits are reshuffled with `hal_random_bytes()` on every keypad open or
  field change to spread smudges. Time/date fields keep the full keyboard's
  number page.
- **Multi-host pairing in app layer**: transport stays generic fragmentation;
  `client_sessions` per connection implements pairing/auth and active-host
  routing with per-host outbox target IDs. Host tokens gate all non-pairing
  envelopes; device approval modal is on top layer.
- **Static web Companion**: no bundler; GitHub Pages stages only static app
  files; local Python bridge reuses identical fragment/ACK protocol for
  simulator development and browser test automation.
- **Paged conversation history**: max 20 bubbles at once + Load earlier.
- **LittleFS + HAL**: storage/time/RNG/log/ID/diagnostics/power abstracted;
  clock persists in NVS `osmclock` on firmware and `device_clock.json` on the
  desktop simulator; all device surfaces use shared 12-hour `H:MM AM/PM`
  formatting.
- **Power/display timeout**: shared screen manager uses persisted
  `screen_dim_ms`/`screen_off_ms` (defaults 20 s / 60 s, editable in Settings
  from dim presets 5/10/20/30 s, 1/2/5 min and off presets 10/20/30 s,
  1/2/5/10 min; raising dim bumps off), consumes the first wake tap, pauses
  LVGL rendering/animation timers, skips redraw/timeout ticks while off and
  wakes on pairing prompts; hardware HAL drives backlight/panel DISPOFF+SLPIN
  + touch Smart Wake with INT GPIO47 light-sleep wake, a NO_LIGHT_SLEEP lock
  while lit, PM/DFS, tickless light sleep, BLE modem sleep, slow screen-off
  BLE advertising (1.5-2 s) and 1 s idle app tick on battery; locking stops
  BLE and unmounts microSD (SDMMC host deinitialized; card rail has no
  controllable switch). Desktop `OSM_SCREEN_DIM_MS`/
  `OSM_SCREEN_OFF_MS` are in-memory test overrides applied after persisted
  load.
- **Locked unreachable transport:** `transport_stop()` stops advertising/
  connections, stops/deinitializes NimBLE, disables OSM USB CDC, and on
  desktop closes the TCP listener; locked input is ignored in
  `on_ca_message`/`on_ca_stream`; unlock restarts transport and remounts a
  previously mounted card. A dev composite CDC debug-only mux remains usable
  while locked; production compiles it out.
- **C11 minimal deps**: SDL2 desktop only + LVGL + TweetNaCl + LittleFS.
- **Dark theme**: bg `#1A1A2E`, panel `#16213E`, card `#0F3460`, primary
  `#00B0FF`, green `#00C853`, red `#FF1744`, amber `#FF9100`.
- **No touch calibration mode**: ST7123 factory-calibrated capacitive TDDI.
