# AGENTS.md — AI Context for Offline Secure Messenger

## Repository Overview

Two-component secure messaging system:

- **OSM** — C11 firmware + desktop simulator. Shared app/UI/crypto/data/
  transport code in `osm/src/`; desktop simulator builds it with LVGL 9.4 +
  SDL2 (`osm/`); ESP32-S3 firmware builds the same code under ESP-IDF v5.5
  (`firmware/`).
- **OSM Companion** — static web app in `companion-app/` (vanilla JS/CSS, no
  build step). Uses Web Bluetooth on GitHub Pages/real hardware and a local
  Python bridge (`companion-app/run_local.py`) to the simulator TCP transport.
  Published from this repo by `.github/workflows/pages.yml` (stages only the
  five static app files).

Plaintext never leaves the OSM. The web app handles only ciphertext envelopes
plus pairing metadata, clock sync and diagnostics. Its only persistent state
is `localStorage["osm.companion.v1"]` (host identity + per-device records,
tokens, queues, diagnostics snapshot).

## Target Hardware (ES3C35P / Hosyond ESP32-S3 3.5")

Amazon ASIN `B0H28X8SQ4`, sold as "Hosyond ESP32-S3 Touchscreen Module, 3.5"
320x480 IPS LCD ... Capacitive Touch" (the listing title's 240x320 is wrong).
Board reference: <https://github.com/jlmeredith/ES3C35P>.

| Item | Detail |
|---|---|
| MCU | ESP32-S3R8, 240 MHz, 16 MB QSPI flash, 8 MB octal PSRAM |
| Panel | ST77922 QSPI, **320x480 native portrait**, RGB565, 40 MHz, inverted colours, 4-px draw align |
| Panel pins | CS 10, CLK 12, D0-D3 11/13/14/9; reset tied to CHIP_PU; backlight GPIO41 active HIGH (LEDC 25 kHz) |
| Touch | Sitronix ST7123 TDDI, I2C `0x55`, SDA 38 / SCL 39 (shared bus), reset GPIO48, INT 47 (unused/polled); factory-calibrated capacitive touch, no user calibration mode |
| LED | WS2812 RGB GPIO40 GRB |
| USB | Native USB-Serial/JTAG, USB-C |
| Identity | Unique `OSM-<12 hex>` from eFuse base MAC (`hal_id_esp.c`); desktop persists random UID in `data_device.json` |
| Clock | ESP32-S3 internal RTC via `settimeofday()` + NVS `osmclock`; no battery-backed RTC |
| Other | ES8311 audio I2C 0x18, speaker amp GPIO1 (active LOW), microSD SDIO, battery ADC8 — unused by OSM firmware |

**Orientation is portrait 320x480** on every target (native panel orientation,
no rotation). UI is **touch-only**: all text entry goes through the custom
full-width on-screen keyboard (208 px on `lv_layer_top()`); the simulator maps
the mouse to the touch digitizer.

## Architecture

```mermaid
sequenceDiagram
    participant W as Web Companion (Chrome/Edge or local bridge)
    participant OSM as OSM (BLE peripheral / TCP server)
    W->>OSM: Subscribe TX (0xFE02), MTU >= 203, read INFO (0xFE05)
    W->>OSM: OSM:PAIR:<host_id>:<name_b64url>
    OSM->>OSM: Prompt on touch UI: Pair new host?
    OSM-->>W: OSM:PAIR_OK:<device_id>:<name_b64>:<token>:<host_id>:<fw>:<build>
    W->>OSM: OSM:HELLO:<host_id>:<token>:<name_b64> (reconnect/rename)
    OSM-->>W: OSM:HELLO_OK:<device_id>:<name_b64>:<fw>:<build>
    W->>OSM: OSM:TIME:<epoch>:<tz_min>; OSM:DIAG_REQ
    OSM-->>W: OSM:DIAG:<json>; recipient-tagged OSM:MSG:/OSM:KEY:
    W->>OSM: OSM:MSG:<cipher> / OSM:KEY:<pubkey> / OSM:UNPAIR:<host>:<token>
```

### GATT Service Definition

| UUID | Name | Properties | Direction | Description |
|---|---|---|---|---|
| `0000fe00-…` | Service | — | — | Custom OSM service |
| `0000fe02-…` | TX | Notify | OSM → host | Outbound envelopes + ACKs |
| `0000fe03-…` | RX | Write / Write Without Response | host → OSM | Inbound envelopes + ACKs |
| `0000fe04-…` | STATUS | Read | OSM → host | Connected client count (1 byte) |
| `0000fe05-…` | INFO | Read | host ← OSM | Device name string |

Full 128-bit UUIDs use the Bluetooth SIG base:
`0000XXXX-0000-1000-8000-00805f9b34fb`.

### Fragmentation Protocol

Fragments fit a 200-byte MTU (wire format little-endian):

```
[flags:1][seq:2][total_len:2 (START only)][payload:N]
```

Flags: `START=0x01`, `END=0x02`, `ACK=0x04`. ACK msg_id = first 8 bytes of
SHA-512 of the reassembled payload. Max reassembled message 4096 bytes.
The web app and bridge implement the same framing/ACK logic (`protocol.js`,
`transports.js`).

### Envelopes & Host Auth

| Envelope | Direction | Notes |
|---|---|---|
| `OSM:PAIR:<host_id>:<name_b64url>` | host → OSM | New pairing request (device UI prompt); test-only `OSM_AUTO_PAIR=1` auto-approves |
| `OSM:PAIR_OK:<device_id>:<name_b64>:<token>:<host_id>:<fw>:<build>` | OSM → host | Token is 32 random hex chars |
| `OSM:PAIR_DENIED:<reason>` / `OSM:PAIR_FULL` | OSM → host | Rejection / 8-host limit |
| `OSM:HELLO:<host_id>:<token>:<name_b64url>` | host → OSM | Reconnect + host rename |
| `OSM:HELLO_OK:<device_id>:<name_b64>:<fw>:<build>` | OSM → host | Authenticated |
| `OSM:UNPAIR:<host_id>:<token>` / `OSM:UNPAIRED:<host_id>:<reason>` | host ↔ OSM | Host unpair / removal notification or bad-token rejection (reasons `ok`, `removed`, `unknown`) |
| `OSM:DEV_NAME:<name_b64url>` | OSM → all hosts | Device rename broadcast |
| `OSM:TIME:<epoch>:<tz_minutes>` | host → OSM | Clock sync (requires auth) |
| `OSM:DIAG_REQ` / `OSM:DIAG:<json>` | host ↔ OSM | Diagnostics request / snapshot (requires auth) |
| `OSM:MSG:<recipient_b64url>:<cipher_b64>` | OSM → host | Message with recipient contact name |
| `OSM:KEY:<recipient_b64url>:<pubkey_b64>` | OSM → host | KEX key with recipient contact name |
| `OSM:MSG:<cipher_b64>` / `OSM:KEY:<pubkey_b64>` | host → OSM | Host inbound; parser also accepts metadata form by taking text after first colon |

Auth rules in `on_ca_message` (`osm/src/app.c`): `PAIR`, `HELLO`, `UNPAIR`
allowed before auth; all other envelopes require `session_is_authed()`
(`CLIENT_SESS_AUTHED` + matching host record). Pair requests queue
(`CLIENT_SESS_PAIR_QUEUED` → `PROMPT`), prompt via top-layer modal in
`scr_hosts.c`, and only approve/deny through the UI or test commands. Max 8
paired hosts; one connection per host (new HELLO kicks old session). Desktop
simulator tests set `OSM_AUTO_PAIR=1` (or `CMD:AUTO_PAIR:1`).

### Device Identity, Names, Host Routing

- `data/device.c` owns `data_device.json` (`id`, `name`, `active_host`) and
  `data_hosts.json` (id, name, token, paired timestamp). Device names max 31
  printable chars (no quotes/backslash); host names max 63.
- `scr_hosts.c` is the **Device & Hosts** screen (`SCR_HOSTS`): edit device
  name, display full device ID + firmware version/build, Diagnostics entry
  (with chevron), paired host rows (tap selects active; trash opens compact
  confirm), and the top-layer **Pair new host?** approval modal
  (`pair_host_name`, `pair_host_id` shortened to `8 chars...4`, approve/deny).
- Active host (`g_app.active_host_id`) determines routing of new outbound
  `OSM:*` envelopes: `app_outbox_enqueue` stores `host_id`; `app_outbox_flush`
  sends only through the authenticated client for that host (assigns empty
  legacy entries to active host). Outbox ACKs are accepted only from the
  matching host. `app_transport_poll()`/test state expose active host and
  connected flags. If active host goes offline, messages queue for it (no
  silent switch); user can select another host in Device & Hosts.
- `app_set_device_name()` persists, updates transport INFO string, broadcasts
  `OSM:DEV_NAME` to authed clients, refreshes UI. Host rename propagates via
  `OSM:HELLO` (web app sends it on save; device updates stored host name).
- Unpairing: `app_unpair_host()` removes record (+ reindexes sessions), sends
  `OSM:UNPAIRED:<id>:removed` to that host, reassigns its unacked outbox
  entries to empty target, and picks a remaining active host; `handle_unpair_request`
  validates token, sends `:ok`, then calls same removal. Desktop `CMD:UNPAIR_HOST`.

### Diagnostics & Version

- `version.c/h` exposes `osm_get_version()` (`0.2.0`), `osm_get_build_id()`
  (git short hash + `-dirty` from CMake compile definition `OSM_BUILD_ID`),
  `osm_get_build_date()` (`__DATE__ " " __TIME__`).
- `hal_diag.h` + `hal_diag_posix.c` / `firmware/main/hal_diag_esp.c`:
  reset reason (`esp_reset_reason()`), uptime, internal heap free/min/total,
  PSRAM free/total, LittleFS storage used/total, app partition used
  (`esp_image_get_metadata`) / total, and task min-free stack snapshots via
  `uxTaskGetSystemState` (requires `CONFIG_FREERTOS_USE_TRACE_FACILITY=y`;
  stack high-water marks are bytes on ESP-IDF). Desktop reports simulator
  host, process heap via `mallinfo2`, LittleFS usage and a placeholder task.
- `app_build_diag_json()` builds the `OSM:DIAG:<json>` object:
  `fw,build,built,reset,uptime,heap_free,heap_min,heap_total,psram_free,
  psram_total,storage_used,storage_total,app_used,app_total,tasks[{name,
  stack_free,stack_total,prio}]`. `OSM:DIAG_REQ` responses go directly to the
  requesting client (not outbox).
- `scr_diag.c` (`SCR_DIAG`) shows the same snapshot on device (auto-refresh
  every 1 s via `scr_diag_tick()` in `app_transport_poll`, compact cards).
- Web app shows v/build/reset/heap/PSRAM/flash/tasks in **Device** tab and
  stores the last snapshot; Diagnostics refresh button re-requests.

### Device Clock

- `hal_time.h` exposes monotonic ms plus wall clock:
  `hal_time_init/tick/now/set_epoch`, `hal_time_tz_offset_minutes/set`,
  `hal_time_localtime` / `hal_time_mktime_local` (shared `hal_time_util.c`,
  independent of host `TZ`), `hal_time_is_set()`.
- Firmware uses internal RTC via `settimeofday()`; no battery-backed RTC.
  `hal_time_esp.c` persists epoch + UTC offset in NVS `osmclock` (on set and
  every 15 min) and restores at boot. Desktop uses host time + settable offset.
- Status bar shows `HH:MM` (or `--:--` if unset); tap opens **Date & Time**
  (`scr_time.c`, `SCR_TIME`) with numeric-keyboard `HH:MM`/`YYYY-MM-DD` fields,
  validation 2000-2099, Save updates clock/status, Back returns to origin.
- Web app sends `OSM:TIME` automatically after auth, using host epoch and
  `-getTimezoneOffset()` minutes. `handle_time_msg` validates epoch/offset and
  refreshes UI.
- Message/contact timestamps use `hal_time_now()`. Conversation bubbles show
  `bubble_time:<id>` (`HH:MM` today, `D Mon HH:MM` same year, `D Mon YYYY`
  older); Inbox rows show `inbox_meta:<name>`. Inbox sorts descending by
  timestamp, array index tie-break.

### Transport Source Structure

```
osm/src/transport/
├── transport.h             # API, constants, UUIDs, flags, transport_t
├── transport_common.c      # fragmentation, reassembly, ACK, broadcast, device_name
├── transport_tcp.c         # desktop TCP backend (TRANSPORT_TCP)
├── transport_ble_bluez.c   # desktop BlueZ GATT server (D-Bus, TRANSPORT_BLE)
└── transport_ble_nimble.c  # ESP32-S3 NimBLE GATT server (firmware only)
```

Only one backend is compiled per target; `transport_common.c` is always used.
App-level targeted sending uses `transport_send_message(&g_app.transport,
client_idx, ...)`; `transport_broadcast_message()` is no longer used for app
outbox routing. NimBLE specifics:
- NimBLE callbacks enqueue events into a 48-entry FreeRTOS queue;
  `transport_poll()` drains on LVGL task.
- Up to 4 concurrent BLE connections (`CONFIG_BT_NIMBLE_MAX_CONNECTIONS=4`);
  paired hosts up to 8 persisted.
- Client is accepted after TX subscribe and ATT MTU >= 203 (central OS stack
  negotiates MTU; `CONFIG_BT_NIMBLE_ROLE_CENTRAL=n` so no gattc MTU call).
- Advertising includes 128-bit service UUID + up to 8-char name; full name in
  scan response; INFO read returns current device name.

## Building & Running

### OSM — Desktop simulator (TCP default)

Needs SDL2 (`libsdl2-dev`, or local prefix `PKG_CONFIG_PATH=$HOME/opt/sdl2/lib/pkgconfig`,
runtime `LD_LIBRARY_PATH=$HOME/opt/sdl2/lib`).

```bash
cd osm && mkdir -p build && cd build
cmake .. && make -j$(nproc)
./secure_communicator                       # 320x480, port 19200
./secure_communicator --zoom 2              # 640x960
./secure_communicator --name Bob --port 19201
./secure_communicator --test                # 69 built-in checks + 33 screenshots
```

### Web Companion

No build step. Production URL from GitHub Pages:
`https://faisal-shah.github.io/offline-secure-messenger/`.
Workflow `.github/workflows/pages.yml` stages only `index.html`, `styles.css`,
`app.js`, `protocol.js`, `transports.js` into `_site` and deploys with
`actions/upload-pages-artifact` + `actions/deploy-pages` (Pages source must be
GitHub Actions). `run_local.py` serves static files + sim bridge on
`127.0.0.1:8787`:

```bash
./companion-app/run_local.py                # browse http://127.0.0.1:8787/
./tests/launch_test_session.sh              # Alice/Bob sims + bridge
./tests/launch_test_session.sh stop
```

### OSM — ESP32-S3 firmware

Requires ESP-IDF v5.5.5 (`~/opt/esp-idf-v5.5.5`) and managed components pinned
in `firmware/components/osm_board/idf_component.yml` (LVGL 9.4.0,
esp_lvgl_port 2.9.0, esp_lcd_st77922 2.0.2, esp_lcd_touch_st7123 1.0.2,
led_strip 3.0.3). `firmware/main/CMakeLists.txt` compiles shared `osm/src`
with `OSM_MCU_BUILD`. Delete `firmware/sdkconfig` when changing
`sdkconfig.defaults` (e.g. FreeRTOS trace facility).

```bash
. ~/opt/esp-idf-v5.5.5/export.sh
cd firmware
idf.py set-target esp32s3
idf.py build
idf.py -p /dev/ttyACM0 flash monitor
```

**After the first flash over other firmware, physically unplug/replug USB-C.**
LCD reset is tied to CHIP_PU; USB reset does not reset the panel.

## Running Tests

### Built-in simulator tests + smoke

```bash
cd osm/build && rm -f osm_data.img
SDL_VIDEODRIVER=dummy ./secure_communicator --test   # exit 0, 69 passed
SDL_VIDEODRIVER=dummy python3 ../tests/smoke_test.py
```

`--test` writes 33 screenshots to `osm/build/screenshots/`; smoke validates
exit code, results, 320x480 BMP sizes and `osm_data.img`.

### Protocol E2E tests (TCP)

```bash
SDL_VIDEODRIVER=dummy uv run --with pytest --with pynacl --no-project \
    pytest tests/e2e_test.py -v          # 54 tests (~4.5 min)
```

Covers KEX, encryption, fragmentation, offline queue/ACK/reconnect, adversarial
frames, kill/restart persistence, active-host routing across two paired hosts,
pairing metadata/approval/denial, diagnostics query, auth gating, clock sync,
host unpair, recipient metadata and `CMD:UI_*` flows. `TcpClient` performs
pairing automatically on connect (`OSM_AUTO_PAIR=1` env inherited by spawned
simulators); reconnect tests reuse the same `TcpClient` (token via HELLO) so
host identity persists.

### Touch UI E2E tests (320x480)

```bash
SDL_VIDEODRIVER=dummy uv run --with pytest --with pynacl --with pillow --no-project \
    pytest tests/ui_touch_test.py -v     # 15 suites (~25 s)
```

Drives real LVGL pointer path (`CMD:TAP`/`SWIPE`/`TOUCH_*` at widget rects,
on-screen keyboard via `CMD:KEYPOS`+`CMD:TAP`, callout/slide correction,
mode cycle). `start_ready(auto_pair=True)` sets `OSM_AUTO_PAIR=1`; pairing tests
use `auto_pair=False` to exercise the approval modal. Covers setup/persistence,
contacts CRUD/icons/compact modals, KEX, Assign Key, messaging, Inbox,
delete/paging, offline outbox+ACK, status bar host indicator, clock manual set
+ timestamps + sync, device ID/rename/diagnostics persistence, manual pairing
approval/deny, multi-host active routing/recipient metadata, wrong-token
rejection, device-side and host-side unpair, HELLO reconnect + host rename +
device-name broadcast. Saves PNGs to `tests/screenshots/`.

### Web app tests

```bash
node --test companion-app/tests/protocol.test.mjs   # 6 protocol unit tests
SDL_VIDEODRIVER=dummy uv run --with playwright --with pynacl --with pillow \
    --no-project python companion-app/tests/ui_test.py
```

Browser UI test runs the static app against two real simulators through
`run_local.py`: bridge detection, pairing approval, host/device rename sync,
recipient-tagged queue, clipboard copy, localStorage reload + token reconnect,
paste/send validation + ACK, diagnostics, multiple devices/queues, second host
routing, device unpair + Pair again, host unpair, unsupported-browser banner.
Saves `tests/screenshots/web_*.png`. Requires `/usr/bin/google-chrome` or
Playwright Chromium; `uv` provides Playwright/PyNaCl/Pillow.

### BLE integration tests

Requires BLE adapter + OSM BlueZ/firmware; skips gracefully otherwise.

```bash
uv run pytest tests/ble_integration_test.py -v -s
```

### Clearing persistent data

```bash
rm osm_data.img                    # simulator working dir
rm /tmp/osm_*/osm_data.img         # tests
```

## Stdin Command Protocol (Desktop Simulator Only, `!OSM_MCU_BUILD`)

Newline-delimited stdin commands; stdout responses prefixed `CMD:`.

### Data / Device Commands

| Command | Description |
|---------|-------------|
| `CMD:STATE` | Dump state line `contacts=,pending=,outbox=,screen=`, plus `CMD:ACTIVE_HOST:<id>`, `CMD:HOST:<idx>:<id>:<name_b64url>:<connected>:<active>`, contacts, unread, pending keys, messages, `CMD:MSGTS:<id>:<epoch>`; ends `CMD:STATE:END` |
| `CMD:KEYGEN` / `CMD:IDENTITY` / `CMD:PRIVKEY` / `CMD:SET_IDENTITY:<pub>:<priv>` | Identity |
| `CMD:ADD:<name>` / `CMD:ADD_CONTACT:<name>:<status>:<pubkey>` / `CMD:ASSIGN:<name>` / `CMD:CREATE:<name>` / `CMD:COMPLETE:<name>` | Contact/KEX setup |
| `CMD:SEND:<name>:<text>` / `CMD:RECV_COUNT:<name>` / `CMD:DELETE:<name>` / `CMD:DELETE_MSG:<text>` / `CMD:RENAME:<old>:<new>` | Messaging/contact ops |
| `CMD:DEVICE` | `CMD:DEVICE:<id>:<name_b64url>:<active_host_b64url>:<host_count>` |
| `CMD:SET_NAME:<name>` | Rename device (persists, broadcasts) |
| `CMD:SET_ACTIVE_HOST:<host_id>` | Select active send host |
| `CMD:UNPAIR_HOST:<host_id>` | Device-side unpair (notifies connected host) |
| `CMD:DIAG` | `CMD:DIAG:<json>` snapshot |
| `CMD:AUTO_PAIR:0|1` / `CMD:PAIR_APPROVE` / `CMD:PAIR_DENY` | Pairing test controls |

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

Screens: `SETUP,CONTACTS,KEY_EXCHANGE,INBOX,CONVERSATION,ASSIGN_KEY,TIME,HOSTS,DIAG`.
Stable widget names include `status_title`, `status_clock_btn`, `status_clock`,
`status_host_btn`, `status_host`, `settings_btn`, `add_contact_btn`,
`device_name_btn`, `device_name_value`, `device_id_value`,
`device_version_value`, `diag_btn`, `hosts_list`, `hosts_empty`,
`host_row:<host_id>`, `host_select:<host_id>`, `host_name:<host_id>`,
`host_status:<host_id>`, `host_remove:<host_id>`,
`host_remove_prompt`, `host_remove_cancel_btn`, `host_remove_confirm_btn`,
`device_name_input`, `device_name_cancel_btn`, `device_name_save_btn`,
`pair_host_name`, `pair_host_id`, `pair_approve_btn`, `pair_deny_btn`,
`diag_fw`, `diag_built`, `diag_reset`, `diag_uptime`, `diag_heap`,
`diag_psram`, `diag_flash`, `diag_tasks_title`, `diag_task:<i>`,
`time_display`, `time_input`, `date_input`, `time_save_btn`, `time_message`,
`contact_row:<name>`, `contact_name:<name>`, `contact_status:<name>`,
`contact_unread:<name>`, `inline_delete_confirm_btn`, `inline_delete_cancel_btn`,
`assign:<name>`, `pending_keys_badge`, `reply_input`, `send_btn`,
`back_btn`, `tab_contacts`, `tab_inbox`, `inbox_tab_badge`,
`inbox_row:<name>`, `inbox_meta:<name>`, `bubble:<id>`, `bubble_time:<id>`,
`delete_thread_btn`, `load_earlier_btn`, `modal_cancel_btn`, `modal_ok_btn`,
`rename_cancel_btn`, `msg_cancel_btn`, `msg_delete_btn`, `thread_cancel_btn`,
`thread_delete_btn`, `generate_keypair_btn`, `setup_continue_btn`, `kb_popup`,
`kb_popup_label`. Use `ui_set_name()` / `ui_set_name_fmt()` for new widgets.

## UI Conventions

- Metrics (`osm/src/screens/ui_common.h`): status bar 32, header 48, tab bar
  56, row 68, keyboard 208 (top y=272).
- Status bar: `[0]` title (eye icon + device name, x6 w84), `[1]` tappable clock
  (x92 w50, opens Date & Time), `[2]` pending-keys badge (hidden unless >0),
  `[3]` tappable active-host pill (right -4 w116, shows name/state; storage
  warnings override text; opens Device & Hosts). Device title and host label
  refresh in `ui_status_bar_refresh()`.
- LVGL 9 DOTS ellipsis requires **both fixed width and height**; wrap style
  silently expands height otherwise. All ellipsized labels now set explicit
  height (22 px for 16 px font, 16-18 px for 12/14 px, etc.). Keep this rule
  for new labels.
- Confirmation actions are **icon-only**: Cancel `LV_SYMBOL_CLOSE`, Confirm
  `LV_SYMBOL_OK` (green) or `LV_SYMBOL_TRASH` (red). Use
  `ui_icon_button_create()` (64x44 modal buttons, 44x44 inline/header buttons).
  Delete message modal card is 292x118; delete-thread 292x136; unpair host
  292x124; rename/add-contact 300x166 — size modals tightly around content, no
  large empty vertical gaps.
- Device & Hosts: header "Device & Hosts" + Back; device card with editable
  name button, full ID, `v<fw>  (build <id>)`; Diagnostics button 300x44 with
  chevron; host rows 300x58 with active border/status text and red trash
  button; pairing prompt is a top-layer modal (`ui_modal_create(lv_layer_top())`)
  so it works over any screen, hides keyboard.
- Diagnostics screen: scrollable body with firmware card (version/build/built/
  reset/uptime), memory/flash card (heap, PSRAM, flash), tasks card with fixed
  row labels `diag_task:0..15` toggled visible; `scr_diag_tick()` refreshes once
  per second while active.
- On-screen keyboard: custom `lv_buttonmatrix` on `lv_layer_top()` built by
  `ui_keyboard_init()`. Three full-width rows + bottom function row
  `Shift | 123/#+=/ABC | Space | Backspace | Enter`; mode cycles
  letters→numbers→symbols→letters; numeric/symbol pages drop Shift and widen
  Space (~140 px). Keys commit on release (`CLICK_TRIG`), show an 84x84
  magnified callout (`kb_popup`) above the finger, slide-to-correct and
  slide-off cancel. No arrows/hide key/checkmark key; Enter sends in
  Conversation or dismisses keyboard in one-line forms. Numeric fields call
  `ui_textarea_set_numeric()` so keyboard opens on the num page.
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
  `hal_time_*` (clock), `hal_diag_*`, `hal_storage_get_usage`.
- Python tests: `python3`, `uv run --with ... --no-project`, PEP 723 metadata.
  Desktop tests set `SDL_VIDEODRIVER=dummy`.
- Persistent storage (LittleFS): `data_identity.json`, `data_contacts.json`,
  `data_messages.json`, `data_outbox.json` (now includes `"host"`),
  `data_pending_keys.json`, `data_device.json`, `data_hosts.json`. Clock NVS
  namespace `osmclock` on firmware only.
- Desktop-only code guarded by `#ifndef OSM_MCU_BUILD`. Test-only env
  `OSM_AUTO_PAIR=1` is read in `app_init()` (desktop only) to auto-approve pair
  requests; real UI/firmware always prompts.
- On firmware `g_app` (~890 KB) is in PSRAM via `EXT_RAM_BSS_ATTR`; shared
  sources use `-Wno-format` because xtensa newlib has 32-bit long/64-bit
  `time_t`. CMD stdin code excluded on MCU.
- OSM default TCP port 19200 (scan range 19200–19209). Device ID stored
  separately from name; firmware derives ID from eFuse base MAC and persists
  user name active host in LittleFS.
- Web app code style: vanilla ES modules, no bundler; all asset URLs relative
  (`./...`) so GitHub Pages project subpath works; never inject user data via
  innerHTML (use textContent); localStorage versioned `osm.companion.v1`.
  `run_local.py` binds 127.0.0.1 only, serves static root safely, and bridges
  fragments over TCP with same 200-byte fragment framing. GitHub Actions Pages
  stages only the five static files (tests/run_local not published).
- No user touch calibration: ST7123 capacitive TDDI is factory calibrated and
  driver reports logical coordinates from controller max-X/Y; only verify
  orientation/edges on hardware.

## HAL

| Module | Header | Desktop Impl | Firmware Impl |
|---|---|---|---|
| Storage | `hal_storage.h` | `hal_storage_filebd.c` (1 MB file; usage via `lfs_fs_size`) | `firmware/main/hal_storage_flash.c` (2 MB flash partition; usage via `lfs_fs_size`) |
| RNG | `hal_rng.h` | `hal_rng_posix.c` (`/dev/urandom`) | `firmware/main/hal_rng_esp.c` (`esp_fill_random`) |
| Log | `hal_log.h` | `hal_log_posix.c` (stderr) | `firmware/main/hal_log_esp.c` (`ESP_LOGI`) |
| Time | `hal_time.h` | `hal_time_posix.c` + `hal_time_util.c` | `firmware/main/hal_time_esp.c` (`esp_timer` ticks, internal RTC + NVS `osmclock`) + `hal_time_util.c` |
| Device UID | `hal_id.h` | `hal_id_posix.c` (random, persisted in `data_device.json`) | `firmware/main/hal_id_esp.c` (eFuse base MAC via `esp_read_mac`) |
| Diagnostics | `hal_diag.h` | `hal_diag_posix.c` (`mallinfo2`, LittleFS usage, simulator host) | `firmware/main/hal_diag_esp.c` (reset reason, heap/PSRAM, app image via `esp_image_get_metadata`, tasks via `uxTaskGetSystemState`) |
| Version | `version.h` | `version.c` with CMake `OSM_BUILD_ID` (git short hash + dirty) | same shared `version.c` + firmware CMake definitions |

`hal_storage_util.h` provides inline `hal_storage_read_file()` /
`hal_storage_write_file()` returning LFS errors (`NOSPC` sets `storage_full`).

## Firmware Notes (Critical)

- Display init table is ES3C35P vendor sequence; RGB order, invert on, 4-px
  rounder, 40 MHz QSPI.
- Touch reset GPIO48 happens in `osm_board_i2c_init()` before I2C bus setup;
  ST7123 init polled (INT unused). No calibration API/need.
- `esp_lvgl_port` owns LVGL task (16 KB stack, core 1); `app_init()` and
  callbacks run under its lock; 20 ms timer calls `app_transport_poll()` +
  status LED.
- `firmware/main/CMakeLists.txt` REQUIRES `osm_board lvgl bt nvs_flash
  esp_partition esp_timer esp_system heap esp_app_format bootloader_support`,
  PRIV_REQUIRES `esp_hw_support esp_common app_update`; includes shared
  `data/device.c`, `hal_time_util.c`, `version.c`, screens `scr_hosts.c`,
  `scr_diag.c`, firmware `hal_id_esp.c`, `hal_diag_esp.c`.
- `CONFIG_FREERTOS_USE_TRACE_FACILITY=y` needed for task diagnostics;
  `CONFIG_ESP_MAIN_TASK_STACK_SIZE=8192`; NimBLE host stack 6144; LVGL fonts
  10/12/14/16/20/24/40.
- Firmware build sizes (IDF 5.5.5): app binary ~1.17 MB (`0x11ef00`, 72% free
  of 4 MB); DIRAM ~125 KB / 342 KB (37%, ~216 KB free); `g_app` ~892 KB in
  PSRAM. Update this line if changing config.
- Hardware-only checks in `firmware/README.md`: power-cycle after flash,
  touch orientation/edges, real BLE/MTU with Chrome/Android Web Bluetooth,
  diagnostics values/reset reason, pairing persistence across reboot.
- FH4R2 (4 MB flash + 2 MB Quad PSRAM) migration is config/partition-only
  (`partitions_4mb.csv` reference, Quad mode, 4 MB flash, GPIO26-32 reserved,
  larger EPAD); current binary 1.176 MB, static PSRAM 892 KB, worst-case PSRAM
  peak ~1.45 MB. See `firmware/README.md` migration section.
