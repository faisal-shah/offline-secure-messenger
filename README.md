# Offline Secure Messenger

A secure offline messaging system with two components:

1. **OSM** (Offline Secure Messenger) — a handheld device (or desktop
   simulator) that handles all encryption, decryption, key management, host
   pairing, clock, battery telemetry and diagnostics. Plaintext never leaves
   the device.
2. **OSM Companion** — a static web app (Web Bluetooth + `localStorage`) that
   bridges ciphertext between OSM devices and the user's regular messaging
   channels. On a desktop it also runs against OSM simulators through a
   localhost Python bridge; the same static files are published to GitHub
   Pages.

The browser/phone/PC is treated as a compromised communications pipe — it only
ever sees ciphertext envelopes and pairing metadata.

## Product demo video

[![Watch the annotated Offline Secure Messenger product demo](docs/media/osm_product_demo_poster.png)](docs/media/osm_product_demo.mp4)

**3:19 narrated walkthrough** ([MP4, 1080p, captions](docs/media/osm_product_demo.mp4))
covering setup and the PIN vault, pairing approval, encrypted messaging via
ciphertext copy/paste, locked inbox, microSD mirror, hardware-root storage,
diagnostics, and the verification suite. The walkthrough mixes live simulator
and web-app captures with annotated architecture slides and voice-over.

## Documentation

- [User Guide](docs/USER_GUIDE.md): setup, pairing, messaging, Device & Hosts tabs, Outbox, microSD, firmware updates, locked/stolen behavior and troubleshooting.
- [Architecture](docs/ARCHITECTURE.md): system, runtime, security key hierarchy, lock states, OTA update/rollback, outbox routing, screen map, web app and CI/CD diagrams.
- [Ownership Guide](docs/OWNERSHIP.md): self-owned builds with your own update keys, Secure Boot/flash-encryption/HMAC root, eFuse limits and data-safe ownership transfer.
- [Development Guide](docs/DEVELOPMENT.md): unified `./dev` CLI, simulator/web bridge, tests, debugging, JTAG and QEMU.
- [Firmware Guide](firmware/README.md): ESP-IDF board layout, signed updates, partitions and hardware validation checklist.
- [Companion App Guide](companion-app/README.md): browser support, pairing, protocol envelopes and local bridge.
- [Production Provisioning](docs/PRODUCTION_PROVISIONING.md): eFuse root, Secure Boot v2, flash encryption, anti-rollback, key rotation and theft threat model.

## Target Hardware

The OSM firmware targets the **LCDwiki ES3C35P**, sold on Amazon as the
*"Hosyond ESP32-S3 Touchscreen Module, 3.5" 320x480 IPS LCD ... Capacitive Touch"*
(ASIN `B0H28X8SQ4`; the listing title's "240x320" is wrong — the panel is
320x480 RGB565).

| Component | Detail |
|---|---|
| MCU | ESP32-S3R8, 240 MHz, 16 MB QSPI flash, 8 MB octal PSRAM |
| Display | ST77922 QSPI TFT, 320x480 native portrait, RGB565, 40 MHz, backlight GPIO41 (active HIGH) |
| Touch | Sitronix ST7123 capacitive TDDI, I2C `0x55`, reset GPIO48 (shared I2C bus SDA 38 / SCL 39); factory calibrated, no user calibration needed |
| Battery | Single-cell lithium battery charger + voltage sense on GPIO8/ADC1_CH7; firmware shows battery percent in the top bar and diagnostics (no charger-status GPIO) |
| Power | Screen dims to the brightness-scaled dim level (15% at default 65% brightness) after 20 s and turns off (backlight + panel DISPOFF) after 60 s; touch wakes, first off-touch consumed. 80/160 MHz DFS, automatic light sleep and BLE modem sleep (main XTAL) when display is off; unused speaker amp held off |
| Status LED | WS2812 RGB on GPIO40 (blue idle, green connected, amber pending keys, purple locked, orange storage error, red storage full; off while screen is off) |
| Other onboard | ES8311 audio + speaker/mic, microSD, battery charger |
| USB | Native USB-Serial/JTAG on USB-C |
| Identity | Unique device ID `OSM-<12 hex>` from the ESP32-S3 eFuse base MAC |
| Clock | No battery-backed RTC; ESP32-S3 internal RTC restored from NVS `osmclock`, synced from the web Companion App or set on-device |

The UI is **portrait 320x480** and **touch-only**: every text field uses the
built-in on-screen keyboard. The desktop simulator reproduces the same
resolution, layouts, and touch input path (mouse acts as the touch digitizer).

## Architecture

```mermaid
graph LR
    subgraph "Person A"
        OSM_A[OSM-A device or simulator]
        WEB_A[Web Companion A<br/>browser localStorage]
        APP_A[Signal / SMS / etc.]
    end
    subgraph "Person B"
        OSM_B[OSM-B device or simulator]
        WEB_B[Web Companion B]
        APP_B[Signal / SMS / etc.]
    end

    WEB_A <-->|"BLE GATT (Web Bluetooth)<br/>or localhost bridge to TCP sim"| OSM_A
    WEB_A <-->|"copy / paste ciphertext"| APP_A
    APP_A -.->|"internet"| APP_B
    APP_B <-->|"copy / paste ciphertext"| WEB_B
    WEB_B <-->|"BLE / localhost bridge"| OSM_B
```

### Multi-device and multi-host pairing

- Each OSM device derives a globally unique ID (`OSM-<eFuse MAC>`) and has a
  user-editable name (Device & Hosts screen). Its ID, name, firmware version
  and build ID are shown on-device and in the web app.
- A device can be paired with up to **8 hosts** (browsers/computers/phones).
  Each host has a persistent UUID + editable name; pairing requires approval on
  the OSM device and issues a random 32-hex token stored on both sides.
- A browser can be paired with **multiple devices**; each device has its own
  queue, pending outbound items, diagnostics snapshot and credentials.
- The OSM routes outbound ciphertext to its **active host** only (selected on
  the Hosts tab of Device & Hosts by tapping a host row); the status bar shows the active
  host name when connected, or a slashed connection glyph when offline/no
  host. Incoming ciphertext from any paired host is accepted.
- Unpairing works from either side: device-side unpair notifies the host
  (`OSM:UNPAIRED`) and the web app marks the device *Unpaired on device* with
  **Pair again** / **Remove**; host-side unpair sends `OSM:UNPAIR` when online
  and removes local state. Stale tokens are rejected on reconnect.

### Diagnostics and clock

- Each device exposes firmware version, git build ID/date, reset reason
  (power-on, watchdog, panic, brownout, ...), uptime, internal heap, PSRAM,
  app/storage flash usage, battery voltage/percent and per-task minimum free
  stack in a **Diagnostics** screen and over the protocol (`OSM:DIAG_REQ` /
  `OSM:DIAG:<json>`), queried automatically by the web app on connect and via
  **Refresh**. The web app Device tab shows microSD mounted/not mounted with
  total/used/free space and a mounted-only SD icon chip appears in its top bar
  alongside the selected device's battery percent.
- **Outbox:** queued encrypted envelopes can be inspected from the status-bar
  outbox pill or the Device tab **Outbox** row. The Outbox screen lists each
  envelope's type/recipient (`Message to <contact>` / `Key exchange to
  <contact>`), envelope size, target host/routing and queued-vs-sent-awaiting-
  ACK state without decrypting or showing payload text; queue changes refresh
  live and a confirmed per-row delete drops one envelope (pending key
  exchanges may be re-queued after unlock while the contact remains pending).
- Status bar: left notification count badges (unread messages, queued outbox
  envelopes — tap to open **Outbox**, pending key assignments — tap to open
  Assign Key, pairing request) and a green microSD glyph (`status_sd_icon`,
  mounted only, hidden when absent/unmounted/ejected);
  right group active host name with Bluetooth glyph (host name up to 150 px;
  slashed glyph only when offline/no host), 12-hour `H:MM AM/PM` clock, and a
  compact vertical battery fill gauge + percent at top right (device name is
  not in the status bar; it appears in Device & Hosts). Tapping the clock opens **Date &
  Time** for manual 24-hour `HH:MM` / `YYYY-MM-DD` entry; tapping the host
  indicator opens Device & Hosts on its Hosts tab. The web app automatically sends
  `OSM:TIME:<epoch>:<tz_offset_minutes>` after pairing/reconnect. On firmware
  the last set epoch and UTC offset persist in NVS namespace `osmclock`
  (restored at boot; no battery-backed RTC). Conversation and Inbox timestamps
  also use 12-hour AM/PM. While the screen is off, display refresh invalidation
  is paused and transport/timeout polling runs at a reduced cadence; the first
  touch wakes and is consumed, a pairing prompt wakes the screen, and busy
  progress operations keep it awake. Active display brightness is adjustable
  from 5–100% (default 65%) with a draggable slider on the Settings tab of
  Device & Hosts, persisted across reboots; dim level scales with the selected
  brightness.

### Security model and at-rest encryption

- TweetNaCl X25519 authenticated encryption on the OSM; ciphertext envelopes
  (`OSM:MSG:`) carry recipient metadata for the web queue and are decrypted
  only on the OSM.
- Pairing approval happens physically on the OSM screen; host sessions must
  authenticate with their issued token before message/key/clock/diagnostic
  envelopes are accepted. Unauthenticated sockets are ignored.
- Web Bluetooth uses OS-managed pairing/encryption at the link layer; the
  application-level pairing token gates host authorization across multiple
  hosts.
- **PIN lock and encrypted storage:** first-time Setup requires a 6–12 digit
  PIN and confirmation. The PIN (PBKDF2-HMAC-SHA512, 12,000 iterations,
  per-vault salt) combined with the device root secret wraps a random 32-byte
  vault key. Identity/private key, contacts, messages, outbox and pending keys
  are stored in an authenticated chunked XSalsa20-Poly1305 vault tier; device
  name, active host, paired-host tokens and lock config live in a separate
  device tier so the device can still accept encrypted messages while locked.
  Locking wipes vault plaintext and keys from RAM, clears UI text, and shows a
  lock screen with clock/date and waiting-ciphertext count. Wrong PINs are
  counted with doubling cooldown (30 s after 5 failures up to 5 min). The
  device boots locked once a PIN exists; auto-lock defaults to 5 minutes and
  can be cycled/disabled or triggered immediately from Device & Hosts →
  Settings.
- **In-device erase:** **Device & Hosts → Settings → RESET → Erase all data**
  (shown when a PIN and ready vault exist) opens a destructive confirmation
  warning that identity, PIN, contacts, messages, hosts, queued envelopes and
  settings on this device are erased and it restarts to Setup; microSD is not
  erased and the action cannot be undone. Confirming refuses while locked,
  vault-not-ready or a firmware update is active (UI error stays in the
  modal). On success it erases the internal LittleFS `storage` partition and
  NVS (desktop deletes `osm_data.img`), wipes RAM vault/device/host/outbox/
  locked-inbox state and zeroizes the vault key, then reboots (desktop
  simulator exits cleanly). Fresh boot shows Setup with a new identity/PIN and
  empty data; the hardware-derived device ID stays the same on firmware (the
  desktop simulator generates a new random ID), and microSD plus one-way eFuse
  keys (HMAC_UP/Secure Boot/flash encryption) are untouched. If a firmware
  erase is interrupted part-way, a pending marker in NVS makes the next boot
  finish erasing storage and NVS.
- **Asynchronous locked receive:** authenticated hosts keep access to
  `OSM:HELLO`, `OSM:TIME`, `OSM:DIAG_REQ` while locked; incoming
  `OSM:MSG`/`OSM:KEY` envelopes are stored in the encrypted device-tier
  locked inbox (up to 32 entries) and processed after unlock. New pairings are
  denied with `OSM:PAIR_DENIED:locked` and no prompt.
- **microSD:** an existing FAT volume is mounted on the ES3C35P SDMMC slot
  (no auto-format at boot; LFN heap enabled for `osm_messages.dat`) and holds
  an encrypted message-history mirror under the vault key; the internal
  LittleFS copy is always maintained. The Device tab of Device & Hosts has a
  **microSD Card** row showing mount state and free space, opening the
  **microSD Card** menu: status/usage, Mount/Remount (syncs history to the
  card), destructive Format card (explicit erases-ALL confirmation, multi-step
  progress, FAT32 format then sync), and Eject safely (history remains
  internal). A missing, foreign or corrupted card falls back
  to internal storage; a newer authenticated SD archive is synced back to
  internal on load. No identity, private key or host token is written to the
  card, and it is not a backup/import vault.
- **Signed BLE firmware updates:** the Companion App uploads a signed `.osmfw`
  package over BLE (or local bridge) to the OSM. The 256-byte header carries
  board, version, build, image size, security version, image SHA-512 and an
  Ed25519 signature; the device asks for physical approval on the touchscreen,
  streams the image directly into the inactive OTA slot while hashing (no
  microSD card required), verifies SHA-512 + Ed25519 + the ESP app descriptor,
  validates it with `esp_ota_end`, selects the slot and reboots.
  `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE` rolls back if the new app does not
  confirm boot (`hal_ota_boot_complete()`, called only after critical init
  and lock config succeed), and production also enables eFuse anti-rollback tied to
  `SECURITY_VERSION`. Failed/aborted transfers abort the inactive slot write
  and leave the running slot selected. Dev builds embed the checked-in
  development update key; production embeds only the production public key
  table (multi-key bridge releases support key rotation; `OSM_FW_SIGNING_KEY`
  secret signs release packages). Details:
  [`firmware/README.md`](firmware/README.md#signed-ble-firmware-updates).
- **Device root key:** production firmware uses a per-device eFuse HMAC_UP key
  (`CONFIG_OSM_REQUIRE_EFUSE_ROOT=y`) and works with Secure Boot v2 + flash
  encryption + anti-rollback. Development boards burn no fuses: the default
  build uses a random root key in NVS namespace `osmdev` (desktop uses
  `device_root.bin`). The production threat model (stolen/locked device
  guarantees, residual risks, key custody) is in
  [`docs/PRODUCTION_PROVISIONING.md`](docs/PRODUCTION_PROVISIONING.md#8-stolenlost-device-and-locked-state-threat-model).

## Repository Structure

```text
offline-secure-messenger/
├── dev                     # unified developer CLI: ./dev --help
├── VERSION / SECURITY_VERSION # firmware version + anti-rollback/update security version
├── tools/
│   ├── osm_dev/            # CLI modules: build, session, tests, doctor, firmware/JTAG/QEMU, fw_pack.py
│   ├── ci/                 # stage_web, stage_firmware, pack_firmware, make_catalog, make_release
│   └── udev/99-osm-esp32s3.rules # USB-Serial/JTAG + USB-JTAG permission rule
├── osm/                    # Shared C app + desktop simulator (LVGL 9.4 + SDL2)
│   ├── src/
│   │   ├── hal/            # Platform HAL: storage, RNG, log, time, battery, power/display, OTA, device UID, diagnostics
│   │   ├── data/           # Persistence: contacts, messages, identity, device/hosts, locked inbox
│   │   ├── security/       # PIN lock/key wrapping + chunked authenticated encrypted storage
│   │   ├── transport/      # common + TCP + BlueZ BLE + NimBLE BLE backends
│   │   └── screens/        # 320x480 touch UI, keyboard, Lock, Setup PIN, Device & Hosts, Date & Time, Diagnostics, Update
│   ├── src/fw_update.c/.h  # shared signed firmware update engine
│   └── tests/smoke_test.py
├── firmware/               # ESP-IDF v5.5 firmware for the ES3C35P / Hosyond board
│   ├── components/osm_board/  # ST77922 QSPI display, ST7123 touch, I2C, WS2812
│   ├── main/               # entry point, flash/SD/OTA/root key/RNG/log/time/ID/diag HALs, NimBLE, low-power bench, QEMU harness
│   ├── partitions*.csv     # dual OTA A/B layouts (16 MB dev/prod, 4 MB dev/prod) + single-slot QEMU layout
│   └── sdkconfig.qemu.defaults # headless ESP32-S3 QEMU test profile (./dev test qemu)
├── companion-app/          # Static web app (no build step)
│   ├── index.html, styles.css, app.js, protocol.js, transports.js, firmware.js
│   ├── run_local.py        # localhost bridge to OSM simulator TCP ports + static server
│   └── tests/              # protocol/firmware.test.mjs (Node), bridge_api_test.py, ui_test.py (Playwright)
├── docs/
│   ├── USER_GUIDE.md       # device + Companion App usage, updates, lock/theft behavior, troubleshooting
│   ├── OWNERSHIP.md        # self-owned keys/firmware, Secure Boot/root provisioning, transfer limits
│   ├── ARCHITECTURE.md     # system/runtime/security/update/outbox/web/CI architecture diagrams
│   ├── DEVELOPMENT.md      # developer CLI, simulation UX, debugging, JTAG and QEMU guide
│   └── PRODUCTION_PROVISIONING.md  # eFuse + Secure Boot/flash-encryption/update/threat-model guide
├── .github/workflows/      # ci.yml (tests, signed builds, Pages catalog, releases) + soak.yml (scheduled fuzz/soak)
├── tests/                  # C protocol E2E, touch UI, browser/device helpers, BLE + tooling tests
│   ├── e2e_test.py         # 59 protocol / adversarial / lock / SD integration tests
│   ├── ui_touch_test.py    # 24 touch-driven UI suites (every screen/feature + brightness + screen power + erase release flow)
│   ├── fw_update_test.py   # 7 signed firmware update protocol/policy/UI tests
│   ├── fuzz_soak_test.py   # parser/protocol/header fuzz, reconnect soak, lock cooldown persistence
│   ├── dev_tool_test.py    # CLI / session / firmware helper tests
│   ├── osm_touch_helpers.py
│   ├── ble_integration_test.py
│   └── screenshots/        # Rendered device + web UI validation screenshots (PNG)
├── AGENTS.md
├── LICENSE
└── README.md
```

## Companion Web App

- **GitHub Pages (real hardware):**
  <https://faisal-shah.github.io/offline-secure-messenger/> — Chrome/Edge on
  desktop or Android over HTTPS. Web Bluetooth connects directly to the OSM
  GATT service (`0000fe00-…`).
- **Local simulator mode:** `./companion-app/run_local.py` serves the same
  static files on `http://127.0.0.1:8787/` and bridges a browser session to
  running simulators on TCP 19200–19209. The app auto-detects the bridge and
  lists simulators in the sidebar; pairing still requires approval on the
  simulator's touch UI.
- **Browser support:** Safari/iOS and Firefox lack Web Bluetooth; the app
  shows a compatibility banner. The local simulator bridge works in any
  Chromium browser without a Bluetooth adapter.
- **Signed firmware update:** the Device tab chooses a local `.osmfw` file or
  downloads the matching dev/prod package from the same-origin signed catalog
  (`firmware/manifest.json`, SHA-256 verified), shows blockers (locked, board
  mismatch), streams chunks over BLE after touchscreen approval and displays
  progress/verification/install status and denial/error details.
  The OSM device performs the authoritative Ed25519 signature and image checks.
- **Storage:** `localStorage` stores only the host identity, paired device
  records/tokens, received ciphertext queues (with recipient names), pending
  outbound envelopes and the last diagnostics snapshot.

See [`companion-app/README.md`](companion-app/README.md) for protocol tables
and detailed usage.

## Quick Start — Simulator + Web App

```bash
git clone --recurse-submodules https://github.com/faisal-shah/offline-secure-messenger.git
cd offline-secure-messenger

./dev doctor        # verify compiler, SDL2, Node/uv, ESP-IDF/OpenOCD/GDB/QEMU
./dev up            # build + start Alice & Bob simulators + web companion
```

`./dev up` launches two simulators and the web bridge
(`http://127.0.0.1:8787/`), opens the browser, and shows live logs; Ctrl+C
stops everything cleanly. Use `./dev up -d` for a background session with
`./dev status`, `./dev logs -f` and `./dev down`. State and logs live under
`/tmp/osm-dev-$UID/`; add `--reset` for a fresh Setup run. See
[`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) for the full walkthrough, build
variants, debugging, sanitizers, hardware/JTAG setup and ESP32-S3 QEMU tests.

For a single simulator:

```bash
./dev run --name Alice --port 19200
./dev build debug && ./dev debug --break send_reply_cb
```

Or use the underlying tools directly:

```bash
cd osm && mkdir -p build && cd build
cmake .. && make -j$(nproc)
./secure_communicator              # interactive (port 19200, --zoom 2 for 2x)
./secure_communicator --help       # CLI options incl. --data-dir
./secure_communicator --test       # 99 built-in tests + 33 screenshots
./companion-app/run_local.py       # web companion + simulator bridge
```

On first run the simulator starts in Setup: tap **Generate Keypair**, then
**Continue**, and set/confirm a 6–12 digit PIN (the simulator/desktop device
root key is emulated in `device_root.bin`; nothing is written to eFuses).
Later boots start on the lock screen until the PIN is entered. In the web app,
click **Pair** next to a simulator, then approve **Pair new host?** on the
simulator's touchscreen. The web app receives recipient-tagged ciphertext in
**Queue** and sends pasted ciphertext from **Send**; **Device** shows
diagnostics and unpairing. Locked devices reject new pairings and keep
accepting encrypted messages from already-paired hosts for processing after
unlock.

### Local interfaces

| Target | Display / Input | Transport | Build / Run |
|---|---|---|---|
| **OSM simulator (default)** | SDL2 320x480, mouse = touch + on-screen keyboard | TCP 19200 | `./dev run` (or `./dev up`) |
| **OSM simulator (BLE)** | SDL2 320x480 | BlueZ GATT via D-Bus | `./dev run --ble` (or `./dev build ble`) |
| **OSM firmware (ES3C35P)** | ST77922 QSPI 320x480 + ST7123 touch | NimBLE BLE GATT | `./dev firmware flash --monitor` (JTAG: `./dev firmware gdb`) |
| **ESP32-S3 QEMU firmware tests** | headless LVGL + UART | in-memory harness | `./dev firmware qemu-test` |
| **Web Companion** | Chrome/Edge (desktop & Android) | Web Bluetooth or local bridge | GitHub Pages or `./dev up` |

## Firmware (ES3C35P / Hosyond)

Requires ESP-IDF v5.5.x (tested v5.5.5) and its `esp32s3` toolchain; `./dev`
auto-detects `~/opt/esp-idf-v5.5.5` and `~/opt/esp-idf-tools` (or `IDF_PATH` /
`IDF_TOOLS_PATH`). Managed components (LVGL 9.4.0, `esp_lvgl_port` 2.9.0,
`esp_lcd_st77922` 2.0.2, `esp_lcd_touch_st7123` 1.0.2, `led_strip` 3.0.3) are
pinned in `firmware/components/osm_board/idf_component.yml`.

```bash
./dev setup udev             # one-time Linux permissions for USB-C serial + JTAG
./dev firmware doctor        # ESP-IDF / OpenOCD / GDB / QEMU / board readiness
./dev firmware build
./dev firmware flash --monitor
./dev firmware gdb           # built-in USB-C JTAG: OpenOCD + GDB at app_main
./dev firmware qemu-test     # firmware boot/storage/lock/protocol tests in ESP32-S3 QEMU
```

The board's USB-C port exposes the ESP32-S3 native USB-Serial/JTAG controller
(`303a:1001`), so the same cable handles flashing, serial monitor and JTAG
debugging without an external probe. Development builds permit JTAG and burn
no fuses. See [`firmware/README.md`](firmware/README.md) for pinout, partitions,
encrypted storage/SD, diagnostics, touch notes, hardware bring-up checks
(including the mandatory power-cycle after the first flash because the LCD
reset line is tied to CHIP_PU) and the QEMU profile details. Factory/customer
provisioning (eFuse HMAC_UP root, Secure Boot v2, flash encryption, debug
lockdown) is in [`docs/PRODUCTION_PROVISIONING.md`](docs/PRODUCTION_PROVISIONING.md).

### GitHub Pages

`.github/workflows/ci.yml` stages the six static app files from
`companion-app/` (`index.html`, `styles.css`, `app.js`, `protocol.js`,
`transports.js`, `firmware.js`) plus the signed firmware catalog
(`firmware/*.osmfw` + `manifest.json`) with `tools/ci/stage_web.py` /
`tools/ci/make_catalog.py`, and deploys them with
`actions/upload-pages-artifact` + `actions/deploy-pages`. The **Check latest**
button in the Device tab reads `firmware/manifest.json`, verifies the download
SHA-256 in the browser and offers the matching dev/prod package. Relative
asset URLs keep the app working at the project-site subpath. In repository
settings, Pages Source must be **GitHub Actions**. The repository contains
firmware, simulator, tests and web app; only the staged web files and signed
update catalog are served.

### CI / CD

`.github/workflows/ci.yml` runs on pushes to `master`/`main` and `v*` tags,
pull requests and `workflow_dispatch`:

- **web** stages `_site` with `tools/ci/stage_web.py`, runs the Node protocol
  and firmware package tests (`node --test
  companion-app/tests/protocol.test.mjs companion-app/tests/firmware.test.mjs`)
  and bridge API tests (`uv run --with pytest --no-project pytest
  companion-app/tests/bridge_api_test.py -q`), and uploads the `web-app`
  artifact.
- **simulator** installs the SDL2 build dependencies and runs `./dev test
  quick firmware_update fuzz` (tooling, node, bridge, built-in simulator,
  signed update protocol/policy/UI and fuzz/soak suites); test logs and
  screenshots stay in `/tmp/osm-dev-$UID/test-runs/`.
- **firmware** clones ESP-IDF v5.5.5 into `~/esp/esp-idf`, installs the
  `esp32s3` tools into `~/.espressif`, and caches the IDF source, toolchain,
  `firmware/managed_components` and ccache. It builds the dev profile with
  `python3 dev firmware build`, stages `osm_firmware-dev.bin`, bootloader,
  partition table, `ota_data_initial`, flash arguments and ELF, then packs the
  signed dev update package `osm_firmware-dev.osmfw`.
  If the repository secret `OSM_PRODUCTION_SIGNING_KEY` is configured (PEM
  contents of the Secure Boot v2 signing key), it also runs
  `python3 dev firmware build --prod --signing-key ...` and stages the `-prod`
  counterparts; when `OSM_FW_SIGNING_KEY` (Ed25519 update signing seed hex) is
  present it packs `osm_firmware-prod.osmfw` after validating the app
  descriptor/version/`SECURITY_VERSION` against `SECURITY_VERSION`. Missing
  secrets skip only the production steps; production builds never burn eFuses.
  Artifacts: `firmware-dev` and, when built, `firmware-prod`.
- **pages** runs on pushes to `master`/`main` after web/simulator/firmware
  pass: downloads the web app and firmware artifacts, builds
  `site/firmware/manifest.json` + `.osmfw` packages with
  `tools/ci/make_catalog.py`, and deploys Pages.
- **release** runs only for `v*` tags after tests and firmware builds pass. It
  downloads the firmware artifacts, assembles release assets (including signed
  `.osmfw` packages), `SHA256SUMS` and release notes with
  `tools/ci/make_release.py`, and creates or updates the GitHub Release
  (`contents: write` is scoped to this job).

`.github/workflows/soak.yml` runs a longer fuzz/reconnect soak (`OSM_SOAK_ITERS`
default 120, rotating PRNG seed) every 6 hours and on `workflow_dispatch`,
uploading logs as artifacts. No hardware, QEMU, BLE adapter or long end-to-end
suites are required in GitHub CI. Verify downloads with `sha256sum -c
SHA256SUMS` and flash with `esptool.py --chip esp32s3 -p /dev/ttyACM0
write_flash @flash_args-dev.txt` (or `@flash_args-prod.txt` on provisioned
production hardware only); update existing devices through the Companion App
using the signed `.osmfw` package.

## Tests

```bash
./dev test                 # standard: tooling + node + bridge + builtin + touch + firmware_update + fuzz + e2e + webui
./dev test quick           # fast pass: tooling + node + bridge + builtin
./dev test ui              # built-in + touch UI + browser UI
./dev test firmware_update # signed update protocol/policy/UI tests
./dev test fuzz            # deterministic fuzz/soak + lock cooldown persistence
./dev test asan            # ASan/UBSan build: built-in + touch + critical E2E + update + fuzz
./dev test qemu            # ESP-IDF firmware tests on ESP32-S3 QEMU
./dev test all             # standard + asan + qemu + ble
./dev test --list          # list suites/groups
```

Test logs and screenshots are written under
`/tmp/osm-dev-$UID/test-runs/latest/` so a normal run does not dirty tracked
files. The underlying commands remain available for focused debugging:

```bash
# 1. Built-in simulator tests (99 checks, 33 screenshots)
cd osm/build && rm -f osm_data.img && SDL_VIDEODRIVER=dummy ./secure_communicator --test
SDL_VIDEODRIVER=dummy python3 ../tests/smoke_test.py

# 2. Protocol / adversarial / lock / SD E2E tests (59 tests, TCP)
cd ../..
SDL_VIDEODRIVER=dummy uv run --with pytest --with pynacl --no-project \
    pytest tests/e2e_test.py -v

# 3. Touch-driven device UI E2E tests (24 suites, 320x480)
SDL_VIDEODRIVER=dummy uv run --with pytest --with pynacl --with pillow --no-project \
    pytest tests/ui_touch_test.py -v
# Raw pytest run writes tests/screenshots/*.png; ./dev test isolates them.

# 4. Signed firmware update protocol / security / UI tests (6 tests)
SDL_VIDEODRIVER=dummy uv run --with pytest --with pynacl --no-project \
    pytest tests/fw_update_test.py -v

# 5. Deterministic fuzz/soak + lock cooldown persistence (4 tests)
SDL_VIDEODRIVER=dummy uv run --with pytest --with pynacl --no-project \
    pytest tests/fuzz_soak_test.py -v

# 6. Companion web protocol + firmware package unit tests (Node, no deps; 19 tests)
node --test companion-app/tests/protocol.test.mjs companion-app/tests/firmware.test.mjs

# 7. Companion bridge HTTP API boundary tests
uv run --with pytest --no-project pytest companion-app/tests/bridge_api_test.py -q

# 8. Companion web browser UI test against real simulators via run_local.py
SDL_VIDEODRIVER=dummy uv run --with playwright --with pynacl --with pillow \
    --no-project python companion-app/tests/ui_test.py

# 9. BLE integration tests (real BLE adapter + OSM BLE build or firmware)
uv run pytest tests/ble_integration_test.py -v
```

The device touch tests drive the real LVGL pointer path (`CMD:TAP`,
`CMD:SWIPE`), locate widgets by rendered rectangle, type through the on-screen
keyboard, and cover Setup + PIN setup, lock screen/wrong PIN/unlock, Contacts
UX, icon-only confirmations and compact modals, KEX, Assign Key,
messaging/crypto, Inbox, delete flows, paging, offline outbox, clock set/sync
and 12-hour timestamps, status bar host/compact-battery/battery/badges/SD
layout, SD menu format/mount/eject/no-card fallback, device naming, diagnostics,
pairing approval/denial, locked pairing denial, Device & Hosts
Device/Settings/Hosts tabs, Outbox inspection/drop/cancel/live-refresh/persist
flow, erase-all-data cancel/confirm and fresh Setup (microSD untouched,
desktop new random ID, fresh setup succeeds), multi-host routing and bidirectional unpair, brightness slider
persistence/dim scaling, and screen dim/off/wake-overlay/pairing-wake behavior. Protocol tests additionally cover
at-rest encryption, locked ciphertext queueing, boot locked, cooldown,
microSD mirror/fallback, signed BLE firmware updates (prompt, direct-to-slot
chunk ACK/progress, verification, install, denial/retry, bad signature/tamper/
version mismatch, no-SD operation, write/finish/commit failure injection
with old-slot preservation, irregular chunk splits, total transfer deadline,
policy/board/security/timeout/disconnect) and
parser/protocol/random-header fuzz + reconnect soak. Touch tests also verify
deleting a contact purges its queued outbox
envelopes and updates the status badge. The browser UI test drives the static web app against
two real simulators through `run_local.py`, including pre-pair pending key
delivery, clipboard copy, localStorage persistence, token reconnect,
diagnostics + battery/microSD top-bar chips and Device tab SD stats, signed
firmware upload/approve/install with slot image verification, multiple
devices/hosts, routing, unpair/re-pair and the unsupported-browser banner.

## Persistent Storage

### OSM device (LittleFS encrypted tiers + microSD)

All files are authenticated chunked XSalsa20-Poly1305 `OSM2` blobs (header:
magic/version/random salt; no plaintext metadata or plaintext length; atomic
temp+rename writes). `K_device` comes from the device root key; `K_vault` is
random and wrapped by PIN (PBKDF2-HMAC-SHA512) + device root.

| File | Tier | Contents |
|---|---|---|
| `data_identity.json` | Vault | Public/private keypair |
| `data_contacts.json` | Vault | Contact list with pubkeys and status |
| `data_messages.json` | Vault | Message history + timestamps (internal mirror) |
| `data_outbox.json` | Vault | Queued outbound ciphertext with target host ID and ACK ID |
| `data_pending_keys.json` | Vault | Incoming anonymous keys awaiting assignment |
| `data_device.json` | Device | Unique device ID, user-set name, active host ID, active brightness (5–100, default 65) |
| `data_hosts.json` | Device | Paired hosts (host ID, name, token, paired timestamp) |
| `data_lock.json` | Device | PBKDF2 salt/iterations, wrapped `K_vault`, auto-lock, persisted failed-attempt counter (cooldown re-armed on boot) |
| `data_locked_inbox.json` | Device | Encrypted `OSM:MSG`/`OSM:KEY` envelopes received while locked (max 32) |

On the microSD card `/sdcard/osm_messages.dat` is the same encrypted format
for the message-history mirror (encrypted with `K_vault`); there is no
identity or host data on the card, and firmware updates stream directly to
the inactive OTA slot without using the card (startup removes a legacy
`osm_fw.part` left by older firmware). Each history save carries an authenticated
revision: boot chooses the newest authenticated copy (internal on ties), and
when the SD copy is newer it is immediately synced back to internal storage
(single source of truth) so ejecting/removing the card never loses the latest
history. Mounting/remounting or formatting a card copies the current history
to it. Load keeps only one decrypted history buffer in RAM at a time. The
device root key on firmware is the
eFuse HMAC_UP key in production or a development NVS key (`osmdev/root`);
desktop emulates it with `device_root.bin` in the working directory and SD with
`./sdcard/` (`OSM_SD_DISABLE=1` to disable). Firmware stores LittleFS in the 2 MB `storage` partition (`0x420000`,
`0x300000` on the 4 MB layout) and clock state (epoch + UTC offset) in NVS
namespace `osmclock` (immediate on set and at most every 15 minutes).
Firmware version comes from repo `VERSION` (`0.2.0`) and update/anti-rollback
security version from `SECURITY_VERSION` (`1`). The
simulator uses `osm_data.img` (1 MB virtual flash) and an in-process clock
offset. Delete `osm_data.img` (and `device_root.bin`/`sdcard`) to reset
simulator state; on-device **Device & Hosts → Settings → RESET → Erase all
data** also removes `osm_data.img` and exits the simulator cleanly after
confirming (firmware erases the entire `storage` partition and NVS, then
restarts to Setup; microSD and one-way eFuse keys remain untouched). A
corrupt existing `osm_data.img` or wrong-sized
`device_root.bin` fails closed instead of being auto-formatted or rotated;
firmware likewise refuses to format a non-erased corrupt LittleFS partition
and rejects a corrupt provisioned HMAC_UP/NVS root.

### Companion web app (`localStorage`)

Key `osm.companion.v1`: host identity (`id`, `name`) and per-device records
(`id`, `name`, `token`, `paired`, transport binding, firmware/build, queues,
diagnostics snapshot). No plaintext is stored.

## Prerequisites

| Dependency | Version | Notes |
|---|---|---|
| GCC or Clang | C11 | OSM simulator build |
| CMake | ≥ 3.16 | OSM simulator build |
| SDL2 | ≥ 2.0 | `libsdl2-dev` on Debian/Ubuntu (a local `~/opt/sdl2` prefix is auto-detected too) |
| ESP-IDF | v5.5.x | Firmware build (includes Xtensa toolchain, OpenOCD, GDB; install `qemu-xtensa` for QEMU tests) |
| Python | ≥ 3.10 | Test suites, `run_local.py`, bridge |
| uv | recent | Isolated pytest/Playwright/PyNaCl environments |
| Node.js | ≥ 18 | `node --test` for protocol unit tests; Playwright via `uv` |
| libdbus-1 | any | `libdbus-1-dev` — only for simulator BLE build |
| Chrome or Edge | recent | Web Bluetooth (real device / GitHub Pages) |

```bash
sudo apt-get install build-essential cmake libsdl2-dev pkg-config git python3
sudo apt-get install libdbus-1-dev          # optional simulator BLE build
./dev setup udev                            # Linux: USB-C serial + JTAG permissions (one sudo)
```

`./dev doctor` checks all of the above, including OpenOCD/GDB/QEMU and the
USB-JTAG udev rule, and prints exact fixes for anything missing.

## License

This work is licensed under the
[Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-nc-sa/4.0/).
See [LICENSE](LICENSE) for the full text.
