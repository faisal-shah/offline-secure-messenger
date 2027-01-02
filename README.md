# Offline Secure Messenger

Offline Secure Messenger (OSM) is an encrypted messaging system built around
an ESP32-S3 touchscreen device and a static browser Companion App. The OSM
device is the only place plaintext is created, encrypted, decrypted or stored.
It holds the identity keypair, contacts, message history, outbox and PIN-locked
vault. The Companion App moves ciphertext envelopes between the device and
whatever channel you use (Signal, SMS, email, paper, and so on), and syncs the
clock and diagnostics.

The browser, phone or computer is treated as a fully compromised
communications pipe — including clipboard monitoring, malware and screen
mirroring/screenshots: it sees ciphertext envelopes, pairing metadata, clock
requests, diagnostics and anything pasted into it, never message plaintext. The OSM device does not require an
internet connection; it connects to the Companion App over Bluetooth Low
Energy (BLE), over the USB-OTG composite CDC-ACM interface (Web Serial), or,
for the desktop simulator, a localhost bridge. The same USB composite also
exposes HID keyboard and FIDO2/U2F HID functions.

## Product demo video

[![Watch the annotated Offline Secure Messenger product demo](docs/media/osm_product_demo_poster.png)](docs/media/osm_product_demo.mp4)

**3:19 narrated walkthrough** ([MP4, 1080p, captions](docs/media/osm_product_demo.mp4))
covering setup and the PIN vault, pairing approval, encrypted messaging via
ciphertext copy/paste, microSD mirror, device-root key storage, diagnostics
and the verification suite. The walkthrough mixes live simulator
and web-app captures with annotated architecture slides and voice-over.

## Brief

**[Offline Secure Messenger: brief (PDF, 3 pages)](docs/OSM-Brief.pdf)**
introduces the concept and the P63 hardware design to security
practitioners. The
**[appendix (PDF, 6 pages)](docs/OSM-Brief-Appendix.pdf)** compares the
planned prototype with the development board as if that board were a finished
product with all its security features on. It lists attacks on the planned
design (in use from a distance, locked, powered off, and through the supply
chain) and gives a verdict for all but the supply chain: blocked, harder or
still possible. It also states what the hardware has to get right, and links
earlier projects. Both share the drawings in
[`docs/brief-board.js`](docs/brief-board.js) and the colors in
[`docs/brief.css`](docs/brief.css): red is what an attacker may control and blue
is message cleartext and keys. The appendix's verdicts use green, amber and red.
The P63 pictures come from the 3D assembly viewer. Rebuild everything with:

```bash
uv run tools/ci/brief_hardware.py
python3 tools/ci/build_product_guide.py --html docs/brief.html --out docs/OSM-Brief.pdf
python3 tools/ci/build_product_guide.py --html docs/brief-appendix.html --out docs/OSM-Brief-Appendix.pdf
```

## Product guide

**[Offline Secure Messenger — Product Guide (PDF, 17 pages)](docs/OSM-Product-Guide.pdf)**
is a visual feature guide for the device and its offline Companion App, opening
with a conceptual architecture diagram, the hostile-host threat model (fully
compromised internet-connected host, including screen mirroring and screenshots)
and the target production hardware security architecture: a constrained,
auditable MCU, an isolated secure element for keys and PIN attempts, a separate
Bluetooth radio chip treated as untrusted and linked over a narrow UART, and
the chain of trust.
It then walks through adding a contact and exchanging encrypted messages from
both Alice's and Bob's sides with realistic phone-screen captures, including
copy-pasting Companion envelopes through Signal, Gmail and SMS. It also covers
the launcher and applet navigation, Nearby BLE contact exchange, the on-device
vault apps, lock/recovery behavior, the Companion PWA shell, signed updates and
hardware. Rebuild it from
[`docs/product-guide.html`](docs/product-guide.html) with
`python3 tools/ci/build_product_guide.py`.

## Key capabilities

- **Offline end-to-end encryption:** TweetNaCl X25519 authenticated encryption
  on the OSM; ciphertext envelopes (`OSM:MSG:` and `OSM:KEY:`) can travel over
  any channel.
- **PIN-locked encrypted storage:** identity, contacts, messages, outbox and
  pending keys live in an authenticated encrypted vault unlocked by a 6-12
  digit PIN. Locking wipes vault plaintext and keys from RAM. **Change PIN**
  (Device & Hosts → Settings) verifies the current PIN under the normal failure
  and cooldown rules (an internal KDF failure reports an error without
  consuming an attempt, while a wrong current PIN counts as a failed unlock),
  rewraps the existing vault key with a fresh salt/nonce at
  `max(96,000, stored iterations)`, and rolls back atomically on save failure
  while preserving vault data, hosts and the microSD mirror.
- **Multi-host and multi-device pairing:** each OSM supports up to 8 paired
  hosts with device-approved pairing, per-host routing and protocol v2
  security; the Companion App can manage multiple OSM devices. BLE HOGP
  keyboard and FIDO services require bonded/encrypted connections (LE Secure
  Connections, Just Works or passkey as supported by the host); OSM GATT and
  USB pairing protect secrets with protocol v2 at the application layer.
  Protocol v2 encrypts the pairing token/TOTP key to the browser's ephemeral
  P-256 key, authenticates reconnects with an HMAC challenge and grants an
  independent TOTP key on every auth.
- **Nearby device-to-device contact exchange:** two unlocked OSM devices can
  add each other as established contacts directly over BLE with no Companion
  App or USB. From **Contacts → Nearby**, an initiator scans nearby OSM
  advertisers, selects a device name and sends its identity public key; the
  responder sees a top-layer **Nearby Contact Request** prompt with the peer
  name and device ID, and **Approve** adds the contact on both devices while
  **Deny** leaves both unchanged. Both result screens show a
  six-digit safety code derived from the two public keys to compare in
  person. The 104-byte fixed wire frame uses a dedicated 0xFE10/0xFE11 GATT
  service with per-connection response slots and nonce-correlated polling;
  non-OK responses carry status+nonce only without the responder's device ID
  or key, established duplicate public keys return an identity-bearing
  `EXISTS` reply (initiator shows `Matched existing contact`), pending-key
  duplicates still prompt, name collisions receive ` (2)`/` (3)` suffixes,
  and full capacity, storage write failures, malformed/self payloads,
  timeouts, requester disconnects, locking, firmware updates and overlapping
  pairing/modals/keyboard/prompts are handled without partial contacts or
  silent replacement of a visible result. The exchange is trust-on-first-use
  local proximity (approve only someone physically present and compare the
  code); it uses the existing 4-connection NimBLE limit and leaves an
  existing Companion connection active.
- **Password Manager HID output:** long-press sends non-empty fields as
  US-layout keyboard reports over BLE HOGP and/or the USB HID keyboard
  interface when connected.
- **FIDO2/U2F security key:** CTAP2/U2F credentials live in the encrypted
  vault with an independent FIDO PIN/UV, credential management, multi-account
  picker and an on-device Security Key list; CTAPHID/KEEPALIVE/prompts are
  exposed over BLE FIDO GATT (`0xFFFD`) and USB FIDO HID (usage page `0xF1D0`).
  Credential storage accepts only the current `OSMFIDO 2` format with its
  mandatory `data_fido_counters.dat`; old `OSMFIDO 1` prototype stores are
  rejected without migration and require erasing/re-provisioning internal data.
- **Companion App queue and send:** recipient-tagged received ciphertext,
  copy/paste send, offline queueing, diagnostics, clock sync and battery and
  microSD status. Device→browser envelopes are acknowledged only after the
  browser accepts and durably saves them in local storage; a failed save or
  disconnected/stale link withholds the ACK so the device keeps the envelope
  queued for reconnect/retry.
- **Offline/PWA Companion shell:** a web app manifest, icons and a service
  worker cache only the versioned static shell assets so the app launches from
  cache after the first successful load; firmware catalog/packages, bridge API
  calls and browser storage stay out of the service-worker cache. The manifest
  declares three icon entries (192 `any`, 512 `any`, 512 `maskable`), and shell
  requests are network-first with a 3-second timeout so a stalled connection
  falls back to the cached shell.
- **Capacity visibility:** Device and Diagnostics list counts for contacts,
  messages, outbox, legacy locked inbox, pending keys, paired hosts, Password
  Manager and Authenticator against fixed limits, with near-full/full
  warnings and cleanup guidance on those screens and in add/edit flows.
- **Configurable screen timeouts, UTC offset and lock clarity:** Device &
  Hosts → Settings persists dim and screen-off timeouts (defaults 20 s / 60 s)
  alongside brightness and auto-lock, and exposes a **TIME → UTC offset**
  row/editor (sign toggle + `HH:MM`, `UTC-14:00`..`UTC+14:00`) so the local
  clock can be corrected without the Companion App; the lock screen shows
  failed-attempt warnings and a live cooldown countdown from boot without
  changing the failure counter or cooldown policy.
- **Outbox visibility:** inspect or drop queued encrypted envelopes without
  decrypting them or exposing payload text.
- **Locked device unreachable:** locking stops BLE (radio/host stack off, no
  advertising or connections; BLE HID/FIDO gone), disables the OSM USB CDC
  protocol (no client session; any envelope ignored), unmounts microSD and
  deinitializes its SDMMC host (the card rail has no controllable switch).
  Only timekeeping, touch wake and PIN unlock remain active; unlock restarts
  the transport and remounts a previously mounted card. The Companion
  App keeps queued envelopes locally for delivery after unlock/reconnect.
  `data_locked_inbox.json` is retained only to process legacy entries queued
  by older firmware on upgrade.
- **Signed firmware updates:** `.osmfw` packages with Ed25519 signatures, SHA-512
  verification, direct streaming to the inactive A/B OTA slot, rollback on
  failed boot confirmation and anti-rollback policy for production builds;
  transfers work over BLE or the USB CDC-ACM interface with the same on-device
  approval and verification.
- **Optional microSD mirror:** encrypted message-history mirror on a FAT card;
  internal encrypted storage remains authoritative.
- **Watchdog and crash-safe storage:** the 5 s Task WDT panics/reboots on
  hangs (LVGL/app, boot main and NimBLE host tasks are subscribed at real
  progress boundaries; the host task arms a 3 s NimBLE callout); PBKDF2,
  OSM2/LittleFS, flash erase, microSD format, BLE drain and OTA are
  cooperatively sliced so legitimate work never trips it. GCC stack canaries
  are enabled in firmware builds. Persistence APIs return errors and roll back
  on failure: inbound messages/keys are acknowledged only after durable saves;
  lock-config save failures block unlock with `Storage error - try again`
  until retried (clean unlocks skip rewriting the lock file); setup, pairing,
  contact-delete and device-setting failures restore/reload or fail closed;
  outbox routing persists before sending; desktop/QEMU tests inject uniform
  storage write/remove faults. Corrupt vault files fail closed without overwrite (a
  corrupt legacy locked inbox refuses overwrite until a valid PIN unlock then
  is discarded; corrupt device/host files or a missing lock config with vault
  data also fail closed to recovery without overwriting existing files); an
  explicit **Erase and recover** action on the lock screen handles corrupt
  lock/storage; interrupted format/factory erase recover through NVS markers.
- **Low-battery safety and crash recovery:** a reported battery at/below 15%
  shows a red gauge and Diagnostics warning, blocks signed firmware-update
  approval (`low_battery`), aborts an active transfer before further writes if
  voltage drops, and blocks normal factory erase; recovery erase stays
  available. Three consecutive abnormal resets (panic/WDT) enter a minimal
  **Safe mode** screen with Retry or confirmed internal erase (microSD/eFuse
  untouched); a healthy 30 s boot clears the reset streak. Production builds
  additionally compile out the debug UI, serial console and application
  logging.
- **On-device diagnostics and clock:** firmware/build ID, reset reason,
  uptime, heap/PSRAM, flash usage, battery percent/voltage (or not detected),
  microSD status, capacity counts/guidance, configured screen timeout fields
  (`screen_dim_ms`/`screen_off_ms` in `OSM:DIAG`) and a unified 12-hour
  `H:MM AM/PM` clock (status bar, Home, lock screen, Date & Time display and
  input, conversation bubbles and Inbox).
- **Desktop simulator:** the same shared C application, LVGL UI and protocol
  code runs in a 320x480 SDL2 window over TCP for evaluation and development.

## Target hardware

The [P63 hardware prototype](hardware/) has a 3.25-inch AMOLED, an ESP32-P4,
a separate BLE radio and a secure element. The folder includes KiCad projects,
mechanical CAD, print files and test plans. P63 requires a firmware port.

The firmware targets the **LCDwiki ES3C35P** board, sold as the *Hosyond
ESP32-S3 Touchscreen Module, 3.5" 320x480 IPS LCD ... Capacitive Touch*
(ASIN `B0H28X8SQ4`). The panel is 320x480 portrait; marketplace titles that
say 240x320 are incorrect.

| Component | Detail |
|---|---|
| MCU | ESP32-S3R8, 240 MHz, BLE 5.0, 16 MB QSPI flash, 8 MB octal PSRAM |
| Display | ST77922 QSPI TFT, 320x480 native portrait, RGB565, 40 MHz, backlight GPIO41 |
| Touch | Sitronix ST7123 capacitive touch controller on I2C `0x55` with active-low INT on GPIO47 (event-driven reads and screen-off Smart Wake/low-power scan), factory calibrated; no user calibration needed |
| UI | Touch-only portrait interface with built-in full on-screen keyboard and a large CSPRNG-scrambled numeric PIN keypad |
| USB-C | ESP32-S3 native USB PHY. Dev builds default to USB-Serial/JTAG (`303a:1001`) for flashing, serial monitor, JTAG and the debug console, and can enter a one-shot self-recovering USB-OTG composite mode (`303a:8053`: CDC-ACM OSM + HID keyboard + FIDO HID); production builds boot the composite device by default. See [`docs/USB_OTG_COMPOSITE.md`](docs/USB_OTG_COMPOSITE.md) |
| microSD | Optional FAT card on the SDMMC slot, mounted at `/sdcard` |
| Battery | Single-cell Li-ion voltage sense on GPIO8/ADC1_CH7; status-bar icon/percent, Diagnostics voltage/percent (or not detected), Companion App telemetry and <=15% warning/OTA/factory-erase gating; no charger-status signal is connected |
| Status LED | WS2812 RGB on GPIO40: blue idle, green connected, amber pending keys, purple locked, orange storage error, red storage full |
| Clock | No battery-backed RTC; the ESP32-S3 internal RTC is restored from NVS `osmclock` and synced by the Companion App or set on-device in 12-hour `H:MM` + AM/PM format. The UTC offset is shown and adjustable in **Device & Hosts → Settings → TIME** (`UTC-14:00`..`UTC+14:00`; Companion `OSM:TIME` sync also updates clock + offset). The desktop simulator persists its clock offset and timezone override in `device_clock.json` in its data directory (malformed/out-of-range files fall back to host time; save failures are logged and failed offset saves roll back) |
| Identity | Unique device ID `OSM-<12 hex>` derived from the ESP32-S3 eFuse base MAC; user-editable device name |

The display dims after 20 s and turns off after 60 s of inactivity by default;
both timeouts are persisted in `data_device.json` and adjustable from Device &
Hosts → Settings (`Dim after` presets 5/10/20/30 s and 1/2/5 min; `Screen off`
presets 10/20/30 s and 1/2/5/10 min; raising dim past off bumps off
automatically). The first touch while off wakes the screen and is consumed.
Incoming pairing prompts and firmware prompts wake the screen. Active
brightness is adjustable from 5% to 100% (default 65%) and the dim level
scales with it. When the display is off, the ST77922 panel enters Sleep In
(QSPI-encoded DISPOFF then SLPIN, stopping its DC/DC, oscillator and scan)
with backlight off; the ST7123 enters low-power Smart Wake with INT GPIO47
armed as a light-sleep GPIO wake source; LVGL rendering/animation timers
pause; BLE advertising slows to 1.5-2.0 s; and the app tick runs at 100 ms
when a USB host (composite attached or USJ console) or transport client is
active or 1 s when idle on battery, so automatic light sleep and BLE modem
sleep dominate. Wake brings up touch/panel with the backlight still dark,
redraws the full screen, then turns the backlight on. Production composite
holds its USB no-light-sleep lock only while a host is attached (a host
attached while already asleep needs a touch wake/replug because the FSLS PHY
cannot resume from light sleep). Locking additionally stops the host
transports, unmounts microSD, and deinitializes its SDMMC host (the board has
no controllable card-power switch).

## Security and ownership essentials

- **Trust boundary:** the OSM owns the identity private key, vault key,
  plaintext contacts, messages and outbox. The Companion App stores only
  ciphertext queues, host identity, paired device records/tokens and the last
  diagnostics snapshot in browser `localStorage` under `osm.companion.v1`.
- **Pairing and authentication:** pairing requires physical approval on the OSM
  touchscreen. Protocol v2 uses ephemeral P-256 ECDH to encrypt the pairing
  response (`token` plus an independent TOTP key) to the browser, challenge-
  response HMAC-SHA256 reconnect authentication with 10-second nonces, and
  encrypted TOTP key grants. Only protocol v2 is accepted. Up to 8 hosts can
  be paired; locking stops the transports, so pairing and firmware updates
  require an unlocked device. BLE HOGP keyboard and FIDO services require a
  bonded encrypted link; OSM GATT uses protocol v2 application-layer
  encryption and authentication.
- **PIN vault:** the 6-12 digit numeric PIN is processed with
  hardware-accelerated PBKDF2-HMAC-SHA512 (96,000 iterations and a per-vault
  salt) and combined with the device root secret to wrap a random 32-byte
  vault key. Stored files and
  the microSD mirror use chunked authenticated XSalsa20-Poly1305 (`OSM2`)
  encryption with atomic writes. The device tier (name, active host, host
  records/tokens, lock config and legacy locked inbox) stays readable in
  storage for lock recovery and upgrade compatibility, but no host transport
  runs while locked; vault data loads only after unlock. **Change PIN**
  requires the current PIN (wrong current entries count
  as failed unlocks and obey the existing cooldown; an internal KDF failure
  reports an error without counting as an attempt), generates a fresh 16-byte
  salt and 24-byte nonce, rewraps the same vault key at
  `max(96,000, stored iterations)`, and rolls back the old lock config if
  the atomic save fails; vault data, hosts and the microSD mirror are
  unchanged.
- **Development builds are not theft-resistant:** this development board burns
  no eFuses and keeps a random device-root key in NVS namespace `osmdev` (the
  desktop simulator uses `device_root.bin`). JTAG and the dev debug console are
  available on development firmware.
- **Production provisioning is documented, not applied to this dev board:**
  [`docs/PRODUCTION_PROVISIONING.md`](docs/PRODUCTION_PROVISIONING.md) covers
  eFuse HMAC_UP device root, Secure Boot v2, flash encryption, anti-rollback,
  ROM-download/JTAG lockdown and factory acceptance checks. Production
  eFuses, Secure Boot, flash encryption and anti-rollback have not been burned
  or tested on this development board. The locally built Secure Boot-signed
  production image (local signing key, not flashed, no eFuses burned) is
  1,445,888 B (`0x161000`; 1,441,792 B `0x160000` unsigned + 4 KiB
  signature), leaving 651,264 B (`0x9f000`, ~31.1%) free in each 2 MB ES3C35P
  OTA slot; a `.osmfw` package adds the 256-byte header (1,446,144 B total).
  CI publishes production packages only when repository
  `OSM_PRODUCTION_SIGNING_KEY`/`OSM_FW_SIGNING_KEY` secrets are configured.
- **Ownership:** owners can build firmware with their own Ed25519 update key
  table (up to 8 keys, supporting bridge-release key rotation) and provision
  their own blank hardware. Factory-provisioned security keys are one-way
  eFuses and cannot be fully replaced later. See
  [`docs/OWNERSHIP.md`](docs/OWNERSHIP.md).
- **No PIN recovery:** there is no PIN recovery, escrow key or remote wipe.
  A lost or stolen device should be treated as compromised; see
  [Locking, erase and theft resistance](#locking-erase-and-theft-resistance).
  If lock configuration or vault files fail integrity checks, the lock screen
  exposes only a confirmed **Erase and recover** action that wipes internal
  storage/NVS to Setup (microSD and one-way eFuse keys are untouched).

## Getting started

### First boot and setup on the device

1. Power the OSM board. A device without a configured PIN opens the **Setup**
   screen.
2. Tap **Generate Keypair** to create its X25519 identity keypair, then tap
   **Continue**.
3. Enter and confirm a **6-12 digit numeric PIN** on the large scrambled
   numeric keypad (digit positions are re-shuffled with CSPRNG randomness
   each time the keypad opens or you switch fields to disperse smudges) and
   tap the green save button. The vault is created with PBKDF2-HMAC-SHA512
   and the UI shows progress while it runs.
4. Once a PIN exists the device always boots **locked** and requires the PIN
   to unlock. Text fields use the built-in on-screen keyboard; PIN fields use
   the dedicated digit-only keypad.

### Pair with the Companion App

Pair over Bluetooth with **Pair device**, or over the USB-OTG composite
CDC-ACM interface with **Pair USB** (Web Serial in Chrome/Edge desktop, after
activating the one-shot dev USB mode or on production firmware). Both ask for
approval on the OSM touchscreen and use the same host records.

1. Open the Companion App on
   [GitHub Pages](https://faisal-shah.github.io/offline-secure-messenger/) in
   Chrome or Edge on desktop or Android over HTTPS (or `localhost`), or run
   the local simulator bridge described below.
2. Click **Pair** next to the OSM device and select the `OSM-...` device in
   the browser chooser.
3. Unlock the OSM device (the transports are stopped while locked, so it is
   not discoverable until unlocked). On the OSM touchscreen verify the host
   name and shortened host ID in the **Pair new host?** prompt, then tap
   **Approve**. Tap **Deny** if you did not initiate pairing. The device stores
   the host and returns a pairing token; the Companion App stores the token
   locally.
4. Up to 8 hosts can be paired to one OSM. One browser can manage multiple OSM
   devices. The active host receives new outbound envelopes; choose it on
   **Device & Hosts → Hosts**, or tap the status-bar host indicator to open
   that tab directly.

### Exchange keys and messages

1. On the OSM **Contacts** tab, tap `+`, name the contact and save. The device
   creates a pending contact and queues an `OSM:KEY:` envelope carrying its
   public key.
2. In the Companion App **Queue**, copy the canonical `OSM:KEY:` ciphertext and
   send it to the other person through any channel.
3. The recipient pastes that envelope into the Companion App **Send** tab.
   When their OSM receives the unknown peer key, it opens **Assign Key** (or
   use the pending-keys status-bar badge) so the key can be assigned to the
   pending contact or used to create a new contact.
4. Compose a message on the OSM. It encrypts locally and queues an
   `OSM:MSG:<recipient>:<ciphertext>` envelope for the active host. Copy it
   from the Companion App **Queue** and send it through your chosen channel.
5. The recipient pastes the envelope into their Companion App **Send** tab.
   Their OSM decrypts and stores the message and shows it in **Inbox**. If
   their device is locked/offline, the envelope waits in the Companion App's
   local queue until the OSM is unlocked and reconnects.

When two people with unlocked OSM devices are together in person, they can
skip the `OSM:KEY` copy/paste step: open **Contacts → Nearby** on one
device, tap the other device's name, and approve the **Nearby Contact
Request** prompt on the other device. Both devices save an established contact
with each other's public key over BLE without a Companion App or USB cable;
compare the six-digit code shown on both screens to confirm the same keys
were exchanged.

The retry controls and exact states are covered in
[`docs/USER_GUIDE.md`](docs/USER_GUIDE.md).

### Evaluate with the desktop simulator

The simulator builds the shared C application against LVGL 9.4 and SDL2 in a
320x480 window (mouse acts as the touch digitizer). It needs Linux build
dependencies and Python; `./dev doctor` reports anything missing.

```bash
./dev doctor        # check compiler, SDL2, Python/uv, Node, ESP-IDF tools
./dev up            # build and start Alice + Bob simulators, web bridge and browser
```

`./dev up` serves the Companion App at `http://127.0.0.1:8787/` and shows live
logs; Ctrl+C stops everything. Simulator state and logs live under
`/tmp/osm-dev-$UID/`. Use `./dev up --reset` for a fresh Setup run, or
`./dev up -d` followed by `./dev status`, `./dev logs -f` and `./dev down` for
a background session. A single simulator and the bridge can also be started
directly:

```bash
./dev run --name Alice --port 19200
./companion-app/run_local.py
```

Open `http://127.0.0.1:8787/`, click **Pair** next to a simulator in the
sidebar, and approve **Pair new host?** on the simulator screen. The first
simulator boot starts at Setup; a simulator's `osm_data.img`, emulated
`device_root.bin`, `device_clock.json` (persisted clock offset/timezone),
`sdcard/` and `screenshots/` live in its device data directory. See
[`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) for the full simulator walkthrough
and environment options.

## Companion App browsers and transport

The Companion App is a static web app in `companion-app/` with no build step.
It is published from this repository to GitHub Pages and is also served
locally by `companion-app/run_local.py` (which binds only `127.0.0.1`).

| Use | Browser / transport |
|---|---|
| Real OSM hardware | Chrome or Edge on desktop or Android with Web Bluetooth, served over HTTPS (GitHub Pages) or `localhost` |
| Local simulator | Any Chromium browser via `./companion-app/run_local.py`; no Bluetooth adapter required |
| Offline/PWA shell | Web app manifest (`manifest.webmanifest`) + service worker (`sw.js`) + icons; service workers require HTTPS or `localhost`, registration is best-effort, and insecure contexts keep working online |
| Safari/iOS and Firefox | No Web Bluetooth support; the app shows a compatibility banner and cannot connect to real hardware over BLE |

The Companion App has three main areas:

- **Queue:** ciphertext received from the OSM appears with recipient metadata
  and a Copy button for the canonical envelope. Duplicate resends are
  deduplicated by message ID; items can be dismissed.
- **Send:** paste an `OSM:MSG:` or `OSM:KEY:` envelope, or bare ciphertext
  (wrapped as `OSM:MSG:`). Items queue locally while the device is offline
  (including while locked, when its transports are stopped) and clear on
  transport ACK after unlock/reconnect.
- **Device:** firmware version/build, reset reason, uptime, heap/PSRAM,
  application/storage flash usage, lock/display/brightness state, battery,
  microSD mount and free space, task stacks, **Refresh**, and the signed
  **Firmware update** card. Diagnostics are queried automatically after
  authentication. The top bar shows a battery chip and a microSD chip when a
  mounted card is reported.

The app also registers a service worker that caches only the versioned static
shell (`index.html`, styles, scripts, vendored `jsQR`, manifest and icons) in
a versioned Cache Storage bucket. Shell requests are network-first with a
3-second `AbortController` timeout before cache fallback, so a stalled
connection still opens the cached shell; the manifest declares three icon
entries (192 `any`, 512 `any`, 512 `maskable`). The firmware catalog/packages
(`./firmware/...`), simulator bridge API calls (`/api/*`) and browser
`localStorage` are never cached, so offline launches restore the UI and
locally queued ciphertext but firmware downloads still need the network and
keep their existing checksum verification. Bump `SHELL_VERSION` in `sw.js`
when the shell asset list changes; a new worker purges older shell caches. All
URLs stay relative for GitHub Pages project subpaths, and
`run_local.py`/`stage_web.py` serve the same fourteen static app files.

Pairing state, unpairing from either side, host renaming and device rename
broadcasts follow the same rules on hardware and simulator. If you clear site
data, the browser loses its local host record and queues; the OSM keeps its
host record until you remove it on-device or pair from the same browser again.
See [`companion-app/README.md`](companion-app/README.md) for the wire protocol
and detailed behavior.

## Using the device

The main screen has two bottom tabs: **Contacts** and **Inbox**.

- **Contacts:** `+` adds a contact; tapping a contact opens its conversation
  and key-exchange state; long-press renames; swipe right reveals inline
  delete. Buttons and rows activate only when the finger lifts on the same
  control within a small tap tolerance, so swipes that start on a button do
  not press it. Deleting a contact also removes its messages and any queued
  envelopes addressed to it.
- **Inbox:** lists conversations with unread badges and latest message time.
- **Status bar:** left-side badges show unread messages, queued outbox
  envelopes (tap to open **Outbox**), pending key assignments (tap to open
  **Assign Key**) and a pending pairing request, plus a green microSD glyph
  when a card is mounted. The right side shows the active host name with a
  Bluetooth glyph (or a slashed glyph when offline/no host), a 12-hour
  `H:MM AM/PM` clock (tap for **Date & Time**) and a compact battery gauge with
  percentage.
- **Device & Hosts:** open from the Home **Settings** tile (starts on the
  **Settings** tab) or the status-bar host indicator (starts on the **Hosts**
  tab). The
  **Device** tab renames the device and shows its full ID, firmware/build, a
  **CAPACITY** card (contacts/messages, outbox/legacy locked inbox, pending
  keys/hosts, passwords/authenticator used/total counts with near-full/full
  warnings and cleanup hints), **Diagnostics**, **Outbox** and **microSD Card**
  rows. The **Settings** tab has **Lock now**, the **Auto-lock** cycle (5 min,
  15 min, Off, 1 min; default 5 min), **Change PIN** (current PIN plus new
  6-12 digit PIN and confirmation, with "PIN updated" feedback), the
  **Brightness** slider, the **SCREEN TIMEOUT** row (side-by-side **Dim
  after** and **Screen off** cycle buttons: dim 5/10/20/30 s, 1/2/5 min; off
  10/20/30 s, 1/2/5/10 min; raising dim past off bumps off automatically), the
  **TIME → UTC offset** setting (shows `UTC±HH:MM`; opens an editor with a
  `UTC+`/`UTC-` toggle, `HH:MM` numeric field and live preview for offsets
  `UTC-14:00` to `UTC+14:00`, persisted with the clock) and
  **RESET → Erase all data**. The **Hosts** tab lists paired hosts with
  connection state, shows a hosts capacity hint (`Paired hosts N/8`, with
  amber near-full guidance from 7/8 and red full guidance at 8/8) that updates
  in place after pairing or unpairing, and lets you select the active host or
  unpair a host (with confirmation).
- **Outbox:** tap the status-bar outbox pill or the Device tab row. Rows show
  `Message to <contact>` or `Key exchange to <contact>`, envelope size,
  target/active-host routing and queued or sent-awaiting-ACK state, without
  showing plaintext or keys. A row's trash button opens a confirmation to drop
  just that envelope. Dropping a pending key-exchange envelope leaves the
  contact pending; it can be re-queued on unlock/pairing or with **Resend key**
  on the Key Exchange screen.
- **Date & Time:** the Companion App automatically sends `OSM:TIME` after
  pairing/reconnect, updating both the clock and its UTC offset from the
  browser timezone. To set the clock manually, tap the status-bar clock and
  enter 12-hour `H:MM` (hour 1-12 with one or two digits, two minute digits), toggle **AM/PM**, and
  enter `YYYY-MM-DD`; this uses the stored UTC offset, which can be viewed and
  adjusted in **Device & Hosts → Settings → TIME → UTC offset**. All device
  surfaces (status bar, Home clock tile, lock screen, conversation bubbles and
  Inbox metadata) use the same 12-hour formatting. The last epoch and UTC
  offset persist in NVS `osmclock` on firmware and in `device_clock.json` in
  the simulator data directory, so manual changes and host sync survive
  restarts. A host sync updates the clock
  and refreshes Date & Time fields unless you have an unsaved edit in progress
  (typed input or toggled AM/PM, even after the keyboard is closed). Save
  applies your edited time; leaving without saving and reopening Date & Time
  shows the synced clock. A device with no set clock shows `--:--`.
- **Diagnostics:** the Device tab opens a live view of firmware/build time,
  reset reason, uptime, internal heap, PSRAM, app/storage flash usage, battery
  percent/voltage or not detected, per-task stack high-water marks, and a
  **Capacity** card with all eight capacity counts and cleanup hints.
  `OSM:DIAG` also carries `screen_dim_ms` and `screen_off_ms` (along with
  `screen`, `brightness` and `screen_level`).

Unpairing a host from the OSM notifies the connected Companion App and removes
the pairing (the app shows **Unpaired on device** with options to pair again or
remove local state). Unpairing from the Companion App sends `OSM:UNPAIR` when
connected; if offline, the device keeps the record until removed on-device or
re-paired from the same browser.

## Locking, erase and theft resistance

- **Locking:** the device boots locked whenever a PIN exists. **Lock now** or
  auto-lock clears vault plaintext, the identity private key, contacts,
  messages, outbox and pending keys from RAM, clears sensitive UI text, stops
  BLE and the OSM USB CDC protocol, unmounts microSD (its SDMMC host is
  deinitialized; the card rail has no controllable switch), clears host
  sessions/pairing prompts and shows the lock screen with clock/date,
  `Locked - connections off` and numeric PIN field.
- **Wrong PIN handling:** five wrong attempts start a 30 s cooldown; each
  extra failure doubles it up to 5 minutes. The failed-attempt counter and
  cooldown persist across power cycles. After 1-4 failures the lock screen
  shows a persistent warning (`N failed attempts - X left before lockout`);
  while a cooldown is active `lock_error` shows a live one-second `Too many
  attempts. Wait Ns` countdown immediately at boot and keeps it visible while
  typing. After expiry the warning shows the failure count and next cooldown
  (`N failed attempts - next wrong PIN waits 60s`); a successful unlock clears
  the persisted failure state. Displaying these warnings never changes the
  counter or cooldown schedule; an internal KDF error reports a failure
  without incrementing the counter.
- **While locked:** the device is unreachable by design: BLE is stopped (no
  advertising/connections), the OSM USB CDC protocol is disabled (dev
  composite keeps only the debug-console mux and discards binary OSM frames)
  and microSD is unmounted. Pairing, messages, clock sync, diagnostics and
  firmware updates all require unlocking first; the Companion App retains
  queued envelopes and reconnects after unlock. Legacy `data_locked_inbox.json`
  entries from older firmware are processed on unlock for upgrade compatibility
  only; corrupt legacy inbox data is discarded after a valid PIN unlock.
- **Erase all data:** with the device unlocked, a PIN configured, the vault
  ready and no firmware update active, open **Device & Hosts → Settings →
  RESET → Erase all data** and confirm the warning. It erases the internal
  encrypted storage and NVS (on desktop it removes `osm_data.img` and exits,
  keeping `device_root.bin`), wipes vault, device, hosts, outbox, pending keys
  and legacy locked-inbox state from RAM/UI, and restarts to fresh Setup, where you
  create a new identity and PIN. It cannot be undone.
  The microSD card and one-way eFuse keys are untouched. On firmware the
  hardware-derived device ID stays the same; the desktop simulator generates a
  new random ID. If an erase is interrupted, an NVS marker makes the next boot
  finish and verify it; failed recovery retries/restarts fail-closed rather
  than booting an unlocked device with dead storage.
- **Corrupt lock/storage recovery:** if lock config or vault files fail
  integrity checks, the lock screen hides PIN entry and shows **Erase and
  recover** behind an explicit confirmation. It wipes internal storage and NVS
  and restarts to Setup; microSD and one-way eFuse keys are untouched. This is
  not a PIN bypass. Corrupt inbound vault data fails closed without
  overwriting files; a corrupt legacy locked inbox is discarded only after a valid
  PIN unlock.
- **Lost or stolen device:** there is no remote wipe. Treat a lost or stolen
  device as compromised: rotate keys/contacts, unpair it from the Companion
  App and change how you exchange ciphertext. On-device erase requires the
  unlocked device and its confirmation, so it cannot revoke a lost unit
  remotely.
- **Transferring or retiring a device:** unlock it and run **Erase all data**,
  then erase or format the microSD card separately from the **microSD Card**
  menu or destroy the card. Burned eFuse keys (HMAC_UP, Secure Boot, flash
  encryption) are one-way and remain on factory-provisioned hardware; full
  ownership transfer limits are in
  [`docs/OWNERSHIP.md`](docs/OWNERSHIP.md).

## microSD card

The card is optional at all times; the OSM runs normally without one.

- An existing FAT volume is mounted at `/sdcard`; the device never
  auto-formats a card at boot.
- The card stores only an encrypted message-history mirror at
  `/sdcard/osm_messages.dat` under the vault key. Internal encrypted history is
  always maintained and remains the source of truth; no identity private key,
  host token or plaintext is written to the card.
- Open **Device & Hosts → Device → microSD Card** for card status/usage and
  these actions:
  - **Mount/Remount** mounts an existing FAT card and syncs the current history
    to the encrypted mirror.
  - **Format card (FAT32)** is destructive and requires an explicit
    erases-all confirmation before formatting and syncing history. It does not
    touch internal contacts, keys, pairings or history.
  - **Eject safely** ensures the internal copy is current and unmounts the
    card.
- A missing, unformatted, foreign or corrupted card falls back to internal
  encrypted storage. When loaded, a newer authenticated card mirror is synced
  back to internal storage so removing or ejecting the card does not lose the
  latest history. If internal message history is corrupt and the card holds a
  valid authenticated mirror, messages are recovered from the card and
  internal storage is repaired; with no valid mirror the vault fails closed to
  the recovery screen without overwriting files.
- The card is not a backup or importable identity vault. A cloned or stolen
  card cannot be decrypted without that device's vault key. Firmware updates
  do not use the card, and **Erase all data** does not erase the card.

## Signed firmware updates

Firmware updates are uploaded from the Companion App and always require
physical confirmation on the OSM touchscreen. No microSD card is needed.

- **Package format:** a `.osmfw` file is a 256-byte signed header followed by
  the raw ESP32-S3 application image. The header carries the board ID, version,
  build ID, image size, minimum security version, flags, image SHA-512 and a
  64-byte Ed25519 signature over `SHA-512(header[0:192] || image)`.
- **Trust and ownership:** development builds trust the checked-in development
  update key; production builds trust the production update key table;
  owner-built firmware can embed a custom key table of up to 8 keys and reports
  `update_key: "custom"`. Production firmware rejects development-signed
  packages and development firmware rejects untrusted keys. Use **Choose
  file** for owner-signed custom builds instead of the public catalog; public
  catalog packages match `dev`/`prod` builds only.
- **Update flow:** in the Companion App **Device** tab, choose a local `.osmfw`
  file or tap **Check latest** to load the stable release catalog built from
  GitHub Releases, which lists all available stable versions for the
  board/update key (newest first, selectable). The chosen package downloads same-origin and
  its catalog SHA-256 is verified in the browser; unreleased builds are not
  listed. Resolve any blockers shown (device
  locked, board mismatch, OTA unsupported, update in progress), tap **Install firmware
  update**, verify the host/version/build/board/size prompt on the OSM and tap
  **Install**; both screens show progress in whole kilobytes while the
  device streams binary frames directly into the inactive A/B OTA slot and
  hashes them. It verifies image SHA-512, the Ed25519 signature, board,
  version, security version and the ESP application descriptor, validates the
  written image with `esp_ota_end`, selects the slot only after validation and
  reboots after 1.5 s.
- **Boot confirmation and rollback:** the new application confirms a healthy
  boot only after critical initialization, storage/root-key and lock checks
  succeed. If the new app fails to confirm boot, the bootloader rolls back to
  the previous slot. Failed, denied or interrupted transfers abort the
  inactive-slot write and leave the running slot selected.
- **Anti-rollback:** update packages with a lower security version than the
  device requires are rejected. Production builds enable eFuse anti-rollback
  tied to `SECURITY_VERSION` (`1`); this is documented provisioning and not
  burned or tested on this development board.
- **BLE transfer behavior:** during an active transfer the device requests a
  faster BLE connection interval (7.5 ms) and requests LE 2M PHY when the
  central supports it, returning to the 80-120 ms low-power interval after
  failure, cancellation or lock. The binary stream uses up to 244-byte
  ATT-MTU writes and an 8 KiB window on BLE, and 1 KiB frames/32 KiB window
  over USB/TCP; BLE 4.0 centrals stay on 1M PHY and are the slowest link
  (~5.9 KB/s on the 0.6.2 release snapshot run: 277.7 s / 279.9 s full signed
  transfers for the 1,648,592 B dev image, 701.34 s / 11:41 for the full
  two-way browser test), within the 15-minute total transfer budget. The receive path also aborts
  after 30 s of inactivity; the approval prompt times out after 120 s. See
  [`docs/FIRMWARE_UPDATE.md`](docs/FIRMWARE_UPDATE.md).
- **Errors:** denial and error messages shown in the Companion App identify
  the cause (locked device, busy update, board mismatch, security version,
  size, format, unsupported slot, bad hash/signature/image/frame, locked
  during transfer, timeout/disconnect/abort). The current firmware remains
  bootable after any failure. Details and the complete error table are in
  [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md).
- **Limits:** `.osmfw` packages update the firmware application only. Signed
  resource or font packs are not implemented. The USB-C port carries OSM
  protocol and signed updates only while the firmware is booted into the
  USB-OTG composite mode (dev one-shot or production default; see
  [`docs/USB_OTG_COMPOSITE.md`](docs/USB_OTG_COMPOSITE.md)). The dev build's
  default USB-Serial/JTAG mode remains the flashing/monitor/JTAG/debug console
  path; production images disable ROM download through fuses as documented in
  production provisioning.

## Troubleshooting

| Symptom | What to check |
|---|---|
| Screen is black or unresponsive | Tap once to wake (the display sleeps and touch uses Smart Wake while off); check brightness is not at minimum, screen timeout settings (Device & Hosts → Settings → SCREEN TIMEOUT), and battery level; unlock the device, reconnect the Companion App and inspect Diagnostics |
| Pairing prompt does not appear | Unlock the device (locked devices stop their transports and are unreachable), make sure no firmware update is active, and confirm fewer than 8 hosts are paired |
| Browser cannot pair over Bluetooth | Use Chrome or Edge desktop/Android over HTTPS or `localhost`; Safari/iOS and Firefox lack Web Bluetooth. For simulators start `./companion-app/run_local.py` or `./dev up`. For USB serial use Chrome/Edge desktop with Web Serial on a board booted into the composite mode |
| Companion App shows a compatibility banner | The browser lacks Web Bluetooth and Web Serial; use Chrome or Edge for real hardware, or the local simulator bridge with Chromium |
| Outbox count does not clear | The target host is offline or disconnected, or the browser could not save the received envelope in local storage (the Companion App withholds the transport ACK until after a successful save and rolls back the unsaved item). Open **Outbox** to see the target and `Queued` / `Sent, waiting for ACK` state; reconnect that host, free browser storage, or drop the envelope. Selecting another active host affects new/unassigned envelopes only |
| Unlock shows `Storage error - try again` / contact delete shows `Delete failed` | A lock/contact persistence write failed. Lock unlock refuses PIN verification until the pending lock-config save succeeds (the prior failure/cooldown state is preserved; clean unlocks skip the write); contact deletion keeps or restores the contact and reloads dependent data. Retry when storage is writable |
| Key exchange stays pending | Use **Resend key** on the Key Exchange screen; make sure the Companion App queue delivered your `OSM:KEY`, paste the peer's key in **Send**, then assign it on **Assign Key** |
| Nearby exchange finds no device or fails | Unlock both OSM devices, open **Contacts → Nearby** on one device and keep both nearby; the other device does not need to open Nearby to approve, only be unlocked and free of keyboards/modals/pairing or FIDO prompts. Scanning stops after 30 s (tap **Scan again**), the approval prompt times out after 30 s, and a request cannot start while a firmware update is active. After approval, compare the six-digit code on both screens. If BLE is busy/connections are full, close unused Companion connections; see Troubleshooting in the User Guide |
| Wrong PIN or cooldown message | The lock screen shows failed-attempt warnings and a live `Too many attempts. Wait Ns` countdown from the moment a persisted cooldown is active (including at boot); typing does not clear it and power-cycling does not reset the counter or cooldown. Five wrong attempts start 30 s, doubling up to 5 min; a successful unlock clears the counter |
| Capacity warning or add rejected | Check the Device tab **CAPACITY** card or **Diagnostics** Capacity card for used/total counts and cleanup guidance (delete contacts/messages/entries, assign or dismiss pending keys, drop outbox envelopes, unpair unused hosts, unlock to process any legacy locked-inbox entries). Conversation sends preserve the draft while the message list is full |
| Change PIN fails | Verify the current PIN within the cooldown rules and use a new 6-12 digit PIN confirmed in the second field; `Could not change PIN` means the save failed (the old config is restored and can be retried) or an internal KDF error occurred without counting an attempt |
| Forgot PIN | No PIN recovery from the device UI or lock screen. Normal on-device **Erase all data** requires unlock; a full chip erase (`./dev firmware erase --yes` on dev hardware) or authorized rework removes internal data. The microSD card is not an identity backup |
| Lock screen shows `Storage data damaged - recovery required` | Lock config or vault files failed integrity checks; PIN entry is hidden. Tap **Erase and recover** and confirm to wipe internal storage/NVS and restart to Setup (microSD and eFuse keys untouched). This is not a PIN bypass; it erases the vault |
| Erase all data missing or fails | The action requires an unlocked device with a PIN, ready vault and no active firmware update. Cancel leaves data untouched; confirm restarts to Setup (desktop simulator exits). Check the on-screen error and retry; an interrupted flash erase is finished on next boot |
| microSD format fails | A usable card must be inserted; internal history and contacts are unaffected. Check the card or eject and continue on internal storage |
| Firmware update fails | Verify the device is unlocked, the package matches the board and build type, and the device stays nearby. Check the error table in the User Guide; the running firmware remains bootable |
| Device appears stuck on a black screen while updating | Wait for the post-install reboot. On desktop, restart the simulator if needed and inspect diagnostics/logs |

## Detailed documentation

| Document | Contents |
|---|---|
| [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) | Complete device and Companion App usage, pairing, messaging, Outbox, microSD, firmware updates, lock/theft behavior, defaults and troubleshooting |
| [`docs/WORK_QUEUE.md`](docs/WORK_QUEUE.md) | Completed user-facing work queue items with test coverage and validation notes |
| [`docs/OWNERSHIP.md`](docs/OWNERSHIP.md) | Self-owned builds, custom update keys, key rotation, provisioning workflow and eFuse ownership limits |
| [`docs/FIRMWARE_UPDATE.md`](docs/FIRMWARE_UPDATE.md) | Dedicated binary firmware data plane, control protocol, windowed flow control, transport limits and compatibility |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | System, runtime, security key hierarchy, lock states, update flow, outbox routing, screens and Companion App architecture |
| [`docs/PRODUCTION_PROVISIONING.md`](docs/PRODUCTION_PROVISIONING.md) | Production eFuse root, Secure Boot v2, flash encryption, anti-rollback, ROM/JTAG lockdown and factory acceptance checks |
| [`docs/HARDENING.md`](docs/HARDENING.md) | Task/interrupt watchdog configuration, cooperative slicing, durable-save ordering, corrupt-storage fail-closed behavior, recovery erase and residual reliability gaps |
| [`docs/DECISIONS.md`](docs/DECISIONS.md) | Product/engineering decision log, threat-model summary, gap register and validation status matrix |
| [`docs/SECURITY_ROADMAP.md`](docs/SECURITY_ROADMAP.md) | Hardware-wallet baseline comparison, ESP32-S3 security ceiling, minimal-MCU + secure-element + separate BLE radio plan and staged roadmap |
| [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) | `./dev` CLI, simulator walkthrough, builds, tests, BLE/JTAG hardware workflows, QEMU and debugging |
| [`docs/FIDO2_TOKEN_EXPLORATION.md`](docs/FIDO2_TOKEN_EXPLORATION.md) | FIDO2/U2F security-key implementation: protocols, credential storage, UP prompt, validation, limits and enablement notes |
| [`docs/AUTH_TEST_SITE.md`](docs/AUTH_TEST_SITE.md) | Loopback password + TOTP + WebAuthn (FIDO2/U2F-style) test site and browser/device end-to-end tests |
| [`docs/USB_OTG_COMPOSITE.md`](docs/USB_OTG_COMPOSITE.md) | USB-OTG composite CDC-ACM/HID keyboard/FIDO HID: descriptors, framing, one-shot dev activation/recovery, dev debug CDC, power-fault tests, Web Serial and host harnesses |
| [`firmware/README.md`](firmware/README.md) | Board pinout, firmware layout, BLE stack, encrypted storage, signed updates, QEMU and hardware checklist |
| [`companion-app/README.md`](companion-app/README.md) | Browser requirements, app features, local bridge and wire protocol |

## Development and contributing

The repository is driven by the `./dev` CLI at the repository root. It wraps
simulator builds, the web session, test suites, firmware builds and flashing,
and USB-JTAG debugging. Read [`AGENTS.md`](AGENTS.md) for repository
conventions and implementation notes, [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md)
for the full developer workflow, [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
for system and protocol diagrams, and [`firmware/README.md`](firmware/README.md)
for firmware and hardware details.

Build requirements are GCC or Clang (C11), CMake >= 3.16, SDL2, Mbed TLS
development files (`libmbedtls-dev`, for the FIDO2 P-256 prototype), Python
>= 3.10, uv for test environments and Node.js >= 18 for protocol unit tests,
plus ESP-IDF v5.5.x for firmware builds; `libdbus-1-dev` is needed only for the
simulator BLE build. `./dev doctor` checks the environment and prints fixes;
`./dev setup udev` installs the Linux USB permission rule (USB-Serial/JTAG `303a:1001/1002` and USB-OTG composite `303a:8053` tty/hidraw/input).

```bash
./dev doctor                  # check tools and board readiness
./dev up                      # two simulators + web bridge + browser
./dev build                   # simulator build
./dev test quick              # tooling + Node + bridge + built-in + FIDO2 checks
./dev test                    # standard suite (touch, update, fuzz, E2E, web UI incl. PWA shell)
./dev test firmware_update    # signed firmware update protocol/policy/UI tests
./dev test fuzz               # fuzz/soak and lock cooldown persistence
./dev test asan               # ASan/UBSan build and critical suites
./dev firmware build          # development firmware (no eFuse burn)
./dev firmware flash --monitor
./dev firmware qemu-test      # ESP32-S3 QEMU boot/storage/lock/protocol tests
./dev test qemu               # QEMU suite via test runner
```

Hardware tests are gated and run only on request against a connected board.
The signed-update hardware test uses `OSM_HARDWARE_OTA_TEST=1`:

```bash
OSM_HARDWARE_OTA_TEST=1 OSM_PORT=/dev/ttyACM0 \
    uv run --with pytest --with playwright --with pynacl --with cryptography --with bleak \
    --no-project pytest tests/firmware_ota_test.py -v -s
```

Other gated hardware suites are `tests/firmware_ui_test.py`
(`OSM_HARDWARE_UI_TEST=1`), `tests/firmware_storage_test.py`
(`OSM_HARDWARE_STORAGE_TEST=1`), `tests/firmware_features_test.py`
(`OSM_HARDWARE_FEATURES_TEST=1`; Home/Security Key/PM/TOTP plus clock,
Change PIN, screen timeouts, capacity visibility and lock-warning/cooldown
coverage), `tests/firmware_webapp_test.py` (`OSM_HARDWARE_WEBAPP_TEST=1`),
`tests/usb_composite_hardware_test.py` (`OSM_HARDWARE_USB_TEST=1`),
`tests/firmware_nearby_test.py` (`OSM_HARDWARE_NEARBY_TEST=1`; real BLE
nearby responder prompt/exchange/duplicate/deny/lock checks against the
board's 0xFE10/0xFE11 service), `tests/firmware_nearby_dual_test.py`
(`OSM_HARDWARE_NEARBY_DUAL_TEST=1`; two-board real central/responder
exchange, cross-connection slots and hub power-cycle persistence),
`tests/hardware_power_fault_test.py`
(`OSM_HARDWARE_POWER_FAULT_TEST=1` with
the hub udev rule, plus destructive `OSM_HARDWARE_POWER_FAULT_ERASE=1`; the
battery-free 0.7.0 bench rerun passed 9/9 with the destructive test skipped),
`tests/auth_site_hardware_test.py` (`OSM_HARDWARE_AUTH_SITE_TEST=1`) and
`tests/firmware_recovery_test.py` (`OSM_HARDWARE_RECOVERY_TEST=1` and
destructive `OSM_HARDWARE_RECOVERY_ERASE=1`); see `docs/DEVELOPMENT.md` for
their setup and side effects. The simulator `touch` suite contains 103
tests (including unified 12-hour clock entry, Change PIN, persisted screen
timeouts, lock warning/countdown, capacity visibility, storage-failure UI
rollbacks, complete-exchange save/queue ordering and rollback, pending-key
modal/draft preservation and locked-inbox unlock assignment, Password Manager
RF/HID/resume checks and Authenticator resume), `storage` contains 40 tests
(lock pending-save/clean-unlock skip, contact-delete/pairing/host-rename/setup
rollback, locked-inbox clear/trim/handler-fail-closed preservation, inbound/
contact-delete rollback fail-closed, missing device/hosts fail-closed,
unprovisioned Setup pairing rejection, outbox reassignment, and outbox routing
persistence via `CMD:TEST_FAIL_STORAGE`), `tooling` contains 44 tests
(including firmware session/debug-buffer/low-power/USB-watchdog host tests,
read-only hardware-console query retry after dropped USB-Serial responses,
release-tool validation and generated build-identity header updates), Node
contains 57 tests (including browser
ACK-after-acceptance/rollback, old-link cleanup, shared-GATT replacement,
Web Serial shutdown barriers, mid-envelope send cancellation, deferred
disconnect flushing, deliberate-close cancellation, post-disconnect message
ignore, host-name surrogate/all-space rejection and invisible TOTP-title
rejection), the `fido2` suite contains 41
tests, and `webui` includes the PWA offline-shell browser test
(`companion-app/tests/pwa_test.py` as `pwa-webui`) covering manifest link and
icon purposes, stalled-request cache fallback, offline reload, runtime
`cache: no-store` bypass of cacheable HTTP headers, cache versioning and
blocked-service-worker tolerance. 0.7.6 validation passed: `standard` all
12 groups (tooling 44 in 6.80 s, Node 57 in 0.5 s, bridge 9 in 2.70 s, builtin
100 + 33 screenshots in 4.3 s, touch 103 in 250.02 s, storage 40 in 47.08 s,
firmware_update 20 in 32.34 s, fuzz 5 in 14.13 s, FIDO2 41 in 38.73 s, E2E 25
in 28.99 s, webui 40.2 s, authsite 3 in 2.87 s), ASan/UBSan in 395.8 s
(builtin 100, touch/Home/Nearby 76 in 199.83 s, storage 40 in 63.68 s, 4
critical E2E in 17.86 s, firmware_update 20 in 36.10 s, fuzz 5 in 15.29 s,
FIDO2 41 in 48.19 s), GCC `-fanalyzer` over 69 simulator + 28 firmware
sources with 0 findings, and QEMU fresh-config 128/128 across 3 boots (dev
app 1,720,352 B / `0x1a4020`; QEMU app 957,456 B / `0xe9c10`). Hardware
validation on the dev firmware build `ad8200a` (1,720,352 B) passed features
3/3 in 241.38 s, BLE nearby responder 2/2 in 135.67 s (including BLE
rename/GAP refresh), USB composite 6/6 in 93.65 s (including malformed CDC
header resync; USB OTA 1,720,352 B, stream 21.31 s, stream+verify/install
22.24 s, 75.5 KB/s) and the two-board dual nearby tests 3/3 in 121.46 s,
leaving both boards locked with PIN `123456`; details (including the
host-BlueZ role setup) are recorded in
[`docs/HARDENING.md`](docs/HARDENING.md). Earlier 0.7.4 hardware validation
on the dev firmware build `99abc93` (1,719,840 B) passed features 3/3 in
240.93 s, nearby 2/2 in 128.47 s, USB composite 6/6 in 93.64 s and dual 3/3
in 112.60 s.
Recorded 0.6.2 validation results
below are snapshots of the validated working tree for dev build
`cce3857-dirty`
(1,648,592 B) and signed production `0x151000` (1,380,352 B), not current-tree
measurements. The 0.6.2 validation passed: standard
all 12 groups (tooling 25, Node 47, bridge 7, builtin 100 + 33 screenshots,
touch 62, storage 20, firmware_update 14, fuzz 5, FIDO2 29, E2E 20, webui 18
UI flows + 7 TOTP/QR flows + `pwa-webui`, authsite 3), ASan/UBSan (287.8 s;
builtin 100, touch/Home 40, storage 20, 4 critical E2E, firmware_update 14,
fuzz 5, FIDO2 29), extended 120-iteration soak (`0x5eed` 17.27 s normal /
18.08 s ASan/UBSan, `0xC0FFEE` 17.31 s normal), GCC analyzer 66 simulator + 25
firmware sources with 0 findings, QEMU 125/125 across 3 boots in 74.5 s (app
934,240 B / `0xe4160`, 114,336 B / `0x1bea0` ~10.9% free in its 1 MB factory
slot), and gated hardware suites on the 0.6.2 dev build `cce3857-dirty`
(1,648,592 B; no eFuses burned, production never flashed): UI erase/fresh-setup
2/2 in 53.29 s, features 3/3 in 200.42 s, storage 1/1 in 18.56 s, web-app E2E
1/1 in 45.25 s, auth-site BLE 3/3 in 57.96 s, BLE HOGP HID 1/1 in 29.92 s,
USB composite 5/5 in 72.29 s, power-fault 10/10 in 360.63 s, recovery +
safe-mode erase 2/2 in 104.46 s, and signed BLE OTA 1/1 in 701.34 s (11:41;
transfers 277.7 s / 279.9 s, ~5.9 KB/s). Final bench state: locked on
`LOCK`, PIN `123456`, hosts/contacts/messages 0, slot `ota_0`, UTC offset
`UTC-06:00` (local CST), battery 94% / 4.15 V, `crash_count=0`, `safe_mode=0`,
reset reason USB; full matrix in `docs/HARDENING.md`.

Earlier validation on the locked-state build (`cce3857-dirty`, 1,653,616 B,
no eFuses burned, production never flashed): `./dev test standard --no-build`
passed all 12 groups (tooling 25 in 16.0 s, Node 47 in 0.6 s, bridge 7 in
2.6 s, builtin 100 + 33 screenshots in 4.9 s, touch 62 in 188.0 s, storage 20
in 19.9 s, firmware_update 14 in 22.5 s, fuzz 5 in 14.5 s, FIDO2 29 in
32.1 s, E2E 20 in 29.5 s, webui 29.3 s [18 UI flows + 7 TOTP/QR flows +
`pwa-webui`], authsite 3 in 4.1 s); `./dev test asan --no-build` passed in
289.6 s (builtin 100, touch/Home 40 in 146.67 s, storage 20 in 26.21 s); QEMU passed 128/128 checks across 3 boots (47+69+12) in 121.1 s (app
934,176 B / `0xe4120`, 114,400 B / `0x1bee0` ~10.9% free); GCC `-fanalyzer`
passed 66 simulator + 25 firmware sources with 0 findings. Hardware on the
same build: features 3/3 in 220.13 s (locking `transport=0,sd=0`/BLE stopped,
touch Smart Wake/low-power, unlock restore), web-app E2E 1/1 in 33.06 s
(lock disconnect/unlock/reconnect), storage 1/1 in 25.89 s, recovery
non-destructive 1/1 in 68.27 s, USB composite 6/6 in 91.65 s (stream 20.32 s,
stream+verify/install 21.24 s, 76.0 KB/s), signed BLE OTA 1/1 in 684.09 s
(transfers 278.9 s and 278.5 s with locked-boot unlock/reconnect after each
reset). Battery-only locked screen-off 60 s measured 127 light-sleep entries/
exits, ~100% sleep duty (max ~911 ms), battery 64%/3910 mV to 62%/3898 mV over
~68 s. A later 30 h battery-only UART suite measured 99.72% locked/no-BLE
sleep duty, 24.1 h locked/no-BLE drift of −2.24 ± 0.03 mV/h, and screen-on
currents of 17.6 / 106.0 / 125.1 mA at 10% / 65% / 100% brightness (Ecker2015
OCV estimate, 1000 mAh assumption; see [`docs/HARDENING.md`](docs/HARDENING.md)
§5.1 for assumptions and the runtime calculator). Full power-fault hub cuts
require a battery-free board; with the bench
battery attached, VBUS cuts only re-enumerate USB, so the historical 10/10
power-fault snapshot was not rerun. The local password/TOTP/WebAuthn test site
is described in [`docs/AUTH_TEST_SITE.md`](docs/AUTH_TEST_SITE.md).

Firmware notes relevant to the update path: updates use a dedicated binary
data plane (`0xFE06`, `[u32 LE offset][raw bytes]`) with a windowed ring buffer
and cumulative durable ACKs; per-client BLE link adaptation requests a 7.5 ms
interval and LE 2M PHY only for the transfer-initiating connection (other BLE
clients keep the 80-120 ms low-power interval), tracks desired/applied state
across connection-update events, and restores the low-power interval on
completion/failure/lock/disconnect; `CONFIG_BT_NIMBLE_MSYS_1_BLOCK_COUNT=48` provides
notification buffer headroom; the inactive image region is block-erased up
front before streaming. Production provisioning is documented
but not performed on this development board; builds compile and sign without
burning fuses.

Repository layout:

```text
offline-secure-messenger/
├── dev                     # unified developer CLI
├── VERSION, SECURITY_VERSION
├── osm/                    # shared C app + desktop simulator (LVGL + SDL2)
├── firmware/               # ESP-IDF v5.5 ESP32-S3 firmware, board BSP and HALs
├── companion-app/          # static web Companion App + localhost bridge
├── docs/                   # user, ownership, architecture, provisioning, development guides
├── tools/                  # dev CLI modules, CI staging/signing/packaging, udev rule
├── tests/                  # protocol, UI, fuzz, update, browser and gated hardware tests
├── .github/workflows/      # CI, GitHub Pages, releases and scheduled soak tests
├── AGENTS.md
├── LICENSE
└── README.md
```

## License

Copyright 2026-2027 Faisal Shah.

The firmware, apps, tools, hardware design files and documentation in this
repository are source-available under the
[PolyForm Noncommercial License 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0).
The license treats all of these materials as "the software". See
[LICENSE](LICENSE) for the full text. Commercial use requires a separate
license from the copyright holder.

Third-party components keep their own licenses, including
[LVGL](https://github.com/lvgl/lvgl) (MIT),
[littlefs](osm/littlefs/LICENSE.md) (BSD-3-Clause),
[jsQR](companion-app/vendor/JSQR_LICENSE.txt) (Apache-2.0),
TweetNaCl (public domain), ESP-IDF and its managed components, and
manufacturer-supplied hardware models and footprints.
