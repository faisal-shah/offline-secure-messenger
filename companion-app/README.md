# OSM Companion — Static Web App

Browser-based companion for the Offline Secure Messenger. It is a static web
app with no build step, served from this repository by GitHub Pages and usable
locally against the desktop simulator.

- **Production (GitHub Pages):** <https://faisal-shah.github.io/offline-secure-messenger/>
- **Local simulator mode:** `./companion-app/run_local.py`

The app handles only ciphertext. Plaintext is encrypted and decrypted on the
OSM device. User instructions: [`../docs/USER_GUIDE.md`](../docs/USER_GUIDE.md);
architecture diagrams: [`../docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md).

## Browser requirements

| Feature | Requirement |
|---|---|
| Real OSM hardware (BLE) | Web Bluetooth in Chrome or Edge on desktop or Android, over HTTPS (GitHub Pages or `localhost`) |
| Real OSM hardware (USB composite) | Web Serial in Chrome/Edge desktop (`303a:8053` CDC-ACM interface), over HTTPS or `localhost` |
| Local simulator | Any Chromium browser via `run_local.py`; no Bluetooth adapter required |
| Clipboard | `navigator.clipboard` (with fallback); HTTPS or localhost |
| Offline shell (PWA) | Web app manifest + service worker; service workers require HTTPS or `localhost`. Registration is best-effort: insecure contexts still run the app online |
| Local persistence | `localStorage` under the key `osm.companion.v1` |

Safari/iOS and Firefox do not implement Web Bluetooth; the app shows a clear
compatibility banner when neither Web Bluetooth, Web Serial nor the local
bridge is available. Web Serial pairing requires firmware booted into the
USB-OTG composite mode (dev one-shot or production default; see
`../docs/USB_OTG_COMPOSITE.md`). Every transport still requires approval on the
OSM hardware screen.

## Features

- **Offline/PWA shell:** `manifest.webmanifest`, `sw.js` and `icons/` let the
  static app install and relaunch from cache after the first successful load
  without a server or network. All manifest, service-worker, icon and asset
  URLs are relative to the app directory so GitHub Pages project paths keep
  working. The service worker caches only the named static shell assets
  (`index.html`, styles, scripts, `vendor/jsQR.js`, manifest and icons) in a
  versioned `osm-companion-shell-*` Cache Storage bucket; it does not cache
  `localStorage` state, plaintext, simulator bridge `/api/*` calls, or the
  firmware catalog/packages (`./firmware/...`), which continue to go to the
  network with the existing SHA-256/SHA-512 verification. Shell requests are
  network-first using a 3-second `AbortController` timeout so a stalled
  connection falls back to the cache quickly, the cache is refreshed from
  successful network responses, and a new service worker version activates
  immediately, claims clients and deletes older shell caches so a stale shell
  is not pinned. Bump `SHELL_VERSION` in `sw.js` when changing the shell asset
  list. The manifest declares three icon entries — 192x192 `any`, 512x512
  `any` and 512x512 `maskable` (the 512 PNG is declared separately for `any`
  and `maskable` rather than a combined purpose) — so a launcher crop is
  controlled explicitly. Registration failures (for example an insecure
  context or blocked service workers) are ignored and never break the online
  app or local bridge.
- **Multiple devices:** pair and switch between any number of OSM devices;
  each has its own received queue, pending outbound queue, firmware/build
  info and diagnostics snapshot.
- **Multiple hosts per device:** each browser has a persistent host identity
  (`host_id` + editable name, shown on the OSM). A device can hold up to 8
  paired hosts; the device screen shows which are connected and which one is
  the active send target.
- **Pairing and authentication (protocol v2):** new hosts generate an
  ephemeral P-256 ECDH keypair and send `OSM:PAIR2`; after on-device approval
  the device returns `OSM:PAIR_OK2` carrying the random 32-hex host token and
  an independent 64-hex TOTP key encrypted under the ECDH-derived AES-256-GCM
  key (AAD bound to host/device IDs). Reconnects send `OSM:AUTH_REQ`, sign the
  device's 10-second nonce with HMAC-SHA256 using the token, and receive a
  fresh `OSM:HELLO_OK2` TOTP grant. Unpairing uses the authenticated session
  without resending the token; host renames use authenticated `OSM:HOST_NAME`.
- **USB composite pairing:** **Pair USB** uses the Web Serial CDC-ACM
  interface (OSM protocol v2 over `[u32 len][u16 uuid][fragment]` frames) for
  pairing, reconnect, TOTP provisioning and signed OTA exactly like BLE; USB
  HID keyboard and FIDO HID interfaces are separate USB functions on the same
  cable.
- **Authenticator provisioning status:** the per-device status line is
  memory-only and is cleared on intentional disconnect, unpair, local removal
  and successful re-pair/reconnect so stale errors or confirmations do not
  carry over to a new session.
- **Recipient-tagged queue:** ciphertext received from the OSM (`OSM:MSG` /
  `OSM:KEY`) is shown with the contact it is addressed to and a Copy button
  that copies the canonical envelope (`OSM:MSG:<cipher>` / `OSM:KEY:<key>`).
  Each item can be dismissed; duplicated resends are deduplicated by message ID.
- **Paste & send:** paste ciphertext from any channel into Send. `OSM:MSG:` and
  `OSM:KEY:` envelopes are sent as-is; bare ciphertext is wrapped as
  `OSM:MSG:`. Items queue locally while the device is offline (including while
  locked) and clear on transport ACK. Unlock the OSM device and reconnect to
  deliver queued envelopes.
- **Locked device:** locking stops the OSM device's host transports (BLE and
  OSM USB CDC), unmounts microSD, and deinitializes its SDMMC host (the card
  rail has no controllable switch), so existing connections drop and the
  device is not discoverable or connectable until unlocked. Pairing, firmware
  updates, diagnostics and clock sync require unlocking the device first; the
  app shows "The OSM device is locked. Unlock it on the device and try again."
  when a locked response arrives, unlock/connection guidance when a local
  bridge connection is refused, and "Connection lost. Unlock the OSM device
  and reconnect." for an active Authenticator session.
- **Clock sync:** on every authenticated connection the app sends
  `OSM:TIME:<utc_epoch>:<tz_offset_minutes>` using host time; the OSM updates
  its status-bar clock and timezone offset.
- **Authenticator provisioning:** the **Authenticator** tab accepts a pasted
  `otpauth://totp/...` URI, a pasted raw Base32 secret with optional
  name/issuer/account and algorithm/digits/period controls (defaults
  SHA1/6/30), or a QR code image picked, dropped, or pasted from the
  clipboard. QR images are decoded locally with the vendored `jsQR` 1.4.0
  library (`vendor/jsQR.js`, Apache-2.0; see `vendor/JSQR_LICENSE.txt`), with
  no runtime CDN or network dependency. A preview shows name, issuer, account,
  algorithm, digits, period and a masked secret before **Send to OSM device**
  is enabled (requires a paired, connected device). The payload is sent as
  `OSM:TOTP:2:<host_id>:<nonce>:<ciphertext>` (AES-256-GCM under a key derived
  from the independent per-host TOTP key, AAD bound to host + device IDs); the device
  replies `OSM:TOTP_OK:<id>` or `OSM:TOTP_ERR:<code>` and the UI shows ACK or
  a clear error (including locked/unauth/bad_crypto/invalid/full/storage).
  Pasted/QR secrets stay in page memory while editing and are never stored in
  `localStorage`. See `../docs/TOTP_AUTHENTICATOR_EXPLORATION.md`.
- **Diagnostics:** after authentication the app sends `OSM:DIAG_REQ` and renders
  firmware version, build ID, build time, reset reason, uptime, internal heap,
  PSRAM, app/storage flash usage, device lock state, display state/brightness,
  board/OTA slot/update key, microSD mount state with total/used/free space,
  crash-guard count/limit and safe-mode state when reported, and per-task
  minimum free stack (`OSM:DIAG`). The Refresh button re-queries
  the connected device.
- **Signed firmware updates:** Device tab **Firmware update** card selects a
  local `.osmfw` package (validated in-browser: header fields and image
  SHA-512 match) or taps **Check latest** to load the stable release catalog
  built from GitHub Releases (`./firmware/manifest.json` + same-origin
  `releases/<tag>/*.osmfw` copies, SHA-256 verified before selection). All
  stable releases matching the device's board and update-key type are listed
  newest-first in a dropdown (default latest; drafts, prereleases and
  unreleased master builds are excluded; up to 20 newest stable releases).
  The card shows blockers (device locked, board mismatch, update in progress;
  no microSD card is required for current firmware) and only enables **Install
  firmware update** when connected and ready. The modal sends `OSM:FW_BEGIN`
  (header only), waits for the user to confirm on the OSM touchscreen, then
  streams raw binary frames over the dedicated `0xFE06` stream
  (`[u32 LE offset][image bytes]`) within the window advertised by
  `OSM:FW_READY:2:<max_frame>:<window>:<image_size>`, paced by cumulative
  durable `OSM:FW_ACK:<processed>` messages, showing
  preparing/receiving/verification/install progress (whole-kilobyte
  transferred/total text, no MB rounding) and error/denial messages. The
  browser does not share the device's Ed25519 key; the OSM device performs the
  authoritative hash/signature/image verification while streaming into the
  inactive OTA slot and reboots after commit. The device requests a faster BLE
  connection interval and 2M PHY during the transfer when its central supports
  them; BLE 4.0 hosts still work within the device's 15-minute transfer limit
  and progress stays visible in the modal. Devices report their update-key
  type as `dev`, `prod` or `custom` in diagnostics; the catalog latest-package
  lookup only matches `dev`/`prod`, so owner-signed `custom` builds use a local
  `.osmfw` file (see [`../docs/OWNERSHIP.md`](../docs/OWNERSHIP.md)).
- **Unpairing:**
  - Unpairing on the web app sends `OSM:UNPAIR` when connected, then deletes
    the local record and queues. If offline, the device keeps its host entry
    until removed on-device or re-paired from the same browser.
  - Unpairing on the OSM device sends `OSM:UNPAIRED`; the web app marks the
    device **Unpaired on device**, keeps the queue, and offers **Pair again**
    or **Remove**.
  - Reconnecting with a stale token returns `OSM:UNPAIRED` and shows the same
    unpaired state.
  - Battery percent appears in the top bar (with voltage tooltip) and in the
    Device tab diagnostics; missing battery telemetry hides it. A low-battery
    update refusal (at approval or during transfer) surfaces the device's
    `low_battery` message advising the user to connect power and retry. A green
    microSD chip appears in the top bar only while the selected device
    reports a mounted card (tooltip has free/total space); the Device tab
    microSD card shows mounted/not mounted, used, total and free.
  - Incoming notifications are processed strictly in arrival order (hash, ACK,
    then envelope), so a key-exchange `OSM:KEY` queued right after `PAIR_OK2`
    reaches the queue instead of being discarded.
  - Chromium keeps delivering GATT notifications to the first TX characteristic
    wrapper after reconnecting; the app keeps one notification listener per
    paired Bluetooth device and routes fragments to the active link, so
    re-pairing in the same tab works.

## Running locally against the simulator

The static files are the production app. `run_local.py` adds a small
localhost-only bridge that exposes running OSM simulators (TCP ports
19200–19209) to the same UI with the same fragmentation/ACK protocol as Web
Bluetooth.

```bash
# Recommended: two simulators + bridge + browser, live logs, Ctrl+C stops all
./dev up

# Or run components separately (simulator state under /tmp/osm-dev-$UID/run):
./dev run --name Alice
./companion-app/run_local.py     # opens http://127.0.0.1:8787/
```

Open <http://127.0.0.1:8787/>, click **Pair** next to the simulator in the
sidebar, and approve **Pair new host?** on the simulator's touch UI. The app
and simulator then pair, sync the clock, and load diagnostics exactly as with
hardware. `./dev up --headless --no-open` runs the same bridge/simulator
session without a display; `./dev down` stops a background session
(`./dev up -d`). See [`../docs/DEVELOPMENT.md`](../docs/DEVELOPMENT.md) for the
full UI walkthrough and debugging tools.

The bridge binds only `127.0.0.1`; it serves the fourteen staged static app
files (`index.html`, `styles.css`, `app.js`, `protocol.js`, `transports.js`,
`firmware.js`, `totp.js`, `manifest.webmanifest`, `sw.js`,
`icons/icon-192.png`, `icons/icon-512.png`, `vendor/jsQR.js`,
`vendor/JSQR_LICENSE.txt`, `vendor/README.md`) plus `/api/devices`,
`/api/connect`, `/api/session/<id>/send|poll|disconnect`. Requests must carry a loopback
`Host` and loopback `Origin`/`Referer` on the bridge port when present; POSTs require
`Content-Type: application/json`, active sessions are capped, and sessions
report `overflow: true` if a slow client's replay buffer was pruned so the app
reconnects instead of silently losing fragments.

## Tests

```bash
# Runs node protocol tests + bridge API tests + Playwright browser flows
# (webui includes the PWA offline-shell test as pwa-webui)
./dev test node bridge webui

# Or directly:
node --test companion-app/tests/protocol.test.mjs companion-app/tests/firmware.test.mjs \
    companion-app/tests/totp.test.mjs

uv run --with pytest --no-project pytest companion-app/tests/bridge_api_test.py -q

SDL_VIDEODRIVER=dummy uv run --with playwright --with pynacl --with pillow \
    --no-project python companion-app/tests/ui_test.py

SDL_VIDEODRIVER=dummy uv run --with playwright --with cryptography --with pillow \
    --no-project python companion-app/tests/totp_ui_test.py

uv run --with playwright --with pynacl --no-project \
    python companion-app/tests/pwa_test.py
```

`ui_test.py` covers pairing approval, pre-pair pending key-exchange delivery,
modal focus/validation, host rename sync, device rename broadcast,
recipient-tagged queue, clipboard copy, localStorage persistence, token
reconnect, paste/send validation, write-failure recovery, diagnostics +
battery chip/card, mounted-only microSD top-bar chip + Device tab
mounted/used/total/free statistics (unmounted simulator shows no chip), signed
firmware upload/prompt/approve/install with slot image verification (plus
invalid package rejection), multiple devices, multiple hosts routing,
device-side unpair/re-pair, host-side and offline unpair messaging, mobile
overflow, locked-device unreachable behavior (device disappears, port/bridge
connections refused with unlock guidance, rediscovery/reconnect after unlock)
and the unsupported-browser banner. `totp_ui_test.py` covers Authenticator
provisioning (preview, QR pick/drop/paste decode, encrypted send; locking
drops the connection, disables send, unlock reconnect re-enables and ACKs);
`totp.test.mjs` covers RFC 4226/6238 vectors, Base32/URI parsing and limits,
protocol responses, v2 key/AAD derivation, provisioning envelope crypto and
decoding the generated QR PNG fixtures with vendored `jsQR`;
`make_qr_fixtures.py` regenerates the committed fixtures. The PWA test also
runs in `./dev test webui` as `pwa-webui`. `pwa_test.py` runs
the staged app from a temporary static server under a GitHub Pages project
subpath, checks the manifest link, its three icons and their `any`/`maskable`
purposes, verifies service worker registration and the exact versioned shell
cache, delays a stylesheet request to verify the 3 s timeout falls back to the
cached copy, verifies an offline reload restores the shell and
localStorage-backed queue, confirms catalog/firmware downloads still use the
network and SHA-256 verification without being cached, updates the shell to a
new service-worker version and proves old caches are invalidated, and checks
the app still loads when service workers are unavailable or blocked.
`protocol.test.mjs` also covers protocol v2 envelopes/crypto, USB CDC
framing/decoder and
`WebSerialLink`; `ui_test.py` exercises the mock Web Serial CDC pairing,
reconnect, TOTP provisioning and OTA flows; `tests/protocol_v2_test.py`
covers device-side encrypted pairing, challenge auth/expiry/replay, locked
transport-ignore/legacy-inbox behavior and v2 TOTP provisioning. `firmware.test.mjs` covers `.osmfw` header parsing, hash
verification, base64url helpers and error/denial strings.

## Wire protocol additions

All host control traffic uses the transport fragmentation protocol in
`osm/src/transport/` (200-byte fragments, SHA-512/8 ACKs). Firmware image bytes
use the dedicated binary stream characteristic/UUID `0xFE06` (`[u32 LE
offset][raw bytes]`) and never enter the base64/text envelope path on current
firmware; envelopes and stream frames handled by this app:

| Envelope | Direction | Meaning |
|---|---|---|
| `OSM:PAIR2:<host_id>:<name_b64url>:<host_p256_pub65_b64url>` | host → device | Request pairing |
| `OSM:PAIR_OK2:<device_id>:<device_name_b64>:<ver>:<build>:<host_id>:<dev_p256_pub65_b64url>:<nonce12_b64url>:<cipher_b64url>` | device → host | Pairing approved; AES-256-GCM encrypted `token:totp_key` under `SHA256("OSM:PAIR-KEY-V2:"||Z||host_pub||dev_pub)`, AAD `OSM:PAIR2:1:<host_id>:<device_id>` |
| `OSM:PAIR_DENIED:<reason>` / `OSM:PAIR_FULL` | device → host | Pairing rejected (`denied`, `locked`, `busy`, `crypto`, `invalid`) / 8-host limit |
| `OSM:AUTH_REQ:<host_id>:<name_b64url>` | host → device | Start reconnect authentication |
| `OSM:AUTH_CHALLENGE:<device_id>:<host_id>:<nonce16_b64url>` | device → host | 10-second random challenge |
| `OSM:AUTH_RESPONSE:<host_id>:<nonce>:<mac_b64url>` | host → device | `HMAC-SHA256(token_bytes, "OSM:AUTH-V1:<host_id>:<device_id>:<nonce>")` |
| `OSM:HELLO_OK2:<device_id>:<device_name_b64>:<ver>:<build>:<host_id>:<grant_b64url>` | device → host | Authenticated; sealed 92-byte nonce12+tag TOTP key grant under `SHA256("OSM:TOTP-GRANT-V1:"+token+":"+host_id+":"+device_id)`, AAD `OSM:TOTP-GRANT-V1:<host_id>:<device_id>` |
| `OSM:HELLO_ERR:<code>` | device → host | Auth/grant failure (`storage`, `crypto`) |
| `OSM:HOST_NAME:<name_b64url>` | host → device | Authenticated host rename update |
| `OSM:UNPAIR:<host_id>` | host → device | Authenticated host removes its pairing |
| `OSM:TOTP:2:<host_id>:<nonce>:<cipher>` | host → device | Encrypted TOTP provisioning v2 |
| `OSM:UNPAIRED:<host_id>:<reason>` | both ways | Pairing removed or token rejected |
| `OSM:DEV_NAME:<name_b64url>` | device → hosts | Device renamed |
| `OSM:TIME:<epoch>:<tz_minutes>` | host → device | Set device clock |
| `OSM:DIAG_REQ` / `OSM:DIAG:<json>` | host ↔ device | Diagnostics request / snapshot |
| `OSM:MSG:<recipient_b64url>:<cipher_b64>` | device → host | Encrypted message with recipient |
| `OSM:MSG:<cipher_b64>` | host → device | Encrypted message to decrypt |
| `OSM:FW_BEGIN:<header_b64url>` | host → device | Request signed firmware update (256-byte `.osmfw` header) |
| `0xFE06` binary frame `[u32 LE offset][raw image bytes]` | host → device | Firmware image stream frame (≤ advertised `max_frame`; BLE up to 244 B, USB/TCP 1024 B); bypasses text/base64 |
| `OSM:FW_ABORT` | host → device | Cancel pending prompt/transfer |
| `OSM:FW_STATUS:prompt|preparing|verifying|installing:<pct>` | device → host | Update stage/progress (`installing:100` while validating/committing) |
| `OSM:LOCKED` | device → host | Device locked; host closes the link and shows unlock guidance, keeping queued envelopes |
| `OSM:TOTP_OK:<entry_id>` | device → host | Authenticator entry stored (or idempotent duplicate) |
| `OSM:TOTP_ERR:<code>` | device → host | Provisioning rejected (`unauth`, `locked`, `bad_crypto`, `invalid`, `full`, `storage`) |
| `OSM:FW_READY:2:<max_frame>:<window>:<image_size>` | device → host | Prompt approved; binary stream caps and receive window |
| `OSM:FW_ACK:<processed>` | device → host | Cumulative bytes written to inactive OTA slot + hashed |
| `OSM:FW_INSTALLED:<version>:<build>` | device → host | Image verified, installed and ready to reboot |
| `OSM:FW_DENIED:<reason>` | device → host | Update refused/cancelled (`locked`, `busy`, `board`, `security`, `size`, `format`, `unsupported`, `user`, `cancelled`) |
| `OSM:FW_ERROR:<code>` | device → host | Transfer/verification/install failure (`hash_mismatch`, `bad_signature`, `bad_image`, `bad_frame`, `ota_failed`, `low_battery`, `timeout`, `disconnected`, `aborted`, `locked`, `not_receiving`, `unknown`) |

Pairing/auth control envelopes are handled before session authentication;
messages that change state (diagnostics, clock, host rename, keys/messages,
TOTP provisioning, firmware update) require an authenticated host session.
AUTH challenges expire after 10 seconds and a failed response clears the
pending session; tokenless unpair is accepted on an authenticated session.
Firmware update messages additionally require an unlocked device and only the
initiating host can drive a session. A locked device stops its host transports
(BLE and OSM USB CDC) so it is unreachable and any local connection is dropped
or refused; `locked` denial/error codes in the table are defensive handler
responses or legacy compatibility (an update active when the device locks is
aborted with `FW_ERROR:locked` before the transport closes). Names and update
headers use unpadded base64url so colon-delimited parsing stays unambiguous;
image bytes never enter the text/base64 path.
