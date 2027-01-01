# Firmware Update Architecture

Signed firmware updates are the one bulk data path in OSM. Pairing,
authentication, messages, TOTP, diagnostics and update control remain small
text envelopes on the shared transport. Firmware image bytes use a separate
binary data plane and a windowed, credit-based flow-control protocol.

## 1. Planes

| Plane | Transport | Format | Purpose |
|---|---|---|---|
| Control | Existing `0xFE02`/`0xFE03` GATT characteristics, USB CDC / USB/TCP frames, `0xFE02` notifications | Fragmented text envelopes (`OSM:FW_*`, etc.) | Request approval, show prompts/status, cumulative durable ACK, errors, reboot result |
| Firmware data | Dedicated BLE characteristic / logical UUID `0xFE06` (`0000fe06-0000-1000-8000-00805f9b34fb`) | Unfragmented binary frame `[u32 LE image_offset][raw image bytes]` | Stream the signed `.osmfw` image directly into the inactive OTA slot |

The data plane bypasses base64, text parsing and the generic 4096-byte message
reassembler. Each transport supplies its own maximum frame size and receive
window:

| Transport | Max binary frame (`FW_READY` `max_frame`) | Window | Receive path |
|---|---|---:|---|
| BLE NimBLE (negotiated ATT MTU 247) | 244 bytes (`MTU - 3`) | 8,192 bytes | GATT write callback queues `BLE_EVT_STREAM`; app loop drains up to 24 events per poll |
| BLE NimBLE (negotiated ATT MTU 203–246) | `MTU - 3` (200–243 bytes) | 4,096 bytes | Same, smaller frames |
| USB CDC composite | 1,024 bytes | 32,768 bytes | CDC RX drained in a 16 KiB-per-poll bounded loop; TinyUSB task refills FIFO asynchronously |
| Desktop TCP simulator | 1,024 bytes | 32,768 bytes | One TCP frame = one binary stream frame |
| BlueZ desktop backend | 200 bytes | 4,096 bytes | D-Bus `WriteValue` on the `0xFE06` characteristic |

Frame length is known from the transport write (BLE ATT write length, USB/TCP
length prefix); the device rejects empty frames, frames smaller than 5 bytes,
frames above the negotiated `max_frame`, and frames whose offset/length does
not continue `rx_next` exactly. Image integrity is still checked end-to-end by
SHA-512 and Ed25519 before commit; link-layer CRC plus strict framing catches
corruption early.

## 2. Protocol

1. `OSM:FW_BEGIN:<256-byte-header_b64url>` starts the unchanged package policy
   check and physical approval prompt.
2. On approval the device immediately returns the touch/debug event after
   showing **Preparing update...** (`FW_ST_PREPARING`); a short deferred app
   tick lets the screen render, then calls
   `hal_ota_begin()`, which erases the image-sized inactive region up front
   (the flash driver uses 64 KiB block erases for aligned runs instead of one
   4 KiB sector erase per write). It allocates an in-memory ring buffer of the
   advertised window size and sends:
   `OSM:FW_READY:2:<max_frame>:<window>:<image_size>`. The running slot is
   untouched; a failed or cancelled attempt consumes inactive-slot write
   cycles.
3. The host may have at most `window` bytes beyond the last cumulative durable
   `OSM:FW_ACK:<processed>` in flight. It fills that window with binary frames
   on the data plane without waiting between frames.
4. The app loop pumps the ring into flash in bounded 4 KiB writes up to 16 KiB
   per tick, updates both streaming SHA-512 contexts and the first 288-byte
   header cache, then sends a cumulative `OSM:FW_ACK:<processed>` when progress
   reaches 4 KiB, 100 ms has elapsed, or the image is complete. ACKs are only
   sent after the bytes are written and hashed.
5. Once the final durable ACK is sent, verification/install proceeds unchanged:
   `FW_STATUS:verifying`, `FW_STATUS:installing:100`, `hal_ota_finish()`,
   `hal_ota_commit()`, `FW_INSTALLED:<version>:<build>`, reboot after 1.5 s.
6. Any bad frame, flash write error, timeout, disconnect, lock, low battery or
   verification failure frees the ring, aborts the inactive slot and sends
   `FW_ERROR:<code>`; the running slot and boot selection are never touched.

```mermaid
sequenceDiagram
    autonumber
    participant App as Companion App
    participant Ctrl as Control plane (text)
    participant Dev as OSM firmware
    App->>Ctrl: OSM:FW_BEGIN:<header>
    Ctrl->>Dev: header/policy validation -> prompt
    Dev-->>Ctrl: OSM:FW_STATUS:prompt
    Note over Dev: User taps Install on device
    Dev->>Dev: hal_ota_begin(), allocate window ring
    Dev-->>Ctrl: OSM:FW_READY:2:<max_frame>:<window>:<size>
    loop While off < size (filled window)
        App->>Dev: 0xFE06 [u32 LE offset][raw bytes]
        Dev->>Dev: accept into ring (strict next offset, <= window)
        Dev->>Dev: pump: flash write + SHA-512 (<=16 KiB/tick)
        Dev-->>Ctrl: OSM:FW_ACK:<processed> (4 KiB / 100 ms / final)
    end
    Dev-->>Ctrl: OSM:FW_STATUS:verifying
    Dev->>Dev: hash, Ed25519, descriptor, esp_ota_end, commit
    Dev-->>Ctrl: OSM:FW_INSTALLED:<version>:<build>
```

The error code for malformed binary stream data is `FW_ERROR:bad_frame`.
`FW_ERROR:not_receiving` is returned for a stream frame while no approved
transfer is open. Unrecognized firmware text commands return `FW_ERROR:unknown`;
the Companion App streams only over the binary `0xFE06` data plane.

## 3. Receive ring and app-task ownership

The update engine remains owned by the single app/LVGL task. The ring is
allocated only for the duration of a receive (window bytes, 4–32 KiB from
PSRAM) and freed on completion/error/dismiss. Transport tasks stay thin:

- NimBLE callbacks copy each write (≤244 bytes) into the existing BLE event
  queue as `BLE_EVT_STREAM`; no protocol or flash work runs in NimBLE context.
- TinyUSB owns its 8 KiB CDC RX FIFO; the app loop drains it in bounded
  16 KiB bursts (with TinyUSB refilling asynchronously) so a large-window
  transfer is not throttled to one small FIFO fill per 20 ms tick.
- TCP/BlueZ dispatch complete stream frames directly to the same callback.

Pumping up to 16 KiB per app tick (in 4 KiB writes) keeps the UI loop,
progress redraws, watchdog feeds and cooperative flash slices responsive while
sustaining the flash program rate. The host's window is larger than the pump
budget so incoming bytes overlap flash writes instead of stalling the link
every frame. `hal_ota_write()` still calls `hal_cooperate()` after each write;
the initial block-erase phase is bounded by the image-sized inactive region
(about 3.3 s for the 1.6 MB dev image, under the 5 s Task WDT limit)
and the flash driver yields between erase blocks.

## 4. Compatibility

- Package header, signature, OTA slots, rollback and physical approval rules
  are unchanged.
- Host control protocol v2 uses the four-field `FW_READY:2:...` and binary
  data plane. There is no legacy chunk uploader or two-field `FW_READY`
  fallback; the Companion App and firmware must be deployed together.
- Locked devices stop their host transports (BLE and OSM USB CDC) and are
  unreachable; updates require unlocking and reconnecting. Locking during an
  active prompt/transfer aborts it and sends `FW_ERROR:locked` while the link
  is still up before transport teardown; after an OTA reboot the device boots
  locked when a PIN exists, so the Companion App must wait for unlock and
  reconnect (new BLE advertisement) before continuing. `FW_DENIED:locked`
  remains a handler-level defense-in-depth response.
- Unpairing the requesting host or replacing its connection cancels a
  prompt/preparing/receiving update (`FW_ERROR:disconnected` when the link is
  still up) and hides the update overlay; an installed result is hidden
  without cancelling its scheduled reboot. The UI is never left with a
  blocking error modal after the requesting host is gone.

## 5. Hardware validation (dev board; 0.7.5 current-tree and 0.6.2 snapshot)

Current 0.7.5 validation on dev firmware build `35f7956` (`1,720,352 B` /
`0x1a4020`): host standard all 12 groups, ASan/UBSan in 395.8 s, QEMU
fresh-config 128/128 across 3 boots (app 957,456 B / `0xe9c10`), GCC analyzer
69 simulator + 28 firmware sources with 0 findings; gated hardware
`tests/firmware_features_test.py` 3/3 in 241.38 s,
`tests/firmware_nearby_test.py` 2/2 in 135.67 s,
`tests/usb_composite_hardware_test.py` 6/6 in 93.65 s (USB OTA 1,720,352 B,
`max_frame=1024`, `window=32768`, stream 21.31 s, stream+verify/install
22.24 s, 75.5 KB/s) and two-board `tests/firmware_nearby_dual_test.py` 3/3
in 121.46 s; both boards were left locked with PIN `123456`, no eFuses
burned and production never flashed. Full figures are in `HARDENING.md`.

Sizes and timings in the table below are snapshots of the validated 0.6.2
working tree, not current-tree measurements. The validation used the dev
build (`d1701f8-dirty`, 1,648,592 B / `0x1927d0`, `app_used=1,648,592 B` on
hardware); no eFuses were burned and no production provisioning or flashing
was performed. The earlier locked-transport/screen-off working tree measured
1,653,616 B (`0x193b70`); current-tree hardware test results, including the
locked-boot unlock/reconnect flow after OTA reboots, are recorded in
`HARDENING.md`. The locally built Secure Boot-signed production image (local
signing key) is 1,380,352 B (`0x151000`; 1,376,256 B `0x150000` unsigned +
4 KiB signature), fitting each 2 MB ES3C35P OTA slot with 716,800 B
(`0xaf000`, ~34%) free; a `.osmfw` package adds the 256-byte header
(1,380,608 B total). CI publishes production packages only when repository
update-signing secrets are configured.

| Suite | Result | Measured detail |
|---|---|---|
| `OSM_HARDWARE_OTA_TEST=1 pytest tests/firmware_ota_test.py -v -s` | 1/1 in 701.34 s (11:41) | BLE 4.0 CSR adapter, browser -> bridge -> BLE proxy -> dev board starting on `ota_0` (fw 0.6.2, image 1,648,592 B): transfers 277.7 s and 279.9 s (~5.9 KB/s); slots `ota_0 -> ota_1 -> ota_0`, boot confirmation across an extra reset, reconnect with stored token, rejection/reset/cancel/unpair all passed. |
| `OSM_HARDWARE_USB_TEST=1 pytest tests/usb_composite_hardware_test.py -q -s` | 5/5 in 72.29 s | CDC protocol v2 pairing/auth/TOTP/debug mux, FIDO HID against the auth site (resident + U2F-style), HID keyboard evdev capture, signed USB OTA over `0xFE06` (`max_frame=1024`, `window=32768`, image 1,648,592 B: 20.50 s stream, 21.41 s stream+verify/install, 75.1 KB/s, version 0.6.2 build `usb-hardware`), and composite-CDC debug `CMD:RESET` reply flush/reboot-to-USJ with one-shot flag and lock/data state preserved; leaves board in USJ mode. |
| `OSM_HARDWARE_POWER_FAULT_TEST=1 OSM_HARDWARE_POWER_FAULT_ERASE=1 pytest tests/hardware_power_fault_test.py -q -s` | 10/10 in 360.63 s (6:00; 9 tests without the ERASE gate) | One-shot timeout recovery, cold power-cycle from composite, power cuts mid-OTA over BLE and USB, after final image ACK (verify/commit), after `FW_INSTALLED` before cold boot, persisted PIN cooldown, pairing-prompt loss, TOTP persistence, interrupted in-app factory erase (boot recovery to Setup) and interrupted PBKDF2 PIN setup, then normal Setup/unlock; leaves board provisioned locked PIN `123456`. |
| `OSM_HARDWARE_UI_TEST=1 OSM_HARDWARE_UI_ERASE=1 ... firmware_ui_test.py` | 2/2 in 53.29 s | Hardware PBKDF2 KAT `vectors_ok`/`bench_ok` and 96,000-iteration bench (2,295 ms; hardware KDF ~2.3 s, unlock ~3.1 s), fresh erase/flash/setup, large CSPRNG-scrambled numeric PIN keypad re-shuffle and opaque setup modal, KDF progress, contact gestures, PIN mismatch/busy feedback and lock screen. |
| `OSM_HARDWARE_STORAGE_TEST=1 ... firmware_storage_test.py` | 1/1 in 18.56 s | Reset persistence across locked boot/unlock/delete cycles; leaves board unlocked on Contacts. |
| `OSM_HARDWARE_FEATURES_TEST=1 ... firmware_features_test.py` | 3/3 in 200.42 s | Original Home tiles/edge swipe, Security Key status, Password Manager CRUD, TOTP local add/delete; work-queue clock/Date & Time across reset, Change PIN, persisted timeouts + dim/off/wake, capacity rows/warnings and lock warnings/cooldown/reboot/expiry/unlock recovery; leaves board locked with original PIN/default timeouts restored and temporary data removed. |
| `OSM_HARDWARE_WEBAPP_TEST=1 ... firmware_webapp_test.py` | 1/1 in 45.25 s (0.6.2 snapshot); 33.06 s current tree | Browser pairing approval, TOTP provisioning, message delivery/ACK and unpair over BLE; current-tree test also asserts lock stops transport/SD/BLE, proxy disconnects, browser shows unlock guidance/retains queue, and console unlock + reconnect delivers; leaves board locked, test contact removed, host unpaired, TOTP deleted. |
| `OSM_HARDWARE_RECOVERY_TEST=1 OSM_HARDWARE_RECOVERY_ERASE=1 ... firmware_recovery_test.py` | 2/2 in 104.46 s | Real Task WDT reset (`reset=Task WDT`, `crash_count=1`, `crash_limit=3`), 30 s healthy clear, safe mode after 3 hangs, Retry (`reset=Software, crash_count=0, safe_mode=0`) preserves lock/storage, heap/stack floors; destructive confirmed safe-mode erase reaches fresh Setup with `pin=0, identity=0, locked=0`. Board then re-provisioned by the final UI erase/fresh-setup run. |
| `OSM_HARDWARE_AUTH_SITE_TEST=1 ... auth_site_hardware_test.py` | 3/3 in 57.96 s | Device TOTP code login, BLE FIDO resident + U2F-style flows, CTAP2 Reset. |
| `OSM_HARDWARE_BLE_HID_TEST=1 ... ble_hid_hardware_test.py` | 1/1 in 29.92 s | BLE HOGP keyboard capture from Password Manager. |
| Host suites (final 0.6.2) | Passed | `./dev test standard --no-build` all 12 groups (tooling 25 in 5.35 s, Node 47 in 0.5 s, bridge 7 in 2.58 s, builtin 100 + 33 screenshots in 4.8 s, touch 62 in 194.81 s, storage 20 in 21.97 s, firmware_update 14 in 23.56 s, fuzz 5 in 14.74 s, FIDO2 29 in 31.89 s, E2E 20 in 26.39 s, webui 20.5 s [18 UI flows + 7 TOTP/QR flows + `pwa-webui`], authsite 3 in 2.83 s); `./dev test asan --no-build` passed in 287.8 s (builtin 100, touch/Home 40 in 147.49 s, storage 20 in 29.58 s, 4 critical E2E in 16.67 s, firmware_update 14 in 26.61 s, fuzz 5 in 15.60 s, FIDO2 29 in 38.13 s); extended 120-iteration fuzz soak 5 passed each on seed `0x5eed` (17.27 s normal / 18.08 s ASan/UBSan) and `0xC0FFEE` (17.31 s normal); `./dev firmware qemu-test` 125/125 across 3 boots in 74.5 s (`RESULT:PASS pass=125 fail=0`, app 934,240 B / `0xe4160`, 114,336 B / `0x1bea0` ~10.9% free in its 1 MB factory slot); GCC analyzer 66 simulator + 25 firmware sources, 0 findings. |

Current working-tree host validation: `./dev test standard --no-build` passed
all 12 groups (tooling 25 in 16.0 s, Node 47 in 0.6 s, bridge 7 in 2.6 s,
builtin 100 + 33 screenshots in 4.9 s, touch 62 in 188.0 s, storage 20 in
19.9 s, firmware_update 14 in 22.5 s, fuzz 5 in 14.5 s, FIDO2 29 in 32.1 s,
E2E 20 in 29.5 s, webui 29.3 s, authsite 3 in 4.1 s); `./dev test asan
--no-build` passed in 289.6 s; QEMU 128/128 checks in 121.1 s; GCC analyzer
66 simulator + 25 firmware sources, 0 findings.

Hardware signed OTA rerun on the working tree (`d1701f8-dirty`, locked
transport/SD cutoff): 1/1 passed in 684.09 s (11:24) on the 1,653,760 B
working-tree image (final 1,653,616 B build smoke-tested with 6 lock/unlock
cycles), with transfer+install 278.9 s for `ota_1 -> ota_0` and 278.5 s for
`ota_0 -> ota_1`; after each OTA/extra reset the board booted locked
(`transport=0,sd=0`, BLE stopped), the test reopened the console, unlocked,
waited for the BLE proxy reconnect and completed boot confirmation/HELLO
reconnect/unpair. The 0.6.2 snapshot bench state after UI erase/re-provision
was locked on `LOCK`, PIN `123456`, hosts 0, contacts 0, messages 0,
identity 0 (locked), corrupt 0, failed 0, cooldown 0, microSD mounted, battery
94% / 4.15 V, `crash_count=0`, `safe_mode=0`, `screen_dim_ms=20000`,
`screen_off_ms=60000`, fw 0.6.2 build `d1701f8-dirty`, slot `ota_0`, reset
reason USB; no eFuses burned. On the current build a locked board shows
microSD unmounted (`sd=0`) and transport stopped (`transport=0`), matching
the locked-state cutoff. 0.6.2 snapshot hardware diagnostics: `heap_free=82,711 B`,
`heap_min=50,420 B` (`heap_total=337,091 B`), `psram_free=7,836,368 B` of
`7,891,292 B`, `storage_used=73,728 B` of `2,097,152 B`, task stack-free
marks 448-6,756 B (all >=256 B), `app_used=1,648,592 B`. The bench CSR/BlueZ link was OS-bonded
and full-chip erase removed the board-side bond; recreate the OS bond before
the next BLE test. Production-key/DLE-2M timing and production provisioning
remain pending.
