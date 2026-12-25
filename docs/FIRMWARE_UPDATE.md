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
(about 3.3 s for the current 1.6 MB dev image, under the 5 s Task WDT limit)
and the flash driver yields between erase blocks.

## 4. Compatibility

- Package header, signature, OTA slots, rollback and physical approval rules
  are unchanged.
- Host control protocol v2 uses the four-field `FW_READY:2:...` and binary
  data plane. There is no legacy chunk uploader or two-field `FW_READY`
  fallback; the Companion App and firmware must be deployed together.

## 5. Hardware validation (dev board, final build)

No eFuses were burned and no production provisioning was performed. Final
dev build `0x187070` (1,601,648 B).

| Suite | Result | Measured detail |
|---|---|---|
| `OSM_HARDWARE_OTA_TEST=1 pytest tests/firmware_ota_test.py -v -s` | 1/1 in 410.18 s (6:50) | BLE 4.0 CSR adapter, browser -> bridge -> BLE proxy -> dev board: transfers 143.3 s and 144.9 s (~10.8-10.9 KB/s); negative/reset/boot-confirmation/reconnect/unpair checks passed. |
| `OSM_HARDWARE_USB_TEST=1 pytest tests/usb_composite_hardware_test.py -q -s` | 4/4 in 53.58 s | CDC protocol v2 pairing/auth/TOTP/debug mux, FIDO HID against the auth site (resident + U2F-style), HID keyboard evdev capture, and signed USB OTA over `0xFE06` (`max_frame=1024`, `window=32768`): 19.91 s stream, 20.82 s stream+verify/install (75.1 KB/s). |
| `OSM_HARDWARE_POWER_FAULT_TEST=1 OSM_HARDWARE_POWER_FAULT_ERASE=1 pytest tests/hardware_power_fault_test.py -q -s` | 10/10 in 368.10 s (9 tests without the ERASE gate) | One-shot timeout recovery, cold power-cycle from composite, power cuts mid-OTA over BLE and USB, after final image ACK (verify/commit), after `FW_INSTALLED` before cold boot, persisted PIN cooldown, pairing-prompt loss, TOTP persistence, interrupted in-app factory erase (boot recovery to Setup) and interrupted PIN setup, then normal Setup/unlock. |
| `OSM_HARDWARE_UI_TEST=1 OSM_HARDWARE_UI_ERASE=1 ... firmware_ui_test.py` | 2/2 in 50.15 s | Hardware PBKDF2 KAT/96,000-iteration bench (2,295 ms), fresh erase/flash/setup, large CSPRNG-scrambled numeric PIN keypad re-shuffle and opaque setup modal, KDF progress, contact gestures, PIN mismatch/busy feedback and lock screen. |
| `OSM_HARDWARE_STORAGE_TEST=1 ... firmware_storage_test.py` | 1/1 in 21.01 s | Reset persistence across locked boot/unlock/delete cycles. |
| `OSM_HARDWARE_FEATURES_TEST=1 ... firmware_features_test.py` | 1/1 in 26.04 s | Home tiles/edge swipe, Security Key status, Password Manager CRUD, TOTP local add/delete. |
| `OSM_HARDWARE_WEBAPP_TEST=1 ... firmware_webapp_test.py` | 1/1 in 26.02 s | Browser pairing approval, TOTP provisioning, message delivery/ACK, unpair and locked pairing denial over BLE. |
| `OSM_HARDWARE_RECOVERY_TEST=1 ... firmware_recovery_test.py` | 1/1 in 70.20 s (1 destructive test skipped) | Real Task WDT reset, crash counter/30 s clear, safe mode after 3 hangs, Retry preserves lock/storage, heap/stack floors; gated `OSM_HARDWARE_RECOVERY_ERASE=1` safe-mode erase passed 1/1 in 31.15 s. |
| Host suites on the final build | Passed | `./dev test standard` (tooling 21, Node 43, bridge 7, builtin 100 + 33 screenshots, touch 52, storage 12, firmware_update 14, fuzz 5, FIDO2 18, E2E 20, webui 17 + 7, authsite 3; ~6 min 6 s), `./dev test asan` 264.3 s, extended 120-iteration fuzz soak on seeds `0x5eed`/`0xC0FFEE` (23.31 s/23.45 s normal, 24.90 s ASan), `./dev test qemu` 123/123 in 64.8 s, GCC analyzer 64 simulator + 25 firmware sources 0 findings. |
