# OSM Firmware — ESP32-S3 / ES3C35P (Hosyond 3.5" Touch Board)

ESP-IDF firmware for the Offline Secure Messenger device. It reuses the shared
application, crypto, data, UI and protocol code from `../osm/src` and adds the
board-specific display, touch, flash storage, RNG/log/time/ID/diagnostics HALs
and NimBLE BLE stack. Usage instructions: [`../docs/USER_GUIDE.md`](../docs/USER_GUIDE.md);
system and update diagrams: [`../docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md).

## Hardware

Board: **LCDwiki ES3C35P** (sold on Amazon as *Hosyond ESP32-S3 Touchscreen
Module, 3.5" 320x480 IPS LCD*, ASIN `B0H28X8SQ4`; the Amazon title's
"240x320" is erroneous). Full hardware reference:
<https://github.com/jlmeredith/ES3C35P>.

| Item | Value |
|---|---|
| SoC | ESP32-S3 (QFN56), 240 MHz dual-core, BLE 5.0; runtime CPU configured 80/160 MHz via DFS |
| Power | Automatic light sleep when display off (BLE modem sleep on main XTAL), screen dim/off with touch wake, speaker amp held off |
| Memory | 16 MB QSPI flash, 8 MB octal PSRAM (OPI, 80 MHz) |
| Panel | ST77922, quad SPI, 320x480 native portrait, RGB565, 40 MHz |
| Panel CS / CLK / D0-D3 | GPIO 10 / 12 / 11, 13, 14, 9 |
| Panel reset | tied to EN / CHIP_PU (no GPIO) |
| Backlight | GPIO 41, active HIGH, LEDC PWM 25 kHz |
| Touch | Sitronix ST7123 (TDDI) at I2C `0x55`, SDA 38 / SCL 39, reset GPIO48, INT 47; factory calibrated, no user calibration mode |
| Status LED | WS2812 RGB on GPIO 40 (GRB) |
| USB | Native USB-Serial/JTAG (`303a:1001`, dev default) or USB-OTG composite (`303a:8053`, CDC-ACM + HID keyboard + FIDO HID; dev one-shot / production default), GPIO 19/20 |
| BOOT button | GPIO 0 |
| Battery sense | GPIO 8 (ADC1_CH7), 100K/100K divider from BAT+ (2:1); firmware shows status-bar icon + percent and Diagnostics percent/voltage or not detected; no charger-status signal is connected on the documented pin map |
| microSD | 4-bit SDMMC slot 1: CLK GPIO5, CMD GPIO4, D0 GPIO6, D1 GPIO7, D2 GPIO2, D3 GPIO3; FAT volume at `/sdcard` (encrypted message mirror; user-triggered FAT32 format, LFN heap, no auto-format) |
| Unique ID | ESP32-S3 eFuse base MAC → `OSM-<12 hex>` via `hal_id_esp.c` |
| Clock | Internal RTC + NVS `osmclock` (no battery-backed RTC) |
| Unused by firmware | ES8311 audio (I2C `0x18`), speaker amp GPIO 1 (active LOW), WiFi |

The UI runs **portrait 320x480** (native orientation, no rotation), with
capacitive touch, the shared on-screen keyboard and a dedicated large
CSPRNG-scrambled numeric PIN keypad.

## Layout

```
firmware/
├── CMakeLists.txt
├── sdkconfig.defaults          # target, PSRAM octal, partition table, LVGL, NimBLE, FreeRTOS trace (dev: no fuse burn)
├── sdkconfig.production.defaults # production overlay: eFuse root + Secure Boot v2 + flash encryption + anti-rollback + debug lockdown
├── sdkconfig.qemu.defaults     # headless ESP32-S3 QEMU test profile (UART console, DIO flash, single core)
├── sdkconfig.lptest.defaults   # dev-only low-power bench overlay (disables USJ sleep guard + arms recovery reboot)
├── partitions.csv              # ES3C35P 16 MB dev layout: two 2 MB OTA slots + 2 MB LittleFS
├── partitions_production.csv   # ES3C35P production layout (table at 0x10000, two 2 MB OTA slots + 2 MB LittleFS)
├── partitions_4mb.csv          # reference 4 MB dev layout: two 0x170000 OTA slots + 1 MiB LittleFS (too small for current images)
├── partitions_4mb_production.csv # reference 4 MB production layout (Secure Boot v2 + flash encryption; too small for current images)
├── partitions_qemu.csv         # QEMU 1 MB factory + dual 2 MB OTA + 2 MB LittleFS
├── dependencies.lock           # pinned managed component versions
├── components/osm_board/       # BSP: display, touch, I2C reset, WS2812
└── main/
    ├── main.c                  # app_main (dev: NVS/BSP/display/touch/LED; QEMU: headless LVGL + test runner)
    ├── debug_ui.c/.h           # dev-only USB-Serial/JTAG touch/query console (CONFIG_OSM_DEBUG_UI)
    ├── usb_mode.c/.h           # one-shot/recovering USB-OTG PHY mode, NVS flag, watchdog
    ├── usb_composite.c/.h      # TinyUSB CDC-ACM/HID keyboard/FIDO descriptors + transport slot 4
    ├── qemu_test.c/.h          # ESP32-S3 QEMU firmware tests (boot, crypto, lock, inbox, persistence)
    ├── transport_qemu.c/.h     # in-memory loopback transport harness for QEMU
    ├── hal_storage_flash.c     # LittleFS on "storage" partition + usage stats
    ├── hal_rng_esp.c           # esp_fill_random
    ├── hal_log_esp.c           # ESP_LOGI over USB serial / UART console
    ├── hal_time_esp.c          # esp_timer ticks, internal RTC, NVS osmclock, tz
    ├── hal_id_esp.c            # eFuse base MAC → 6-byte device UID
    ├── hal_secret_esp.c        # device root: eFuse HMAC_UP (prod) or NVS random fallback (dev)
    ├── hal_sd_esp.c            # SDMMC slot 1 mount/FAT32 format + progress, no auto-format (stubbed on QEMU)
    ├── hal_battery_esp.c       # GPIO8/ADC1_CH7 battery sense: curve calibration, 2:1 divider, Li-ion % (stubbed on QEMU)
    ├── hal_power_esp.c         # backlight brightness/panel power, amp shutdown GPIO1, screen PM lock (stubbed on QEMU)
    ├── hal_ota_esp.c           # ESP-IDF OTA slot write/validate/select, rollback confirmation
    ├── low_power.c/.h          # dev-only PM counters/self-test/bench diagnostics (CONFIG_OSM_DEBUG_UI)
    ├── Kconfig.projbuild       # OSM_REQUIRE_EFUSE_ROOT + OSM_QEMU_TEST + OSM_LP_TEST + OSM USB options
    ├── idf_component.yml       # managed esp_tinyusb dependency
    └── hal_diag_esp.c          # reset reason, heap/PSRAM, app/storage flash, tasks
```

Shared sources compiled into main include `data/device.c`,
`data/locked_inbox.c`, `security/lock.c`, `security/secure_storage.c`,
`security/proto_crypto.c`,
`fw_update.c`, `version.c`, `hal/hal_time_util.c`, screens `scr_time.c`,
`scr_hosts.c`, `scr_lock.c`, `scr_diag.c`, `scr_sd.c`, `scr_outbox.c`,
`scr_update.c` in
addition to the common app/UI/crypto/transport files. `hal_ota_esp.c` binds
the shared update engine to the ESP-IDF OTA partition API.

### Display and touch drivers

`osm_board_display.c` drives the ST77922 over QSPI using Espressif's
`esp_lcd_st77922` component with vendor init sequence, RGB colour order,
inversion on, 4-px aligned draw windows, and `esp_lvgl_port` LVGL task. Frame
buffers are 2 x 40 lines internal DMA RAM (~51 KB). The LVGL tick is driven
from the wall-clock `esp_timer_get_time()` callback and the esp_lvgl_port
overflow timer period is 60 s, so LVGL does not wake the CPU at 200 Hz. The
board display API also exposes `osm_board_display_set_power()` (`DISPOFF` /
`DISPON`, GRAM retained). `osm_board_touch.c` uses `esp_lcd_touch_st7123` on
shared I2C (polled).

`osm_board_i2c_init()` pulses touch reset GPIO48 low 10 ms, high 100 ms before
creating I2C bus (controller can hold SDA low in reset).

**Touch calibration:** ST7123 is a factory-calibrated capacitive touch
controller integrated with the TDDI. It reports logical coordinates directly;
driver config sets `x_max=320`, `y_max=480`. There are no user calibration
registers and no calibration UI. On the physical board, verify orientation and
edge coverage with normal touches (e.g. all four corners, on-screen keyboard
callout near edges).

### Power management and screen timeout

- Shared screen manager manages active brightness (5–100%, default 65%,
  persisted as `"brightness"` in `data_device.json` and editable by dragging
  the slider in Device & Hosts), dims after `screen_dim_ms` idle (default
  20 s, persisted in `data_device.json` and editable via Settings SCREEN
  TIMEOUT `dim_timeout_btn` presets 5/10/20/30 s, 1/2/5 min; dim level scales
  with the selected active brightness: `(brightness*15+32)/65` clamped to
  2–15 and always below active), turns the backlight fully off and sends
  panel `DISPOFF` after `screen_off_ms` (default 60 s, persisted; Settings
  `off_timeout_btn` presets 10/20/30 s, 1/2/5/10 min; raising dim at/past off
  bumps off to the next valid preset; both validated 100..86400000 ms with
  off >= dim; invalid/missing saved pairs fall back to 20000/60000; save
  failure shows `Could not save timeout` and keeps previous values), and
  wakes on touch. The first touch while off is consumed by the transparent
  `wake_overlay`; a touch while dimmed wakes and activates the widget.
  Incoming pairing prompts wake the screen. Busy progress overlays and an
  active firmware update refresh activity and suppress timeout transitions
  during PBKDF2, SD and update operations. Screen-off pauses LVGL
  invalidation/refresh (including re-pausing the refresh timer if LVGL's own
  refresh-request event tries to resume it), slows touch polling from 33 ms to
  50 ms and slows app and debug timers from 20/10 ms to 100 ms; status LED is
  cleared and the speaker amp shutdown GPIO1 is driven HIGH (off) after boot.
- CPU power management: `CONFIG_PM_ENABLE=y`, tickless FreeRTOS automatic
  light sleep, DFS max 160 MHz / min 80 MHz, `CONFIG_ESP_PHY_MAC_BB_PD=y`,
  BLE modem sleep Mode 1 using main XTAL as low-power clock (no 32 kHz
  crystal), and `CONFIG_USJ_NO_AUTO_LS_ON_CONNECTION=y` so USB-Serial/JTAG keeps
  working while a host is connected (releases on battery/disconnect). While
  the display is ON/DIM `hal_power_esp.c` holds `ESP_PM_NO_LIGHT_SLEEP` so LEDC
  backlight PWM and APB stay stable; it releases the lock when the display is
  fully off, allowing automatic light sleep between 50 ms touch polls (and BLE
  events). `PM_SLP_DISABLE_GPIO`/`ESP_SLEEP_GPIO_RESET_WORKAROUND` are disabled
  so QSPI, backlight, SD, I2C, amp and LED pins do not float during light sleep.
- BLE cadence: 150-250 ms advertising when no connection exists, 500-750 ms
  when a host is connected, and an 80-120 ms connection interval requested on
  each connection (`ble_gap_update_params`) to reduce radio/CPU wakeups.
  During an active signed firmware transfer `transport_set_fast_link()` asks
  for a 7.5 ms interval and requests LE 2M PHY; both are best-effort
  (BLE 4.0 centrals stay on 1M PHY and accept the faster interval), and
  failure/cancel restores the 80-120 ms interval. NimBLE requests Data Length
  Extension on connection establishment; newer centrals negotiate it
  automatically while BLE 4.0 centrals ignore it.
  `CONFIG_BT_NIMBLE_ATT_PREFERRED_MTU=247` lets capable centrals negotiate a
  247-byte ATT MTU (the shared protocol fragments at 200 bytes).
- **Low-power bench diagnostics (dev builds only):** `low_power.c` registers
  PM light-sleep callbacks when `CONFIG_PM_LIGHT_SLEEP_CALLBACKS` is set and
  exposes `CMD:PM:STATS`, `CMD:PM:RAW`, `CMD:LP:STATS`, `CMD:LP:RESET`,
  `CMD:LP:TEST:<off_ms>`, `CMD:LP:RESULT`, `CMD:LP:CLEAR` (plus `CMD:FW_STATE`)
  for hardware duty-cycle measurements. `sdkconfig.lptest.defaults` is a
  bench-only overlay that disables `CONFIG_USJ_NO_AUTO_LS_ON_CONNECTION` so
  automatic light sleep can be observed while USB is attached and arms a
  recovery reboot timer (`CONFIG_OSM_LP_TEST`). The overlay is never used for
  normal/dev/production images; after bench tests that disable the USJ guard,
  a physical USB replug may be required if the USB-Serial/JTAG link does not
  recover. Production and QEMU profiles compile out these diagnostics and
  disable PM profiling/callbacks.
- True deep sleep is intentionally not used: touch INT is GPIO47 (not an RTC
  GPIO, so it cannot wake from deep sleep), deep sleep drops BLE and
  locked-inbox reception, and reset-on-wake would break touch-to-wake UX.
  Screen-off automatic light sleep gives the battery savings while preserving
  touch wake and BLE connectivity.

### BLE stack (NimBLE)

`osm/src/transport/transport_ble_nimble.c` implements the same GATT service
and fragmentation protocol as the simulator BlueZ backend and web app:

| UUID | Characteristic | Properties |
|---|---|---|
| `0000fe00-…` | OSM service | primary |
| `0000fe02-…` | TX | Notify (OSM → host) |
| `0000fe03-…` | RX | Write / Write Without Response (host → OSM) |
| `0000fe04-…` | STATUS | Read (connected client count) |
| `0000fe05-…` | INFO | Read (current device name) |
| `0000fe06-…` | FW stream | Write / Write Without Response (binary firmware data plane) |

- Up to 4 concurrent BLE connections (`CONFIG_BT_NIMBLE_MAX_CONNECTIONS=4`);
  up to 8 paired host records persisted in LittleFS. Advertising interval is
  150-250 ms with no connection and 500-750 ms while a host is connected;
  each new connection requests an 80-120 ms connection interval
  (`ble_gap_update_params`) to reduce radio/CPU wakeups; active firmware
  transfers switch that connection to 7.5 ms and prefer LE 2M PHY when the
  central supports it. Older BLE 4.0 centrals (tested with a CSR 4.0 USB
  adapter) reject 2M PHY and continue on 1M at the faster interval; the binary
  update stream avoids base64 and per-chunk waits, while newer centrals can
  combine fast interval, 2M PHY and Data Length Extension for much higher
  throughput. The firmware stream characteristic accepts ATT-MTU-sized writes
  (up to 244 B at MTU 247, 8 KiB window; 200 B/4 KiB at MTU 203–246).
- Advertising includes 128-bit service UUID + up to 8-char name; full device
  name in scan response. Advertising continues while free connection slots
  exist (slower when a companion is already connected). INFO returns current
  name after rename.
- Modem sleep (Mode 1, main XTAL low-power clock + main XTAL powered during
  light sleep) runs with automatic light sleep when the display is off and no
  USB host is connected.
- NimBLE host callbacks enqueue events/fragments; `transport_poll()` drains
  them on LVGL task so all app/UI/storage access stays single-threaded. The
  NimBLE host task subscribes to the Task WDT and arms a 2 s periodic
  `ble_npl_callout` on the default event queue that feeds the slot only while
  the event loop runs, so a blocked host task resets instead of leaving BLE
  wedged.
  `CONFIG_BT_NIMBLE_MSYS_1_BLOCK_COUNT=48` (48 x 256-byte mbufs) provides
  headroom for burst notification sets: each 200-byte ATT notification needs
  a data mbuf plus an ATT header mbuf, and a 6-fragment diagnostics response
  can otherwise exhaust the default 12-block pool on a slow BLE 4.0 link.
  `transport_send_raw` logs the remaining free count and NimBLE rc if a
  notification allocation/TX still fails.
- Connection acceptance tolerates NimBLE reporting a nonzero `connect.status`
  (observed `0x1a`, unsupported remote feature during the optional peer
  feature read) when `ble_gap_conn_find()` confirms the ACL link is active;
  some centrals (e.g. older CSR/BlueZ stacks) otherwise fail to establish any
  GATT session even though the link is up.
- A client counts as connected after subscribing to TX **and** negotiating ATT
  MTU >= 203 (central OS stack handles MTU negotiation; BLE central role is
  disabled in firmware so no gattc MTU call). Fragments exceeding MTU-3 are
  refused.
- GAP connect/subscribe/MTU/GATT callbacks may arrive in any order (cached
  GATT handles on the central can trigger MTU or TX subscribe before NimBLE's
  delayed `BLE_GAP_EVENT_CONNECT`). Slots are allocated on first sight of the
  connection handle; an RX write queues the transport connect event before
  its fragment so early requests are not dropped. If `PAIR_OK2` cannot be sent,
  the in-memory host record is rolled back, the pair prompt stays retryable
  with an error hint, and nothing is persisted to LittleFS.
- Pending key exchange: adding a contact stores its own key and queues
  `OSM:KEY:<name>:<pubkey>` in the encrypted outbox. `PENDING_SENT` contacts
  are re-ensured on pairing/HELLO/unlock and have a **Resend key** action on
  the Key Exchange screen; the web app processes notifications strictly in
  arrival order (PAIR_OK2 before a queued key) and dedupes cards by message ID.
- Security: NimBLE enables LE Secure Connections (`sm_sc=1`, legacy pairing
  fallback), persistent bonds (`CONFIG_BT_NIMBLE_NVS_PERSIST=y`,
  `MAX_BONDS=8`, `MAX_CCCDS=24`, SM level 2). HOGP keyboard (`0x1812`) and
  FIDO GATT (`0xFFFD`) require a bonded encrypted link before accepting
  writes/notifications; hosts without a BlueZ/OS pairing agent cannot use
  keyboard/FIDO services. OSM GATT (`0xFE00`) accepts unbonded links and uses
  protocol v2 application-layer encryption/authentication.
- Protocol v2: new hosts send `OSM:PAIR2` with an ephemeral P-256 public key;
  after touchscreen approval the device returns `OSM:PAIR_OK2` with
  `token:totp_key` AES-256-GCM encrypted under the ECDH-derived key.
  Reconnects use `OSM:AUTH_REQ` → 10-second nonce challenge →
  HMAC-SHA256 `OSM:AUTH_RESPONSE` → `OSM:HELLO_OK2` with an encrypted TOTP
  key grant. Host records require valid token and TOTP key fields. Only
  authenticated hosts can send
  messages/keys/clock/diag/TOTP; outbound envelopes route only to the active
  host. While locked, pairing is denied with `OSM:PAIR_DENIED:locked`,
  `OSM:TIME`/`OSM:DIAG_REQ` still work, and `OSM:MSG`/`OSM:KEY` are buffered
  in the encrypted device-tier locked inbox (max 32) for processing after PIN
  unlock.
- Status LED: blue = idle, green = authenticated/connected host, amber =
  pending keys, purple = locked, orange = storage error, red = storage full.
- Tap semantics: `ui_touch_guard_attach()` (`osm/src/screens/ui_common.c`)
  hooks pointer indevs (real touch, desktop mouse and synthetic debug/test
  input) and blocks `CLICKED`/`SHORT_CLICKED` unless release lands on the
  pressed widget within a 12 px tap slop. Swipes/drags starting on a button
  do not trigger it; small finger jitter still taps. Contact row
  press/swipe/long-press handlers are unchanged.

### USB-OTG composite transport

The same firmware includes a TinyUSB composite device (`esp_tinyusb` /
`espressif__tinyusb`, VID:PID `303a:8053`) on the shared native USB PHY:
CDC-ACM OSM protocol, a boot HID keyboard and a 64-byte FIDO HID interface.
`usb_composite.c` registers a custom descriptor set and callbacks; CDC frames
use `[u32 len BE][u16 uuid BE][payload]` and feed the shared transport as
client slot 4 (4 BLE slots + USB). Control envelopes use logical UUID `0xFE03`;
binary firmware frames use `0xFE06` and are passed straight to the update
engine without generic reassembly. The CDC receive path drains up to 16 KiB per
app poll (TinyUSB refills its FIFO from the USB task) and advertises 1 KiB
stream frames / 32 KiB window. FIDO OUT reports queue to the app task for
`fido_hid_on_report`; keyboard reports use the same ASCII→HID map as BLE via
`hal_hid_esp.c` (both sinks are written when both are ready).

Dev builds keep USB-Serial/JTAG as the default boot mode. Arming the one-shot
NVS flag and resetting (`python3 tools/osm_dev/usb_mode.py arm --seconds 300
--yes`, debug console `CMD:USB_OTG:300`) makes early boot consume the flag,
mux the internal FSLS PHY to USB-OTG, install TinyUSB and hold a
NO_LIGHT_SLEEP lock (ESP32-S3 cannot reliably wake light sleep on USB
resume). One-shot mode auto-reboots to USB-Serial/JTAG on host inactivity
timeout or reset. Production sets `CONFIG_OSM_USB_OTG_DEFAULT_ON=y`;
`CONFIG_OSM_USB_OTG` is disabled in QEMU (no USB-OTG model). Dev builds can
multiplex the line-oriented `CMD:` debug console on the same CDC stream
(protocol frames start with length byte `0x00`, printable ASCII lines are
debug commands); production compiles this out. See
[`../docs/USB_OTG_COMPOSITE.md`](../docs/USB_OTG_COMPOSITE.md).

### Signed BLE firmware updates

Firmware updates are initiated by the Companion web app over BLE (or the
local TCP bridge) into the inactive OTA slot; the device always requires
physical confirmation on its touchscreen.

- **Package format (`.osmfw`):** 256-byte header + raw ESP32-S3 app image.
  Header: magic `OSMFW1\0\0`, version 1, image size, minimum security version,
  flags (0), board id, version, build id, image SHA-512, reserved, and a
  64-byte Ed25519 signature over `SHA-512(header[0:192] || image)`. Header
  metadata is printable ASCII, NUL padded and covered by the signature.
- **Keys:** development builds embed the checked-in development update public
  key (`tools/osm_dev/dev_fw_signing_key.hex` signs local packages); production
  builds (`OSM_FW_USE_PROD_KEY`, enabled by `CONFIG_OSM_REQUIRE_EFUSE_ROOT`)
  embed only the production public key table in
  `osm/src/fw_update_pubkey.h`. Verification tries each trusted key in the
  table, allowing bridge releases for rotation: ship old+new public keys
  signed by the old key, switch release signing to the new key, then remove
  the old key in a later cleanup release (package header v1 is unchanged).
  The production private seed is kept out of git (local
  `~/.config/osm/fw_prod_signing_key.hex`, CI secret `OSM_FW_SIGNING_KEY`).
  Tools: `tools/osm_dev/fw_pack.py` (`pack`, `keygen`, `inspect`) and
  `tools/ci/pack_firmware.py` for release builds (`pack_firmware.py` reads
  and validates the image once, enforces the 2 MB dev ES3C35P / 2 MB
  production (`0x200000` each) OTA slot limits, and verifies the signing seed
  matches the built-in or `--update-keys-file` trust table). Local production
  build/sign/package were validated with a local signing key (signed image
  1,511,424 B / `0x171000`, `.osmfw` package 1,511,680 B; not flashed, no
  eFuses burned); CI publishes production assets only when repository signing
  secrets are configured. Self-owned builds replace the key table
  at configure time with `OSM_FW_UPDATE_KEYS_FILE` or `./dev firmware build
  --update-keys-file PATH` (up to 8 `label=64-hex` lines via
  `tools/ci/gen_update_keys.py`; diagnostics report `update_key: "custom"`);
  see [`../docs/OWNERSHIP.md`](../docs/OWNERSHIP.md). Production profile
  configure/build fails unless the hardened production flags (eFuse root,
  Secure Boot v2, release flash encryption, anti-rollback, matching secure
  version, ROM download disable, debug UI off, serial console/log output off
  and stack protection) are enabled.
- **Protocol:** control stays on the text envelopes; image data uses the
  dedicated binary `0xFE06` data plane. Host sends
  `OSM:FW_BEGIN:<header_b64url>`; device validates the header
  (magic/version/flags/board/image size within OTA slot/security version),
  shows a confirmation prompt with host, version, build, board and size, and
  replies `OSM:FW_STATUS:prompt`. After the user taps Install it replies
  `OSM:FW_STATUS:preparing`, then on the next app tick opens the inactive OTA
  slot with `hal_ota_begin()` (block-erasing the image-sized inactive region
  up front), allocates the receive window and replies
  `OSM:FW_READY:2:<max_frame>:<window>:<image_size>`. Host sends unfragmented
  binary frames `[u32 LE offset][raw image bytes]` (≤ negotiated `max_frame`)
  keeping at most `window` bytes in flight beyond the last cumulative durable
  ACK; the image-sized inactive region is block-erased up front and the app
  loop pumps the ring into it in 4 KiB writes (≤16 KiB/tick), streams SHA-512,
  retains the first 288 image bytes, updates
  whole-KB progress (`%u KB of %u KB`) and sends `OSM:FW_ACK:<processed>`
  every 4 KiB / 100 ms / at completion. See
  [`../docs/FIRMWARE_UPDATE.md`](../docs/FIRMWARE_UPDATE.md). The device
  replies `OSM:FW_DENIED:<reason>` for rejections/cancellations (`locked`,
  `busy`, `board`, `security`, `size`, `format`, `unsupported`, `user`,
  `cancelled`) and `OSM:FW_ERROR:<code>` for transfer/verification/install
  failures (`hash_mismatch`, `bad_signature`, `bad_image`, `bad_frame`,
  `ota_failed`, `low_battery`, `timeout`, `disconnected`, `aborted`, `locked`,
  `not_receiving`, `unknown`). The Companion App streams only over the binary
  `0xFE06` data plane. `OSM:FW_ABORT` cancels
  a prompt/transfer; progress messages are `OSM:FW_STATUS:verifying`,
  `OSM:FW_STATUS:installing:100` and `OSM:FW_INSTALLED:<version>:<build>`.
  Only the initiating authenticated host can drive a session; other hosts are
  ignored and same-host concurrent requests get `busy`. Pairing is denied with
  `PAIR_DENIED:busy` while an update is active; firmware messages while
  locked are denied with `FW_DENIED:locked`. Prompt timeout 120 s, receive
  timeout 30 s, absolute transfer deadline 15 min; the 30 s receive timeout
  aborts a stalled link, while the longer absolute budget lets a full signed
  image finish on low-throughput BLE 4.0 links (modern DLE/2M and USB finish
  much sooner). During an active transfer the device requests the faster
  interval and 2M PHY; on failure, cancellation, lock or timeout it restores
  the low-power interval before aborting the open OTA handle without touching
  boot selection (locking during the installed reboot timer keeps the
  scheduled restart).
- **Verification & install (no microSD required):** after the full image is
  received, the device checks SHA-512 against the header, verifies the Ed25519
  signature against every trusted key in `OSM_FW_UPDATE_KEYS`, checks the ESP
  app descriptor (magic `0xABCD5432`, project `osm_firmware`, version matches
  header, secure version matches — production requires exact equality; dev
  allows descriptor 0 because dev builds burn no anti-rollback fuses), then
  calls `hal_ota_finish()` (`esp_ota_end` image validation) and only on
  success `hal_ota_commit()` (`esp_ota_set_boot_partition`). The device reboots
  after 1.5 s; failed hash/signature/descriptor/write/finish/commit never
  changes the active boot slot. The update path does not require a microSD
  card (microSD remains optional for the encrypted message-history mirror).
- **A/B slots & rollback:** `partitions.csv` / `partitions_production.csv`
  provide two 2 MB OTA slots, so the current firmware keeps running until a
  verified image is written to the other slot. `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`
  makes the new image pending on first boot; `app_init()` calls
  `hal_ota_boot_complete()` (`esp_ota_mark_app_valid_cancel_rollback()`) only
  after the app/UI/storage initialization completes, otherwise the bootloader
  rolls back to the previous slot. The ESP image itself is validated by
  `esp_ota_end` and Secure Boot v2 on production devices.
- **Anti-rollback:** `SECURITY_VERSION` (repo root) is compiled into the app as
  `OSM_APP_SECURE_VERSION` and must be bumped for security releases. Devices
  reject update packages whose header `secure_version` is lower; production
  builds additionally enable `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK=y` with
  `CONFIG_BOOTLOADER_APP_SECURE_VERSION` matching `SECURITY_VERSION` (compile
  error in `hal_ota_esp.c` if they diverge), so the bootloader/eFuse counter
  rejects lower-version images as well. A signed package's header version must
  match its embedded app descriptor (production exact match; dev descriptor 0
  allowed).
- **Dual flash layouts:** the 16 MB ES3C35P uses two 2 MB OTA slots (`0x20000`
  and `0x220000`) with LittleFS still at `0x420000` (existing data survives
  the layout migration). Production builds use
  `CONFIG_COMPILER_OPTIMIZATION_SIZE=y` and `TINYUSB_DEBUG_LEVEL=0`: the
  locally built signed Secure Boot production image is 1,511,424 B (`0x171000`;
  1,507,328 B / `0x170000` unsigned plus 4 KiB signature), leaving `0x8f000`
  B (585,728 B / ~28%) free in each 2 MB ES3C35P slot. The current dev image
  is 1,639,424 B (`0x190400`), leaving `0x6fc00` B (457,728 B / ~22%) free in
  each 2 MB slot. The optional 4 MB ESP32-S3FH4R2 layout has two `0x170000`
  (1.4375 MiB) OTA slots at `0x20000`/`0x190000` and 1 MiB LittleFS at
  `0x300000`, but it is too small for both current images without trimming
  or partition changes: the dev image exceeds a slot by `0x20400` (132,096 B),
  and the unsigned production image exactly fills a slot while the signed
  image exceeds it by 4 KiB.
  Updates stream directly into the inactive OTA slot; no microSD
  card, free-space check, or staging file is required. The active slot remains
  unchanged until commit; an aborted transfer leaves the previous firmware
  bootable and consumes only writes already performed in the inactive slot.
- **Boot confirmation:** `app_init()` calls `hal_ota_boot_complete()` only if
  critical storage/root-key/lock initialization succeeded (`!storage_error`
  and `!lock_is_corrupt()`); otherwise the bootloader rolls back. Updates are
  refused if the running image is still `ESP_OTA_IMG_PENDING_VERIFY`.

### Storage, PIN lock and encrypted microSD

LittleFS on the 2 MB `storage` partition (`0x420000`, 4 KB blocks) via
`esp_partition_read/write/erase_range`; auto-formatted only when the partition
is blank/erased or an NVS `osmfmt/format_pending` marker proves an interrupted
first-boot format, while a corrupt non-blank partition without that marker
fails closed without formatting. The marker is written before `lfs_format()`
and cleared only after the post-format mount succeeds; block callbacks and
erase/verify loops cooperatively yield to avoid starving watchdogs. Every file
is an authenticated chunked XSalsa20-Poly1305 `OSM2` blob (32-byte header,
4096-byte plaintext chunks sealed with `salt || chunk index` nonces, total
length authenticated in every chunk, temp+rename writes, zeroed buffers):

| File | Tier | Contents |
|---|---|---|
| `data_identity.json`, `data_contacts.json`, `data_messages.json`, `data_outbox.json`, `data_pending_keys.json`, `data_passwords.json`, `data_totp.json`, `data_fido.dat`, `data_fido_counters.dat`, `data_fido_pin.dat` | Vault (`K_vault`) | Identity keypair, contacts, messages (optional `"ch"` 32-hex ciphertext digest for replay dedupe), outbound queue (host target), pending keys, encrypted Password Manager entries, TOTP authenticator entries, FIDO2/U2F credentials + separate signature-counter overlay + independent FIDO PIN verifier/retry state |
| `data_device.json`, `data_hosts.json`, `data_lock.json`, `data_locked_inbox.json` | Device (`K_device`) | Device ID/name/active host + brightness/screen timeout settings, paired hosts/tokens, PIN wrap config + auto-lock + failed counter, queued ciphertext envelopes received while locked |

- **Key hierarchy:** device root from `hal_secret_esp.c` derives `K_device`;
  PIN-derived PBKDF2-HMAC-SHA512 key (16-byte salt, 96,000 iterations, 6–12
  numeric digits) combined with device root wraps a random 32-byte `K_vault`
  via XSalsa20-Poly1305 (`data_lock.json`). Locking wipes vault data/keys from
  RAM, clears UI text, and shows the lock screen. Unlock reloads vault files
  and processes the locked inbox. Wrong PINs increment a persisted counter;
  five failures start a 30 s cooldown doubling per extra failure up to 5 min,
  and `lock_init()` re-arms the computed cooldown from the persisted failed
  count on boot (so power-cycling cannot clear the lockout). Auto-lock defaults
  to 5 min (cycle 5/15/1 min/Off, Lock now and Change PIN in Device & Hosts →
  Settings). Change PIN verifies the current PIN under the same failure/
  cooldown rules (an internal KDF derivation failure returns an error without
  counting an attempt, matching unlock), rewraps the existing `K_vault` with a
  fresh salt/nonce at `max(96,000, stored_iterations)` and restores the prior
  lock config on save failure; success resets failures and keeps vault
  data/hosts/SD mirror. The
  lock screen shows failed-attempt warnings (`lock_attempt_warning`) and a
  live one-second cooldown countdown (`Too many attempts. Wait Ns`) from boot
  without changing the persisted counter/cooldown rules. Firmware boots
  locked once a PIN exists. The 96,000-iteration KDF uses the
  ESP32-S3 SHA accelerator (~2.3 s) with busy progress UI and cooperative
  yields every 128-iteration block; unlock takes about 3.1 s end-to-end
  including vault loading. Digit-only PIN fields (Setup and Lock) open a
  dedicated large 3x4 numeric keypad with Backspace/Enter and no letters or
  mode keys; the ten digits are shuffled with CSPRNG randomness on every
  keypad open or field switch to spread smudges, and the Setup PIN modal has
  an opaque backdrop so the Setup screen cannot show through. See the
  threat-model notes in `docs/PRODUCTION_PROVISIONING.md` for
  PIN-strength/offline-attack considerations.
- **Durable ACK/storage ordering:** `messages_save`, `contacts_save`,
  `locked_inbox_save`, `app_pending_keys_save`, `app_outbox_save`,
  `hosts_save`, `device_save` and `identity_save` return persistence success.
  `on_ca_message()` ACKs an inbound `OSM:MSG`/`OSM:KEY`/locked-inbox envelope
  only after its save succeeds; on failure the RAM state is kept or rolled
  back and the envelope returns no ACK so the host retries. Duplicate
  ciphertext/pending-key retries re-save before ACKing. Pairing persists the
  host record before sending `PAIR_OK2` (rolling back on delivery failure);
  unpair removes/persists before
  notifying and restores the exact host array on failure; outbox ACK/drop
  removals reload from disk on save failure; send history persists before
  outbox/send with rollback to the draft on failure; contact delete persists
  message/outbox removals before the contact record.
- **Corrupt-load fail-closed/recovery:** vault loaders treat unreadable,
  malformed or tampered files as corruption instead of empty state. A valid
  microSD message mirror can repair corrupt internal history; with no valid
  mirror `app_load_vault()` fails closed and preserves the files. Corrupt lock
  config or vault/storage load failure locks the device and hides PIN entry;
  the lock screen shows **Erase and recover** (`app_recovery_erase()`) behind
  an explicit confirmation modal. Confirming runs `hal_storage_erase_all()`
  (mounted or unmounted storage), wipes RAM/UI/keys and restarts to Setup.
  A corrupt device-tier locked inbox refuses overwrite while locked, then is
  discarded with a log after a valid PIN unlock so the vault stays usable.
- **Erase all data (release):** Device & Hosts → Settings → RESET shows a red
  `Erase all data` button (hidden unless a PIN exists and the vault is ready).
  Confirming the warning modal runs `app_factory_erase()` only when unlocked
  with a ready vault and no firmware update active; it calls
  `hal_storage_erase_all()` (stage NVS `osmstore/erase_pending` marker,
  unmount LittleFS when mounted, erase in 64 KB cooperative slices, verify the
  entire 2 MB `storage` partition is all `0xFF`, then retry
  `nvs_flash_erase()` last so dev NVS root/clock and the marker are removed).
  A marker left by a failed/interrupted erase makes
  `hal_storage_boot_recover()` finish and verify the erase on the next boot
  before LittleFS mounts; if recovery fails, `main.c` retries and restarts
  rather than continuing into a broken state. Partial failures fail closed and
  restart rather than leaving the app unlocked with dead storage. On success it sets
  `g_app.factory_erased` so `app_deinit()` skips saves, stops transport and
  clears sessions, wipes RAM/UI text and outbox/hosts/locked inbox/device ID/
  name/vault, zeroizes static storage/lock keys, unmounts microSD and calls
  `hal_ota_reboot()` (`esp_restart()`). The device boots fresh Setup with a
  new identity/PIN and empty data (the hardware-derived device ID stays the
  same); burned eFuse HMAC_UP/Secure Boot/flash-encryption keys and the
  microSD card are untouched (erase/format the card separately from the
  microSD menu).
- **Device root on firmware:** production builds use an eFuse key block with
  purpose `HMAC_UP` and `esp_hmac_calculate()` over `osm-device-root-v1`.
  Development/default builds burn **no fuses** and store a random root key in
  NVS namespace `osmdev` key `root`. `CONFIG_OSM_REQUIRE_EFUSE_ROOT` makes the
  production build reject the NVS fallback and fail closed when no HMAC_UP
  block exists; a provisioned HMAC_UP block whose HMAC call fails, or a
  corrupt/wrong-sized NVS dev root, also fails closed without generating a new
  root (see `main/Kconfig.projbuild`, `sdkconfig.production.defaults`).
- **microSD (`hal_sd_esp.c`):** optional, card never required (firmware updates
  stream directly to the OTA slot and do not use it). Mounts an
  existing FAT volume on SDMMC slot 1 (4-bit, pins in `osm_board_pins.h`) at
  `/sdcard` with `format_if_mount_failed=false`; FatFs LFN heap is enabled
  (`CONFIG_FATFS_LFN_HEAP=y`) for `osm_messages.dat`, and a 2 KiB internal
  DMA bounce buffer allocated once at boot keeps later SD mounts/transfers
  working with `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=0`. The microSD card is
  not erased by Settings → Erase all data; use its menu or discard it
  separately. The X-ray style SD
  menu (`scr_sd.c`, microSD Card row on the Device tab of Device & Hosts) shows status/usage;
  the Outbox screen (`scr_outbox.c`, Device tab row or `status_outbox_badge`
  tap) lists queued encrypted envelopes with recipient/size/target-host
  metadata and offers a confirmed per-envelope drop without exposing payload
  text;
  allows Mount/Remount (syncs current history to the card), safe Eject
  (history stays internal), and destructive Format (explicit erases-ALL
  confirmation modal, step-by-step busy progress). `hal_sd_format()` probes
  the card, creates a partition table and explicitly formats FAT32 (cluster
  size selected for capacity) via FatFs `f_fdisk`/`f_mkfs` with a
  progress-aware diskio wrapper, then remounts and copies the current history.
  Internal encrypted history is always written first and remains authoritative
  in RAM; `messages_save()` writes internal + SD mirror, `messages_load()`
  selects the newest authenticated revision and immediately syncs a newer SD
  archive back into internal storage, and ejecting/removing the card never
  loses internal history. No identity/keys/host data are stored on SD; card
  removal/swap does not unlock anything.
- **Production provisioning:** see
  [`../docs/PRODUCTION_PROVISIONING.md`](../docs/PRODUCTION_PROVISIONING.md)
  for eFuse block planning, HMAC_UP burn, Secure Boot v2, flash-encryption
  release mode, debug/download lockdown and acceptance tests. Never burn
  fuses on development boards.

### Reliability, watchdog and crash recovery

- `CONFIG_ESP_TASK_WDT_EN=y`, `INIT=y`, 5 s timeout, `CONFIG_ESP_TASK_WDT_PANIC=y`
  and idle checks on CPU0/CPU1 reset on hangs; Interrupt WDT is 800 ms and the
  bootloader RTC WDT is 9 s. The LVGL/app task subscribes at runtime, the
  normal boot main task subscribes during initialization (unsubscribed before
  its 300 s sleep loop), and the NimBLE host task subscribes with a 2 s
  `ble_npl_callout` on its default event queue that feeds only while the host
  loop runs; `hal_wdt_feed()` also runs at tick/slice progress points.
- GCC stack-canary protection is enabled in dev, QEMU and production builds
  (`CONFIG_COMPILER_STACK_CHECK_MODE_NORM=y`); FreeRTOS task stack high-water
  marks are reported in diagnostics.
- Persistent boot guard (`osm/src/hal/hal_boot_guard.h`,
  `firmware/main/hal_boot_guard_esp.c`): NVS namespace `osmcrash` key `count`
  increments on consecutive abnormal reset reasons (panic, Int/Task/RTC WDT,
  CPU lockup, power glitch), clears on normal reset reasons, and clears after
  30 s healthy uptime (`hal_boot_guard_mark_stable()` from
  `app_transport_poll()`). At 3 the app enters a minimal safe screen
  (`osm/src/screens/scr_safe.c`) before storage/root/BLE initialization:
  **Retry boot** clears the count and restarts; **Erase all data** confirms
  then runs `hal_storage_erase_all()` (marker + reboot recovery; microSD and
  eFuse keys untouched). Desktop tests inject safe mode with
  `OSM_SIM_SAFE_MODE=1`.
- `osm/src/hal/hal_coop.h` + `firmware/main/hal_coop_esp.c` provide
  cooperative slicing: `hal_cooperate()` yields one tick at most every ~50 ms
  and resets only the calling subscribed task. Slices cover PBKDF2 per
  128-iteration block, OSM2 read/write per 4 KB chunk, LittleFS block
  callbacks, 64 KB flash erase/verify slices, OTA begin/end validation and
  write slices, SD format writes independent of progress percent, JSON parse/serialize loops
  and a 24-fragment BLE RX drain cap per 20 ms poll. Desktop builds use
  no-op stubs (`hal_coop_posix.c`).
- NVS initialization erases only for `ESP_ERR_NVS_NO_FREE_PAGES` /
  `ESP_ERR_NVS_NEW_VERSION_FOUND`; other failures retry/restart without
  blindly discarding the device root or erase/format markers. Full design and
  residual gaps are in [`../docs/HARDENING.md`](../docs/HARDENING.md).

### Clock

No battery-backed RTC. `hal_time_esp.c` uses ESP32-S3 internal RTC
(`time()`/`settimeofday()`); last set UTC epoch and local UTC offset persist in
NVS namespace `osmclock` immediately on set and every 15 minutes from
`hal_time_tick()` (called by `app_transport_poll()`), restored at boot.
Timezone conversion is in shared `osm/src/hal/hal_time_util.c` using stored
offset, no `TZ` dependency.

- Before clock is set: status bar `--:--`, Date & Time "Clock not set".
- Web Companion sends `OSM:TIME:<epoch>:<tz_minutes>` automatically after
  pairing/reconnect; validates 2000-2099 and -840..+840.
- On-device Date & Time: tap status-bar clock or Home tile (which shows
  12-hour `H:MM AM/PM`), enter 12-hour `H:MM` (hour 1-12 with one or two digits, two minute digits),
  toggle **AM/PM** (`time_ampm_btn`), and enter `YYYY-MM-DD` on the numeric
  keyboard; Save validates hour/minute/calendar date 2000-2099 and shows
  `Clock updated`; Back returns to origin. An unsaved edit (typed text or
  AM/PM toggle, even with the keyboard hidden) sets `s_time_dirty` and blocks
  host `OSM:TIME` from refreshing the fields; Save applies the edited time
  while leaving and reopening picks up the synced clock.
- The desktop simulator persists its host-time offset/timezone override in
  `device_clock.json` (atomic temp+rename; malformed/out-of-range JSON is
  ignored on load and save failures log without changing the in-memory clock).
- Messages/contacts use device clock; status bar, Home clock tile, lock
  screen, Date & Time display, conversation bubbles and Inbox all use the
  shared 12-hour `H:MM AM/PM` formatter, and inbox sorts by timestamp.

### Identity, naming and diagnostics

- Device ID from eFuse base MAC (`esp_read_mac(out, ESP_MAC_BASE)`) formatted
  `OSM-AABBCCDDEEFF`; persists naturally across reflashes/resets. Device name,
  active brightness (`brightness` 5–100, default 65) and persisted screen
  timeouts (`screen_dim_ms`/`screen_off_ms`, defaults 20000/60000) are saved
  in `data_device.json`; invalid persisted values fall back to defaults.
  Rename broadcasts `OSM:DEV_NAME` and updates BLE INFO/status bar.
- `version.c`: version from repo `VERSION` (`0.6.0`), git short hash + `-dirty`
  from CMake `OSM_BUILD_ID`, `OSM_BUILD_DATE` (commit/`SOURCE_DATE_EPOCH`
  in reproducible production builds, otherwise `__DATE__ " " __TIME__`);
  security version from `SECURITY_VERSION` (`OSM_APP_SECURE_VERSION`).
- `OSM:DIAG` also includes `battery_valid`, `battery_pct`, `battery_mv`,
  `screen` (`on`/`dim`/`off`), `screen_dim_ms`, `screen_off_ms`, `brightness`
  (configured active %), `screen_level` (effective output %), `board`,
  `ota_supported`, `fw_slot` (`ota_0`/`ota_1`), `update_key`
  (`dev`/`prod`/`custom`), and `sd_mounted`. The device Diagnostics screen
  also shows the Capacity card for Contacts/Messages/Outbox/Locked inbox/
  Pending keys/Hosts/Passwords/Authenticator counts with cleanup hints.
  Capacity warning/error strings derive from the shared `app_capacity_get()`
  totals/max constants (including the Password Manager 8-field limit); the
  Device & Hosts Hosts hint refreshes in place after pair/unpair, and
  Diagnostics only recolors a capacity row when its computed color changes.
  Battery (GPIO8/ADC1_CH7) is refreshed every 10 s
  while the display is lit (30 s while off, and freshly forced for each
  `OSM:DIAG_REQ`, debug `CMD:BATTERY` and `CMD:DIAG`) in
  `app_transport_poll()`, shown in the device status bar as a compact vertical
  fill gauge (`status_battery_icon`, `status_battery_fill`) +
  `status_battery` percent label, the Diagnostics battery card
  (`diag_battery`, `diag_battery_note`; percent/voltage or `not detected`,
  low-battery note at <=15%), web top bar chip and Device tab. The Li-ion
  percent curve is shared by
  `hal_battery.h`, firmware and the desktop simulator. No charger-status GPIO
  is connected on the documented board pin map, so charging state is not
  reported; voltage-only sensing cannot distinguish a full cell, charging
  voltage or a charger-driven BAT+ rail on USB, and values outside 2.5-4.6 V
  hide the indicator.
- `hal_diag_esp.c`: reset reason (`esp_reset_reason()` mapped to Power-on,
  Software, Panic, Task/Interrupt WDT, Brownout, etc.), uptime, internal heap
  free/min/total, PSRAM free/total, LittleFS storage used/total, running app
  image length (`esp_image_get_metadata`) / partition size, and all tasks via
  `uxTaskGetSystemState()` (`CONFIG_FREERTOS_USE_TRACE_FACILITY=y`) with
  minimum free stack (high-water mark bytes). Exposed on Diagnostics screen and
  over `OSM:DIAG_REQ`/`OSM:DIAG:<json>` (web app Device tab). `OSM:DIAG` also
  includes `crash_count`, `crash_limit` (3) and `safe_mode` from the boot
  guard.

### Status bar, battery and 12-hour clock

- Device status bar layout: no device name (it lives only in Device & Hosts);
  left notification pills (height 26, font 14) for unread
  (`status_unread_badge`), queued outbox (`status_outbox_badge`), pending keys
  (`pending_keys_badge`), pairing request (`status_pair_badge`) and a green
  microSD glyph when mounted (`status_sd_icon`, font 14, hidden when
  absent/unmounted/ejected). Right group: active host/connection glyph
  (`status_host`, font 16, green Bluetooth + host name up to 150 px with 6 px
  padding when connected, slashed glyph when offline/no host; storage
  FULL/STOR overrides), clock (`status_clock`, width 72, font 16, middle),
  and a compact vertical battery gauge (`status_battery_icon` 10x22 with
  `status_battery_fill` up to 6x15) with percent (`status_battery`, font 16)
  at far right. Host/clock/battery text rows share the same vertical center
  and y extents; host width shrinks if needed so badges never overlap the
  right group. Battery <=35% turns the gauge and percent amber; <=15% turns
  them red, shows the low-battery warning note in Diagnostics, blocks
  firmware-update approval (`FW_ERROR:low_battery`), re-checks during receive
  (every <=2 s before further stream writes; aborts with the same error if the reported
  battery drops to <=15%) and blocks normal factory erase when a battery is
  reported (missing battery does not block; recovery erase stays available).
- Pending-sent key exchange wording: Contacts/Key Exchange show **Key queued
  (not sent)** while the key is locally queued, **Sending key...** while
  awaiting transport ACK, and **Waiting for key reply** / **Key sent -
  awaiting reply** once the key reached the Companion App queue.
- Battery: single-cell Li-ion voltage on GPIO8/ADC1_CH7 through a 100K/100K
  divider (2:1), sampled with `esp_adc` oneshot + curve/line calibration when
  available, mapped with a shared Li-ion curve (3.3-4.2 V) every 10 s while
  lit (30 s while the display is off). Values outside 2.5-4.6 V are treated as
  no battery and the indicator hides. The Diagnostics screen shows percent and
  voltage (or `not detected`) plus `Low battery; GPIO8 ADC; charging
  unavailable` when <=15% or `GPIO8 ADC; charging state unavailable`
  otherwise. There is no charger-status signal on the documented pin map, so
  charging state is not reported; the low-battery guard uses voltage/percent
  only and is checked at update approval, periodically during an active
  transfer and at erase time.
- All user-facing timestamps (status bar clock, Home sheet clock, lock screen,
  Date & Time display/input, conversation bubbles, Inbox metadata) use
  12-hour `H:MM AM/PM`; Date & Time input accepts `H:MM` plus an AM/PM toggle.
  Host `OSM:TIME` sync skips refreshing Date & Time while a dirty edit is in
  progress (even with the keyboard hidden); Save applies the edit and
  reopening after leaving shows the synced clock.

### Memory

- `g_app` (481,576 B including the 32-entry locked inbox; each
  `message_t` stores 1,024 B plaintext + 16 B SHA-512/128 ciphertext digest)
  in PSRAM with `EXT_RAM_BSS_ATTR` (`CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y`).
  Static `.ext_ram.bss` measures 497,316 B; on a 2 MB PSRAM layout this leaves
  1,599,836 B before LVGL/runtime heap allocations (the optional 4 MB FH4R2
  flash layout's OTA slots are too small for current dev/prod images). Final
  0.6.0 hardware diagnostics on the ES3C35P: `heap_free=83,179 B` (~81.2 KiB),
  `heap_min=50,756 B` (~49.6 KiB), `heap_total=337,507 B`,
  `psram_free=7,836,332 B` of `7,891,292 B`, `storage_used=57,344 B` of
  `2,097,152 B`, `app_used=1,639,424 B`. Task stack-free marks all >=256 B
  (taskLVGL 6,676, main 5,776, debug_ui 2,300, nimble_host 2,352, ipc1 548,
  IDLE0 744, IDLE1 736, esp_timer 3,180, btController 2,040, ipc0 476,
  Tmr Svc 1,384). Message history, outbox, locked inbox and
  password stores stream through 4 KiB OSM2 chunks and buffered JSON output/
  line readers: worst-case message save uses ~19 KB of transient heap (two
  writers when the SD mirror is mounted) and load ~15 KB (worst escaped line +
  chunk buffers), independent of message count; other streaming stores stay at
  ~9–11 KB. See `../docs/FOOTPRINT_OPTIMIZATION.md` for measured details.
- LVGL uses the C library allocator (`CONFIG_LV_USE_CLIB_MALLOC=y`);
  `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=0` sends its small widget/style/string
  allocations to PSRAM, keeping internal DMA RAM for display buffers, task
  stacks and per-SD-card FatFs/VFS state. Final 0.6.0 hardware diagnostics on
  the ES3C35P dev board (`5ef36c7-dirty`, 1,639,424 B, stack protection
  enabled) reported `heap_free=83,179 B` (~81.2 KiB), `heap_min=50,756 B`
  (~49.6 KiB), `heap_total=337,507 B`, with `psram_free=7,836,332 B` of
  `7,891,292 B`; runtime `hal_sd_format()`/remount and SD archive writes were
  verified on real hardware. The internal pool is 337,507 B (~329.6 KiB) after
  static RAM/task/heap setup; tasks use roughly 50 KiB, NimBLE buffers and
  LVGL/driver allocations use the rest, so ~81 KiB free and ~50 KiB minimum
  are healthy margins rather than a near-OOM condition. FatFs uses
  `CONFIG_FATFS_LFN_HEAP=y` (PSRAM heap) for long names, and `hal_sd_esp.c`
  keeps one 2 KiB internal DMA bounce buffer for PSRAM-backed SD transfers.
- Final 0.6.0 image/build (build ID `5ef36c7-dirty`; ESP-IDF v5.5.5, dev
  defaults with stack protection, USB-OTG composite, protocol v2 crypto,
  Password Manager, FIDO2/U2F, TOTP, Home launcher and work-queue features):
  dev app is **1,639,424 B (`0x190400`, `0x6fc00` B = 457,728 B / ~22% free in
  each 2 MB ES3C35P OTA slot; `app_used=1,639,424 B` on hardware)**; final
  QEMU profile app is **928,528 B (`0xe2b10`, 120,048 B / `0x1d4f0`, ~11% free
  in its 1 MB factory slot; `CONFIG_COMPILER_OPTIMIZATION_SIZE=y` in
  `sdkconfig.qemu.defaults`; delete/regenerate stale `firmware/sdkconfig.qemu`
  with `--fresh-config`; 123/123 checks across 3 boots in 73.1 s)**. The
  production profile uses `CONFIG_COMPILER_OPTIMIZATION_SIZE=y` with
  logging/console/debug UI disabled and `TINYUSB_DEBUG_LEVEL=0`; the 0.6.0
  locally built signed production image is **1,511,424 B (`0x171000`)**
  (`0x170000` / 1,507,328 B unsigned plus 4 KiB signature; 585,728 B / `0x8f000`
  / ~28% free in each 2 MB ES3C35P slot; does not fit the optional 4 MB
  `0x170000` slot — unsigned fills it exactly and signed exceeds it by 4 KiB).
  Production signed bootloader is `c000` (49,152 B; 16 KiB free below the
  `0x10000` partition table). Production build/sign/package were validated
  locally with a local signing key (`.osmfw` package 1,511,680 B; not flashed,
  no eFuses burned); CI publishes production assets only when repository
  signing secrets are configured. Static PSRAM `.ext_ram.bss` is 497,316 B
  (`g_app` 481,576 B), leaving final measured internal heap margins
  (`heap_free=83,179 B`, `heap_min=50,756 B`) plus the 2 KB USB CDC RX buffer
  and TinyUSB task stack.
- Conversation history renders 20 messages per page, bounding LVGL objects.

## Build, Flash and Debug

Requires ESP-IDF v5.5.x (tested v5.5.5; `espressif/esp_lvgl_port` 2.9.0,
`lvgl/lvgl` 9.4.0, `esp_lcd_st77922` 2.0.2, `esp_lcd_touch_st7123` 1.0.2,
`led_strip` 3.0.3). The `./dev` CLI auto-detects `~/opt/esp-idf-v5.5.5` and
`~/opt/esp-idf-tools` (or `IDF_PATH` / `IDF_TOOLS_PATH`), so no manual
`export.sh` is needed:

```bash
./dev setup udev                 # one-time Linux USB-C serial + JTAG udev rule
./dev firmware doctor            # tools, rules, enumerated board, port access
./dev firmware build             # dev profile -> firmware/build/
./dev firmware flash --monitor   # incremental build, auto-detect /dev/ttyACM*, flash, monitor
./dev firmware gdb               # OpenOCD + GDB over built-in USB-JTAG, stop at app_main
./dev firmware qemu-test         # ESP-IDF + app tests in ESP32-S3 QEMU
```

Manual ESP-IDF invocation (equivalent):

```bash
export IDF_TOOLS_PATH=$HOME/opt/esp-idf-tools
. ~/opt/esp-idf-v5.5.5/export.sh
cd firmware
idf.py set-target esp32s3       # only on a fresh checkout / fresh sdkconfig
idf.py build
idf.py -p /dev/ttyACM0 flash monitor
```

Delete `firmware/sdkconfig` (or use `./dev firmware build --fresh-config`) if
changing `sdkconfig.defaults`; an existing sdkconfig caches old values.

### USB-C serial + built-in USB-JTAG

The board's USB-C port is the ESP32-S3 native USB-Serial/JTAG controller
(GPIO19/20, VID `303a`, PID `1001`). The same cable handles flash/monitor and
JTAG debugging (`openocd` uses `board/esp32s3-builtin.cfg`); no external JTAG
adapter is needed. On Linux, `./dev setup udev` installs
`tools/udev/99-osm-esp32s3.rules` for `/dev/ttyACM*`, `/dev/hidraw*`, `/dev/input/event*` and USB device access on both `303a:1001/1002` and composite `303a:8053`.

- `./dev firmware openocd` runs OpenOCD in the foreground (GDB server on
  `:3333`) for an IDE; `--check` validates tools/rules/board without attaching.
- `./dev firmware gdb` runs an incremental dev build, starts OpenOCD if needed,
  issues `monitor reset halt`, sets a temporary breakpoint at `app_main` and
  continues. Options: `--tui`, `--no-reset`, `--no-break`, `--elf PATH`,
  `--no-build`.
- `./dev firmware monitor` / `flash-monitor` handles serial monitoring; `erase
  --yes` clears dev NVS/LittleFS without touching fuses.

Flash over USB-Serial/JTAG (`/dev/ttyACM0` or `/dev/cu.usbmodem*`). Hold BOOT
(GPIO0) while tapping RESET if not in download mode. Default builds are
development builds (no eFuse burn, NVS device root, JTAG enabled); production
flashing uses `CONFIG_OSM_REQUIRE_EFUSE_ROOT=y` with Secure Boot v2 and flash
encryption as described in [`../docs/PRODUCTION_PROVISIONING.md`](../docs/PRODUCTION_PROVISIONING.md).

**After first flash over other firmware, physically unplug USB-C and replug.**
LCD reset is tied to CHIP_PU; USB reset does not reset panel and it can stay
dark with a clean log until real power-on reset. Later reflashes work without
unplugging.

**Dev debug touch console:** `CONFIG_OSM_DEBUG_UI=y` (dev default; explicitly
disabled in production and QEMU profiles) adds line-based `CMD:TAP`,
`CMD:TOUCH_DOWN/MOVE/UP`, `CMD:LONGPRESS`, `CMD:SWIPE`, widget/key lookups,
`CMD:UI_STATE`/`CMD:BUSY` queries, `CMD:UNPAIR_ALL`, `CMD:RESET` (software
restart for persistence checks), `CMD:SD` status, `CMD:DIAG` (heap/PSRAM/reset
reason JSON incl. `screen_dim_ms`/`screen_off_ms`), `CMD:BATTERY`,
`CMD:POWER` (query state/level/configured brightness/effective timeouts/
overlay; `POWER:BRIGHTNESS:<5..100>`, `POWER:ON|DIM|OFF`,
`POWER:TIMEOUT:<dim_ms>:<off_ms>` runtime-only override that does not persist),
`CMD:PM`/`CMD:PM:STATS`/`CMD:PM:RAW`
(PM configuration and profiling), `CMD:LP:STATS|RESET|TEST:<ms>|RESULT|CLEAR`
(low-power self-test/counters, dev bench), `CMD:FW_STATE` (update engine
state), `CMD:USB_STATE`, `CMD:USB_OTG:<30..3600>` / `CMD:USB_OTG:CANCEL`
(one-shot USB-OTG mode), `CMD:PBKDF2_KAT` (PBKDF2-HMAC-SHA512 known-answer
vectors plus timed 96,000-iteration KDF) and `CMD:TEST_HANG[:ms]` (dev-only deliberate Task WDT hang used by
`tests/firmware_recovery_test.py`) on the USB-Serial/JTAG console. In a dev
one-shot USB-OTG composite boot the same `CMD:` lines are multiplexed on the
OSM CDC serial interface. Use
`tools/osm_dev/hw_ui.py`, `tests/firmware_ui_test.py`, or
`tests/firmware_storage_test.py`; protocol and safety notes are in
[`../docs/DEVELOPMENT.md`](../docs/DEVELOPMENT.md#debug-touch-console-dev-builds-only).
For real-hardware browser E2E, `tools/osm_dev/ble_tcp_proxy.py` maps the BLE
GATT peripheral to a virtual simulator port for `companion-app/run_local.py`
(see `tests/firmware_webapp_test.py` and the signed-update cycle in
`tests/firmware_ota_test.py`). Real Chrome Web Bluetooth can be tested
directly against the board with
`--enable-experimental-web-platform-features` (fresh profile and re-pairing
after a device unpair).

### ESP32-S3 QEMU firmware tests

`./dev firmware qemu-test` builds the headless QEMU test profile
(`CONFIG_OSM_QEMU_TEST`, `sdkconfig.qemu.defaults`) into `firmware/build-qemu/`
and runs it on `qemu-system-xtensa -M esp32s3 -m 8M`. The profile uses UART0
console, single-core FreeRTOS, DIO flash mode and
`CONFIG_COMPILER_OPTIMIZATION_SIZE=y` for QEMU compatibility and to fit its
1 MB factory partition; delete/regenerate a stale `firmware/sdkconfig.qemu`
with `--fresh-config` after QEMU default changes. It replaces the ES3C35P
display/touch with a headless LVGL display and replaces NimBLE with an
in-memory loopback transport harness. It runs real ESP-IDF NVS, LittleFS,
PSRAM, crypto, PIN vault, pairing, locked inbox, clock sync, outbox ACK and
encrypted-at-rest raw-flash checks across a software reboot
(47 phase-1 + 64 phase-2 + 12 phase-3 checks, 123 total; real A/B OTA copies
run factory→`ota_0` then `ota_0`→`ota_1` through `hal_ota_begin/write/finish/
commit`, with boot confirmation and committed-slot verification; phase 2 runs
`hal_storage_erase_all()`, injects partition/NVS erase failures and recovery,
and runs `app_factory_erase()`; phase 3 verifies the fresh boot after that real
erase/reboot). Final 0.6.0 run: **123/123 checks across 3 boots in 73.1 s**
(`RESULT:PASS pass=123 fail=0`), app **928,528 B (`0xe2b10`, 120,048 B /
`0x1d4f0`, ~11% free in its 1 MB factory slot)**. `./dev firmware qemu`
launches the same image interactively. QEMU does not emulate ST77922/ST7123,
microSD, BLE radio or production fuses; see
[`../docs/DEVELOPMENT.md`](../docs/DEVELOPMENT.md) for scope and limitations.
QEMU tests are supplemental to the desktop simulator UX suites and the
physical checklist below.

Flash layout (`idf.py flash` / `./dev firmware flash`):

| Offset | Contents |
|---|---|
| `0x0` | bootloader (dev `0x5760`; production Secure Boot v2 + flash encryption + anti-rollback unsigned `0xa890` / signed `0xc000`, fits below `0x10000`) |
| `0x8000` (dev) / `0x10000` (prod) | partition table (`partitions.csv` / `partitions_production.csv`) |
| `0xf000` (dev) / `0x17000` (prod) | OTA data (`otadata`, supports two OTA slots) |
| `0x20000` | OSM app `ota_0` (2 MB slot on 16 MB layouts; `0x170000` slot on 4 MB layouts, which are too small for current images) |
| `0x220000` (16 MB) / `0x190000` (4 MB) | inactive slot `ota_1` (2 MB / `0x170000`, 4 MB reference layout too small for current images) |
| `0x420000` (16 MB) / `0x300000` (4 MB) | LittleFS storage (2 MB / 1 MiB) |

Production layout (`partitions_production.csv` +
`sdkconfig.production.defaults`) moves `nvs` to `0x11000`, `otadata` to
`0x17000` and `phy_init` to `0x19000` because the secure bootloader exceeds
the dev `0x8000` offset; `partitions_4mb.csv` and
`partitions_4mb_production.csv` are the matching 4 MB FH4R2 dual-OTA
reference layouts, but their `0x170000` slots are too small for current dev
and signed production images without trimming or partition changes.
QEMU uses `partitions_qemu.csv` (1 MB factory + two 2 MB OTA slots + 2 MB
LittleFS at `0x620000`) and exercises real A/B OTA slot switching and boot
confirmation.
See [`../docs/PRODUCTION_PROVISIONING.md`](../docs/PRODUCTION_PROVISIONING.md).

## Migration to ESP32-S3FH4R2 (4 MB flash / 2 MB PSRAM)

The ESP32-S3FH4R2 (QFN56, 3.3 V VDD_SPI, –40 to 85 °C) integrates **4 MB Quad
SPI flash and 2 MB Quad SPI PSRAM in-package** (ESP32-S3 Series Datasheet v2.2,
Table 1-1). It is the same dual-core ESP32-S3 CPU/RAM/BLE radio, so all code
in `osm/src` builds unchanged; only the memory configuration and partition
table differ. Prepare for it by treating these as build-config changes, not a
separate code path:

| Setting | Current ES3C35P (16 MB/8 MB) | ESP32-S3FH4R2 (4 MB/2 MB) |
|---|---|---|
| Flash size | `CONFIG_ESPTOOLPY_FLASHSIZE_16MB=y` | `CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y` |
| PSRAM mode | `CONFIG_SPIRAM_MODE_OCT=y` | `CONFIG_SPIRAM_MODE_QUAD=y` (remove OCT) |
| PSRAM type/speed | `AUTO`, 80 MHz | `AUTO`, 40 or 80 MHz (quad PSRAM max 80 MHz) |
| Partition table | `partitions.csv` (two 2 MB OTA slots + 2 MB LittleFS) | `partitions_4mb.csv` (two `0x170000` OTA slots + 1 MiB LittleFS) |

`partitions_4mb.csv` is the dev reference layout and
`partitions_4mb_production.csv` is its production counterpart (partition table
at `0x10000`, anti-rollback + Secure Boot + flash encryption); neither is
selected by the default ES3C35P build. Flash maths (4,194,304 bytes total):

| Region | Offset | Size | Notes |
|---|---|---|---|
| Bootloader/partition/otadata/phy | `0x0..0x20000` | 128 KiB | dev/standard offsets; production table at `0x10000`, signed bootloader `0xc000` |
| `ota_0` / `ota_1` | `0x20000` / `0x190000` | `0x170000` each (1,507,328 B) | reference 4 MB layout too small for current images: dev binary 1,639,424 B (`0x190400`) exceeds a slot by 132,096 B (`0x20400`); signed production 1,511,424 B (`0x171000`; 1,507,328 B / `0x170000` unsigned + 4 KiB signature) also exceeds it (unsigned exactly fills a slot) |
| `storage` LittleFS | `0x300000` | 1,048,576 B (1 MiB) | worst-case JSON data ~0.6 MB + OSM2 overhead; sufficient with ~40% headroom |

PSRAM/RAM budget (2 MB PSRAM = 2,097,152 B):

- Static `.ext_ram.bss` (`g_app` + FIDO/NimBLE BSS) =
  **497,316 B** (`g_app` 481,576 B), leaving **1,599,836 B (~1.53 MiB)**
  PSRAM before UI/runtime heap allocations on a 2 MB PSRAM layout (final
  ES3C35P hardware diagnostics: `psram_free=7,836,332 B` of `7,891,292 B`).
- Largest transient heap use: streaming `messages_save()` with two 4 KiB
  OSM2 writers (internal + SD mirror) ≈ **19 KB**; `messages_load()` worst
  escaped line + reader ≈ **15 KB**; outbox/locked inbox/password streaming
  save/load ≈ **9–11 KB**. All are bounded and shorter-lived than the LVGL
  screen heap; no full-history plaintext copy is materialized in RAM.
- App screens are created on demand when navigated to and the previous screen
  is wiped and deleted on the next LVGL tick. In the simulator LVGL allocator
  the steady-state widget heap drops from 368,184 B (all 18 screens eager) to
  42,592 B with the active screen; peak during an 18-screen navigation tour was
  87,864 B. Native simulator screen creation measured 0.17–1.15 ms (largest:
  Hosts 1.15 ms, PM entry 0.88 ms, TOTP entry 0.64 ms, Contacts 0.63 ms) and
  destruction 10–41 µs; see `../docs/FOOTPRINT_OPTIMIZATION.md`.
- Internal SRAM/DIRAM is identical across ESP32-S3 variants; with the update
  engine and debug console excluded, static DIRAM use is ~148 KB of 342 KB
  before heap allocations. Keep
  `CONFIG_LV_USE_CLIB_MALLOC=y`, `LV_CACHE_DEF_SIZE=0`, and
  `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=0` so LVGL/FatFs clib allocations use
  PSRAM while explicit DMA/internal allocations stay in internal RAM. Fonts
  stay in flash rodata. Keep `CONFIG_FATFS_LFN_HEAP=y` for FAT long filenames
  and the 2 KiB SD DMA bounce buffer. Do not enable
  `CONFIG_SPIRAM_FETCH_INSTRUCTIONS`/`RODATA` without re-budgeting PSRAM.
- The 4 MB layout provides dual OTA slots (`0x170000` each, 0x20000/0x190000)
  and 1 MiB LittleFS at `0x300000` (partition table at `0x10000`, signed
  secure bootloader `0xc000` fits below it) so the same signed update/rollback
  flow could work as on 16 MB boards. However, at current image sizes the
  layout is unsupported without trimming or partition changes: the merged dev
  app is 1,639,424 B (`0x190400`, over a slot by 132,096 B / `0x20400`), and
  the locally built signed production image is 1,511,424 B (`0x171000`;
  1,507,328 B / `0x170000` unsigned + 4 KiB signature), so unsigned exactly
  fills a slot and signed exceeds it by 4 KiB; Secure Boot v2 pads to 64 KiB
  before appending the 4 KiB signature sector. The default 2 MB ES3C35P slots
  fit the current dev image with `0x6fc00` B (457,728 B / ~22%) free and the
  signed production image with `0x8f000` B (585,728 B / ~28%) free. Local
  production build/sign/package succeeded (1,511,680 B `.osmfw`; CI publishes
  production assets only with repository signing secrets configured). Re-check
  build sizes before adding features or committing a custom PCB batch; the
  4 MB layout would require app trimming or different partition sizes to be
  usable at current image sizes.

Custom-PCB constraints for this package:

- In-package flash + Quad PSRAM ties up **GPIO26–GPIO32** (chip pins 28,
  30–35: SPICS1, SPIHD, SPIWP, SPICS0, SPICLK, SPIQ, SPID). Do not route
  those to peripherals. Current OSM board pins (panel 9–14, touch 38/39/48,
  LED 40, backlight 41, USB 19/20, battery 8) do not conflict.
- **Package land pattern:** the ESP32-S3FH4R2 QFN56 has a **larger exposed
  pad (EPAD)** than other ESP32-S3 variants (datasheet §7.2, Figure 7-2).
  Use the FH4R2 EPAD dimensions (D2/E2) rather than assuming a generic
  ESP32-S3 QFN56 footprint is identical.
- VDD_SPI is **3.3 V** on FH4R2 (no external flash/PSRAM to route; keep VDD_SPI
  decoupling tight and do not strap/eFuse it to 1.8 V). Ambient rating is
  85 °C rather than 105 °C.

## First-Hardware Checklist

Run `./dev doctor` and `./dev firmware doctor` first; `./dev firmware flash
--monitor` flashes and starts the serial log, and `./dev firmware gdb` attaches
over the same USB-C cable if deeper inspection is needed.

Simulation covers UI, crypto, pairing, diagnostics and protocol end to end
plus firmware boot/storage/lock/protocol in ESP32-S3 QEMU; physical items
remaining:

0. Plug the board in via USB-C (data cable), confirm `lsusb` shows `303a:1001`
   and `./dev firmware doctor` shows both the USB device and `/dev/ttyACM*` as
   `rw`.
1. Power-cycle after flashing; confirm portrait Setup screen (no mirroring or
   offset) and touches respond across full panel (corners + keyboard edges).
2. Complete pairing with the web Companion App from Chrome/Edge (HTTPS or
   localhost): confirm scan/chooser finds `0000fe00-…`, approve prompt appears,
   web shows device name/ID, battery and microSD top-bar chips and SD
   mount/total/used/free in the Device tab, MTU >= 203
   accepted according to serial logs. A `Pending sent` contact's key exchange
   must appear in the web queue after pairing (and via Resend key).
   Note Chrome desktop/Android OS handles ATT MTU negotiation; if a host stack
   keeps MTU at 23, check serial log `BLE MTU`. Test reconnecting after a
   device-side unpair in the same browser tab/profile as well as a fresh
   profile.
3. On Device & Hosts (tabs: Device / Settings / Hosts): rename device and
   inspect Diagnostics/Outbox/microSD rows on Device, pair a second host,
   select active host on Hosts, verify the status bar shows the active host
   name and routing updates on switch; unpair from device and verify web shows
   Unpaired on device. Queue messages offline, open Outbox from the status
   badge and Device row, verify recipient/size/target metadata, cancel/confirm
   single-envelope drop, live refresh and empty state, and confirm lock/unlock
   reloads persisted entries while pending key exchanges re-queue.
4. Send/receive encrypted messages both ways; verify ciphertext only appears
   in web app with recipient tag and plaintext decrypts on OSM.
5. Reboot with data present: identity, contacts, messages, outbox, device
   name, paired hosts and active host persist from LittleFS. On a provisioned
   dev board, `OSM_HARDWARE_STORAGE_TEST=1 ... pytest tests/firmware_storage_test.py`
   exercises contact/message writes across software resets via `CMD:RESET`.
   Verify `CMD:BATTERY` (which forces a fresh ADC read), Diagnostics
   `diag_battery`/`diag_battery_note` (percent/voltage or `not detected`,
   `GPIO8 ADC`), and the compact `status_battery_icon` + `status_battery`
   agree and hide when no plausible battery voltage is present. With USB
   attached and no cell, note that voltage-only sense may show a plausible
   charger rail; charging state is unavailable. On the bench dev board with a
   connected cell while USB was attached, final 0.6.0 bench state read battery
   96% / 4.16 V; Diagnostics showed matching percent/voltage plus `GPIO8 ADC;
   charging state unavailable`, and the web top bar/Device tab matched. The
   owner briefly unplugged USB and observed the device continuing to run
   normally on battery (no charging indicator); reading voltage telemetry while
   powered only from the cell still needs a bench measurement.
   `OSM_BATTERY_PERCENT=10` in the simulator exercises the low-battery note,
   OTA approval/mid-transfer refusal and erase refusal; on hardware that
   requires a depleted cell/bench supply. `tests/firmware_recovery_test.py`
   (`OSM_HARDWARE_RECOVERY_TEST=1`) validates deliberate Task WDT resets,
   `crash_count`, 30 s healthy clear, safe mode after 3 hangs and Retry.
   `OSM_HARDWARE_FEATURES_TEST=1 ... pytest tests/firmware_features_test.py`
   contains 3 tests: the original Home launcher tiles and bottom-edge Home
   return swipe, Security Key status screen, Password Manager CRUD with
   encrypted persistence and `No keyboard connected` feedback, and local
   Authenticator TOTP add/delete across lock/unlock; plus work-queue tests
   for 12-hour Date & Time/status/Home/lock across reset, persisted timeout
   buttons and dim/off/wake, Change PIN mismatch/wrong/success/reboot, Device/
   Diagnostics capacity rows/warnings, and lock warnings/cooldown countdown/
   reboot/expiry/unlock recovery. Final 0.6.0 hardware validation on build
   `5ef36c7-dirty` (1,639,424 B, no eFuses burned, production never flashed):
   UI erase/fresh-setup 2/2 in 53.20 s, features 3/3 in 192.73 s, storage 1/1
   in 21.16 s, web-app E2E 1/1 in 19.03 s, auth-site BLE 3/3 in 50.63 s, BLE
   HOGP HID 1/1 in 19.29 s, USB composite 4/4 in 70.53 s, power-fault 10/10
   in 387.98 s (6:27; 9 tests without ERASE gate), recovery + safe-mode erase
   2/2 in 101.06 s and signed BLE OTA 1/1 in 698.28 s (11:38) all passed.
   Final bench state after UI erase/re-provision: locked on `LOCK`, PIN
   `123456`, hosts 0, contacts 0, messages 0, identity 0 (locked), corrupt 0,
   failed 0, cooldown 0, SD mounted, battery 96% / 4.16 V, `crash_count=0`,
   `safe_mode=0`, default 20 s/60 s timeouts, reset reason USB; final
   board-side BLE bond was removed by erase, recreate OS bond before next BLE
   test. The hardware
   web-app E2E test also provisions a TOTP entry from the Companion App over
   BLE, verifies the live on-device RFC code and deletes it through the touch
   UI. `OSM_HARDWARE_BLE_HID_TEST=1 pytest tests/ble_hid_hardware_test.py`
   captures the Password Manager keyboard output over the real BLE HID Report
   characteristic. For the USB composite build, `OSM_HARDWARE_USB_TEST=1
   pytest tests/usb_composite_hardware_test.py` arms a one-shot composite boot
   and exercises protocol v2 pairing/reconnect, TOTP, FIDO HID against the
   local auth test site, USB HID keyboard output and signed OTA over CDC;
   `OSM_HARDWARE_POWER_FAULT_TEST=1 pytest tests/hardware_power_fault_test.py`
   uses the switchable hub port (`tools/osm_dev/usb_power.py`) to verify
   one-shot timeout recovery, cold composite power-cycle recovery, power cuts
   mid-OTA (BLE and USB), after final image ACK (verify/commit), after
   `FW_INSTALLED` before cold boot, persisted PIN cooldown, pairing-prompt
   power loss, TOTP persistence, and with `OSM_HARDWARE_POWER_FAULT_ERASE=1`
   interrupted factory-erase recovery and interrupted PIN vault creation
   (then completes normal Setup/unlock and restores PIN `123456`).
   `tests/auth_site_hardware_test.py` covers BLE FIDO against the local auth
   test site; see `../docs/USB_OTG_COMPOSITE.md` and
   `../docs/AUTH_TEST_SITE.md`.
6. Set clock via web `OSM:TIME` auto-sync and manually from Date & Time; verify
   status-bar 12-hour AM/PM clock, message bubble/inbox times, then reboot and
   confirm NVS-restored epoch/offset. Confirm the compact battery gauge/percent
   (`status_battery_icon`, `status_battery_fill`, `status_battery`) shows a
   plausible value and the web top bar/Device tab show the same battery value.
7. Diagnostics screen and web Device tab: verify firmware version/build ID,
   reset reason (e.g. power-on vs software reset after flashing), heap, PSRAM,
   app/storage flash usage, task stack high-water marks.
8. Check RGB status LED states while connecting/pairing/disconnecting and
   locked (purple).
9. PIN lock: setup/confirm PIN on first boot, lock via Device & Hosts → Settings,
   power-cycle (must boot locked), wrong PIN error/backoff, unlock restores
   vault; locked host ciphertext queues and processes on unlock; pairing while
   locked returns `PAIR_DENIED:locked`. On a dev/owner-provisioned board also
   verify Settings → RESET → Erase all data: Cancel leaves contacts/hosts/
   outbox and microSD intact; confirm restarts to fresh Setup, clears internal
   storage/NVS, keeps microSD contents unchanged and leaves eFuse keys intact,
   and a fresh Setup succeeds with a new identity/PIN (eFuse MAC device ID
   persists).
10. microSD: without a card the device runs normally on internal encrypted
    history. Insert a card and open the microSD Card menu from the Device tab
    of Device & Hosts: verify mounted/usage, Format card requires the destructive confirms
    warning and shows step progress (FAT32, including cards that arrived
    unformatted/exFAT/FAT16/FAT32), Mount/Remount syncs history to the card
    (`/sdcard/osm_messages.dat`, encrypted, no plaintext), and Eject removes
    the card safely while history remains internal. Corrupt the card archive
    and confirm boot falls back to internal; an unformatted/foreign card can
    be formatted from the SD menu. A non-FAT32 card must never be auto-formatted
    at boot.
11. Production sample (separate unit, fuses burned): verify eFuse summary
    shows HMAC_UP root, Secure Boot v2, flash encryption and the anti-rollback
    secure version; confirm dev firmware logs no NVS root fallback; run
    acceptance tests in
    [`../docs/PRODUCTION_PROVISIONING.md`](../docs/PRODUCTION_PROVISIONING.md).
12. Brightness and display power: drag the brightness slider on Device & Hosts → Settings
    (5–100%, default 65%), verify PWM changes smoothly, reboot and confirm the
    value persists (`CMD:DIAG` `brightness`/`screen_level`, `CMD:POWER`);
    cycle **Dim after** and **Screen off** in Settings, reboot and confirm the
    persisted values in `CMD:POWER`/`CMD:DIAG`; confirm dim level scales with
    brightness, screen dims/off at the configured timeouts (defaults 20 s /
    60 s), touch wakes (first touch consumed when fully off), pairing requests
    wake the screen, busy format/unlock/update keeps the screen on, and the
    status LED clears while off. With USB attached
    confirm `CMD:PM` reports `max_mhz=160,min_mhz=80,light_sleep=1`; note
    USB-attached dev boards intentionally hold NO_LIGHT_SLEEP so the
    USB-Serial/JTAG console stays alive (`sdkconfig.lptest.defaults` is a
    dev-only bench overlay that disables this guard and may leave the USB link
    needing a physical replug). Unplug USB to run on battery: confirm touch
    wake, BLE pairing/companion traffic and screen timeout behavior still work
    with automatic light sleep enabled between screen-off touch polls; use
    `CMD:PM:STATS`/`CMD:LP:*` on a bench build to quantify light-sleep duty
    cycle. Audio stays untouched (speaker amp shutdown GPIO1 held HIGH); USB
    serial logs heap free internal/PSRAM every 300 s.
13. Firmware update: with and without a mounted microSD card on a dev board,
    use the Companion App **Install firmware update** with a dev-signed
    `.osmfw` built by `fw_pack.py` (or select the catalog's latest dev package
    on Pages). Confirm the prompt shows host/version/build/board, deny/cancel
    works, malformed/wrong-key/tampered packages fail with the expected UI error
    without committing the inactive slot, approved updates show `preparing`,
    binary stream progress and `FW_INSTALLED`, reboot into the opposite slot
    (`CMD:DIAG` `fw_slot`), and keep working (boot rollback confirmation).
    `tests/firmware_ota_test.py` automates the physical-board browser → BLE
    path: browser hash/board guards, device denial/cancel, bad-signature,
    descriptor-mismatch and invalid-image rejections, reset mid-transfer, full
    signed updates in both A/B directions, boot-confirmation resets and
    token-authenticated reconnection. On a BLE 4.0 adapter the final 0.6.0
    dev image (1,639,424 B, build `5ef36c7-dirty`) took 278.1 s and 279.1 s
    per transfer (~5.8-5.9 KB/s; 698.28 s / 11:38 for the full two-way browser
    test); the device logs `BLE fast
    conn params`, requests
    LE 2M PHY (`BLE fast PHY request ...`; old centrals report unsupported and
    stay on 1M), and logs `BLE low-power conn params` after failures. On a
    production sample verify a device-signed production `.osmfw` installs, a
    dev-key package is rejected, and a lower `SECURITY_VERSION` package is
    rejected by the device/anti-rollback eFuse. Verify power loss during
    transfer/finish/commit leaves the previous slot bootable and that no SD
    card is required for updates. Verify a bridge release accepts both old- and
    new-key packages, then a cleanup release rejects the old key.
