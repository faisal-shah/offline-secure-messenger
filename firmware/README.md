# OSM Firmware — ESP32-S3 / ES3C35P (Hosyond 3.5" Touch Board)

ESP-IDF firmware for the Offline Secure Messenger device. It reuses the shared
application, crypto, data, UI and protocol code from `../osm/src` and adds the
board-specific display, touch, flash storage, RNG/log/time/ID/diagnostics HALs
and NimBLE BLE stack.

## Hardware

Board: **LCDwiki ES3C35P** (sold on Amazon as *Hosyond ESP32-S3 Touchscreen
Module, 3.5" 320x480 IPS LCD*, ASIN `B0H28X8SQ4`; the Amazon title's
"240x320" is erroneous). Full hardware reference:
<https://github.com/jlmeredith/ES3C35P>.

| Item | Value |
|---|---|
| SoC | ESP32-S3 (QFN56), 240 MHz dual-core, BLE 5.0 |
| Memory | 16 MB QSPI flash, 8 MB octal PSRAM (OPI, 80 MHz) |
| Panel | ST77922, quad SPI, 320x480 native portrait, RGB565, 40 MHz |
| Panel CS / CLK / D0-D3 | GPIO 10 / 12 / 11, 13, 14, 9 |
| Panel reset | tied to EN / CHIP_PU (no GPIO) |
| Backlight | GPIO 41, active HIGH, LEDC PWM 25 kHz |
| Touch | Sitronix ST7123 (TDDI) at I2C `0x55`, SDA 38 / SCL 39, reset GPIO48, INT 47; factory calibrated, no user calibration mode |
| Status LED | WS2812 RGB on GPIO 40 (GRB) |
| USB | Native USB-Serial/JTAG (USB-C), GPIO 19/20 |
| BOOT button | GPIO 0 |
| Battery sense | GPIO 8 (ADC1_CH7) |
| Unique ID | ESP32-S3 eFuse base MAC → `OSM-<12 hex>` via `hal_id_esp.c` |
| Clock | Internal RTC + NVS `osmclock` (no battery-backed RTC) |
| Unused by firmware | ES8311 audio (I2C `0x18`), speaker amp GPIO 1 (active LOW), microSD SDIO, WiFi |

The UI runs **portrait 320x480** (native orientation, no rotation), with
capacitive touch and the shared on-screen keyboard.

## Layout

```
firmware/
├── CMakeLists.txt
├── sdkconfig.defaults          # target, PSRAM octal, partition table, LVGL, NimBLE, FreeRTOS trace
├── partitions.csv              # factory 4 MB app + 2 MB LittleFS storage
├── dependencies.lock           # pinned managed component versions
├── components/osm_board/       # BSP: display, touch, I2C reset, WS2812
└── main/
    ├── main.c                  # app_main (NVS, panel/touch/LED, app_init, 20 ms poll timer)
    ├── hal_storage_flash.c     # LittleFS on "storage" partition + usage stats
    ├── hal_rng_esp.c           # esp_fill_random
    ├── hal_log_esp.c           # ESP_LOGI over USB serial
    ├── hal_time_esp.c          # esp_timer ticks, internal RTC, NVS osmclock, tz
    ├── hal_id_esp.c            # eFuse base MAC → 6-byte device UID
    └── hal_diag_esp.c          # reset reason, heap/PSRAM, app/storage flash, tasks
```

Shared sources compiled into main include `data/device.c`, `version.c`,
`hal/hal_time_util.c`, screens `scr_time.c`, `scr_hosts.c`, `scr_diag.c` in
addition to the common app/UI/crypto/transport files.

### Display and touch drivers

`osm_board_display.c` drives the ST77922 over QSPI using Espressif's
`esp_lcd_st77922` component with vendor init sequence, RGB colour order,
inversion on, 4-px aligned draw windows, and `esp_lvgl_port` LVGL task. Frame
buffers are 2 x 40 lines internal DMA RAM (~51 KB). `osm_board_touch.c` uses
`esp_lcd_touch_st7123` on shared I2C (polled).

`osm_board_i2c_init()` pulses touch reset GPIO48 low 10 ms, high 100 ms before
creating I2C bus (controller can hold SDA low in reset).

**Touch calibration:** ST7123 is a factory-calibrated capacitive touch
controller integrated with the TDDI. It reports logical coordinates directly;
driver config sets `x_max=320`, `y_max=480`. There are no user calibration
registers and no calibration UI. On the physical board, verify orientation and
edge coverage with normal touches (e.g. all four corners, on-screen keyboard
callout near edges).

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

- Up to 4 concurrent BLE connections (`CONFIG_BT_NIMBLE_MAX_CONNECTIONS=4`);
  up to 8 paired host records persisted in LittleFS.
- Advertising includes 128-bit service UUID + up to 8-char name; full device
  name in scan response. Advertising continues while free connection slots
  exist. INFO returns current name after rename.
- NimBLE host callbacks enqueue events/fragments; `transport_poll()` drains
  them on LVGL task so all app/UI/storage access stays single-threaded.
- A client counts as connected after subscribing to TX **and** negotiating ATT
  MTU >= 203 (central OS stack handles MTU negotiation; BLE central role is
  disabled in firmware so no gattc MTU call). Fragments exceeding MTU-3 are
  refused.
- App-level pairing/auth: new hosts send `OSM:PAIR`, device shows top-layer
  approval modal; token stored; reconnects use `OSM:HELLO`. Only authenticated
  hosts can send messages/keys/clock/diag; outbound envelopes route only to
  active host.
- Status LED: blue = idle, green = authenticated/connected host, amber =
  pending keys, orange = storage error, red = storage full.

### Storage

LittleFS on 2 MB `storage` partition (`0x420000`, 4 KB blocks) via
`esp_partition_read/write/erase_range`: `data_identity.json`,
`data_contacts.json`, `data_messages.json`, `data_outbox.json` (includes target
host), `data_pending_keys.json`, `data_device.json` (unique ID, name, active
host), `data_hosts.json` (paired hosts + tokens). Auto-formatted first boot.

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
- On-device Date & Time: tap status-bar clock, enter `HH:MM` and `YYYY-MM-DD`
  on numeric keyboard, Save; Back returns to origin.
- Messages/contacts use device clock; conversation bubbles/inbox show local
  times and inbox sorts by timestamp.

### Identity, naming and diagnostics

- Device ID from eFuse base MAC (`esp_read_mac(out, ESP_MAC_BASE)`) formatted
  `OSM-AABBCCDDEEFF`; persists naturally across reflashes/resets. Device name
  user-editable in Device & Hosts, saved in `data_device.json`, broadcasts
  `OSM:DEV_NAME`, updates BLE INFO/status bar.
- `version.c`: version `0.2.0`, git short hash + `-dirty` from CMake
  `OSM_BUILD_ID`, `__DATE__ " " __TIME__` build timestamp.
- `hal_diag_esp.c`: reset reason (`esp_reset_reason()` mapped to Power-on,
  Software, Panic, Task/Interrupt WDT, Brownout, etc.), uptime, internal heap
  free/min/total, PSRAM free/total, LittleFS storage used/total, running app
  image length (`esp_image_get_metadata`) / partition size, and all tasks via
  `uxTaskGetSystemState()` (`CONFIG_FREERTOS_USE_TRACE_FACILITY=y`) with
  minimum free stack (high-water mark bytes). Exposed on Diagnostics screen and
  over `OSM:DIAG_REQ`/`OSM:DIAG:<json>` (web app Device tab).

### Memory

- `g_app` (~890 KB) in PSRAM with `EXT_RAM_BSS_ATTR`
  (`CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y`).
- LVGL uses C library allocator (`CONFIG_LV_USE_CLIB_MALLOC=y`) on PSRAM-aware
  heap; internal DMA RAM holds display buffers/stacks.
- Measured image/build (ESP-IDF v5.5.5): ~1.17 MB app binary (`0x11ef00`, 72%
  free in 4 MB app partition); DIRAM ~125 KB / 342 KB (37%, ~216 KB remain);
  flash image total ~1.18 MB.
- Conversation history renders 20 messages per page, bounding LVGL objects.

## Build and Flash

Requires ESP-IDF v5.5.x (tested v5.5.5; `espressif/esp_lvgl_port` 2.9.0,
`lvgl/lvgl` 9.4.0, `esp_lcd_st77922` 2.0.2, `esp_lcd_touch_st7123` 1.0.2,
`led_strip` 3.0.3). Delete `firmware/sdkconfig` if changing
`sdkconfig.defaults` (existing sdkconfig caches old values).

```bash
. ~/opt/esp-idf-v5.5.5/export.sh
cd firmware
idf.py set-target esp32s3
idf.py build
idf.py -p /dev/ttyACM0 flash monitor
```

Flash over USB-Serial/JTAG (`/dev/ttyACM0` or `/dev/cu.usbmodem*`). Hold BOOT
(GPIO0) while tapping RESET if not in download mode.

**After first flash over other firmware, physically unplug USB-C and replug.**
LCD reset is tied to CHIP_PU; USB reset does not reset panel and it can stay
dark with a clean log until real power-on reset. Later reflashes work without
unplugging.

Factory layout from `idf.py flash`:

| Offset | Contents |
|---|---|
| `0x0` | bootloader |
| `0x8000` | partition table |
| `0xf000` | OTA data |
| `0x20000` | OSM app (4 MB slot) |
| `0x420000` | LittleFS storage (2 MB) |

## First-Hardware Checklist

Simulation covers UI, crypto, pairing, diagnostics and protocol end to end;
physical items remaining:

1. Power-cycle after flashing; confirm portrait Setup screen (no mirroring or
   offset) and touches respond across full panel (corners + keyboard edges).
2. Complete pairing with the web Companion App from Chrome/Edge (HTTPS or
   localhost): confirm scan/chooser finds `0000fe00-…`, approve prompt appears,
   web shows device name/ID, MTU >= 203 accepted according to serial logs.
   Note Chrome desktop/Android OS handles ATT MTU negotiation; if a host stack
   keeps MTU at 23, check serial log `BLE MTU`.
3. On Device & Hosts: rename device, pair a second host, select active host,
   verify status bar host name and routing; unpair from device and verify web
   shows Unpaired on device.
4. Send/receive encrypted messages both ways; verify ciphertext only appears
   in web app with recipient tag and plaintext decrypts on OSM.
5. Reboot with data present: identity, contacts, messages, outbox, device
   name, paired hosts and active host persist from LittleFS.
6. Set clock via web `OSM:TIME` auto-sync and manually from Date & Time; verify
   status-bar time, then reboot and confirm NVS-restored epoch/offset.
7. Diagnostics screen and web Device tab: verify firmware version/build ID,
   reset reason (e.g. power-on vs software reset after flashing), heap, PSRAM,
   app/storage flash usage, task stack high-water marks.
8. Check RGB status LED states while connecting/pairing/disconnecting.
9. Verify microSD/audio stay untouched and USB serial logs heap free
   internal/PSRAM every 30 s.
