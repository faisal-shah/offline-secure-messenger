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
| SoC | ESP32-S3 (QFN56), 240 MHz dual-core, BLE 5.0; runtime CPU configured 80/160 MHz via DFS |
| Power | Automatic light sleep when display off (BLE modem sleep on main XTAL), screen dim/off with touch wake, speaker amp held off |
| Memory | 16 MB QSPI flash, 8 MB octal PSRAM (OPI, 80 MHz) |
| Panel | ST77922, quad SPI, 320x480 native portrait, RGB565, 40 MHz |
| Panel CS / CLK / D0-D3 | GPIO 10 / 12 / 11, 13, 14, 9 |
| Panel reset | tied to EN / CHIP_PU (no GPIO) |
| Backlight | GPIO 41, active HIGH, LEDC PWM 25 kHz |
| Touch | Sitronix ST7123 (TDDI) at I2C `0x55`, SDA 38 / SCL 39, reset GPIO48, INT 47; factory calibrated, no user calibration mode |
| Status LED | WS2812 RGB on GPIO 40 (GRB) |
| USB | Native USB-Serial/JTAG (USB-C), GPIO 19/20 |
| BOOT button | GPIO 0 |
| Battery sense | GPIO 8 (ADC1_CH7), 100K/100K divider from BAT+ (2:1); firmware shows icon + percent |
| microSD | 4-bit SDMMC slot 1: CLK GPIO5, CMD GPIO4, D0 GPIO6, D1 GPIO7, D2 GPIO2, D3 GPIO3; FAT volume at `/sdcard` (encrypted message mirror; user-triggered FAT32 format, LFN heap, no auto-format) |
| Unique ID | ESP32-S3 eFuse base MAC → `OSM-<12 hex>` via `hal_id_esp.c` |
| Clock | Internal RTC + NVS `osmclock` (no battery-backed RTC) |
| Unused by firmware | ES8311 audio (I2C `0x18`), speaker amp GPIO 1 (active LOW), WiFi |

The UI runs **portrait 320x480** (native orientation, no rotation), with
capacitive touch and the shared on-screen keyboard.

## Layout

```
firmware/
├── CMakeLists.txt
├── sdkconfig.defaults          # target, PSRAM octal, partition table, LVGL, NimBLE, FreeRTOS trace (dev: no fuse burn)
├── sdkconfig.production.defaults # production overlay: eFuse root + Secure Boot v2 + flash encryption + debug lockdown
├── sdkconfig.qemu.defaults     # headless ESP32-S3 QEMU test profile (UART console, DIO flash, single core)
├── partitions.csv              # ES3C35P 16 MB dev layout: 4 MB app + 2 MB LittleFS
├── partitions_production.csv   # ES3C35P production layout (partition table at 0x10000 for secure bootloader)
├── partitions_4mb.csv          # reference 4 MB dev layout for ESP32-S3FH4R2
├── partitions_4mb_production.csv # 4 MB production layout (Secure Boot v2 + flash encryption)
├── dependencies.lock           # pinned managed component versions
├── components/osm_board/       # BSP: display, touch, I2C reset, WS2812
└── main/
    ├── main.c                  # app_main (dev: NVS/BSP/display/touch/LED; QEMU: headless LVGL + test runner)
    ├── debug_ui.c/.h           # dev-only USB-Serial/JTAG touch/query console (CONFIG_OSM_DEBUG_UI)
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
    ├── hal_power_esp.c         # backlight/panel power, amp shutdown GPIO1, screen PM lock (stubbed on QEMU)
    ├── Kconfig.projbuild       # OSM_REQUIRE_EFUSE_ROOT + OSM_QEMU_TEST
    └── hal_diag_esp.c          # reset reason, heap/PSRAM, app/storage flash, tasks
```

Shared sources compiled into main include `data/device.c`,
`data/locked_inbox.c`, `security/lock.c`, `security/secure_storage.c`,
`version.c`, `hal/hal_time_util.c`, screens `scr_time.c`, `scr_hosts.c`,
`scr_lock.c`, `scr_diag.c`, `scr_sd.c` in addition to the common
app/UI/crypto/transport files.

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

- Shared screen manager dims the backlight to 15% after 20 s idle, turns the
  backlight fully off and sends panel `DISPOFF` after 60 s, and wakes on touch.
  The first touch while off is consumed by the transparent `wake_overlay`; a
  touch while dimmed wakes and activates the widget. Incoming pairing prompts
  wake the screen. Busy progress overlays refresh activity and suppress timeout
  transitions during PBKDF2 and SD operations. Screen-off pauses LVGL
  invalidation/refresh, slows touch polling from 33 ms to 50 ms and slows app
  and debug timers from 20/10 ms to 100 ms; status LED is cleared and the
  speaker amp shutdown GPIO1 is driven HIGH (off) after boot.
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

- Up to 4 concurrent BLE connections (`CONFIG_BT_NIMBLE_MAX_CONNECTIONS=4`);
  up to 8 paired host records persisted in LittleFS. Advertising interval is
  150-250 ms with no connection and 500-750 ms while a host is connected;
  each new connection requests an 80-120 ms connection interval
  (`ble_gap_update_params`) to reduce radio/CPU wakeups.
- Advertising includes 128-bit service UUID + up to 8-char name; full device
  name in scan response. Advertising continues while free connection slots
  exist (slower when a companion is already connected). INFO returns current
  name after rename.
- Modem sleep (Mode 1, main XTAL low-power clock + main XTAL powered during
  light sleep) runs with automatic light sleep when the display is off and no
  USB host is connected.
- NimBLE host callbacks enqueue events/fragments; `transport_poll()` drains
  them on LVGL task so all app/UI/storage access stays single-threaded.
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
  its fragment so early requests are not dropped. If `PAIR_OK` cannot be sent,
  the in-memory host record is rolled back, the pair prompt stays retryable
  with an error hint, and nothing is persisted to LittleFS.
- Pending key exchange: adding a contact stores its own key and queues
  `OSM:KEY:<name>:<pubkey>` in the encrypted outbox. `PENDING_SENT` contacts
  are re-ensured on pairing/HELLO/unlock and have a **Resend key** action on
  the Key Exchange screen; the web app processes notifications strictly in
  arrival order (PAIR_OK before a queued key) and dedupes cards by message ID.
- App-level pairing/auth: new hosts send `OSM:PAIR`, device shows top-layer
  approval modal; token stored; reconnects use `OSM:HELLO`. Only authenticated
  hosts can send messages/keys/clock/diag; outbound envelopes route only to
  active host. While locked, pairing is denied with `OSM:PAIR_DENIED:locked`,
  `OSM:TIME`/`OSM:DIAG_REQ` still work, and `OSM:MSG`/`OSM:KEY` are buffered
  in the encrypted device-tier locked inbox (max 32) for processing after PIN
  unlock.
- Status LED: blue = idle, green = authenticated/connected host, amber =
  pending keys, purple = locked, orange = storage error, red = storage full.

### Storage, PIN lock and encrypted microSD

LittleFS on the 2 MB `storage` partition (`0x420000`, 4 KB blocks) via
`esp_partition_read/write/erase_range`; auto-formatted only when the partition
is blank/erased, while a corrupt non-blank partition fails closed without
formatting. Every file
is an authenticated chunked XSalsa20-Poly1305 `OSM2` blob (32-byte header,
4096-byte plaintext chunks sealed with `salt || chunk index` nonces, total
length authenticated in every chunk, temp+rename writes, zeroed buffers):

| File | Tier | Contents |
|---|---|---|
| `data_identity.json`, `data_contacts.json`, `data_messages.json`, `data_outbox.json`, `data_pending_keys.json` | Vault (`K_vault`) | Identity keypair, contacts, messages, outbound queue (host target), pending keys |
| `data_device.json`, `data_hosts.json`, `data_lock.json`, `data_locked_inbox.json` | Device (`K_device`) | Device ID/name/active host, paired hosts/tokens, PIN wrap config + auto-lock + failed counter, queued ciphertext envelopes received while locked |

- **Key hierarchy:** device root from `hal_secret_esp.c` derives `K_device`;
  PIN-derived PBKDF2-HMAC-SHA512 key (16-byte salt, 12,000 iterations, 6–12
  numeric digits) combined with device root wraps a random 32-byte `K_vault`
  via XSalsa20-Poly1305 (`data_lock.json`). Locking wipes vault data/keys from
  RAM, clears UI text, and shows the lock screen. Unlock reloads vault files
  and processes the locked inbox. Five wrong PINs start a 30 s cooldown
  doubling up to 5 min. Auto-lock defaults to 5 min (cycle 5/15/1 min/Off and
  Lock now in Device & Hosts). Firmware boots locked once a PIN exists.
- **Device root on firmware:** production builds use an eFuse key block with
  purpose `HMAC_UP` and `esp_hmac_calculate()` over `osm-device-root-v1`.
  Development/default builds burn **no fuses** and store a random root key in
  NVS namespace `osmdev` key `root`. `CONFIG_OSM_REQUIRE_EFUSE_ROOT` makes the
  production build reject the NVS fallback and fail closed when no HMAC_UP
  block exists; a provisioned HMAC_UP block whose HMAC call fails, or a
  corrupt/wrong-sized NVS dev root, also fails closed without generating a new
  root (see `main/Kconfig.projbuild`, `sdkconfig.production.defaults`).
- **microSD (`hal_sd_esp.c`):** optional, card never required. Mounts an
  existing FAT volume on SDMMC slot 1 (4-bit, pins in `osm_board_pins.h`) at
  `/sdcard` with `format_if_mount_failed=false`; FatFs LFN heap is enabled
  (`CONFIG_FATFS_LFN_HEAP=y`) for `osm_messages.dat`, and a 2 KiB internal
  DMA bounce buffer allocated once at boot keeps later SD mounts/transfers
  working with `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=0`. The X-ray style SD
  menu (`scr_sd.c`, header SD icon on Device & Hosts) shows status/usage,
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
- On-device Date & Time: tap status-bar clock (which shows 12-hour `H:MM
  AM/PM`), enter 24-hour `HH:MM` and `YYYY-MM-DD` on numeric keyboard, Save;
  Back returns to origin.
- Messages/contacts use device clock; conversation bubbles/inbox show local
  12-hour times with AM/PM and inbox sorts by timestamp.

### Identity, naming and diagnostics

- Device ID from eFuse base MAC (`esp_read_mac(out, ESP_MAC_BASE)`) formatted
  `OSM-AABBCCDDEEFF`; persists naturally across reflashes/resets. Device name
  user-editable in Device & Hosts, saved in `data_device.json`, broadcasts
  `OSM:DEV_NAME`, updates BLE INFO/status bar.
- `version.c`: version `0.2.0`, git short hash + `-dirty` from CMake
  `OSM_BUILD_ID`, `__DATE__ " " __TIME__` build timestamp.
- `OSM:DIAG` also includes `battery_valid`, `battery_pct`, `battery_mv` and
  `screen` (`on`/`dim`/`off`). Battery (GPIO8/ADC1_CH7) is refreshed every 10 s
  while the display is lit (30 s while off, and freshly forced for each
  `OSM:DIAG_REQ`) in `app_transport_poll()`, shown in
  the device status bar as a compact vertical fill gauge (`status_battery_icon`,
  `status_battery_fill`) + `status_battery` percent label, Diagnostics screen,
  web top bar chip and Device tab. No charger-status GPIO is available, so
  charging state is not reported.
- `hal_diag_esp.c`: reset reason (`esp_reset_reason()` mapped to Power-on,
  Software, Panic, Task/Interrupt WDT, Brownout, etc.), uptime, internal heap
  free/min/total, PSRAM free/total, LittleFS storage used/total, running app
  image length (`esp_image_get_metadata`) / partition size, and all tasks via
  `uxTaskGetSystemState()` (`CONFIG_FREERTOS_USE_TRACE_FACILITY=y`) with
  minimum free stack (high-water mark bytes). Exposed on Diagnostics screen and
  over `OSM:DIAG_REQ`/`OSM:DIAG:<json>` (web app Device tab).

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
  right group. Low battery turns the gauge and percent amber/red.
- Pending-sent key exchange wording: Contacts/Key Exchange show **Key queued
  (not sent)** while the key is locally queued, **Sending key...** while
  awaiting transport ACK, and **Waiting for key reply** / **Key sent -
  awaiting reply** once the key reached the Companion App queue.
- Battery: single-cell Li-ion voltage on GPIO8/ADC1_CH7 through a 100K/100K
  divider (2:1), sampled with `esp_adc` oneshot + curve/line calibration when
  available, mapped with a Li-ion curve (3.3-4.2 V) every 10 s while lit (30 s
  while the display is off). Values outside
  2.5-4.6 V are treated as no battery and the indicator hides. There is no
  charger-status GPIO, so charging state is not shown.
- All user-facing timestamps (status bar clock, conversation bubbles, Inbox
  metadata) use 12-hour `H:MM AM/PM`; Date & Time input fields stay 24-hour
  `HH:MM` for unambiguous manual entry.

### Memory

- `g_app` (~944 KB including the 32-entry locked inbox) in PSRAM with
  `EXT_RAM_BSS_ATTR` (`CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y`).
  Static `.ext_ram.bss` measures 966,932 B, leaving ~1,130,220 B (~1.08 MiB)
  PSRAM heap; worst-case `messages_save` 557,312 B peaks at ~1.53 MB of 2 MB.
  `messages_load()` parses internal and SD histories one at a time, so it stays
  at the same one-buffer peak rather than holding both decrypted copies.
- LVGL uses the C library allocator (`CONFIG_LV_USE_CLIB_MALLOC=y`);
  `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=0` sends its small widget/style/string
  allocations to PSRAM, keeping internal DMA RAM for display buffers, task
  stacks and per-SD-card FatFs/VFS state. On the dev board this leaves ~122 KB
  internal heap free after unlocking (~90 KB minimum; down from ~143 KB before
  PM/CPU power-down/BLE modem-sleep support), and runtime
  `hal_sd_format()`/remount and SD archive writes were verified on real
  hardware. FatFs uses `CONFIG_FATFS_LFN_HEAP=y` (PSRAM heap) for long names,
  and `hal_sd_esp.c` keeps one 2 KiB internal DMA bounce buffer for
  PSRAM-backed SD transfers.
- Measured image/build (ESP-IDF v5.5.5, dev defaults): 1,323,760 B app binary
  (`0x1432f0`, 68.4% free in 4 MB app partition; 773,392 B free in 2 MB slot);
  static `.ext_ram.bss`/PSRAM budget unchanged at 966,932 B, plus the 2 KiB DMA
  buffer; flash image total ~1.32 MB.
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
`tools/udev/99-osm-esp32s3.rules` for `/dev/ttyACM*` and USB device access.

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
reason JSON), `CMD:BATTERY`, `CMD:POWER` (query state/level/timeouts/overlay;
`POWER:ON|DIM|OFF`, `POWER:TIMEOUT:<dim_ms>:<off_ms>`) and `CMD:PM` (PM
max/min frequency and light-sleep flag) on the USB-Serial/JTAG console. Use
`tools/osm_dev/hw_ui.py`, `tests/firmware_ui_test.py`, or
`tests/firmware_storage_test.py`; protocol and safety notes are in
[`../docs/DEVELOPMENT.md`](../docs/DEVELOPMENT.md#debug-touch-console-dev-builds-only).
For real-hardware browser E2E, `tools/osm_dev/ble_tcp_proxy.py` maps the BLE
GATT peripheral to a virtual simulator port for `companion-app/run_local.py`
(see `tests/firmware_webapp_test.py`). Real Chrome Web Bluetooth can be tested
directly against the board with
`--enable-experimental-web-platform-features` (fresh profile and re-pairing
after a device unpair).

### ESP32-S3 QEMU firmware tests

`./dev firmware qemu-test` builds the headless QEMU test profile
(`CONFIG_OSM_QEMU_TEST`, `sdkconfig.qemu.defaults`) into `firmware/build-qemu/`
and runs it on `qemu-system-xtensa -M esp32s3 -m 8M`. The profile uses UART0
console, single-core FreeRTOS and DIO flash mode for QEMU compatibility,
replaces the ES3C35P display/touch with a headless LVGL display and replaces
NimBLE with an in-memory loopback transport harness. It runs real ESP-IDF NVS,
LittleFS, PSRAM, crypto, PIN vault, pairing, locked inbox, clock sync, outbox
ACK and encrypted-at-rest raw-flash checks across a software reboot
(39 phase-1 + 31 phase-2 checks). `./dev firmware qemu` launches the same image
interactively. QEMU does not emulate ST77922/ST7123, microSD, BLE radio or
production fuses; see [`../docs/DEVELOPMENT.md`](../docs/DEVELOPMENT.md) for
scope and limitations. QEMU tests are supplemental to the desktop simulator UX
suites and the physical checklist below.

Factory layout from `idf.py flash`:

| Offset | Contents |
|---|---|
| `0x0` | bootloader (dev 0x5710; production Secure Boot v2 + flash encryption 0xb000, fits below 0x10000) |
| `0x8000` (dev) / `0x10000` (prod) | partition table (`partitions.csv` / `partitions_production.csv`) |
| `0xf000` (dev) / `0x17000` (prod) | OTA data |
| `0x20000` | OSM app (4 MB slot dev, 2 MB FH4R2 layout) |
| `0x420000` | LittleFS storage (2 MB) |

Production layout (`partitions_production.csv` + `sdkconfig.production.defaults`)
moves `nvs` to `0x11000`, `otadata` to `0x17000` and `phy_init` to `0x19000`
because the secure bootloader exceeds the dev `0x8000` offset (0x9f40
unsigned / 0xb000 signed); `partitions_4mb_production.csv` is the matching
FH4R2 layout. See [`../docs/PRODUCTION_PROVISIONING.md`](../docs/PRODUCTION_PROVISIONING.md).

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
| Partition table | `partitions.csv` (4 MB app + 2 MB LittleFS) | `partitions_4mb.csv` (2 MB app + 1.875 MB LittleFS) |

`partitions_4mb.csv` is the dev reference layout and `partitions_4mb_production.csv`
is its production counterpart (partition table at `0x10000`); neither is
selected by the default ES3C35P build. Flash maths (4,194,304 bytes total):

| Region | Offset | Size | Notes |
|---|---|---|---|
| Bootloader/partition/otadata/phy | `0x0..0x20000` | 128 KiB | standard offsets fit |
| `factory` app | `0x20000` | 2,097,152 B (2 MiB) | current binary `0x1432f0` (1,323,760 B); 773,392 B (~755 KiB, 36.9%) free |
| `storage` LittleFS | `0x220000` | 1,966,080 B (480 blocks) | worst-case JSON data ~0.6 MB (+~0.5% OSM2 chunk overhead); >3x headroom |

PSRAM/RAM budget (2 MB PSRAM = 2,097,152 B):

- Static `.ext_ram.bss` (`g_app` + locked inbox + BLE bss) = **966,932 B**,
  leaving **~1,130,220 B (~1.08 MiB)** PSRAM heap after mapping.
- Largest transient heap use: `messages_save()` buffer at 256 messages =
  `256 + 256 * (1024*2 + 128)` = **557,312 B**; `app_outbox_save()` max
  **~69.6 KB**. They are not live simultaneously. Worst-case peak ≈ 1.53 MB
  of 2 MB PSRAM, leaving ~540 KB headroom. Typical queues use far less.
- Internal SRAM/DIRAM is identical across ESP32-S3 variants (126,319 B static
  of 341,760 B DIRAM, ~215 KB free before heap allocations). Keep
  `CONFIG_LV_USE_CLIB_MALLOC=y`, `LV_CACHE_DEF_SIZE=0`, and
  `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=0` so LVGL/FatFs clib allocations use
  PSRAM while explicit DMA/internal allocations stay in internal RAM. Fonts
  stay in flash rodata. Keep `CONFIG_FATFS_LFN_HEAP=y` for FAT long filenames
  and the 2 KiB SD DMA bounce buffer. Do not enable
  `CONFIG_SPIRAM_FETCH_INSTRUCTIONS`/`RODATA` without re-budgeting PSRAM.
- Current partition is factory-only (no OTA staging); 4 MB flash cannot hold
  two ~1.30 MB OTA slots plus storage. If OTA is required later, plan smaller
  app slots/LittleFS or use a larger-flash part. Production Secure Boot flash
  encryption adds bootloader/partition metadata overhead; rebuild and verify
  the signed production binary fits the 2 MB app slot before committing a
  custom PCB batch.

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
3. On Device & Hosts: rename device, pair a second host, select active host,
   verify the status bar shows the active host name and routing updates on
   switch; unpair from device and verify web shows Unpaired on device.
4. Send/receive encrypted messages both ways; verify ciphertext only appears
   in web app with recipient tag and plaintext decrypts on OSM.
5. Reboot with data present: identity, contacts, messages, outbox, device
   name, paired hosts and active host persist from LittleFS. On a provisioned
   dev board, `OSM_HARDWARE_STORAGE_TEST=1 ... pytest tests/firmware_storage_test.py`
   exercises contact/message writes across software resets via `CMD:RESET`.
   Verify `CMD:BATTERY`/compact `status_battery_icon` + `status_battery`
   reports the battery and hides when no plausible battery voltage is present.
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
9. PIN lock: setup/confirm PIN on first boot, lock via Device & Hosts,
   power-cycle (must boot locked), wrong PIN error/backoff, unlock restores
   vault; locked host ciphertext queues and processes on unlock; pairing while
   locked returns `PAIR_DENIED:locked`.
10. microSD: without a card the device runs normally on internal encrypted
    history. Insert a card and open the SD menu from Device & Hosts (header SD
    icon): verify mounted/usage, Format card requires the destructive confirms
    warning and shows step progress (FAT32, including cards that arrived
    unformatted/exFAT/FAT16/FAT32), Mount/Remount syncs history to the card
    (`/sdcard/osm_messages.dat`, encrypted, no plaintext), and Eject removes
    the card safely while history remains internal. Corrupt the card archive
    and confirm boot falls back to internal; an unformatted/foreign card can
    be formatted from the SD menu. A non-FAT32 card must never be auto-formatted
    at boot.
11. Production sample (separate unit, fuses burned): verify eFuse summary
    shows HMAC_UP root, Secure Boot v2 and flash encryption; confirm dev
    firmware logs no NVS root fallback; run acceptance tests in
    [`../docs/PRODUCTION_PROVISIONING.md`](../docs/PRODUCTION_PROVISIONING.md).
12. Power/display: confirm screen dims after 20 s and backlight turns off after
    60 s idle, touch wakes (first touch consumed when fully off), pairing
    requests wake the screen, busy format/unlock keeps the screen on, and the
    status LED clears while off. With USB attached confirm `CMD:PM` reports
    `max_mhz=160,min_mhz=80,light_sleep=1`; note USB-attached dev boards
    intentionally hold NO_LIGHT_SLEEP so the USB-Serial/JTAG console stays
    alive. Unplug USB to run on battery (no serial console then): confirm touch
    wake, BLE pairing/companion traffic and screen timeout behavior still work
    with automatic light sleep enabled between screen-off touch polls. Audio
    stays untouched (speaker amp shutdown GPIO1 held HIGH); USB serial logs
    heap free internal/PSRAM every 300 s.
