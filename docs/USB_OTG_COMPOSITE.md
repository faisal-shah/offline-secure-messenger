# USB-OTG Composite Transport

The ESP32-S3's native USB PHY (GPIO19/20) is shared by the USB-Serial/JTAG
controller and the USB-OTG device peripheral. Development firmware keeps
USB-Serial/JTAG (VID:PID `303a:1001`) as its default boot mode for flashing,
monitor, JTAG and the dev touch console. The same firmware also contains a
TinyUSB composite USB-OTG device (VID:PID `303a:8053`, product
`OSM Security Key`) that exposes three interfaces on one cable:

| Interface | Class | Endpoints | Purpose |
|---|---|---|---|
| CDC-ACM (interfaces 0+1) | EP1 IN notification, EP2 OUT/IN | OSM protocol v2 over a serial port (`/dev/ttyACM*`), Web Serial in the Companion App |
| HID keyboard (interface 2) | boot keyboard, EP3 IN | 8-byte boot-compatible reports from Password Manager, US layout, Caps Lock LED state |
| HID FIDO (interface 3) | HID usage page `0xF1D0`/usage `0x01`, EP4 OUT/IN | 64-byte CTAPHID reports for FIDO2/U2F (MakeCredential, GetAssertion, U2F register/authenticate, Reset) |

Device/interface strings: manufacturer `OSM`, product `OSM Security Key`,
serial `OSM-<12 hex device UID>`, interfaces `OSM CDC Serial`,
`OSM HID Keyboard`, `OSM FIDO HID`.

## Firmware integration

- `firmware/main/usb_composite.c/.h`: custom TinyUSB descriptors and class
  callbacks. CDC RX bytes are reassembled on the app/LVGL task and fed into
  the shared transport as slot 4 (`TRANSPORT_USB_CLIENT_IDX`,
  `TRANSPORT_MAX_CLIENTS=5`; slots 0-3 remain NimBLE BLE clients). CDC frames
  use the same framing as the TCP simulator transport:
  `[u32 payload_len BE][u16 char_uuid BE][fragment]`, with fragment payloads
  produced/consumed by `transport_common.c` (200-byte MTU, ACKs, reassembly).
  FIDO OUT reports are queued from the TinyUSB task to the app task; HID
  keyboard IN reports are sent from the app task through `hal_hid_esp.c`.
- `firmware/main/usb_mode.c/.h`: boot-mode selection and PHY mux. Dev builds
  default to USB-Serial/JTAG; a one-shot NVS flag (namespace `osmusb`, key
  `otg_once`, seconds 30-3600) is armed from the dev console and consumed at
  early boot before any USB init. If clearing the flag fails, the device stays
  in USB-Serial/JTAG mode. In one-shot mode an inactivity timer reboots to
  USB-Serial/JTAG if the host shows no USB/CDC/HID activity within the timeout
  or the board resets for any reason; `CMD:USB_OTG:CANCEL` reports failure if
  the watchdog callback has already committed to that restart. Production
  builds set
  `CONFIG_OSM_USB_OTG_DEFAULT_ON=y` and own the PHY on every boot.
- `firmware/main/main.c`: calls `usb_mode_boot_check()` after NVS init, then
  `usb_mode_start_after_app()` after app/transport init. On success the shared
  USB PHY mux routes the internal FSLS PHY to USB-OTG (`sw_hw_usb_phy_sel=1`,
  `sw_usb_phy_sel=1`), USJ interrupts are masked, TinyUSB is installed and a
  `ESP_PM_NO_LIGHT_SLEEP` lock is created before PHY takeover and held while
  a USB host is actually attached/mounted (ESP32-S3 cannot reliably wake from
  light sleep on USB resume). The PM lock is created
  before taking over the PHY but acquired only while a host is attached and
  mounted (`usb_mode_set_attached()`), so battery-only production units with
  no USB host can still enter automatic light sleep; a host attached while the
  device is already asleep needs a touch wake/replug because the FSLS PHY
  cannot resume from light sleep. Lock/create/init failure cleans up the
  timer/PM lock, restores the USJ PHY and returns false (one-shot boots
  restart into USB-Serial/JTAG; a production boot keeps BLE running).
- `firmware/main/debug_ui.c`: dev-only console commands `CMD:USB_STATE`,
  `CMD:USB_OTG:<30..3600>` (arms one-shot and resets), `CMD:USB_OTG:CANCEL`.
  The composite CDC debug mux also ignores bare CR/LF lines at a frame
  boundary so blank lines cannot be misread as binary frame headers.
- Dev console activation helper:
  `python3 tools/osm_dev/usb_mode.py arm --seconds 300 --yes` (also
  `status`, `cancel`; requires `--yes`).

Safety/recovery: do not enable `CONFIG_OSM_USB_OTG_DEFAULT_ON` on dev boards
without a recovery path. A one-shot board that loses the host or times out
reboots to USB-Serial/JTAG automatically; a board that resets returns to
USB-Serial/JTAG because the one-shot flag is consumed before USB init.
Production images have no USJ console and flash/recovery uses the BOOT button
plus ROM download mode before production fuses disable ROM download.

## Protocol over CDC-ACM

The CDC-ACM byte stream carries transport frames (not textual `CMD:` console
lines). The host sends control fragments on `0xFE03`, firmware binary stream
frames on `0xFE06` (`[u32 LE offset][raw image bytes]`, up to 1024-byte frame
payload), and the device sends on `0xFE02`. Everything above the transport
(protocol v2 pairing, `AUTH_REQ` challenge-HMAC reconnect, TOTP v2
provisioning, diagnostics, clock sync, signed `.osmfw` firmware update with
the same verification/physical approval, unlock-required policy) works over
USB while unlocked because it uses the shared transport/app code; image bytes
bypass the text envelope layer and use the binary firmware-data ring (32 KiB
window). While locked the OSM transport is stopped: `usb_osm_send_raw`/
`usb_osm_can_send` refuse, binary OSM protocol frames are discarded and no
client/session is created. The normal parser consumes a frame before invoking
callbacks so a callback that fails closed and locks cannot underflow receive
state. The composite device may still enumerate its USB functions, but while
locked FIDO HID input reports are ignored (no CTAPHID responses), the FIDO
report queue/channel state is cleared at lock, keyboard HID output is refused,
and FIDO vault operations are denied; dev-only debug lines remain accepted
through the debug-only mux described below.

Dev builds (`CONFIG_OSM_DEBUG_UI`) multiplex the line-oriented `CMD:` touch
debug console on this same CDC stream. Valid OSM protocol frames start with a
4-byte length <= 1024, so the first byte is always `0x00`; at frame boundaries
printable ASCII is parsed as a debug command line and answered as plain
`CMD:...\n` text. When the transport is stopped (locked), the dev path accepts
only printable `CMD:` lines (`usb_dbg_only_feed`/`poll`), discards complete
length-prefixed binary frames including any embedded newline/text, and creates
no OSM client/session. Production builds compile the debug mux out, drain and
discard CDC RX while locked, and keep no OSM client/session.
`tests/usb_cdc_client.py` (`CdcMuxSocket`) separates plain debug lines
from binary frames for `TcpClient`, and `tools/osm_dev/hw_ui.py`
(`RemoteDebugUi`) wraps it with the simulator/hardware touch-console API.
This is how the automated composite tests unlock the board and approve
pairing, FIDO and update prompts over only the CDC cable. `CMD:RESET` and
`CMD:USB_OTG` replies are flushed on both debug paths before restarting: the
USJ console writes/fsyncs then waits 500 ms, and the composite CDC debug mux
polls `tud_cdc_write_flush()` and waits 500 ms before `esp_restart()` so
`CMD:OK:reset` / `CMD:OK:usb_otg_armed` survives USB re-enumeration.

## Companion App (Web Serial)

`companion-app/transports.js` implements `WebSerialLink` over Web Serial
(`navigator.serial`, Chrome/Edge desktop). It opens ports at 115200 baud
(CDC ignores the rate), writes `[len BE][uuid BE][payload]` frames on `0xFE03`
(control) or `0xFE06` (binary firmware stream), and incrementally decodes
device `0xFE02` frames (split/coalesced transfers, rejects zero/oversized
frames). The sidebar exposes **Pair USB** when Web
Serial is available; paired USB records store `usb: true` and reconnect via
the granted serial port (or the chooser when multiple ports exist). The local
Playwright test injects a mock Web Serial port that speaks the real CDC
framing through `run_local.py` and verifies pairing, reconnect, TOTP
provisioning and signed firmware update.

## Validation and host tools

- Unit/simulator coverage: `tests/usb_cdc_client_test.py` verifies the Python
  host CDC framing adapter and `CdcMuxSocket` separation of debug lines from
  protocol frames; Node tests verify `UsbCdcFrameDecoder` and `WebSerialLink`
  framing; `companion-app/tests/ui_test.py` exercises pairing, reconnect, TOTP
  provisioning and OTA over mock Web Serial CDC; simulator and QEMU suites
  cover shared protocol v2/auth/TOTP/OTA; firmware dev/QEMU/prod profiles
  compile the USB stack (QEMU profile omits USB-OTG hardware).
- Automated hardware suite (gated by `OSM_HARDWARE_USB_TEST=1`):
  `tests/usb_composite_hardware_test.py` arms a one-shot composite boot when
  the board is in USJ mode and drives the CDC protocol + debug console. It
  covers protocol v2 pairing, diagnostics, TOTP v2 provisioning and device UI
  verification/deletion, reconnect challenge-response auth, FIDO HID against
  the local Auth Test Site (discoverable FIDO2 and non-discoverable U2F-style
  credential registration/login plus `U2F_VERSION`), Password Manager → USB
  HID keyboard output captured from Linux evdev (`OSMtest123` including
  Shift), and signed OTA with the real `firmware/build/osm_firmware.bin`
  installing to the inactive slot and rebooting into it with host records
  preserved, plus a composite-debug `CMD:RESET` test that verifies the reply
  arrives before reboot, the one-shot flag is cleared and the board returns to
  USB-Serial/JTAG with lock/data state preserved, plus a locked-USB test
  asserting CTAPHID INIT gets no reply while locked, a CDC binary frame with
  newline-delimited `CMD:PING` is discarded without executing (one reply for
  the following real command), and unlock restores FIDO HID. Final 0.6.2 results are
  recorded in `HARDENING.md`; the 0.6.2 release snapshot run on the bench dev
  board (build `cce3857-dirty`, 1,648,592 B, no eFuses burned, production
  never flashed) passed 5/5 in 72.29 s; the 1,648,592 B image streamed over
  `0xFE06` (`max_frame=1024`, `window=32768`) in 20.50 s (21.41 s
  stream+verify/install, 75.1 KB/s), version 0.6.2 build `usb-hardware`;
  leaves the board in USJ mode. Working-tree rerun (`cce3857-dirty`,
  1,653,616 B) passed 6/6 in 91.65 s; stream 20.32 s, stream+verify/install
  21.24 s (76.0 KB/s), leaving the board in USJ mode. 0.6.2 release snapshot
  power-fault run passed 10/10 in 360.63 s (6:00; 9 tests without the
  destructive ERASE gate), and snapshot BLE auth-site / BLE HOGP HID hardware
  suites passed 3/3 in 57.96 s / 1/1 in 29.92 s respectively (bench links
  OS-bonded; full-chip erase removes the board-side bond, recreate it before
  BLE tests). The power-fault suite requires a battery-free board (or one
  whose 3.3 V rail drops on VBUS removal); with the bench battery attached,
  VBUS cuts only re-enumerate the still-running board, so the current-tree
  full power-fault rerun was not possible.
- Linux hidraw/evdev helpers live in `tests/usb_hid_helpers.py`; the
  automated composite suite uses them for FIDO HID and keyboard capture.
- Host Python client: `tests/usb_cdc_client.py` (`UsbCdcClient` is a
  socket-like adapter over a serial port compatible with `TcpClient`).
- Bench validation (dev board, no fuses burned, battery-free power cycling via
  the switchable hub):
  - one-shot arming enumerates `303a:8053` with CDC-ACM
    (`/dev/ttyACM*`, `/dev/serial/by-id/usb-OSM_OSM_Security_Key_<uid>-if00`),
    HID keyboard (303a:8053 input event) and FIDO HID (`hidraw`, report
    descriptor usage page `0xF1D0`); `lsusb` shows the four composite
    interfaces.
  - CDC protocol v2 pairing/auth/reconnect, TOTP provisioning, and signed OTA
    with the real dev image (`fw_slot` switched `ota_0` → `ota_1` after
    reboot) passed over composite mode, including device-side approval via the
    multiplexed debug console.
  - USB FIDO `MakeCredential`/`GetAssertion`/`Reset` passed for both resident
    and non-resident credentials while verified by the local auth test site.
  - USB HID keyboard output from Password Manager (including uppercase Shift)
    was captured on Linux evdev as the exact expected text.
  - Inactivity timeout recovery: arming a 30 s one-shot composite boot, then
    leaving USB idle, rebooted back to `303a:1001` USB-Serial/JTAG after
    ~31.8 s; `CMD:USB_STATE` reported `active=0,one_shot=0`, the debug console
    answered, and the reset reason was `Software` with fresh uptime. The PHY
    mux restore fix is confirmed on hardware.
  - Switchable hub power control: the Plugable USBC-HUB7BC uses two cascaded
    VIA Labs hub stages per speed (`2109:2817` USB2 ×2, `2109:0817` USB3 ×2).
    The board is at USB2 path `1-1.3.3`; VBUS is only cut when PORT_POWER is
    cleared on both the USB2 and USB3 controller of the matched hub stage.
    `tools/osm_dev/usb_power.py` resolves this pair and cycles the port. With
    the battery disconnected, a 6 s off window produces a real `Power-on`
    reset (cold boot, BLE off while unpowered) and a clean return to
    USB-Serial/JTAG. See `docs/DEVELOPMENT.md` for the one-time udev rule.
  - Power-fault tests (`tests/hardware_power_fault_test.py`, gated by
    `OSM_HARDWARE_POWER_FAULT_TEST=1`) verify one-shot timeout recovery, cold
    power-cycle recovery from composite mode, cutting power mid-OTA over USB
    composite and BLE (running slot, host records and storage remain intact),
    power cuts after the final image ACK (verify/commit) and after
    `FW_INSTALLED` (cold boot must confirm the new slot), persisted PIN
    cooldown across a cold power cut, power loss during a pairing prompt (no
    phantom host record), and TOTP entry persistence across a sudden power
    loss. With `OSM_HARDWARE_POWER_FAULT_ERASE=1`, it also cuts power during
    the in-app factory erase (boot recovery completes the wipe to Setup) and
    during PBKDF2 vault creation (no partial PIN config), then completes
    normal Setup and unlock. Hardware results are in `HARDENING.md`.
- Remaining platform notes: real OS/browser Web Serial host behavior on
  Windows/macOS and live physical-touch testing remain manual; the dev board
  must never burn fuses or hold real data. BLE and USB HID keyboard outputs are
  both active when both links are ready; a plugged-in USB host sees the device
  as a keyboard/FIDO token while unlocked (same trust caveat as BLE HOGP).
