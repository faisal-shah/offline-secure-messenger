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
  or the board resets for any reason. Production builds set
  `CONFIG_OSM_USB_OTG_DEFAULT_ON=y` and own the PHY on every boot.
- `firmware/main/main.c`: calls `usb_mode_boot_check()` after NVS init, then
  `usb_mode_start_after_app()` after app/transport init. On success the shared
  USB PHY mux routes the internal FSLS PHY to USB-OTG (`sw_hw_usb_phy_sel=1`,
  `sw_usb_phy_sel=1`), USJ interrupts are masked, TinyUSB is installed and a
  `ESP_PM_NO_LIGHT_SLEEP` lock is held while USB-OTG is active (ESP32-S3 cannot
  reliably wake from light sleep on USB resume). On init failure a one-shot
  boot restarts into USB-Serial/JTAG; a production boot keeps BLE running.
- `firmware/main/debug_ui.c`: dev-only console commands `CMD:USB_STATE`,
  `CMD:USB_OTG:<30..3600>` (arms one-shot and resets), `CMD:USB_OTG:CANCEL`.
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
lines). The host sends fragments on `0xFE03`; the device sends on `0xFE02`.
Everything above the transport (protocol v2 pairing, `AUTH_REQ` challenge-HMAC
reconnect, TOTP v2 provisioning, diagnostics, clock sync, signed `.osmfw`
firmware update with the same verification/physical approval/locked denial)
works unchanged over USB because it uses the shared transport/app code.

## Companion App (Web Serial)

`companion-app/transports.js` implements `WebSerialLink` over Web Serial
(`navigator.serial`, Chrome/Edge desktop). It opens ports at 115200 baud
(CDC ignores the rate), writes `[len BE][0xFE03 BE][fragment]` frames and
incrementally decodes device `0xFE02` frames (split/coalesced transfers,
rejects zero/oversized frames). The sidebar exposes **Pair USB** when Web
Serial is available; paired USB records store `usb: true` and reconnect via
the granted serial port (or the chooser when multiple ports exist). The local
Playwright test injects a mock Web Serial port that speaks the real CDC
framing through `run_local.py` and verifies pairing, reconnect, TOTP
provisioning and signed firmware update.

## Validation and host tools

- Unit/simulator coverage: `tests/usb_cdc_client_test.py` verifies the Python
  host CDC framing adapter; Node tests verify `UsbCdcFrameDecoder` and
  `WebSerialLink` framing; `companion-app/tests/ui_test.py` exercises pairing,
  reconnect, TOTP provisioning and OTA over mock Web Serial CDC; simulator and
  QEMU suites cover shared protocol v2/auth/TOTP/OTA; firmware dev/QEMU/prod
  profiles compile the USB stack (QEMU profile omits USB-OTG hardware).
- Hardware harness (gated): `tests/usb_hardware_test.py` with
  `OSM_HARDWARE_USB_TEST=1` drives protocol v2 pairing/reconnect, diagnostics,
  TOTP v2 provisioning and signed OTA over `/dev/ttyACM*` (`303a:8053`),
  checks CTAPHID INIT/PING/CTAP2 GetInfo/U2F_VERSION over the FIDO hidraw
  node, optionally runs MakeCredential/GetAssertion/Reset
  (`OSM_USB_FIDO_WRITE=1`), and can capture Linux HID keyboard events
  (`OSM_USB_KEYBOARD_MANUAL=1`).
- Host Python client: `tests/usb_cdc_client.py` (`UsbCdcClient` is a
  socket-like adapter over a serial port compatible with `TcpClient`).
- Bench activation (dev board, no fuses burned): one-shot arming from
  `/dev/ttyACM0` re-enumerated as `303a:8053` with interfaces CDC-ACM
  (`cdc_acm`, `/dev/ttyACM0`, `/dev/serial/by-id/usb-OSM_OSM_Security_Key_<uid>-if00`),
  boot HID keyboard (`usbhid`, input event26) and FIDO HID (`/dev/hidraw9`,
  report descriptor usage page `0xF1D0`). FIDO CTAPHID INIT/PING/CTAP2
  GetInfo/U2F_VERSION passed over hidraw while the device was locked
  (`tests/usb_hardware_test.py::test_usb_fido_hid_ctaphid_ctap2_and_u2f`).
  Legacy PAIR/PAIR2/AUTH CDC protocol tests and Web Serial hardware pairing
  still need the host udev rule installed for `303a:8053` (updated in
  `tools/udev/99-osm-esp32s3.rules`; run `./dev setup udev` once and replug).
- **Recovery bug found and fixed (physical re-test pending):** after the
  300 s inactivity timeout the device disconnected from the composite mode
  but did not re-enumerate as USB-Serial/JTAG because the `RTCCNTL` USB PHY
  mux bits survive a software reset and the dev console does not install the
  USJ driver. `usb_mode_boot_check()` now restores the internal PHY to USJ
  (`usb_serial_jtag_ll_phy_enable_external(false)`, pad enable) whenever the
  one-shot flag is absent (and on watchdog timer failure), so the next boot
  returns to the dev console. Dev/QEMU/prod builds were rebuilt after the fix;
  the bench board was left untouched per safety policy and needs a physical
  RESET/power-cycle before re-verification. Treat the original bench result as:
  composite activation and FIDO/descriptor enumeration validated; auto-recovery
  code fixed but pending physical confirmation (manually RESET/power-cycle the
  bench board before treating it as recovered).
- Hardware notes: real OS/browser WebAuthn clients, Windows/macOS USB HID and
  Web Serial behavior, CDC pairing/TOTP/OTA, keyboard event capture and
  physical recovery re-test remain pending; the dev board must never burn
  fuses or hold real data. BLE and USB HID keyboard outputs are both active
  when both links are ready; a plugged-in USB host sees the device as a
  keyboard/FIDO token while unlocked (same trust caveat as BLE HOGP).
