#!/usr/bin/env python3
"""Arm/query/cancel the dev firmware's one-shot USB-OTG composite mode.

Usage (from repository root):
    python3 tools/osm_dev/usb_mode.py status [--port /dev/ttyACM0]
    python3 tools/osm_dev/usb_mode.py arm --seconds 300 --yes [--port /dev/ttyACM0]
    python3 tools/osm_dev/usb_mode.py cancel [--port /dev/ttyACM0]

The dev build boots USB-Serial/JTAG by default. `arm` writes a one-shot NVS
flag (30-3600 s) and resets the device; early boot consumes the flag and
switches the shared PHY to the USB-OTG composite device (CDC-ACM OSM + HID
keyboard + FIDO HID). If the USB host does not show activity within the
timeout, or the board resets for any reason, the next boot returns to the
USB-Serial/JTAG debug console. Requires `--yes` because the serial console
disappears until the timeout/reboot.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from osm_dev.hw_ui import FirmwareUi  # noqa: E402

MIN_SECONDS = 30
MAX_SECONDS = 3600


def _parse_kv(resp: str, prefix: str) -> dict[str, str]:
    if not resp.startswith(prefix):
        raise RuntimeError(f"unexpected response: {resp!r}")
    out = {}
    for item in resp[len(prefix):].split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            out[k] = v
    return out


def usb_status(port: str | None = None) -> dict[str, str]:
    with FirmwareUi(port) as ui:
        ui.wait_ready(timeout=5.0)
        return _parse_kv(ui.cmd("CMD:USB_STATE"), "CMD:USB_STATE:")


def arm_one_shot(port: str | None, seconds: int) -> str:
    if not MIN_SECONDS <= seconds <= MAX_SECONDS:
        raise ValueError(f"seconds must be in {MIN_SECONDS}..{MAX_SECONDS}")
    with FirmwareUi(port) as ui:
        ui.wait_ready(timeout=5.0)
        resp = ui.cmd(f"CMD:USB_OTG:{seconds}", timeout=5.0)
        if not resp.startswith("CMD:OK:usb_otg_armed:"):
            raise RuntimeError(f"arm failed: {resp!r}")
        return resp


def cancel_one_shot(port: str | None = None) -> str:
    with FirmwareUi(port) as ui:
        ui.wait_ready(timeout=5.0)
        resp = ui.cmd("CMD:USB_OTG:CANCEL")
        if not resp.startswith("CMD:OK:usb_otg_cancelled"):
            raise RuntimeError(f"cancel failed: {resp!r}")
        return resp


def main(argv: list[str] | None = None) -> int:
    port_help = "USB-Serial/JTAG console port (default /dev/ttyACM*)"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", default=None, help=port_help)
    sub_port = argparse.ArgumentParser(add_help=False)
    sub_port.add_argument("--port", default=argparse.SUPPRESS, help=port_help)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("status", parents=[sub_port])
    p_arm = sub.add_parser("arm", parents=[sub_port])
    p_arm.add_argument("--seconds", type=int, default=300)
    p_arm.add_argument("--yes", action="store_true")
    sub.add_parser("cancel", parents=[sub_port])
    args = parser.parse_args(argv)

    if args.action == "status":
        st = usb_status(args.port)
        print("USB mode: active={active} one_shot={one_shot} "
              "timeout_s={timeout_s} armed={armed}".format(**st))
        return 0
    if args.action == "cancel":
        print(cancel_one_shot(args.port))
        return 0
    if not args.yes:
        print("Refusing to switch the USB PHY to OTG without --yes.\n"
              "The USB-Serial/JTAG console will disappear until the one-shot\n"
              "timeout or a reset; see docstring.", file=sys.stderr)
        return 2
    print(arm_one_shot(args.port, args.seconds))
    print("Device resetting into USB-OTG composite mode; CDC appears as "
          "VID:PID 303a:8053 (/dev/ttyACM* udev symlink).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
