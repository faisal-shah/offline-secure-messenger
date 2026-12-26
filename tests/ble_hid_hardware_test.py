# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
#     "bleak",
#     "pyserial",
#     "pillow",
#     "cryptography",
# ]
# ///
"""Hardware BLE HOGP keyboard test over the real GATT HID service.

Gated by OSM_HARDWARE_BLE_HID_TEST=1. Requires the dev board in
USB-Serial/JTAG mode (so BLE, not USB, is the active HID sink) with a bonded
BlueZ adapter. The test connects with Bleak, subscribes to the HID Report
characteristic notifications, creates a Password Manager entry through the
touch debug console, long-presses the field to send it, and decodes the BLE
report stream as US-layout keyboard input.

    OSM_HARDWARE_BLE_HID_TEST=1 \\
        uv run --with pytest --with bleak --with pyserial --with pillow \\
               --with cryptography --no-project \\
               pytest tests/ble_hid_hardware_test.py -q -s

Optional env: OSM_BLE_ADDRESS (default CC:68:C7:8D:F3:BE), OSM_PORT,
OSM_HW_PIN (default 123456).
"""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import pytest
from bleak import BleakClient, BleakScanner

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from osm_dev.hw_ui import FirmwareUi, wait_for_console  # noqa: E402

ADDR = os.environ.get("OSM_BLE_ADDRESS", "CC:68:C7:8D:F3:BE")
PIN = os.environ.get("OSM_HW_PIN", "123456")
EXPECTED = "BleTest42"

pytestmark = pytest.mark.skipif(
    os.environ.get("OSM_HARDWARE_BLE_HID_TEST") != "1",
    reason="set OSM_HARDWARE_BLE_HID_TEST=1 to run BLE HOGP hardware test",
)

_USAGE = {0x04 + i: chr(ord("a") + i) for i in range(26)}
_USAGE.update({0x1E + i: str(i + 1) for i in range(9)})
_USAGE.update({0x27: "0", 0x2D: "-", 0x2E: "=", 0x2C: " "})


def _decode_reports(reports: list[bytes]) -> str:
    out = []
    for rep in reports:
        if len(rep) < 8:
            continue
        mod = rep[0]
        for usage in rep[2:8]:
            if usage == 0:
                continue
            ch = _USAGE.get(usage, f"<{usage:02x}>")
            if mod & 0x02 and "a" <= ch <= "z":
                ch = ch.upper()
            out.append(ch)
    return "".join(out)


def _sweep_home(ui) -> None:
    if ui.ui_state().get("screen") != "HOME":
        ui.swipe(160, 470, 160, 300, steps=10, step_ms=10)
        ui.wait_for(lambda: ui.ui_state().get("screen") == "HOME",
                    timeout=6.0, desc="HOME")


async def _run(ui) -> None:
    device = await BleakScanner.find_device_by_address(ADDR, timeout=8.0)
    assert device is not None, f"BLE device {ADDR} not found"
    client = BleakClient(device, timeout=20.0)
    await client.connect()
    reports: list[bytes] = []
    reports_evt = asyncio.Event()

    def on_notify(_ch, data):
        reports.append(bytes(data))
        if _decode_reports(reports) == EXPECTED:
            reports_evt.set()

    target = None
    for svc in client.services:
        for ch in svc.characteristics:
            if (ch.uuid.lower().startswith("00002a4d")
                    and "notify" in ch.properties):
                target = ch
                break
    assert target is not None, "HID Report notify characteristic not found"
    await client.start_notify(target, on_notify)
    try:
        hid = ui.cmd("CMD:HID_STATE")
        assert "available=1" in hid and "sink=ble-hogp" in hid, hid

        # Create an isolated Password Manager entry through the touch console.
        _sweep_home(ui)
        ui.tap_obj("home_app_passwords")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "PASSWORDS",
                    timeout=5.0, desc="PASSWORDS")
        before = {i for i in range(1, 33)
                  if ui.find_rect(f"pm_entry_row:{i}") is not None}
        ui.tap_obj("pm_add_entry_btn")
        ui.open_textarea("pm_new_title_input")
        ui.type_text("BleKbd")
        ui.tap_obj("pm_new_save_btn")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "PM_ENTRY",
                    timeout=5.0, desc="PM_ENTRY")
        ui.tap_obj("pm_edit_btn")
        ui.tap_obj("pm_add_field_btn")
        ui.tap_obj("pm_type_password_btn")
        ui.open_textarea("pm_field_value_input")
        ui.type_text(EXPECTED)
        ui.tap_obj("pm_field_save_btn")
        ui.wait_for(lambda: ui.ui_state().get("modals") == "0",
                    timeout=5.0, desc="field saved")
        ui.tap_obj("pm_done_btn")
        ui.tap_obj("back_btn")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "PASSWORDS",
                    timeout=5.0, desc="PASSWORDS after save")
        after = {i for i in range(1, 33)
                 if ui.find_rect(f"pm_entry_row:{i}") is not None}
        new_ids = sorted(after - before)
        assert len(new_ids) == 1, (before, after)
        entry_id = new_ids[0]
        ui.tap_obj(f"pm_entry_row:{entry_id}")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "PM_ENTRY",
                    timeout=5.0, desc="PM_ENTRY send")
        try:
            res = await asyncio.to_thread(ui.long_press_obj, "pm_field_row:0",
                                          700)
            assert res.startswith("CMD:OK:longpress"), res
            await asyncio.wait_for(reports_evt.wait(), timeout=6.0)
            assert _decode_reports(reports) == EXPECTED
            assert "Sent to keyboard" in (ui.text("pm_send_status") or "")
        finally:
            # Delete the test entry and return Home.
            ui.tap_obj("pm_edit_btn")
            ui.tap_obj("pm_delete_entry_btn")
            ui.tap_obj("pm_delete_confirm_btn")
            ui.wait_for(lambda: ui.ui_state().get("screen") == "PASSWORDS"
                        and ui.find_rect(f"pm_entry_row:{entry_id}") is None,
                        timeout=5.0, desc="PM entry deleted")
            ui.tap_obj("back_btn")
            ui.wait_for(lambda: ui.ui_state().get("screen") == "HOME",
                        timeout=5.0, desc="HOME")
    finally:
        try:
            await client.stop_notify(target)
        except Exception:
            pass
        try:
            await client.disconnect()
        except Exception:
            pass


def test_ble_hogp_keyboard_password_manager_field():
    ui = wait_for_console(os.environ.get("OSM_PORT"), timeout=20.0,
                          ready_timeout=8.0)
    try:
        assert ui.wait_ready(timeout=8).startswith("CMD:PONG:")
        hid = ui.cmd("CMD:HID_STATE")
        assert "sink=usb-hid" not in hid, (
            "board is in USB composite mode; run this test in USJ mode")
        if ui.lock_state()["locked"]:
            ui.open_textarea("lock_pin_input")
            ui.type_text(PIN)
            ui.tap_obj("unlock_btn", timeout=60.0)
        _sweep_home(ui)
        asyncio.run(_run(ui))
        ui.cmd("CMD:LOCK")
    finally:
        ui.close()
