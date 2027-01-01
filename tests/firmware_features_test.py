# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
# ]
# ///
"""Hardware feature smoke test: Home launcher, edge swipe, encrypted
Password Manager and TOTP Authenticator CRUD via the real touchscreen.

Requires a provisioned dev board (PIN + identity, PIN 123456 by default).
Deletes all entries it creates and leaves the board locked.

    OSM_HARDWARE_FEATURES_TEST=1 OSM_PORT=/dev/ttyACM0 \
        uv run --with pytest --with pyserial --no-project pytest \
        tests/firmware_features_test.py -v -s
"""
from __future__ import annotations

import base64
import os
import re
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

from osm_dev.hw_ui import FirmwareUi, wait_for_console  # noqa: E402

pytestmark = pytest.mark.skipif(
    os.environ.get("OSM_HARDWARE_FEATURES_TEST") != "1",
    reason="set OSM_HARDWARE_FEATURES_TEST=1 to run hardware feature tests",
)


def _open_board(port: str | None, timeout: float = 20.0,
                identity: dict | None = None) -> FirmwareUi:
    return wait_for_console(port, identity=identity, timeout=timeout,
                            ready_timeout=4.0)


def _unlock_to_home(ui: FirmwareUi, pin: str) -> None:
    lk = ui.lock_state()
    if lk["locked"]:
        ui.open_textarea("lock_pin_input")
        ui.type_text(pin)
        ui.tap_obj("unlock_btn", timeout=60.0)
    st = ui.ui_state()
    if st.get("screen") != "HOME":
        # An unlocked board may be left on another app screen by a previous
        # test (e.g. storage leaves it on Contacts); use the bottom-edge swipe.
        ui.swipe(160, 470, 160, 300, steps=10, step_ms=10)
    ui.wait_for(lambda: ui.ui_state().get("screen") == "HOME",
                timeout=10.0, desc="HOME after unlock")
    assert ui.ui_state()["keyboard"] == "0"


def _swipe_home(ui: FirmwareUi) -> None:
    ui.swipe(160, 470, 160, 300, steps=10, step_ms=10)
    ui.wait_for(lambda: ui.ui_state().get("screen") == "HOME",
                timeout=5.0, desc="HOME after bottom-edge swipe")


def test_home_swipe_and_encrypted_feature_ui():
    pin = os.environ.get("OSM_HW_PIN", "123456")
    ui = _open_board(os.environ.get("OSM_PORT"))
    try:
        lk = ui.lock_state()
        if lk["pin"] == 0:
            pytest.skip("hardware board has no provisioned PIN")
        _unlock_to_home(ui, pin)
        assert ui.lock_state()["identity"] == 1
        st = ui.ui_state()
        assert st["screen"] == "HOME", st
        assert st["keyboard"] == "0" and st["modals"] == "0", st
        for name in (
            "home_title", "home_app_chats", "home_app_contacts",
            "home_app_settings", "home_app_time", "home_app_passwords",
            "home_app_auth", "home_app_security_key", "home_app_lock",
        ):
            assert ui.find_rect(name), f"missing {name}"
        assert ui.text("home_title") == "Apps"

        # Mid-screen swipes do not navigate; bottom-edge swipe returns Home.
        ui.tap_obj("home_app_contacts")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "CONTACTS",
                    timeout=5.0, desc="CONTACTS")
        ui.swipe(160, 280, 160, 100, steps=8, step_ms=10)
        time.sleep(0.15)
        assert ui.ui_state()["screen"] == "CONTACTS"
        _swipe_home(ui)

        # Security Key screen reflects the unlocked FIDO store.
        ui.tap_obj("home_app_security_key")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "FIDO",
                    timeout=5.0, desc="FIDO")
        assert "ready" in ui.text("fido_status")
        assert "Stored credentials:" in ui.text("fido_counts")
        transport_text = ui.text("fido_transport")
        assert "BLE" in transport_text and "USB" in transport_text
        ui.tap_obj("back_btn")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME",
                    timeout=5.0, desc="HOME from Security Key")

        # Password Manager: create entry, add two fields, check HID stub
        # feedback, persist across lock/unlock, then delete.
        ui.tap_obj("home_app_passwords")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "PASSWORDS",
                    timeout=5.0, desc="PASSWORDS")
        assert ui.find_rect("pm_empty")
        ui.tap_obj("pm_add_entry_btn")
        assert ui.ui_state()["modals"] == "1"
        ui.open_textarea("pm_new_title_input")
        ui.type_text("Bank")
        ui.tap_obj("pm_new_save_btn")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "PM_ENTRY",
                    timeout=5.0, desc="PM_ENTRY")
        assert ui.text("pm_entry_title") == "Bank"
        ui.tap_obj("pm_edit_btn")
        ui.tap_obj("pm_add_field_btn")
        ui.tap_obj("pm_type_username_btn")
        ui.open_textarea("pm_field_value_input")
        ui.type_text("alice")
        ui.tap_obj("pm_field_save_btn")
        ui.wait_for(lambda: ui.ui_state()["modals"] == "0", timeout=5.0,
                    desc="username saved")
        ui.tap_obj("pm_add_field_btn")
        ui.tap_obj("pm_type_password_btn")
        ui.open_textarea("pm_field_value_input")
        ui.type_text("s3cret")
        ui.tap_obj("pm_field_save_btn")
        ui.wait_for(lambda: ui.ui_state()["modals"] == "0", timeout=5.0,
                    desc="password saved")
        ui.tap_obj("pm_done_btn")
        assert ui.text("pm_field_type:0") == "Username"
        assert ui.text("pm_field_value:0") == "alice"
        assert ui.text("pm_field_type:1") == "Password"
        assert ui.text("pm_field_value:1") == "s3cret"
        # Long-press sends to an active HID sink, or reports no keyboard when
        # no BLE HOGP/USB HID host is connected.
        hid_state = ui.cmd("CMD:HID_STATE")
        hid_available = "available=1" in hid_state
        ui.long_press_obj("pm_field_row:1")
        if hid_available:
            ui.wait_for(lambda: "Sent to keyboard (6 chars)" in
                        (ui.text("pm_send_status") or ""),
                        timeout=10.0, desc="HID send feedback")
        else:
            ui.wait_for(lambda: "No keyboard" in (ui.text("pm_send_status") or ""),
                        timeout=5.0, desc="No keyboard connected feedback")
        ui.tap_obj("back_btn")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "PASSWORDS",
                    timeout=5.0, desc="PASSWORDS list")
        pm_rows = [i for i in range(1, 33)
                   if ui.find_rect(f"pm_entry_row:{i}") is not None]
        assert len(pm_rows) == 1, pm_rows
        pm_id = pm_rows[0]
        assert ui.text(f"pm_entry_title:{pm_id}") == "Bank"
        ui.tap_obj("back_btn")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME",
                    timeout=5.0, desc="HOME from Passwords")

        # Authenticator: add local Base32 entry, swipe Home from the list,
        # verify clock-unset behavior without a synced clock.
        ui.tap_obj("home_app_auth")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "TOTP",
                    timeout=5.0, desc="TOTP")
        assert ui.find_rect("totp_empty")
        ui.tap_obj("totp_add_btn")
        assert ui.ui_state()["modals"] == "1"
        ui.open_textarea("totp_new_uri_input")
        ui.type_text("JBSWY3DPEHPK3PXP")
        ui.tap_obj("totp_new_save_btn")
        ui.wait_for(lambda: ui.ui_state()["modals"] == "0", timeout=5.0,
                    desc="TOTP saved")
        totp_rows = [i for i in range(1, 33)
                     if ui.find_rect(f"totp_entry_row:{i}") is not None]
        assert len(totp_rows) == 1, totp_rows
        totp_id = totp_rows[0]
        assert ui.text(f"totp_entry_name:{totp_id}") == "TOTP entry"
        code = ui.text(f"totp_entry_code:{totp_id}")
        assert code == "------" or (len(code) == 6 and code.isdigit()), code
        _swipe_home(ui)

        # Lock tile stops transport/BLE and unmounts microSD; unlock returns
        # Home, restarts BLE and remounts the card with data persisted.
        ui.tap_obj("home_app_lock")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "LOCK",
                    timeout=5.0, desc="LOCK from Lock tile")
        lk = ui.lock_state()
        assert lk["locked"] == 1 and lk["transport"] == 0, lk
        assert lk["sd"] == 0, lk
        assert "running=0" in ui.cmd("CMD:BLE_STATE")
        assert "sd_mounted=0" in ui.cmd("CMD:STATE")
        _unlock_to_home(ui, pin)
        lk = ui.lock_state()
        assert lk["locked"] == 0 and lk["transport"] == 1, lk
        assert lk["sd"] == 1, lk
        assert "running=1" in ui.cmd("CMD:BLE_STATE")
        assert "sd_mounted=1" in ui.cmd("CMD:STATE")

        ui.tap_obj("home_app_passwords")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "PASSWORDS",
                    timeout=5.0, desc="PASSWORDS after unlock")
        ui.tap_obj(f"pm_entry_row:{pm_id}")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "PM_ENTRY",
                    timeout=5.0, desc="PM_ENTRY after unlock")
        assert ui.text("pm_entry_title") == "Bank"
        assert ui.text("pm_field_value:0") == "alice"
        assert ui.text("pm_field_value:1") == "s3cret"
        ui.tap_obj("pm_edit_btn")
        ui.tap_obj("pm_delete_entry_btn")
        assert ui.ui_state()["modals"] == "1"
        ui.tap_obj("pm_delete_confirm_btn")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "PASSWORDS",
                    timeout=5.0, desc="PASSWORDS after delete")
        assert ui.find_rect("pm_empty")
        ui.tap_obj("back_btn")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME",
                    timeout=5.0, desc="HOME after PM delete")

        ui.tap_obj("home_app_auth")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "TOTP",
                    timeout=5.0, desc="TOTP after unlock")
        assert ui.text(f"totp_entry_name:{totp_id}") == "TOTP entry"
        ui.tap_obj(f"totp_entry_row:{totp_id}")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "TOTP_ENTRY",
                    timeout=5.0, desc="TOTP_ENTRY")
        ui.tap_obj("totp_edit_btn")
        ui.tap_obj("totp_delete_entry_btn")
        assert ui.ui_state()["modals"] == "1"
        ui.tap_obj("totp_delete_confirm_btn")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "TOTP",
                    timeout=5.0, desc="TOTP after delete")
        assert ui.find_rect("totp_empty")
        ui.tap_obj("back_btn")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME",
                    timeout=5.0, desc="HOME after TOTP delete")

        # Leave the board locked with no test entries.
        ui.tap_obj("home_app_lock")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "LOCK",
                    timeout=5.0, desc="final LOCK")
        assert ui.lock_state()["locked"] == 1
    finally:
        try:
            ui.close()
        except Exception:
            pass

def _open_settings(ui: FirmwareUi) -> None:
    if ui.ui_state().get("screen") != "HOME":
        _swipe_home(ui)
    ui.tap_obj("home_app_settings")
    ui.wait_for(lambda: ui.ui_state().get("screen") == "HOSTS",
                timeout=5.0, desc="HOSTS from Home Settings")
    if ui.find_rect("lock_now_btn") is None:
        ui.tap_obj("hosts_tab_settings")
        ui.wait_for(lambda: ui.find_rect("lock_now_btn"),
                    timeout=5.0, desc="Settings tab")


def _clear_and_type(ui: FirmwareUi, field: str, value: str) -> None:
    ui.open_textarea(field)
    old = ui.text(field) or ""
    if old:
        ui.backspace(len(old))
    if value:
        ui.type_text(value)


def _outbox_count(ui: FirmwareUi) -> int:
    resp = ui.cmd("CMD:STATE")
    assert resp.startswith("CMD:STATE:"), resp
    m = re.search(r"outbox=(\d+)", resp)
    assert m, resp
    return int(m.group(1))


def _fill_change_pin_hw(ui: FirmwareUi, current, new, confirm) -> None:
    for field, value in (
            ("change_pin_current", current),
            ("change_pin_new", new),
            ("change_pin_confirm", confirm)):
        if value is not None:
            _clear_and_type(ui, field, value)


def _clock_12h_from_local(local: str) -> str:
    hh = int(local[11:13])
    mm = int(local[14:16])
    return f"{hh % 12 or 12}:{mm:02d} {'AM' if hh < 12 else 'PM'}"


def _reset_and_reopen(ui: FirmwareUi, port: str | None) -> FirmwareUi:
    identity = dict(ui.usb) if ui.usb else None
    ui.reset()
    ui.close()
    time.sleep(0.8)
    return _open_board(port, identity=identity)


def _change_pin_hw(ui: FirmwareUi, current: str, new: str) -> None:
    ui.tap_obj_scroll("change_pin_btn", top=132, bottom=476)
    ui.wait_for(lambda: ui.ui_state()["modals"] == "1",
                timeout=5.0, desc="change PIN modal")
    _fill_change_pin_hw(ui, current, new, new)
    ui.tap_obj("change_pin_save_btn", timeout=60.0)
    ui.wait_for(lambda: ui.ui_state()["modals"] == "0",
                timeout=15.0, desc="change PIN success")
    assert ui.text("change_pin_status") == "PIN updated"
    lk = ui.lock_state()
    assert lk["failed"] == 0 and lk["cooldown"] == 0, lk


def _cycle_timeout_hw(ui: FirmwareUi, button: str, wanted: str) -> None:
    for _ in range(10):
        if wanted in (ui.text(button) or ""):
            return
        ui.tap_obj_scroll(button, top=132, bottom=476)
    assert wanted in (ui.text(button) or ""), (button, ui.text(button))


def _fmt_utc_offset(minutes: int) -> str:
    sign = "-" if minutes < 0 else "+"
    total = abs(minutes)
    return f"UTC{sign}{total // 60:02d}:{total % 60:02d}"


def _set_utc_offset_hw(ui: FirmwareUi, minutes: int) -> None:
    ui.tap_obj_scroll("utc_offset_btn", top=132, bottom=476)
    ui.wait_for(lambda: ui.ui_state()["modals"] == "1",
                timeout=5.0, desc="UTC offset modal")
    ui.open_textarea("utc_offset_input")
    old = ui.text("utc_offset_input") or ""
    if old:
        ui.backspace(len(old))
    total = abs(minutes)
    ui.type_text(f"{total // 60:02d}:{total % 60:02d}")
    want_sign = "UTC-" if minutes < 0 else "UTC+"
    if (ui.text("utc_offset_sign_btn") or "") != want_sign:
        ui.tap_obj("utc_offset_sign_btn")
    assert ui.text("utc_offset_preview") == _fmt_utc_offset(minutes), (
        ui.text("utc_offset_preview"), _fmt_utc_offset(minutes))
    ui.tap_obj("utc_offset_save_btn", timeout=15.0)
    ui.wait_for(lambda: ui.ui_state()["modals"] == "0",
                timeout=5.0, desc="UTC offset saved")
    assert ui.clock()["tz"] == minutes, ui.clock()
    assert f"UTC offset: {_fmt_utc_offset(minutes)}" in (
        ui.text("utc_offset_btn") or "")


def test_work_queue_clock_change_pin_timeouts_and_capacity():
    pin = os.environ.get("OSM_HW_PIN", "123456")
    port = os.environ.get("OSM_PORT")
    temp_pin = "654321" if pin != "654321" else "123456"
    ui = _open_board(port)
    current_pin = pin
    created_contacts: list[str] = []
    try:
        lk = ui.lock_state()
        if lk["pin"] == 0:
            pytest.skip("hardware board has no provisioned PIN")
        _unlock_to_home(ui, current_pin)
        assert _open_board is not None
        start_clock = ui.clock()
        assert start_clock is not None
        tz_before = start_clock["tz"]
        base_lk = ui.lock_state()
        base_outbox = _outbox_count(ui)
        peer_pk = base64.b64encode(os.urandom(32)).decode()
        ui.add_contact("WQPinPeer", 2, peer_pk)
        ui.send_message("WQPinPeer", "pin-change-preserve")
        assert _outbox_count(ui) == base_outbox + 1
        seeded = ui.lock_state()
        assert seeded["contacts"] == base_lk["contacts"] + 1, seeded
        assert seeded["messages"] >= base_lk["messages"] + 1, seeded

        # 12-hour Date & Time entry and Home/status display.
        ui.tap_obj("home_app_time")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "TIME",
                    timeout=5.0, desc="TIME screen")
        clock0 = ui.clock()
        assert clock0 is not None
        target = int(time.time()) + clock0["tz"] * 60
        local = time.gmtime(target)
        hour12 = local.tm_hour % 12 or 12
        time_value = f"{hour12}:{local.tm_min:02d}"
        _clear_and_type(ui, "date_input", time.strftime("%Y-%m-%d", local))
        assert ui.text("date_input") == time.strftime("%Y-%m-%d", local)
        _clear_and_type(ui, "time_input", time_value)
        assert ui.text("time_input") == time_value
        want_ampm = "AM" if local.tm_hour < 12 else "PM"
        if ui.text("time_ampm_btn") != want_ampm:
            ui.tap_obj("time_ampm_btn")
        assert ui.text("time_ampm_btn") == want_ampm
        ui.tap_obj("time_save_btn")
        ui.wait_for(lambda: ui.text("time_message") == "Clock updated",
                    timeout=5.0, desc="clock updated")
        clock1 = ui.clock()
        assert clock1 is not None
        expected_clock = _clock_12h_from_local(clock1["local"])
        assert ui.text("status_clock") == expected_clock
        _swipe_home(ui)
        assert ui.text("home_clock_tile") == expected_clock

        # Persisted timeout controls drive dim/off and wake over the overlay.
        # Also view and adjust the persisted UTC offset from Settings.
        _open_settings(ui)
        row = ui.find_rect("utc_offset_btn")
        assert row and row["y1"] >= 132 and row["y2"] <= 480, row
        assert f"UTC offset: {_fmt_utc_offset(tz_before)}" in (
            ui.text("utc_offset_btn") or "")
        _set_utc_offset_hw(ui, -390)
        _cycle_timeout_hw(ui, "dim_timeout_btn", "Dim after: 5 s")
        _cycle_timeout_hw(ui, "off_timeout_btn", "Screen off: 10 s")
        pwr = ui.power()
        assert pwr["dim_ms"] == 5000 and pwr["off_ms"] == 10000, pwr
        ui.wait_for(lambda: ui.power()["state"] == "dim", timeout=8.0,
                    desc="hardware dim by persisted timeout")
        ui.wait_for(lambda: ui.power()["state"] == "off", timeout=8.0,
                    desc="hardware off by persisted timeout")
        pwr = ui.power()
        assert pwr["overlay"] == 1 and pwr["level"] == 0, pwr
        touch = ui.cmd("CMD:TOUCH_STATE")
        assert "smart_wake=1" in touch and "low_power=1" in touch, touch
        # Synthetic tap drives the wake overlay; physical GPIO47/light-sleep
        # wake is a battery-only bench check (low_power clears only after the
        # controller reports Normal mode again).
        ui.tap(160, 120)
        ui.wait_for(lambda: ui.power()["state"] == "on", timeout=3.0,
                    desc="hardware wake over off overlay")
        pwr = ui.power()
        assert pwr["overlay"] == 0, pwr
        touch = ui.cmd("CMD:TOUCH_STATE")
        assert "low_power=0" in touch, touch
        assert ui.ui_state()["screen"] == "HOSTS"

        # Change PIN modal: mismatch, wrong current under failure rules, success.
        ui.tap_obj_scroll("change_pin_btn", top=132, bottom=476)
        ui.wait_for(lambda: ui.ui_state()["modals"] == "1",
                    timeout=5.0, desc="change PIN modal")
        bad_confirm = temp_pin[:-1] + ("0" if temp_pin[-1] != "0" else "1")
        _fill_change_pin_hw(ui, current_pin, temp_pin, bad_confirm)
        ui.tap_obj("change_pin_save_btn")
        assert "do not match" in (ui.text("change_pin_error") or "")
        ui.tap_obj("change_pin_cancel_btn")
        ui.wait_for(lambda: ui.ui_state()["modals"] == "0",
                    timeout=5.0, desc="cancel change PIN modal")

        ui.tap_obj_scroll("change_pin_btn", top=132, bottom=476)
        ui.wait_for(lambda: ui.ui_state()["modals"] == "1",
                    timeout=5.0, desc="change PIN modal reopen")
        _fill_change_pin_hw(ui, "000000", temp_pin, temp_pin)
        ui.tap_obj("change_pin_save_btn", timeout=60.0)
        ui.wait_for(lambda: ui.text("change_pin_error") == "Incorrect current PIN",
                    timeout=10.0, desc="wrong current PIN on hardware")
        assert ui.lock_state()["failed"] == 1
        assert ui.text("change_pin_current") == ""
        _fill_change_pin_hw(ui, current_pin, temp_pin, temp_pin)
        ui.tap_obj("change_pin_save_btn", timeout=60.0)
        ui.wait_for(lambda: ui.ui_state()["modals"] == "0",
                    timeout=15.0, desc="PIN changed on hardware")
        assert ui.text("change_pin_status") == "PIN updated"
        current_pin = temp_pin
        lk = ui.lock_state()
        assert lk["failed"] == 0 and lk["cooldown"] == 0, lk

        # Reboot: locked 12h clock, new PIN unlock and persisted timeouts.
        ui = _reset_and_reopen(ui, port)
        ui.wait_for(lambda: ui.ui_state().get("screen") == "LOCK",
                    timeout=8.0, desc="LOCK after reset")
        lk = ui.lock_state()
        assert lk["locked"] == 1 and lk["transport"] == 0 and lk["sd"] == 0, lk
        assert "running=0" in ui.cmd("CMD:BLE_STATE")
        clock2 = ui.clock()
        assert clock2 is not None
        assert clock2["tz"] == -390, clock2
        assert ui.text("lock_clock") == _clock_12h_from_local(clock2["local"])
        _unlock_to_home(ui, current_pin)
        preserved = ui.lock_state()
        assert preserved["contacts"] == seeded["contacts"], preserved
        assert preserved["messages"] == seeded["messages"], preserved
        assert preserved["transport"] == 1 and preserved["sd"] == 1, preserved
        pwr = ui.power()
        assert pwr["dim_ms"] == 5000 and pwr["off_ms"] == 10000, pwr

        # Restore default timeouts and original PIN, verify old PIN works.
        _open_settings(ui)
        _cycle_timeout_hw(ui, "dim_timeout_btn", "Dim after: 20 s")
        _cycle_timeout_hw(ui, "off_timeout_btn", "Screen off: 1 min")
        pwr = ui.power()
        assert pwr["dim_ms"] == 20000 and pwr["off_ms"] == 60000, pwr
        _set_utc_offset_hw(ui, tz_before)
        _change_pin_hw(ui, current_pin, pin)
        current_pin = pin
        ui.tap_obj_scroll("lock_now_btn", top=132, bottom=476)
        ui.wait_for(lambda: ui.ui_state().get("screen") == "LOCK",
                    timeout=5.0, desc="LOCK after restore")
        ui.open_textarea("lock_pin_input")
        ui.type_text(temp_pin)
        ui.tap_obj("unlock_btn", timeout=60.0)
        ui.wait_for(lambda: ui.text("lock_error") == "Incorrect PIN",
                    timeout=5.0, desc="temporary PIN rejected")
        _unlock_to_home(ui, pin)
        restored = ui.lock_state()
        assert restored["contacts"] == seeded["contacts"], restored
        assert restored["messages"] == seeded["messages"], restored
        ui.delete_contact("WQPinPeer")
        assert ui.lock_state()["contacts"] == base_lk["contacts"]
        assert _outbox_count(ui) == base_outbox

        # Capacity visibility: device rows, near/full warnings and Diagnostics.
        ui.tap_obj("home_app_settings")
        ui.tap_obj("hosts_tab_device")
        assert "Contacts " in (ui.text("device_capacity_row:0") or "")
        assert "Messages " in (ui.text("device_capacity_row:0") or "")
        base = ui.lock_state()
        assert f"Contacts {base['contacts']}/32" in (
            ui.text("device_capacity_row:0") or "")
        idx = 0
        while ui.lock_state()["contacts"] < 29 and idx < 40:
            name = f"WQCap{idx:02d}"
            idx += 1
            if ui.find_rect(f"contact_row:{name}"):
                continue
            pub = __import__("base64").b64encode(os.urandom(32)).decode()
            ui.add_contact(name, 2, pub)
            created_contacts.append(name)
        ui.tap_obj("back_btn")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "HOME",
                    timeout=5.0, desc="HOME after contact fill")
        ui.tap_obj("home_app_settings")
        ui.tap_obj("hosts_tab_device")
        warn = ui.text("device_capacity_warning") or ""
        assert "Near full: Contacts 29/32 (3 left)" in warn, warn
        assert "delete unused contacts" in warn
        while ui.lock_state()["contacts"] < 32:
            name = f"WQCap{idx:02d}"
            idx += 1
            pub = __import__("base64").b64encode(os.urandom(32)).decode()
            ui.add_contact(name, 2, pub)
            created_contacts.append(name)
        ui.tap_obj("back_btn")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "HOME",
                    timeout=5.0, desc="HOME before full check")
        ui.tap_obj("home_app_settings")
        ui.tap_obj("hosts_tab_device")
        warn = ui.text("device_capacity_warning") or ""
        assert "Full: Contacts 32/32" in warn, warn
        # Full-capacity state query must still return a complete newline-
        # terminated line (the debug response buffer reserve covers it).
        state_resp = ui.cmd("CMD:STATE")
        assert state_resp.startswith("CMD:STATE:contacts=32,"), state_resp
        ui.tap_obj_scroll("diag_btn", top=132, bottom=476)
        ui.wait_for(lambda: ui.ui_state().get("screen") == "DIAG",
                    timeout=5.0, desc="DIAG capacity")
        assert ui.text("diag_capacity:0") == (
            "Contacts 32/32 FULL - delete unused contacts")
        assert ui.text("diag_capacity:1") == (
            f"Messages {ui.lock_state()['messages']}/256 "
            f"({256 - ui.lock_state()['messages']} left)")
        ui.tap_obj("back_btn")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "HOSTS",
                    timeout=5.0, desc="HOSTS after diag")

        # Clean up temp contacts and leave the board locked on the bench PIN.
        for name in list(created_contacts):
            ui.delete_contact(name)
        created_contacts.clear()
        ui.lock_device()
        ui.wait_for(lambda: ui.ui_state().get("screen") == "LOCK",
                    timeout=5.0, desc="final LOCK")
        assert ui.lock_state()["locked"] == 1
    finally:
        # Best effort: remove temp contacts and leave the original PIN/locked.
        try:
            if ui.lock_state()["locked"]:
                if ui.text("lock_error") == "" or "Incorrect" not in (
                        ui.text("lock_error") or ""):
                    pass
            # Only attempt cleanup while already unlocked.
            if ui.ui_state().get("screen") != "LOCK":
                for name in [*created_contacts, "WQPinPeer"]:
                    try:
                        ui.delete_contact(name)
                    except Exception:
                        pass
                created_contacts.clear()
        except Exception:
            pass
        try:
            ui.close()
        except Exception:
            pass


def test_work_queue_lock_attempt_warnings_cooldown_reboot_and_expiry():
    pin = os.environ.get("OSM_HW_PIN", "123456")
    port = os.environ.get("OSM_PORT")
    ui = _open_board(port)
    try:
        lk = ui.lock_state()
        if lk["pin"] == 0:
            pytest.skip("hardware board has no provisioned PIN")
        _unlock_to_home(ui, pin)
        assert ui.lock_state()["failed"] == 0
        ui.lock_device()
        ui.wait_for(lambda: ui.ui_state().get("screen") == "LOCK",
                    timeout=5.0, desc="LOCK for clarity test")
        assert ui.find_rect("lock_attempt_warning") is None
        for attempt in range(1, 5):
            ui.open_textarea("lock_pin_input")
            ui.type_text("000000")
            ui.tap_obj("unlock_btn", timeout=60.0)
            ui.wait_for(lambda: ui.text("lock_error") == "Incorrect PIN",
                        timeout=5.0, desc=f"wrong PIN {attempt}")
            warn = ui.text("lock_attempt_warning") or ""
            assert f"{attempt} failed attempt" in warn, warn
            assert f"{5 - attempt} left before lockout" in warn, warn
            assert ui.lock_state()["failed"] == attempt
        ui.open_textarea("lock_pin_input")
        ui.type_text("000000")
        ui.tap_obj("unlock_btn", timeout=60.0)
        ui.wait_for(lambda: "Too many attempts" in (ui.text("lock_error") or ""),
                    timeout=5.0, desc="cooldown start on hardware")
        err = ui.text("lock_error") or ""
        m = re.search(r"Wait (\d+)s", err)
        assert m and 28 <= int(m.group(1)) <= 30, err
        wait1 = int(m.group(1))
        assert ui.find_rect("lock_attempt_warning") is None
        lk = ui.lock_state()
        assert lk["failed"] == 5 and lk["cooldown"] > 0, lk
        def _hw_wait_seconds():
            mm = re.search(r"Wait (\d+)s", ui.text("lock_error") or "")
            return int(mm.group(1)) if mm else -1

        ui.wait_for(lambda: 0 <= _hw_wait_seconds() < wait1, timeout=4.0,
                    desc="hardware cooldown countdown decrement")
        ui.open_textarea("lock_pin_input")
        ui.type_text(pin)
        assert "Too many attempts" in (ui.text("lock_error") or "")
        ui.tap_obj("unlock_btn", timeout=10.0)
        ui.wait_for(lambda: "Too many attempts" in (ui.text("lock_error") or ""),
                    timeout=5.0, desc="cooldown still visible")
        lk = ui.lock_state()
        assert lk["failed"] == 5 and lk["cooldown"] > 0, lk

        # Reboot persists cooldown and shows it immediately at boot.
        ui = _reset_and_reopen(ui, port)
        ui.wait_for(lambda: ui.ui_state().get("screen") == "LOCK",
                    timeout=8.0, desc="LOCK after cooldown reset")
        lk = ui.lock_state()
        assert lk["transport"] == 0 and lk["sd"] == 0, lk
        assert "running=0" in ui.cmd("CMD:BLE_STATE")
        ui.wait_for(lambda: "Too many attempts" in (ui.text("lock_error") or ""),
                    timeout=5.0, desc="boot cooldown shown on hardware")
        err = ui.text("lock_error") or ""
        m = re.search(r"Wait (\d+)s", err)
        assert m and 28 <= int(m.group(1)) <= 30, err
        assert ui.find_rect("lock_attempt_warning") is None
        lk = ui.lock_state()
        assert lk["failed"] == 5 and lk["cooldown"] > 0, lk

        ui.wait_for(lambda: "Too many attempts" not in (ui.text("lock_error") or ""),
                    timeout=33.0, interval=0.5, desc="hardware cooldown expiry")
        warn = ui.text("lock_attempt_warning") or ""
        assert "5 failed attempts" in warn, warn
        assert "next wrong PIN waits 60s" in warn, warn
        lk = ui.lock_state()
        assert lk["failed"] == 5 and lk["cooldown"] == 0, lk

        _unlock_to_home(ui, pin)
        lk = ui.lock_state()
        assert lk["locked"] == 0 and lk["failed"] == 0 and lk["cooldown"] == 0, lk
        assert lk["transport"] == 1 and lk["sd"] == 1, lk
        assert "running=1" in ui.cmd("CMD:BLE_STATE")
        ui.lock_device()
        ui.wait_for(lambda: ui.ui_state().get("screen") == "LOCK",
                    timeout=5.0, desc="clean LOCK")
        assert ui.find_rect("lock_attempt_warning") is None
        assert (ui.text("lock_error") or "") == ""
    finally:
        try:
            ui.close()
        except Exception:
            pass
