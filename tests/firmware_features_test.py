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

import os
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

from osm_dev.hw_ui import FirmwareUi  # noqa: E402

pytestmark = pytest.mark.skipif(
    os.environ.get("OSM_HARDWARE_FEATURES_TEST") != "1",
    reason="set OSM_HARDWARE_FEATURES_TEST=1 to run hardware feature tests",
)


def _open_board(port: str | None, timeout: float = 20.0) -> FirmwareUi:
    deadline = time.time() + timeout
    last: Exception | None = None
    while time.time() < deadline:
        ui = None
        try:
            ui = FirmwareUi(port)
            ui.wait_ready(timeout=4.0)
            return ui
        except Exception as exc:
            last = exc
            if ui is not None:
                ui.close()
            time.sleep(0.25)
    raise AssertionError(f"board did not become ready: {last!r}")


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
        # Firmware HID backend is a stub: long-press reports no keyboard.
        ui.long_press_obj("pm_field_row:1")
        ui.wait_for(lambda: "No keyboard" in ui.text("pm_send_status"),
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

        # Lock tile; unlock returns Home and data persists.
        ui.tap_obj("home_app_lock")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "LOCK",
                    timeout=5.0, desc="LOCK from Lock tile")
        assert ui.lock_state()["locked"] == 1
        _unlock_to_home(ui, pin)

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
