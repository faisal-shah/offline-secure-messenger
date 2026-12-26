# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pynacl",
#     "pytest",
#     "pillow",
# ]
# ///
"""Password Manager data/security tests on the desktop simulator.

Covers encrypted-at-rest storage, fail-closed load of a corrupted password
store (with the existing recovery-erase path), RAM wipe on lock/unlock, and
erasure by the existing factory-erase flow.
"""
import os
import shutil
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from osm_touch_helpers import (  # noqa: E402
    OsmProc, complete_pin_setup, start_ready, unlock_via_ui,
)
from pm_test_helpers import (  # noqa: E402
    add_field, create_entry, enter_edit_mode, leave_edit_mode,
    open_password_manager, pm_state,
)

SECRETS = ("Secret Entry", "TopSecret99", "Hidden phrase")


def _image_bytes(work):
    path = os.path.join(work, "osm_data.img")
    with open(path, "rb") as f:
        return f.read()


def test_password_manager_encrypted_at_rest_lock_wipe_and_fail_closed():
    work = tempfile.mkdtemp(prefix="osm_data_pm_secure_")
    o = o2 = o3 = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        open_password_manager(o)
        create_entry(o, "Secret Entry")
        enter_edit_mode(o)
        add_field(o, "pm_type_password_btn", "TopSecret99")
        add_field(o, "pm_type_note_btn", "Hidden phrase")
        leave_edit_mode(o)
        assert pm_state(o) == {
            "entries": 1, "fields": 2, "locked": False, "vault": True,
        }
        o.screenshot("pm_data_01_entry_saved")

        # Lock wipes PM RAM + vault key. A wrong PIN leaves it wiped.
        assert o.cmd("CMD:LOCK") == ["CMD:OK:lock"]
        assert o.ui_state()["screen"] == "LOCK"
        assert pm_state(o) == {
            "entries": 0, "fields": 0, "locked": True, "vault": False,
        }
        o.open_textarea("lock_pin_input")
        o.type_text("000000")
        o.tap_obj("unlock_btn")
        o.wait_for(lambda: "Incorrect PIN" in (o.text("lock_error") or ""),
                   desc="wrong PIN error")
        assert o.ui_state()["screen"] == "LOCK"
        assert pm_state(o) == {
            "entries": 0, "fields": 0, "locked": True, "vault": False,
        }

        # Correct PIN reloads the encrypted vault entries and UI values.
        unlock_via_ui(o)
        assert pm_state(o) == {
            "entries": 1, "fields": 2, "locked": False, "vault": True,
        }
        open_password_manager(o)
        o.tap_obj("pm_entry_row:1")
        assert o.text("pm_field_value:0") == "TopSecret99"
        assert o.text("pm_field_value:1") == "Hidden phrase"

        # Ciphertext at rest: no plaintext title/value in the storage image
        # and no plaintext in process logs.
        err = o.stop()
        o = None
        raw = _image_bytes(work)
        assert b"OSM2" in raw
        for needle in SECRETS:
            assert needle.encode() not in raw, needle
            assert needle not in err, err

        # Corrupt the encrypted password store, reboot and try to unlock:
        # loading fails closed, RAM stays wiped and recovery erase is offered.
        o2 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        assert o2.ui_state()["screen"] == "LOCK"
        assert o2.cmd("CMD:TEST_CORRUPT:data_passwords.json") == [
            "CMD:OK:corrupt"]
        o2.open_textarea("lock_pin_input")
        o2.type_text("123456")
        o2.tap_obj("unlock_btn")
        o2.wait_for(lambda: o2.find("recovery_erase_btn", name_only=True),
                    desc="recovery button after corrupt password store")
        assert o2.ui_state()["screen"] == "LOCK"
        assert pm_state(o2) == {
            "entries": 0, "fields": 0, "locked": True, "vault": False,
        }
        assert o2.cmd("CMD:RECOVERY_STATE") == [
            "CMD:RECOVERY:available=1,storage=1,inbox=0,lock=0"]
        assert "damaged" in (o2.text("lock_error") or "").lower()
        assert o2.find("unlock_btn", name_only=True) is None
        assert o2.find("lock_pin_input", name_only=True) is None
        o2.screenshot("pm_data_02_fail_closed")

        # Cancel keeps the locked fail-closed state; confirm erases and exits.
        o2.tap_obj("recovery_erase_btn")
        assert o2.ui_state()["modals"] == "1"
        o2.tap_obj("recovery_cancel_btn")
        assert o2.ui_state()["modals"] == "0"
        assert o2.find("recovery_erase_btn", name_only=True)
        o2.tap_obj("recovery_erase_btn")
        o2.tap_obj("recovery_confirm_btn")
        o2.wait_for(lambda: o2.p.poll() is not None, timeout=6.0,
                    desc="simulator exits after recovery erase")
        assert o2.p.returncode == 0, o2.p.returncode
        o2.stop()
        o2 = None

        # Fresh Setup with no remnants of the password store.
        o3 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        assert o3.ui_state()["screen"] == "SETUP"
        assert o3.cmd("CMD:RECOVERY_STATE") == [
            "CMD:RECOVERY:available=0,storage=0,inbox=0,lock=0"]
        assert pm_state(o3)["entries"] == 0
        raw2 = _image_bytes(work)
        for needle in SECRETS:
            assert needle.encode() not in raw2, needle
    finally:
        for p in (o, o2, o3):
            if p:
                p.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_password_manager_erased_by_factory_erase():
    work = tempfile.mkdtemp(prefix="osm_data_pm_erase_")
    o = o2 = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        open_password_manager(o)
        create_entry(o, "Erase Entry")
        enter_edit_mode(o)
        add_field(o, "pm_type_password_btn", "EraseSecret")
        leave_edit_mode(o)
        assert pm_state(o)["entries"] == 1

        # Leave entry -> list -> Home -> Settings -> RESET -> Erase all.
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "PASSWORDS"
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "HOME"
        o.tap_obj("home_app_settings")
        assert o.ui_state()["screen"] == "HOSTS"
        o.tap_obj("hosts_tab_settings")
        o.tap_obj_scroll("erase_device_btn")
        assert o.ui_state()["modals"] == "1"
        o.screenshot("pm_data_03_erase_confirm")
        o.tap_obj("erase_device_confirm_btn")
        o.wait_for(lambda: o.p.poll() is not None, timeout=6.0,
                   desc="simulator exits after factory erase")
        assert o.p.returncode == 0, o.p.returncode
        o.stop()
        o = None
        assert not os.path.exists(os.path.join(work, "osm_data.img"))

        # Fresh device: setup again and confirm Password Manager is empty.
        o2 = start_ready("Alice", work_dir=work, auto_pair=False)
        assert pm_state(o2) == {
            "entries": 0, "fields": 0, "locked": False, "vault": True,
        }
        open_password_manager(o2)
        assert o2.find("pm_empty", name_only=True)
        raw = _image_bytes(work)
        for needle in ("Erase Entry", "EraseSecret"):
            assert needle.encode() not in raw, needle
        o2.screenshot("pm_data_04_empty_after_erase")
    finally:
        for p in (o, o2):
            if p:
                p.cleanup()
        shutil.rmtree(work, ignore_errors=True)
