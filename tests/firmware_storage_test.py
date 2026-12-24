# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
# ]
# ///
"""Hardware reset/persistence test via the dev serial debug console.

Exercises durable LittleFS writes across software resets (`CMD:RESET` ->
`esp_restart()`) on a provisioned board, checking that:
  * the device boots locked with the vault absent from RAM,
  * unlocking restores contacts/messages written before the reset,
  * deleting the test contact persists across another reset,
  * the authenticated storage stays readable (`corrupt=0`).

The board must already have a PIN and identity (for example after
tests/firmware_ui_test.py). The test creates and removes a temporary contact
named ResetPeer and leaves the board unlocked on the Contacts screen.

    OSM_HARDWARE_STORAGE_TEST=1 uv run --with pytest --no-project \
        pytest tests/firmware_storage_test.py -v

Environment overrides:
    OSM_PORT     serial port (default /dev/ttyACM*)
    OSM_HW_PIN   unlock PIN (default 123456)
"""
from __future__ import annotations

import base64
import os
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

from osm_dev.hw_ui import FirmwareUi  # noqa: E402

pytestmark = pytest.mark.skipif(
    os.environ.get("OSM_HARDWARE_STORAGE_TEST") != "1",
    reason="set OSM_HARDWARE_STORAGE_TEST=1 to run tests against a connected board",
)

TEMP_CONTACT = "ResetPeer"


def _open_board(port: str | None, timeout: float = 20.0) -> FirmwareUi:
    deadline = time.time() + timeout
    last: Exception | None = None
    while time.time() < deadline:
        ui = None
        try:
            ui = FirmwareUi(port)
            ui.wait_ready(timeout=4.0)
            return ui
        except Exception as exc:  # port may disappear/re-enumerate across reset
            last = exc
            if ui is not None:
                ui.close()
            time.sleep(0.25)
    raise AssertionError(f"board did not become ready after reset: {last!r}")


def _unlock(ui: FirmwareUi, pin: str) -> None:
    if ui.lock_state()["locked"]:
        ui.open_textarea("lock_pin_input")
        ui.type_text(pin)
        ui.tap_obj("unlock_btn", timeout=60.0)
    ui.wait_for(lambda: ui.ui_state().get("screen") == "HOME",
                timeout=10.0, desc="HOME after unlock")
    if not ui.find_rect("contact_row:ResetPeer") and ui.ui_state()["screen"] == "HOME":
        ui.tap_obj("home_app_contacts")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "CONTACTS",
                    timeout=5.0, desc="CONTACTS after Home tile")
    lk = ui.lock_state()
    assert lk["locked"] == 0 and lk["identity"] == 1, lk


def _reset_and_reopen(ui: FirmwareUi, port: str | None) -> FirmwareUi:
    ui.reset()
    ui.close()
    time.sleep(0.8)
    return _open_board(port)


def test_reset_persists_vault_writes():
    pin = os.environ.get("OSM_HW_PIN", "123456")
    port = os.environ.get("OSM_PORT")
    ui = _open_board(port)
    try:
        lk = ui.lock_state()
        if lk["pin"] == 0:
            pytest.skip("hardware board has no PIN configured; run setup first")
        _unlock(ui, pin)

        # Remove any leftover from an interrupted earlier run.
        try:
            ui.delete_contact(TEMP_CONTACT)
        except RuntimeError:
            pass
        base = ui.lock_state()
        assert base["corrupt"] == 0, base

        # Vault-tier writes: encrypted contact + message history.
        pubkey = base64.b64encode(os.urandom(32)).decode()
        ui.add_contact(TEMP_CONTACT, 2, pubkey)
        ui.send_message(TEMP_CONTACT, "reset persistence one")
        ui.send_message(TEMP_CONTACT, "reset persistence two")
        before = ui.lock_state()
        assert before["contacts"] == base["contacts"] + 1, before
        assert before["messages"] == base["messages"] + 2, before

        # First reset: boots locked, vault not loaded, then unlocks to the
        # exact contact/message counts written before the reset.
        ui = _reset_and_reopen(ui, port)
        boot_state = ui.ui_state()
        boot_lock = ui.lock_state()
        assert boot_state["screen"] == "LOCK", boot_state
        assert boot_lock["locked"] == 1, boot_lock
        assert boot_lock["pin"] == 1, boot_lock
        assert boot_lock["identity"] == 0, boot_lock
        assert boot_lock["contacts"] == 0, boot_lock
        assert boot_lock["messages"] == 0, boot_lock
        assert boot_lock["corrupt"] == 0, boot_lock

        _unlock(ui, pin)
        restored = ui.lock_state()
        assert restored["contacts"] == before["contacts"], restored
        assert restored["messages"] == before["messages"], restored
        assert restored["corrupt"] == 0, restored
        assert ui.find_rect(f"contact_row:{TEMP_CONTACT}")

        # Delete persists across a second reset as well.
        ui.delete_contact(TEMP_CONTACT)
        cleaned = ui.lock_state()
        assert cleaned["contacts"] == base["contacts"], cleaned
        assert cleaned["messages"] == base["messages"], cleaned

        ui = _reset_and_reopen(ui, port)
        assert ui.lock_state()["locked"] == 1
        _unlock(ui, pin)
        final = ui.lock_state()
        assert final["contacts"] == base["contacts"], final
        assert final["messages"] == base["messages"], final
        assert final["corrupt"] == 0, final
        assert ui.find_rect(f"contact_row:{TEMP_CONTACT}") is None
        assert ui.ui_state()["screen"] == "CONTACTS"
    finally:
        # Best-effort cleanup if an assertion failed after writing.
        try:
            if ui.lock_state()["locked"]:
                _unlock(ui, pin)
            lk = ui.lock_state()
            if lk["contacts"] and ui.find_rect(f"contact_row:{TEMP_CONTACT}"):
                ui.delete_contact(TEMP_CONTACT)
        except Exception:
            pass
        try:
            ui.close()
        except Exception:
            pass
