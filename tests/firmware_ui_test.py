# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
# ]
# ///
"""Hardware UI tests driven through the debug-only USB serial touch console.

These tests talk to a real ES3C35P board running the dev firmware built with
CONFIG_OSM_DEBUG_UI=y. They are skipped unless OSM_HARDWARE_UI_TEST=1.

The destructive end-to-end flow erases and reflashes the dev board (no eFuses
are touched), so it additionally requires OSM_HARDWARE_UI_ERASE=1:

    OSM_HARDWARE_UI_TEST=1 OSM_HARDWARE_UI_ERASE=1 \
        uv run --with pytest --no-project pytest tests/firmware_ui_test.py -v

Set OSM_PORT=/dev/ttyACM0 if auto-detection picks the wrong port.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

from osm_dev.hw_ui import FirmwareUi, wait_for_console  # noqa: E402


def _pin_key_layout(ui: FirmwareUi):
    pos = {}
    for d in "0123456789":
        r = ui.key_pos(d)
        assert r, f"PIN keypad is missing digit {d!r}"
        pos[d] = (r["cx"], r["cy"])
    assert len(set(pos.values())) == 10, pos
    return tuple(pos[d] for d in "0123456789")


def _assert_pin_keypad(ui: FirmwareUi):
    assert ui.kb_mode == "num"
    for key in ("q", "Shift", "123", "#+=", "ABC", "Space",
                "[", ":", "-", "_", ",", "@"):
        assert ui.key_pos(key) is None, f"PIN keypad exposes key {key!r}"
    assert ui.key_pos("BKSP") is not None
    assert ui.key_pos("ENTER") is not None
    return _pin_key_layout(ui)


pytestmark = pytest.mark.skipif(
    os.environ.get("OSM_HARDWARE_UI_TEST") != "1",
    reason="set OSM_HARDWARE_UI_TEST=1 to run tests against a connected board",
)


@pytest.fixture
def ui():
    client = wait_for_console(os.environ.get("OSM_PORT"), timeout=25.0,
                              ready_timeout=15.0)
    try:
        yield client
    finally:
        client.close()


def test_debug_console_reports_state(ui):
    assert ui.ping().startswith("CMD:PONG:debug_ui:")
    assert ui.cmd("CMD:BATTERY").startswith("CMD:BATTERY:valid=")
    assert ui.cmd("CMD:SD").startswith("CMD:SD:mounted=")
    assert ui.cmd("CMD:STATE").startswith("CMD:STATE:contacts=")
    kat = ui.cmd("CMD:PBKDF2_KAT", timeout=30.0)
    assert "vectors_ok=1" in kat and "bench_ok=1" in kat, kat
    st = ui.ui_state()
    assert st["screen"] in {
        "SETUP", "CONTACTS", "KEY_EXCHANGE", "INBOX", "CONVERSATION",
        "ASSIGN_KEY", "TIME", "HOSTS", "DIAG", "SD", "OUTBOX", "LOCK",
        "HOME", "FIDO", "PASSWORDS", "PM_ENTRY", "TOTP", "TOTP_ENTRY",
        "NEARBY",
    }, st
    lk = ui.lock_state()
    for key in ("locked", "pin", "corrupt", "inbox", "failed",
                "contacts", "messages", "identity"):
        assert key in lk, lk
    busy = ui.busy()
    for key in ("visible", "has_progress", "last_pct", "max_pct",
                "shows", "last_ms", "label"):
        assert key in busy, busy


def _run_dev(*args: str, timeout: float = 180.0) -> None:
    res = subprocess.run(
        [str(REPO / "dev"), *args],
        cwd=REPO,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    assert res.returncode == 0, res.stdout + res.stderr


def test_fresh_setup_pin_busy_contacts_and_unlock():
    if os.environ.get("OSM_HARDWARE_UI_ERASE") != "1":
        pytest.skip("set OSM_HARDWARE_UI_ERASE=1 to erase/reflash the board")

    # Ensure the dev firmware carries the debug console, then flash a clean state.
    sdk = REPO / "firmware" / "sdkconfig"
    if sdk.is_file() and "CONFIG_OSM_DEBUG_UI=y" in sdk.read_text(errors="replace"):
        _run_dev("firmware", "build", timeout=300.0)
    else:
        _run_dev("firmware", "build", "--fresh-config", timeout=300.0)
    _run_dev("firmware", "erase", "--yes")
    _run_dev("firmware", "flash", "--no-build")
    time.sleep(0.5)

    client = FirmwareUi(os.environ.get("OSM_PORT"))
    try:
        client.wait_ready(timeout=15.0)
        st = client.ui_state()
        assert st["screen"] == "SETUP" and st["modals"] == "0", st
        lk = client.lock_state()
        assert lk["locked"] == 0 and lk["pin"] == 0 and lk["identity"] == 0

        # First-launch keypair generation (real X25519).
        client.tap_obj("generate_keypair_btn", timeout=15.0)
        assert client.find_rect("setup_continue_btn")
        assert client.find_rect("setup_pubkey")

        # Setup PIN modal: mismatch hint, error clearing, numeric input.
        client.tap_obj("setup_continue_btn")
        st = client.ui_state()
        assert st["screen"] == "SETUP" and st["modals"] == "1", st
        client.open_textarea("setup_pin_input")
        layout_pin = _assert_pin_keypad(client)
        client.type_text("123456")
        assert client.text("setup_pin_input") == "123456"
        client.open_textarea("setup_pin_confirm")
        layout_confirm = _assert_pin_keypad(client)
        assert layout_confirm != layout_pin
        client.type_text("12345")
        client.tap_obj("setup_pin_save_btn")
        err = client.text("setup_pin_error")
        assert "do not match" in err and "6 vs 5 digits" in err, err
        client.backspace(1)
        assert client.text("setup_pin_error") == ""
        assert client.text("setup_pin_confirm") == "1234"
        client.type_text("56")
        assert client.text("setup_pin_confirm") == "123456"

        # Vault creation shows cooperative progress through the hardware
        # SHA-512 PBKDF2 (~2.3 s for 96,000 iterations plus vault writes).
        client.reset_busy()
        t0 = time.time()
        client.tap_obj("setup_pin_save_btn", timeout=60.0)
        dt = time.time() - t0
        st = client.ui_state()
        lk = client.lock_state()
        busy = client.busy()
        assert st["screen"] == "HOME" and st["modals"] == "0", st
        assert lk["pin"] == 1 and lk["identity"] == 1 and lk["locked"] == 0, lk
        assert client.find_rect("home_title")
        for tile in ("home_app_contacts", "home_app_passwords",
                     "home_app_auth", "home_app_security_key",
                     "home_app_lock"):
            assert client.find_rect(tile), tile
        client.tap_obj("home_app_contacts")
        client.wait_for(lambda: client.ui_state()["screen"] == "CONTACTS",
                        desc="contacts after Home tile")
        assert client.ui_state()["modals"] == "0"
        assert busy["visible"] == 0 and busy["shows"] == 1, busy
        assert busy["has_progress"] == 1 and busy["max_pct"] == 100, busy
        assert busy["label"] == "Creating encrypted vault...", busy
        assert busy["last_ms"] > 1500 and dt > 2.0, (busy, dt)
        assert client.find_rect("busy_overlay") is None

        # Contact add modal + keyboard callout/slide-to-correct on hardware.
        client.tap_obj("add_contact_btn")
        assert client.ui_state()["modals"] == "1"
        client.open_textarea("contact_name_input")
        a = client.key_pos("a")
        s = client.key_pos("s")
        assert a and s
        client.touch_down(a["cx"], a["cy"])
        pop = client.find_rect("kb_popup")
        assert pop and pop["y2"] <= a["cy"], pop
        assert client.text("kb_popup_label") == "a"
        assert client.text("contact_name_input") == ""
        client.touch_move(s["cx"], s["cy"])
        assert client.text("kb_popup_label") == "s"
        client.touch_up()
        assert client.text("contact_name_input") == "s"
        assert client.find_rect("kb_popup") is None
        client.backspace(1)
        client.type_text("Bob")
        assert client.text("contact_name_input") == "Bob"
        client.reset_busy()
        client.tap_obj("modal_ok_btn")
        st = client.ui_state()
        assert st["screen"] == "KEY_EXCHANGE", st
        busy = client.busy()
        assert busy["shows"] >= 1 and busy["label"] == "Saving contact...", busy
        client.tap_obj("back_btn")
        assert client.ui_state()["screen"] == "CONTACTS"
        assert client.find_rect("contact_row:Bob")

        # Long press opens rename; swipe right opens inline delete confirm.
        client.long_press_obj("contact_row:Bob")
        st = client.ui_state()
        assert st["modals"] == "1", st
        assert client.text("rename_name_input") == "Bob"
        client.tap_obj("rename_cancel_btn")
        assert client.ui_state()["modals"] == "0"
        client.swipe_right_on_obj("contact_row:Bob")
        assert client.find_rect("inline_delete_confirm_btn")
        assert client.text("inline_delete_prompt") == "Delete Bob?"
        client.reset_busy()
        client.tap_obj("inline_delete_confirm_btn")
        client.wait_for(lambda: client.find_rect("contact_row:Bob") is None,
                        desc="contact deleted via inline swipe")
        busy = client.busy()
        assert busy["shows"] >= 1 and busy["label"] == "Deleting contact...", busy
        assert client.lock_state()["contacts"] == 0

        # Lock now; wrong PIN shows progress + error that clears on typing.
        client.tap_obj("back_btn")
        client.wait_for(lambda: client.ui_state()["screen"] == "HOME",
                        timeout=5.0, desc="HOME from Contacts")
        client.tap_obj("home_app_settings")
        client.wait_for(lambda: client.ui_state()["screen"] == "HOSTS",
                        timeout=5.0, desc="Settings applet")
        assert client.ui_state()["screen"] == "HOSTS"
        client.tap_obj("hosts_tab_settings")
        client.tap_obj("lock_now_btn")
        st = client.ui_state()
        assert st["screen"] == "LOCK" and st["locked"] == "1", st
        client.open_textarea("lock_pin_input")
        layout_wrong = _assert_pin_keypad(client)
        client.type_text("000000")
        client.reset_busy()
        client.tap_obj("unlock_btn", timeout=60.0)
        assert client.text("lock_error") == "Incorrect PIN"
        busy = client.busy()
        assert busy["shows"] == 1 and busy["max_pct"] == 100, busy
        assert busy["label"] == "Unlocking device...", busy
        client.open_textarea("lock_pin_input")
        layout_retry = _assert_pin_keypad(client)
        assert layout_retry != layout_wrong
        client.type_text("1")
        assert client.text("lock_error") == ""
        client.backspace(1)
        client.type_text("123456")

        client.reset_busy()
        client.tap_obj("unlock_btn", timeout=60.0)
        client.wait_for(lambda: client.ui_state()["screen"] == "HOME",
                        timeout=10.0, desc="HOME after unlock")
        client.tap_obj("home_app_contacts")
        client.wait_for(lambda: client.ui_state()["screen"] == "CONTACTS",
                        desc="contacts after Home tile")
        st = client.ui_state()
        lk = client.lock_state()
        busy = client.busy()
        assert st["screen"] == "CONTACTS" and st["locked"] == "0", st
        assert lk["identity"] == 1 and lk["pin"] == 1, lk
        assert busy["shows"] == 1 and busy["max_pct"] == 100, busy
        assert busy["label"] == "Unlocking device...", busy
        assert busy["last_ms"] > 2000, busy

        # Leave the board locked for manual testing with PIN 123456.
        client.tap_obj("back_btn")
        client.wait_for(lambda: client.ui_state()["screen"] == "HOME",
                        timeout=5.0, desc="HOME from Contacts")
        client.tap_obj("home_app_settings")
        client.wait_for(lambda: client.ui_state()["screen"] == "HOSTS",
                        timeout=5.0, desc="Settings applet")
        client.tap_obj("hosts_tab_settings")
        client.tap_obj("lock_now_btn")
        assert client.ui_state()["screen"] == "LOCK"
    finally:
        client.close()
