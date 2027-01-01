# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pynacl",
#     "pytest",
#     "pillow",
# ]
# ///
"""Home launcher touch tests (320x480 simulator).

Covers the post-setup/unlock Home landing screen, every app tile, the
bottom-edge swipe-up gesture (including rejection on partial/wrong swipes and
while the keyboard/modal is open), direct app back buttons returning Home, the
Lock tile, live clock and unread badge refresh.
"""
import base64
import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from osm_touch_helpers import (  # noqa: E402
    CHAR_UUID_RX, OsmProc, TcpClient, complete_pin_setup, encrypt_from_peer,
    make_peer_keys, osm_pubkey, start_ready, swipe_home, unlock_via_ui,
)

TILES = (
    "home_app_chats", "home_app_contacts", "home_app_settings",
    "home_app_time", "home_app_passwords", "home_app_auth",
    "home_app_security_key", "home_app_lock",
)


def clock_12h(hh, mm):
    hour = hh % 12 or 12
    return f"{hour}:{mm:02d} {'AM' if hh < 12 else 'PM'}"


def _wait_screen(o, screen, desc=None):
    o.wait_for(lambda: o.ui_state().get("screen") == screen,
               desc=desc or f"{screen} screen")
    assert o.ui_state()["screen"] == screen


def test_home_launcher_tiles_swipe_and_lock():
    work = tempfile.mkdtemp(prefix="osm_ui_home_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False,
                        open_contacts=False)
        assert o.ui_state()["screen"] == "HOME"
        assert o.text("home_title") == "Apps"
        assert o.text("home_device_name") == "Alice"
        assert "Swipe up" in (o.text("home_hint") or "")
        assert o.find("status_bar", name_only=True)
        assert o.find("home_clock_tile", name_only=True)
        for name in TILES:
            r = o.find(name, name_only=True)
            assert r, f"missing home tile {name}"
            assert r["x1"] >= 0 and r["x2"] <= 320, (name, r)
            assert r["y1"] >= 32 and r["y2"] <= 480, (name, r)
        o.screenshot("home_01_launcher")

        # Swipes that do not start at the bottom edge never navigate Home.
        o.swipe(160, 260, 160, 80, steps=8)
        time.sleep(0.15)
        assert o.ui_state()["screen"] == "HOME"

        # Contacts applet: Back button returns Home, no settings gear remains,
        # and the Nearby pill is present in the header.
        o.tap_obj("home_app_contacts")
        _wait_screen(o, "CONTACTS")
        assert o.find("back_btn", name_only=True)
        assert o.find("settings_btn", name_only=True) is None
        assert o.text("nearby_btn") == "\uf1eb Nearby"
        o.screenshot("home_01b_contacts")
        o.tap_obj("back_btn")
        _wait_screen(o, "HOME")

        # Contacts tile again and bottom-edge gesture checks.
        o.tap_obj("home_app_contacts")
        _wait_screen(o, "CONTACTS")
        o.swipe(160, 300, 160, 80, steps=8)  # starts mid-screen
        time.sleep(0.15)
        assert o.ui_state()["screen"] == "CONTACTS"
        o.swipe(160, 470, 160, 420, steps=4)  # moves too little
        time.sleep(0.15)
        assert o.ui_state()["screen"] == "CONTACTS"
        swipe_home(o)

        # Chats tile -> Inbox; its Back button returns Home too.
        o.tap_obj("home_app_chats")
        _wait_screen(o, "INBOX")
        o.tap_obj("back_btn")
        _wait_screen(o, "HOME")
        o.tap_obj("home_app_chats")
        _wait_screen(o, "INBOX")
        swipe_home(o)

        # Settings tile opens Device & Hosts on the Settings tab; Back -> Home.
        o.tap_obj("home_app_settings")
        _wait_screen(o, "HOSTS")
        assert o.find("lock_now_btn", name_only=True)
        o.tap_obj("back_btn")
        _wait_screen(o, "HOME")

        # Date & Time tile; its Back button returns directly to Home.
        o.tap_obj("home_app_time")
        _wait_screen(o, "TIME")
        o.tap_obj("back_btn")
        _wait_screen(o, "HOME")

        # Password Manager tile; Back -> Home.
        o.tap_obj("home_app_passwords")
        _wait_screen(o, "PASSWORDS")
        o.tap_obj("back_btn")
        _wait_screen(o, "HOME")

        # Authenticator tile; Back -> Home.
        o.tap_obj("home_app_auth")
        _wait_screen(o, "TOTP")
        o.tap_obj("back_btn")
        _wait_screen(o, "HOME")

        # Security Key tile shows FIDO state/counts and returns Home.
        o.tap_obj("home_app_security_key")
        _wait_screen(o, "FIDO")
        assert "ready" in (o.text("fido_status") or "")
        assert "Stored credentials: 0" in (o.text("fido_counts") or "")
        transport_text = o.text("fido_transport") or ""
        assert "BLE" in transport_text and "USB" in transport_text
        o.screenshot("home_02_security_key")
        o.tap_obj("back_btn")
        _wait_screen(o, "HOME")

        # Keyboard + modal open: bottom-edge swipe is ignored.
        o.tap_obj("home_app_passwords")
        _wait_screen(o, "PASSWORDS")
        o.tap_obj("pm_add_entry_btn")
        assert o.ui_state()["modals"] == "1"
        # Modal alone (no keyboard) blocks the bottom-edge swipe.
        assert o.ui_state()["keyboard"] == "0"
        o.swipe(160, 470, 160, 300, steps=10)
        time.sleep(0.15)
        assert o.ui_state()["screen"] == "PASSWORDS", o.ui_state()
        assert o.ui_state()["modals"] == "1"
        o.open_textarea("pm_new_title_input")
        assert o.ui_state()["keyboard"] == "1"
        o.swipe(160, 470, 160, 300, steps=10)
        time.sleep(0.15)
        assert o.ui_state()["screen"] == "PASSWORDS", o.ui_state()
        assert o.ui_state()["modals"] == "1"
        o.tap_obj("pm_new_cancel_btn")
        assert o.ui_state()["modals"] == "0"
        assert o.ui_state()["keyboard"] == "0"
        swipe_home(o)

        # Lock tile locks immediately; unlocking returns to Home.
        o.tap_obj("home_app_lock")
        _wait_screen(o, "LOCK")
        assert "locked=1" in o.cmd("CMD:LOCK_STATE")[0]
        unlock_via_ui(o, open_contacts=False)
        _wait_screen(o, "HOME")
        o.screenshot("home_03_after_unlock")

        # Settings applet path opens Passwords and Back returns to Device &
        # Hosts; Back from Hosts returns Home.
        o.tap_obj("home_app_settings")
        _wait_screen(o, "HOSTS")
        o.tap_obj("hosts_tab_device")
        o.tap_obj_scroll("password_manager_btn")
        _wait_screen(o, "PASSWORDS")
        o.tap_obj("back_btn")
        _wait_screen(o, "HOSTS")
        o.tap_obj("back_btn")
        _wait_screen(o, "HOME")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_home_live_clock_and_unread_badge():
    work = tempfile.mkdtemp(prefix="osm_ui_home_live_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True,
                        open_contacts=False)
        assert o.ui_state()["screen"] == "HOME"
        ca = TcpClient(o.port, "CA")
        assert ca.connect(pair=True), ca.last_error
        ca.poll(timeout=0.3)

        # Authenticated host clock sync updates the Date & Time tile.
        epoch = int(time.time())
        ca.send_message(CHAR_UUID_RX, f"OSM:TIME:{epoch}:0".encode())
        o.wait_for(lambda: abs(o.clock()["epoch"] - epoch) <= 3,
                   desc="device clock synced")
        local = o.clock()["local"]
        expected = clock_12h(int(local[11:13]), int(local[14:16]))
        o.wait_for(lambda: o.text("home_clock_tile") == expected,
                   timeout=3.0, desc="home clock tile update")
        assert expected != "--:--" and expected.endswith((" AM", " PM"))
        assert o.text("status_clock") == expected

        # Incoming message increments unread and refreshes the Chats badge.
        peer_sk, peer_pk = make_peer_keys()
        o.cmd("CMD:ADD_CONTACT:Bob:2:" + base64.b64encode(peer_pk).decode())
        ct = encrypt_from_peer("hello home", peer_sk,
                               base64.b64decode(osm_pubkey(o)))
        ca.send_message(CHAR_UUID_RX, f"OSM:MSG:{ct}".encode())
        o.wait_for(lambda: o.state()["unread"].get("Bob") == 1,
                   desc="Bob unread incremented")
        o.wait_for(lambda: (o.text("home_chats_badge") or "") == "1",
                   timeout=3.0, desc="home chats unread badge")
        badge = o.find("home_chats_badge", name_only=True)
        tile = o.find("home_app_chats", name_only=True)
        assert badge and tile, (badge, tile)
        assert badge["x1"] >= tile["x1"] and badge["x2"] <= tile["x2"], (badge, tile)
        assert badge["y1"] >= tile["y1"] and badge["y2"] <= tile["y2"], (badge, tile)
        o.screenshot("home_04_unread_badge")

        # Open Chats -> conversation clears unread; swipe Home hides badge.
        o.tap_obj("home_app_chats")
        _wait_screen(o, "INBOX")
        assert o.text("inbox_tab_badge") == "1"
        o.tap_obj("inbox_row:Bob")
        _wait_screen(o, "CONVERSATION")
        o.wait_for(lambda: o.state()["unread"].get("Bob") == 0,
                   desc="unread cleared in conversation")
        swipe_home(o)
        assert o.find("home_chats_badge", name_only=True) is None
        o.screenshot("home_05_badge_cleared")
    finally:
        if ca:
            ca.disconnect()
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_home_edge_swipe_cannot_bypass_setup():
    work = tempfile.mkdtemp(prefix="osm_ui_home_setup_gate_")
    o = None
    try:
        o = OsmProc(name="Fresh", work_dir=work, auto_pair=False).start()
        assert o.ui_state()["screen"] == "SETUP"
        # Bottom-edge Home gesture must not escape provisioning.
        o.swipe(160, 470, 160, 300, steps=10)
        time.sleep(0.2)
        assert o.ui_state()["screen"] == "SETUP", o.ui_state()
        # Even after key generation but before PIN setup, Setup remains gated.
        o.tap_obj("generate_keypair_btn")
        o.wait_for(lambda: o.find("setup_pubkey", name_only=True) is not None,
                   desc="generated public key shown")
        o.tap_obj("setup_continue_btn")
        o.wait_for(lambda: o.ui_state().get("modals") == "1" and
                   o.find("setup_pin_input", name_only=True) is not None,
                   desc="PIN setup modal")
        o.swipe(160, 470, 160, 300, steps=10)
        time.sleep(0.2)
        assert o.ui_state()["screen"] == "SETUP", o.ui_state()
        assert o.ui_state()["modals"] == "1"
        complete_pin_setup(o)
        assert o.ui_state()["screen"] == "HOME"
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)
