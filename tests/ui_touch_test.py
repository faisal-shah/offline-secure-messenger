# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pynacl",
#     "pytest",
#     "pillow",
# ]
# ///
"""
Touch-driven end-to-end UI tests for the OSM 320x480 portrait simulator.

Every interaction goes through the same LVGL pointer path as the hardware
capacitive touchscreen: the test finds a visible widget's rendered rectangle,
injects a synthetic touch tap/swipe at its centre (`CMD:TAP`, `CMD:SWIPE`), and
types through the on-screen keyboard by tapping individual keys.

Run:
    cd osm/build && cmake .. && make -j$(nproc)
    SDL_VIDEODRIVER=dummy uv run --with pytest --with pynacl --with pillow \
        pytest tests/ui_touch_test.py -v
"""

import base64
import calendar
import os
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import time

import pytest
from PIL import Image

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from osm_touch_helpers import (  # noqa: E402
    BINARY, CHAR_UUID_RX, SCREEN_W, UI_KB_TOP, OsmProc, TcpClient, b64url_decode,
    b64url_encode,
    complete_pin_setup, encrypt_from_peer, establish_pair_via_ui, free_port,
    make_peer_keys, open_settings_app, osm_pubkey, pair_host_via_ui,
    start_ready, swipe_home, unlock_via_ui,
)

APP_VERSION = open(os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "VERSION"), encoding="utf-8").read().strip()

SYM_OK = "\uf00c"
SYM_CLOSE = "\uf00d"
SYM_TRASH = "\uf2ed"
SYM_LEFT = "\uf053"
SYM_PLUS = "\uf067"
SYM_ENVELOPE = "\uf0e0"
SYM_BLUETOOTH = "\uf293"


def host_label(name, connected=True):
    return f"{SYM_BLUETOOTH} {name}" if connected else SYM_BLUETOOTH


def clock_12h(hh, mm):
    hour = hh % 12 or 12
    return f"{hour}:{mm:02d} {'AM' if hh < 12 else 'PM'}"


def pin_key_layout(o):
    """Return digit positions and assert all ten digits occupy distinct keys."""
    pos = {}
    for d in "0123456789":
        r = o.keypos(d)
        assert r, f"PIN keypad is missing digit {d!r}"
        pos[d] = (r["cx"], r["cy"])
    assert len(set(pos.values())) == 10, pos
    return tuple(pos[d] for d in "0123456789")


def assert_pin_keypad(o):
    """Assert the open keyboard is the large, digit-only PIN keypad."""
    assert o.kb_mode == "num"
    for key in ("q", "Shift", "123", "#+=", "ABC", "Space",
                "[", ":", "-", "_", ",", "@"):
        assert o.keypos(key) is None, f"PIN keypad exposes non-PIN key {key!r}"
    assert o.keypos("BKSP") is not None
    assert o.keypos("ENTER") is not None
    rect_line = next((l for l in o.cmd("CMD:KEYPOS:1")
                      if l.startswith("CMD:RECT:")), None)
    assert rect_line
    x1, y1, x2, y2 = map(int, rect_line.split(":")[4:8])
    assert x2 - x1 + 1 >= 90 and y2 - y1 + 1 >= 40, (x1, y1, x2, y2)
    return pin_key_layout(o)


def _cleanup(*procs):
    for p in procs:
        try:
            p.cleanup()
        except Exception:
            pass


def _parse_kv_int_line(o, command, marker):
    for line in o.cmd(command):
        if line.startswith(marker):
            out = {}
            for item in line[len(marker):].split(","):
                if "=" not in item:
                    continue
                k, v = item.split("=", 1)
                try:
                    out[k] = int(v)
                except ValueError:
                    out[k] = v
            return out
    raise AssertionError(f"missing {marker} in response to {command}")


def lock_state_fields(o):
    return _parse_kv_int_line(o, "CMD:LOCK_STATE", "CMD:LOCK_STATE:")


def _open_settings_tab(o):
    o.tap_obj("home_app_settings")
    o.wait_for(lambda: o.ui_state().get("screen") == "HOSTS",
               desc="HOSTS from Home Settings tile")
    if o.find("lock_now_btn", name_only=True) is None:
        o.tap_obj("hosts_tab_settings")
        o.wait_for(lambda: o.find("lock_now_btn", name_only=True),
                   desc="Settings tab")


def _fill_change_pin_modal(o, current, new, confirm):
    for name, value in (
            ("change_pin_current", current),
            ("change_pin_new", new),
            ("change_pin_confirm", confirm)):
        if value is None:
            continue
        o.open_textarea(name)
        cur = o.text(name) or ""
        if cur:
            o.backspace(len(cur))
        if value:
            o.type_text(value)


def _lock_with_command(o):
    assert "CMD:OK:lock" in o.cmd("CMD:LOCK")
    o.wait_for(lambda: o.ui_state().get("screen") == "LOCK", desc="LOCK screen")


def _tap_timeout_btn(o, name):
    """Gently scroll the Settings panel until a timeout button is visible."""
    r = None
    for _ in range(8):
        r = o.find(name, name_only=True)
        assert r, f"timeout button not found: {name}"
        if r["y1"] >= 132 and r["y2"] <= 476:
            o.tap(r["cx"], r["cy"])
            return
        if r["y2"] > 476:
            o.swipe(160, 420, 160, 320, steps=6)
        else:
            o.swipe(160, 240, 160, 340, steps=6)
        time.sleep(0.15)
    raise AssertionError(f"could not scroll timeout button into view: {name} {r}")


def _set_clock_fields(o, date_s, time_s, ampm):
    o.open_textarea("date_input")
    o.backspace(10)
    o.type_text(date_s)
    o.open_textarea("time_input")
    o.backspace(5)
    o.type_text(time_s)
    if o.text("time_ampm_btn") != ampm:
        o.tap_obj("time_ampm_btn")
    assert o.text("time_ampm_btn") == ampm
    o.tap_obj("time_save_btn")
    assert o.text("time_message") == "Clock updated"


# ---------------------------------------------------------------------------
# Setup wizard + persistence
# ---------------------------------------------------------------------------

def test_setup_wizard_and_persistence():
    work = tempfile.mkdtemp(prefix="osm_ui_setup_")
    o = None
    o2 = None
    try:
        o = OsmProc(name="Alice", work_dir=work).start()
        st = o.ui_state()
        assert st["screen"] == "SETUP", st
        assert st["keyboard"] == "0" and st["modals"] == "0"
        assert o.find("generate_keypair_btn")
        assert o.find("setup_continue_btn") is None  # hidden until keygen
        assert o.find("status_host_btn")
        assert o.find("status_title", name_only=True) is None
        o.screenshot("01_setup_wizard")

        # Before a PIN exists, Settings must not offer no-op lock controls.
        # The status-bar host pill opens Device & Hosts on the Hosts tab.
        o.tap_obj("status_host_btn")
        assert o.ui_state()["screen"] == "HOSTS"
        assert o.find("hosts_tab_hosts") and o.find("hosts_empty")
        o.tap_obj("hosts_tab_settings")
        assert o.find("lock_now_btn") is None
        assert o.find("auto_lock_btn") is None
        assert o.find("erase_device_btn") is None
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "SETUP"

        o.tap_obj("generate_keypair_btn")
        pub = osm_pubkey(o)
        assert len(pub) == 44, pub
        assert o.find("setup_continue_btn")
        assert o.find("setup_pubkey")
        assert o.find("generate_keypair_btn") is None
        o.screenshot("02_setup_keypair_ready")

        o.tap_obj("setup_continue_btn")
        st = o.ui_state()
        assert st["screen"] == "SETUP" and st["modals"] == "1", st
        assert o.find("setup_pin_input")
        o.screenshot("02b_setup_pin_modal")
        # PIN fields open the large digit-only keypad (no letters or mode keys)
        # and each keypad appearance/field switch reshuffles the digit slots.
        o.open_textarea("setup_pin_input")
        layout_pin = assert_pin_keypad(o)
        pin_shot = o.screenshot("02c_setup_pin_keypad")
        img = Image.open(pin_shot).convert("RGB")
        # The gap between the 300x228 PIN card (ends y=241) and keypad (top
        # y=272) must be uniform opaque dark backdrop, not underlying Setup text.
        gap_colors = {img.getpixel((x, y))
                      for x in range(2, 318) for y in range(242, 272)}
        assert len(gap_colors) == 1, gap_colors
        assert max(next(iter(gap_colors))) < 64, gap_colors
        o.open_textarea("setup_pin_confirm")
        layout_confirm = assert_pin_keypad(o)
        assert layout_confirm != layout_pin
        o.open_textarea("setup_pin_input")
        layout_reopen = assert_pin_keypad(o)
        assert layout_reopen != layout_confirm
        # Mismatch keeps the modal open, shows inline error and clears it on edit.
        o.type_text("123456")
        o.open_textarea("setup_pin_confirm")
        layout_confirm2 = assert_pin_keypad(o)
        assert layout_confirm2 != layout_reopen
        o.type_text("12345")
        o.tap_obj("setup_pin_save_btn")
        st = o.ui_state()
        assert st["screen"] == "SETUP" and st["modals"] == "1", st
        assert "do not match" in (o.text("setup_pin_error") or "")
        assert "6 vs 5 digits" in (o.text("setup_pin_error") or "")
        o.backspace(1)
        assert o.text("setup_pin_error") == ""
        o.type_text("56")
        o.tap_obj("setup_pin_save_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "HOME",
                   desc="home after PIN setup")
        assert o.find("busy_overlay", name_only=True) is None
        assert o.ui_state()["screen"] == "HOME"
        assert o.state()["contacts"] == []
        o.tap_obj("home_app_contacts")
        o.wait_for(lambda: o.ui_state().get("screen") == "CONTACTS",
                   desc="contacts after home tile")
        o.screenshot("03_contacts_empty")

        o.stop()
        o = None
        o2 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        assert o2.ui_state()["screen"] == "LOCK"  # boot starts locked
        assert o2.state()["contacts"] == []
        assert o2.text("lock_title") == "Device Locked"
        o2.screenshot("04_lock_screen")
        unlock_via_ui(o2)
        assert osm_pubkey(o2) == pub
        assert o2.device_info()["name"] == "Alice"
        assert o2.find("status_title", name_only=True) is None
        o2.screenshot("04_contacts_after_restart")
    finally:
        if o:
            o.stop()
        if o2:
            o2.stop()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Contacts CRUD through touch + on-screen keyboard
# ---------------------------------------------------------------------------

def test_contacts_crud_touch_keyboard():
    work = tempfile.mkdtemp(prefix="osm_ui_contacts_")
    o = None
    o2 = None
    try:
        o = start_ready("Alice", work_dir=work)

        # Add dialog cancel
        o.tap_obj("add_contact_btn")
        assert o.ui_state()["modals"] == "1"
        o.tap_obj("modal_cancel_btn")
        assert o.ui_state()["modals"] == "0"

        # Add contact using shift + backspace + letters on the on-screen keyboard
        o.tap_obj("add_contact_btn")
        o.tap_obj("modal_ok_btn")
        assert o.ui_state()["modals"] == "1", "empty name must keep modal open"
        assert "1-63" in (o.text("contact_name_error") or "")
        assert o.state()["contacts"] == []
        o.open_textarea("contact_name_input")
        assert o.text("contact_name_error") == ""
        o.screenshot("05_add_contact_keyboard")
        o.type_text("x")
        o.backspace(1)
        o.type_text("Alice")
        assert o.text("contact_name_input") == "Alice"
        o.screenshot("06_add_contact_typed")
        o.tap_obj("modal_ok_btn")

        assert o.ui_state()["screen"] == "KEY_EXCHANGE"
        st = o.state()
        assert any(c["name"] == "Alice" and c["status"] == "PENDING_SENT"
                   for c in st["contacts"]), st
        assert st["outbox"] >= 1
        o.screenshot("07_key_exchange_pending")
        assert "queued (not sent)" in (o.text("kex_step") or "")

        # Tapping Resend key keeps one pending envelope (no duplicate)
        o.tap_obj("kex_action_btn")
        assert o.state()["contacts"][0]["status"] == "PENDING_SENT"
        assert o.state()["outbox"] == 1

        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "CONTACTS"
        assert o.find("contact_row:Alice")
        assert o.text("contact_status:Alice") == "Key queued (not sent)"

        # Rename via long-press on the row, clear with backspace, type new name
        o.long_press_obj("contact_row:Alice")
        assert o.ui_state()["modals"] == "1", "long press did not open rename"
        o.screenshot("08_rename_modal")
        o.open_textarea("rename_name_input")
        assert o.text("rename_name_input") == "Alice"
        o.backspace(5)
        o.tap_obj("modal_ok_btn")
        assert o.ui_state()["modals"] == "1", "empty rename must keep modal open"
        assert "1-63" in (o.text("contact_rename_error") or "")
        assert [c["name"] for c in o.state()["contacts"]] == ["Alice"]
        o.type_text("Alicia")
        assert o.text("contact_rename_error") == ""
        assert o.text("rename_name_input") == "Alicia"
        o.tap_obj("modal_ok_btn")
        assert o.ui_state()["modals"] == "0"
        names = [c["name"] for c in o.state()["contacts"]]
        assert "Alicia" in names and "Alice" not in names, names
        o.screenshot("09_contacts_renamed")

        # Add Bob via touch, then swipe-right for inline delete confirmation
        o.tap_obj("add_contact_btn")
        o.open_textarea("contact_name_input")
        o.type_text("Bob")
        o.tap_obj("modal_ok_btn")
        assert o.ui_state()["screen"] == "KEY_EXCHANGE"
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "CONTACTS"

        # Swipe right reveals inline Cancel/Delete in the same row (no modal)
        o.swipe_right_on_row("contact_row:Bob")
        assert o.ui_state()["modals"] == "0"
        assert o.find("inline_delete_cancel_btn", name_only=True)
        assert o.find("inline_delete_confirm_btn", name_only=True)
        assert o.find("contact_name:Bob", name_only=True) is None
        o.screenshot("10_inline_delete_confirm")

        # Cancel restores the normal row
        o.tap_obj("inline_delete_cancel_btn")
        assert o.find("contact_name:Bob", name_only=True)
        assert o.find("inline_delete_confirm_btn", name_only=True) is None
        assert any(c["name"] == "Bob" for c in o.state()["contacts"])

        # Swipe again and confirm delete inline
        o.swipe_right_on_row("contact_row:Bob")
        o.tap_obj("inline_delete_confirm_btn")
        o.wait_for(lambda: not o.find("contact_row:Bob", name_only=True),
                   desc="inline delete removes Bob")
        names = [c["name"] for c in o.state()["contacts"]]
        assert "Bob" not in names and "Alicia" in names, names
        o.screenshot("11_contacts_after_delete")

        # Tapping a long-pressed row without holding still opens KEX normally
        o.tap_obj("contact_name:Alicia")
        assert o.ui_state()["screen"] == "KEY_EXCHANGE"
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "CONTACTS"

        # Tapping a pending contact row opens Key Exchange; Back returns
        o.tap_obj("contact_name:Alicia")
        assert o.ui_state()["screen"] == "KEY_EXCHANGE"
        assert o.text("back_btn") == SYM_LEFT, "back button should be an icon"
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "CONTACTS"

        # Add and back/delete controls are icon-only
        assert o.text("add_contact_btn") == SYM_PLUS
        o.swipe_right_on_row("contact_row:Alicia")
        assert o.text("inline_delete_cancel_btn") == SYM_CLOSE
        assert o.text("inline_delete_confirm_btn") == SYM_TRASH
        o.tap_obj("inline_delete_cancel_btn")
        o.tap_obj("add_contact_btn")
        assert o.text("modal_cancel_btn") == SYM_CLOSE
        assert o.text("modal_ok_btn") == SYM_OK
        o.tap_obj("modal_cancel_btn")

        # Persistence across restart
        o.stop()
        o2 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        assert o2.ui_state()["screen"] == "LOCK"
        unlock_via_ui(o2)
        assert o2.ui_state()["screen"] == "CONTACTS"
        assert [c["name"] for c in o2.state()["contacts"]] == ["Alicia"]
        o2.screenshot("12_contacts_after_restart")
    finally:
        if o:
            o.stop()
        if o2:
            o2.stop()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Full two-device key exchange through touch UI + protocol transport
# ---------------------------------------------------------------------------

def test_full_kex_touch_flow_two_devices():
    alice_dir = tempfile.mkdtemp(prefix="osm_ui_alice_")
    bob_dir = tempfile.mkdtemp(prefix="osm_ui_bob_")
    alice = bob = ca_a = ca_b = None
    try:
        alice = start_ready("Alice", work_dir=alice_dir)
        bob = start_ready("Bob", work_dir=bob_dir)
        ca_a = TcpClient(alice.port, "CA-A")
        ca_b = TcpClient(bob.port, "CA-B")
        assert ca_a.connect() and ca_b.connect()
        alice.wait_for(lambda: "CA-A" in (alice.text("status_host") or ""),
                       desc="Alice host connected indicator")

        establish_pair_via_ui(alice, bob, ca_a, ca_b)

        for dev, peer in ((alice, "Bob"), (bob, "Alice")):
            st = dev.state()
            assert any(c["name"] == peer and c["status"] == "ESTABLISHED"
                       for c in st["contacts"]), (dev.name, st)
        assert alice.ui_state()["screen"] == "CONTACTS"
        assert bob.ui_state()["screen"] == "KEY_EXCHANGE" or \
               bob.ui_state()["screen"] == "CONTACTS"
        # Bob's Complete Exchange stays on Key Exchange showing established state
        bob.screenshot("kex_08_bob_final")
    finally:
        for ca in (ca_a, ca_b):
            if ca:
                ca.disconnect()
        _cleanup(alice, bob)
        shutil.rmtree(alice_dir, ignore_errors=True)
        shutil.rmtree(bob_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Assign Key screen: Later, pending badge, cancel modal, create new contact
# ---------------------------------------------------------------------------

def test_assign_key_later_badge_and_new_contact():
    work = tempfile.mkdtemp(prefix="osm_ui_assign_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "CA")
        assert ca.connect()
        _, peer_pk = make_peer_keys()
        peer_b64 = base64.b64encode(peer_pk).decode()
        ca.send_message(CHAR_UUID_RX, f"OSM:KEY:{peer_b64}".encode())

        o.wait_for(lambda: o.state()["pending"] == 1, desc="pending key")
        assert o.ui_state()["screen"] == "ASSIGN_KEY"
        o.screenshot("assign_01_screen")

        # Modal cancel
        o.tap_obj("assign_new_contact_btn")
        assert o.ui_state()["modals"] == "1"
        o.tap_obj("assign_cancel_btn")
        assert o.ui_state()["modals"] == "0"

        # Later -> Contacts, pending badge visible and tappable
        o.tap_obj("assign_later_btn")
        assert o.ui_state()["screen"] == "CONTACTS"
        assert o.find("pending_keys_badge")
        o.screenshot("assign_02_pending_badge_contacts")

        o.tap_obj("pending_keys_badge")
        assert o.ui_state()["screen"] == "ASSIGN_KEY"

        # Back leaves the key pending; badge remains
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "CONTACTS"
        assert o.find("pending_keys_badge")

        # Badge -> Assign -> Create New Contact -> type on keyboard -> create
        o.tap_obj("pending_keys_badge")
        assert o.ui_state()["screen"] == "ASSIGN_KEY"
        o.tap_obj("assign_new_contact_btn")
        o.tap_obj("assign_create_btn")
        assert o.ui_state()["modals"] == "1", "empty new contact must stay open"
        assert "1-63" in (o.text("assign_new_error") or "")
        o.open_textarea("assign_contact_name_input")
        assert o.text("assign_new_error") == ""
        o.type_text("Eve")
        o.screenshot("assign_03_new_contact_keyboard")
        o.tap_obj("assign_create_btn")

        assert o.ui_state()["screen"] == "KEY_EXCHANGE"
        st = o.state()
        assert any(c["name"] == "Eve" and c["status"] == "PENDING_RECEIVED"
                   for c in st["contacts"]), st
        assert st["pending"] == 0
        o.screenshot("assign_04_new_contact_kex")

        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "CONTACTS"
        assert o.find("pending_keys_badge") is None
        o.screenshot("assign_05_contacts_after_assign")
    finally:
        if ca:
            ca.disconnect()
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_assign_key_rolls_back_when_pending_key_save_fails():
    work = tempfile.mkdtemp(prefix="osm_ui_assign_rollback_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "CA")
        assert ca.connect()
        assert "CMD:OK:add:RollPeer" in "\n".join(o.cmd("CMD:ADD:RollPeer"))
        own_pub = osm_pubkey(o)
        _, peer_pk = make_peer_keys()
        peer_b64 = base64.b64encode(peer_pk).decode()
        ca.send_message(CHAR_UUID_RX, f"OSM:KEY:{peer_b64}".encode())
        o.wait_for(lambda: o.state()["pending"] == 1, desc="pending key")
        o.wait_for(lambda: o.ui_state()["screen"] == "ASSIGN_KEY",
                   desc="assign screen")

        # Assigning an existing contact: contact save commits first, then the
        # pending-key removal save fails; both must roll back together.
        o.cmd("CMD:TEST_FAIL_STORAGE:data_pending_keys.json:write:io")
        o.tap_obj("assign:RollPeer")
        o.wait_for(lambda: "Storage error" in (o.text("assign_info") or ""),
                   desc="assign storage error")
        st = o.state()
        rp = [c for c in st["contacts"] if c["name"] == "RollPeer"]
        assert len(rp) == 1 and rp[0]["status"] == "PENDING_SENT", rp
        assert rp[0]["pubkey"] == own_pub, rp
        assert st["pending_keys"] == [peer_b64], st
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        o.tap_obj("assign:RollPeer")
        o.wait_for(lambda: o.ui_state()["screen"] == "CONTACTS",
                   desc="assign retry succeeds")
        st = o.state()
        rp = [c for c in st["contacts"] if c["name"] == "RollPeer"]
        assert len(rp) == 1 and rp[0]["status"] == "ESTABLISHED", rp
        assert rp[0]["pubkey"] == peer_b64 and st["pending_keys"] == []

        # Creating a new contact from a pending key rolls back on the same
        # pending-key persistence failure and keeps the modal retryable.
        _, peer2_pk = make_peer_keys()
        peer2_b64 = base64.b64encode(peer2_pk).decode()
        ca.send_message(CHAR_UUID_RX, f"OSM:KEY:{peer2_b64}".encode())
        o.wait_for(lambda: o.ui_state()["screen"] == "ASSIGN_KEY" and
                   o.state()["pending"] == 1, desc="second pending key")
        o.tap_obj("assign_new_contact_btn")
        o.open_textarea("assign_contact_name_input")
        o.type_text("NewRoll")
        o.cmd("CMD:TEST_FAIL_STORAGE:data_pending_keys.json:write:io")
        o.tap_obj("assign_create_btn")
        o.wait_for(lambda: "Storage error" in (o.text("assign_new_error") or ""),
                   desc="new contact storage error")
        assert o.ui_state()["modals"] == "1"
        st = o.state()
        assert all(c["name"] != "NewRoll" for c in st["contacts"]), st
        assert st["pending_keys"] == [peer2_b64], st
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        o.tap_obj("assign_create_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "KEY_EXCHANGE",
                   desc="new contact retry succeeds")
        st = o.state()
        nr = [c for c in st["contacts"] if c["name"] == "NewRoll"]
        assert len(nr) == 1 and nr[0]["status"] == "PENDING_RECEIVED", nr
        assert nr[0]["pubkey"] == peer2_b64 and st["pending_keys"] == []
    finally:
        if ca:
            ca.disconnect()
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_incoming_pending_key_preserves_open_modal_and_draft():
    work = tempfile.mkdtemp(prefix="osm_ui_key_busy_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "CA")
        assert ca.connect(pair=True), ca.last_error
        _, bob_pk = make_peer_keys()
        assert o.cmd("CMD:ADD_CONTACT:Bob:2:" +
                     base64.b64encode(bob_pk).decode())[0].startswith("CMD:OK:")

        # An incoming key while the Add Contact modal/keyboard is open must
        # not navigate away or discard the in-progress name.
        o.tap_obj("add_contact_btn")
        o.open_textarea("contact_name_input")
        o.type_text("KeepDraft")
        _, key1 = make_peer_keys()
        key1_b64 = base64.b64encode(key1).decode()
        ca.send_message(CHAR_UUID_RX, f"OSM:KEY:{key1_b64}".encode())
        o.wait_for(lambda: o.state()["pending"] == 1,
                   desc="pending key queued while modal open")
        st = o.state()
        assert st["screen"] == "CONTACTS", st
        assert o.ui_state()["modals"] == "1"
        assert o.text("contact_name_input") == "KeepDraft"
        o.tap_obj("modal_cancel_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "0",
                   desc="add modal cancelled")
        assert o.ui_state()["screen"] == "CONTACTS"
        assert o.find("pending_keys_badge", name_only=True)
        o.tap_obj("pending_keys_badge")
        o.wait_for(lambda: o.ui_state()["screen"] == "ASSIGN_KEY",
                   desc="badge opens Assign Key")

        # An incoming key while composing a reply keeps the conversation
        # draft and keyboard intact; the badge remains the way to open it.
        o.tap_obj("back_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "CONTACTS",
                   desc="back to contacts")
        o.tap_obj("contact_name:Bob")
        o.wait_for(lambda: o.ui_state()["screen"] == "CONVERSATION",
                   desc="open conversation")
        o.open_textarea("reply_input")
        o.type_text("draft survives")
        assert o.ui_state()["keyboard"] == "1"
        _, key2 = make_peer_keys()
        key2_b64 = base64.b64encode(key2).decode()
        ca.send_message(CHAR_UUID_RX, f"OSM:KEY:{key2_b64}".encode())
        o.wait_for(lambda: o.state()["pending"] == 2,
                   desc="pending key queued while composing")
        assert o.ui_state()["screen"] == "CONVERSATION"
        assert o.ui_state()["keyboard"] == "1"
        assert o.text("reply_input") == "draft survives"
        assert o.state()["pending_keys"] == [key1_b64, key2_b64]

        o.tap_obj("pending_keys_badge")
        o.wait_for(lambda: o.ui_state()["screen"] == "ASSIGN_KEY",
                   desc="badge opens Assign Key from conversation")
        assert o.state()["pending_keys"] == [key1_b64, key2_b64]
    finally:
        if ca:
            ca.disconnect()
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Messaging: on-screen keyboard, crypto round-trip, inbox, offline queue+ACK
# ---------------------------------------------------------------------------

def test_messaging_conversation_keyboard_and_crypto():
    alice_dir = tempfile.mkdtemp(prefix="osm_ui_msg_a_")
    bob_dir = tempfile.mkdtemp(prefix="osm_ui_msg_b_")
    alice = bob = ca_a = ca_b = ca_a2 = None
    try:
        alice = start_ready("Alice", work_dir=alice_dir)
        bob = start_ready("Bob", work_dir=bob_dir)
        ca_a = TcpClient(alice.port, "CA-A")
        ca_b = TcpClient(bob.port, "CA-B")
        assert ca_a.connect() and ca_b.connect()
        establish_pair_via_ui(alice, bob, ca_a, ca_b)
        if bob.ui_state()["screen"] == "KEY_EXCHANGE":
            bob.tap_obj("kex_action_btn")   # Back to Contacts
            assert bob.ui_state()["screen"] == "CONTACTS"

        # Navigate to Bob conversation from Contacts row
        alice.tap_obj("contact_name:Bob")
        assert alice.ui_state()["screen"] == "CONVERSATION"
        assert alice.state()["messages"] == []
        alice.screenshot("msg_01_conversation_empty")

        # Touch textarea -> keyboard opens, reply bar moves above keyboard
        alice.open_textarea("reply_input")
        assert alice.ui_state()["keyboard"] == "1"
        ta_rect = alice.find("reply_input", name_only=True)
        assert ta_rect["y2"] <= UI_KB_TOP, ta_rect
        alice.screenshot("msg_02_compose_keyboard")

        alice.type_text("Hello Bob!")
        assert alice.text("reply_input") == "Hello Bob!"
        alice.screenshot("msg_03_composed")
        alice.tap_obj("send_btn")
        assert alice.ui_state()["keyboard"] == "0"
        st_a = alice.state()
        assert any(m["text"] == "Hello Bob!" and m["dir"] == 0
                   for m in st_a["messages"]), st_a
        alice.screenshot("msg_04_sent")

        # Ciphertext leaves the device — plaintext never crosses transport
        out = ca_a.poll_until(
            lambda ms: any(d.startswith(b"OSM:MSG:") for _, d in ms), timeout=3)
        data = [d for _, d in out if d.startswith(b"OSM:MSG:")][0]
        assert b"Hello Bob!" not in data
        assert data.startswith(b"OSM:MSG:")

        ca_b.send_message(CHAR_UUID_RX, data)
        bob.wait_for(lambda: len(bob.state()["messages"]) >= 1,
                     desc="Bob received encrypted message")
        assert bob.state()["unread"].get("Alice") == 1
        bob.screenshot("msg_05_bob_contacts_unread")

        # Inbox row with preview + unread badge; opening clears unread
        bob.tap_obj("tab_inbox")
        assert bob.ui_state()["screen"] == "INBOX"
        bob.screenshot("msg_06_bob_inbox_unread")
        bob.tap_obj("inbox_row:Alice")
        assert bob.ui_state()["screen"] == "CONVERSATION"
        assert bob.state()["unread"].get("Alice") == 0
        bst = bob.state()
        assert any(m["text"] == "Hello Bob!" and m["dir"] == 1
                   for m in bst["messages"]), bst
        bob.screenshot("msg_07_bob_conversation")

        # Bob replies with uppercase + digits + punctuation via keyboard modes
        bob.open_textarea("reply_input")
        bob.type_text("Hi Alice, 42!")
        assert bob.text("reply_input") == "Hi Alice, 42!"
        bob.screenshot("msg_08_reply_composed")
        bob.tap_obj("send_btn")
        out_b = ca_b.poll_until(
            lambda ms: any(d.startswith(b"OSM:MSG:") for _, d in ms), timeout=3)
        reply_data = [d for _, d in out_b if d.startswith(b"OSM:MSG:")][0]
        ca_a.send_message(CHAR_UUID_RX, reply_data)

        alice.wait_for(lambda: len(alice.state()["messages"]) >= 2,
                       desc="Alice received reply")
        assert any(m["text"] == "Hi Alice, 42!" and m["dir"] == 1
                   for m in alice.state()["messages"])
        alice.screenshot("msg_09_alice_live_reply")

        # Return key sends the conversation message and hides the keyboard
        alice.open_textarea("reply_input")
        alice.type_text("Sent with return")
        n_before = len(alice.state()["messages"])
        alice.press_enter()
        assert alice.ui_state()["keyboard"] == "0"
        assert len(alice.state()["messages"]) == n_before + 1
        assert alice.state()["messages"][-1]["text"] == "Sent with return"
        alice.screenshot("msg_09b_enter_sent")

        # Long message wraps inside bubble
        alice.open_textarea("reply_input")
        alice.type_text("The quick brown fox jumps over the lazy dog")
        alice.screenshot("msg_10_long_compose")
        alice.tap_obj("send_btn")
        alice.screenshot("msg_11_long_wrapped")
        ca_a.poll_until(
            lambda ms: any(b"The quick brown" not in d and
                           d.startswith(b"OSM:MSG:") for _, d in ms), timeout=2)

        # Offline queue + reconnect delivery + ACK from touch compose.
        # Reconnect uses the same paired host identity/token.
        ca_a.disconnect()
        time.sleep(0.2)
        alice.open_textarea("reply_input")
        alice.type_text("Offline")
        alice.tap_obj("send_btn")
        assert alice.state()["outbox"] == 1
        alice.screenshot("msg_12_offline_queued")

        assert ca_a.connect()
        off = ca_a.poll_until(
            lambda ms: any(d.startswith(b"OSM:MSG:") for _, d in ms), timeout=3)
        assert off, "queued ciphertext not delivered on reconnect"
        alice.wait_for(lambda: alice.state()["outbox"] == 0,
                       desc="ACK removes outbox entry")

        err_a = alice.stop()
        err_b = bob.stop()
        alice = bob = None
        assert "Decrypted from" in err_a
        assert "Decrypted from" in err_b
    finally:
        for ca in (ca_a, ca_b, ca_a2):
            if ca:
                ca.disconnect()
        _cleanup(alice, bob)
        shutil.rmtree(alice_dir, ignore_errors=True)
        shutil.rmtree(bob_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Inbox sorting + unread badges + navigation back origin
# ---------------------------------------------------------------------------

def test_inbox_sorting_and_unread():
    work = tempfile.mkdtemp(prefix="osm_ui_inbox_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work)
        osm_pub = base64.b64decode(osm_pubkey(o))
        keys = {}
        for name in ("Carol", "Bob", "Dave"):
            sk, pk = make_peer_keys()
            keys[name] = sk
            o.cmd(f"CMD:ADD_CONTACT:{name}:2:{base64.b64encode(pk).decode()}")

        # Send in order Dave, Bob, Carol (same wall-clock second): array order
        # is the recency tie-breaker, so Inbox order must be Carol, Bob, Dave.
        o.cmd("CMD:SEND:Dave:d1")
        o.cmd("CMD:SEND:Bob:b1")
        o.cmd("CMD:SEND:Carol:c1")

        o.tap_obj("tab_inbox")
        assert o.ui_state()["screen"] == "INBOX"
        r_c = o.find("inbox_row:Carol", name_only=True)
        r_b = o.find("inbox_row:Bob", name_only=True)
        r_d = o.find("inbox_row:Dave", name_only=True)
        assert r_c["y1"] < r_b["y1"] < r_d["y1"], (r_c, r_b, r_d)
        o.screenshot("inbox_01_sorted")

        # Incoming message to Bob via CA: decrypts, unread++, row jumps to top
        ca = TcpClient(o.port, "CA")
        assert ca.connect()
        ca.poll(timeout=0.3)
        ct = encrypt_from_peer("incoming for bob", keys["Bob"], osm_pub)
        ca.send_message(CHAR_UUID_RX, f"OSM:MSG:{ct}".encode())
        o.wait_for(lambda: o.state()["unread"].get("Bob") == 1,
                   desc="Bob unread incremented")
        r_b2 = o.find("inbox_row:Bob", name_only=True)
        r_c2 = o.find("inbox_row:Carol", name_only=True)
        assert r_b2["y1"] < r_c2["y1"], (r_b2, r_c2)
        tab_badge = o.find("inbox_tab_badge", name_only=True)
        assert tab_badge and o.text("inbox_tab_badge") == "1", "tab unread badge missing"
        o.screenshot("inbox_02_unread_top")

        # Contacts row shows numeric unread badge (not words)
        o.tap_obj("tab_contacts")
        row_badge = o.find("contact_unread:Bob", name_only=True)
        assert row_badge and o.text("contact_unread:Bob") == "1"
        assert o.text("contact_status:Bob") == "Established", \
            "status text should not contain an 'N unread' phrase"
        o.screenshot("inbox_03_contact_unread")

        # Opening conversation clears unread; Back returns to origin screen
        o.tap_obj("contact_name:Bob")
        assert o.ui_state()["screen"] == "CONVERSATION"
        assert o.state()["unread"].get("Bob") == 0
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "CONTACTS"

        o.tap_obj("tab_inbox")
        o.tap_obj("inbox_row:Bob")
        assert o.ui_state()["screen"] == "CONVERSATION"
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "INBOX"
        assert o.find("inbox_tab_badge", name_only=True) is None
        o.screenshot("inbox_04_read")
    finally:
        if ca:
            ca.disconnect()
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Delete single message, delete thread, delete contact (modals + backdrop)
# ---------------------------------------------------------------------------

def test_delete_message_thread_and_contact():
    work = tempfile.mkdtemp(prefix="osm_ui_del_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work)
        _, peer_pk = make_peer_keys()
        o.cmd(f"CMD:ADD_CONTACT:Bob:2:{base64.b64encode(peer_pk).decode()}")
        o.cmd("CMD:SEND:Bob:first message")
        o.cmd("CMD:SEND:Bob:second message")

        o.tap_obj("contact_name:Bob")
        assert o.ui_state()["screen"] == "CONVERSATION"
        o.screenshot("del_01_conversation")

        # Tap bubble (label centre hits the clickable bubble ancestor)
        o.tap_obj("first message", name_only=False)
        assert o.ui_state()["modals"] == "1"
        assert o.text("msg_cancel_btn") == SYM_CLOSE
        assert o.text("msg_delete_btn") == SYM_TRASH
        card = o.find("modal_card", name_only=True)
        assert card and (card["y2"] - card["y1"]) <= 130, card
        o.screenshot("del_02_delete_message_modal")
        o.tap(10, 10)  # backdrop blocks underlying screen
        assert o.ui_state()["modals"] == "1"
        o.tap_obj("msg_cancel_btn")
        assert o.ui_state()["modals"] == "0"
        assert len(o.state()["messages"]) == 2

        o.tap_obj("first message", name_only=False)
        o.tap_obj("msg_delete_btn")
        assert o.ui_state()["modals"] == "0"
        texts = [m["text"] for m in o.state()["messages"]]
        assert texts == ["second message"], texts
        o.screenshot("del_03_message_deleted")

        # Delete thread: cancel then confirm
        o.tap_obj("delete_thread_btn")
        assert o.ui_state()["modals"] == "1"
        o.screenshot("del_04_delete_thread_modal")
        o.tap_obj("thread_cancel_btn")
        assert o.ui_state()["modals"] == "0"
        assert len(o.state()["messages"]) == 1

        o.tap_obj("delete_thread_btn")
        o.tap_obj("thread_delete_btn")
        assert o.state()["messages"] == []
        assert any(c["name"] == "Bob" for c in o.state()["contacts"])
        o.screenshot("del_05_thread_deleted")

        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "CONTACTS"
        o.swipe_right_on_row("contact_row:Bob")
        o.tap_obj("inline_delete_confirm_btn")
        o.wait_for(lambda: o.state()["contacts"] == [],
                   desc="inline delete removes Bob")
        o.screenshot("del_06_contact_deleted")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_delete_contact_purges_outbox_and_updates_status():
    work = tempfile.mkdtemp(prefix="osm_ui_del_outbox_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work)
        _, peer_pk = make_peer_keys()
        pk_b64 = base64.b64encode(peer_pk).decode()

        # Pending contact carries a queued OSM:KEY envelope.
        o.cmd("CMD:UI_ADD_CONTACT:DelKey")
        assert o.ui_state()["screen"] == "KEY_EXCHANGE"
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "CONTACTS"

        # Established contacts carry queued OSM:MSG envelopes.
        o.cmd(f"CMD:ADD_CONTACT:DelPeer:2:{pk_b64}")
        o.cmd(f"CMD:ADD_CONTACT:KeepPeer:2:{pk_b64}")
        o.cmd("CMD:SEND:DelPeer:drop one")
        o.cmd("CMD:SEND:DelPeer:drop two")
        o.cmd("CMD:SEND:KeepPeer:keep one")
        assert o.state()["outbox"] == 4
        o.wait_for(lambda: (o.text("status_outbox_badge") or "") == "\uf093 4",
                   desc="outbox badge shows 4 queued")
        o.screenshot("del_outbox_01_before")

        # Inline delete of an established contact purges its MSG envelopes.
        o.swipe_right_on_row("contact_row:DelPeer")
        o.tap_obj("inline_delete_confirm_btn")
        o.wait_for(lambda: not any(c["name"] == "DelPeer"
                                   for c in o.state()["contacts"]),
                   desc="DelPeer removed")
        assert o.state()["outbox"] == 2
        o.wait_for(lambda: (o.text("status_outbox_badge") or "") == "\uf093 2",
                   desc="outbox badge drops to 2")
        names = [c["name"] for c in o.state()["contacts"]]
        assert "DelPeer" not in names and "DelKey" in names and "KeepPeer" in names
        o.screenshot("del_outbox_02_after_msg_delete")

        # Inline delete of a pending contact purges its KEY envelope.
        o.swipe_right_on_row("contact_row:DelKey")
        o.tap_obj("inline_delete_confirm_btn")
        o.wait_for(lambda: not any(c["name"] == "DelKey"
                                   for c in o.state()["contacts"]),
                   desc="DelKey removed")
        assert o.state()["outbox"] == 1
        o.wait_for(lambda: (o.text("status_outbox_badge") or "") == "\uf093 1",
                   desc="outbox badge drops to 1")
        assert [c["name"] for c in o.state()["contacts"]] == ["KeepPeer"]
        o.screenshot("del_outbox_03_after_key_delete")

        # Deleting the last contact clears the remaining queue and badge.
        o.swipe_right_on_row("contact_row:KeepPeer")
        o.tap_obj("inline_delete_confirm_btn")
        o.wait_for(lambda: o.state()["contacts"] == [],
                   desc="KeepPeer removed")
        assert o.state()["outbox"] == 0
        o.wait_for(lambda: o.find("status_outbox_badge", name_only=True) is None,
                   desc="outbox badge hidden when empty")
        o.screenshot("del_outbox_04_empty")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Conversation paging + scrolling; Contacts list scrolling
# ---------------------------------------------------------------------------

def test_conversation_paging_scroll_and_contacts_scroll():
    work = tempfile.mkdtemp(prefix="osm_ui_scroll_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work)
        _, peer_pk = make_peer_keys()
        o.cmd(f"CMD:ADD_CONTACT:Bob:2:{base64.b64encode(peer_pk).decode()}")
        for i in range(1, 26):
            o.cmd(f"CMD:SEND:Bob:msg {i:02d}")

        o.tap_obj("contact_name:Bob")
        assert o.ui_state()["screen"] == "CONVERSATION"
        assert o.find("load_earlier_btn")
        assert o.find("msg 01", name_only=False) is None
        assert o.find("msg 25", name_only=False) is not None
        o.screenshot("scr_01_conversation_paged")

        # Scroll up through the thread until the Load earlier button is clear
        # of the fixed header (status 32 + header 48) and tappable.
        for _ in range(12):
            r = o.find("load_earlier_btn", name_only=True)
            if r and 88 <= r["cy"] <= 424:
                break
            o.swipe(160, 120, 160, 400, steps=10)
        r = o.find("load_earlier_btn", name_only=True)
        assert r and 88 <= r["cy"] <= 424, r
        o.tap_obj("load_earlier_btn")
        r01 = o.wait_for(lambda: o.find("msg 01", name_only=False),
                         desc="earlier messages loaded")
        assert 70 <= r01["y1"] < 430, r01
        o.screenshot("scr_02_earlier_loaded")

        r25_before = o.find("msg 25", name_only=False)
        assert r25_before is not None
        o.swipe(160, 370, 160, 140, steps=10)
        r25_after = o.find("msg 25", name_only=False)
        assert r25_after is not None
        assert r25_after["y1"] < r25_before["y1"], (r25_before, r25_after)
        o.screenshot("scr_03_scrolled_to_latest")

        # Contacts list with 10 rows scrolls by swipe
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "CONTACTS"
        for i in range(1, 11):
            o.cmd(f"CMD:ADD_CONTACT:Contact{i:02d}:0:")
        last_before = o.find("contact_row:Contact10", name_only=True)
        assert last_before is not None
        o.screenshot("scr_04_contacts_long")
        o.swipe(160, 380, 160, 150, steps=10)
        last_after = o.find("contact_row:Contact10", name_only=True)
        assert last_after is not None
        assert last_after["y1"] < last_before["y1"], (last_before, last_after)
        o.screenshot("scr_05_contacts_scrolled")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Status bar live connection indicator
# ---------------------------------------------------------------------------

def test_status_bar_connection_indicator():
    work = tempfile.mkdtemp(prefix="osm_ui_status_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work)
        txt = o.text("status_host") or ""
        assert txt == SYM_BLUETOOTH, txt
        assert o.find("status_host_slash", name_only=True)
        assert o.find("status_title", name_only=True) is None
        o.screenshot("status_01_disconnected")

        ca = TcpClient(o.port, "Laptop")
        assert ca.connect()
        o.wait_for(lambda: (o.text("status_host") or "") == host_label("Laptop"),
                   desc="active host indicator")
        assert o.find("status_host_slash", name_only=True) is None
        assert o.state()["hosts"][0]["connected"] is True
        o.screenshot("status_02_connected")

        ca.disconnect()
        ca = None
        o.wait_for(lambda: o.state()["hosts"] and
                   o.state()["hosts"][0]["connected"] is False,
                   desc="host disconnected state")
        # Disconnected shows only the slashed connection glyph; the paired
        # host stays selected internally for routing.
        txt = o.text("status_host") or ""
        assert txt == SYM_BLUETOOTH and "Laptop" not in txt, txt
        assert o.find("status_host_slash", name_only=True)
        o.screenshot("status_03_disconnected_again")
    finally:
        if ca:
            ca.disconnect()
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)

def test_status_bar_battery_badges_and_long_name():
    work = tempfile.mkdtemp(prefix="osm_ui_status_extra_")
    old_batt = os.environ.get("OSM_BATTERY_PERCENT")
    os.environ["OSM_BATTERY_PERCENT"] = "67"
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        assert (o.text("status_battery") or "") == "67%"
        r_icon = o.find("status_battery_icon", name_only=True)
        r_fill = o.find("status_battery_fill", name_only=True)
        r_batt = o.find("status_battery", name_only=True)
        assert r_icon and r_fill and r_batt
        assert r_icon["x1"] < r_fill["x1"] <= r_fill["x2"] < r_icon["x2"]
        assert r_icon["y1"] < r_fill["y1"] <= r_fill["y2"] < r_icon["y2"]
        assert r_icon["x2"] < r_batt["x1"]
        assert r_fill["x1"] - r_icon["x1"] == r_icon["x2"] - r_fill["x2"]
        assert r_icon["y1"] < r_icon["cy"] < r_icon["y2"]
        r_host_btn0 = o.find("status_host_btn", name_only=True)
        r_clk_btn0 = o.find("status_clock_btn", name_only=True)
        assert r_host_btn0 and r_clk_btn0
        assert r_host_btn0["y1"] < r_batt["y2"] and r_batt["y1"] > 0
        assert o.find("status_sd_icon", name_only=True)

        # Device name lives in Device & Hosts only; right-side items stay
        # ordered without overlapping and the compact battery fits tightly.
        o.cmd("CMD:SET_NAME:AVeryLongDeviceNameForTopBar")
        assert o.device_info()["name"] == "AVeryLongDeviceNameForTopBar"
        assert o.find("status_title", name_only=True) is None
        r_icon = o.find("status_battery_icon", name_only=True)
        r_batt = o.find("status_battery", name_only=True)
        r_host = o.find("status_host_btn", name_only=True)
        r_clock = o.find("status_clock_btn", name_only=True)
        assert r_icon and r_batt and r_host and r_clock
        assert r_host["x2"] < r_clock["x1"] <= r_clock["x2"] < r_icon["x1"]
        assert r_icon["x2"] < r_batt["x1"] <= r_batt["x2"]

        # Pending contact before pairing: local queued wording, outbox badge,
        # and a pairing badge while the approval modal is pending.
        o.cmd("CMD:UI_ADD_CONTACT:QueuedPeer")
        assert "queued (not sent)" in (o.text("kex_step") or "")
        o.tap_obj("back_btn")
        assert o.text("contact_status:QueuedPeer") == "Key queued (not sent)"
        assert (o.text("status_outbox_badge") or "") == "\uf093 1"
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=False)
        ca.pair_request("Laptop")
        o.wait_for(lambda: o.find("pair_approve_btn", name_only=True),
                   desc="pairing approval prompt")
        assert o.find("status_pair_badge", name_only=True)
        o.tap_obj("pair_approve_btn")
        assert ca._wait_auth(b"OSM:PAIR_OK2:", 3.0)
        msgs = ca.poll_until(
            lambda ms: any(d.startswith(b"OSM:KEY:") for _, d in ms), timeout=3)
        assert any(d.startswith(b"OSM:KEY:") for _, d in msgs)
        o.wait_for(lambda: o.find("status_outbox_badge") is None,
                   desc="outbox badge clears after ACK")
        assert o.find("status_pair_badge") is None
        o.wait_for(lambda: o.text("contact_status:QueuedPeer") == "Waiting for key reply",
                   desc="key delivered status")
        o.tap_obj("contact_row:QueuedPeer")
        assert "awaiting reply" in (o.text("kex_step") or "")
        o.tap_obj("back_btn")

        # Incoming pending key shows the amber badge; assign it and receive a
        # message to show the unread envelope badge.
        peer_sk, peer_pk = make_peer_keys()
        ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + base64.b64encode(peer_pk))
        o.wait_for(lambda: o.state()["pending"] == 1, desc="pending peer key")
        assert o.find("pending_keys_badge", name_only=True)
        o.tap_obj("assign:QueuedPeer")
        assert o.ui_state()["screen"] == "CONTACTS"
        ct = encrypt_from_peer("unread status test", peer_sk,
                               base64.b64decode(osm_pubkey(o)))
        ca.send_message(CHAR_UUID_RX, f"OSM:MSG:{ct}".encode())
        o.wait_for(lambda: o.state()["unread"].get("QueuedPeer") == 1,
                   desc="unread count")
        assert o.find("status_unread_badge", name_only=True)
        assert (o.text("status_unread_badge") or "") == SYM_ENVELOPE + " 1"
        r_host_btn = o.find("status_host_btn", name_only=True)
        r_clk_btn = o.find("status_clock_btn", name_only=True)
        r_unread = o.find("status_unread_badge", name_only=True)
        assert r_host_btn and r_clk_btn and r_unread
        assert r_unread["x2"] < r_host_btn["x1"]
        o.screenshot("status_04_battery_badges")
    finally:
        if ca:
            ca.disconnect()
        if o:
            o.cleanup()
        if old_batt is None:
            os.environ.pop("OSM_BATTERY_PERCENT", None)
        else:
            os.environ["OSM_BATTERY_PERCENT"] = old_batt
        shutil.rmtree(work, ignore_errors=True)


def test_diagnostics_battery_voltage_and_missing_state():
    old_batt = os.environ.get("OSM_BATTERY_PERCENT")
    old_mv = os.environ.get("OSM_BATTERY_MV")
    os.environ["OSM_BATTERY_PERCENT"] = "67"
    os.environ.pop("OSM_BATTERY_MV", None)
    work = tempfile.mkdtemp(prefix="osm_ui_batt_diag_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        assert o.text("status_battery") == "67%"
        open_settings_app(o)
        o.tap_obj("hosts_tab_device")
        o.tap_obj("diag_btn")
        assert o.ui_state()["screen"] == "DIAG"
        # 67% maps through the shared Li-ion curve to 3930 mV.
        assert o.text("diag_battery") == "Battery: 67%  3.93 V"
        assert "GPIO8 ADC" in o.text("diag_battery_note")
        o.screenshot("diag_02_battery")
        diag = o.diag()
        assert diag["battery_valid"] == 1
        assert diag["battery_pct"] == 67
        assert diag["battery_mv"] == 3930
        o.cleanup()
        o = None
        shutil.rmtree(work, ignore_errors=True)
        os.environ.pop("OSM_BATTERY_PERCENT", None)
        work = tempfile.mkdtemp(prefix="osm_ui_batt_none_")
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        assert o.find("status_battery", name_only=True) is None
        open_settings_app(o)
        o.tap_obj("hosts_tab_device")
        o.tap_obj("diag_btn")
        assert o.text("diag_battery") == "Battery: not detected"
        assert "GPIO8 ADC" in o.text("diag_battery_note")
        diag = o.diag()
        assert diag["battery_valid"] == 0
        assert diag["battery_pct"] == 0 and diag["battery_mv"] == 0
        o.cleanup()
        o = None
        shutil.rmtree(work, ignore_errors=True)

        # Low battery (<=15%) shows a warning and blocks normal factory erase.
        os.environ["OSM_BATTERY_PERCENT"] = "10"
        work = tempfile.mkdtemp(prefix="osm_ui_batt_low_")
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        assert o.text("status_battery") == "10%"
        open_settings_app(o)
        o.tap_obj("hosts_tab_device")
        o.tap_obj("diag_btn")
        assert o.text("diag_battery") == "Battery: 10%  3.50 V"
        note = o.text("diag_battery_note")
        assert "Low battery" in note and "GPIO8 ADC" in note
        o.tap_obj("back_btn")
        o.tap_obj("hosts_tab_settings")
        o.tap_obj_scroll("erase_device_btn")
        o.tap_obj("erase_device_confirm_btn")
        err = o.text("erase_device_error") or ""
        assert "Battery too low" in err, err
        assert o.p.poll() is None
        assert os.path.exists(os.path.join(work, "osm_data.img"))
    finally:
        _cleanup(o)
        if old_batt is None:
            os.environ.pop("OSM_BATTERY_PERCENT", None)
        else:
            os.environ["OSM_BATTERY_PERCENT"] = old_batt
        if old_mv is None:
            os.environ.pop("OSM_BATTERY_MV", None)
        else:
            os.environ["OSM_BATTERY_MV"] = old_mv
        shutil.rmtree(work, ignore_errors=True)


def test_sd_card_menu_format_eject_and_no_card_fallback():
    work = tempfile.mkdtemp(prefix="osm_ui_sd_")
    old_disable = os.environ.pop("OSM_SD_DISABLE", None)
    o = o2 = None
    try:
        o = start_ready("Alice", work_dir=work)
        sd_root = os.path.join(work, "sdcard")
        assert os.path.isdir(sd_root), "emulated card missing on clean start"
        _, peer_pk = make_peer_keys()
        o.cmd("CMD:ADD_CONTACT:Peer:2:" + base64.b64encode(peer_pk).decode())
        o.cmd("CMD:SEND:Peer:sd-history")
        mirror = os.path.join(sd_root, "osm_messages.dat")
        assert os.path.exists(mirror)
        junk = os.path.join(sd_root, "junk.txt")
        with open(junk, "w") as f:
            f.write("junk")

        open_settings_app(o)
        assert o.ui_state()["screen"] == "HOSTS"
        o.tap_obj("hosts_tab_device")
        assert o.find("sd_btn", name_only=True)
        assert "Mounted" in (o.text("sd_btn_status") or "")
        assert "free" in (o.text("sd_btn_status") or "").lower()
        o.tap_obj("sd_btn")
        assert o.ui_state()["screen"] == "SD"
        assert "Mounted" in (o.text("sd_state") or "")
        assert "free" in (o.text("sd_usage") or "").lower()
        assert "1 / 256" in (o.text("sd_history") or "")
        assert o.find("status_sd_icon", name_only=True)
        o.screenshot("sd_01_menu_mounted")

        # Destructive format requires confirmation and cancels safely.
        o.tap_obj("sd_format_btn")
        assert o.ui_state()["modals"] == "1"
        warn = o.text("sd_format_warning") or ""
        assert "erases ALL" in warn and "not affected" in warn, warn
        o.screenshot("sd_02_format_warning")
        o.tap_obj("sd_format_cancel_btn")
        assert o.ui_state()["modals"] == "0"
        assert os.path.exists(junk)

        o.tap_obj("sd_format_btn")
        o.tap_obj("sd_format_confirm_btn")
        o.wait_for(lambda: "formatted" in (o.text("sd_message") or ""),
                   desc="card format complete")
        assert not os.path.exists(junk)
        assert os.path.exists(mirror)
        assert "Mounted" in (o.text("sd_state") or "")
        assert "1 / 256" in (o.text("sd_history") or "")
        assert any(m["text"] == "sd-history" for m in o.state()["messages"])
        o.screenshot("sd_03_after_format")

        # Eject keeps history internal; new history is saved internally, then
        # remounting migrates everything back to the card mirror.
        o.tap_obj("sd_eject_btn")
        o.wait_for(lambda: "ejected" in (o.text("sd_message") or ""),
                   desc="card ejected")
        assert "Not mounted" in (o.text("sd_state") or "")
        assert o.find("sd_eject_btn", name_only=True) is None
        assert o.find("status_sd_icon", name_only=True) is None
        o.cmd("CMD:SEND:Peer:internal-after-eject")
        assert any(m["text"] == "internal-after-eject"
                   for m in o.state()["messages"])

        # Locking/unlocking while the user had ejected the card does not
        # silently remount it (unlocked state is preserved).
        assert "CMD:OK:lock" in o.cmd("CMD:LOCK")
        o.wait_for(lambda: o.ui_state().get("screen") == "LOCK",
                   desc="LOCK with ejected card")
        lk = lock_state_fields(o)
        assert lk["locked"] == 1 and lk["sd"] == 0 and lk["transport"] == 0, lk
        unlock_via_ui(o, open_contacts=False)
        lk = lock_state_fields(o)
        assert lk["locked"] == 0 and lk["transport"] == 1 and lk["sd"] == 0, lk
        o.tap_obj("home_app_settings")
        o.wait_for(lambda: o.ui_state().get("screen") == "HOSTS",
                   desc="HOSTS after unlock with ejected card")
        o.tap_obj("hosts_tab_device")
        o.tap_obj("sd_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "SD",
                   desc="SD menu after unlock with ejected card")
        assert "Not mounted" in (o.text("sd_state") or "")
        o.tap_obj("sd_mount_btn")
        o.wait_for(lambda: "mounted" in (o.text("sd_message") or "").lower(),
                   desc="card remounted")
        assert "Mounted" in (o.text("sd_state") or "")
        assert "2 / 256" in (o.text("sd_history") or "")
        assert o.find("status_sd_icon", name_only=True)
        assert os.path.exists(mirror)
        raw = open(mirror, "rb").read()
        assert raw.startswith(b"OSM2")
        assert b"internal-after-eject" not in raw
        o.screenshot("sd_04_remounted")

        # Reboot with no card: internal encrypted history remains available;
        # SD menu reports not mounted and format fails safely.
        o.stop()
        o = None
        os.environ["OSM_SD_DISABLE"] = "1"
        o2 = OsmProc(name="", work_dir=work, clean=False, auto_pair=False).start()
        assert o2.ui_state()["screen"] == "LOCK"
        unlock_via_ui(o2)
        assert any(m["text"] == "internal-after-eject"
                   for m in o2.state()["messages"])
        open_settings_app(o2)
        o2.tap_obj("hosts_tab_device")
        o2.tap_obj("sd_btn")
        assert o2.ui_state()["screen"] == "SD"
        assert "Not mounted" in (o2.text("sd_state") or "")
        assert o2.find("status_sd_icon", name_only=True) is None
        o2.screenshot("sd_05_no_card")
        o2.tap_obj("sd_format_btn")
        o2.tap_obj("sd_format_confirm_btn")
        o2.wait_for(lambda: "failed" in (o2.text("sd_message") or "").lower(),
                    desc="format fails without card")
        assert "Not mounted" in (o2.text("sd_state") or "")
    finally:
        if old_disable is None:
            os.environ.pop("OSM_SD_DISABLE", None)
        else:
            os.environ["OSM_SD_DISABLE"] = old_disable
        if o:
            o.cleanup()
        if o2:
            o2.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_outbox_screen_details_and_drop():
    work = tempfile.mkdtemp(prefix="osm_ui_outbox_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work)
        _, peer_pk = make_peer_keys()
        pk_b64 = base64.b64encode(peer_pk).decode()
        o.cmd(f"CMD:ADD_CONTACT:Bob:2:{pk_b64}")
        o.cmd("CMD:SEND:Bob:first queued")
        o.cmd("CMD:SEND:Bob:second queued")
        o.cmd("CMD:ADD:KeyPeer")
        assert o.state()["outbox"] == 3
        o.wait_for(lambda: (o.text("status_outbox_badge") or "") == "\uf093 3",
                   desc="outbox badge shows 3 queued")

        # Device tab row shows the live count and opens the queue screen.
        open_settings_app(o)
        assert o.ui_state()["screen"] == "HOSTS"
        o.tap_obj("hosts_tab_device")
        assert o.text("outbox_btn_count") == "3 queued"
        o.screenshot("outbox_01_device_entry")
        o.tap_obj("outbox_btn")
        assert o.ui_state()["screen"] == "OUTBOX"
        assert o.text("outbox_summary") == "3 queued envelopes"
        assert o.text("outbox_title:0") == "Message to Bob"
        assert o.text("outbox_title:1") == "Message to Bob"
        assert o.text("outbox_title:2") == "Key exchange to KeyPeer"
        detail = o.text("outbox_detail:0") or ""
        assert "Queued" in detail and "no target host" in detail and "B" in detail, detail
        o.screenshot("outbox_02_list")

        # Cancel preserves the envelope; confirm drops only the selected one.
        o.tap_obj("outbox_remove:0")
        assert o.ui_state()["modals"] == "1"
        assert "Remove this queued message?" in (o.text("outbox_remove_prompt") or "")
        o.screenshot("outbox_03_drop_confirm")
        o.tap_obj("outbox_remove_cancel_btn")
        assert o.state()["outbox"] == 3
        o.tap_obj("outbox_remove:0")
        o.tap_obj("outbox_remove_confirm_btn")
        o.wait_for(lambda: o.state()["outbox"] == 2, desc="message envelope dropped")
        assert o.text("outbox_summary") == "2 queued envelopes"
        assert o.text("outbox_title:0") == "Message to Bob"
        assert o.text("outbox_title:1") == "Key exchange to KeyPeer"
        o.wait_for(lambda: (o.text("status_outbox_badge") or "") == "\uf093 2",
                   desc="outbox badge drops to 2")

        # Back returns to the originating Device tab with the updated row.
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "HOSTS"
        assert o.text("outbox_btn_count") == "2 queued"
        o.tap_obj("status_outbox_badge")
        assert o.ui_state()["screen"] == "OUTBOX"
        o.tap_obj("outbox_remove:1")
        assert "key exchange" in (o.text("outbox_remove_prompt") or "")
        o.tap_obj("outbox_remove_confirm_btn")
        o.wait_for(lambda: o.state()["outbox"] == 1, desc="key envelope dropped")
        assert o.text("outbox_title:0") == "Message to Bob"
        o.tap_obj("outbox_remove:0")
        o.tap_obj("outbox_remove_confirm_btn")
        o.wait_for(lambda: o.state()["outbox"] == 0, desc="outbox emptied")
        assert o.find("outbox_empty", name_only=True)
        o.wait_for(lambda: o.find("status_outbox_badge", name_only=True) is None,
                   desc="outbox badge hidden when empty")
        o.screenshot("outbox_04_empty")

        # Queue changes while the screen is open refresh it live.
        o.cmd("CMD:SEND:Bob:after clear")
        o.wait_for(lambda: o.state()["outbox"] == 1,
                   desc="new envelope queued while viewing outbox")
        o.wait_for(lambda: o.text("outbox_summary") == "1 queued envelope",
                   desc="live outbox refresh")
        assert o.text("outbox_title:0") == "Message to Bob"

        # Lock clears vault RAM/row text; unlock restores persisted queue.
        assert "CMD:OK:lock" in o.cmd("CMD:LOCK")
        o.wait_for(lambda: o.ui_state()["screen"] == "LOCK", desc="device locked")
        unlock_via_ui(o)
        assert o.ui_state()["screen"] == "CONTACTS"
        # Message persists; KeyPeer is still pending, so unlock re-queues its
        # key-exchange envelope (pending keys cannot be stranded).
        assert o.state()["outbox"] == 2
        o.tap_obj("status_outbox_badge")
        assert o.ui_state()["screen"] == "OUTBOX"
        assert o.text("outbox_title:0") == "Message to Bob"
        assert o.text("outbox_title:1") == "Key exchange to KeyPeer"
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_erase_all_device_data_release_flow():
    work = tempfile.mkdtemp(prefix="osm_ui_erase_")
    o = o2 = None
    keep_host = None
    try:
        o = start_ready("Alice", work_dir=work)
        keep_host = TcpClient(o.port, "KeepHost")
        assert keep_host.connect(pair=True), keep_host.last_error
        _, peer_pk = make_peer_keys()
        pk_b64 = base64.b64encode(peer_pk).decode()
        old_id = o.device_info()["id"]
        o.cmd(f"CMD:ADD_CONTACT:Bob:2:{pk_b64}")
        o.cmd("CMD:ADD:KeyPeer")
        o.cmd("CMD:SEND:Bob:erase me")
        assert o.state()["contacts"] and o.state()["messages"]
        assert o.state()["outbox"] >= 1
        sd_file = os.path.join(work, "sdcard", "osm_messages.dat")
        assert os.path.isfile(sd_file)
        sd_before = open(sd_file, "rb").read()
        root_file = os.path.join(work, "device_root.bin")
        assert os.path.isfile(root_file)
        root_before = open(root_file, "rb").read()

        open_settings_app(o)
        o.tap_obj("hosts_tab_settings")
        assert o.find("erase_device_btn", name_only=True)
        o.screenshot("erase_01_settings")

        # Cancel leaves all device state and storage untouched.
        o.tap_obj_scroll("erase_device_btn")
        assert o.ui_state()["modals"] == "1"
        warn = o.text("erase_device_warning") or ""
        assert "microSD" in warn and "cannot be undone" in warn, warn
        o.screenshot("erase_02_confirm")
        o.tap_obj("erase_device_cancel_btn")
        assert o.ui_state()["modals"] == "0"
        assert len(o.state()["contacts"]) >= 1
        assert o.device_info()["id"] == old_id

        # A failing precheck/unlink shows an error and keeps storage usable
        # (directory permissions cannot block root, so skip that case).
        if os.geteuid() != 0:
            os.chmod(work, 0o555)
            try:
                o.tap_obj_scroll("erase_device_btn")
                o.tap_obj("erase_device_confirm_btn")
                err = o.wait_for(lambda: o.text("erase_device_error"),
                                 desc="erase failure error")
                assert "Could not erase device data" in (err or "")
                assert o.ui_state()["modals"] == "1"
                o.tap_obj("erase_device_cancel_btn")
                assert o.ui_state()["modals"] == "0"
                assert o.device_info()["id"] == old_id
                assert len(o.state()["contacts"]) >= 1
                assert os.path.isfile(os.path.join(work, "osm_data.img"))
                st_after = o.state()
                assert any(h["name"] == "KeepHost" for h in st_after["hosts"])
                assert not any(h["connected"] for h in st_after["hosts"]), st_after
                ca = TcpClient(o.port, "EraseProbe")
                assert ca.connect(pair=False)
                ca.disconnect()
            finally:
                os.chmod(work, 0o755)

        # Confirming erases internal storage, exits cleanly on desktop and
        # restarts into a fresh Setup wizard. microSD is left untouched.
        o.tap_obj_scroll("erase_device_btn")
        o.tap_obj("erase_device_confirm_btn")
        o.wait_for(lambda: o.p.poll() is not None, timeout=6.0,
                   desc="simulator exits after erase")
        assert o.p.returncode == 0, o.p.returncode
        o.stop()
        o = None
        assert open(sd_file, "rb").read() == sd_before
        assert not os.path.exists(os.path.join(work, "osm_data.img"))
        # Desktop emulates the one-way hardware root; it is intentionally kept.
        assert open(root_file, "rb").read() == root_before

        o2 = OsmProc(name="Alice", work_dir=work, clean=False,
                     auto_pair=False).start()
        assert os.path.isfile(os.path.join(work, "osm_data.img"))
        assert o2.ui_state()["screen"] == "SETUP"
        st2 = o2.state()
        assert st2["contacts"] == [] and st2["messages"] == []
        assert st2["outbox"] == 0 and st2["hosts"] == []
        # Desktop derives a random ID per process; firmware keeps its eFuse MAC.
        assert o2.device_info()["id"] != old_id
        o2.screenshot("erase_03_fresh_setup")

        # A fresh identity can be created immediately after the erase.
        o2.tap_obj("generate_keypair_btn")
        o2.tap_obj("setup_continue_btn")
        complete_pin_setup(o2)
        assert o2.ui_state()["screen"] == "HOME"
        assert o2.state()["contacts"] == []
    finally:
        if keep_host:
            try:
                keep_host.disconnect()
            except Exception:
                pass
        if o:
            o.cleanup()
        if o2:
            o2.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_queued_pairing_prompt_closes_after_full_rejection():
    work = tempfile.mkdtemp(prefix="osm_ui_hosts_queue_")
    o = None
    clients = []
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        for i in range(7):
            c = TcpClient(o.port, f"Seed{i}")
            assert c.connect(pair=True), c.last_error
            c.disconnect()
        assert len(o.state()["hosts"]) == 7
        o.cmd("CMD:AUTO_PAIR:0")
        c8 = TcpClient(o.port, "QueuedA")
        c9 = TcpClient(o.port, "QueuedB")
        clients.extend([c8, c9])
        assert c8.connect(pair=False)
        assert c9.connect(pair=False)
        c8.pair_request()
        c9.pair_request()
        o.wait_for(lambda: o.text("pair_host_name") == "QueuedA",
                   desc="first queued pairing prompt")
        o.tap_obj("pair_approve_btn")
        assert c8._wait_auth(b"OSM:PAIR_OK2:", 3.0)
        assert len(o.state()["hosts"]) == 8
        o.wait_for(lambda: o.text("pair_host_name") == "QueuedB",
                   desc="second queued pairing prompt")
        o.tap_obj("pair_approve_btn")
        full = c9.poll_until(
            lambda ms: any(d.startswith(b"OSM:PAIR_FULL") for _, d in ms),
            timeout=3.0)
        assert full, "second queued host did not receive PAIR_FULL"
        o.wait_for(lambda: o.find("pair_approve_btn", name_only=True) is None,
                   timeout=3.0,
                   desc="pairing prompt hidden after full rejection")
        assert len(o.state()["hosts"]) == 8
    finally:
        for c in clients:
            try:
                c.disconnect()
            except Exception:
                pass
        if o:
            try:
                o.cleanup()
            except Exception:
                pass
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# On-screen keyboard: magnified callout bubble + slide-to-correct release
# ---------------------------------------------------------------------------

def test_keyboard_callout_and_slide_correction():
    work = tempfile.mkdtemp(prefix="osm_ui_kbpop_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work)
        o.tap_obj("add_contact_btn")
        o.open_textarea("contact_name_input")

        q = o.keypos("q")
        w = o.keypos("w")
        e = o.keypos("e")
        assert q and w and e

        # Touch down shows a magnified callout above the finger
        o.touch_down(q["cx"], q["cy"])
        pop = o.find("kb_popup", name_only=True)
        assert pop, "key callout bubble not shown on touch down"
        assert pop["y2"] <= q["cy"], (pop, q)
        assert o.text("kb_popup_label") == "q"
        assert o.text("contact_name_input") == ""  # not committed yet
        o.screenshot("kb_01_callout_q")

        # Sliding the finger updates the hovered key and callout
        o.touch_move(w["cx"], w["cy"])
        pop = o.find("kb_popup", name_only=True)
        assert pop and pop["y2"] <= w["cy"]
        assert o.text("kb_popup_label") == "w"
        assert o.text("contact_name_input") == ""  # still not committed
        o.screenshot("kb_02_callout_slid_to_w")

        # Lifting commits the key under the finger (w), not the first touch (q)
        o.touch_up()
        assert o.text("contact_name_input") == "w"
        assert o.find("kb_popup", name_only=True) is None

        # Sliding off the keyboard cancels the press on release
        o.touch_down(e["cx"], e["cy"])
        assert o.text("kb_popup_label") == "e"
        o.touch_move(160, 120)
        assert o.find("kb_popup", name_only=True) is None
        o.touch_up()
        assert o.text("contact_name_input") == "w"

        # Shift/uppercase mode and wide Space key callout
        o.tap_key("Shift")
        o.kb_mode = "upper"
        q_u = o.keypos("Q")
        assert q_u
        o.touch_down(q_u["cx"], q_u["cy"])
        assert o.text("kb_popup_label") == "Q"
        o.touch_up()
        assert o.text("contact_name_input") == "wQ"

        o.tap_key("Shift")
        o.kb_mode = "lower"
        sp = o.keypos(" ")
        assert sp
        o.touch_down(sp["cx"], sp["cy"])
        assert o.text("kb_popup_label") == "Space"
        pop = o.find("kb_popup", name_only=True)
        assert pop and (pop["x2"] - pop["x1"]) > (pop["y2"] - pop["y1"])
        o.screenshot("kb_03_callout_space")
        o.touch_up()
        assert o.text("contact_name_input") == "wQ "

        # One mode-cycle button: letters -> numbers -> symbols -> letters
        o.tap_key("123")
        o.kb_mode = "num"
        assert o.keypos("1") and o.keypos("q") is None
        o.screenshot("kb_04_numbers_page")
        o.tap_key("#+=")
        o.kb_mode = "sym"
        assert o.keypos("[") and o.keypos("1") is None
        o.screenshot("kb_05_symbols_page")
        o.tap_key("ABC")
        o.kb_mode = "lower"
        assert o.keypos("q") and o.keypos("[") is None

        # Re-tapping the active text field preserves the current keyboard page
        # so cursor repositioning does not discard entered case/symbol mode.
        o.tap_key("123")
        o.kb_mode = "num"
        assert o.keypos("1") and o.keypos("q") is None
        o.tap_obj("contact_name_input")
        assert o.keypos("1") and o.keypos("q") is None
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)

# ---------------------------------------------------------------------------
# Clock: status bar, manual Date & Time screen, message timestamps, CA sync
# ---------------------------------------------------------------------------

def test_clock_status_bar_and_manual_set():
    work = tempfile.mkdtemp(prefix="osm_ui_clock_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work)
        clk0 = o.clock()
        local0 = clk0["local"]
        hh0, mm0 = int(local0[11:13]), int(local0[14:16])
        exp0 = clock_12h(hh0, mm0)
        exp0_field = f"{hh0 % 12 or 12}:{mm0:02d}"
        exp0_ampm = "AM" if hh0 < 12 else "PM"
        assert o.text("status_clock") == exp0, (clk0, exp0)
        o.screenshot("time_00_status_clock")

        # Tapping the status-bar clock opens Date & Time
        o.tap_obj("status_clock_btn")
        assert o.ui_state()["screen"] == "TIME"
        assert o.text("time_input") == exp0_field
        assert o.text("time_ampm_btn") == exp0_ampm
        assert o.text("date_input") == clk0["local"][:10]
        assert exp0 in o.text("time_display")
        o.screenshot("time_01_screen")

        # Date and time fields open the numeric keyboard page directly
        o.open_textarea("date_input")
        assert o.kb_mode == "num" and o.keypos("1") and o.keypos("q") is None
        o.backspace(10)
        o.type_text("2031-07-04")
        assert o.text("date_input") == "2031-07-04"
        # Numeric date field rejects letters and extra characters at max length.
        o.type_text("x9")
        assert o.text("date_input") == "2031-07-04"

        o.open_textarea("time_input")
        assert o.kb_mode == "num"
        o.backspace(5)
        o.type_text("9:45")
        assert o.text("time_input") == "9:45"
        assert o.text("date_input") == "2031-07-04"
        if o.text("time_ampm_btn") != "AM":
            o.tap_obj("time_ampm_btn")
        assert o.text("time_ampm_btn") == "AM"
        o.screenshot("time_02_editing_keyboard")

        o.tap_obj("time_save_btn")
        assert o.ui_state()["keyboard"] == "0"
        assert o.text("time_message") == "Clock updated"
        clk1 = o.clock()
        assert clk1["local"].startswith("2031-07-04T09:45"), clk1
        assert clk1["tz"] == clk0["tz"]
        assert o.text("status_clock") == "9:45 AM"
        assert o.text("time_input") == "9:45"
        assert o.text("time_ampm_btn") == "AM"
        o.screenshot("time_03_saved")

        # New messages use the device RTC for timestamps
        _, peer_pk = make_peer_keys()
        o.cmd(f"CMD:ADD_CONTACT:Peer:2:{base64.b64encode(peer_pk).decode()}")
        o.cmd("CMD:SEND:Peer:time-check")
        msg = [m for m in o.state()["messages"] if m["text"] == "time-check"][0]
        assert abs(msg["ts"] - clk1["epoch"]) <= 2, (msg, clk1)

        # Clock persists in every screen's status bar (12-hour AM/PM)
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "CONTACTS"
        assert o.text("status_clock") == "9:45 AM"
        o.screenshot("time_04_contacts_clock")

        # Conversation bubble and Inbox row show 12-hour device-clock times
        o.tap_obj("contact_row:Peer")
        assert o.ui_state()["screen"] == "CONVERSATION"
        assert o.text(f"bubble_time:{msg['id']}") == "9:45 AM"
        assert o.text("status_clock") == "9:45 AM"
        o.screenshot("time_04b_conversation_time")
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "CONTACTS"
        o.tap_obj("tab_inbox")
        assert o.ui_state()["screen"] == "INBOX"
        assert o.text("inbox_meta:Peer") == "9:45 AM"
        o.screenshot("time_04c_inbox_time")
        o.tap_obj("tab_contacts")
        assert o.ui_state()["screen"] == "CONTACTS"

        # PM toggle selects the afternoon hour and stays consistent everywhere
        o.tap_obj("status_clock_btn")
        o.open_textarea("time_input")
        o.backspace(5)
        o.type_text("9:45")
        if o.text("time_ampm_btn") != "PM":
            o.tap_obj("time_ampm_btn")
        assert o.text("time_ampm_btn") == "PM"
        o.tap_obj("time_save_btn")
        assert o.text("time_message") == "Clock updated"
        assert o.clock()["local"].startswith("2031-07-04T21:45")
        assert o.text("status_clock") == "9:45 PM"
        o.screenshot("time_05_pm")

        # Invalid inputs are rejected without changing the clock: 24-hour
        # values and out-of-range clock values do not silently roll over.
        for bad in ("25:99", "13:00", "0:30"):
            o.tap_obj("status_clock_btn")
            o.open_textarea("time_input")
            o.backspace(5)
            o.type_text(bad)
            o.tap_obj("time_save_btn")
            assert o.text("time_message") == "Invalid date or time", bad
            assert o.clock()["local"].startswith("2031-07-04T21:45")
        o.screenshot("time_05_invalid")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_clock_sync_from_companion():
    work = tempfile.mkdtemp(prefix="osm_ui_clock_ca_")
    o = ca = o2 = None
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "CA")
        assert ca.connect()
        o.wait_for(lambda: (o.text("status_host") or "") == host_label("CA"),
                   desc="host connected")

        # UTC 2032-05-06 10:15:00 with a -300 minute local offset -> 05:15
        epoch = calendar.timegm((2032, 5, 6, 10, 15, 0))
        ca.send_message(CHAR_UUID_RX, f"OSM:TIME:{epoch}:-300".encode())
        o.wait_for(lambda: (o.clock() or {}).get("local", "").startswith(
                       "2032-05-06T05:15"), desc="companion time sync")
        clk = o.clock()
        assert clk["tz"] == -300
        assert o.text("status_clock") == "5:15 AM"
        assert o.state()["messages"] == []
        assert o.state()["pending"] == 0

        # Syncing while the Date & Time screen is open updates its fields
        o.tap_obj("status_clock_btn")
        assert o.ui_state()["screen"] == "TIME"
        assert o.ui_state()["keyboard"] == "0"

        # An unsaved edit (even just the AM/PM toggle with keyboard hidden)
        # is not overwritten by host sync; reopening picks up the new time.
        o.tap_obj("time_ampm_btn")
        assert o.text("time_ampm_btn") == "PM"
        epoch_edit = calendar.timegm((2032, 5, 6, 10, 20, 0))
        ca.send_message(CHAR_UUID_RX, f"OSM:TIME:{epoch_edit}:-300".encode())
        o.wait_for(lambda: o.text("status_clock") == "5:20 AM",
                   desc="host sync status while editing")
        assert o.text("time_input") == "5:15", o.text("time_input")
        assert o.text("time_ampm_btn") == "PM"
        assert o.text("date_input") == "2032-05-06"
        o.tap_obj("back_btn")
        o.wait_for(lambda: o.ui_state()["screen"] != "TIME",
                   desc="leave TIME after edit")
        o.tap_obj("status_clock_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "TIME",
                   desc="reopen TIME after host sync")
        assert o.text("time_input") == "5:20", o.text("time_input")
        assert o.text("time_ampm_btn") == "AM"
        assert o.text("date_input") == "2032-05-06"

        epoch2 = calendar.timegm((2032, 5, 6, 10, 45, 0))
        ca.send_message(CHAR_UUID_RX, f"OSM:TIME:{epoch2}:-300".encode())
        o.wait_for(lambda: o.text("time_input") == "5:45",
                   desc="time screen field update")
        assert o.text("time_ampm_btn") == "AM"
        assert o.text("date_input") == "2032-05-06"
        o.screenshot("time_06_companion_synced")

        # Malformed / out-of-range envelopes are ignored
        ca.send_message(CHAR_UUID_RX, b"OSM:TIME:bogus")
        ca.send_message(CHAR_UUID_RX, b"OSM:TIME:0:0")
        ca.send_message(CHAR_UUID_RX, b"OSM:TIME:2000000000:9999")
        time.sleep(0.25)
        clk_after = o.clock()
        assert clk_after["local"].startswith("2032-05-06T05:45"), clk_after
        assert clk_after["tz"] == -300

        # Device & Hosts -> Settings shows the stored UTC offset and opens a
        # modal to edit it (sign toggle + HH:MM numeric field).
        o.tap_obj("back_btn")
        o.wait_for(lambda: o.ui_state()["screen"] != "TIME",
                   desc="leave TIME before settings")
        o.swipe(160, 470, 160, 300, steps=10)
        o.wait_for(lambda: o.ui_state().get("screen") == "HOME",
                   desc="HOME before settings")
        _open_settings_tab(o)
        r = o.find("utc_offset_btn", name_only=True)
        assert r and r["y1"] >= 132 and r["y2"] <= 480, r
        o.tap_obj_scroll("utc_offset_btn")
        assert "UTC offset: UTC-05:00" in (o.text("utc_offset_btn") or "")
        assert o.ui_state()["modals"] == "1"
        assert o.text("utc_offset_sign_btn") == "UTC-"
        assert o.text("utc_offset_input") == "05:00"
        assert o.text("utc_offset_preview") == "UTC-05:00"
        assert o.text("utc_offset_error") == ""

        # Out-of-range/malformed offsets are rejected without changing the
        # clock; the modal stays open with the keyboard attached to the field.
        epoch_before = o.clock()["epoch"]
        o.open_textarea("utc_offset_input")
        for bad in ("14:01", "15:00", "00:60", "5:5", "125:00"):
            cur = o.text("utc_offset_input") or ""
            if cur:
                o.backspace(len(cur))
            o.type_text(bad)
            assert o.text("utc_offset_preview") == "Enter HH:MM", bad
            o.tap_obj("utc_offset_save_btn")
            assert o.text("utc_offset_error") == "Invalid UTC offset", bad
            assert o.ui_state()["modals"] == "1"
            assert o.clock()["tz"] == -300

        # Fix the field, flip the sign and save UTC+05:45. Changing the offset
        # shifts every displayed clock but leaves the UTC epoch intact.
        assert o.ui_state()["keyboard"] == "1"
        cur = o.text("utc_offset_input") or ""
        if cur:
            o.backspace(len(cur))
        o.type_text("05:45")
        assert o.text("utc_offset_error") == ""
        assert o.text("utc_offset_preview") == "UTC-05:45"
        o.tap_obj("utc_offset_sign_btn")
        assert o.text("utc_offset_sign_btn") == "UTC+"
        assert o.text("utc_offset_preview") == "UTC+05:45"
        o.tap_obj("utc_offset_save_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "0",
                   desc="UTC offset modal closed after save")
        assert o.ui_state()["keyboard"] == "0"
        assert "UTC offset: UTC+05:45" in (o.text("utc_offset_btn") or "")
        clk_manual = o.clock()
        assert clk_manual["tz"] == 345, clk_manual
        assert epoch_before <= clk_manual["epoch"] < epoch_before + 120, (
            clk_manual, epoch_before)
        assert clk_manual["local"] == time.strftime(
            "%Y-%m-%dT%H:%M:%S", time.gmtime(clk_manual["epoch"] + 345 * 60)), clk_manual
        exp = clock_12h(int(clk_manual["local"][11:13]),
                        int(clk_manual["local"][14:16]))
        assert o.text("status_clock") == exp, (clk_manual, o.text("status_clock"))

        # Cancel discards modal edits.
        o.tap_obj_scroll("utc_offset_btn")
        assert o.text("utc_offset_sign_btn") == "UTC+"
        assert o.text("utc_offset_input") == "05:45"
        o.open_textarea("utc_offset_input")
        o.backspace(5)
        o.type_text("00:00")
        o.tap_obj("utc_offset_cancel_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "0",
                   desc="UTC offset modal cancel")
        assert o.clock()["tz"] == 345
        assert "UTC offset: UTC+05:45" in (o.text("utc_offset_btn") or "")

        # Boundary offsets UTC+14:00 and UTC-14:00 are accepted; 14:01 above
        # was rejected.
        for want_tz, sign in ((840, "UTC+"), (-840, "UTC-")):
            o.tap_obj_scroll("utc_offset_btn")
            o.open_textarea("utc_offset_input")
            cur = o.text("utc_offset_input") or ""
            if cur:
                o.backspace(len(cur))
            o.type_text("14:00")
            if o.text("utc_offset_sign_btn") != sign:
                o.tap_obj("utc_offset_sign_btn")
            assert o.text("utc_offset_preview") == f"{sign}14:00"
            o.tap_obj("utc_offset_save_btn")
            o.wait_for(lambda: o.ui_state()["modals"] == "0",
                       desc=f"boundary offset {sign}14:00 saved")
            assert o.clock()["tz"] == want_tz, (want_tz, o.clock())

        # Host sync updates an unedited UTC offset modal while it is open,
        # but preserves unsaved modal edits; cancelling keeps the synced value.
        o.tap_obj_scroll("utc_offset_btn")
        assert o.text("utc_offset_sign_btn") == "UTC-"
        assert o.text("utc_offset_input") == "14:00"
        epoch_sync1 = calendar.timegm((2032, 5, 6, 10, 46, 0))
        ca.send_message(CHAR_UUID_RX,
                        f"OSM:TIME:{epoch_sync1}:-300".encode())
        o.wait_for(lambda: (o.clock() or {}).get("tz") == -300,
                   desc="host sync inside UTC modal")
        o.wait_for(lambda: o.text("utc_offset_input") == "05:00",
                   desc="unedited UTC modal refreshed by host sync")
        assert o.text("utc_offset_sign_btn") == "UTC-"
        assert o.text("utc_offset_preview") == "UTC-05:00"
        assert "UTC offset: UTC-05:00" in (o.text("utc_offset_btn") or "")
        assert o.ui_state()["modals"] == "1"
        o.open_textarea("utc_offset_input")
        o.backspace(5)
        o.type_text("07:00")
        o.tap_obj("utc_offset_sign_btn")
        assert o.text("utc_offset_preview") == "UTC+07:00"
        epoch_sync2 = calendar.timegm((2032, 5, 6, 10, 48, 0))
        ca.send_message(CHAR_UUID_RX,
                        f"OSM:TIME:{epoch_sync2}:-240".encode())
        o.wait_for(lambda: (o.clock() or {}).get("tz") == -240,
                   desc="host sync during UTC modal edit")
        o.wait_for(lambda: "UTC offset: UTC-04:00" in (
                       o.text("utc_offset_btn") or ""),
                   desc="Settings row refreshed during UTC modal edit")
        assert o.text("utc_offset_input") == "07:00"
        assert o.text("utc_offset_sign_btn") == "UTC+"
        assert o.text("utc_offset_preview") == "UTC+07:00"
        o.tap_obj("utc_offset_cancel_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "0",
                   desc="UTC modal cancel after host sync")
        assert o.clock()["tz"] == -240
        assert "UTC offset: UTC-04:00" in (o.text("utc_offset_btn") or "")

        # Authenticated OSM:TIME sync updates the offset and refreshes the
        # Settings row while open; then set a manual offset to verify
        # persistence across process restart.
        epoch3 = calendar.timegm((2032, 5, 6, 10, 50, 0))
        ca.send_message(CHAR_UUID_RX, f"OSM:TIME:{epoch3}:-240".encode())
        o.wait_for(lambda: (o.clock() or {}).get("tz") == -240,
                   desc="host sync updates timezone")
        o.wait_for(lambda: "UTC offset: UTC-04:00" in (o.text("utc_offset_btn") or ""),
                   desc="UTC offset row refreshed by host sync")
        o.tap_obj_scroll("utc_offset_btn")
        assert o.text("utc_offset_sign_btn") == "UTC-"
        assert o.text("utc_offset_input") == "04:00"
        o.open_textarea("utc_offset_input")
        o.backspace(5)
        o.type_text("06:30")
        if os.geteuid() != 0:
            # A failed persistence write must leave the prior offset active,
            # keep the modal open and show an error; retry succeeds.
            os.chmod(work, 0o555)
            try:
                o.tap_obj("utc_offset_save_btn")
                assert o.text("utc_offset_error") == "Could not save UTC offset"
                assert o.ui_state()["modals"] == "1"
                assert o.clock()["tz"] == -240
                assert "UTC offset: UTC-04:00" in (o.text("utc_offset_btn") or "")
            finally:
                os.chmod(work, 0o755)
            assert o.ui_state()["keyboard"] == "1"
        o.tap_obj("utc_offset_save_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "0",
                   desc="manual UTC offset saved")
        assert o.clock()["tz"] == -390, o.clock()
        assert "UTC offset: UTC-06:30" in (o.text("utc_offset_btn") or "")

        # Persisted clock + manually adjusted timezone survive a restart.
        ca.disconnect()
        ca = None
        o.stop()
        o = None
        o2 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        o2.wait_for(lambda: o2.ui_state().get("screen") == "LOCK",
                    desc="LOCK after clock-sync restart")
        clk2 = o2.clock()
        assert clk2["tz"] == -390, clk2
        assert clk2["local"].startswith("2032-05-06T04:2"), clk2
        unlock_via_ui(o2, open_contacts=False)
        expected = clock_12h(int(clk2["local"][11:13]),
                             int(clk2["local"][14:16]))
        assert o2.text("status_clock") == expected
        assert o2.text("home_clock_tile") == expected
        _open_settings_tab(o2)
        assert "UTC offset: UTC-06:30" in (o2.text("utc_offset_btn") or "")
    finally:
        if ca:
            ca.disconnect()
        if o:
            o.cleanup()
        if o2:
            o2.cleanup()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Device identity, naming, host pairing, routing, unpair and diagnostics
# ---------------------------------------------------------------------------

def test_device_identity_settings_diagnostics():
    work = tempfile.mkdtemp(prefix="osm_ui_hosts_id_")
    o = None
    o2 = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        info = o.device_info()
        assert re.fullmatch(r"OSM-[0-9A-F]{12}", info["id"]), info
        assert info["name"] == "Alice" and info["host_count"] == 0
        assert o.text("status_host") == SYM_BLUETOOTH
        assert o.find("status_host_slash", name_only=True)
        assert o.find("back_btn", name_only=True)
        assert o.find("nearby_btn", name_only=True)
        assert o.find("settings_btn", name_only=True) is None

        open_settings_app(o)
        assert o.ui_state()["screen"] == "HOSTS"
        o.tap_obj("hosts_tab_device")
        assert info["id"] in o.text("device_id_value")
        assert APP_VERSION in o.text("device_version_value")
        assert o.text("device_version_value").split("(build ", 1)[1].rstrip(")") in o.cmd("CMD:DIAG")[0]
        assert o.find("hosts_empty") is None
        assert o.find("brightness_slider") is None
        o.screenshot("hosts_01_device")

        # Hosts tab shows the paired-host list (empty on a fresh device).
        o.tap_obj("hosts_tab_hosts")
        assert o.find("hosts_empty")
        assert o.find("device_name_btn") is None
        o.screenshot("hosts_01b_hosts_empty")
        o.tap_obj("hosts_tab_device")

        # Rename device with the on-screen keyboard
        o.tap_obj("device_name_btn")
        assert o.ui_state()["modals"] == "1"
        o.open_textarea("device_name_input")
        o.backspace(len("Alice"))
        o.tap_obj("device_name_save_btn")
        assert o.ui_state()["modals"] == "1", "empty device name must stay open"
        assert "1-31" in (o.text("device_name_error") or "")
        o.type_text("Living Room")
        assert o.text("device_name_error") == ""
        assert o.text("device_name_input") == "Living Room"
        o.tap_obj("device_name_save_btn")
        assert o.ui_state()["modals"] == "0"
        assert o.ui_state()["keyboard"] == "0"
        assert o.device_info()["name"] == "Living Room"
        assert o.text("device_name_value") == "Living Room"
        assert o.find("status_title", name_only=True) is None
        o.screenshot("hosts_02_renamed")

        # Diagnostics screen + CLI snapshot agree
        o.tap_obj("diag_btn")
        assert o.ui_state()["screen"] == "DIAG"
        diag = o.diag()
        assert diag["fw"] == APP_VERSION and diag["build"], diag
        assert diag["reset"] == "Simulator"
        assert APP_VERSION in o.text("diag_fw")
        assert o.text("diag_reset") == "Reset: Simulator"
        assert "Heap" in o.text("diag_heap")
        assert "Flash storage" in o.text("diag_flash")
        assert "Battery" in o.text("diag_battery")
        assert "GPIO8 ADC" in o.text("diag_battery_note")
        assert "Tasks" in o.text("diag_tasks_title")
        o.screenshot("hosts_03_diagnostics")
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "HOSTS"
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "HOME"

        # Device ID and user-set name survive restart
        o.stop()
        o = None
        o2 = OsmProc(name="", work_dir=work, clean=False, auto_pair=False).start()
        assert o2.ui_state()["screen"] == "LOCK"
        unlock_via_ui(o2)
        assert o2.ui_state()["screen"] == "CONTACTS"
        assert o2.device_info()["id"] == info["id"]
        assert o2.device_info()["name"] == "Living Room"
        assert o2.find("status_title", name_only=True) is None
        open_settings_app(o2)
        o2.tap_obj("hosts_tab_device")
        assert o2.text("device_name_value") == "Living Room"
    finally:
        if o:
            o.cleanup()
        if o2:
            o2.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_pairing_multi_host_routing_and_unpair():
    work = tempfile.mkdtemp(prefix="osm_ui_hosts_pair_")
    o = ca1 = ca2 = ca3 = rogue = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)

        # Host 1 pairs only after touch approval on the device
        ca1 = TcpClient(o.port, "Laptop")
        assert ca1.connect(pair=False)
        ca1.pair_request("Laptop")
        o.wait_for(lambda: o.find("pair_approve_btn", name_only=True),
                   desc="pairing prompt")
        assert o.text("pair_host_name") == "Laptop"
        assert "ID:" in o.text("pair_host_id")
        o.screenshot("hosts_04_pair_prompt")
        o.tap_obj("pair_approve_btn")
        assert ca1._wait_auth(b"OSM:PAIR_OK2:", 3.0)
        assert len(ca1.token) == 32
        assert ca1.device_id == o.device_info()["id"]
        assert ca1.fw_version == APP_VERSION and ca1.build_id
        assert o.text("status_host") == host_label("Laptop")
        st = o.state()
        assert len(st["hosts"]) == 1 and st["hosts"][0]["connected"]
        assert st["hosts"][0]["active"] and st["active_host"] == ca1.host_id

        open_settings_app(o)
        assert o.ui_state()["screen"] == "HOSTS"
        o.tap_obj("hosts_tab_hosts")
        assert o.text(f"host_name:{ca1.host_id}") == "Laptop"
        assert "Active" in o.text(f"host_status:{ca1.host_id}")
        assert "Connected" in o.text(f"host_status:{ca1.host_id}")

        # Host 2 pairs; active stays Laptop until selected
        ca2 = TcpClient(o.port, "Phone")
        assert ca2.connect(pair=False)
        ca2.pair_request("Phone")
        o.wait_for(lambda: o.text("pair_host_name") == "Phone", desc="second pair prompt")
        o.tap_obj("pair_approve_btn")
        assert ca2._wait_auth(b"OSM:PAIR_OK2:", 3.0)
        st = o.state()
        assert len(st["hosts"]) == 2
        assert st["active_host"] == ca1.host_id
        assert o.text("status_host") == host_label("Laptop")
        o.screenshot("hosts_05_two_hosts")

        # Select Phone as active
        o.tap_obj_scroll(f"host_select:{ca2.host_id}")
        assert o.state()["active_host"] == ca2.host_id
        assert o.text("status_host") == host_label("Phone")
        assert "Active" in o.text(f"host_status:{ca2.host_id}")
        assert "Active" not in o.text(f"host_status:{ca1.host_id}")

        # Messages go only to the active host, tagged with recipient name
        _, peer_pk = make_peer_keys()
        o.cmd(f"CMD:ADD_CONTACT:Bob:2:{base64.b64encode(peer_pk).decode()}")
        o.cmd("CMD:SEND:Bob:via phone")
        got2 = ca2.poll_until(
            lambda ms: any(d.startswith(b"OSM:MSG:") for _, d in ms), timeout=3)
        msg2 = [d.decode() for _, d in got2 if d.startswith(b"OSM:MSG:")][0]
        recipient_b64, cipher = msg2[len("OSM:MSG:"):].split(":", 1)
        assert b64url_decode(recipient_b64) == "Bob"
        assert cipher and b"via phone" not in msg2.encode()
        assert not [d for _, d in ca1.poll(0.4) if d.startswith(b"OSM:MSG:")]
        o.wait_for(lambda: o.state()["outbox"] == 0, desc="phone ACK clears outbox")

        # Switch active back to Laptop via the host row
        o.tap_obj_scroll(f"host_select:{ca1.host_id}")
        assert o.state()["active_host"] == ca1.host_id
        assert o.text("status_host") == host_label("Laptop")
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "HOME"
        o.cmd("CMD:SEND:Bob:via laptop")
        got1 = ca1.poll_until(
            lambda ms: any(d.startswith(b"OSM:MSG:") for _, d in ms), timeout=3)
        msg1 = [d.decode() for _, d in got1 if d.startswith(b"OSM:MSG:")][0]
        assert b64url_decode(msg1[len("OSM:MSG:"):].split(":", 1)[0]) == "Bob"
        assert not [d for _, d in ca2.poll(0.4) if d.startswith(b"OSM:MSG:")]
        o.wait_for(lambda: o.state()["outbox"] == 0, desc="laptop ACK clears outbox")

        # Denying a third host leaves the paired list unchanged
        open_settings_app(o)
        o.tap_obj("hosts_tab_hosts")
        ca3 = TcpClient(o.port, "Tablet")
        assert ca3.connect(pair=False)
        ca3.pair_request("Tablet")
        o.wait_for(lambda: o.text("pair_host_name") == "Tablet", desc="third pair prompt")
        o.tap_obj("pair_deny_btn")
        denied = ca3.poll_until(
            lambda ms: any(d.startswith(b"OSM:PAIR_DENIED:") for _, d in ms), timeout=2)
        assert denied
        assert len(o.state()["hosts"]) == 2

        # Device unpairs Phone with compact trash confirmation; Phone is told
        o.tap_obj_scroll(f"host_remove:{ca2.host_id}")
        assert o.ui_state()["modals"] == "1"
        assert "Unpair Phone?" in o.text("host_remove_prompt")
        o.screenshot("hosts_06_unpair_confirm")
        o.tap_obj("host_remove_cancel_btn")
        assert len(o.state()["hosts"]) == 2
        o.tap_obj_scroll(f"host_remove:{ca2.host_id}")
        o.tap_obj("host_remove_confirm_btn")
        o.wait_for(lambda: len(o.state()["hosts"]) == 1, desc="Phone removed")
        unp = ca2.poll_until(
            lambda ms: any(d.startswith(b"OSM:UNPAIRED:") for _, d in ms), timeout=2)
        assert any(b":removed" in d for _, d in unp)
        assert o.state()["active_host"] == ca1.host_id
        o.screenshot("hosts_07_one_host_left")

        # Host-initiated unpair removes the last host on device
        ca1.send_message(CHAR_UUID_RX, f"OSM:UNPAIR:{ca1.host_id}".encode())
        ack = ca1.poll_until(
            lambda ms: any(d.startswith(b"OSM:UNPAIRED:") and b":ok" in d for _, d in ms),
            timeout=2)
        assert ack
        o.wait_for(lambda: o.device_info()["host_count"] == 0, desc="host unpair")
        assert o.state()["active_host"] == ""
        assert o.text("status_host") == SYM_BLUETOOTH
        assert o.find("status_host_slash", name_only=True)
        o.wait_for(lambda: o.find("hosts_empty", name_only=True), desc="empty hosts list")
        o.screenshot("hosts_08_no_hosts")
    finally:
        for ca in (ca1, ca2, ca3, rogue):
            if ca:
                ca.disconnect()
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_host_reconnect_rename_and_device_broadcast():
    work = tempfile.mkdtemp(prefix="osm_ui_hosts_sync_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        ca = TcpClient(o.port, "Browser")
        assert ca.connect(pair=False)
        assert pair_host_via_ui(o, ca, name="Browser")
        assert o.state()["active_host"] == ca.host_id

        # Reconnect uses HELLO token and updates stored host name
        ca.disconnect()
        ca.name = "Work Browser"
        assert ca.connect()  # token set -> HELLO
        o.wait_for(lambda: o.state()["hosts"] and
                   o.state()["hosts"][0]["name"] == "Work Browser",
                   desc="host rename on reconnect")
        assert o.state()["hosts"][0]["connected"] is True
        assert len(o.state()["hosts"]) == 1

        # Device rename broadcasts OSM:DEV_NAME to connected hosts
        assert o.cmd("CMD:SET_NAME:Desk Unit")[-1].startswith("CMD:OK:")
        msgs = ca.poll_until(
            lambda ms: any(d.startswith(b"OSM:DEV_NAME:") for _, d in ms), timeout=2)
        devmsg = [d for _, d in msgs if d.startswith(b"OSM:DEV_NAME:")][0]
        assert b64url_decode(devmsg.decode()[len("OSM:DEV_NAME:"):]) == "Desk Unit"
        assert o.find("status_title", name_only=True) is None
        assert o.device_info()["name"] == "Desk Unit"

        # Device unpair while connected; stale token reconnect is rejected
        o.cmd(f"CMD:UNPAIR_HOST:{ca.host_id}")
        unp = ca.poll_until(
            lambda ms: any(d.startswith(b"OSM:UNPAIRED:") for _, d in ms), timeout=2)
        assert unp
        ca.disconnect()
        assert ca.connect() is False
        assert "UNPAIRED" in (ca.last_error or "")
    finally:
        if ca:
            ca.disconnect()
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Lock screen, locked receive, PIN retry, and Device & Hosts lock controls
# ---------------------------------------------------------------------------

def test_lock_ui_auto_lock_locked_receive_and_pin_retry():
    work = tempfile.mkdtemp(prefix="osm_ui_lock_")
    o = ca = ca2 = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        pub = base64.b64decode(osm_pubkey(o))

        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=False)
        assert pair_host_via_ui(o, ca, name="Laptop")
        host_id, token, device_id = ca.host_id, ca.token, ca.device_id

        peer_sk, peer_pk = make_peer_keys()
        o.cmd("CMD:ADD:Bob")
        ca.poll_until(lambda ms: any(d.startswith(b"OSM:KEY:") for _, d in ms),
                      timeout=2)
        ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + base64.b64encode(peer_pk))
        o.wait_for(lambda: o.state().get("pending") == 1, desc="pending peer key")
        assert o.ui_state().get("screen") == "ASSIGN_KEY"
        o.tap_obj("assign:Bob")
        assert o.ui_state().get("screen") == "CONTACTS"

        ct = encrypt_from_peer("LockedSecret42", peer_sk, pub)
        ca.send_message(CHAR_UUID_RX, f"OSM:MSG:{ct}".encode())
        o.wait_for(lambda: any(m["text"] == "LockedSecret42"
                               for m in o.state()["messages"]),
                   desc="secret message received")
        o.screenshot("lock_00_before_lock")

        # Device & Hosts: Settings tab auto-lock cycle and Lock now
        open_settings_app(o)
        assert o.ui_state()["screen"] == "HOSTS"
        assert o.find("lock_now_btn")
        assert "5 min" in (o.text("auto_lock_btn") or "")
        o.tap_obj("auto_lock_btn")
        assert "15 min" in (o.text("auto_lock_btn") or "")
        o.tap_obj("auto_lock_btn")
        assert "Off" in (o.text("auto_lock_btn") or "")
        o.tap_obj("auto_lock_btn")
        assert "1 min" in (o.text("auto_lock_btn") or "")
        o.tap_obj("auto_lock_btn")
        assert "5 min" in (o.text("auto_lock_btn") or "")
        o.screenshot("lock_02_settings_lock_controls")
        o.tap_obj("lock_now_btn")

        assert o.ui_state()["screen"] == "LOCK"
        st = o.state()
        assert st["locked"] == 1 and st["inbox"] == 0
        assert st["contacts"] == [] and st["messages"] == []
        assert o.text("lock_title") == "Device Locked"
        assert o.text("lock_inbox_count") == "Locked - connections off"
        lk = lock_state_fields(o)
        assert lk["transport"] == 0 and lk["sd"] == 0, lk
        assert lk["inbox"] == 0, lk
        o.screenshot("lock_03_lock_screen")

        # Locked device is unreachable: no TCP listener, no pairing prompt,
        # and the existing host connection is dropped.
        ca2 = TcpClient(o.port, "Intruder")
        assert not ca2.connect(pair=False, timeout=0.4)
        assert ca2.sock is None
        assert o.find("pair_approve_btn", name_only=True) is None
        ca.disconnect()
        ca = None
        assert o.state()["inbox"] == 0

        # Wrong PIN keeps the vault locked; correct PIN unlocks, remounts the
        # card and restarts the transport.
        # Every reopened PIN keypad gets a fresh digit scramble.
        o.open_textarea("lock_pin_input")
        layout_wrong = assert_pin_keypad(o)
        assert o.text("lock_pin_input") == ""
        o.type_text("000000")
        o.tap_obj("unlock_btn")
        o.wait_for(lambda: o.text("lock_error") == "Incorrect PIN",
                   desc="wrong PIN error")
        assert o.ui_state()["screen"] == "LOCK"
        o.screenshot("lock_05_wrong_pin")

        o.open_textarea("lock_pin_input")
        layout_unlock = assert_pin_keypad(o)
        assert layout_unlock != layout_wrong
        o.type_text("123456")
        o.tap_obj("unlock_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "HOME",
                   desc="home after unlock")
        assert o.find("busy_overlay", name_only=True) is None
        assert o.ui_state()["keyboard"] == "0"
        lk = lock_state_fields(o)
        assert lk["locked"] == 0 and lk["transport"] == 1 and lk["sd"] == 1, lk
        assert lk["inbox"] == 0, lk
        st = o.state()
        assert {m["text"] for m in st["messages"]} >= {"LockedSecret42"}
        # Reconnect with the stored host token; new ciphertext is accepted again.
        ca = TcpClient(o.port, "Laptop", host_id=host_id)
        ca.token = token
        ca.device_id = device_id
        assert ca.connect(pair=True, timeout=5), ca.last_error
        ct2 = encrypt_from_peer("UnlockedMessage43", peer_sk, pub)
        ca.send_message(CHAR_UUID_RX, f"OSM:MSG:{ct2}".encode())
        o.wait_for(lambda: len(o.state()["messages"]) == 2,
                   desc="message after unlock")
        st = o.state()
        assert st["locked"] == 0 and st["inbox"] == 0
        assert {m["text"] for m in st["messages"]} >= {
            "LockedSecret42", "UnlockedMessage43"}
        assert o.text("home_chats_badge") == "2"
        o.screenshot("lock_06_unlocked_home")

        # On the fifth consecutive wrong PIN, surface cooldown immediately.
        assert "CMD:OK:lock" in o.cmd("CMD:LOCK")
        o.wait_for(lambda: o.ui_state()["screen"] == "LOCK", desc="locked again")
        for attempt in range(5):
            o.open_textarea("lock_pin_input")
            o.type_text("000000")
            o.tap_obj("unlock_btn")
            if attempt < 4:
                o.wait_for(lambda: o.text("lock_error") == "Incorrect PIN",
                           desc=f"wrong PIN {attempt + 1}")
        o.wait_for(lambda: "Too many attempts" in (o.text("lock_error") or ""),
                   desc="cool-down message on fifth wrong PIN")
        assert "Wait" in (o.text("lock_error") or "")
        assert o.ui_state()["screen"] == "LOCK"
    finally:
        for c in (ca, ca2):
            if c:
                c.disconnect()
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


def test_screen_power_dim_off_and_touch_wake(monkeypatch):
    """Shared screen power manager: idle dim/off, first touch wake is
    consumed by the wake overlay, a dimmed screen wakes without eating the
    touch, and a background pairing prompt wakes the screen."""
    monkeypatch.setenv("OSM_SCREEN_POWER", "1")
    monkeypatch.setenv("OSM_SCREEN_DIM_MS", "700")
    monkeypatch.setenv("OSM_SCREEN_OFF_MS", "1400")
    work = tempfile.mkdtemp(prefix="osm_ui_power_")
    o = None
    ca = None
    ca2 = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        assert o.diag()["screen"] == "on"
        time.sleep(0.85)
        assert o.diag()["screen"] == "dim"
        # Touch while dimmed wakes and still activates the widget.
        open_settings_app(o)
        assert o.ui_state()["screen"] == "HOSTS"
        assert o.diag()["screen"] == "on"

        # Let the screen turn fully off.
        time.sleep(1.65)
        assert o.diag()["screen"] == "off"
        # First touch on a widget only wakes the display.
        r = o.find("back_btn")
        assert r
        o.tap(r["cx"], r["cy"])
        o.wait_for(lambda: o.diag()["screen"] == "on", desc="screen wake")
        assert o.ui_state()["screen"] == "HOSTS"
        # The next touch works normally.
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "HOME"

        # Incoming pairing request wakes an off screen and displays prompt.
        time.sleep(1.65)
        assert o.diag()["screen"] == "off"
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=False)
        ca.pair_request("Laptop")
        o.wait_for(lambda: o.find("pair_approve_btn", name_only=True),
                   timeout=4.0, desc="pairing prompt wakes screen")
        assert o.diag()["screen"] == "on"
        o.tap_obj("pair_approve_btn")
        o.wait_for(lambda: len(o.state()["hosts"]) >= 1,
                   timeout=4.0, desc="host paired")

        # A pairing request while the screen is already ON resets the idle
        # timer instead of letting the prompt dim/blank immediately.
        time.sleep(0.5)
        ca2 = TcpClient(o.port, "Tablet")
        assert ca2.connect(pair=False)
        ca2.pair_request("Tablet")
        o.wait_for(lambda: o.find("pair_approve_btn", name_only=True),
                   timeout=4.0, desc="second pairing prompt")
        assert o.diag()["screen"] == "on"
        time.sleep(0.35)
        assert o.diag()["screen"] == "on"
        o.tap_obj("pair_deny_btn")
        o.wait_for(lambda: o.find("pair_approve_btn", name_only=True) is None,
                   timeout=3.0, desc="pairing prompt closed")
    finally:
        if ca:
            ca.disconnect()
        if ca2:
            ca2.disconnect()
        if o:
            _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Display brightness slider in Device & Hosts
# ---------------------------------------------------------------------------

def _slider_x(rect, percent, min_v=5, max_v=100):
    return int(round(rect["x1"] +
                     (percent - min_v) / (max_v - min_v) *
                     (rect["x2"] - rect["x1"])))


def _drag_slider(o, start_pct, end_pct, steps=10):
    r = o.find("brightness_slider", name_only=True)
    assert r, "brightness slider not found"
    y = r["cy"]
    x0 = _slider_x(r, start_pct)
    x1 = _slider_x(r, end_pct)
    o.touch_down(x0, y)
    for i in range(1, steps + 1):
        o.touch_move(x0 + (x1 - x0) * i // steps, y)
    o.touch_up()
    return r


def test_brightness_slider_bounds_and_persistence():
    work = tempfile.mkdtemp(prefix="osm_ui_bright_")
    o = o2 = None
    try:
        o = start_ready("Alice", work_dir=work)
        d = o.diag()
        assert d["brightness"] == 65 and d["screen"] == "on", d
        assert d["screen_level"] == 65, d

        open_settings_app(o)
        assert o.ui_state()["screen"] == "HOSTS"
        assert o.find("brightness_slider")
        assert o.text("brightness_value") == "65%"

        # Live drag preview updates the label and applied brightness before release.
        r = _drag_slider(o, 65, 30, steps=8)
        assert o.text("brightness_value").endswith("%")
        v30 = int(o.text("brightness_value").rstrip("%"))
        assert 28 <= v30 <= 32, v30
        assert o.diag()["brightness"] == v30

        # Dragging past the left edge clamps at the 5% minimum.
        r = o.find("brightness_slider", name_only=True)
        o.touch_down(_slider_x(r, v30), r["cy"])
        o.touch_move(0, r["cy"])
        o.touch_up()
        assert o.text("brightness_value") == "5%"
        assert o.diag()["brightness"] == 5

        # Dragging past the right edge clamps at 100%.
        r = o.find("brightness_slider", name_only=True)
        o.touch_down(_slider_x(r, 5), r["cy"])
        o.touch_move(SCREEN_W - 1, r["cy"])
        o.touch_up()
        assert o.text("brightness_value") == "100%"
        assert o.diag()["brightness"] == 100

        # Persist a mid value across restart.
        r = o.find("brightness_slider", name_only=True)
        o.touch_down(_slider_x(r, 100), r["cy"])
        x_end = _slider_x(r, 35)
        for i in range(1, 9):
            o.touch_move(_slider_x(r, 100) +
                         (x_end - _slider_x(r, 100)) * i // 8, r["cy"])
        o.touch_up()
        saved = int(o.text("brightness_value").rstrip("%"))
        assert 33 <= saved <= 37, saved
        assert o.diag()["brightness"] == saved

        o.stop()
        o = None
        o2 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        unlock_via_ui(o2)
        d = o2.diag()
        assert d["brightness"] == saved and d["screen_level"] == saved, d
        open_settings_app(o2)
        o2.tap_obj("hosts_tab_settings")
        assert o2.text("brightness_value") == f"{saved}%"
        r = o2.find("brightness_slider", name_only=True)
        assert r
        o2.screenshot("brightness_01_persisted")
    finally:
        if o:
            o.cleanup()
        if o2:
            o2.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_screen_power_dim_scales_with_brightness(monkeypatch):
    monkeypatch.setenv("OSM_SCREEN_POWER", "1")
    monkeypatch.setenv("OSM_SCREEN_DIM_MS", "600")
    monkeypatch.setenv("OSM_SCREEN_OFF_MS", "1200")
    work = tempfile.mkdtemp(prefix="osm_ui_bright_power_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work)
        open_settings_app(o)
        o.tap_obj("hosts_tab_settings")
        assert o.diag()["screen"] == "on"
        _drag_slider(o, 65, 20, steps=8)
        bright = int(o.text("brightness_value").rstrip("%"))
        assert 18 <= bright <= 22, bright
        assert o.diag()["screen"] == "on"
        assert o.diag()["screen_level"] == bright

        o.wait_for(lambda: o.diag()["screen"] == "dim", timeout=2.0,
                   desc="dim after brightness change")
        d = o.diag()
        expected_dim = min(15, max(2, (bright * 15 + 32) // 65))
        assert d["screen_level"] == expected_dim, (d, expected_dim)
        assert d["brightness"] == bright

        o.wait_for(lambda: o.diag()["screen"] == "off", timeout=2.0,
                   desc="off after dim")
        d = o.diag()
        assert d["screen"] == "off" and d["screen_level"] == 0, d
        assert d["brightness"] == bright

        # Touch wake restores the user's active brightness.
        r = o.find("brightness_slider", name_only=True)
        o.tap(160, 120)
        o.wait_for(lambda: o.diag()["screen"] == "on", timeout=2.0,
                   desc="wake from off")
        d = o.diag()
        assert d["screen_level"] == bright and d["brightness"] == bright, d
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_corrupt_vault_fails_closed_and_recovery_erase():
    work = tempfile.mkdtemp(prefix="osm_ui_corrupt_")
    o = None
    o2 = None
    try:
        o = start_ready("Alice", work_dir=work)
        pub = osm_pubkey(o)
        o.tap_obj("add_contact_btn")
        o.open_textarea("contact_name_input")
        o.type_text("CorruptPeer")
        o.tap_obj("modal_ok_btn")
        assert [c["name"] for c in o.state()["contacts"]] == ["CorruptPeer"]
        # Overwrite the encrypted contacts file with garbage on disk.
        assert o.cmd("CMD:TEST_CORRUPT:data_contacts.json") == ["CMD:OK:corrupt"]
        o.stop()
        o = None

        # Boot: lock config is valid, so unlock is attempted and vault load
        # fails closed instead of showing empty contacts or overwriting data.
        o2 = OsmProc(name="Alice", work_dir=work, clean=False,
                     auto_pair=False).start()
        assert o2.ui_state()["screen"] == "LOCK"
        assert o2.find("recovery_erase_btn", name_only=True) is None
        o2.open_textarea("lock_pin_input")
        o2.type_text("123456")
        o2.tap_obj("unlock_btn")
        assert o2.ui_state()["screen"] == "LOCK"
        o2.wait_for(lambda: o2.find("recovery_erase_btn", name_only=True),
                    desc="recovery button after corrupt vault")
        assert "damaged" in (o2.text("lock_error") or "").lower()
        assert o2.cmd("CMD:RECOVERY_STATE") == [
            "CMD:RECOVERY:available=1,storage=1,inbox=0,lock=0"]
        assert o2.find("unlock_btn", name_only=True) is None
        assert o2.find("lock_pin_input", name_only=True) is None
        o2.screenshot("recovery_01_lock_corrupt")

        # Confirmation modal cancel leaves the device locked and unchanged.
        o2.tap_obj("recovery_erase_btn")
        assert o2.text("recovery_warning")
        assert o2.find("recovery_confirm_btn", name_only=True)
        o2.tap_obj("recovery_cancel_btn")
        assert o2.ui_state()["screen"] == "LOCK"
        assert o2.find("recovery_erase_btn", name_only=True)

        # Confirm erases the corrupt storage and exits for a fresh start.
        o2.tap_obj("recovery_erase_btn")
        o2.tap_obj("recovery_confirm_btn")
        o2.wait_for(lambda: o2.p.poll() is not None, timeout=6.0,
                    desc="simulator exits after recovery erase")
        assert o2.p.returncode == 0, o2.p.returncode
        o2.stop()
        o2 = None

        o2 = OsmProc(name="Alice", work_dir=work, clean=False,
                     auto_pair=False).start()
        assert o2.ui_state()["screen"] == "SETUP"
        st = o2.state()
        assert st["contacts"] == [] and st["messages"] == []
        assert o2.cmd("CMD:RECOVERY_STATE") == [
            "CMD:RECOVERY:available=0,storage=0,inbox=0,lock=0"]
        # New identity can be created after recovery (old identity gone).
        o2.tap_obj("generate_keypair_btn")
        assert osm_pubkey(o2) != pub
    finally:
        if o:
            o.stop()
        if o2:
            o2.stop()
        shutil.rmtree(work, ignore_errors=True)


def test_tap_requires_release_on_same_widget_and_swipes_do_not_activate():
    work = tempfile.mkdtemp(prefix="osm_ui_tap_guard_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        assert o.ui_state()["screen"] == "CONTACTS"
        nearby_btn = o.find("nearby_btn", name_only=True)
        add_btn = o.find("add_contact_btn", name_only=True)
        back_btn = o.find("back_btn", name_only=True)
        assert nearby_btn and add_btn and back_btn

        # A long swipe starting on a header button must not activate it.
        o.swipe(back_btn["cx"], back_btn["cy"], 20, 460, steps=10)
        assert o.ui_state()["screen"] == "CONTACTS", o.ui_state()
        o.swipe(nearby_btn["cx"], nearby_btn["cy"], 20, 460, steps=10)
        assert o.ui_state()["screen"] == "CONTACTS", o.ui_state()
        o.swipe(add_btn["cx"], add_btn["cy"], 20, 460, steps=10)
        assert o.ui_state()["screen"] == "CONTACTS", o.ui_state()
        assert o.ui_state()["modals"] == "0"

        # Dragging from one button onto another releases on a different
        # widget; neither press nor release may activate a button.
        o.touch_down(nearby_btn["cx"], nearby_btn["cy"])
        o.touch_move(add_btn["cx"], add_btn["cy"])
        o.touch_up()
        assert o.ui_state()["screen"] == "CONTACTS", o.ui_state()
        assert o.ui_state()["modals"] == "0"

        # Moving far away and back to the press point is still a drag.
        o.touch_down(nearby_btn["cx"], nearby_btn["cy"])
        o.touch_move(20, 460)
        o.touch_move(nearby_btn["cx"], nearby_btn["cy"])
        o.touch_up()
        assert o.ui_state()["screen"] == "CONTACTS", o.ui_state()

        # Small finger jitter within the tap slop still clicks the button.
        o.touch_down(add_btn["cx"], add_btn["cy"])
        o.touch_move(add_btn["cx"] + 4, add_btn["cy"] + 4)
        o.touch_up()
        o.wait_for(lambda: o.ui_state()["modals"] == "1",
                   desc="jitter tap opens add modal")
        o.tap_obj("modal_cancel_btn")
        assert o.ui_state()["modals"] == "0"
    finally:
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)



def test_safe_mode_retry_and_erase_paths():
    work = tempfile.mkdtemp(prefix="osm_ui_safe_")
    p = None
    try:
        # Existing storage image must be removable from the minimal safe-mode
        # screen without mounting the vault/app.
        data_path = os.path.join(work, "osm_data.img")
        with open(data_path, "wb") as f:
            f.write(b"old-storage" * 256)
        env = os.environ.copy()
        env["SDL_VIDEODRIVER"] = "dummy"
        env["LD_LIBRARY_PATH"] = (
            env.get("LD_LIBRARY_PATH", "") + ":" +
            os.path.expanduser("~/opt/sdl2/lib"))
        env["OSM_SIM_SAFE_MODE"] = "1"
        p = subprocess.Popen(
            [BINARY, "--port", str(free_port())], cwd=work, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        buf = b""

        def cmd(line, timeout=3.0):
            nonlocal buf
            p.stdin.write((line + "\n").encode())
            p.stdin.flush()
            deadline = time.time() + timeout
            while time.time() < deadline:
                if b"\n" in buf:
                    raw, buf = buf.split(b"\n", 1)
                    text = raw.decode(errors="replace").rstrip("\r")
                    if text.startswith("CMD:"):
                        return text
                r, _, _ = select.select([p.stdout], [], [], 0.05)
                if r:
                    chunk = os.read(p.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    buf += chunk
            raise AssertionError(f"no CMD response for {line}: {buf!r}")

        def find(name):
            resp = cmd("CMD:FIND_NAME:" + name)
            if not resp.startswith("CMD:RECT:"):
                return None
            vals = list(map(int, resp.split(":")[2:]))
            return {"cx": vals[0], "cy": vals[1]}

        def tap(name):
            r = find(name)
            assert r, f"safe widget not found: {name}"
            resp = cmd(f"CMD:TAP:{r['cx']}:{r['cy']}")
            assert resp.startswith("CMD:OK:tap:"), resp

        deadline = time.time() + 5.0
        while find("safe_title") is None:
            assert time.time() < deadline, "safe screen did not appear"
            time.sleep(0.05)
        assert cmd("CMD:TEXT:safe_title") == "CMD:TEXT:Safe mode"
        detail = cmd("CMD:TEXT:safe_detail")
        assert "3 abnormal resets" in detail and "limit 3" in detail, detail
        import json as _json
        diag_line = cmd("CMD:DIAG")
        diag = _json.loads(diag_line[len("CMD:DIAG:"):])
        assert diag["safe_mode"] == 1 and diag["crash_limit"] == 3
        assert diag["crash_count"] >= 3
        # Storage is untouched until the confirmed erase action.
        tap("safe_erase_btn")
        assert find("safe_erase_confirm_btn") is not None
        assert os.path.exists(data_path)
        tap("safe_erase_cancel_btn")
        assert find("safe_erase_confirm_btn") is None
        assert os.path.exists(data_path)
        tap("safe_erase_btn")
        tap("safe_erase_confirm_btn")
        status = cmd("CMD:TEXT:safe_status")
        assert "erased" in status.lower(), status
        assert not os.path.exists(data_path)
        tap("safe_retry_btn")
        status = cmd("CMD:TEXT:safe_status")
        assert "restart" in status.lower(), status
    finally:
        if p:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
            for stream in (p.stdin, p.stdout, p.stderr):
                try:
                    stream.close()
                except Exception:
                    pass
        shutil.rmtree(work, ignore_errors=True)

# ---------------------------------------------------------------------------
# Unified 12-hour clock surfaces + persistence
# ---------------------------------------------------------------------------

def test_clock_12h_home_lock_and_restart_persistence():
    work = tempfile.mkdtemp(prefix="osm_ui_clock12h_")
    o = o2 = None
    try:
        o = start_ready("Alice", work_dir=work, open_contacts=False)
        o.tap_obj("home_app_time")
        o.wait_for(lambda: o.ui_state().get("screen") == "TIME",
                   desc="TIME from Home tile")
        _set_clock_fields(o, "2032-05-06", "12:05", "AM")
        assert o.clock()["local"].startswith("2032-05-06T00:05"), o.clock()
        assert o.text("status_clock") == "12:05 AM"
        assert o.text("time_display").endswith("12:05 AM")
        o.tap_obj("time_ampm_btn")
        assert o.text("time_ampm_btn") == "PM"
        o.tap_obj("time_save_btn")
        assert o.clock()["local"].startswith("2032-05-06T12:05"), o.clock()
        assert o.text("status_clock") == "12:05 PM"
        o.tap_obj("back_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "HOME",
                   desc="HOME after Date & Time")
        assert o.text("home_clock_tile") == "12:05 PM"
        assert o.text("status_clock") == "12:05 PM"

        # Lock screen uses the same 12-hour clock and date.
        o.tap_obj("home_app_lock")
        o.wait_for(lambda: o.ui_state().get("screen") == "LOCK",
                   desc="LOCK from Home tile")
        assert o.text("lock_clock") == "12:05 PM"
        assert "6 May 2032" in (o.text("lock_date") or "")
        o.screenshot("clock12h_01_lock")

        # Persisted clock and 12-hour display survive restart at the lock screen.
        o.stop()
        o = None
        o2 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        o2.wait_for(lambda: o2.ui_state().get("screen") == "LOCK",
                    desc="LOCK after restart")
        assert o2.text("lock_clock") == "12:05 PM"
        assert "6 May 2032" in (o2.text("lock_date") or "")
        unlock_via_ui(o2, open_contacts=False)
        assert o2.text("home_clock_tile") == "12:05 PM"
        assert o2.text("status_clock") == "12:05 PM"
        o2.screenshot("clock12h_02_home_after_restart")
    finally:
        _cleanup(o, o2)
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Change PIN
# ---------------------------------------------------------------------------

def test_change_pin_validation_wrong_current_cooldown_rules_and_persistence():
    work = tempfile.mkdtemp(prefix="osm_ui_changepin_")
    o = o2 = None
    try:
        o = start_ready("Alice", work_dir=work, open_contacts=False)
        pub_before = osm_pubkey(o)
        peer_sk, peer_pk = make_peer_keys()
        assert "CMD:OK:add_contact:Peer" in o.cmd(
            f"CMD:ADD_CONTACT:Peer:2:{base64.b64encode(peer_pk).decode()}")
        assert o.cmd("CMD:SEND:Peer:survives-pin-change")[0].startswith("CMD:OK:send:")
        _open_settings_tab(o)
        o.tap_obj("change_pin_btn")
        assert o.ui_state()["modals"] == "1"
        assert o.text("change_pin_error") == ""
        o.screenshot("changepin_00_modal")

        # Empty/invalid current, invalid new, and mismatch are rejected locally.
        o.tap_obj("change_pin_save_btn")
        assert o.text("change_pin_error") == "Current PIN must be 6-12 digits"
        _fill_change_pin_modal(o, "123456", "12345", "12345")
        o.tap_obj("change_pin_save_btn")
        assert o.text("change_pin_error") == "New PIN must be 6-12 digits"
        _fill_change_pin_modal(o, None, "654321", "654320")
        o.tap_obj("change_pin_save_btn")
        assert o.text("change_pin_error") == "PINs do not match"

        # Wrong current PIN counts as a failed unlock and clears fields.
        _fill_change_pin_modal(o, "000000", "654321", "654321")
        o.tap_obj("change_pin_save_btn")
        o.wait_for(lambda: o.text("change_pin_error") == "Incorrect current PIN",
                   desc="wrong current PIN error")
        assert lock_state_fields(o)["failed"] == 1
        assert o.text("change_pin_current") == ""
        assert o.text("change_pin_new") == ""
        assert o.text("change_pin_confirm") == ""

        # Correct current PIN wraps the existing vault key under the new PIN.
        _fill_change_pin_modal(o, "123456", "654321", "654321")
        o.tap_obj("change_pin_save_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "0",
                   timeout=10.0, desc="change PIN modal closed")
        assert o.text("change_pin_status") == "PIN updated"
        st = lock_state_fields(o)
        assert st["failed"] == 0 and st["cooldown"] == 0, st
        o.screenshot("changepin_01_success")

        # Old PIN no longer unlocks; new PIN does and vault data is intact.
        _lock_with_command(o)
        o.open_textarea("lock_pin_input")
        o.type_text("123456")
        o.tap_obj("unlock_btn")
        o.wait_for(lambda: o.text("lock_error") == "Incorrect PIN",
                   desc="old PIN rejected")
        unlock_via_ui(o, pin="654321", open_contacts=False)
        st_data = o.state()
        assert any(c["name"] == "Peer" for c in st_data["contacts"])
        assert any(m["text"] == "survives-pin-change"
                   for m in st_data["messages"])
        assert osm_pubkey(o) == pub_before

        # New PIN, identity and vault data persist across restart.
        o.stop()
        o = None
        o2 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        o2.wait_for(lambda: o2.ui_state().get("screen") == "LOCK",
                    desc="LOCK after PIN change restart")
        o2.open_textarea("lock_pin_input")
        o2.type_text("123456")
        o2.tap_obj("unlock_btn")
        o2.wait_for(lambda: o2.text("lock_error") == "Incorrect PIN",
                    desc="old PIN rejected after restart")
        unlock_via_ui(o2, pin="654321", open_contacts=False)
        st_data = o2.state()
        assert any(c["name"] == "Peer" for c in st_data["contacts"])
        assert any(m["text"] == "survives-pin-change"
                   for m in st_data["messages"])
        assert osm_pubkey(o2) == pub_before
        st = lock_state_fields(o2)
        assert st["failed"] == 0 and st["cooldown"] == 0, st
        o2.screenshot("changepin_02_unlocked_after_restart")
    finally:
        _cleanup(o, o2)
        shutil.rmtree(work, ignore_errors=True)


def test_change_pin_failed_save_rolls_back_and_allows_retry():
    work = tempfile.mkdtemp(prefix="osm_ui_changepin_fail_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, open_contacts=False)
        _open_settings_tab(o)
        o.tap_obj("change_pin_btn")
        _fill_change_pin_modal(o, "123456", "654321", "654321")
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_lock.json:write:io")
        o.tap_obj("change_pin_save_btn")
        o.wait_for(lambda: o.text("change_pin_error") == "Could not change PIN",
                   timeout=10.0, desc="injected save failure error")
        assert o.ui_state()["modals"] == "1"
        assert o.text("change_pin_current") == ""
        assert o.text("change_pin_new") == ""
        o.screenshot("changepin_fail_01_error")
        o.tap_obj("change_pin_cancel_btn")
        assert o.ui_state()["modals"] == "0"

        # Rolled-back config: the attempted new PIN fails, old PIN still works.
        _lock_with_command(o)
        o.open_textarea("lock_pin_input")
        o.type_text("654321")
        o.tap_obj("unlock_btn")
        o.wait_for(lambda: o.text("lock_error") == "Incorrect PIN",
                   desc="rolled-back new PIN rejected")
        unlock_via_ui(o, pin="123456", open_contacts=False)
        assert lock_state_fields(o)["failed"] == 0

        # Retrying now succeeds and persists.
        _open_settings_tab(o)
        o.tap_obj("change_pin_btn")
        _fill_change_pin_modal(o, "123456", "654321", "654321")
        o.tap_obj("change_pin_save_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "0",
                   timeout=10.0, desc="retried change PIN success")
        assert o.text("change_pin_status") == "PIN updated"
        _lock_with_command(o)
        unlock_via_ui(o, pin="654321", open_contacts=False)
        o.screenshot("changepin_fail_02_retry_unlocked")
    finally:
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Persisted screen timeout settings
# ---------------------------------------------------------------------------

def test_screen_timeout_settings_cycle_and_persistence(monkeypatch):
    monkeypatch.delenv("OSM_SCREEN_DIM_MS", raising=False)
    monkeypatch.delenv("OSM_SCREEN_OFF_MS", raising=False)
    work = tempfile.mkdtemp(prefix="osm_ui_timeout_settings_")
    o = o2 = None
    try:
        o = start_ready("Alice", work_dir=work, open_contacts=False)
        d = o.diag()
        assert d["screen_dim_ms"] == 20000 and d["screen_off_ms"] == 60000, d
        _open_settings_tab(o)
        assert "Dim after: 20 s" in (o.text("dim_timeout_btn") or "")
        assert "Screen off: 1 min" in (o.text("off_timeout_btn") or "")

        # Dim 20 s -> 30 s -> 60 s; moving dim to 60 s bumps off to 2 min.
        _tap_timeout_btn(o, "dim_timeout_btn")
        d = o.diag()
        assert d["screen_dim_ms"] == 30000 and d["screen_off_ms"] == 60000, d
        assert "Dim after: 30 s" in (o.text("dim_timeout_btn") or "")
        _tap_timeout_btn(o, "dim_timeout_btn")
        d = o.diag()
        assert d["screen_dim_ms"] == 60000 and d["screen_off_ms"] == 120000, d
        assert "Dim after: 1 min" in (o.text("dim_timeout_btn") or "")
        assert "Screen off: 2 min" in (o.text("off_timeout_btn") or "")

        # Off cycles independently upward: 2 min -> 5 min.
        _tap_timeout_btn(o, "off_timeout_btn")
        d = o.diag()
        assert d["screen_dim_ms"] == 60000 and d["screen_off_ms"] == 300000, d
        assert "Screen off: 5 min" in (o.text("off_timeout_btn") or "")
        o.screenshot("timeout_settings_01_saved")

        # Values persist across restart.
        o.stop()
        o = None
        o2 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        o2.wait_for(lambda: o2.ui_state().get("screen") == "LOCK",
                    desc="LOCK after timeout settings restart")
        unlock_via_ui(o2, open_contacts=False)
        d = o2.diag()
        assert d["screen_dim_ms"] == 60000 and d["screen_off_ms"] == 300000, d
        _open_settings_tab(o2)
        assert "Dim after: 1 min" in (o2.text("dim_timeout_btn") or "")
        assert "Screen off: 5 min" in (o2.text("off_timeout_btn") or "")
        o2.screenshot("timeout_settings_02_persisted")
    finally:
        _cleanup(o, o2)
        shutil.rmtree(work, ignore_errors=True)


def test_persisted_screen_timeouts_drive_dim_off_and_wake(monkeypatch):
    monkeypatch.setenv("OSM_SCREEN_POWER", "1")
    monkeypatch.delenv("OSM_SCREEN_DIM_MS", raising=False)
    monkeypatch.delenv("OSM_SCREEN_OFF_MS", raising=False)
    work = tempfile.mkdtemp(prefix="osm_ui_timeout_drive_")
    o = o2 = None
    try:
        o = start_ready("Alice", work_dir=work, open_contacts=False)
        _open_settings_tab(o)
        # Cycle persisted presets down to 5 s dim / 10 s off.
        for _ in range(8):
            if "Dim after: 5 s" in (o.text("dim_timeout_btn") or ""):
                break
            _tap_timeout_btn(o, "dim_timeout_btn")
        assert "Dim after: 5 s" in (o.text("dim_timeout_btn") or "")
        for _ in range(8):
            if "Screen off: 10 s" in (o.text("off_timeout_btn") or ""):
                break
            _tap_timeout_btn(o, "off_timeout_btn")
        assert "Screen off: 10 s" in (o.text("off_timeout_btn") or "")
        d = o.diag()
        assert d["screen_dim_ms"] == 5000 and d["screen_off_ms"] == 10000, d

        o.wait_for(lambda: o.diag()["screen"] == "dim", timeout=7.0,
                   desc="dim driven by persisted timeout")
        o.wait_for(lambda: o.diag()["screen"] == "off", timeout=8.0,
                   desc="off driven by persisted timeout")
        d = o.diag()
        assert d["screen_level"] == 0 and d["screen"] == "off", d

        # First touch wakes over the off overlay and is consumed (no navigation).
        o.tap(160, 120)
        o.wait_for(lambda: o.diag()["screen"] == "on", timeout=2.0,
                   desc="wake from off overlay")
        assert o.ui_state()["screen"] == "HOSTS"

        # Restart keeps the persisted values and still applies them.
        o.stop()
        o = None
        o2 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        o2.wait_for(lambda: o2.ui_state().get("screen") == "LOCK",
                    desc="LOCK after timeout restart")
        unlock_via_ui(o2, open_contacts=False)
        d = o2.diag()
        assert d["screen_dim_ms"] == 5000 and d["screen_off_ms"] == 10000, d
        o2.wait_for(lambda: o2.diag()["screen"] == "dim", timeout=7.0,
                    desc="dim after restart from persisted timeout")
        o2.tap(160, 120)
        o2.wait_for(lambda: o2.diag()["screen"] == "on", timeout=2.0,
                    desc="wake from dim")
        o2.screenshot("timeout_drive_01_restarted")
    finally:
        _cleanup(o, o2)
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Lock-screen clarity: attempt warnings, live cooldown, reboot, expiry
# ---------------------------------------------------------------------------

def test_lock_attempt_warnings_cooldown_countdown_reboot_and_recovery():
    work = tempfile.mkdtemp(prefix="osm_ui_lock_clarity_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, open_contacts=False)
        o.tap_obj("home_app_lock")
        o.wait_for(lambda: o.ui_state().get("screen") == "LOCK",
                   desc="LOCK from Home tile")
        assert o.find("lock_attempt_warning", name_only=True) is None
        assert lock_state_fields(o)["failed"] == 0

        # Blank/partial PIN input is validated locally and must not consume
        # the persisted failed-attempt budget or trigger cooldown.
        o.tap_obj("unlock_btn")
        o.wait_for(lambda: o.text("lock_error") == "Enter 6-12 digits",
                   desc="blank PIN validation message")
        st = lock_state_fields(o)
        assert st["failed"] == 0 and st["cooldown"] == 0, st
        o.open_textarea("lock_pin_input")
        o.type_text("12345")
        o.tap_obj("unlock_btn")
        o.wait_for(lambda: o.text("lock_error") == "Enter 6-12 digits",
                   desc="short PIN validation message")
        st = lock_state_fields(o)
        assert st["failed"] == 0 and st["cooldown"] == 0, st
        assert o.find("lock_attempt_warning", name_only=True) is None
        o.backspace(5)

        for attempt in range(1, 5):
            o.open_textarea("lock_pin_input")
            o.type_text("000000")
            o.tap_obj("unlock_btn")
            o.wait_for(lambda: o.text("lock_error") == "Incorrect PIN",
                       desc=f"wrong PIN {attempt}")
            warn = o.text("lock_attempt_warning") or ""
            assert f"{attempt} failed attempt" in warn, warn
            assert f"{5 - attempt} left before lockout" in warn, warn
            st = lock_state_fields(o)
            assert st["failed"] == attempt and st["cooldown"] == 0, st
        o.screenshot("lock_clarity_04_attempt_warning")

        # Fifth wrong PIN starts the persisted 30 s cooldown immediately.
        o.open_textarea("lock_pin_input")
        o.type_text("000000")
        o.tap_obj("unlock_btn")
        o.wait_for(lambda: "Too many attempts" in (o.text("lock_error") or ""),
                   desc="cooldown error on fifth wrong PIN")
        err = o.text("lock_error")
        m = re.search(r"Wait (\d+)s", err or "")
        assert m, err
        wait1 = int(m.group(1))
        assert 28 <= wait1 <= 30, wait1
        assert o.find("lock_attempt_warning", name_only=True) is None
        st = lock_state_fields(o)
        assert st["failed"] == 5 and st["cooldown"] > 0, st
        o.screenshot("lock_clarity_05_cooldown")

        # Countdown refreshes live once per second.
        def _wait_seconds():
            mm = re.search(r"Wait (\d+)s", o.text("lock_error") or "")
            return int(mm.group(1)) if mm else -1

        o.wait_for(lambda: 0 <= _wait_seconds() < wait1, timeout=3.0,
                   desc="live cooldown countdown decrement")
        wait2 = _wait_seconds()
        assert wait2 < wait1 and wait2 >= wait1 - 2, (wait1, wait2)

        # Typing while cooling down does not clear the warning, and even the
        # correct PIN is rejected without changing the persisted counter.
        o.open_textarea("lock_pin_input")
        o.type_text("123456")
        assert "Too many attempts" in (o.text("lock_error") or "")
        o.tap_obj("unlock_btn")
        o.wait_for(lambda: "Too many attempts" in (o.text("lock_error") or ""),
                   desc="cooldown still displayed after unlock attempt")
        st = lock_state_fields(o)
        assert st["failed"] == 5 and st["cooldown"] > 0, st
        assert o.ui_state()["screen"] == "LOCK"

        # Reboot while cooling down shows the persisted cooldown immediately,
        # before any failed unlock attempt.
        o.stop()
        o = None
        o = OsmProc(name="Alice", work_dir=work, clean=False).start()
        o.wait_for(lambda: o.ui_state().get("screen") == "LOCK",
                   desc="LOCK after cooldown reboot")
        o.wait_for(lambda: "Too many attempts" in (o.text("lock_error") or ""),
                   desc="boot cooldown message shown immediately")
        err = o.text("lock_error") or ""
        m = re.search(r"Wait (\d+)s", err)
        assert m and 28 <= int(m.group(1)) <= 30, err
        assert o.find("lock_attempt_warning", name_only=True) is None
        st = lock_state_fields(o)
        assert st["failed"] == 5 and st["cooldown"] > 0, st
        o.screenshot("lock_clarity_06_reboot_cooldown")

        # Wait out the persisted cooldown; the message clears and the warning
        # shows the next wrong PIN's doubled 60 s cooldown.
        o.wait_for(lambda: "Too many attempts" not in (o.text("lock_error") or ""),
                   timeout=33.0, desc="cooldown expiry")
        warn = o.text("lock_attempt_warning") or ""
        assert "5 failed attempts" in warn, warn
        assert "next wrong PIN waits 60s" in warn, warn
        st = lock_state_fields(o)
        assert st["failed"] == 5 and st["cooldown"] == 0, st
        o.screenshot("lock_clarity_07_expired_warning")

        # Correct PIN now unlocks and clears the persisted failure state.
        unlock_via_ui(o, open_contacts=False)
        st = lock_state_fields(o)
        assert st["locked"] == 0 and st["failed"] == 0 and st["cooldown"] == 0, st

        # Re-locking with a clean counter shows no warning.
        o.tap_obj("home_app_lock")
        o.wait_for(lambda: o.ui_state().get("screen") == "LOCK",
                   desc="clean LOCK after unlock")
        assert o.find("lock_attempt_warning", name_only=True) is None
        assert (o.text("lock_error") or "") == ""
        o.screenshot("lock_clarity_08_clean_relock")
    finally:
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Capacity visibility and warnings
# ---------------------------------------------------------------------------

def test_capacity_visibility_contacts_messages_outbox_and_diagnostics():
    work = tempfile.mkdtemp(prefix="osm_ui_capacity_a_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, open_contacts=False)
        _open_settings_tab(o)
        o.tap_obj("hosts_tab_device")
        assert "Contacts 0/32" in (o.text("device_capacity_row:0") or "")
        assert "Messages 0/256" in (o.text("device_capacity_row:0") or "")
        assert "Outbox 0/32" in (o.text("device_capacity_row:1") or "")
        assert "Locked inbox 0/32" in (o.text("device_capacity_row:1") or "")
        assert "Pending keys 0/8" in (o.text("device_capacity_row:2") or "")
        assert "Hosts 0/8" in (o.text("device_capacity_row:2") or "")
        assert "Passwords 0/16" in (o.text("device_capacity_row:3") or "")
        assert "Authenticator 0/16" in (o.text("device_capacity_row:3") or "")
        assert o.find("device_capacity_warning", name_only=True) is None

        o.tap_obj_scroll("diag_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "DIAG",
                   desc="DIAG from Hosts Device")
        assert o.text("diag_capacity:0") == "Contacts 0/32 (32 left)"
        assert o.text("diag_capacity:1") == "Messages 0/256 (256 left)"
        assert o.text("diag_capacity:2") == "Outbox 0/32 (32 left)"
        assert o.text("diag_capacity:3") == "Locked inbox 0/32 (32 left)"
        assert o.text("diag_capacity:4") == "Pending keys 0/8 (8 left)"
        assert o.text("diag_capacity:5") == "Paired hosts 0/8 (8 left)"
        assert o.text("diag_capacity:6") == "Passwords 0/16 (16 left)"
        assert o.text("diag_capacity:7") == "Authenticator 0/16 (16 left)"
        assert o.find("diag_capacity_warning", name_only=True) is None
        o.tap_obj("back_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "HOSTS",
                   desc="back to Hosts")

        # Fill to 29 contacts and 29 messages/outbox envelopes (near full).
        _, peer_pk = make_peer_keys()
        peer_b64 = base64.b64encode(peer_pk).decode()
        assert "CMD:OK:add_contact:Peer" in o.cmd(
            f"CMD:ADD_CONTACT:Peer:2:{peer_b64}")
        for i in range(28):
            assert o.cmd(
                f"CMD:ADD_CONTACT:C{i:02d}:2:{peer_b64}"
            )[0].startswith("CMD:OK:add_contact:")
        for i in range(29):
            assert o.cmd(f"CMD:SEND:Peer:m{i}")[0].startswith("CMD:OK:send:")
        st = o.state()
        assert len(st["contacts"]) == 29 and st["outbox"] == 29
        assert len(st["messages"]) == 29

        # Diagnostics/Device both warn with counts and cleanup guidance.
        o.tap_obj_scroll("diag_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "DIAG",
                   desc="DIAG after near fill")
        o.tap_obj("back_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "HOSTS",
                   desc="Hosts refresh after near fill")
        o.tap_obj("hosts_tab_device")
        assert "Contacts 29/32" in (o.text("device_capacity_row:0") or "")
        assert "Outbox 29/32" in (o.text("device_capacity_row:1") or "")
        warning = o.text("device_capacity_warning") or ""
        assert "Near full: Contacts 29/32 (3 left)" in warning, warning
        assert "delete unused contacts" in warning
        assert "Near full: Outbox 29/32 (3 left)" in warning, warning
        assert "connect a host or drop envelopes" in warning
        o.screenshot("capacity_a_01_near_full_device")

        # Outbox screen carries the same near-full guidance.
        o.tap_obj_scroll("outbox_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "OUTBOX",
                   desc="OUTBOX near full")
        warn = o.text("outbox_capacity_warning") or ""
        assert "Outbox 29/32 (3 left)" in warn and "drop envelopes" in warn, warn
        o.screenshot("capacity_a_02_outbox_near_full")
        o.tap_obj("back_btn")

        # Fill contacts to 32 and messages to near full (231/256).
        for i in range(28, 31):
            assert o.cmd(
                f"CMD:ADD_CONTACT:C{i:02d}:2:{peer_b64}"
            )[0].startswith("CMD:OK:add_contact:")
        for i in range(29, 231):
            assert o.cmd(f"CMD:SEND:Peer:m{i}")[0].startswith("CMD:OK:send:")
        st = o.state()
        assert len(st["contacts"]) == 32 and len(st["messages"]) == 231
        assert st["outbox"] == 32
        assert o.cmd("CMD:ADD:Overflow")[0].startswith("CMD:ERR:add_failed")

        # Refresh Device/Diagnostics and verify full + near-full strings.
        o.tap_obj("back_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "HOME",
                   desc="HOME before full-state check")
        _open_settings_tab(o)
        o.tap_obj("hosts_tab_device")
        warning = o.text("device_capacity_warning") or ""
        assert "Full: Contacts 32/32" in warning, warning
        assert "Near full: Messages 231/256 (25 left)" in warning, warning
        assert "delete old messages or threads" in warning
        assert "Contacts 32/32" in (o.text("device_capacity_row:0") or "")
        assert "Messages 231/256" in (o.text("device_capacity_row:0") or "")
        o.screenshot("capacity_a_03_full_and_near_device")

        o.tap_obj_scroll("diag_btn")
        assert o.text("diag_capacity:0") == (
            "Contacts 32/32 FULL - delete unused contacts")
        assert "Messages 231/256 (25 left)" in (o.text("diag_capacity:1") or "")
        assert "Messages 231/256" in (o.text("diag_capacity:1") or "")
        assert "delete old messages or threads" in (o.text("diag_capacity:1") or "")
        assert o.text("diag_capacity:2") == (
            "Outbox 32/32 FULL - connect a host or drop envelopes")
        o.screenshot("capacity_a_04_diag_capacity")
        o.tap_obj("back_btn")

        # Contacts add modal opens with full guidance instead of silently failing.
        o.tap_obj("back_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "HOME",
                   desc="HOME from Hosts")
        o.tap_obj("home_app_contacts")
        o.wait_for(lambda: o.ui_state().get("screen") == "CONTACTS",
                   desc="CONTACTS full")
        o.tap_obj("add_contact_btn")
        assert "Contacts full (32) - delete one first" in (
            o.text("contact_name_error") or "")
        o.tap_obj("modal_cancel_btn")

        # Conversation shows near-full banner; at 256 it shows full guidance
        # and refuses send while keeping the draft.
        o.tap_obj("contact_row:Peer")
        o.wait_for(lambda: o.ui_state().get("screen") == "CONVERSATION",
                   desc="CONVERSATION near full")
        feedback = o.text("conversation_feedback") or ""
        assert "Messages 231/256 (25 left)" in feedback, feedback
        assert "delete old messages" in feedback
        o.tap_obj("back_btn")
        for i in range(231, 256):
            assert o.cmd(f"CMD:SEND:Peer:m{i}")[0].startswith("CMD:OK:send:")
        assert len(o.state()["messages"]) == 256
        o.tap_obj("contact_row:Peer")
        o.wait_for(lambda: o.ui_state().get("screen") == "CONVERSATION",
                   desc="CONVERSATION full")
        feedback = o.text("conversation_feedback") or ""
        assert "Messages full (256) - delete old messages" in feedback, feedback
        o.open_textarea("reply_input")
        o.type_text("draft stays")
        o.tap_obj("send_btn")
        o.wait_for(lambda: "Message list full (256)" in
                   (o.text("conversation_feedback") or ""),
                   desc="full message rejection guidance")
        assert o.text("reply_input") == "draft stays"
        assert len(o.state()["messages"]) == 256
        o.screenshot("capacity_a_05_message_full")
    finally:
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


def test_capacity_visibility_hosts_pending_keys_and_locked_inbox():
    work = tempfile.mkdtemp(prefix="osm_ui_capacity_b_")
    o = None
    clients = []
    try:
        o = start_ready("Alice", work_dir=work, open_contacts=False)
        # Transport supports 5 simultaneous clients; host records persist
        # across disconnect so pair 7 hosts sequentially.
        active = []
        for i in range(7):
            if len(active) >= 5:
                old = active.pop(0)
                old.disconnect()
                o.wait_for(lambda: sum(1 for h in o.state()["hosts"]
                                       if h["connected"]) <= 4,
                           timeout=4.0, desc="transport slot release")
            c = TcpClient(o.port, f"Host{i}")
            assert c.connect(), c.last_error
            active.append(c)
            clients.append(c)
        clients = [c for c in clients if c in active]
        o.wait_for(lambda: len(o.state()["hosts"]) == 7, desc="7 paired hosts")
        o.tap_obj("home_app_settings")
        o.tap_obj("hosts_tab_hosts")
        hint = o.text("hosts_hint") or ""
        assert "Paired hosts 7/8 (1 left)" in hint, hint
        assert "unpair unused hosts" in hint
        o.screenshot("capacity_b_01_hosts_near_full")

        # Seventh paired host also pushes pending keys to near full.
        keys = []
        for i in range(7):
            _, pk = make_peer_keys()
            keys.append(pk)
            clients[0].send_message(
                CHAR_UUID_RX,
                b"OSM:KEY:" + base64.b64encode(pk))
            o.wait_for(lambda n=i + 1: o.state().get("pending") == n,
                       desc=f"pending key {i + 1}")
        o.tap_obj("pending_keys_badge")
        o.wait_for(lambda: o.ui_state().get("screen") == "ASSIGN_KEY",
                   desc="ASSIGN_KEY near full")
        info = o.text("assign_info") or ""
        assert "Pending key queue 7/8 (1 left)" in info, info
        assert "assign or dismiss" in info
        assert o.text("assign_badge") == "7/8 keys"
        o.screenshot("capacity_b_02_pending_near_full")

        # Eighth key fills the queue.
        _, pk8 = make_peer_keys()
        clients[0].send_message(CHAR_UUID_RX,
                                b"OSM:KEY:" + base64.b64encode(pk8))
        o.wait_for(lambda: o.state().get("pending") == 8, desc="pending full")
        o.wait_for(lambda: "Pending key queue full (8/8)" in
                   (o.text("assign_info") or ""),
                   desc="assign full warning")
        assert "assign or dismiss keys" in (o.text("assign_info") or "")
        o.screenshot("capacity_b_03_pending_full")
        swipe_home(o)

        # Eighth host reaches full; ninth pairing is refused and Hosts warns.
        if len(active) >= 5:
            old = active.pop(0)
            old.disconnect()
            o.wait_for(lambda: sum(1 for h in o.state()["hosts"]
                                   if h["connected"]) <= 4,
                       timeout=4.0, desc="transport slot release before Host7")
        c8 = TcpClient(o.port, "Host7")
        assert c8.connect(), c8.last_error
        active.append(c8)
        clients.append(c8)
        o.wait_for(lambda: len(o.state()["hosts"]) == 8, desc="8 paired hosts")
        # Free a transport slot but keep all 8 paired host records.
        old = active.pop(0)
        old.disconnect()
        o.wait_for(lambda: sum(1 for h in o.state()["hosts"]
                               if h["connected"]) <= 4,
                   timeout=4.0, desc="transport slot release before Host8")
        c9 = TcpClient(o.port, "Host8")
        assert not c9.connect()
        assert "PAIR_FULL" in (c9.last_error or ""), c9.last_error
        c9.disconnect()
        _open_settings_tab(o)
        o.tap_obj("hosts_tab_hosts")
        hint = o.text("hosts_hint") or ""
        assert "Paired hosts full (8/8)" in hint, hint
        assert "unpair unused hosts first" in hint
        o.tap_obj("hosts_tab_device")
        assert "Pending keys 8/8" in (o.text("device_capacity_row:2") or "")
        assert "Hosts 8/8" in (o.text("device_capacity_row:2") or "")
        o.screenshot("capacity_b_04_hosts_full")

        # Unpairing from the full warning refreshes the hint in place.
        state = o.state()
        active_id = state["active_host"]
        target = next(h for h in state["hosts"]
                      if h["id"] != active_id and not h["connected"])
        o.tap_obj("hosts_tab_hosts")
        o.tap_obj_scroll(f"host_remove:{target['id']}")
        assert o.ui_state()["modals"] == "1"
        o.tap_obj("host_remove_confirm_btn")
        o.wait_for(lambda: len(o.state()["hosts"]) == 7,
                   desc="one host unpaired from full list")
        o.wait_for(lambda: "Paired hosts 7/8 (1 left)" in
                   (o.text("hosts_hint") or ""),
                   desc="hosts hint refreshed after unpair")
        hint = o.text("hosts_hint") or ""
        assert "unpair unused hosts" in hint and "full" not in hint, hint
        o.screenshot("capacity_b_04b_hosts_unpaired_hint")
        o.tap_obj("hosts_tab_device")

        # Locked devices are unreachable; populate the legacy device-tier
        # inbox fixture to verify lock-screen 29/32 and 32/32 capacity warnings.
        _lock_with_command(o)
        lk = lock_state_fields(o)
        assert lk["transport"] == 0 and lk["inbox"] == 0, lk
        assert o.text("lock_inbox_count") == "Locked - connections off"
        assert any(line == "CMD:OK:test_locked_inbox"
                   for line in o.cmd("CMD:TEST_LOCKED_INBOX:29")), \
            o.state_lines()
        o.wait_for(lambda: "Locked inbox 29/32" in
                   (o.text("lock_inbox_count") or ""),
                   timeout=4.0, desc="locked inbox near-full warning")
        assert "unlock soon to clear" in (o.text("lock_inbox_count") or "")
        o.screenshot("capacity_b_05_locked_inbox_near_full")

        # 32/32 replaces the near-full line with full guidance.
        assert any(line == "CMD:OK:test_locked_inbox"
                   for line in o.cmd("CMD:TEST_LOCKED_INBOX:32")), \
            o.state_lines()
        o.wait_for(lambda: "Locked inbox full (32/32)" in
                   (o.text("lock_inbox_count") or ""),
                   timeout=4.0, desc="locked inbox full warning")
        assert "unlock to clear" in (o.text("lock_inbox_count") or "")
        o.screenshot("capacity_b_06_locked_inbox_full")
    finally:
        for c in clients:
            try:
                c.disconnect()
            except Exception:
                pass
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


def test_capacity_visibility_passwords_and_authenticator():
    from pm_test_helpers import create_entry, open_password_manager
    from totp_test_helpers import (TOTP_OK_SECRET, open_authenticator,
                                   provision_entry, totp_entry)
    work = tempfile.mkdtemp(prefix="osm_ui_capacity_c_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work, open_contacts=False)
        open_password_manager(o)
        for i in range(15):
            create_entry(o, f"P{i}")
            o.tap_obj("back_btn")
            o.wait_for(lambda: o.ui_state().get("screen") == "PASSWORDS",
                       desc=f"PASSWORDS after entry {i}")
        warn = o.text("pm_capacity_warning") or ""
        assert "Password Manager 15/16 (1 left)" in warn, warn
        assert "delete unused entries" in warn
        o.screenshot("capacity_c_01_password_near_full")

        create_entry(o, "P15")
        o.tap_obj("back_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "PASSWORDS",
                   desc="PASSWORDS full")
        warn = o.text("pm_capacity_warning") or ""
        assert "Password Manager full (16)" in warn and "delete an entry" in warn
        o.tap_obj("pm_add_entry_btn")
        err = o.text("pm_new_title_error") or ""
        assert "Full (16)" in err, err
        assert "delete an entry first" in err
        o.tap_obj("pm_new_cancel_btn")
        o.tap_obj("back_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "HOME",
                   desc="HOME after Passwords capacity check")

        # Authenticator gets near 15 then full 16 through companion provisioning.
        o.tap_obj("home_app_auth")
        o.wait_for(lambda: o.ui_state().get("screen") == "TOTP",
                   desc="TOTP empty")
        ca = TcpClient(o.port, "CA")
        assert ca.connect(), ca.last_error
        for i in range(15):
            entry = totp_entry(title=f"T{i}", issuer="ACME",
                               account=f"u{i}@example.com",
                               secret=TOTP_OK_SECRET)
            assert provision_entry(o, ca, entry).startswith("OSM:TOTP_OK:"), i
        o.wait_for(lambda: "Authenticator 15/16 (1 left)" in
                   (o.text("totp_capacity_warning") or ""),
                   desc="authenticator near-full warning")
        warn = o.text("totp_capacity_warning") or ""
        assert "delete unused entries" in warn
        o.screenshot("capacity_c_02_authenticator_near_full")

        entry16 = totp_entry(title="T15", issuer="ACME",
                             account="u15@example.com",
                             secret=TOTP_OK_SECRET)
        assert provision_entry(o, ca, entry16).startswith("OSM:TOTP_OK:")
        o.wait_for(lambda: "Authenticator full (16)" in
                   (o.text("totp_capacity_warning") or ""),
                   desc="authenticator full warning")
        o.tap_obj("totp_add_btn")
        err = o.text("totp_new_error") or ""
        assert "Authenticator full (16)" in err and "delete an entry first" in err
        o.tap_obj("totp_new_cancel_btn")
        o.screenshot("capacity_c_03_authenticator_full")
    finally:
        if ca:
            try:
                ca.disconnect()
            except Exception:
                pass
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


def test_storage_failure_rollbacks_in_device_ui():
    work = tempfile.mkdtemp(prefix="osm_ui_store_fail_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work)
        _, peer_pk = make_peer_keys()
        pk_b64 = base64.b64encode(peer_pk).decode()
        assert o.cmd(f"CMD:ADD_CONTACT:DelPeer:2:{pk_b64}")[-1].startswith("CMD:OK:")
        assert o.find("contact_row:DelPeer", name_only=True)

        # Contact deletion storage failure keeps the row and shows an error;
        # after dismissing, a retry succeeds.
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_contacts.json:write:io")
        o.swipe_right_on_row("contact_row:DelPeer")
        o.tap_obj("inline_delete_confirm_btn")
        o.wait_for(lambda: o.find("contact_delete_error_ok_btn",
                                  name_only=True) is not None,
                   desc="contact delete error modal")
        assert any(c["name"] == "DelPeer" for c in o.state()["contacts"])
        assert "storage" in (o.text("contact_delete_error_msg") or "")
        assert o.find("contact_row:DelPeer", name_only=True)
        o.tap_obj("contact_delete_error_ok_btn")
        o.wait_for(lambda: o.find("contact_delete_error_ok_btn",
                                  name_only=True) is None,
                   desc="delete error dismissed")
        o.swipe_right_on_row("contact_row:DelPeer")
        o.tap_obj("inline_delete_confirm_btn")
        o.wait_for(lambda: not any(c["name"] == "DelPeer"
                                   for c in o.state()["contacts"]),
                   desc="contact deleted after retry")
        o.screenshot("store_fail_01_contact_retry")

        open_settings_app(o)
        o.wait_for(lambda: o.ui_state().get("screen") == "HOSTS",
                   desc="HOSTS")
        o.tap_obj("hosts_tab_device")
        # Device rename failure keeps the modal/input and old name.
        o.tap_obj("device_name_btn")
        o.open_textarea("device_name_input")
        o.backspace(len("Alice"))
        o.type_text("NewDesk")
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_device.json:write:io")
        o.tap_obj("device_name_save_btn")
        o.wait_for(lambda: o.text("device_name_error") ==
                   "Could not save device name", desc="rename error")
        assert o.ui_state()["modals"] == "1"
        assert o.device_info()["name"] == "Alice"
        assert o.text("device_name_input") == "NewDesk"
        o.tap_obj("device_name_save_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "0",
                   desc="rename retry")
        assert o.device_info()["name"] == "NewDesk"

        # Brightness release save failure restores label, slider and output.
        o.tap_obj("hosts_tab_settings")
        assert o.text("brightness_value") == "65%"
        orig = o.diag()["brightness"]
        assert orig == 65
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_device.json:write:io")
        _drag_slider(o, 65, 30, steps=8)
        o.wait_for(lambda: o.text("brightness_value") == "65%",
                   desc="brightness restored after failed save")
        d = o.diag()
        assert d["brightness"] == 65 and d["screen_level"] == 65, d
        _drag_slider(o, 65, 30, steps=8)
        saved = int(o.text("brightness_value").rstrip("%"))
        assert 28 <= saved <= 32, saved
        assert o.diag()["brightness"] == saved
        o.screenshot("store_fail_02_brightness_retry")

        # Timeout save failure reports inline and keeps the stored values.
        before = o.diag()
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_device.json:write:io")
        _tap_timeout_btn(o, "dim_timeout_btn")
        o.wait_for(lambda: o.text("timeout_status") ==
                   "Could not save timeout", desc="timeout save error")
        after = o.diag()
        assert after["screen_dim_ms"] == before["screen_dim_ms"], after
        assert after["screen_off_ms"] == before["screen_off_ms"], after
        assert "Dim after: 20 s" in (o.text("dim_timeout_btn") or "")
        _tap_timeout_btn(o, "dim_timeout_btn")
        o.wait_for(lambda: o.diag()["screen_dim_ms"] == 30000,
                   desc="timeout retry saved")
        o.screenshot("store_fail_03_timeout_retry")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)

def test_contact_add_and_kex_storage_failure_feedback():
    work = tempfile.mkdtemp(prefix="osm_ui_kex_fail_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "CA")
        assert ca.connect(pair=True), ca.last_error

        # Add Contact with an outbox persistence failure: contact rolls back,
        # the dialog stays open with a clear error, and retry succeeds.
        o.tap_obj("add_contact_btn")
        o.open_textarea("contact_name_input")
        o.type_text("QueueFail")
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_outbox.json:write:io")
        o.tap_obj("modal_ok_btn")
        o.wait_for(lambda: "key not queued" in
                   (o.text("contact_name_error") or ""),
                   desc="add contact queue error")
        assert o.ui_state()["modals"] == "1"
        st = o.state()
        assert st["contacts"] == [] and st["outbox"] == 0, st
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        o.tap_obj("modal_ok_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "KEY_EXCHANGE",
                   desc="contact added after retry")
        st = o.state()
        assert [c["name"] for c in st["contacts"]] == ["QueueFail"]
        assert st["contacts"][0]["status"] == "PENDING_SENT"
        assert st["outbox"] == 1
        step = o.text("kex_step") or ""
        assert "queued (not sent)" in step or "Sending key" in step, step

        # Resend key failure is surfaced and keeps the pending state.
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_outbox.json:write:io")
        o.tap_obj("kex_action_btn")
        o.wait_for(lambda: "Storage error - key not queued" in
                   (o.text("kex_step") or ""),
                   desc="resend key error")
        st = o.state()
        assert st["contacts"][0]["status"] == "PENDING_SENT"
        assert st["outbox"] == 1
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        o.tap_obj("kex_action_btn")
        o.wait_for(lambda: o.text("kex_step") and
                   "Storage error" not in (o.text("kex_step") or "") and
                   any(c["name"] == "QueueFail" and
                       c["status"] == "PENDING_SENT"
                       for c in o.state()["contacts"]),
                   desc="resend key retry")

        # Deliver a peer key, create a new contact from it (PENDING_RECEIVED),
        # then fail Complete Exchange's outbox save: state must stay pending.
        _, peer_pk = make_peer_keys()
        peer_b64 = base64.b64encode(peer_pk).decode()
        ca.send_message(CHAR_UUID_RX, f"OSM:KEY:{peer_b64}".encode())
        o.wait_for(lambda: o.ui_state()["screen"] == "ASSIGN_KEY" and
                   o.state()["pending"] == 1, desc="pending key screen")
        o.tap_obj("assign_new_contact_btn")
        o.open_textarea("assign_contact_name_input")
        o.type_text("DoneFail")
        o.tap_obj("assign_create_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "KEY_EXCHANGE",
                   desc="new contact key exchange")
        st = o.state()
        df = [c for c in st["contacts"] if c["name"] == "DoneFail"]
        assert len(df) == 1 and df[0]["status"] == "PENDING_RECEIVED", st
        assert "Complete Exchange" in (o.text("kex_action_btn") or "")

        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_outbox.json:write:io")
        o.tap_obj("kex_action_btn")
        o.wait_for(lambda: "Storage error - key not queued" in
                   (o.text("kex_step") or ""),
                   desc="complete exchange queue error")
        st = o.state()
        df = [c for c in st["contacts"] if c["name"] == "DoneFail"]
        assert df and df[0]["status"] == "PENDING_RECEIVED", st
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        o.tap_obj("kex_action_btn")
        o.wait_for(lambda: any(c["name"] == "DoneFail" and
                               c["status"] == "ESTABLISHED"
                               for c in o.state()["contacts"]),
                   desc="complete exchange retry")
    finally:
        if ca:
            ca.disconnect()
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


def test_unpair_and_outbox_remove_failure_feedback():
    work = tempfile.mkdtemp(prefix="osm_ui_fail_feedback_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Phone")
        assert ca.connect(pair=True), ca.last_error
        host_id = o.state()["hosts"][0]["id"]
        open_settings_app(o)
        o.tap_obj("hosts_tab_hosts")
        o.wait_for(lambda: o.find(f"host_remove:{host_id}",
                                  name_only=True) is not None,
                   desc="host row visible")

        # Unpair storage failure keeps the modal and host, and shows the error.
        o.tap_obj_scroll(f"host_remove:{host_id}")
        o.wait_for(lambda: o.ui_state()["modals"] == "1",
                   desc="unpair confirm modal")
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_hosts.json:write:io")
        o.tap_obj("host_remove_confirm_btn")
        o.wait_for(lambda: "Could not unpair" in
                   (o.text("host_remove_prompt") or ""),
                   desc="unpair storage error")
        assert len(o.state()["hosts"]) == 1
        assert o.ui_state()["modals"] == "1"
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        o.tap_obj("host_remove_confirm_btn")
        o.wait_for(lambda: len(o.state()["hosts"]) == 0,
                   desc="unpair retry")
        o.wait_for(lambda: o.ui_state()["modals"] == "0",
                   desc="unpair modal closed")

        # Outbox drop storage failure keeps the entry and modal retryable.
        _, peer_pk = make_peer_keys()
        o.cmd("CMD:ADD:Bob")
        assert o.state()["outbox"] == 1
        o.tap_obj("status_outbox_badge")
        o.wait_for(lambda: o.ui_state()["screen"] == "OUTBOX",
                   desc="outbox screen")
        o.tap_obj("outbox_remove:0")
        o.wait_for(lambda: o.ui_state()["modals"] == "1",
                   desc="outbox remove modal")
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_outbox.json:write:io")
        o.tap_obj("outbox_remove_confirm_btn")
        o.wait_for(lambda: "Could not remove" in
                   (o.text("outbox_remove_prompt") or ""),
                   desc="outbox storage error")
        assert o.state()["outbox"] == 1
        assert o.ui_state()["modals"] == "1"
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        o.tap_obj("outbox_remove_confirm_btn")
        o.wait_for(lambda: o.state()["outbox"] == 0,
                   desc="outbox remove retry")
        o.wait_for(lambda: o.ui_state()["modals"] == "0",
                   desc="outbox modal closed")
    finally:
        if ca:
            ca.disconnect()
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


def test_sd_mount_reports_internal_save_with_mirror_failure():
    work = tempfile.mkdtemp(prefix="osm_ui_sd_mirror_fail_")
    old_disable = os.environ.pop("OSM_SD_DISABLE", None)
    o = None
    try:
        o = start_ready("Alice", work_dir=work)
        _, peer_pk = make_peer_keys()
        o.cmd("CMD:ADD_CONTACT:Peer:2:" + base64.b64encode(peer_pk).decode())
        o.cmd("CMD:SEND:Peer:keep-me")
        open_settings_app(o)
        o.tap_obj("hosts_tab_device")
        o.tap_obj("sd_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "SD", desc="SD screen")
        o.tap_obj("sd_eject_btn")
        o.wait_for(lambda: "Not mounted" in (o.text("sd_state") or ""),
                   desc="card ejected")
        sd_root = os.path.join(work, "sdcard")
        mirror = os.path.join(sd_root, "osm_messages.dat")
        tmp_mirror = mirror + ".tmp"
        if os.path.isdir(tmp_mirror):
            shutil.rmtree(tmp_mirror)
        elif os.path.exists(tmp_mirror):
            os.remove(tmp_mirror)
        os.mkdir(tmp_mirror)  # block the mirror temp-file write
        o.tap_obj("sd_mount_btn")
        o.wait_for(lambda: "card mirror failed" in
                   (o.text("sd_message") or ""),
                   desc="mirror failure reported")
        assert o.state()["messages"], "internal history must remain"
        assert "Mounted" in (o.text("sd_state") or "")
    finally:
        if old_disable is None:
            os.environ.pop("OSM_SD_DISABLE", None)
        else:
            os.environ["OSM_SD_DISABLE"] = old_disable
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)

def test_pairing_and_update_prompts_ignore_held_presses_across_requests():
    work = tempfile.mkdtemp(prefix="osm_ui_prompt_press_")
    ca1 = ca2 = None
    o = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        ca1 = TcpClient(o.port, "Laptop")
        assert ca1.connect(pair=False)
        ca2 = TcpClient(o.port, "Phone")
        assert ca2.connect(pair=False)
        ca1.pair_request("Laptop")
        o.wait_for(lambda: o.text("pair_host_name") == "Laptop" and
                   o.find("pair_approve_btn", name_only=True) is not None,
                   desc="first pairing prompt")
        ca2.pair_request("Phone")
        o.wait_for(lambda: any(h["name"] == "Phone" for h in
                               o.state()["hosts"]) or True, timeout=0.1)
        # Hold Approve on Laptop, then drop Laptop; Phone replaces the prompt.
        rect = o.find("pair_approve_btn", name_only=True)
        o.touch_down(rect["cx"], rect["cy"])
        ca1.disconnect()
        ca1 = None
        o.wait_for(lambda: o.text("pair_host_name") == "Phone",
                   desc="second pairing prompt replaces first")
        o.touch_up()
        time.sleep(0.25)
        assert o.state()["hosts"] == [], "released press approved Phone"
        assert o.text("pair_host_name") == "Phone"
        assert o.find("pair_approve_btn", name_only=True) is not None
        # A fresh press on the replacement prompt approves Phone normally.
        o.tap_obj("pair_approve_btn")
        assert ca2._wait_auth(b"OSM:PAIR_OK2:", 4.0)
        assert len(o.state()["hosts"]) == 1

        # Build two valid update packages.
        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if os.path.join(repo, "tools") not in sys.path:
            sys.path.insert(0, os.path.join(repo, "tools"))
        import osm_dev.fw_pack as fw

        def make_image(version):
            size = 4096
            img = bytearray(size)
            img[0] = 0xE9
            struct.pack_into("<I", img, 32, 0xABCD5432)
            v = version.encode("ascii")
            img[48:48 + len(v)] = v
            p = b"osm_firmware"
            img[80:80 + len(p)] = p
            return bytes(img)

        seed = fw._read_key_text(fw.DEV_KEY_FILE.read_text())
        sec = fw._read_security_version()
        blob_a = fw.build_package(make_image("0.2.1"), version="0.2.1",
                                  build="pressA", board="es3c35p",
                                  seed=seed, secure_version=sec)
        blob_b = fw.build_package(make_image("0.2.2"), version="0.2.2",
                                  build="pressB", board="es3c35p",
                                  seed=seed, secure_version=sec)

        ca2.send_message(CHAR_UUID_RX,
                         b"OSM:FW_BEGIN:" + fw.header_b64url(blob_a).encode())
        o.wait_for(lambda: o.text("update_version") == "New: v0.2.1" and
                   o.find("update_install_btn", name_only=True) is not None,
                   desc="first update prompt")
        rect = o.find("update_install_btn", name_only=True)
        o.touch_down(rect["cx"], rect["cy"])
        # Cancel request A from the host while the Install press is held, then
        # present request B on the same modal button.
        ca2.send_message(CHAR_UUID_RX, b"OSM:FW_ABORT")
        ca2.poll_until(lambda ms: any(
            d.startswith(b"OSM:FW_DENIED:cancelled") for _, d in ms),
            timeout=3)
        ca2.send_message(CHAR_UUID_RX,
                         b"OSM:FW_BEGIN:" + fw.header_b64url(blob_b).encode())
        o.wait_for(lambda: o.text("update_version") == "New: v0.2.2",
                   desc="replacement update prompt")
        o.touch_up()
        time.sleep(0.3)
        assert o.text("update_version") == "New: v0.2.2"
        assert o.text("update_install_btn") == "Install"
        early = [d for _, d in ca2.poll(0.2)
                 if d.startswith((b"OSM:FW_STATUS:preparing",
                                  b"OSM:FW_READY:"))]
        assert not early, early
        # A fresh tap approves request B.
        o.tap_obj("update_install_btn")
        got = ca2.poll_until(lambda ms: any(
            d.startswith(b"OSM:FW_STATUS:preparing") or
            d.startswith(b"OSM:FW_READY:") for _, d in ms), timeout=3)
        assert any(d.startswith((b"OSM:FW_STATUS:preparing",
                                 b"OSM:FW_READY:")) for _, d in got), got
        ca2.send_message(CHAR_UUID_RX, b"OSM:FW_ABORT")
    finally:
        for ca in (ca1, ca2):
            if ca:
                try:
                    ca.disconnect()
                except Exception:
                    pass
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)

def test_sd_format_never_follows_symlinks_and_reports_failures():
    work = tempfile.mkdtemp(prefix="osm_ui_sd_symlink_")
    old_disable = os.environ.pop("OSM_SD_DISABLE", None)
    old_root = os.environ.get("OSM_SD_ROOT")
    o = None
    ro_dir = None
    try:
        dev = os.path.join(work, "dev")
        os.makedirs(dev, exist_ok=True)
        card = os.path.join(work, "card")
        victim = os.path.join(work, "victim")
        os.makedirs(card)
        os.makedirs(victim)
        keep = os.path.join(victim, "keep.txt")
        with open(keep, "w") as f:
            f.write("do not delete")
        os.symlink("../victim", os.path.join(card, "escape"))
        os.symlink(".", os.path.join(card, "self"))
        os.environ["OSM_SD_ROOT"] = card

        o = start_ready("Alice", work_dir=dev)
        open_settings_app(o)
        o.tap_obj("hosts_tab_device")
        o.tap_obj("sd_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "SD", desc="SD screen")
        assert "Mounted" in (o.text("sd_state") or "")
        o.tap_obj("sd_format_btn")
        o.tap_obj("sd_format_confirm_btn")
        o.wait_for(lambda: "formatted" in (o.text("sd_message") or ""),
                   desc="format success")
        assert os.path.exists(keep), "format followed symlink outside card"
        assert not os.path.lexists(os.path.join(card, "escape"))
        assert not os.path.lexists(os.path.join(card, "self"))

        if os.geteuid() != 0:
            # A directory whose contents cannot be removed must fail format
            # rather than report success with stale files left behind.
            ro_dir = os.path.join(card, "locked")
            os.makedirs(ro_dir)
            stale = os.path.join(ro_dir, "stale.bin")
            with open(stale, "w") as f:
                f.write("x")
            os.chmod(ro_dir, 0o555)
            o.tap_obj("sd_format_btn")
            o.tap_obj("sd_format_confirm_btn")
            o.wait_for(lambda: "failed" in
                       (o.text("sd_message") or "").lower(),
                       desc="format failure reported")
            assert os.path.exists(stale), "failed format removed protected file"
    finally:
        if ro_dir and os.path.isdir(ro_dir):
            os.chmod(ro_dir, 0o755)
        if old_disable is None:
            os.environ.pop("OSM_SD_DISABLE", None)
        else:
            os.environ["OSM_SD_DISABLE"] = old_disable
        if old_root is None:
            os.environ.pop("OSM_SD_ROOT", None)
        else:
            os.environ["OSM_SD_ROOT"] = old_root
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)

def test_auth_req_clears_orphaned_pairing_prompt():
    work = tempfile.mkdtemp(prefix="osm_ui_auth_pair_clear_")
    ca1 = ca2 = None
    o = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        ca1 = TcpClient(o.port, "Laptop")
        ca2 = TcpClient(o.port, "Phone")
        assert ca1.connect(pair=False) and ca2.connect(pair=False)
        ca1.pair_request("Laptop")
        o.wait_for(lambda: o.text("pair_host_name") == "Laptop" and
                   o.find("pair_approve_btn", name_only=True) is not None,
                   desc="Laptop pair prompt")
        ca2.pair_request("Phone")
        # The same connection switches from PAIR2 to AUTH_REQ (unknown host):
        # the stale Laptop prompt must close/advance to the queued Phone one.
        ca1.send_message(
            CHAR_UUID_RX,
            f"OSM:AUTH_REQ:unknown-host-1234:{b64url_encode('Laptop')}".encode())
        o.wait_for(lambda: o.text("pair_host_name") == "Phone",
                   desc="prompt advanced to queued Phone request")
        assert o.find("pair_approve_btn", name_only=True) is not None
        assert o.state()["hosts"] == []
        o.tap_obj("pair_approve_btn")
        assert ca2._wait_auth(b"OSM:PAIR_OK2:", 4.0)
        assert [h["name"] for h in o.state()["hosts"]] == ["Phone"]
    finally:
        for ca in (ca1, ca2):
            if ca:
                try:
                    ca.disconnect()
                except Exception:
                    pass
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)



def test_time_screen_wake_preserves_unsaved_edits(monkeypatch):
    """Waking the display refreshes live chrome but must not reload/clear
    unsaved Date & Time fields or the AM/PM toggle."""
    monkeypatch.setenv("OSM_SCREEN_POWER", "1")
    monkeypatch.setenv("OSM_SCREEN_DIM_MS", "1000")
    monkeypatch.setenv("OSM_SCREEN_OFF_MS", "2000")
    work = tempfile.mkdtemp(prefix="osm_ui_time_wake_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, open_contacts=False)
        o.tap_obj("home_app_time")
        o.wait_for(lambda: o.ui_state().get("screen") == "TIME",
                   desc="TIME from Home tile")
        original_ampm = o.text("time_ampm_btn")
        toggled = "PM" if original_ampm == "AM" else "AM"
        o.open_textarea("time_input")
        o.backspace(5)
        o.type_text("7:45")
        o.tap_obj("time_ampm_btn")
        assert o.text("time_ampm_btn") == toggled
        # Let the screen power off with the unsaved edit in place.
        o.wait_for(lambda: o.diag()["screen"] == "off", timeout=6.0,
                   desc="screen off with unsaved Date & Time edit")
        o.tap(160, 120)  # consumed by the wake overlay
        o.wait_for(lambda: o.diag()["screen"] == "on", timeout=2.0,
                   desc="wake from off")
        assert o.ui_state()["screen"] == "TIME"
        assert o.text("time_input") == "7:45", o.text("time_input")
        assert o.text("time_ampm_btn") == toggled
        assert o.text("date_input") != ""
        o.screenshot("time_wake_01_dirty_preserved")
    finally:
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


def test_conversation_delete_storage_failure_feedback_visible():
    work = tempfile.mkdtemp(prefix="osm_ui_del_fail_feedback_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work)
        _, peer_pk = make_peer_keys()
        o.cmd(f"CMD:ADD_CONTACT:Bob:2:{base64.b64encode(peer_pk).decode()}")
        o.cmd("CMD:SEND:Bob:first message")
        o.cmd("CMD:SEND:Bob:second message")
        o.tap_obj("contact_name:Bob")
        assert o.ui_state()["screen"] == "CONVERSATION"

        # Failed message delete keeps the message and leaves visible feedback.
        o.tap_obj("first message", name_only=False)
        assert o.ui_state()["modals"] == "1"
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_messages.json:write:io")
        o.tap_obj("msg_delete_btn")
        o.wait_for(lambda: o.find("conversation_feedback", name_only=True),
                   desc="message delete failure feedback visible")
        assert "Storage error" in (o.text("conversation_feedback") or "")
        assert len(o.state()["messages"]) == 2
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")

        # Failed thread delete likewise surfaces feedback and preserves data.
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_messages.json:write:io")
        o.tap_obj("delete_thread_btn")
        o.tap_obj("thread_delete_btn")
        o.wait_for(lambda: o.find("conversation_feedback", name_only=True),
                   desc="thread delete failure feedback visible")
        assert "Storage error" in (o.text("conversation_feedback") or "")
        assert len(o.state()["messages"]) == 2
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        o.screenshot("del_fail_01_feedback")
    finally:
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


def test_contact_add_rollback_reload_refreshes_visible_list():
    work = tempfile.mkdtemp(prefix="osm_ui_add_rollback_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work)
        o.tap_obj("add_contact_btn")
        o.open_textarea("contact_name_input")
        o.type_text("RollbackKeep")
        # Outbox save fails first, then the contact rollback delete save fails
        # too (skip the initial successful contacts save): contacts_load()
        # restores the just-saved contact and the visible list must match.
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_outbox.json:write:io")
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_contacts.json:write:io:1:1")
        o.tap_obj("modal_ok_btn")
        o.wait_for(lambda: "key not queued" in
                   (o.text("contact_name_error") or ""),
                   desc="add contact queue error after rollback save failure")
        st = o.state()
        assert [c["name"] for c in st["contacts"]] == ["RollbackKeep"], st
        assert o.ui_state()["modals"] == "1"
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        o.tap_obj("modal_cancel_btn")
        o.wait_for(lambda: o.find("contact_row:RollbackKeep",
                                  name_only=True),
                   desc="restored contact visible in list")
        o.screenshot("contacts_rollback_01_visible")
    finally:
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


def test_incoming_pending_key_preserves_dirty_time_edit():
    work = tempfile.mkdtemp(prefix="osm_ui_key_time_dirty_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "CA")
        assert ca.connect(pair=True), ca.last_error
        o.tap_obj("status_clock_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "TIME",
                   desc="open Date & Time")
        o.open_textarea("time_input")
        old = o.text("time_input") or ""
        o.backspace(len(old))
        o.type_text("9:45")
        # Enter dismisses the keyboard while the edit remains dirty.
        o.press_enter()
        o.wait_for(lambda: o.ui_state()["keyboard"] == "0",
                   desc="keyboard hidden with dirty edit")
        assert o.ui_state()["screen"] == "TIME"
        assert o.text("time_input") == "9:45"

        _, key = make_peer_keys()
        key_b64 = base64.b64encode(key).decode()
        ca.send_message(CHAR_UUID_RX, f"OSM:KEY:{key_b64}".encode())
        o.wait_for(lambda: o.state()["pending"] == 1,
                   desc="pending key queued while TIME dirty")
        assert o.ui_state()["screen"] == "TIME"
        assert o.text("time_input") == "9:45"
        assert o.find("pending_keys_badge", name_only=True)
        # Explicit navigation opens Assign Key and keeps the queued key.
        o.tap_obj("pending_keys_badge")
        o.wait_for(lambda: o.ui_state()["screen"] == "ASSIGN_KEY",
                   desc="badge opens Assign Key from TIME")
        assert o.state()["pending_keys"] == [key_b64]
    finally:
        if ca:
            ca.disconnect()
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_assign_key_contact_rollback_save_failure_fails_closed():
    work = tempfile.mkdtemp(prefix="osm_ui_assign_rollback_fail_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "CA")
        assert ca.connect(pair=True), ca.last_error
        assert any(l.startswith("CMD:OK:add:RollFail")
                   for l in o.cmd("CMD:ADD:RollFail"))
        _, key = make_peer_keys()
        key_b64 = base64.b64encode(key).decode()
        ca.send_message(CHAR_UUID_RX, f"OSM:KEY:{key_b64}".encode())
        o.wait_for(lambda: o.state()["pending"] == 1, desc="pending key")
        o.wait_for(lambda: o.ui_state()["screen"] == "ASSIGN_KEY",
                   desc="Assign Key screen")
        # Pending-key removal save fails, and the compensating contact save
        # also fails (skip the initial successful contact save).
        assert any(l.startswith("CMD:OK:test_fail_storage") for l in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_pending_keys.json:write:io"))
        assert any(l.startswith("CMD:OK:test_fail_storage") for l in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_contacts.json:write:io:1:1"))
        o.tap_obj("assign:RollFail")
        o.wait_for(lambda: o.ui_state().get("screen") == "LOCK",
                   timeout=5.0, desc="assign rollback fail-closed")
        ls = o.cmd("CMD:LOCK_STATE")
        assert any("locked=1" in l for l in ls), ls
        rec = o.cmd("CMD:RECOVERY_STATE")
        assert any("available=1" in l and "storage=1" in l for l in rec), rec
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
    finally:
        if ca:
            ca.disconnect()
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_send_rollback_save_failure_fails_closed():
    work = tempfile.mkdtemp(prefix="osm_ui_send_rollback_fail_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work)
        _, peer_pk = make_peer_keys()
        assert o.cmd("CMD:ADD_CONTACT:Bob:2:" +
                     base64.b64encode(peer_pk).decode())[0].startswith(
                         "CMD:OK:")
        o.tap_obj("contact_name:Bob")
        o.wait_for(lambda: o.ui_state()["screen"] == "CONVERSATION",
                   desc="open conversation")
        o.open_textarea("reply_input")
        o.type_text("ghost message")

        # The outbox write fails and the message-history rollback write also
        # fails (skip the initial successful history write). The sent bubble
        # would otherwise reappear after a reboot, so the device must fail
        # closed into the recovery lock screen.
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_outbox.json:write:io:0:100000")
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_messages.json:write:io:1:100000")
        o.tap_obj("send_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "LOCK",
                   timeout=5.0, desc="fail-closed lock screen")
        ls = o.cmd("CMD:LOCK_STATE")
        assert any("locked=1" in l for l in ls), ls
        rec = o.cmd("CMD:RECOVERY_STATE")
        assert any("available=1" in l and "storage=1" in l for l in rec), rec
        st = o.state()
        assert st["messages"] == [] and st["contacts"] == [], st
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
    finally:
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


def test_contact_rename_outbox_rollback_failure_fails_closed():
    work = tempfile.mkdtemp(prefix="osm_ui_rename_rollback_fail_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work)
        _, peer_pk = make_peer_keys()
        assert o.cmd("CMD:ADD_CONTACT:Bob:2:" +
                     base64.b64encode(peer_pk).decode())[0].startswith(
                         "CMD:OK:")
        assert o.cmd("CMD:SEND:Bob:queued under old name")[0].startswith(
            "CMD:OK:")
        assert o.state()["outbox"] == 1

        o.long_press_obj("contact_row:Bob")
        assert o.ui_state()["modals"] == "1"
        o.open_textarea("rename_name_input")
        o.backspace(3)
        o.type_text("Bobby")
        # contacts_save fails, then the outbox rollback save fails (skip the
        # successful rename outbox save). On-disk contact stays Bob while the
        # outbox rollback could not be persisted, so fail closed.
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_contacts.json:write:io:0:1")
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_outbox.json:write:io:1:100000")
        o.tap_obj("modal_ok_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "LOCK",
                   timeout=5.0, desc="fail-closed lock screen")
        ls = o.cmd("CMD:LOCK_STATE")
        assert any("locked=1" in l for l in ls), ls
        rec = o.cmd("CMD:RECOVERY_STATE")
        assert any("available=1" in l and "storage=1" in l for l in rec), rec
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
    finally:
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


def test_assign_key_dismiss_rollback_and_frees_queue_slot():
    work = tempfile.mkdtemp(prefix="osm_ui_assign_dismiss_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "CA")
        assert ca.connect(pair=True), ca.last_error

        _, key1 = make_peer_keys()
        key1_b64 = base64.b64encode(key1).decode()
        ca.send_message(CHAR_UUID_RX, f"OSM:KEY:{key1_b64}".encode())
        o.wait_for(lambda: o.state()["pending"] == 1, desc="first pending key")
        assert o.ui_state()["screen"] == "ASSIGN_KEY"

        # A failed dismissal save rolls back and shows a storage error.
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_pending_keys.json:write:io")
        o.tap_obj("assign_dismiss_btn")
        o.wait_for(lambda: "Storage error" in (o.text("assign_info") or ""),
                   desc="dismiss storage error")
        st = o.state()
        assert st["pending_keys"] == [key1_b64], st
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")

        # Dismissing the only pending key removes it and returns to Contacts.
        o.tap_obj("assign_dismiss_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "CONTACTS",
                   desc="contacts after dismissing last key")
        st = o.state()
        assert st["pending"] == 0 and st["pending_keys"] == [], st
        assert o.find("pending_keys_badge", name_only=True) is None

        # Fill the queue to 8, dismiss one, and verify a ninth key is accepted.
        keys = []
        for i in range(8):
            _, pk = make_peer_keys()
            keys.append(base64.b64encode(pk).decode())
            ca.send_message(CHAR_UUID_RX, f"OSM:KEY:{keys[-1]}".encode())
            o.wait_for(lambda n=i + 1: o.state()["pending"] == n,
                       desc=f"pending key {i + 1}")
        o.wait_for(lambda: o.ui_state()["screen"] == "ASSIGN_KEY",
                   desc="ASSIGN_KEY full")
        assert "Pending key queue full (8/8)" in (o.text("assign_info") or "")
        assert o.find("assign_dismiss_btn", name_only=True)
        o.tap_obj("assign_dismiss_btn")
        o.wait_for(lambda: o.state()["pending"] == 7,
                   desc="dismissed one pending key")
        st = o.state()
        assert st["pending_keys"] == keys[1:], st
        assert "7/8" in (o.text("assign_info") or "")

        _, key9 = make_peer_keys()
        key9_b64 = base64.b64encode(key9).decode()
        ca.send_message(CHAR_UUID_RX, f"OSM:KEY:{key9_b64}".encode())
        o.wait_for(lambda: o.state()["pending"] == 8,
                   desc="ninth key accepted after dismissal")
        st = o.state()
        assert key9_b64 in st["pending_keys"], st
        o.screenshot("assign_dismiss_01_refilled")
    finally:
        if ca:
            ca.disconnect()
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)


def test_pending_key_in_locked_inbox_opens_assign_key_on_unlock():
    work = tempfile.mkdtemp(prefix="osm_ui_lock_inbox_key_")
    o = o2 = None
    try:
        o = start_ready("Alice", work_dir=work, open_contacts=False)
        _, peer_pk = make_peer_keys()
        peer_b64 = base64.b64encode(peer_pk).decode()
        raw = ('[\n  {"env":"OSM:KEY:' + peer_b64 +
               '","host":"host-12345678","ts":1}\n]\n').encode()
        assert any(l.startswith("CMD:OK:lock") for l in o.cmd("CMD:LOCK"))
        assert any(l.startswith("CMD:OK:test_write") for l in
                   o.cmd("CMD:TEST_WRITE:data_locked_inbox.json:" +
                         b64url_encode(raw)))
        o.p.kill()
        o.p.wait()
        o.stop()
        o = None

        o2 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        o2.wait_for(lambda: o2.ui_state().get("screen") == "LOCK",
                    desc="locked boot with inbox key")
        assert o2.state()["inbox"] == 1
        o2.open_textarea("lock_pin_input")
        o2.type_text("123456")
        o2.tap_obj("unlock_btn")
        o2.wait_for(lambda: o2.ui_state().get("screen") == "ASSIGN_KEY",
                    desc="locked inbox key opens Assign Key after unlock")
        st = o2.state()
        assert st["pending_keys"] == [peer_b64], st
        assert st["inbox"] == 0, st
        assert o2.find("assign_new_contact_btn", name_only=True) is not None
    finally:
        _cleanup(o, o2)
        shutil.rmtree(work, ignore_errors=True)


def test_complete_exchange_saves_contact_before_queueing_and_rolls_back():
    work = tempfile.mkdtemp(prefix="osm_ui_kex_order_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "CA")
        assert ca.connect(pair=True), ca.last_error
        _, peer_pk = make_peer_keys()
        peer_b64 = base64.b64encode(peer_pk).decode()
        ca.send_message(CHAR_UUID_RX, f"OSM:KEY:{peer_b64}".encode())
        o.wait_for(lambda: o.ui_state()["screen"] == "ASSIGN_KEY" and
                   o.state()["pending"] == 1, desc="pending key screen")
        o.tap_obj("assign_new_contact_btn")
        o.open_textarea("assign_contact_name_input")
        o.type_text("Ordered")
        o.tap_obj("assign_create_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "KEY_EXCHANGE",
                   desc="new contact key exchange")
        st = o.state()
        oc = [c for c in st["contacts"] if c["name"] == "Ordered"]
        assert len(oc) == 1 and oc[0]["status"] == "PENDING_RECEIVED", st
        assert st["outbox"] == 0, st

        # If saving ESTABLISHED fails, no key envelope may be queued first.
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_contacts.json:write:io")
        o.tap_obj("kex_action_btn")
        o.wait_for(lambda: "Storage error - exchange not saved" in
                   (o.text("kex_step") or ""),
                   desc="contact save failure feedback")
        st = o.state()
        oc = [c for c in st["contacts"] if c["name"] == "Ordered"]
        assert oc and oc[0]["status"] == "PENDING_RECEIVED", st
        assert st["outbox"] == 0, st
        leaked = [d for _, d in ca.poll(timeout=0.3)
                  if d.startswith(b"OSM:KEY:")]
        assert not leaked, leaked
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")

        # If the key envelope save fails after the contact save, the contact
        # is rolled back to PENDING_RECEIVED instead of staying established.
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_outbox.json:write:io")
        o.tap_obj("kex_action_btn")
        o.wait_for(lambda: "Storage error - key not queued" in
                   (o.text("kex_step") or ""),
                   desc="outbox save failure feedback")
        st = o.state()
        oc = [c for c in st["contacts"] if c["name"] == "Ordered"]
        assert oc and oc[0]["status"] == "PENDING_RECEIVED", st
        assert st["outbox"] == 0, st
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")

        # If both the queue save and the contact rollback save fail, the app
        # fails closed instead of leaving an inconsistent established state.
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_outbox.json:write:io")
        assert "CMD:OK:test_fail_storage" in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_contacts.json:write:io:1:1")
        o.tap_obj("kex_action_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "LOCK",
                   desc="complete exchange rollback failure fails closed")
        ls = o.cmd("CMD:LOCK_STATE")
        assert any("locked=1" in l for l in ls), ls
        rec = o.cmd("CMD:RECOVERY_STATE")
        assert any("available=1" in l and "storage=1" in l for l in rec), rec
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
    finally:
        if ca:
            try:
                ca.disconnect()
            except Exception:
                pass
        _cleanup(o)
        shutil.rmtree(work, ignore_errors=True)
