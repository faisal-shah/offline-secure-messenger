"""Helpers for password-manager touch tests and simulator HID commands."""

import base64
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from osm_touch_helpers import (  # noqa: E402,F401
    PIN_SETUP, OsmProc, b64url_decode, b64url_encode, complete_pin_setup,
    start_ready, swipe_home, unlock_via_ui,
)


def open_password_manager(o):
    """Return Home via the bottom-edge swipe and open the Passwords tile."""
    swipe_home(o)
    o.tap_obj("home_app_passwords")
    o.wait_for(lambda: o.ui_state()["screen"] == "PASSWORDS",
               desc="PASSWORDS screen from home tile")


def create_entry(o, title):
    """Create a new empty entry and land in its view screen."""
    o.tap_obj("pm_add_entry_btn")
    o.open_textarea("pm_new_title_input")
    o.type_text(title)
    o.tap_obj("pm_new_save_btn")
    assert o.ui_state()["screen"] == "PM_ENTRY", o.ui_state()
    assert o.ui_state()["modals"] == "0"
    assert o.text("pm_entry_title") == title
    return o


def enter_edit_mode(o):
    assert o.find("pm_edit_btn", name_only=True)
    assert o.find("pm_done_btn", name_only=True) is None
    o.tap_obj("pm_edit_btn")
    assert o.find("pm_done_btn", name_only=True)
    assert o.find("pm_edit_btn", name_only=True) is None
    assert o.find("pm_add_field_btn", name_only=True)


def leave_edit_mode(o):
    assert o.find("pm_done_btn", name_only=True)
    o.tap_obj("pm_done_btn")
    assert o.find("pm_edit_btn", name_only=True)
    assert o.find("pm_done_btn", name_only=True) is None
    assert o.find("pm_add_field_btn", name_only=True) is None


def add_field(o, type_btn, value, question=None, save=True):
    """In edit mode: Add field -> type picker -> field editor -> save."""
    o.tap_obj("pm_add_field_btn")
    o.tap_obj(type_btn)
    assert o.ui_state()["modals"] == "1"
    if question is not None:
        o.open_textarea("pm_field_question_input")
        o.type_text(question)
    o.open_textarea("pm_field_value_input")
    o.type_text(value)
    if save:
        o.tap_obj("pm_field_save_btn")
        assert o.ui_state()["modals"] == "0", o.ui_state()
        assert o.ui_state()["keyboard"] == "0", o.ui_state()


def ensure_visible(o, name, top=112, bottom=476, max_swipes=12):
    """Scroll the PM entry list until the named widget is fully visible."""
    r = o.find(name, name_only=True)
    assert r, f"widget not found: {name}"
    for _ in range(max_swipes):
        if r["y1"] >= top and r["y2"] <= bottom:
            return r
        if r["y1"] < top:
            o.swipe(160, 220, 160, 360, steps=8)
        else:
            o.swipe(160, 420, 160, 280, steps=8)
        time.sleep(0.18)  # let LVGL scroll momentum settle before tapping
        r = o.find(name, name_only=True)
        assert r, f"widget disappeared while scrolling: {name}"
    assert r["y1"] >= top and r["y2"] <= bottom, (name, r)
    return r


def tap_visible(o, name):
    r = ensure_visible(o, name)
    o.tap(r["cx"], r["cy"])
    return r


def long_press_field(o, idx, use_send=False):
    name = f"pm_field_send:{idx}" if use_send else f"pm_field_row:{idx}"
    ensure_visible(o, name)
    o.long_press_obj(name)


def _parse_kv_line(lines, marker):
    for line in lines:
        if marker in line:
            body = line.split(marker, 1)[1]
            out = {}
            for item in body.split(","):
                if "=" in item:
                    k, v = item.split("=", 1)
                    out[k] = v
            return out
    raise AssertionError(f"missing {marker} in {lines!r}")


def pm_state(o):
    d = _parse_kv_line(o.cmd("CMD:PM_STATE"), "pm_state:")
    return {
        "entries": int(d["entries"]),
        "fields": int(d["fields"]),
        "locked": d["locked"] == "1",
        "vault": d["vault"] == "1",
    }


def hid_state(o):
    d = _parse_kv_line(o.cmd("CMD:HID_STATE"), "hid_state:")
    raw = d.get("typed_b64", "")
    pad = "=" * ((4 - len(raw) % 4) % 4)
    typed = base64.urlsafe_b64decode(raw + pad).decode()
    return {
        "available": d["available"] == "1",
        "sink": d["sink"],
        "count": int(d["count"]),
        "typed": typed,
        "len": int(d["len"]),
    }


def pm_ram_contains(o, text):
    """Return True if the exact UTF-8 bytes still exist in PM RAM."""
    raw = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    for line in o.cmd(f"CMD:PM_RAM_CONTAINS:{encoded}"):
        if line.startswith("CMD:OK:pm_ram_contains:"):
            return line.endswith(":1")
    raise AssertionError(f"unexpected PM_RAM_CONTAINS response for {text!r}")
