# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pynacl",
#     "pytest",
#     "pillow",
# ]
# ///
"""Touch-driven Password Manager UI tests (320x480 simulator).

Covers entry create/edit/delete, all typed fields, view/edit mode
transitions, rename/delete, persistence across process reload, and HID
keyboard long-press sending with exact typed-text verification plus the
no-keyboard feedback path.
"""
import base64
import json
import os
import shutil
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from osm_touch_helpers import (  # noqa: E402
    OsmProc, make_peer_keys, start_ready, unlock_via_ui,
)
from pm_test_helpers import (  # noqa: E402
    add_field, create_entry, enter_edit_mode, hid_state, leave_edit_mode,
    long_press_field, open_password_manager, pm_ram_contains, pm_state,
    tap_visible,
)


def test_password_manager_entries_fields_view_edit_and_persistence():
    work = tempfile.mkdtemp(prefix="osm_ui_pm_crud_")
    o = o2 = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        open_password_manager(o)
        assert o.find("pm_empty", name_only=True)
        assert o.find("pm_entry_row:1", name_only=True) is None
        assert pm_state(o) == {
            "entries": 0, "fields": 0, "locked": False, "vault": True,
        }
        o.screenshot("pm_01_empty_list")

        # New-entry modal validation and cancel.
        o.tap_obj("pm_add_entry_btn")
        assert o.ui_state()["modals"] == "1"
        o.tap_obj("pm_new_save_btn")
        assert o.ui_state()["modals"] == "1"
        assert "1-47" in (o.text("pm_new_title_error") or "")
        o.tap_obj("pm_new_cancel_btn")
        assert o.ui_state()["modals"] == "0"

        # Entry starts empty in view mode with an Edit action.
        create_entry(o, "Bank")
        assert o.find("pm_view_empty", name_only=True)
        assert o.text("pm_send_status").startswith("Long-press")
        assert o.find("pm_edit_btn", name_only=True)
        assert o.find("pm_done_btn", name_only=True) is None
        assert o.find("pm_add_field_btn", name_only=True) is None
        assert o.find("pm_rename_entry_btn", name_only=True) is None
        o.screenshot("pm_02_entry_view_empty")

        # Edit mode exposes add/rename/delete controls.
        enter_edit_mode(o)
        assert o.find("pm_edit_empty", name_only=True)
        assert o.find("pm_rename_entry_btn", name_only=True)
        assert o.find("pm_delete_entry_btn", name_only=True)
        o.screenshot("pm_03_entry_edit_empty")

        # Type picker cancel adds nothing; empty field editor rejects.
        o.tap_obj("pm_add_field_btn")
        assert o.ui_state()["modals"] == "1"
        o.tap_obj("pm_type_cancel_btn")
        assert o.ui_state()["modals"] == "0"
        o.tap_obj("pm_add_field_btn")
        o.tap_obj("pm_type_email_btn")
        assert o.ui_state()["modals"] == "1"
        assert o.find("pm_field_question_input", name_only=True) is None
        o.open_textarea("pm_field_value_input")
        o.screenshot("pm_04_field_editor_keyboard")
        o.tap_obj("pm_field_save_btn")
        assert o.ui_state()["modals"] == "1"
        assert "Enter a value" in (o.text("pm_field_error") or "")
        o.tap_obj("pm_field_cancel_btn")
        assert o.ui_state()["modals"] == "0"
        assert pm_state(o)["fields"] == 0

        # Add one field of every required type.
        add_field(o, "pm_type_email_btn", "me@example.com")
        add_field(o, "pm_type_username_btn", "alice")
        add_field(o, "pm_type_password_btn", "p@ss w0rd")
        add_field(o, "pm_type_pin_btn", "1234")
        add_field(o, "pm_type_security_question_btn", "Blue",
                  question="Fav color")
        add_field(o, "pm_type_note_btn", "Drawer key")
        assert pm_state(o) == {
            "entries": 1, "fields": 6, "locked": False, "vault": True,
        }
        assert o.text("pm_entry_meta") == "6 fields"
        assert o.text("pm_edit_field_type:0") == "Email address"
        assert o.text("pm_edit_field_type:4") == "Security question"
        assert o.text("pm_edit_field_question:4") == "Fav color"
        assert o.text("pm_edit_field_value:4") == "Blue"

        # Edit password: reject empty, then save new value.
        tap_visible(o, "pm_field_edit:2")
        assert o.ui_state()["modals"] == "1"
        assert o.text("pm_field_value_input") == "p@ss w0rd"
        o.open_textarea("pm_field_value_input")
        o.backspace(len("p@ss w0rd"))
        o.tap_obj("pm_field_save_btn")
        assert o.ui_state()["modals"] == "1"
        assert "Enter a value" in (o.text("pm_field_error") or "")
        o.open_textarea("pm_field_value_input")
        o.type_text("n3w pass")
        o.tap_obj("pm_field_save_btn")
        assert o.ui_state()["modals"] == "0"
        assert o.text("pm_edit_field_value:2") == "n3w pass"

        # Edit security question: both question and answer inputs work.
        tap_visible(o, "pm_field_edit:4")
        assert o.ui_state()["modals"] == "1"
        assert o.text("pm_field_question_input") == "Fav color"
        assert o.text("pm_field_value_input") == "Blue"
        o.open_textarea("pm_field_question_input")
        o.screenshot("pm_05_security_question_editor")
        o.open_textarea("pm_field_value_input")
        o.backspace(len("Blue"))
        o.type_text("Green")
        o.tap_obj("pm_field_save_btn")
        assert o.ui_state()["modals"] == "0"
        assert o.text("pm_edit_field_question:4") == "Fav color"
        assert o.text("pm_edit_field_value:4") == "Green"

        # Delete a field (note at index 5).
        tap_visible(o, "pm_field_delete:5")
        assert pm_state(o)["fields"] == 5
        assert o.text("pm_entry_meta") == "5 fields"
        assert o.find("pm_edit_field_type:5", name_only=True) is None

        # Rename entry: validation then save.
        o.tap_obj("pm_rename_entry_btn")
        assert o.ui_state()["modals"] == "1"
        assert o.text("pm_rename_input") == "Bank"
        o.open_textarea("pm_rename_input")
        o.backspace(len("Bank"))
        o.tap_obj("pm_rename_save_btn")
        assert o.ui_state()["modals"] == "1"
        assert "1-47" in (o.text("pm_rename_error") or "")
        o.open_textarea("pm_rename_input")
        o.type_text("Bank Accounts")
        o.tap_obj("pm_rename_save_btn")
        assert o.ui_state()["modals"] == "0"
        assert o.text("pm_entry_title") == "Bank Accounts"

        # Back to view mode displays all existing fields.
        leave_edit_mode(o)
        assert o.find("pm_view_empty", name_only=True) is None
        assert o.text("pm_entry_meta") == "5 fields"
        assert o.text("pm_field_type:0") == "Email address"
        assert o.text("pm_field_value:0") == "me@example.com"
        assert o.text("pm_field_type:1") == "Username"
        assert o.text("pm_field_value:1") == "alice"
        assert o.text("pm_field_type:2") == "Password"
        assert o.text("pm_field_value:2") == "n3w pass"
        assert o.text("pm_field_type:3") == "PIN code"
        assert o.text("pm_field_value:3") == "1234"
        assert o.text("pm_field_type:4") == "Security question"
        assert o.text("pm_field_question:4") == "Fav color"
        assert o.text("pm_field_value:4") == "Green"
        o.screenshot("pm_06_entry_view_fields")

        # Restart: entry and values persist encrypted across reload.
        o.stop()
        o = None
        o2 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        assert o2.ui_state()["screen"] == "LOCK"
        unlock_via_ui(o2)
        assert pm_state(o2) == {
            "entries": 1, "fields": 5, "locked": False, "vault": True,
        }
        open_password_manager(o2)
        assert o2.find("pm_empty", name_only=True) is None
        assert o2.text("pm_entry_title:1") == "Bank Accounts"
        assert o2.text("pm_entry_meta:1") == "5 fields"
        o2.screenshot("pm_07_list_persisted")
        o2.tap_obj("pm_entry_row:1")
        assert o2.ui_state()["screen"] == "PM_ENTRY"
        assert o2.find("pm_edit_btn", name_only=True)
        assert o2.text("pm_entry_title") == "Bank Accounts"
        assert o2.text("pm_field_value:0") == "me@example.com"
        assert o2.text("pm_field_value:1") == "alice"
        assert o2.text("pm_field_value:2") == "n3w pass"
        assert o2.text("pm_field_value:3") == "1234"
        assert o2.text("pm_field_question:4") == "Fav color"
        assert o2.text("pm_field_value:4") == "Green"

        # Delete entry requires confirmation; cancel preserves it.
        enter_edit_mode(o2)
        o2.tap_obj("pm_delete_entry_btn")
        assert o2.ui_state()["modals"] == "1"
        assert "Bank Accounts" in (o2.text("pm_delete_prompt") or "")
        o2.screenshot("pm_08_delete_entry_confirm")
        o2.tap_obj("pm_delete_cancel_btn")
        assert o2.ui_state()["modals"] == "0"
        assert o2.text("pm_entry_title") == "Bank Accounts"
        o2.tap_obj("pm_delete_entry_btn")
        o2.tap_obj("pm_delete_confirm_btn")
        assert o2.ui_state()["screen"] == "PASSWORDS"
        assert o2.find("pm_empty", name_only=True)
        assert pm_state(o2) == {
            "entries": 0, "fields": 0, "locked": False, "vault": True,
        }
        o2.screenshot("pm_09_list_after_delete")

        # Deletion persists across reload.
        o2.stop()
        o2 = None
        o = OsmProc(name="Alice", work_dir=work, clean=False).start()
        unlock_via_ui(o)
        open_password_manager(o)
        assert o.find("pm_empty", name_only=True)
        assert o.find("pm_entry_row:1", name_only=True) is None
    finally:
        for p in (o, o2):
            if p:
                p.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_password_manager_hid_send_longpress_available_and_unavailable():
    work = tempfile.mkdtemp(prefix="osm_ui_pm_hid_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        open_password_manager(o)
        create_entry(o, "Host Login")
        enter_edit_mode(o)
        add_field(o, "pm_type_username_btn", "alice")
        add_field(o, "pm_type_password_btn", "p@ss w0rd")
        add_field(o, "pm_type_security_question_btn", "Blue",
                  question="Fav color")
        leave_edit_mode(o)

        st = hid_state(o)
        assert st == {
            "available": True, "sink": "simulator", "count": 0,
            "typed": "", "len": 0,
        }, st

        # Long-press the field row -> exact value typed.
        long_press_field(o, 0)
        assert o.text("pm_send_status") == "Sent to keyboard (5 chars)"
        st = hid_state(o)
        assert st["count"] == 1 and st["typed"] == "alice", st
        assert st["len"] == 5

        # Reset record; long-press the send affordance with space/symbols.
        assert o.cmd("CMD:HID_RESET") == ["CMD:OK:hid_reset"]
        assert hid_state(o)["typed"] == ""
        long_press_field(o, 1, use_send=True)
        assert o.text("pm_send_status") == "Sent to keyboard (9 chars)"
        st = hid_state(o)
        assert st["count"] == 1 and st["typed"] == "p@ss w0rd", st
        o.screenshot("pm_hid_01_sent")

        # Concatenates repeated sends; security answer works too.
        long_press_field(o, 2)
        assert o.text("pm_send_status") == "Sent to keyboard (4 chars)"
        st = hid_state(o)
        assert st["count"] == 2 and st["typed"] == "p@ss w0rdBlue", st

        # No keyboard connected: clear feedback, nothing recorded.
        assert o.cmd("CMD:HID_CONNECT:0") == [
            "CMD:OK:hid_connect:available=0"]
        st = hid_state(o)
        assert st == {
            "available": False, "sink": "none", "count": 0,
            "typed": "", "len": 0,
        }, st
        long_press_field(o, 0, use_send=True)
        assert o.text("pm_send_status") == "No keyboard connected"
        st = hid_state(o)
        assert st["count"] == 0 and st["typed"] == "", st
        o.screenshot("pm_hid_02_no_keyboard")

        # Reconnect lets sends resume.
        assert o.cmd("CMD:HID_CONNECT:1") == [
            "CMD:OK:hid_connect:available=1"]
        long_press_field(o, 0)
        assert o.text("pm_send_status") == "Sent to keyboard (5 chars)"
        assert hid_state(o)["typed"] == "alice"

        # Lock wipes PM RAM and the fake sink record; unlock restores.
        assert o.cmd("CMD:LOCK") == ["CMD:OK:lock"]
        assert pm_state(o) == {
            "entries": 0, "fields": 0, "locked": True, "vault": False,
        }
        assert hid_state(o) == {
            "available": True, "sink": "simulator", "count": 0,
            "typed": "", "len": 0,
        }
        assert o.ui_state()["screen"] == "LOCK"

        unlock_via_ui(o)
        assert pm_state(o) == {
            "entries": 1, "fields": 3, "locked": False, "vault": True,
        }
        open_password_manager(o)
        o.tap_obj("pm_entry_row:1")
        assert o.text("pm_field_value:1") == "p@ss w0rd"
        long_press_field(o, 1, use_send=True)
        assert hid_state(o)["typed"] == "p@ss w0rd"

        err = o.stop()
        o = None
        for secret in ("Host Login", "alice", "p@ss w0rd", "Blue",
                       "Fav color"):
            assert secret not in err, err
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_password_manager_hid_env_starts_disconnected(monkeypatch):
    work = tempfile.mkdtemp(prefix="osm_ui_pm_hid_env_")
    o = None
    try:
        monkeypatch.setenv("OSM_SIM_HID", "0")
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        st = hid_state(o)
        assert st == {
            "available": False, "sink": "none", "count": 0,
            "typed": "", "len": 0,
        }, st
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_password_manager_lock_modal_wipe_and_swipe_home_cleanup():
    work = tempfile.mkdtemp(prefix="osm_ui_pm_wipe_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        open_password_manager(o)
        create_entry(o, "Vault Entry")
        enter_edit_mode(o)
        add_field(o, "pm_type_password_btn", "SuperSecret99",
                  save=False)
        assert o.text("pm_field_value_input") == "SuperSecret99"
        # Lock with the field editor modal open and keyboard visible.
        o.open_textarea("pm_field_value_input")
        assert o.cmd("CMD:LOCK") == ["CMD:OK:lock"]
        assert o.ui_state()["screen"] == "LOCK"
        assert o.ui_state()["modals"] == "0"
        assert o.ui_state()["keyboard"] == "0"
        for name in ("pm_entry_title", "pm_entry_meta",
                     "pm_field_value_input", "pm_field_question_input",
                     "pm_new_title_input", "pm_rename_input",
                     "pm_delete_prompt", "pm_send_status"):
            assert not (o.text(name) or "").strip(), (name, o.text(name))

        unlock_via_ui(o)
        assert pm_state(o) == {"entries": 1, "fields": 0,
                               "locked": False, "vault": True}
        open_password_manager(o)
        assert o.text("pm_entry_title:1") == "Vault Entry"
        o.tap_obj("pm_entry_row:1")
        assert o.ui_state()["screen"] == "PM_ENTRY"
        assert o.text("pm_entry_title") == "Vault Entry"
        # Swipe Home from view mode wipes inactive entry text.
        o.swipe(160, 470, 160, 320, steps=8)
        o.wait_for(lambda: o.ui_state()["screen"] == "HOME",
                   desc="swipe Home from PM entry")
        for name in ("pm_entry_title", "pm_entry_meta", "pm_send_status"):
            assert not (o.text(name) or "").strip(), (name, o.text(name))
        open_password_manager(o)
        o.tap_obj("pm_entry_row:1")
        assert o.text("pm_entry_title") == "Vault Entry"
        o.stop()
        o = None
        o = OsmProc(name="Alice", work_dir=work, clean=False).start()
        assert o.ui_state()["screen"] == "LOCK"
        unlock_via_ui(o)
        open_password_manager(o)
        assert o.text("pm_entry_title:1") == "Vault Entry"
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_password_manager_ram_wipe_on_edit_delete():
    """Shortened values/titles and deleted fields must not leave plaintext
    tails in the in-memory vault array."""
    work = tempfile.mkdtemp(prefix="osm_ui_pm_wipe_ram_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        open_password_manager(o)
        create_entry(o, "ZZTitleTail987654")
        enter_edit_mode(o)
        add_field(o, "pm_type_password_btn", "ZZSecretTail123456")
        leave_edit_mode(o)
        assert pm_ram_contains(o, "ZZTitleTail987654")
        assert pm_ram_contains(o, "ZZSecretTail123456")

        # Shorten the value in place: old suffix must disappear from RAM.
        enter_edit_mode(o)
        tap_visible(o, "pm_field_edit:0")
        o.open_textarea("pm_field_value_input")
        o.backspace(len("ZZSecretTail123456"))
        o.type_text("NewVal9")
        o.tap_obj("pm_field_save_btn")
        assert o.ui_state()["modals"] == "0"
        assert pm_ram_contains(o, "ZZSecretTail123456") is False
        assert pm_ram_contains(o, "NewVal9")

        # Shorten the entry title: old suffix must disappear from RAM.
        o.tap_obj("pm_rename_entry_btn")
        o.open_textarea("pm_rename_input")
        o.backspace(len("ZZTitleTail987654"))
        o.type_text("Title9")
        o.tap_obj("pm_rename_save_btn")
        assert o.ui_state()["modals"] == "0"
        assert pm_ram_contains(o, "ZZTitleTail987654") is False
        assert pm_ram_contains(o, "Title9")

        # Delete the field: its value must be wiped from RAM.
        tap_visible(o, "pm_field_delete:0")
        assert pm_state(o)["fields"] == 0
        assert pm_ram_contains(o, "NewVal9") is False
        assert pm_ram_contains(o, "Title9")
        o.screenshot("pm_ram_01_wiped")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_password_manager_hid_rejects_non_ascii_without_partial_typing():
    """Firmware HID types US-ASCII only; the simulator must reject UTF-8
    values with a clear status and emit nothing."""
    work = tempfile.mkdtemp(prefix="osm_ui_pm_utf8_hid_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        fixture = json.dumps({
            "version": 1,
            "entries": [{
                "id": 1,
                "title": "Unicode",
                "fields": [
                    {"type": 2, "label": "Password", "value": "caf\u00e9"},
                    {"type": 2, "label": "Password", "value": "plainASCII"},
                ],
            }],
        }, ensure_ascii=False).encode("utf-8")
        enc = base64.urlsafe_b64encode(fixture).decode("ascii").rstrip("=")
        assert o.cmd(f"CMD:TEST_WRITE_VAULT:data_passwords.json:{enc}") == [
            "CMD:OK:test_write_vault"]
        assert o.cmd("CMD:LOCK") == ["CMD:OK:lock"]
        unlock_via_ui(o)
        open_password_manager(o)
        o.tap_obj("pm_entry_row:1")
        assert o.text("pm_field_value:0") == "café"
        long_press_field(o, 0)
        o.wait_for(lambda: o.text("pm_send_status") ==
                   "Value has unsupported characters",
                   desc="unsupported-character HID status")
        st = hid_state(o)
        assert st["count"] == 0 and st["typed"] == "", st
        # Supported ASCII value still types normally (and reports chars).
        assert o.cmd("CMD:HID_RESET") == ["CMD:OK:hid_reset"]
        long_press_field(o, 1)
        assert o.text("pm_send_status") == "Sent to keyboard (10 chars)"
        assert hid_state(o)["typed"] == "plainASCII"
        o.screenshot("pm_utf8_01_hid_error")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_password_manager_entry_kept_after_time_hosts_outbox_return():
    work = tempfile.mkdtemp(prefix="osm_ui_pm_resume_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        # Queue an outbox envelope so the status-bar outbox badge is tappable.
        assert o.cmd("CMD:ADD:QueuedPeer")[0].startswith("CMD:OK:add:")
        assert o.state()["outbox"] == 1
        open_password_manager(o)
        create_entry(o, "Resume Entry")
        enter_edit_mode(o)
        add_field(o, "pm_type_username_btn", "alice")
        # Stay in edit mode: entering Date & Time, Hosts and Outbox must not
        # lose the selected entry or its edit context on Back.
        for trigger, via in (("status_clock_btn", "TIME"),
                             ("status_host_btn", "HOSTS"),
                             ("status_outbox_badge", "OUTBOX")):
            o.tap_obj(trigger)
            o.wait_for(lambda v=via: o.ui_state()["screen"] == v,
                       desc=f"{via} from PM entry")
            o.tap_obj("back_btn")
            o.wait_for(lambda: o.ui_state()["screen"] == "PM_ENTRY",
                       desc=f"PM_ENTRY back from {via}")
            assert o.text("pm_entry_title") == "Resume Entry"
            assert o.text("pm_edit_field_value:0") == "alice"
            assert o.find("pm_done_btn", name_only=True)
            assert o.find("pm_edit_btn", name_only=True) is None
        o.screenshot("pm_resume_01_back_to_entry")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)
