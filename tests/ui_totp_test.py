# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "cryptography",
#     "pytest",
#     "pillow",
# ]
# ///
"""Touch-driven TOTP Authenticator UI tests on the 320x480 simulator."""
import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from osm_touch_helpers import (  # noqa: E402
    CHAR_UUID_RX, OsmProc, TcpClient, start_ready, unlock_via_ui,
)
from totp_test_helpers import (  # noqa: E402
    TOTP_OK_SECRET, TOTP_RFC_SHA256, TOTP_RFC_SHA512,
    assert_totp_text_matches, open_authenticator, provision_entry,
    totp_add_raw, totp_add_uri, totp_entry, totp_state,
)


def test_authenticator_device_ui_add_code_tick_rename_delete_persistence():
    work = tempfile.mkdtemp(prefix="osm_ui_totp_crud_")
    o = o2 = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        open_authenticator(o)
        assert o.find("totp_empty", name_only=True)
        assert o.find("totp_entry_row:1", name_only=True) is None
        assert totp_state(o) == {"entries": 0, "locked": False, "vault": True}
        o.screenshot("totp_ui_01_empty")

        # New-entry modal validation and cancel.
        o.tap_obj("totp_add_btn")
        assert o.ui_state()["modals"] == "1"
        o.tap_obj("totp_new_save_btn")
        assert o.ui_state()["modals"] == "1"
        assert "Enter an otpauth" in (o.text("totp_new_error") or "")
        o.open_textarea("totp_new_title_input")
        o.type_text("Bad")
        o.open_textarea("totp_new_uri_input")
        o.type_text("not-base32!")
        o.tap_obj("totp_new_save_btn")
        assert o.ui_state()["modals"] == "1"
        assert "Base32" in (o.text("totp_new_error") or "")
        o.screenshot("totp_ui_02_modal_error")
        o.tap_obj("totp_new_cancel_btn")
        assert o.ui_state()["modals"] == "0"
        assert totp_state(o)["entries"] == 0

        # Add raw Base32 entry: list shows code, remaining seconds, progress.
        totp_add_raw(o, "Work", TOTP_OK_SECRET)
        assert totp_state(o)["entries"] == 1
        assert o.text("totp_entry_name:1") == "Work"
        assert o.text("totp_entry_meta:1") == "Authenticator code"
        code = assert_totp_text_matches(o, "totp_entry_code:1",
                                        TOTP_OK_SECRET, digits=6, period=30)
        assert len(code) == 6
        assert o.find("totp_entry_progress:1", name_only=True)
        rem0 = o.text("totp_entry_remaining:1")
        assert rem0 and rem0.endswith("s") and rem0[:-1].isdigit(), rem0
        o.screenshot("totp_ui_03_list_live")

        # Countdown/progress updates once per second.
        o.wait_for(lambda: o.text("totp_entry_remaining:1") != rem0,
                   timeout=2.5, desc="TOTP list countdown tick")

        # Duplicate raw secret is rejected with a clear error.
        o.tap_obj("totp_add_btn")
        o.open_textarea("totp_new_title_input")
        o.type_text("Work 2")
        o.open_textarea("totp_new_uri_input")
        o.type_text(TOTP_OK_SECRET)
        o.tap_obj("totp_new_save_btn")
        assert o.ui_state()["modals"] == "1"
        assert "already exists" in (o.text("totp_new_error") or "")
        o.tap_obj("totp_new_cancel_btn")

        # Device-side add via otpauth:// URI (issuer:account label split).
        assert totp_add_uri(o, "otpauth://totp/Ali:alice?secret=AAAAAAAAAAAAAAAA")
        assert totp_state(o)["entries"] == 2
        assert o.text("totp_entry_name:2") == "Ali: alice"
        assert o.text("totp_entry_meta:2") == "Ali - alice"
        assert len(o.text("totp_entry_code:2") or "") == 6
        o.screenshot("totp_ui_04_two_entries")

        # Entry view: live code, metadata, masked secret, edit/rename flow.
        o.tap_obj("totp_entry_row:1")
        assert o.ui_state()["screen"] == "TOTP_ENTRY"
        assert o.text("totp_entry_title") == "Work"
        assert o.text("totp_meta") == "SHA1 - 6 digits - 30 s"
        assert "not set" in o.text("totp_issuer")
        assert "not set" in o.text("totp_account")
        assert "Secret masked (10 bytes)" == o.text("totp_secret_masked")
        assert TOTP_OK_SECRET not in (o.text("totp_secret_masked") or "")
        assert_totp_text_matches(o, "totp_code", TOTP_OK_SECRET, digits=6,
                                 period=30)
        rem_view = o.text("totp_remaining")
        assert "Refreshes in" in (rem_view or ""), rem_view
        assert o.find("totp_progress", name_only=True)
        o.screenshot("totp_ui_05_entry_view")
        o.wait_for(lambda: o.text("totp_remaining") != rem_view,
                   timeout=2.5, desc="TOTP entry countdown tick")

        o.tap_obj("totp_edit_btn")
        assert o.find("totp_done_btn", name_only=True)
        assert o.find("totp_rename_entry_btn", name_only=True)
        assert o.find("totp_delete_entry_btn", name_only=True)
        o.screenshot("totp_ui_06_entry_edit")
        o.tap_obj("totp_rename_entry_btn")
        assert o.ui_state()["modals"] == "1"
        assert o.text("totp_rename_input") == "Work"
        o.open_textarea("totp_rename_input")
        o.backspace(4)
        o.tap_obj("totp_rename_save_btn")
        assert o.ui_state()["modals"] == "1"
        assert "1-47" in (o.text("totp_rename_error") or "")
        o.open_textarea("totp_rename_input")
        o.type_text("Work Login")
        o.tap_obj("totp_rename_save_btn")
        assert o.ui_state()["modals"] == "0"
        assert o.text("totp_entry_title") == "Work Login"
        o.tap_obj("totp_done_btn")
        assert o.find("totp_edit_btn", name_only=True)

        # Back to list shows the renamed entry; delete entry #2 with confirmation.
        o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "TOTP"
        assert o.text("totp_entry_name:1") == "Work Login"
        o.tap_obj("totp_entry_row:2")
        assert o.ui_state()["screen"] == "TOTP_ENTRY"
        assert o.text("totp_meta") == "SHA1 - 6 digits - 30 s"
        o.tap_obj("totp_edit_btn")
        o.tap_obj("totp_delete_entry_btn")
        assert o.ui_state()["modals"] == "1"
        assert "Ali: alice" in (o.text("totp_delete_prompt") or "")
        o.tap_obj("totp_delete_cancel_btn")
        assert o.ui_state()["modals"] == "0"
        assert o.ui_state()["screen"] == "TOTP_ENTRY"
        o.tap_obj("totp_delete_entry_btn")
        o.tap_obj("totp_delete_confirm_btn")
        assert o.ui_state()["screen"] == "TOTP"
        assert totp_state(o)["entries"] == 1
        assert o.find("totp_entry_row:2", name_only=True) is None
        o.screenshot("totp_ui_07_after_delete")

        # Restart: entry persists encrypted and regenerates live code.
        o.stop()
        o = None
        o2 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        assert o2.ui_state()["screen"] == "LOCK"
        unlock_via_ui(o2)
        assert totp_state(o2) == {"entries": 1, "locked": False, "vault": True}
        open_authenticator(o2)
        assert o2.text("totp_entry_name:1") == "Work Login"
        assert_totp_text_matches(o2, "totp_entry_code:1", TOTP_OK_SECRET,
                                 digits=6, period=30)
        o2.screenshot("totp_ui_08_persisted")
    finally:
        for p in (o, o2):
            if p:
                p.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_authenticator_shows_companion_provisioned_metadata_and_algorithms():
    work = tempfile.mkdtemp(prefix="osm_ui_totp_proto_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        ca = TcpClient(o.port, "CA")
        assert ca.connect(pair=True), ca.last_error
        # Fix device time near the start of a 60 s TOTP window for stable tests.
        now = int(time.time())
        epoch = (now // 60) * 60 + 5
        ca.send_message(CHAR_UUID_RX, f"OSM:TIME:{epoch}:0".encode())
        o.wait_for(lambda: abs(o.clock()["epoch"] - epoch) <= 3,
                   desc="device clock synced")

        e1 = totp_entry(
            title="Provisioned", issuer="Corp", account="ops@corp.example",
            secret=TOTP_RFC_SHA256, algorithm="SHA256", digits=8, period=60)
        e2 = totp_entry(
            title="Recovery", issuer="Backup", account="",
            secret=TOTP_RFC_SHA512, algorithm="SHA512", digits=7, period=30)
        assert provision_entry(o, ca, e1) == "OSM:TOTP_OK:1"
        assert provision_entry(o, ca, e2) == "OSM:TOTP_OK:2"
        assert totp_state(o)["entries"] == 2

        open_authenticator(o)
        assert o.text("totp_entry_name:1") == "Provisioned"
        assert o.text("totp_entry_meta:1") == "Corp - ops@corp.example"
        assert o.text("totp_entry_name:2") == "Recovery"
        assert o.text("totp_entry_meta:2") == "Backup"
        c1 = assert_totp_text_matches(o, "totp_entry_code:1",
                                      TOTP_RFC_SHA256, digits=8, period=60,
                                      algorithm="SHA256")
        assert len(c1) == 8
        c2 = assert_totp_text_matches(o, "totp_entry_code:2",
                                      TOTP_RFC_SHA512, digits=7, period=30,
                                      algorithm="SHA512")
        assert len(c2) == 7
        o.screenshot("totp_ui_09_provisioned_list")

        o.tap_obj("totp_entry_row:1")
        assert o.ui_state()["screen"] == "TOTP_ENTRY"
        assert o.text("totp_meta") == "SHA256 - 8 digits - 60 s"
        assert "Corp" in o.text("totp_issuer")
        assert "ops@corp.example" in o.text("totp_account")
        assert o.text("totp_secret_masked") == "Secret masked (32 bytes)"
        assert TOTP_RFC_SHA256 not in (o.text("totp_secret_masked") or "")
        assert o.find("totp_clock_warning", name_only=True) is None
        assert_totp_text_matches(o, "totp_code", TOTP_RFC_SHA256, digits=8,
                                 period=60, algorithm="SHA256")
        o.screenshot("totp_ui_10_provisioned_entry")

        o.tap_obj("back_btn")
        o.tap_obj("totp_entry_row:2")
        assert o.text("totp_meta") == "SHA512 - 7 digits - 30 s"
        assert "Backup" in o.text("totp_issuer")
        assert "not set" in o.text("totp_account")
        assert_totp_text_matches(o, "totp_code", TOTP_RFC_SHA512, digits=7,
                                 period=30, algorithm="SHA512")
        o.screenshot("totp_ui_11_recovery_entry")
    finally:
        if ca:
            try:
                ca.disconnect()
            except Exception:
                pass
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_totp_entry_survives_date_time_return():
    work = tempfile.mkdtemp(prefix="osm_ui_totp_resume_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        open_authenticator(o)
        totp_add_raw(o, "Resume Code", TOTP_OK_SECRET)
        o.tap_obj("totp_entry_row:1")
        assert o.ui_state()["screen"] == "TOTP_ENTRY"
        o.tap_obj("totp_edit_btn")
        assert o.find("totp_rename_entry_btn", name_only=True)
        o.tap_obj("status_clock_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "TIME",
                   desc="TIME from TOTP entry")
        o.tap_obj("back_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "TOTP_ENTRY",
                   desc="TOTP_ENTRY back from TIME")
        assert o.text("totp_entry_title") == "Resume Code"
        assert o.find("totp_rename_entry_btn", name_only=True)
        assert_totp_text_matches(o, "totp_code", TOTP_OK_SECRET, digits=6,
                                 period=30)
        o.screenshot("totp_ui_12_resume_entry")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_totp_entry_lock_wipe_and_swipe_home_cleanup():
    work = tempfile.mkdtemp(prefix="osm_ui_totp_wipe_")
    o = o2 = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        open_authenticator(o)
        totp_add_raw(o, "Private Work", TOTP_OK_SECRET)
        o.tap_obj("totp_entry_row:1")
        assert o.ui_state()["screen"] == "TOTP_ENTRY"
        assert o.text("totp_entry_title") == "Private Work"
        # Open edit + rename modal containing the title, then lock.
        o.tap_obj("totp_edit_btn")
        o.tap_obj("totp_rename_entry_btn")
        assert o.ui_state()["modals"] == "1"
        assert o.text("totp_rename_input") == "Private Work"
        labels = ("totp_code", "totp_entry_title", "totp_entry_subtitle",
                  "totp_meta", "totp_issuer", "totp_account",
                  "totp_secret_masked", "totp_entry_hint", "totp_remaining",
                  "totp_clock_warning", "totp_rename_input",
                  "totp_delete_prompt")
        assert o.cmd("CMD:LOCK") == ["CMD:OK:lock"]
        assert o.ui_state()["screen"] == "LOCK"
        assert o.ui_state()["modals"] == "0"
        for name in labels:
            assert not (o.text(name) or "").strip(), (name, o.text(name))

        unlock_via_ui(o)
        assert totp_state(o) == {"entries": 1, "locked": False, "vault": True}
        open_authenticator(o)
        o.tap_obj("totp_entry_row:1")
        assert o.text("totp_entry_title") == "Private Work"
        assert "Secret masked (10 bytes)" == o.text("totp_secret_masked")
        assert o.find("totp_code", name_only=True)
        # Swipe Home from a plain entry view cleans inactive widget text.
        o.swipe(160, 470, 160, 320, steps=8)
        o.wait_for(lambda: o.ui_state()["screen"] == "HOME",
                   desc="swipe Home from TOTP entry")
        for name in ("totp_code", "totp_entry_title", "totp_meta",
                     "totp_secret_masked", "totp_issuer", "totp_account"):
            assert not (o.text(name) or "").strip(), (name, o.text(name))
        open_authenticator(o)
        o.tap_obj("totp_entry_row:1")
        assert o.text("totp_entry_title") == "Private Work"
        assert_totp_text_matches(o, "totp_code", TOTP_OK_SECRET, digits=6,
                                 period=30)
        o.stop()
        o = None
        o2 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        assert o2.ui_state()["screen"] == "LOCK"
        unlock_via_ui(o2)
        open_authenticator(o2)
        assert o2.text("totp_entry_name:1") == "Private Work"
    finally:
        for p in (o, o2):
            if p:
                p.cleanup()
        shutil.rmtree(work, ignore_errors=True)
