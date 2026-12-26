# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "cryptography",
#     "pytest",
#     "pillow",
# ]
# ///
"""TOTP authenticator encrypted-at-rest, lock wipe, fail-closed and erase tests."""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from osm_touch_helpers import (  # noqa: E402
    OsmProc, TcpClient, complete_pin_setup, start_ready, unlock_via_ui,
)
from totp_test_helpers import (  # noqa: E402
    TOTP_RFC_SHA256, assert_totp_text_matches, open_authenticator,
    provision_entry, totp_entry, totp_state,
)

SECRETS = ("Bank Vault", "MegaBankIssuer", "alice@bank.example",
           TOTP_RFC_SHA256)


def _image_bytes(work):
    with open(os.path.join(work, "osm_data.img"), "rb") as f:
        return f.read()


def test_totp_authenticator_encrypted_at_rest_lock_wipe_and_fail_closed():
    work = tempfile.mkdtemp(prefix="osm_data_totp_secure_")
    o = ca = o2 = o3 = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        ca = TcpClient(o.port, "CA")
        assert ca.connect(pair=True), ca.last_error
        entry = totp_entry(
            title="Bank Vault", issuer="MegaBankIssuer",
            account="alice@bank.example", secret=TOTP_RFC_SHA256,
            algorithm="SHA256", digits=8, period=30)
        assert provision_entry(o, ca, entry) == "OSM:TOTP_OK:1"
        assert totp_state(o) == {"entries": 1, "locked": False, "vault": True}
        open_authenticator(o)
        assert o.text("totp_entry_name:1") == "Bank Vault"
        assert o.text("totp_entry_meta:1").startswith("MegaBankIssuer")
        assert_totp_text_matches(o, "totp_entry_code:1", TOTP_RFC_SHA256,
                                 digits=8, period=30, algorithm="SHA256")
        o.screenshot("totp_data_01_saved")

        # Lock wipes TOTP RAM and vault key. Wrong PIN leaves it wiped.
        assert o.cmd("CMD:LOCK") == ["CMD:OK:lock"]
        assert o.ui_state()["screen"] == "LOCK"
        assert totp_state(o) == {"entries": 0, "locked": True, "vault": False}
        o.open_textarea("lock_pin_input")
        o.type_text("000000")
        o.tap_obj("unlock_btn")
        o.wait_for(lambda: "Incorrect PIN" in (o.text("lock_error") or ""),
                   desc="wrong PIN error")
        assert totp_state(o) == {"entries": 0, "locked": True, "vault": False}

        # Correct PIN reloads the encrypted entry and regenerates live codes.
        unlock_via_ui(o)
        assert totp_state(o) == {"entries": 1, "locked": False, "vault": True}
        open_authenticator(o)
        assert o.text("totp_entry_name:1") == "Bank Vault"
        assert_totp_text_matches(o, "totp_entry_code:1", TOTP_RFC_SHA256,
                                 digits=8, period=30, algorithm="SHA256")
        o.tap_obj("totp_entry_row:1")
        assert o.ui_state()["screen"] == "TOTP_ENTRY"
        assert o.text("totp_entry_title") == "Bank Vault"
        assert o.text("totp_meta") == "SHA256 - 8 digits - 30 s"
        assert "MegaBankIssuer" in o.text("totp_issuer")
        assert "alice@bank.example" in o.text("totp_account")
        assert "Secret masked" in o.text("totp_secret_masked")
        assert_totp_text_matches(o, "totp_code", TOTP_RFC_SHA256,
                                 digits=8, period=30, algorithm="SHA256")

        # Ciphertext at rest and logs contain no plaintext metadata/secrets.
        ca.disconnect()
        ca = None
        err = o.stop()
        o = None
        raw = _image_bytes(work)
        assert b"OSM2" in raw
        for needle in SECRETS:
            assert needle.encode() not in raw, needle
            assert needle not in err, (needle, err)

        # Corrupt the encrypted TOTP store: fail closed + recovery erase.
        o2 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        assert o2.ui_state()["screen"] == "LOCK"
        assert o2.cmd("CMD:TEST_CORRUPT:data_totp.json") == ["CMD:OK:corrupt"]
        o2.open_textarea("lock_pin_input")
        o2.type_text("123456")
        o2.tap_obj("unlock_btn")
        o2.wait_for(lambda: o2.find("recovery_erase_btn", name_only=True),
                    desc="recovery button after corrupt TOTP store")
        assert o2.ui_state()["screen"] == "LOCK"
        assert totp_state(o2) == {"entries": 0, "locked": True, "vault": False}
        assert o2.cmd("CMD:RECOVERY_STATE") == [
            "CMD:RECOVERY:available=1,storage=1,inbox=0,lock=0"]
        assert "damaged" in (o2.text("lock_error") or "").lower()
        o2.screenshot("totp_data_02_fail_closed")
        o2.tap_obj("recovery_erase_btn")
        o2.tap_obj("recovery_cancel_btn")
        assert o2.find("recovery_erase_btn", name_only=True)
        o2.tap_obj("recovery_erase_btn")
        o2.tap_obj("recovery_confirm_btn")
        o2.wait_for(lambda: o2.p.poll() is not None, timeout=6.0,
                    desc="simulator exits after recovery erase")
        assert o2.p.returncode == 0, o2.p.returncode
        o2.stop()
        o2 = None

        o3 = OsmProc(name="Alice", work_dir=work, clean=False).start()
        assert o3.ui_state()["screen"] == "SETUP"
        assert o3.cmd("CMD:RECOVERY_STATE") == [
            "CMD:RECOVERY:available=0,storage=0,inbox=0,lock=0"]
        assert totp_state(o3)["entries"] == 0
        raw2 = _image_bytes(work)
        for needle in SECRETS:
            assert needle.encode() not in raw2, needle
    finally:
        for p in (ca,):
            if p:
                try:
                    p.disconnect()
                except Exception:
                    pass
        for p in (o, o2, o3):
            if p:
                p.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_totp_authenticator_erased_by_factory_erase():
    work = tempfile.mkdtemp(prefix="osm_data_totp_erase_")
    o = ca = o2 = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        ca = TcpClient(o.port, "CA")
        assert ca.connect(pair=True), ca.last_error
        entry = totp_entry(title="Erase TOTP", issuer="EraseCo",
                           account="erase@example.com",
                           secret="GEZDGNBVGY3TQOJQ")
        assert provision_entry(o, ca, entry) == "OSM:TOTP_OK:1"
        ca.disconnect()
        ca = None
        assert totp_state(o)["entries"] == 1

        # Leave whatever screen, open Device & Hosts -> Settings -> Erase all.
        screen = o.ui_state()["screen"]
        if screen == "CONTACTS":
            o.tap_obj("settings_btn")
        else:
            # Navigate back to Contacts through the standard UI when needed.
            while o.ui_state()["screen"] != "CONTACTS":
                o.tap_obj("back_btn")
            o.tap_obj("settings_btn")
        assert o.ui_state()["screen"] == "HOSTS"
        o.tap_obj("hosts_tab_settings")
        o.tap_obj_scroll("erase_device_btn")
        assert o.ui_state()["modals"] == "1"
        o.screenshot("totp_data_03_erase_confirm")
        o.tap_obj("erase_device_confirm_btn")
        o.wait_for(lambda: o.p.poll() is not None, timeout=6.0,
                   desc="simulator exits after factory erase")
        assert o.p.returncode == 0, o.p.returncode
        o.stop()
        o = None
        assert not os.path.exists(os.path.join(work, "osm_data.img"))

        # Fresh device: setup again and confirm the authenticator is empty.
        o2 = OsmProc(name="Alice", work_dir=work).start()
        assert o2.ui_state()["screen"] == "SETUP"
        o2.tap_obj("generate_keypair_btn")
        o2.tap_obj("setup_continue_btn")
        complete_pin_setup(o2)
        assert totp_state(o2) == {"entries": 0, "locked": False, "vault": True}
        open_authenticator(o2)
        assert o2.find("totp_empty", name_only=True)
        raw = _image_bytes(work)
        for needle in ("Erase TOTP", "EraseCo", "erase@example.com",
                       "GEZDGNBVGY3TQOJQ"):
            assert needle.encode() not in raw, needle
    finally:
        if ca:
            try:
                ca.disconnect()
            except Exception:
                pass
        for p in (o, o2):
            if p:
                p.cleanup()
        shutil.rmtree(work, ignore_errors=True)
