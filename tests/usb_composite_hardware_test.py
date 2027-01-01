# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
#     "pyserial",
#     "pynacl",
#     "cryptography",
#     "pillow",
#     "bleak",
#     "pyusb",
# ]
# ///
"""Automated hardware tests for the dev USB-OTG composite device.

Gated by OSM_HARDWARE_USB_TEST=1. If the board is in USB-Serial/JTAG mode
(303a:1001) the module fixture arms a 600 s one-shot USB-OTG boot through the
USJ debug console; if it is already composite (303a:8053) it connects to the
existing session. The dev-only debug console multiplexed on the CDC interface
lets the tests unlock the board, approve pairing/update/FIDO prompts and drive
touch UI flows without manual taps.

    OSM_HARDWARE_USB_TEST=1 \\
        uv run --with pytest --with pyserial --with pynacl \\
               --with cryptography --with pillow --with bleak --with pyusb \\
               --no-project pytest tests/usb_composite_hardware_test.py -q -s

Covers:
  * CDC protocol v2 pairing, DIAG, TOTP provisioning + device UI verification,
    challenge-response reconnect auth and debug/Protocol stream demux.
  * FIDO HID CTAP2 MakeCredential/GetAssertion/Reset against the local Auth
    Test Site for both discoverable FIDO2 and non-discoverable U2F-style
    credentials, plus U2F_VERSION.
  * HID keyboard text output from Password Manager captured via Linux evdev.
  * Signed firmware OTA with the real ESP32-S3 build image, reboot into the
    inactive slot and host-record persistence (last test; leaves the board in
    USJ mode; run again by re-arming or rerunning the fixture).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import select
import socket
import struct
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "auth_test_site"))

from osm_dev.hw_ui import (  # noqa: E402
    FirmwareUi, RemoteDebugUi, scan_osm_ttys, usb_info_for_tty,
)

from usb_cdc_client import UsbCdcClient  # noqa: E402
from osm_touch_helpers import CHAR_UUID_RX  # noqa: E402
from totp_test_helpers import provision_entry, totp_entry  # noqa: E402
import osm_dev.fw_pack as fw  # noqa: E402
from fw_update_test import (  # noqa: E402
    begin_update, parse_fw_ready, poll_until, send_stream_image,
)
from usb_hid_helpers import (  # noqa: E402
    HidrawFido, _KEYCODES, _find_keyboard_event_nodes, _select_fido_node,
)
from fido2_helpers import cbor_decode, cbor_encode  # noqa: E402
from auth_site_hardware_test import SiteClient  # noqa: E402
import server as auth_server  # noqa: E402

PIN = os.environ.get("OSM_HW_PIN", "123456")
USB_VID = 0x303A
USJ_PID = 0x1001
COMPOSITE_PID = 0x8053

_TARGET_DEVPATH = None


def _target_devpath() -> str | None:
    """Resolve the one board under test by physical USB devpath so mode
    switches (USJ serial vs composite OSM-... serial) stay on the same board."""
    global _TARGET_DEVPATH
    if _TARGET_DEVPATH is not None:
        return _TARGET_DEVPATH
    hint = os.environ.get("OSM_USB_PORT") or os.environ.get("OSM_PORT")
    if hint and os.path.exists(hint):
        info = usb_info_for_tty(hint)
        assert info and info["vid"] == USB_VID and info.get("devpath"), (
            f"{hint} is not an OSM USB board")
        _TARGET_DEVPATH = info["devpath"]
        return _TARGET_DEVPATH
    devpaths = sorted({i["devpath"] for i in scan_osm_ttys()
                       if i["vid"] == USB_VID and i.get("devpath")})
    if len(devpaths) > 1:
        raise RuntimeError(
            "multiple OSM boards attached; set OSM_USB_PORT to the target "
            f"debug port (devpaths: {', '.join(devpaths)})")
    if devpaths:
        _TARGET_DEVPATH = devpaths[0]
    return _TARGET_DEVPATH


def _tty_for(pid: int, interface: int | None = None) -> str | None:
    want_devpath = _target_devpath()
    for info in scan_osm_ttys():
        if info["vid"] != USB_VID or info["pid"] != pid:
            continue
        if want_devpath and info.get("devpath") != want_devpath:
            continue
        if interface is not None and info.get("interface") != interface:
            continue
        return info["tty"]
    return None


def _wait_tty(pid: int, timeout: float = 25.0,
              interface: int | None = None) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        tty = _tty_for(pid, interface)
        if tty:
            return tty
        time.sleep(0.1)
    raise RuntimeError(f"target OSM board tty pid={pid:04x} not found")


def _wait_debug_console(timeout: float = 30.0,
                        ready_timeout: float = 6.0) -> FirmwareUi:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        tty = _tty_for(USJ_PID)
        if tty:
            try:
                ui = FirmwareUi(tty)
                ui.wait_ready(ready_timeout)
                return ui
            except Exception as exc:  # noqa: BLE001
                last = exc
        time.sleep(0.15)
    raise RuntimeError(f"target USJ debug console not ready: {last!r}")


pytestmark = pytest.mark.skipif(
    os.environ.get("OSM_HARDWARE_USB_TEST") != "1",
    reason="set OSM_HARDWARE_USB_TEST=1 to run USB composite hardware tests",
)


def _diag(ui) -> dict:
    resp = ui.cmd("CMD:DIAG")
    return json.loads(resp.split("CMD:DIAG:", 1)[1])


def _sweep_home(ui) -> None:
    if ui.ui_state().get("screen") != "HOME":
        ui.swipe(160, 470, 160, 300, steps=10, step_ms=10)
        ui.wait_for(lambda: ui.ui_state().get("screen") == "HOME",
                    timeout=6.0, desc="HOME")


def _ensure_host(ca: UsbCdcClient, ui: RemoteDebugUi) -> None:
    if ca.token:
        if ca.sock is None:
            assert ca.connect(timeout=10, pair=True), ca.last_error
        assert ca.token and len(ca.token) == 32
        return
    if ca.sock is None:
        assert ca.open(), ca.last_error
    ca.pair_request()
    ui.wait_for(lambda: ui.find_rect("pair_approve_btn") is not None,
                timeout=8.0, desc="pair prompt")
    ui.tap_obj("pair_approve_btn", timeout=8.0)
    assert ca._wait_auth(b"OSM:PAIR_OK2:", 12.0), ca.last_error
    assert ca.token and len(ca.token) == 32
    assert ca.totp_key and len(ca.totp_key) == 64


@pytest.fixture(scope="module")
def composite():
    if _tty_for(COMPOSITE_PID) is None:
        usj = _tty_for(USJ_PID)
        assert usj, "board must be in composite mode or have USJ debug console"
        boot = FirmwareUi(usj)
        try:
            assert boot.wait_ready(timeout=6).startswith("CMD:PONG:")
            resp = boot.cmd("CMD:USB_OTG:600")
            assert resp.startswith("CMD:OK:usb_otg_armed"), resp
        finally:
            boot.close()
        _wait_tty(COMPOSITE_PID, timeout=25.0)
        time.sleep(0.5)
    port = _wait_tty(COMPOSITE_PID, timeout=15.0)
    ca = UsbCdcClient(port, "USB Composite Hardware")
    assert ca.open(), ca.last_error
    ui = RemoteDebugUi(ca.debug_cmd)
    assert ui.wait_ready(timeout=10).startswith("CMD:PONG:")
    if ui.find_rect("update_close_btn"):
        ui.tap_obj("update_close_btn")
    if ui.lock_state()["locked"]:
        ui.open_textarea("lock_pin_input")
        ui.type_text(PIN)
        ui.tap_obj("unlock_btn", timeout=60.0)
    _sweep_home(ui)
    assert ui.ui_state().get("screen") == "HOME"
    if ui.lock_state()["hosts"] > 0:
        resp = ui.cmd("CMD:UNPAIR_ALL", timeout=10.0)
        assert resp.startswith("CMD:OK"), resp
    ctx = SimpleNamespace(port=port, ca=ca, ui=ui)
    try:
        yield ctx
    finally:
        # Leave the board locked with no test hosts, whether it stayed
        # composite or rebooted to USJ (after the OTA test).
        try:
            comp = _tty_for(COMPOSITE_PID)
            if comp:
                if ca.sock is not None and ca.token is not None:
                    try:
                        ui.cmd("CMD:UNPAIR_ALL", timeout=10.0)
                    except Exception:
                        pass
                try:
                    ca.debug_cmd("CMD:LOCK", timeout=5.0)
                except Exception:
                    pass
                ca.disconnect()
            else:
                usj = _tty_for(USJ_PID)
                if usj:
                    u = FirmwareUi(usj)
                    try:
                        u.wait_ready(timeout=6)
                        if u.lock_state()["locked"]:
                            u.open_textarea("lock_pin_input")
                            u.type_text(PIN)
                            u.tap_obj("unlock_btn", timeout=60.0)
                        if u.lock_state()["hosts"] > 0:
                            u.cmd("CMD:UNPAIR_ALL", timeout=10.0)
                        u.cmd("CMD:LOCK", timeout=5.0)
                    finally:
                        u.close()
        except Exception:
            try:
                ca.disconnect()
            except Exception:
                pass


def test_cdc_protocol_v2_pairing_auth_totp_and_debug_mux(composite):
    ca, ui = composite.ca, composite.ui
    _ensure_host(ca, ui)
    assert ca.token and ca.totp_key

    # Diagnostics over the authenticated CDC session, with debug commands on
    # the same byte stream.
    ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
    msgs = ca.poll_until(
        lambda ms: any(d.startswith(b"OSM:DIAG:") for _, d in ms),
        timeout=5.0)
    assert any(d.startswith(b"OSM:DIAG:") for _, d in msgs), msgs
    assert ui.lock_state()["hosts"] >= 1

    # TOTP provisioning over protocol v2, verified in the device UI, then
    # removed so repeated runs stay clean.
    _sweep_home(ui)
    ui.tap_obj("home_app_auth")
    ui.wait_for(lambda: ui.ui_state().get("screen") == "TOTP",
                timeout=5.0, desc="TOTP screen")
    before = {i for i in range(1, 33)
              if ui.find_rect(f"totp_entry_row:{i}") is not None}
    resp = provision_entry(None, ca, totp_entry(title="USB Composite"))
    assert resp.startswith("OSM:TOTP_OK:"), resp
    _sweep_home(ui)
    ui.tap_obj("home_app_auth")
    ui.wait_for(lambda: ui.ui_state().get("screen") == "TOTP",
                timeout=5.0, desc="TOTP screen")
    after = {i for i in range(1, 33)
             if ui.find_rect(f"totp_entry_row:{i}") is not None}
    new_ids = sorted(after - before)
    assert len(new_ids) == 1, (before, after)
    entry_id = new_ids[0]
    assert ui.text(f"totp_entry_name:{entry_id}") == "USB Composite"
    ui.tap_obj(f"totp_entry_row:{entry_id}")
    ui.wait_for(lambda: ui.ui_state().get("screen") == "TOTP_ENTRY",
                timeout=5.0, desc="TOTP_ENTRY")
    ui.tap_obj("totp_edit_btn")
    ui.tap_obj("totp_delete_entry_btn")
    ui.tap_obj("totp_delete_confirm_btn")
    ui.wait_for(lambda: ui.ui_state().get("screen") == "TOTP"
                and ui.find_rect(f"totp_entry_row:{entry_id}") is None,
                timeout=5.0, desc="TOTP deleted")
    _sweep_home(ui)

    # Challenge-response reconnect auth with the persisted host token.
    host_id, device_id = ca.host_id, ca.device_id
    ca.disconnect()
    assert ca.connect(timeout=10, pair=True), ca.last_error
    assert ca.host_id == host_id
    assert ca.device_id == device_id and ca.token and ca.totp_key
    ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
    msgs = ca.poll_until(
        lambda ms: any(d.startswith(b"OSM:DIAG:") for _, d in ms),
        timeout=5.0)
    assert any(d.startswith(b"OSM:DIAG:") for _, d in msgs)
    # The multiplexed debug channel still works on the same connection.
    assert ui.cmd("CMD:PING").startswith("CMD:PONG:")

    # An incomplete debug line followed directly by a binary OSM frame must
    # abort the debug line instead of swallowing the frame bytes; the frame
    # still produces its response and the debug mux recovers.
    payload = b"OSM:DIAG_REQ"
    frag = (struct.pack("<BH", 0x03, 0) + struct.pack("<H", len(payload)) +
            payload)
    frame = struct.pack("!IH", len(frag), CHAR_UUID_RX) + frag
    ca.sock.sendall(b"CMD:RIN" + frame)
    msgs = ca.poll_until(
        lambda ms: any(d.startswith(b"OSM:DIAG:") for _, d in ms),
        timeout=5.0)
    assert any(d.startswith(b"OSM:DIAG:") for _, d in msgs), msgs
    assert ui.cmd("CMD:PING").startswith("CMD:PONG:")

    # A malformed 6-byte CDC header (invalid length plus UUID) must be fully
    # consumed before resynchronizing so the following valid frame parses.
    bad_header = struct.pack("!IH", 1025, CHAR_UUID_RX)
    ca.sock.sendall(bad_header + frame)
    msgs = ca.poll_until(
        lambda ms: any(d.startswith(b"OSM:DIAG:") for _, d in ms),
        timeout=5.0)
    assert any(d.startswith(b"OSM:DIAG:") for _, d in msgs), msgs
    assert ui.cmd("CMD:PING").startswith("CMD:PONG:")


@pytest.fixture(scope="module")
def auth_site_url():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    httpd = auth_server.make_server("127.0.0.1", port)
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    try:
        yield f"http://localhost:{port}"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_fido_hid_auth_site_resident_and_u2f_style(composite, auth_site_url):
    ui = composite.ui
    assert "unlocked=1" in ui.cmd("CMD:FIDO_STATE")
    assert "creds=0" in ui.cmd("CMD:FIDO_STATE")
    fido = HidrawFido(_select_fido_node())
    cid = None
    try:
        cid = fido.init()

        def approve_up():
            ui.wait_for(lambda: "pending=1" in ui.cmd("CMD:FIDO_STATE"),
                        timeout=8.0, desc="FIDO UP prompt")
            resp = ui.cmd("CMD:FIDO_UP:approve")
            assert resp.startswith("CMD:OK:fido_up"), resp

        def ctap2_up(payload: bytes):
            return fido.exchange(cid, 0x90, payload, timeout=60.0,
                                 on_sent=approve_up)

        # U2F_VERSION over CTAPHID MSG (no user presence).
        apdu = bytes([0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        cmd, body = fido.exchange(cid, 0x83, apdu)
        assert cmd == 0x83 and body.endswith(b"U2F_V2\x90\x00"), body

        # A multi-report CBOR request (26 reports, well past the old 8-report
        # USB queue) must be reassembled without dropping packets mid-flight;
        # GetInfo with a non-empty body returns INVALID_PARAMETER normally.
        cmd, body = fido.exchange(cid, 0x90, b"\x04" + b"\xff" * 1500,
                                  timeout=10.0)
        assert cmd == 0x90 and body == b"\x02", (cmd, body[:8])

        b64u = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")

        def run_flow(username: str, resident: bool):
            client = SiteClient(auth_site_url)
            password = "usb-fido-pass-1"
            st, reg = client.post("/api/register", {
                "username": username, "password": password})
            assert st == 200, reg
            st, conf = client.post("/api/totp/confirm", {
                "code": auth_server.totp_at(reg["totp"]["secret"])})
            assert st == 200 and conf["user"]["totp_enabled"], conf
            st, options = client.post("/api/webauthn/register/options",
                                      {"resident_key": resident})
            assert st == 200, options
            pk = options["publicKey"]
            rp, user = pk["rp"], pk["user"]
            cd_raw = json.dumps({
                "type": "webauthn.create",
                "challenge": pk["challenge"],
                "origin": auth_site_url,
                "crossOrigin": False,
            }, separators=(",", ":"), ensure_ascii=False).encode()
            uid = base64.urlsafe_b64decode(
                user["id"] + "=" * ((4 - len(user["id"]) % 4) % 4))
            mc_req = {
                1: hashlib.sha256(cd_raw).digest(),
                2: {"id": rp["id"], "name": rp["name"]},
                3: {"id": uid, "name": user["name"],
                    "displayName": user["displayName"]},
                4: [{"type": "public-key", "alg": -7}],
                7: {"rk": resident, "up": True},
            }
            cmd, body = ctap2_up(b"\x01" + cbor_encode(mc_req))
            assert cmd == 0x90 and body and body[0] == 0, body.hex()
            att = cbor_decode(body[1:])
            assert att[1] == "packed" and att[3]["alg"] == -7, att
            auth_data = att[2]
            assert auth_data[32] & 0x40
            cid_len = int.from_bytes(auth_data[53:55], "big")
            cred_id = auth_data[55:55 + cid_len]
            state = ui.cmd("CMD:FIDO_STATE")
            assert "creds=1" in state, state
            assert f"resident={1 if resident else 0}" in state, state
            att_obj = cbor_encode({
                "fmt": att[1], "attStmt": att[3], "authData": auth_data})
            reg_cred = {
                "id": b64u(cred_id), "rawId": b64u(cred_id),
                "type": "public-key",
                "response": {
                    "clientDataJSON": b64u(cd_raw),
                    "attestationObject": b64u(att_obj),
                    "transports": ["usb"],
                },
            }
            st, vr = client.post("/api/webauthn/register/verify", {
                "flow_id": options["flow_id"], "credential": reg_cred})
            assert st == 200, vr

            st, lopts = client.post(
                "/api/webauthn/login/options",
                {} if resident else {"username": username})
            assert st == 200, lopts
            cd2_raw = json.dumps({
                "type": "webauthn.get",
                "challenge": lopts["publicKey"]["challenge"],
                "origin": auth_site_url,
                "crossOrigin": False,
            }, separators=(",", ":"), ensure_ascii=False).encode()
            ga_req = {1: rp["id"], 2: hashlib.sha256(cd2_raw).digest(),
                      5: {"up": True}}
            if not resident:
                ga_req[3] = [{"type": "public-key", "id": cred_id}]
            cmd, body = ctap2_up(b"\x02" + cbor_encode(ga_req))
            assert cmd == 0x90 and body and body[0] == 0, body.hex()
            ga = cbor_decode(body[1:])
            assert ga[1]["id"] == cred_id
            uh = ga.get(4, {}).get("id")
            assert uh == (uid if resident else None), uh
            resp = {
                "clientDataJSON": b64u(cd2_raw),
                "authenticatorData": b64u(ga[2]),
                "signature": b64u(ga[3]),
            }
            if uh is not None:
                resp["userHandle"] = b64u(uh)
            st, login = client.post("/api/webauthn/login/verify", {
                "flow_id": lopts["flow_id"],
                "credential": {
                    "id": reg_cred["id"], "rawId": reg_cred["rawId"],
                    "type": "public-key", "response": resp,
                },
            })
            assert st == 200 and login["user"]["username"] == username, login
            st, me = client.get("/api/me")
            assert st == 200 and me["user"]["username"] == username, me

            cmd, body = ctap2_up(b"\x07")
            assert cmd == 0x90 and body and body[0] == 0, body.hex()
            assert "creds=0" in ui.cmd("CMD:FIDO_STATE")

        run_flow("usb_fido_resident", True)
        run_flow("usb_fido_u2fstyle", False)
    finally:
        try:
            if cid is not None and "creds=0" not in ui.cmd("CMD:FIDO_STATE"):
                fido.exchange(cid, 0x90, b"\x07", timeout=30.0,
                              on_sent=lambda: ui.cmd("CMD:FIDO_UP:approve"))
        except Exception:
            pass
        fido.close()


def test_hid_keyboard_types_password_manager_field(composite):
    ui = composite.ui
    assert "sink=usb-hid" in ui.cmd("CMD:HID_STATE"), ui.cmd("CMD:HID_STATE")
    nodes = _find_keyboard_event_nodes()
    assert nodes, "no OSM USB HID keyboard evdev node found"
    node = nodes[0]

    _sweep_home(ui)
    ui.tap_obj("home_app_passwords")
    ui.wait_for(lambda: ui.ui_state().get("screen") == "PASSWORDS",
                timeout=5.0, desc="PASSWORDS")
    before = {i for i in range(1, 33)
              if ui.find_rect(f"pm_entry_row:{i}") is not None}
    ui.tap_obj("pm_add_entry_btn")
    ui.open_textarea("pm_new_title_input")
    ui.type_text("KbdTest")
    ui.tap_obj("pm_new_save_btn")
    ui.wait_for(lambda: ui.ui_state().get("screen") == "PM_ENTRY",
                timeout=5.0, desc="PM_ENTRY")
    ui.tap_obj("pm_edit_btn")
    ui.tap_obj("pm_add_field_btn")
    ui.tap_obj("pm_type_password_btn")
    ui.open_textarea("pm_field_value_input")
    ui.type_text("OSMtest123")
    ui.tap_obj("pm_field_save_btn")
    ui.wait_for(lambda: ui.ui_state().get("modals") == "0",
                timeout=5.0, desc="field saved")
    ui.tap_obj("pm_done_btn")
    ui.tap_obj("back_btn")
    ui.wait_for(lambda: ui.ui_state().get("screen") == "PASSWORDS",
                timeout=5.0, desc="PASSWORDS after save")
    after = {i for i in range(1, 33)
             if ui.find_rect(f"pm_entry_row:{i}") is not None}
    new_ids = sorted(after - before)
    assert len(new_ids) == 1, (before, after)
    entry_id = new_ids[0]
    ui.tap_obj(f"pm_entry_row:{entry_id}")
    ui.wait_for(lambda: ui.ui_state().get("screen") == "PM_ENTRY",
                timeout=5.0, desc="PM_ENTRY for send")
    assert ui.text("pm_field_value:0") == "OSMtest123"

    fd = os.open(node, os.O_RDONLY | os.O_NONBLOCK)
    events: list[tuple] = []
    stop = False

    def reader():
        while not stop:
            r, _, _ = select.select([fd], [], [], 0.05)
            if not r:
                continue
            try:
                data = os.read(fd, 24 * 256)
            except OSError:
                continue
            for off in range(0, len(data) - 23, 24):
                events.append(struct.unpack_from("<qqHHi", data, off))

    th = threading.Thread(target=reader)
    th.start()
    try:
        ui.long_press_obj("pm_field_row:0", ms=700)
        time.sleep(0.3)
    finally:
        stop = True
        th.join(timeout=2.0)
        os.close(fd)
    shift = False
    typed = []
    for _s, _u, ev_type, code, value in events:
        if ev_type != 1:
            continue
        if code in (42, 54):
            shift = value != 0
            continue
        if value != 1:
            continue
        pair = _KEYCODES.get(code)
        if pair:
            typed.append(pair[1 if shift else 0])
    assert "".join(typed) == "OSMtest123", (typed, events)
    assert "Sent to keyboard" in (ui.text("pm_send_status") or "")

    # Delete the test entry.
    ui.tap_obj("pm_edit_btn")
    ui.tap_obj("pm_delete_entry_btn")
    ui.tap_obj("pm_delete_confirm_btn")
    ui.wait_for(lambda: ui.ui_state().get("screen") == "PASSWORDS"
                and ui.find_rect(f"pm_entry_row:{entry_id}") is None,
                timeout=5.0, desc="PM entry deleted")
    ui.tap_obj("back_btn")
    ui.wait_for(lambda: ui.ui_state().get("screen") == "HOME",
                timeout=5.0, desc="HOME after PM delete")


def test_signed_ota_install_reboots_to_inactive_slot(composite):
    ca, ui = composite.ca, composite.ui
    image_path = ROOT / "firmware" / "build" / "osm_firmware.bin"
    if not image_path.is_file():
        pytest.skip("firmware/build/osm_firmware.bin missing; build dev firmware first")
    image = image_path.read_bytes()
    assert struct.unpack_from("<I", image, 32)[0] == 0xABCD5432
    version = image[48:80].split(b"\0", 1)[0].decode("ascii")
    project = image[80:112].split(b"\0", 1)[0].decode("ascii")
    assert project == "osm_firmware" and version
    blob = fw.build_package(
        image, version=version, build="usb-hardware", board="es3c35p",
        seed=fw._read_key_text(fw.DEV_KEY_FILE.read_text()),
        secure_version=fw._read_security_version())

    _sweep_home(ui)
    _ensure_host(ca, ui)
    slot_before = _diag(ui)["fw_slot"]
    pending = []
    begin_update(ca, blob)
    status = poll_until(
        ca, pending,
        lambda d: d == b"OSM:FW_STATUS:prompt"
        or d.startswith((b"OSM:FW_DENIED:", b"OSM:FW_ERROR:")),
        timeout=10.0, desc="update prompt")
    assert status == b"OSM:FW_STATUS:prompt", status
    ui.wait_for(lambda: ui.find_rect("update_install_btn") is not None,
                timeout=6.0, desc="update_install_btn")
    ui.tap_obj("update_install_btn", timeout=8.0)
    ready = poll_until(
        ca, pending,
        lambda d: d.startswith((b"OSM:FW_READY:", b"OSM:FW_ERROR:",
                                b"OSM:FW_DENIED:")),
        timeout=15.0, desc="FW_READY")
    assert ready.startswith(b"OSM:FW_READY:2:"), ready
    info = parse_fw_ready(ready)
    assert info["image_size"] == len(image)
    assert info["max_frame"] > 200 and info["window"] >= 8192, info
    t0 = time.time()
    send_stream_image(ca, pending, image, info["max_frame"], info["window"],
                      timeout=45.0)
    transferred = time.time() - t0
    installed = poll_until(
        ca, pending,
        lambda d: d.startswith((b"OSM:FW_INSTALLED:", b"OSM:FW_ERROR:")),
        timeout=60.0, desc="FW_INSTALLED")
    elapsed = time.time() - t0
    assert installed == f"OSM:FW_INSTALLED:{version}:usb-hardware".encode(), installed
    print(f"  USB OTA: {len(image)} B, max_frame={info['max_frame']} "
          f"window={info['window']}, stream={transferred:.2f}s, "
          f"stream+verify/install={elapsed:.2f}s "
          f"({len(image) / elapsed / 1024:.1f} KB/s); "
          f"{ui.cmd('CMD:FW_STATE')}", flush=True)
    ca.disconnect()

    # A dev one-shot composite boot returns to USB-Serial/JTAG after reboot.
    usj = _wait_tty(USJ_PID, timeout=40.0)
    time.sleep(0.8)
    boot = FirmwareUi(usj)
    try:
        assert boot.wait_ready(timeout=10).startswith("CMD:PONG:")
        after = json.loads(boot.cmd("CMD:DIAG").split("CMD:DIAG:", 1)[1])
        assert after["fw_slot"] != slot_before, (slot_before, after)
        assert after["fw"] == version
        lk = boot.lock_state()
        assert lk["locked"] == 1 and lk["hosts"] >= 1, lk
    finally:
        boot.close()


def test_composite_debug_reset_replies_and_reboots_to_usj():
    """CMD:RESET on the composite CDC debug mux must reply before rebooting.

    Runs after the signed OTA test (one-shot composite returns to USJ after
    its reboot). Arms a fresh one-shot composite boot (or uses an already
    active composite session), verifies the debug reply survives
    re-enumeration, and checks the board returns to USJ with the one-shot NVS
    flag cleared and data/lock state preserved.
    """
    comp = _tty_for(COMPOSITE_PID)
    before = None
    if comp is None:
        usj = _wait_tty(USJ_PID, timeout=40.0)
        time.sleep(0.6)
        boot = FirmwareUi(usj)
        try:
            assert boot.wait_ready(timeout=10).startswith("CMD:PONG:")
            before = _diag(boot)
            resp = boot.cmd("CMD:USB_OTG:300", timeout=5.0)
            assert resp.startswith("CMD:OK:usb_otg_armed:"), resp
        finally:
            boot.close()
        comp = _wait_tty(COMPOSITE_PID, timeout=25.0)
        time.sleep(0.5)

    ca = UsbCdcClient(comp, "USB Composite Reset Test")
    try:
        assert ca.open(), ca.last_error
        dbg = RemoteDebugUi(ca.debug_cmd)
        assert dbg.wait_ready(timeout=10).startswith("CMD:PONG:")
        assert dbg.cmd("CMD:USB_STATE", timeout=5.0).startswith("CMD:USB_STATE:")
        if before is None:
            before = _diag(dbg)
        resp = dbg.cmd("CMD:RESET", timeout=5.0)
        assert resp.startswith("CMD:OK:reset"), resp
    finally:
        try:
            ca.disconnect()
        except Exception:
            pass

    ui = _wait_debug_console(timeout=30.0, ready_timeout=6.0)
    try:
        usb = ui.cmd("CMD:USB_STATE", timeout=5.0)
        assert "active=0" in usb and "one_shot=0" in usb and "armed=0" in usb, usb
        lk = ui.lock_state()
        assert lk["pin"] == 1 and lk["locked"] == before["locked"], (before, lk)
        assert lk["corrupt"] == 0, lk
        diag = _diag(ui)
        assert diag["reset"] in ("Software", "Power-on", "USB"), diag
        assert diag["fw"] == before["fw"], (before, diag)
    finally:
        ui.close()

def test_locked_usb_fido_blocked_and_cdc_frames_discarded():
    """Locked composite USB: no FIDO replies, and CDC binary frames are
    discarded completely without hidden CMD lines executing."""
    comp = _tty_for(COMPOSITE_PID)
    if comp is None:
        usj = _wait_tty(USJ_PID, timeout=40.0)
        time.sleep(0.5)
        boot = FirmwareUi(usj)
        try:
            assert boot.wait_ready(timeout=10).startswith("CMD:PONG:")
            resp = boot.cmd("CMD:USB_OTG:300", timeout=5.0)
            assert resp.startswith("CMD:OK:usb_otg_armed:"), resp
        finally:
            boot.close()
        comp = _wait_tty(COMPOSITE_PID, timeout=25.0)
        time.sleep(0.5)

    ca = UsbCdcClient(comp, "USB Locked Gate Test")
    fido = None
    try:
        assert ca.open(), ca.last_error
        ui = RemoteDebugUi(ca.debug_cmd)
        assert ui.wait_ready(timeout=10).startswith("CMD:PONG:")
        if ui.lock_state()["locked"]:
            ui.open_textarea("lock_pin_input")
            ui.type_text(PIN)
            ui.tap_obj("unlock_btn", timeout=60.0)
        ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME", timeout=10.0,
                    desc="HOME before lock gate test")

        resp = ui.cmd("CMD:LOCK", timeout=8.0)
        assert resp.startswith("CMD:OK:lock"), resp
        lk = ui.lock_state()
        assert lk["locked"] == 1 and lk["transport"] == 0 and lk["sd"] == 0, lk

        # A binary CDC frame whose payload contains newline-delimited debug
        # commands must be discarded as a frame; only the following real
        # command line should execute, producing exactly one response.
        ser = ca.sock.ser
        try:
            ser.reset_input_buffer()
        except Exception:
            pass
        old_timeout = ser.timeout
        ser.timeout = 0.15
        try:
            payload = (b"\nCMD:PING\n" + b"A" * 64)[:64]
            frame = struct.pack("!IH", len(payload), CHAR_UUID_RX) + payload
            ser.write(frame + b"CMD:PING\n")
            ser.flush()
            raw = b""
            deadline = time.time() + 1.5
            while time.time() < deadline:
                chunk = ser.read(256)
                if chunk:
                    raw += chunk
                    if raw.count(b"CMD:PONG:") >= 1:
                        time.sleep(0.2)
                        raw += ser.read(256)
                        break
            assert raw.count(b"CMD:PONG:") == 1, raw
        finally:
            ser.timeout = old_timeout

        # FIDO HID input is ignored while locked (no response to CTAPHID_INIT).
        fido = HidrawFido(_select_fido_node())
        fido.write_report(
            struct.pack(">IBH", 0xFFFFFFFF, 0x86, 8) + bytes(range(8)) + b"\0" * 49)
        try:
            fido.read_report(timeout=0.8)
            raise AssertionError("locked USB FIDO replied to CTAPHID_INIT")
        except AssertionError as exc:
            assert "timed out" in str(exc), str(exc)

        # Unlocking restores FIDO HID responses.
        ui.open_textarea("lock_pin_input")
        ui.type_text(PIN)
        ui.tap_obj("unlock_btn", timeout=60.0)
        ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME", timeout=10.0,
                    desc="HOME after unlock")
        cid = fido.init()
        assert cid and cid != 0xFFFFFFFF
        fido.close()
        fido = None

        ui.cmd("CMD:LOCK", timeout=8.0)
    finally:
        if fido is not None:
            fido.close()
        try:
            ca.debug_cmd("CMD:RESET", timeout=5.0)
        except Exception:
            pass
        try:
            ca.disconnect()
        except Exception:
            pass
    ui2 = _wait_debug_console(timeout=30.0, ready_timeout=6.0)
    try:
        usb = ui2.cmd("CMD:USB_STATE", timeout=5.0)
        assert "active=0" in usb and "one_shot=0" in usb and "armed=0" in usb, usb
        lk = ui2.lock_state()
        assert lk["locked"] == 1 and lk["transport"] == 0, lk
    finally:
        ui2.close()
