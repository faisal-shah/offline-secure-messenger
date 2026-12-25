# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "bleak",
#     "cryptography",
#     "pyserial",
#     "pytest",
# ]
# ///
"""End-to-end OSM device tests against the local Auth Test Site.

Gated by OSM_HARDWARE_AUTH_SITE_TEST=1; requires the dev board on the
USB-Serial/JTAG debug console (or set OSM_PORT) with PIN 123456 and a bonded
BlueZ host (default OSM BLE address CC:68:C7:8D:F3:BE, override with
OSM_BLE_ADDRESS).

1. Password/TOTP: sync the device clock through Date & Time, provision the
   website's TOTP secret into the OSM Authenticator through touch injection,
   read the code displayed by the device, and log into the site's
   password+TOTP endpoint with it.
2. WebAuthn/FIDO2 over real BLE FIDO GATT: register a discoverable credential
   on the site (MakeCredential), verify the site's attestation, sign in
   usernameless via GetAssertion, then wipe it with CTAP2 Reset.
3. U2F-style non-discoverable credential over BLE: register with rk=false,
   sign in with username-restricted allowList, verify the site rejects
   missing userHandle expectations, and Reset.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import http.cookiejar
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "auth_test_site"))

import server as auth_server  # noqa: E402
from fido2_helpers import cbor_decode, cbor_encode  # noqa: E402
from osm_dev.hw_ui import FirmwareUi  # noqa: E402

SERVER = ROOT / "tools" / "auth_test_site" / "server.py"
BLE_ADDR = os.environ.get("OSM_BLE_ADDRESS", "CC:68:C7:8D:F3:BE")
PIN = os.environ.get("OSM_HW_PIN", "123456")
PORT = os.environ.get("OSM_PORT")  # None -> FirmwareUi auto-detects /dev/ttyACM*

CP_UUID = "f1d0fff1-deaa-ecee-b42f-c9ba7ed623bb"
STATUS_UUID = "f1d0fff2-deaa-ecee-b42f-c9ba7ed623bb"
CP_LEN_UUID = "f1d0fff3-deaa-ecee-b42f-c9ba7ed623bb"
REV_UUID = "f1d0fff4-deaa-ecee-b42f-c9ba7ed623bb"

pytestmark = pytest.mark.skipif(
    os.environ.get("OSM_HARDWARE_AUTH_SITE_TEST") != "1",
    reason="set OSM_HARDWARE_AUTH_SITE_TEST=1 to run device auth-site tests",
)


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(scope="module")
def site_url():
    port = free_port()
    proc = subprocess.Popen(
        [sys.executable, str(SERVER), "--port", str(port)],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True,
    )
    url = f"http://localhost:{port}"
    try:
        deadline = time.time() + 8.0
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/health", timeout=1) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.1)
        else:
            out, err = proc.communicate(timeout=1)
            raise RuntimeError(f"test site did not start: {out}\n{err}")
        yield url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        for stream in (proc.stdout, proc.stderr):
            if stream:
                stream.close()


class SiteClient:
    def __init__(self, base: str):
        self.base = base.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))

    def request(self, method: str, path: str, body: dict | None = None):
        data = None
        headers = {"Accept": "application/json", "Origin": self.base}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data,
                                     headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=10) as res:
                raw = res.read()
                return res.status, json.loads(raw.decode()) if raw else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                payload = json.loads(raw.decode()) if raw else {}
            except Exception:
                payload = {"error": raw.decode(errors="replace")}
            return exc.code, payload

    def post(self, path: str, body: dict):
        return self.request("POST", path, body)

    def get(self, path: str):
        return self.request("GET", path)


def open_board() -> FirmwareUi:
    deadline = time.time() + 20
    last = None
    while time.time() < deadline:
        ui = None
        try:
            ui = FirmwareUi(PORT)
            ui.wait_ready(timeout=4.0)
            break
        except Exception as exc:
            last = exc
            if ui:
                ui.close()
            time.sleep(0.3)
    else:
        raise AssertionError(f"board did not become ready: {last!r}")
    try:
        if ui.lock_state()["locked"]:
            try:
                ui.cmd("CMD:POWER:ON")
            except Exception:
                pass
            ui.open_textarea("lock_pin_input")
            ui.type_text(PIN)
            ui.tap_obj("unlock_btn", timeout=60.0)
        ui.wait_for(lambda: ui.ui_state().get("screen") == "HOME",
                    timeout=10.0, desc="HOME after unlock")
        return ui
    except Exception:
        ui.close()
        raise


def sweep_home(ui: FirmwareUi):
    if ui.ui_state().get("screen") != "HOME":
        # Back from TOTP_ENTRY / TOTP / other screens via bottom-edge swipe.
        try:
            ui.swipe(160, 470, 160, 300, steps=10, timeout=10.0)
        except Exception:
            pass
        ui.wait_for(lambda: ui.ui_state().get("screen") == "HOME",
                    timeout=5.0, desc="HOME after swipe")


def sync_clock(ui: FirmwareUi):
    """Set the device clock through its Date & Time screen (minute precision)."""
    sweep_home(ui)
    ui.tap_obj("home_app_time")
    ui.wait_for(lambda: ui.ui_state().get("screen") == "TIME",
                timeout=5.0, desc="TIME screen")
    # Align close to a host minute boundary so the minute-only input leaves
    # the device clock within a few seconds of the host (TOTP tolerance is
    # one 30-second step either way). Enter local time using the device's
    # stored UTC offset (set by Companion time sync) so the resulting epoch
    # matches the host UTC clock.
    clock = ui.clock()
    assert clock is not None, "device did not answer CMD:TIME"
    tz_min = clock["tz"]
    while time.time() % 60 > 5.0:
        time.sleep(0.2)
    target = int(time.time()) // 60 * 60
    local = time.gmtime(target + tz_min * 60)
    hour12 = local.tm_hour % 12 or 12
    time_value = f"{hour12}:{local.tm_min:02d}"
    for field, value in (
            ("date_input", time.strftime("%Y-%m-%d", local)),
            ("time_input", time_value)):
        old = ui.text(field) or ""
        ui.open_textarea(field)
        if old:
            ui.backspace(len(old))
        ui.type_text(value)
        assert ui.text(field) == value, (field, ui.text(field), value)
    want_ampm = "AM" if local.tm_hour < 12 else "PM"
    if ui.text("time_ampm_btn") != want_ampm:
        ui.tap_obj("time_ampm_btn")
    assert ui.text("time_ampm_btn") == want_ampm
    ui.tap_obj("time_save_btn")
    ui.wait_for(lambda: ui.text("time_message") == "Clock updated",
                timeout=5.0, desc="clock updated")
    sweep_home(ui)


def delete_totp_entry(ui: FirmwareUi, entry_id: int):
    sweep_home(ui)
    if ui.ui_state().get("screen") != "TOTP":
        ui.tap_obj("home_app_auth")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "TOTP",
                    timeout=5.0, desc="TOTP screen")
    if ui.find_rect(f"totp_entry_row:{entry_id}") is None:
        return
    ui.tap_obj(f"totp_entry_row:{entry_id}")
    ui.wait_for(lambda: ui.ui_state().get("screen") == "TOTP_ENTRY",
                timeout=5.0, desc="TOTP_ENTRY")
    ui.tap_obj("totp_edit_btn")
    ui.wait_for(lambda: ui.find_rect("totp_delete_entry_btn") is not None,
                timeout=5.0, desc="delete button")
    ui.tap_obj("totp_delete_entry_btn")
    ui.wait_for(lambda: ui.ui_state().get("modals") == "1",
                timeout=5.0, desc="delete confirmation")
    ui.tap_obj("totp_delete_confirm_btn")
    ui.wait_for(lambda: ui.ui_state().get("screen") == "TOTP"
                and ui.ui_state().get("modals") == "0",
                timeout=5.0, desc="TOTP after delete")
    sweep_home(ui)


def test_site_password_totp_with_osm_authenticator(site_url):
    client = SiteClient(site_url)
    username, password = "osm_totp_e2e", "device-totp-pass-1"
    status, reg = client.post("/api/register", {
        "username": username, "password": password})
    assert status == 200, reg
    secret = reg["totp"]["secret"]
    status, confirmed = client.post("/api/totp/confirm", {
        "code": auth_server.totp_at(secret)})
    assert status == 200 and confirmed["user"]["totp_enabled"], confirmed
    status, _ = client.post("/api/logout", {})
    assert status == 200

    ui = open_board()
    created_ids: set[int] = set()
    try:
        sync_clock(ui)
        ui.tap_obj("home_app_auth")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "TOTP",
                    timeout=5.0, desc="TOTP screen")
        before = {i for i in range(1, 33)
                  if ui.find_rect(f"totp_entry_row:{i}") is not None}
        ui.tap_obj("totp_add_btn")
        assert ui.ui_state().get("modals") == "1"
        ui.open_textarea("totp_new_uri_input")
        ui.type_text(secret)
        ui.tap_obj("totp_new_save_btn")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "TOTP" and
                    ui.ui_state().get("modals") == "0", timeout=5.0,
                    desc="TOTP saved")
        after = {i for i in range(1, 33)
                 if ui.find_rect(f"totp_entry_row:{i}") is not None}
        created_ids = after - before
        assert len(created_ids) == 1, (before, after)
        entry_id = next(iter(created_ids))
        code = ui.wait_for(
            lambda: (ui.text(f"totp_entry_code:{entry_id}") or "").strip()
            if re.fullmatch(r"[0-9]{6}", (ui.text(f"totp_entry_code:{entry_id}") or "").strip())
            else None,
            timeout=8.0, desc="device TOTP code")
        status, login = client.post("/api/login/password", {
            "username": username, "password": password, "code": code})
        if status != 200:
            # A code read right at a 30 s boundary can expire; try the new code.
            time.sleep(1.2)
            code = ui.text(f"totp_entry_code:{entry_id}").strip()
            status, login = client.post("/api/login/password", {
                "username": username, "password": password, "code": code})
        assert status == 200, login
        assert login["user"]["username"] == username
        status, me = client.get("/api/me")
        assert status == 200 and me["user"]["username"] == username
    finally:
        for entry_id in sorted(created_ids):
            try:
                delete_totp_entry(ui, entry_id)
            except Exception as exc:
                print(f"WARN: could not delete test TOTP entry {entry_id}: {exc}")
        try:
            if not ui.lock_state()["locked"]:
                ui.cmd("CMD:LOCK")
        except Exception:
            pass
        ui.close()


async def _ble_send_payload(cp_write, payload):
    """Send a CTAP2 payload over the OSM BLE FIDO GATT framing."""
    max_frag = 20
    frames = []
    total = len(payload)
    first = bytes([0x83, (total >> 8) & 0xFF, total & 0xFF]) + payload[:max_frag - 3]
    frames.append(first)
    off = max_frag - 3
    seq = 0
    while off < total:
        chunk = payload[off:off + max_frag - 1]
        frames.append(bytes([seq & 0x7F]) + chunk)
        off += len(chunk)
        seq = (seq + 1) & 0x7F
    for frame in frames:
        # A fragment may be rejected transiently while the previous one is
        # being queued; retry a few times.
        for attempt in range(20):
            try:
                await cp_write(frame)
                break
            except Exception:
                if attempt == 19:
                    raise
                await asyncio.sleep(0.02)
        await asyncio.sleep(0.012)


async def _ble_receive(queue, board_cmd, timeout=15.0):
    deadline = time.time() + timeout
    total = None
    buf = bytearray()
    approved = False
    while time.time() < deadline:
        try:
            frag = await asyncio.wait_for(
                queue.get(), timeout=max(0.05, deadline - time.time()))
        except asyncio.TimeoutError:
            break
        if not frag:
            continue
        b0 = frag[0]
        if b0 & 0x80:
            ccmd = b0
            length = (frag[1] << 8) | frag[2]
            if ccmd == 0x82:  # CTAP_BLE_KEEPALIVE
                status = frag[3] if len(frag) > 3 else 0
                if status == 0x02 and not approved:
                    approved = True
                    await asyncio.to_thread(
                        board_cmd, "CMD:FIDO_UP:approve", 8.0)
                continue
            if ccmd == 0xBF:
                raise AssertionError(
                    f"FIDO BLE error 0x{frag[3] if len(frag) > 3 else 0:02x}")
            if ccmd != 0x83:
                continue
            total = length
            buf = bytearray(frag[3:3 + length])
            if len(buf) >= total:
                return bytes(buf[:total])
        else:
            if total is None:
                continue
            buf.extend(frag[1:])
            if len(buf) >= total:
                return bytes(buf[:total])
    raise TimeoutError("timeout waiting for FIDO BLE response")


async def _ble_fido_session(client: SiteClient, site_url, options,
                            username, board_cmd, *, resident: bool):
    from bleak import BleakClient, BleakScanner

    origin = site_url.rstrip("/")
    challenge = options["publicKey"]["challenge"]
    rp = options["publicKey"]["rp"]
    user = options["publicKey"]["user"]
    client_data = {
        "type": "webauthn.create",
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": False,
    }
    client_data_raw = json.dumps(
        client_data, separators=(",", ":"), ensure_ascii=False).encode()
    client_data_hash = hashlib.sha256(client_data_raw).digest()
    user_id = base64.urlsafe_b64decode(
        user["id"] + "=" * ((4 - len(user["id"]) % 4) % 4))
    mc_req = {
        1: client_data_hash,
        2: {"id": rp["id"], "name": rp["name"]},
        3: {"id": user_id, "name": user["name"],
            "displayName": user["displayName"]},
        4: [{"type": "public-key", "alg": -7}],
        7: {"rk": resident, "up": True},
    }
    mc_payload = b"\x01" + cbor_encode(mc_req)

    device = await BleakScanner.find_device_by_address(BLE_ADDR, timeout=8.0)
    if device is None:
        raise AssertionError(f"BLE device {BLE_ADDR} not found")
    ble = BleakClient(device, timeout=25.0)
    await ble.connect()
    try:
        queue: asyncio.Queue = asyncio.Queue()

        def on_status(_sender, data):
            queue.put_nowait(bytes(data))

        await ble.start_notify(STATUS_UUID, on_status)
        cp_len_raw = await ble.read_gatt_char(CP_LEN_UUID)
        assert cp_len_raw and cp_len_raw[0] == 20, cp_len_raw
        await ble.write_gatt_char(REV_UUID, b"\x20", response=True)

        async def cp_write(frame):
            await ble.write_gatt_char(CP_UUID, frame, response=False)

        await _ble_send_payload(cp_write, mc_payload)
        mc_rsp = await _ble_receive(queue, board_cmd, timeout=15.0)
        assert mc_rsp and mc_rsp[0] == 0, mc_rsp.hex()
        att = cbor_decode(mc_rsp[1:])
        assert att[1] == "packed" and att[3]["alg"] == -7, att
        auth_data = att[2]
        assert auth_data[32] & 0x40
        cid_len = int.from_bytes(auth_data[53:55], "big")
        cred_id = auth_data[55:55 + cid_len]

        state = board_cmd("CMD:FIDO_STATE", 6.0)
        assert "creds=1" in state, state
        assert f"resident={1 if resident else 0}" in state, state

        attestation_obj = cbor_encode({
            "fmt": att[1], "attStmt": att[3], "authData": auth_data})
        reg_cred = {
            "id": base64.urlsafe_b64encode(cred_id).decode().rstrip("="),
            "rawId": base64.urlsafe_b64encode(cred_id).decode().rstrip("="),
            "type": "public-key",
            "response": {
                "clientDataJSON": base64.urlsafe_b64encode(
                    client_data_raw).decode().rstrip("="),
                "attestationObject": base64.urlsafe_b64encode(
                    attestation_obj).decode().rstrip("="),
                "transports": ["ble"],
            },
        }
        status, reg = client.post("/api/webauthn/register/verify", {
            "flow_id": options["flow_id"], "credential": reg_cred})
        assert status == 200, reg

        # ---- GetAssertion/login ----
        login_body = {} if resident else {"username": username}
        status, login_opts = client.post(
            "/api/webauthn/login/options", login_body)
        assert status == 200, login_opts
        challenge2 = login_opts["publicKey"]["challenge"]
        client_data2 = {
            "type": "webauthn.get",
            "challenge": challenge2,
            "origin": origin,
            "crossOrigin": False,
        }
        client_data2_raw = json.dumps(
            client_data2, separators=(",", ":"), ensure_ascii=False).encode()
        client_data2_hash = hashlib.sha256(client_data2_raw).digest()
        ga_req = {1: rp["id"], 2: client_data2_hash, 5: {"up": True}}
        if not resident:
            ga_req[3] = [{"type": "public-key", "id": cred_id}]
        await _ble_send_payload(cp_write, b"\x02" + cbor_encode(ga_req))
        ga_rsp = await _ble_receive(queue, board_cmd, timeout=15.0)
        assert ga_rsp and ga_rsp[0] == 0, ga_rsp.hex()
        ga = cbor_decode(ga_rsp[1:])
        assert ga[1]["id"] == cred_id
        ga_auth = ga[2]
        ga_sig = ga[3]
        user_handle = ga.get(4, {}).get("id")
        if resident:
            assert user_handle == user_id, (user_handle, user_id)
        else:
            assert user_handle is None, user_handle
        response = {
            "clientDataJSON": base64.urlsafe_b64encode(
                client_data2_raw).decode().rstrip("="),
            "authenticatorData": base64.urlsafe_b64encode(
                ga_auth).decode().rstrip("="),
            "signature": base64.urlsafe_b64encode(
                ga_sig).decode().rstrip("="),
        }
        if user_handle is not None:
            response["userHandle"] = base64.urlsafe_b64encode(
                user_handle).decode().rstrip("=")
        assertion_cred = {
            "id": reg_cred["id"],
            "rawId": reg_cred["rawId"],
            "type": "public-key",
            "response": response,
        }
        status, login = client.post("/api/webauthn/login/verify", {
            "flow_id": login_opts["flow_id"], "credential": assertion_cred})
        assert status == 200 and login["user"]["username"] == username, login
        status, me = client.get("/api/me")
        assert status == 200 and me["user"]["username"] == username, me

        # ---- CTAP2 Reset wipes the test credential ----
        await _ble_send_payload(cp_write, b"\x07")
        reset_rsp = await _ble_receive(queue, board_cmd, timeout=15.0)
        assert reset_rsp and reset_rsp[0] == 0, reset_rsp.hex()
        assert "creds=0" in board_cmd("CMD:FIDO_STATE", 6.0)
    finally:
        try:
            await ble.disconnect()
        except Exception:
            pass


def _run_ble_site_flow(site_url, username, *, resident: bool):
    client = SiteClient(site_url)
    password = "device-fido-pass-1"
    status, reg = client.post("/api/register", {
        "username": username, "password": password})
    assert status == 200, reg
    status, conf = client.post("/api/totp/confirm", {
        "code": auth_server.totp_at(reg["totp"]["secret"])})
    assert status == 200 and conf["user"]["totp_enabled"], conf

    ui = open_board()
    try:
        state = ui.cmd("CMD:FIDO_STATE")
        m = re.search(r"creds=(\d+)", state)
        assert m and m.group(1) == "0", f"refusing to Reset existing creds: {state}"
        reg_body = {} if resident else {"resident_key": False}
        status, options = client.post(
            "/api/webauthn/register/options", reg_body)
        assert status == 200, options

        def board_cmd(cmd, timeout=8.0):
            ui.buf = b""
            return ui.cmd(cmd, timeout=timeout)

        asyncio.run(_ble_fido_session(client, site_url, options, username,
                                      board_cmd, resident=resident))
        # CTAP2 Reset wiped the device credential; the test site's own record
        # remains until this server process exits, with the incremented counter.
        assert "creds=0" in ui.cmd("CMD:FIDO_STATE")
        status, creds = client.get("/api/webauthn/credentials")
        assert status == 200 and len(creds["credentials"]) == 1, creds
        assert creds["credentials"][0]["resident"] is resident, creds
        assert creds["credentials"][0]["sign_count"] >= 1, creds
    finally:
        try:
            if not ui.lock_state()["locked"]:
                ui.cmd("CMD:LOCK")
        except Exception:
            pass
        ui.close()


def test_site_webauthn_with_osm_device_over_ble(site_url):
    _run_ble_site_flow(site_url, "osm_fido_ble_e2e", resident=True)


def test_site_u2f_style_non_resident_key_over_ble(site_url):
    _run_ble_site_flow(site_url, "osm_u2f_ble_e2e", resident=False)
