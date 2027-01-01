# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
#     "pynacl",
#     "bleak",
# ]
# ///
"""Hardware BLE direct nearby-exchange test (real ES3C35P responder).

Gated by OSM_HARDWARE_NEARBY_TEST=1. Requires dev firmware with the peer GATT
service (0xFE10/0xFE11), an unlocked board provisioned with a PIN, and a host
BlueZ adapter. Drives the board's real BLE peripheral through the peer wire
protocol (104-byte fixed request/response) and verifies the on-device approval
prompt, status-only rejection frames, per-connection response slots, duplicate
handling, malformed/self rejection, denial, requester disconnect cleanup and
locked-device unreachability. The board is left locked on its original PIN
with only test-created contacts removed.

Environment:
    OSM_PORT        serial port (default auto-detect /dev/ttyACM*)
    OSM_HW_PIN      unlock PIN (default 123456)
    OSM_BLE_NAME    BLE peripheral name (default OSM-F3BC)
    OSM_BLE_ADDR    optional explicit BLE address
"""
from __future__ import annotations

import asyncio
import base64
import os
import secrets
import struct
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

from osm_dev.hw_ui import wait_for_console  # noqa: E402

pytestmark = pytest.mark.skipif(
    os.environ.get("OSM_HARDWARE_NEARBY_TEST") != "1",
    reason="set OSM_HARDWARE_NEARBY_TEST=1 to run against a connected board",
)

ADV_SERVICE_UUID = "0000fe00-0000-1000-8000-00805f9b34fb"
PEER_SERVICE_UUID = "0000fe10-0000-1000-8000-00805f9b34fb"
PEER_CHAR_UUID = "0000fe11-0000-1000-8000-00805f9b34fb"

PEER_WIRE_FMT = "<2sBBBBBB8s32s32s24s"
PEER_WIRE_SIZE = 104
assert struct.calcsize(PEER_WIRE_FMT) == PEER_WIRE_SIZE

STATUS_OK = 0
STATUS_DENIED = 1
STATUS_BUSY = 2
STATUS_BAD = 5
STATUS_PENDING = 7
STATUS_EXISTS = 8

# Wire format name field holds at most 31 bytes; unique suffix avoids touching
# contacts that were already on the board.
RUN_TAG = secrets.token_hex(4)
PEER_NAME = f"HwPeer-{RUN_TAG}"
DUP_NAME = f"HwDup-{RUN_TAG}"
SELF_NAME = f"HwSelf-{RUN_TAG}"
DENY_NAME = f"HwDeny-{RUN_TAG}"
SECOND_NAME = f"HwSec-{RUN_TAG}"
DROP_NAME = f"HwDrop-{RUN_TAG}"
MALFORMED_NAME = f"HwBad-{RUN_TAG}"


def pack_request(name: str, device_id: str, pubkey: bytes,
                 nonce: bytes | None = None) -> bytes:
    nonce = nonce or os.urandom(8)
    nb = name.encode("utf-8")
    ib = device_id.encode("ascii")
    assert 0 < len(nb) < 32 and 0 < len(ib) < 24
    return struct.pack(
        PEER_WIRE_FMT, b"OP", 1, 1, 0, len(nb), len(ib), 0,
        nonce, pubkey, nb.ljust(32, b"\0"), ib.ljust(24, b"\0"))


def parse_response(data: bytes, *, allow_status_only: bool = True) -> dict:
    assert len(data) == PEER_WIRE_SIZE, len(data)
    (magic, version, typ, status, nlen, ilen, reserved, nonce, pubkey,
     name, dev_id) = struct.unpack(PEER_WIRE_FMT, data)
    assert magic == b"OP" and version == 1 and typ == 2 and reserved == 0
    if status in (STATUS_OK, STATUS_EXISTS):
        assert 0 < nlen < 32 and 0 < ilen < 24, (nlen, ilen)
        assert any(pubkey), (
            "OK/EXISTS response must carry the responder public key")
        return {
            "status": status,
            "nonce": nonce,
            "pubkey": pubkey,
            "name": name[:nlen].decode("utf-8"),
            "device_id": dev_id[:ilen].decode("ascii"),
        }
    # Every non-OK response is status+nonce only; the responder must not
    # disclose its stable ID, name or messaging key before approval.
    if allow_status_only:
        assert nlen == 0 and ilen == 0, (status, nlen, ilen)
        assert not any(pubkey), (status, pubkey.hex())
    return {
        "status": status,
        "nonce": nonce,
        "pubkey": bytes(32),
        "name": "",
        "device_id": "",
    }


async def _find_device(name: str, address: str | None, timeout: float = 12.0):
    from bleak import BleakScanner

    def match(dev, adv):
        if address:
            return dev.address.upper() == address.upper()
        return dev.name == name or (adv is not None and adv.local_name == name)

    return await BleakScanner.find_device_by_filter(match, timeout=timeout)


async def _connect(name: str, address: str | None):
    from bleak import BleakClient
    device = await _find_device(name, address)
    assert device is not None, (
        f"OSM BLE peripheral {address or name!r} not found")
    client = BleakClient(device)
    await client.connect()
    assert client.is_connected
    services = list(client.services)
    peer = [s for s in services
            if s.uuid.lower() == PEER_SERVICE_UUID]
    assert peer, (
        f"peer service {PEER_SERVICE_UUID} missing: "
        f"{[s.uuid for s in services]}")
    chars = list(peer[0].characteristics)
    ch = [c for c in chars if c.uuid.lower() == PEER_CHAR_UUID]
    assert ch, f"peer characteristic missing: {[c.uuid for c in chars]}"
    props = {p.lower() for p in ch[0].properties}
    assert "read" in props and "write" in props, props
    return client, ch[0].uuid


async def _read_until_final(client, char_uuid, timeout: float = 8.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        resp = parse_response(bytes(await client.read_gatt_char(char_uuid)))
        last = resp
        if resp["status"] != STATUS_PENDING:
            return resp
        await asyncio.sleep(0.15)
    raise AssertionError(f"peer response stayed pending: {last}")


async def _disconnect_quietly(client) -> None:
    if client is None:
        return
    try:
        await client.disconnect()
    except Exception:
        pass
    await asyncio.sleep(0.4)


async def _request_once(name: str, address: str | None,
                        payload: bytes) -> dict:
    client, char_uuid = await _connect(name, address)
    try:
        await client.write_gatt_char(char_uuid, payload, response=True)
        return await _read_until_final(client, char_uuid)
    finally:
        await _disconnect_quietly(client)


def _unlock_if_needed(ui, pin: str) -> None:
    ui.cmd("CMD:POWER:ON")
    lk = ui.lock_state()
    if lk["pin"] == 0:
        pytest.skip("hardware board has no PIN configured; run setup first")
    if lk["locked"]:
        ui.open_textarea("lock_pin_input")
        ui.type_text(pin)
        ui.tap_obj("unlock_btn", timeout=60.0)
        ui.wait_for(lambda: ui.lock_state()["locked"] == 0,
                    timeout=20.0, desc="unlock")
    if ui.ui_state()["screen"] != "HOME":
        ui.swipe(160, 470, 160, 300, steps=10, step_ms=10)
        ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME",
                    timeout=8.0, desc="HOME")


def _delete_created_contacts(ui, created: list[str]) -> None:
    for name in list(created):
        try:
            resp = ui.cmd("CMD:DELETE:" + name)
            if resp.startswith("CMD:OK:"):
                created.remove(name)
        except Exception:
            pass


def _peer_state(ui) -> dict:
    resp = ui.cmd("CMD:PEER_STATE")
    assert resp.startswith("CMD:PEER:"), resp
    out = {}
    for item in resp[len("CMD:PEER:"):].split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            out[k] = v
    return out


def _wait_prompt_shown(ui, name: str, timeout: float = 10.0) -> None:
    ui.wait_for(lambda: ui.find_rect("peer_prompt_title"),
                timeout=timeout, desc=f"hardware nearby prompt for {name}")
    assert ui.ui_state()["screen"] == "CONTACTS"
    assert ui.text("peer_prompt_title") == "Nearby Contact Request"
    assert ui.text("peer_prompt_name") == name
    assert ui.text("peer_prompt_approve_btn") == "Approve"
    assert ui.text("peer_prompt_deny_btn") == "Deny"


def _wait_prompt_hidden(ui, timeout: float = 5.0) -> None:
    ui.wait_for(lambda: ui.find_rect("peer_prompt_title") is None,
                timeout=timeout, desc="hardware nearby modal closed")


def test_hardware_nearby_responder_over_ble():
    import nacl.bindings  # imported only when the hardware gate is active

    pin = os.environ.get("OSM_HW_PIN", "123456")
    ble_name = os.environ.get("OSM_BLE_NAME", "OSM-F3BC")
    ble_addr = os.environ.get("OSM_BLE_ADDR")
    ui = wait_for_console(os.environ.get("OSM_PORT"), timeout=25.0,
                           ready_timeout=15.0)
    created: list[str] = []
    try:
        _unlock_if_needed(ui, pin)
        base_contacts = ui.lock_state()["contacts"]
        device_name = ui.text("home_device_name")
        assert device_name, "device name empty"
        board_pub = base64.b64decode(ui.identity())
        assert len(board_pub) == 32

        # Navigate to Contacts and confirm the Nearby entry point exists.
        ui.tap_obj("home_app_contacts")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "CONTACTS",
                    timeout=5.0, desc="Contacts screen")
        rect = ui.find_rect("nearby_btn")
        assert rect is not None
        assert ui.text("nearby_btn") == "\uf1eb Nearby"

        # 1) Request -> on-device prompt -> approve -> established contact.
        peer_priv = nacl.bindings.randombytes(32)
        peer_pub = nacl.bindings.crypto_scalarmult_base(peer_priv)
        nonce = os.urandom(8)
        req = pack_request(PEER_NAME, "OSM-a1b2c3d4e5f6", peer_pub, nonce)
        result_holder: dict = {}

        async def run_request():
            client, char_uuid = await _connect(ble_name, ble_addr)
            try:
                await client.write_gatt_char(char_uuid, req, response=True)
                pending = parse_response(
                    bytes(await client.read_gatt_char(char_uuid)))
                result_holder["pending"] = pending
                # Approve on the device while the central polls for the final
                # response.
                _wait_prompt_shown(ui, PEER_NAME)
                assert ui.text("peer_prompt_id") == (
                    "ID: OSM-a1b2c3d4e5f6")
                assert "Only approve someone physically with you" in ui.text(
                    "peer_prompt_hint")
                # Record cleanup before approval: the device persists the
                # contact during the tap even if a later assertion fails.
                created.append(PEER_NAME)
                ui.tap_obj("peer_prompt_approve_btn")
                ui.wait_for(
                    lambda: ui.text("peer_prompt_title") == "Contact Added",
                    timeout=5.0, desc="hardware nearby result")
                assert ui.text("peer_prompt_name") == PEER_NAME
                hint = ui.text("peer_prompt_hint")
                assert f"Saved as {PEER_NAME}" in hint
                assert "compare on both screens" in hint
                assert any(c.isdigit() for c in hint)
                result_holder["final"] = await _read_until_final(
                    client, char_uuid)
                ui.tap_obj("peer_prompt_approve_btn")  # OK dismiss
                _wait_prompt_hidden(ui)
            finally:
                await _disconnect_quietly(client)

        asyncio.run(run_request())
        pending = result_holder.get("pending")
        final = result_holder["final"]
        if pending is not None and pending["status"] == STATUS_PENDING:
            # The initial PENDING frame is written before the app processes
            # the request, so it is status+nonce only.
            assert pending["nonce"] == nonce
            assert pending["name"] == "" and pending["device_id"] == ""
        assert final["status"] == STATUS_OK, final
        assert final["nonce"] == nonce
        assert final["pubkey"] == board_pub
        assert final["name"] == device_name
        assert final["device_id"].startswith("OSM-")
        assert len(final["device_id"]) == 16
        assert ui.lock_state()["contacts"] == base_contacts + 1
        assert ui.find_rect("contact_row:" + PEER_NAME) is not None

        # 2+3+4) Established duplicate returns EXISTS with identity and no
        # prompt; a terminal response slot can then be replaced by a new
        # request on the same connection. (BlueZ exposes one LE connection to
        # a device per adapter, so cross-connection slot coexistence remains a
        # two-adapter/manual bench check.)
        second_priv = nacl.bindings.randombytes(32)
        second_pub = nacl.bindings.crypto_scalarmult_base(second_priv)

        async def run_duplicate_then_new_request():
            client, char_uuid = await _connect(ble_name, ble_addr)
            try:
                await client.write_gatt_char(
                    char_uuid, pack_request(DUP_NAME, "OSM-010203040506",
                                            peer_pub),
                    response=True)
                dup = await _read_until_final(client, char_uuid)
                assert dup["status"] == STATUS_EXISTS, dup
                assert dup["pubkey"] == board_pub
                assert dup["name"] == device_name
                assert ui.lock_state()["contacts"] == base_contacts + 1
                assert ui.find_rect("peer_prompt_title") is None

                await client.write_gatt_char(
                    char_uuid, pack_request(SECOND_NAME,
                                            "OSM-0a0b0c0d0e0f", second_pub),
                    response=True)
                _wait_prompt_shown(ui, SECOND_NAME)
                created.append(SECOND_NAME)
                ui.tap_obj("peer_prompt_approve_btn")
                ui.wait_for(
                    lambda: ui.text("peer_prompt_title") == "Contact Added",
                    timeout=5.0, desc="second requester result")
                assert f"Saved as {SECOND_NAME}" in ui.text(
                    "peer_prompt_hint")
                second = await _read_until_final(client, char_uuid)
                ui.tap_obj("peer_prompt_approve_btn")
                _wait_prompt_hidden(ui)
                return second
            finally:
                await _disconnect_quietly(client)

        second_resp = asyncio.run(run_duplicate_then_new_request())
        assert second_resp["status"] == STATUS_OK, second_resp
        assert second_resp["pubkey"] == board_pub
        assert ui.lock_state()["contacts"] == base_contacts + 2

        # 5) Self public key is rejected BAD (status-only) without prompting.
        self_resp = asyncio.run(_request_once(
            ble_name, ble_addr,
            pack_request(SELF_NAME, "OSM-0a0b0c0d0e0f", board_pub)))
        assert self_resp["status"] == STATUS_BAD, self_resp
        assert ui.find_rect("peer_prompt_title") is None
        assert ui.lock_state()["contacts"] == base_contacts + 2

        # 6) Malformed frame (bad magic) is rejected BAD without claiming the
        # request path or prompting; a later valid request still works.
        bad = bytearray(pack_request(
            MALFORMED_NAME, "OSM-0a0b0c0d0e0f",
            nacl.bindings.randombytes(32)))
        bad[0:2] = b"XX"
        bad_resp = asyncio.run(_request_once(
            ble_name, ble_addr, bytes(bad)))
        assert bad_resp["status"] == STATUS_BAD, bad_resp
        assert ui.find_rect("peer_prompt_title") is None
        assert ui.lock_state()["contacts"] == base_contacts + 2

        # 6b) Nonzero padding after a valid name field is rejected BAD too.
        padded = bytearray(pack_request(
            MALFORMED_NAME, "OSM-0a0b0c0d0e0f",
            nacl.bindings.randombytes(32)))
        padded[48 + 30] = 0x5A
        pad_resp = asyncio.run(_request_once(
            ble_name, ble_addr, bytes(padded)))
        assert pad_resp["status"] == STATUS_BAD, pad_resp
        assert ui.find_rect("peer_prompt_title") is None
        assert ui.lock_state()["contacts"] == base_contacts + 2

        # 7) A second write while a prompt is pending gets an ATT busy error
        # and does not replace the pending prompt; the original can still be
        # denied afterwards. (BlueZ shares one LE link per device path, so
        # this exercises the pending-slot guard; distinct-connection attempts
        # are covered by the slot-table logic/two-adapter manual testing.)
        deny_priv = nacl.bindings.randombytes(32)
        deny_pub = nacl.bindings.crypto_scalarmult_base(deny_priv)
        third_priv = nacl.bindings.randombytes(32)
        third_pub = nacl.bindings.crypto_scalarmult_base(third_priv)

        async def run_busy_while_pending():
            ca = None
            try:
                ca, cha = await _connect(ble_name, ble_addr)
                await ca.write_gatt_char(
                    cha, pack_request(DENY_NAME, "OSM-112233445566",
                                      deny_pub),
                    response=True)
                _wait_prompt_shown(ui, DENY_NAME)
                wrote = False
                try:
                    await ca.write_gatt_char(
                        cha, pack_request(SECOND_NAME + "-B",
                                          "OSM-222233334444", third_pub),
                        response=True)
                    wrote = True
                except Exception:
                    pass
                assert not wrote, "second write should get an ATT busy error"
                assert ui.text("peer_prompt_name") == DENY_NAME
                ui.tap_obj("peer_prompt_deny_btn")
                denied = await _read_until_final(ca, cha)
                assert denied["status"] == STATUS_DENIED, denied
                _wait_prompt_hidden(ui)
                assert ui.lock_state()["contacts"] == base_contacts + 2
                return denied
            finally:
                await _disconnect_quietly(ca)

        denied_resp = asyncio.run(run_busy_while_pending())
        assert denied_resp["status"] == STATUS_DENIED, denied_resp
        assert denied_resp["name"] == "" and denied_resp["device_id"] == ""

        # 8) Requester disconnect clears a pending prompt without adding a
        # contact.
        drop_priv = nacl.bindings.randombytes(32)
        drop_pub = nacl.bindings.crypto_scalarmult_base(drop_priv)

        async def run_disconnect_prompt():
            client = None
            try:
                client, char_uuid = await _connect(ble_name, ble_addr)
                await client.write_gatt_char(
                    char_uuid,
                    pack_request(DROP_NAME, "OSM-334455667788", drop_pub),
                    response=True)
                _wait_prompt_shown(ui, DROP_NAME)
            finally:
                await _disconnect_quietly(client)

        asyncio.run(run_disconnect_prompt())
        _wait_prompt_hidden(ui, timeout=6.0)
        assert ui.lock_state()["contacts"] == base_contacts + 2
        assert _peer_state(ui)["prompt"] == "0"

        # 9) Remove only contacts created by this run.
        _delete_created_contacts(ui, created)
        assert ui.lock_state()["contacts"] == base_contacts

        # 10) Locked device stops advertising/accepting nearby BLE.
        ui.lock_device()
        assert ui.lock_state()["locked"] == 1
        assert ui.lock_state()["transport"] == 0

        async def assert_unreachable():
            from bleak import BleakClient, BleakScanner

            def match(dev, adv):
                if ble_addr:
                    return dev.address.upper() == ble_addr.upper()
                return dev.name == ble_name or (
                    adv is not None and adv.local_name == ble_name)

            await asyncio.sleep(1.0)
            found = await BleakScanner.find_device_by_filter(
                match, timeout=5.0)
            if found is None:
                return
            # BlueZ can surface a cached device entry; prove it cannot connect.
            c = BleakClient(found)
            connectable = False
            try:
                await asyncio.wait_for(c.connect(), timeout=4.0)
                connectable = c.is_connected
                if connectable:
                    await c.disconnect()
            except Exception:
                pass
            assert not connectable, f"locked device still connectable: {found}"

        asyncio.run(assert_unreachable())
        assert _peer_state(ui)["state"] == "0"
    finally:
        # Clean up test-created contacts only and leave the board locked on
        # the original PIN.
        try:
            if ui.lock_state()["locked"]:
                _unlock_if_needed(ui, pin)
            _delete_created_contacts(ui, created)
        except Exception:
            pass
        try:
            ui.lock_device()
        except Exception:
            pass
        ui.close()


def test_hardware_ble_rename_refreshes_advertisement_and_gap():
    """Renaming on screen updates active advertising and GAP device name."""
    pin = os.environ.get("OSM_HW_PIN", "123456")
    ble_addr = os.environ.get("OSM_BLE_ADDR")
    ui = wait_for_console(os.environ.get("OSM_PORT"), timeout=25.0,
                          ready_timeout=15.0)
    original = ""
    renamed = False
    try:
        _unlock_if_needed(ui, pin)
        original = ui.text("home_device_name")
        assert original, "device name empty"
        new_name = "Rn" + secrets.token_hex(3)

        def rename(name: str) -> None:
            if ui.ui_state()["screen"] != "HOME":
                ui.swipe(160, 470, 160, 300, steps=10, step_ms=10)
                ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME",
                            timeout=8.0, desc="HOME before rename")
            ui.tap_obj("home_app_settings")
            ui.wait_for(lambda: ui.ui_state()["screen"] == "HOSTS",
                        timeout=6.0, desc="Settings screen")
            ui.tap_obj("hosts_tab_device")
            ui.tap_obj("device_name_btn")
            ui.wait_for(lambda: ui.ui_state()["modals"] == "1",
                        timeout=5.0, desc="rename modal")
            ui.open_textarea("device_name_input")
            current = ui.text("device_name_input")
            ui.backspace(len(current))
            ui.type_text(name)
            ui.tap_obj("device_name_save_btn")
            ui.wait_for(lambda: ui.ui_state()["modals"] == "0",
                        timeout=5.0, desc="rename saved")
            assert ui.text("device_name_value") == name
            ui.tap_obj("back_btn")
            ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME",
                        timeout=8.0, desc="HOME after rename")

        async def verify(name: str) -> None:
            from bleak import BleakClient, BleakScanner

            def match(dev, adv):
                if ble_addr and dev.address.upper() != ble_addr.upper():
                    return False
                if adv is not None and adv.local_name == name:
                    return True
                return not ble_addr and dev.name == name

            dev = await BleakScanner.find_device_by_filter(match, timeout=8.0)
            assert dev is not None, f"renamed device {name!r} not discovered"
            client = BleakClient(dev)
            await client.connect()
            try:
                raw = await client.read_gatt_char(
                    "00002a00-0000-1000-8000-00805f9b34fb")
                gap_name = bytes(raw).decode("utf-8", errors="replace").rstrip("\x00")
                assert gap_name == name, (gap_name, name)
            finally:
                await client.disconnect()
            await asyncio.sleep(0.4)

        try:
            rename(new_name)
            renamed = True
            asyncio.run(verify(new_name))
        finally:
            if original:
                rename(original)
                asyncio.run(verify(original))
            renamed = False
    finally:
        if original and renamed:
            try:
                ui.swipe(160, 470, 160, 300, steps=10, step_ms=10)
                ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME",
                            timeout=8.0, desc="HOME in rename cleanup")
                ui.tap_obj("home_app_settings")
                ui.wait_for(lambda: ui.ui_state()["screen"] == "HOSTS",
                            timeout=6.0, desc="Settings in rename cleanup")
                ui.tap_obj("hosts_tab_device")
                ui.tap_obj("device_name_btn")
                ui.open_textarea("device_name_input")
                current = ui.text("device_name_input")
                ui.backspace(len(current))
                ui.type_text(original)
                ui.tap_obj("device_name_save_btn")
            except Exception:
                pass
        try:
            ui.lock_device()
        except Exception:
            pass
        ui.close()
