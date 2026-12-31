# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
#     "pyserial",
#     "pyusb",
#     "bleak",
# ]
# ///
"""Two-board hardware nearby-exchange test and hub power-cycle persistence.

Gated by OSM_HARDWARE_NEARBY_DUAL_TEST=1. Drives two real ESP32-S3 OSM boards
over their USB-Serial/JTAG debug consoles (normally ttyACM0/ttyACM1 on the
switchable bench hub) so board A's real BLE central initiates a nearby contact
exchange with board B's real GATT peripheral. Covers the central/initiator
path and approval/deny/code comparison that one-board BlueZ tests cannot.

Select boards with OSM_SERIAL_A / OSM_SERIAL_B (or OSM_PORT_A / OSM_PORT_B),
e.g. on the bench:
    OSM_HARDWARE_NEARBY_DUAL_TEST=1 \\
    OSM_SERIAL_A=CC:68:C7:8D:F3:BC OSM_SERIAL_B=CC:68:C7:8D:06:38 \\
    OSM_BLE_NAME_A=OSM-F3BC OSM_BLE_NAME_B=OSM-0638 \\
    uv run --with pytest --with pyserial --no-project \\
        pytest tests/firmware_nearby_dual_test.py -v

Both boards must be battery-free/USB-powered (so hub power cycling is real),
provisioned with PIN (default 123456) and have zero contacts at test start.
The tests remove only contacts they create and leave both boards locked.
"""
from __future__ import annotations

import asyncio
import base64
import os
import re
import secrets
import struct
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

from osm_dev.hw_ui import (  # noqa: E402
    FirmwareUi, scan_osm_ttys, usb_info_for_tty, wait_for_console,
)
from osm_dev.usb_power import find_hub_port  # noqa: E402

pytestmark = pytest.mark.skipif(
    os.environ.get("OSM_HARDWARE_NEARBY_DUAL_TEST") != "1",
    reason="set OSM_HARDWARE_NEARBY_DUAL_TEST=1 to run two-board nearby tests",
)

PIN = os.environ.get("OSM_HW_PIN", "123456")


def _peer_state(ui: FirmwareUi) -> dict[str, str]:
    resp = ui.cmd("CMD:PEER_STATE")
    assert resp.startswith("CMD:PEER:"), resp
    out: dict[str, str] = {}
    for item in resp[len("CMD:PEER:"):].split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            out[k] = v
    return out


def _wait_peer(ui: FirmwareUi, pred, timeout: float = 10.0,
               desc: str = "peer state"):
    return ui.wait_for(
        lambda: (lambda st: st if pred(st) else None)(_peer_state(ui)),
        timeout=timeout, desc=desc)


def _contact_status(ui: FirmwareUi, name: str) -> str:
    return ui.text("contact_status:" + name)


class Board:
    def __init__(self, role: str):
        self.role = role
        self.ui: FirmwareUi | None = None
        self.tty = ""
        self.serial = ""
        self.device_name = ""
        self.device_id = ""
        self.pubkey = ""
        self.hub = None

    # --- console selection -------------------------------------------------
    def _resolve_port(self) -> str:
        role = self.role
        serial = os.environ.get(f"OSM_SERIAL_{role}") or os.environ.get(f"OSM_USB_SERIAL_{role}")
        port = os.environ.get(f"OSM_PORT_{role}")
        infos = scan_osm_ttys()
        if serial:
            matches = [i for i in infos
                       if (i.get("serial") or "").upper() == serial.upper()]
            if len(matches) != 1:
                raise AssertionError(
                    f"OSM_SERIAL_{role}={serial!r} matched {matches!r}; "
                    f"attached={[(i['tty'], i.get('serial')) for i in infos]}")
            self.serial = matches[0].get("serial") or serial
            return matches[0]["tty"]
        if port:
            info = usb_info_for_tty(port)
            if not info or info.get("vid") != 0x303A:
                raise AssertionError(f"OSM_PORT_{role}={port} is not an OSM USB console")
            self.serial = info.get("serial") or ""
            return port
        raise AssertionError(
            f"set OSM_SERIAL_{role} or OSM_PORT_{role} to select board {role}; "
            f"attached={[(i['tty'], i.get('serial')) for i in infos]}")

    def open(self) -> "Board":
        tty = self._resolve_port()
        self.ui = wait_for_console(tty, timeout=25.0, ready_timeout=6.0)
        self.tty = self.ui.port
        info = self.ui.usb or usb_info_for_tty(self.tty) or {}
        self.serial = info.get("serial") or self.serial
        self.hub = find_hub_port(serial=self.serial)
        return self

    def reopen(self, timeout: float = 30.0) -> None:
        assert self.ui is not None
        self.ui.reopen(timeout=timeout, ready_timeout=6.0)
        self.tty = self.ui.port

    def close(self) -> None:
        if self.ui is not None:
            self.ui.close()

    # --- board state -------------------------------------------------------
    def _safe_lock_state(self) -> dict:
        ui = self.ui
        assert ui is not None
        try:
            return ui.lock_state()
        except TimeoutError:
            time.sleep(0.25)
            try:
                ui._drain(0.2)
            except Exception:
                pass
            ui.buf = b""
            return ui.lock_state()

    def unlock(self, pin: str = PIN) -> None:
        ui = self.ui
        assert ui is not None
        ui.cmd("CMD:POWER:ON")
        lk = self._safe_lock_state()
        assert lk["pin"] == 1, f"{self.role}: no PIN configured"
        if lk["locked"]:
            ui.open_textarea("lock_pin_input")
            ui.type_text(pin)
            ui.tap_obj("unlock_btn", timeout=60.0)
            def unlocked():
                try:
                    return self._safe_lock_state()["locked"] == 0
                except TimeoutError:
                    return False
            ui.wait_for(unlocked, timeout=25.0, desc=f"{self.role} unlock")
        if ui.ui_state()["screen"] != "HOME":
            ui.swipe(160, 470, 160, 300, steps=10, step_ms=10)
            ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME",
                        timeout=8.0, desc=f"{self.role} HOME")
        self.device_name = ui.text("home_device_name")
        assert self.device_name
        self.pubkey = ui.identity()
        self.device_id = ui.text("device_id_value") if ui.find_rect(
            "device_id_value") else ""
        self.device_id = "OSM-" + self.serial.replace(":", "").upper()

    def lock(self) -> None:
        ui = self.ui
        if ui is None:
            return
        try:
            if ui.lock_state().get("locked") == 0:
                ui.cmd("CMD:LOCK")
        except Exception:
            pass

    def power_cycle(self, seconds: float = 6.0) -> None:
        assert self.hub is not None and self.ui is not None
        self.ui.close()
        self.hub.power_off()
        time.sleep(seconds)
        self.hub.power_on()
        self.ui.reopen(timeout=30.0, ready_timeout=6.0)
        self.tty = self.ui.port

    # --- UI helpers --------------------------------------------------------
    def contacts(self) -> int:
        assert self.ui is not None
        return self._safe_lock_state()["contacts"]

    def open_contacts(self) -> None:
        ui = self.ui
        if ui.ui_state()["screen"] == "CONTACTS":
            return
        if ui.ui_state()["screen"] != "HOME":
            if ui.find_rect("back_btn"):
                ui.tap_obj("back_btn")
            if ui.ui_state()["screen"] != "CONTACTS":
                ui.swipe(160, 470, 160, 300, steps=10, step_ms=10)
        if ui.ui_state()["screen"] == "HOME":
            ui.tap_obj("home_app_contacts")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "CONTACTS",
                    timeout=6.0, desc=f"{self.role} CONTACTS")

    def open_nearby(self) -> None:
        ui = self.ui
        self.open_contacts()
        ui.tap_obj("nearby_btn")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "NEARBY",
                    timeout=6.0, desc=f"{self.role} NEARBY")
        _wait_peer(ui, lambda s: s.get("state") == "1"
                   and s.get("scanning") == "1", timeout=6.0,
                   desc=f"{self.role} scan start")

    def wait_candidate(self, name: str, timeout: float = 20.0) -> int:
        ui = self.ui
        deadline = time.time() + timeout
        while time.time() < deadline:
            st = _peer_state(ui)
            count = int(st.get("candidates", "0"))
            for i in range(min(count, 12)):
                try:
                    if ui.text(f"nearby_name:{i}") == name:
                        return i
                except Exception:
                    continue
            time.sleep(0.1)
        raise AssertionError(
            f"timeout waiting for {self.role} candidate {name}: "
            f"state={_peer_state(ui)}")

    def wait_prompt(self, timeout: float = 15.0) -> None:
        ui = self.ui
        ui.wait_for(lambda: ui.find_rect("peer_prompt_title"),
                    timeout=timeout, desc=f"{self.role} nearby prompt")

    def start_scan_if_needed(self) -> None:
        ui = self.ui
        if ui.ui_state()["screen"] != "NEARBY":
            self.open_nearby()
            return
        st = _peer_state(ui)
        if st.get("state") in ("0", "2", "8"):
            ui.tap_obj("nearby_action_btn")
        _wait_peer(ui, lambda s: s.get("scanning") == "1", timeout=6.0,
                   desc=f"{self.role} scan start")

    def delete_contact(self, name: str) -> None:
        assert self.ui is not None
        self.ui.cmd("CMD:DELETE:" + name)

def _assert_pair(ui_a: Board, ui_b: Board) -> tuple[int, int]:
    """Unlock both boards, require clean contacts, return (name_a, name_b)."""
    for b in (ui_a, ui_b):
        assert b.ui is not None
        b.unlock()
    assert ui_a.contacts() == 0, f"board A has pre-existing contacts: {ui_a.contacts()}"
    assert ui_b.contacts() == 0, f"board B has pre-existing contacts: {ui_b.contacts()}"
    assert ui_a.device_name != ui_b.device_name
    return ui_a.device_name, ui_b.device_name


def _cleanup_boards(boards: tuple[Board, ...], pin: str = PIN,
                    extra_names: tuple[str, ...] = ()) -> None:
    """Best-effort cleanup for the battery-free bench pair.

    These tests require zero pre-existing contacts, so any remaining contact
    matching either board's device name was created by this run; delete those
    and leave both boards locked.
    """
    names = {b.device_name for b in boards if b.device_name} | set(extra_names)
    for b in boards:
        try:
            if b.ui is None:
                continue
            if b.ui.fd < 0:
                b.reopen(timeout=20.0)
            b.unlock(pin)
            for name in names:
                try:
                    b.ui.cmd("CMD:DELETE:" + name)
                except Exception:
                    pass
            b.ui.cmd("CMD:POWER:ON")
        except Exception as exc:  # noqa: BLE001
            print(f"cleanup {b.role} failed: {exc}", file=sys.stderr)
        finally:
            b.lock()
            b.close()


def _open_pair() -> tuple[Board, Board]:
    a = Board("A").open()
    b = Board("B").open()
    return a, b


def test_dual_board_nearby_deny_approve_code_duplicate():
    a, b = _open_pair()
    cleanup_ready = False
    try:
        name_a, name_b = _assert_pair(a, b)
        cleanup_ready = True
        assert a.device_id and b.device_id

        # --- 1. Initiator denies: board A scans real board B, B denies. ----
        a.open_nearby()
        idx = a.wait_candidate(name_b)
        row_sub = a.ui.text(f"nearby_sub:{idx}")
        assert "dBm" in row_sub and "Tap to add" in row_sub, row_sub
        a.ui.tap_obj(f"nearby_row:{idx}")

        b.wait_prompt()
        assert b.ui.text("peer_prompt_title") == "Nearby Contact Request"
        assert b.ui.text("peer_prompt_name") == name_a
        assert a.device_id in b.ui.text("peer_prompt_id")
        assert "Only approve someone physically with you" in b.ui.text(
            "peer_prompt_hint")
        assert b.ui.text("peer_prompt_approve_btn") == "Approve"
        assert b.ui.text("peer_prompt_deny_btn") == "Deny"
        _wait_peer(a.ui, lambda s: s.get("state") == "6", timeout=8.0,
                   desc="A waiting for approval")
        assert f"Waiting for {name_b} to approve" in a.ui.text("nearby_status")
        assert a.ui.text("nearby_action_btn") == "Cancel"

        b.ui.tap_obj("peer_prompt_deny_btn")
        b.ui.wait_for(lambda: b.ui.find_rect("peer_prompt_title") is None,
                      timeout=6.0, desc="B prompt closed after deny")
        _wait_peer(a.ui, lambda s: s.get("state") == "8", timeout=10.0,
                   desc="A denied")
        assert "Request denied" in a.ui.text("nearby_status")
        assert a.contacts() == 0 and b.contacts() == 0

        # --- 2. Approve: codes match on both screens; contacts commit. -----
        a.start_scan_if_needed()
        idx = a.wait_candidate(name_b)
        a.ui.tap_obj(f"nearby_row:{idx}")
        b.wait_prompt()
        assert b.ui.text("peer_prompt_name") == name_a
        assert "ID: " + a.device_id in b.ui.text("peer_prompt_id")
        _wait_peer(a.ui, lambda s: s.get("state") == "6", timeout=8.0,
                   desc="A waiting for approval 2")

        b.ui.tap_obj("peer_prompt_approve_btn")
        b.ui.wait_for(lambda: b.ui.text("peer_prompt_title") == "Contact Added",
                      timeout=8.0, desc="B contact added")
        b_hint = b.ui.text("peer_prompt_hint")
        m_b = re.search(r"Code (\d{3} \d{3})", b_hint)
        assert m_b, b_hint
        assert f"Saved as {name_a}" in b_hint
        assert "compare on both screens" in b_hint

        _wait_peer(a.ui, lambda s: s.get("state") == "7", timeout=12.0,
                   desc="A success")
        a_status = a.ui.text("nearby_status")
        m_a = re.search(r"Code: (\d{3} \d{3})", a_status)
        assert m_a, a_status
        assert m_a.group(1) == m_b.group(1), (m_a.group(1), m_b.group(1))
        assert f"Added: {name_b}" in a_status
        assert f"ID: {b.device_id}" in a_status
        assert "compare both screens" in a_status
        assert a.ui.text("nearby_action_btn") == "Done"

        # Both sides now hold an ESTABLISHED contact for the peer.
        b.ui.tap_obj("peer_prompt_approve_btn")  # OK dismisses B result
        b.ui.wait_for(lambda: b.ui.find_rect("peer_prompt_title") is None,
                      timeout=6.0, desc="B result dismissed")
        a.ui.tap_obj("nearby_action_btn")  # Done -> Contacts
        a.ui.wait_for(lambda: a.ui.ui_state()["screen"] == "CONTACTS",
                      timeout=6.0, desc="A contacts after Done")
        assert a.contacts() == 1 and b.contacts() == 1
        assert a.ui.find_rect("contact_row:" + name_b) is not None
        assert "established" in _contact_status(a.ui, name_b).lower()
        b.open_contacts()
        assert b.ui.find_rect("contact_row:" + name_a) is not None
        assert "established" in _contact_status(b.ui, name_a).lower()

        # --- 3. Duplicate: B answers EXISTS without prompting; A already
        #     has same key. Contacts stay at one on each board.
        a.open_nearby()
        idx = a.wait_candidate(name_b)
        a.ui.tap_obj(f"nearby_row:{idx}")
        _wait_peer(a.ui, lambda s: s.get("state") == "7", timeout=12.0,
                   desc="A existing contact response")
        a_dup = a.ui.text("nearby_status")
        assert f"Already in contacts: {name_b}" in a_dup, a_dup
        assert "compare both screens" not in a_dup
        assert b.ui.find_rect("peer_prompt_title") is None
        assert a.contacts() == 1 and b.contacts() == 1
        a.ui.tap_obj("nearby_action_btn")
        a.ui.wait_for(lambda: a.ui.ui_state()["screen"] == "CONTACTS",
                      timeout=6.0, desc="A contacts after duplicate")

        # --- 4. Cleanup contacts created by this run. ---------------------
        a.delete_contact(name_b)
        b.delete_contact(name_a)
        a.ui.wait_for(lambda: a.contacts() == 0, timeout=6.0,
                      desc="A contact deleted")
        b.ui.wait_for(lambda: b.contacts() == 0, timeout=6.0,
                      desc="B contact deleted")
        cleanup_ready = False
    finally:
        if cleanup_ready:
            _cleanup_boards((a, b))
        else:
            for bd in (a, b):
                bd.lock()
                bd.close()


def test_dual_board_power_cycle_mid_exchange_and_persistence():
    a, b = _open_pair()
    cleanup_ready = False
    try:
        name_a, name_b = _assert_pair(a, b)
        cleanup_ready = True

        # --- 1. Power-cycle responder B while its prompt is pending. -------
        a.open_nearby()
        idx = a.wait_candidate(name_b)
        a.ui.tap_obj(f"nearby_row:{idx}")
        b.wait_prompt()
        assert b.ui.text("peer_prompt_name") == name_a
        _wait_peer(a.ui, lambda s: s.get("state") == "6", timeout=8.0,
                   desc="A waiting before power cut")

        b.power_cycle(6.0)
        # Rebooted responder comes up locked and without a pending prompt or
        # committed contact; initiator must fail cleanly on link loss.
        bl = b.ui.lock_state()
        assert bl["locked"] == 1 and bl["pin"] == 1 and bl["corrupt"] == 0, bl
        _wait_peer(a.ui, lambda s: s.get("state") == "8", timeout=15.0,
                   desc="A failure after responder power cut")
        a_err = a.ui.text("nearby_status")
        assert ("Bluetooth disconnected" in a_err
                or "Request timed out" in a_err), a_err
        assert a.contacts() == 0

        b.unlock()
        assert b.contacts() == 0
        b.lock()

        # --- 2. Fresh exchange succeeds after both boards are ready. --------
        a.start_scan_if_needed()
        b.unlock()  # responder must advertise
        idx = a.wait_candidate(name_b)
        a.ui.tap_obj(f"nearby_row:{idx}")
        b.wait_prompt()
        assert b.ui.text("peer_prompt_name") == name_a
        _wait_peer(a.ui, lambda s: s.get("state") == "6", timeout=8.0,
                   desc="A waiting before approval")
        b.ui.tap_obj("peer_prompt_approve_btn")
        b.ui.wait_for(lambda: b.ui.text("peer_prompt_title") == "Contact Added",
                      timeout=8.0, desc="B added after power cut")
        b_hint = b.ui.text("peer_prompt_hint")
        m_b = re.search(r"Code (\d{3} \d{3})", b_hint)
        assert m_b, b_hint
        _wait_peer(a.ui, lambda s: s.get("state") == "7", timeout=12.0,
                   desc="A success after power cut")
        a_status = a.ui.text("nearby_status")
        m_a = re.search(r"Code: (\d{3} \d{3})", a_status)
        assert m_a and m_a.group(1) == m_b.group(1), (a_status, b_hint)
        assert a.contacts() == 1 and b.contacts() == 1

        b.ui.tap_obj("peer_prompt_approve_btn")
        b.ui.wait_for(lambda: b.ui.find_rect("peer_prompt_title") is None,
                      timeout=6.0, desc="B result dismissed")
        a.ui.tap_obj("nearby_action_btn")
        a.ui.wait_for(lambda: a.ui.ui_state()["screen"] == "CONTACTS",
                      timeout=6.0, desc="A Done to contacts")

        # --- 3. Cold power-cycle both boards; contacts survive locked boot. -
        a.power_cycle(6.0)
        b.power_cycle(6.0)
        for bd in (a, b):
            lk = bd.ui.lock_state()
            assert lk["locked"] == 1 and lk["pin"] == 1 and lk["corrupt"] == 0, lk
        a.unlock()
        b.unlock()
        assert a.contacts() == 1 and b.contacts() == 1
        a.open_contacts()
        assert a.ui.find_rect("contact_row:" + name_b) is not None
        assert "established" in _contact_status(a.ui, name_b).lower()
        b.open_contacts()
        assert b.ui.find_rect("contact_row:" + name_a) is not None
        assert "established" in _contact_status(b.ui, name_a).lower()

        # --- 4. Remove test-created contacts. ------------------------------
        a.delete_contact(name_b)
        b.delete_contact(name_a)
        a.ui.wait_for(lambda: a.contacts() == 0, timeout=6.0,
                      desc="A contact deleted")
        b.ui.wait_for(lambda: b.contacts() == 0, timeout=6.0,
                      desc="B contact deleted")
        cleanup_ready = False
    finally:
        if cleanup_ready:
            _cleanup_boards((a, b))
        else:
            for bd in (a, b):
                bd.lock()
                bd.close()


# --- Cross-connection slot coexistence (real board A central + host BlueZ) ---

PEER_SERVICE_UUID = "0000fe10-0000-1000-8000-00805f9b34fb"
PEER_CHAR_UUID = "0000fe11-0000-1000-8000-00805f9b34fb"
WIRE_FMT = "<2sBBBBBB8s32s32s24s"


def _pack_request(name: str, device_id: str, pubkey: bytes,
                  nonce: bytes) -> bytes:
    nb, ib = name.encode(), device_id.encode("ascii")
    assert 0 < len(nb) < 32 and 0 < len(ib) < 24
    return struct.pack(WIRE_FMT, b"OP", 1, 1, 0, len(nb), len(ib), 0,
                       nonce, pubkey, nb.ljust(32, b"\0"), ib.ljust(24, b"\0"))


def _parse_peer_response(data: bytes) -> dict:
    assert len(data) == 104, len(data)
    (magic, version, typ, status, nlen, ilen, reserved, nonce, pubkey,
     name, dev_id) = struct.unpack(WIRE_FMT, data)
    assert magic == b"OP" and version == 1 and typ == 2 and reserved == 0
    if status in (0, 8):  # OK / EXISTS carry identity
        assert 0 < nlen < 32 and 0 < ilen < 24 and any(pubkey)
        return {"status": status, "nonce": nonce, "pubkey": pubkey,
                "name": name[:nlen].decode(), "device_id": dev_id[:ilen].decode()}
    assert nlen == 0 and ilen == 0 and not any(pubkey), (
        status, nlen, ilen, pubkey.hex())
    return {"status": status, "nonce": nonce, "pubkey": bytes(32),
            "name": "", "device_id": ""}


class HostCentral:
    """Host BlueZ central used as a second simultaneous connection to board B."""

    def __init__(self, peer_name: str):
        self.peer_name = peer_name
        self.client = None
        self.char_uuid = None

    async def connect(self, timeout: float = 12.0):
        from bleak import BleakClient, BleakScanner

        def match(dev, adv):
            return (dev.name == self.peer_name
                    or (adv is not None and adv.local_name == self.peer_name))
        dev = await BleakScanner.find_device_by_filter(match, timeout=timeout)
        assert dev is not None, f"host BLE scan did not find {self.peer_name}"
        self.client = BleakClient(dev)
        await self.client.connect()
        svc = next(s for s in self.client.services
                   if s.uuid.lower() == PEER_SERVICE_UUID)
        ch = next(c for c in svc.characteristics
                  if c.uuid.lower() == PEER_CHAR_UUID)
        self.char_uuid = ch.uuid

    async def disconnect(self):
        if self.client is not None:
            try:
                await self.client.disconnect()
            except Exception:
                pass
            self.client = None

    async def write(self, payload: bytes):
        await self.client.write_gatt_char(self.char_uuid, payload,
                                          response=True)

    async def read_response(self) -> dict:
        data = bytes(await self.client.read_gatt_char(self.char_uuid))
        return _parse_peer_response(data)

    async def read_until_final(self, timeout: float = 8.0) -> dict:
        deadline = time.time() + timeout
        while time.time() < deadline:
            resp = await self.read_response()
            if resp["status"] != 7:  # PENDING
                return resp
            await asyncio.sleep(0.15)
        raise AssertionError("host peer response stayed pending")


def test_dual_board_cross_connection_slot_coexistence():
    """Host BlueZ and board A hold simultaneous BLE connections to board B.

    Board B's host connection earns a terminal OK response and stays connected;
    board A then connects as a second central (B keeps advertising) and gets
    its own pending/approval flow. The host connection still reads its own
    terminal identity-bearing response while board A's new request is pending,
    proving per-connection response slots coexist across two real centrals.
    """
    a, b = _open_pair()
    cleanup_ready = False
    host_name = f"HostPeer-{secrets.token_hex(3)}"
    host_id = "OSM-aabbccddeeff"
    try:
        name_a, name_b = _assert_pair(a, b)
        cleanup_ready = True
        host_pub = secrets.token_bytes(32)
        board_pub = base64.b64decode(b.pubkey)
        assert len(board_pub) == 32

        async def flow():
            host = HostCentral(name_b)
            await host.connect()
            try:
                nonce1 = os.urandom(8)
                await host.write(_pack_request(
                    host_name, host_id, host_pub, nonce1))
                b.wait_prompt(15.0)
                assert b.ui.text("peer_prompt_name") == host_name
                assert b.ui.text("peer_prompt_id") == f"ID: {host_id}"
                b.ui.tap_obj("peer_prompt_approve_btn")
                b.ui.wait_for(lambda: b.ui.text("peer_prompt_title")
                              == "Contact Added", timeout=8.0,
                              desc="B host request added")
                hint = b.ui.text("peer_prompt_hint")
                assert f"Saved as {host_name}" in hint, hint
                resp = await host.read_until_final()
                assert resp["status"] == 0 and resp["nonce"] == nonce1, resp
                assert resp["pubkey"] == board_pub, "responder pubkey mismatch"
                assert resp["name"] == name_b and resp["device_id"] == b.device_id
                # Terminal result modal dismissed; host connection stays open.
                b.ui.tap_obj("peer_prompt_approve_btn")
                b.ui.wait_for(lambda: b.ui.find_rect("peer_prompt_title") is None,
                              timeout=6.0, desc="B host result dismissed")

                # Board A's real BLE central connects as a second central while
                # the host link still holds its terminal OK response slot.
                a.open_nearby()
                idx = a.wait_candidate(name_b, timeout=20.0)
                a.ui.tap_obj(f"nearby_row:{idx}")
                b.wait_prompt(timeout=15.0)
                assert b.ui.text("peer_prompt_name") == name_a
                _wait_peer(a.ui, lambda s: s.get("state") == "6",
                           timeout=8.0, desc="A waiting with host connected")

                # The old host connection still reads its own OK response while
                # A's different connection has a pending request.
                still = await host.read_response()
                assert still["status"] == 0 and still["nonce"] == nonce1, still
                assert still["pubkey"] == board_pub
                assert b.ui.text("peer_prompt_title") == "Nearby Contact Request"
                assert b.ui.text("peer_prompt_name") == name_a

                # Approve board A on B; both sides observe success and code.
                b.ui.tap_obj("peer_prompt_approve_btn")
                b.ui.wait_for(lambda: b.ui.text("peer_prompt_title")
                              == "Contact Added", timeout=8.0,
                              desc="B board-A contact added")
                b_hint = b.ui.text("peer_prompt_hint")
                m_b = re.search(r"Code (\d{3} \d{3})", b_hint)
                assert m_b and f"Saved as {name_a}" in b_hint, b_hint
                _wait_peer(a.ui, lambda s: s.get("state") == "7",
                           timeout=12.0, desc="A success with host connected")
                a_status = a.ui.text("nearby_status")
                m_a = re.search(r"Code: (\d{3} \d{3})", a_status)
                assert m_a and m_a.group(1) == m_b.group(1), (a_status, b_hint)
                assert f"Added: {name_b}" in a_status

                # Host connection survives and still has its own slot.
                final_host = await host.read_response()
                assert final_host["status"] == 0
                assert final_host["nonce"] == nonce1
                assert final_host["pubkey"] == board_pub

                b.ui.tap_obj("peer_prompt_approve_btn")
                b.ui.wait_for(lambda: b.ui.find_rect("peer_prompt_title") is None,
                              timeout=6.0, desc="B board-A result dismissed")
                a.ui.tap_obj("nearby_action_btn")
                a.ui.wait_for(lambda: a.ui.ui_state()["screen"] == "CONTACTS",
                              timeout=6.0, desc="A contacts after success")
                assert a.contacts() == 1 and b.contacts() == 2

                # Delete all contacts created in this cross-connection run.
                a.delete_contact(name_b)
                b.delete_contact(name_a)
                b.delete_contact(host_name)
                a.ui.wait_for(lambda: a.contacts() == 0, timeout=6.0,
                              desc="A contact deleted")
                b.ui.wait_for(lambda: b.contacts() == 0, timeout=6.0,
                              desc="B contacts deleted")
            finally:
                await host.disconnect()

        asyncio.run(flow())
        cleanup_ready = False
    finally:
        if cleanup_ready:
            _cleanup_boards((a, b), extra_names=(host_name,))
        else:
            for bd in (a, b):
                bd.lock()
                bd.close()
