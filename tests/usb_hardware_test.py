# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
#     "pyserial",
#     "pynacl",
#     "cryptography",
#     "pillow",
# ]
# ///
"""Hardware tests for the ESP32-S3 USB-OTG composite device.

Requires a board running the dev build with the USB-OTG composite active
(VID:PID 303a:8053, CDC-ACM OSM + HID keyboard + HID FIDO). The dev
USB-Serial/JTAG debug console is unavailable in that mode, so pairing and
on-device confirmation prompts must be approved on the touchscreen when asked.

    OSM_HARDWARE_USB_TEST=1 OSM_USB_PORT=/dev/ttyACM0 \
        uv run --with pytest --with pyserial --with pynacl \
               --with cryptography --with pillow --no-project \
               pytest tests/usb_hardware_test.py -v -s

Optional env:
    OSM_USB_HOST_ID / OSM_USB_TOKEN  reuse an existing paired host instead of
                                     interactive first-time pairing
    OSM_USB_SKIP_TOTP=1              skip TOTP provisioning
    OSM_USB_SKIP_OTA=1               skip signed OTA installation
    OSM_USB_FIDO_WRITE=1             run MakeCredential/GetAssertion/Reset
                                     (otherwise only INIT/PING/GetInfo/U2F)
    OSM_USB_KEYBOARD_MANUAL=1        capture host keyboard events while a
                                     Password Manager value is sent from the
                                     device touchscreen
    OSM_USB_EXPECT_TEXT              expected keyboard text (default OSMtest123)
"""
from __future__ import annotations

import errno
import glob
import os
import select
import struct
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tests"))
sys.path.insert(0, str(REPO / "tools"))

from osm_touch_helpers import CHAR_UUID_RX  # noqa: E402
from usb_cdc_client import UsbCdcClient, wait_for_cdc_port  # noqa: E402
from totp_test_helpers import provision_entry, totp_entry  # noqa: E402
import osm_dev.fw_pack as fw  # noqa: E402
from fw_update_test import (  # noqa: E402
    make_image, make_package, begin_update, send_chunks, poll_until,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("OSM_HARDWARE_USB_TEST") != "1",
    reason="set OSM_HARDWARE_USB_TEST=1 to run USB-OTG hardware tests",
)


def _pair_or_reconnect():
    port = wait_for_cdc_port()
    host_id = os.environ.get("OSM_USB_HOST_ID")
    token = os.environ.get("OSM_USB_TOKEN")
    ca = UsbCdcClient(port, "USB Harness", host_id=host_id)
    if token:
        ca.token = token
        assert ca.connect(pair=True, timeout=10.0), ca.last_error
    else:
        assert ca.open(), ca.last_error
        ca.pair_request()
        print("\nApprove the pairing request on the OSM touchscreen...",
              flush=True)
        assert ca._wait_auth(b"OSM:PAIR_OK:", 180.0), (
            "pairing was not approved on the device")
        print(f"Paired host_id={ca.host_id} token={ca.token}", flush=True)
    assert ca.protocol == 2
    assert ca.token and len(ca.token) == 32
    assert ca.totp_key and len(ca.totp_key) == 64
    return port, ca


def test_usb_cdc_pair_reconnect_totp_and_ota():
    port, ca = _pair_or_reconnect()
    host_id, token, device_id = ca.host_id, ca.token, ca.device_id
    ca.disconnect()

    # Reconnect with a fresh CDC open: challenge-response auth must succeed.
    ca = UsbCdcClient(port, "USB Harness", host_id=host_id)
    ca.token = token
    ca.device_id = device_id
    assert ca.connect(pair=True, timeout=10.0), ca.last_error
    assert ca.protocol == 2 and ca.totp_key

    # Diagnostics request/response over CDC.
    ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
    msgs = ca.poll_until(
        lambda ms: any(d.startswith(b"OSM:DIAG:") for _, d in ms), timeout=5.0)
    assert any(d.startswith(b"OSM:DIAG:") for _, d in msgs), msgs

    if os.environ.get("OSM_USB_SKIP_TOTP") != "1":
        resp = provision_entry(None, ca, totp_entry(title="USB Harness"))
        assert resp.startswith("OSM:TOTP_OK:"), resp
        print(f"TOTP provisioning accepted: {resp}", flush=True)

    if os.environ.get("OSM_USB_SKIP_OTA") != "1":
        image = make_image(version="0.4.1", size=4096)
        blob, image, _ = make_package(
            version="0.4.1", build="usb-hardware", image=image)
        pending = []
        begin_update(ca, blob)
        ready = poll_until(
            ca, pending,
            lambda d: d.startswith((b"OSM:FW_READY:", b"OSM:FW_ERROR:",
                                    b"OSM:FW_DENIED:")),
            timeout=180.0, desc="update prompt approval")
        assert ready.startswith(b"OSM:FW_READY:"), ready
        chunk_max = int(ready.decode().split(":")[2])
        assert chunk_max > 0 and int(ready.decode().split(":")[3]) == len(image)
        send_chunks(ca, pending, image, min(chunk_max, 3000))
        installed = poll_until(
            ca, pending,
            lambda d: d.startswith((b"OSM:FW_INSTALLED:", b"OSM:FW_ERROR:")),
            timeout=30.0, desc="USB OTA installation")
        assert installed.startswith(b"OSM:FW_INSTALLED:0.4.1:usb-hardware"), installed
        print("USB CDC OTA installed; device will reboot into the new slot.",
              flush=True)
    try:
        ca.disconnect()
    except Exception:
        pass


# ---- Raw HID FIDO CTAPHID host over Linux hidraw ----

def _hidraw_fido_nodes():
    nodes = []
    for path in sorted(glob.glob("/sys/class/hidraw/hidraw*")):
        try:
            uevent = Path(path, "device/uevent").read_text(errors="replace")
            desc_path = Path(path, "device/report_descriptor")
            desc = desc_path.read_bytes() if desc_path.exists() else b""
        except OSError:
            continue
        upper = uevent.upper()
        if (("303A" in upper and "8053" in upper) or "OSM" in upper) and \
                b"\x06\xd0\xf1" in desc:
            nodes.append("/dev/" + os.path.basename(path))
    return nodes


def _select_fido_node():
    env = os.environ.get("OSM_USB_FIDO_HIDRAW")
    if env:
        return env
    nodes = _hidraw_fido_nodes()
    assert nodes, "no FIDO hidraw node (usage page 0xF1D0) found"
    return nodes[0]


class HidrawFido:
    def __init__(self, path):
        self.fd = os.open(path, os.O_RDWR | os.O_NONBLOCK)
        self.cid = None

    def close(self):
        try:
            os.close(self.fd)
        except OSError:
            pass

    def write_report(self, report: bytes):
        assert len(report) == 64, len(report)
        deadline = time.time() + 3.0
        while time.time() < deadline:
            try:
                os.write(self.fd, report)
                return
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                    raise
                time.sleep(0.01)
        raise AssertionError("hidraw write timed out")

    def read_report(self, timeout: float = 3.0) -> bytes:
        deadline = time.time() + timeout
        while time.time() < deadline:
            r, _, _ = select.select([self.fd], [], [], 0.05)
            if not r:
                continue
            try:
                data = os.read(self.fd, 128)
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                raise
            if not data:
                continue
            # Kernel hidraw preserves the 64-byte report for unnumbered reports;
            # tolerate a leading 0x00 report ID if a host/driver adds one.
            if len(data) == 65 and data[0] == 0x00:
                data = data[1:]
            if len(data) == 64:
                return data
        raise AssertionError("timed out waiting for FIDO HID report")

    @staticmethod
    def _packets(cid: int | None, cmd: int, data: bytes = b""):
        cid = 0xFFFFFFFF if cid is None else cid
        first = data[:57]
        rem = data[57:]
        pkts = [(struct.pack(">IBH", cid, cmd, len(data)) + first).ljust(64, b"\0")]
        seq = 0
        while rem:
            chunk, rem = rem[:59], rem[59:]
            pkts.append((struct.pack(">I", cid) + bytes([seq & 0x7F]) +
                         chunk).ljust(64, b"\0"))
            seq += 1
        return pkts

    def exchange(self, cid: int | None, cmd: int, data: bytes = b"",
                 timeout: float = 10.0):
        for pkt in self._packets(cid, cmd, data):
            self.write_report(pkt)
        want_cid = 0xFFFFFFFF if cid is None else cid
        chunks = bytearray()
        need = None
        while True:
            pkt = self.read_report(timeout)
            rcid = struct.unpack(">I", pkt[:4])[0]
            if rcid != want_cid:
                continue
            if pkt[4] & 0x80:
                rcmd = pkt[4]
                total = struct.unpack(">H", pkt[5:7])[0]
                chunks = bytearray(pkt[7:7 + min(57, total)])
                need = total - min(57, total)
                if rcmd == 0xBF:
                    raise AssertionError(
                        f"CTAPHID error 0x{pkt[7]:02x} for cmd 0x{cmd:02x}")
                if need == 0:
                    return rcmd, bytes(chunks)
            else:
                if need is None:
                    continue
                take = min(59, need)
                chunks.extend(pkt[5:5 + take])
                need -= take
                if need == 0:
                    return rcmd, bytes(chunks)

    def init(self):
        nonce = bytes(range(8))
        cmd, body = self.exchange(None, 0x86, nonce)
        assert cmd == 0x86 and body[:8] == nonce and len(body) == 17
        self.cid = struct.unpack(">I", body[8:12])[0]
        assert body[12] == 2 and (body[16] & 0x04)
        return self.cid


def test_usb_fido_hid_ctaphid_ctap2_and_u2f():
    node = _select_fido_node()
    fido = HidrawFido(node)
    try:
        cid = fido.init()
        print(f"FIDO hidraw {node} CTAPHID CID=0x{cid:08x}", flush=True)
        # PING echo (single and multi-packet).
        cmd, body = fido.exchange(cid, 0x81, b"OSM USB PING")
        assert cmd == 0x81 and body == b"OSM USB PING"
        big = bytes(range(100))
        cmd, body = fido.exchange(cid, 0x81, big)
        assert cmd == 0x81 and body == big
        # CTAP2 GetInfo without user presence.
        cmd, body = fido.exchange(cid, 0x90, b"\x04")
        assert cmd == 0x90 and body and body[0] == 0, body
        assert b"FIDO_2_0" in body and b"U2F_V2" in body, body
        # U2F_VERSION over CTAPHID_MSG.
        apdu = bytes([0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        cmd, body = fido.exchange(cid, 0x83, apdu)
        assert cmd == 0x83 and body.endswith(b"U2F_V2\x90\x00"), body
        if os.environ.get("OSM_USB_FIDO_WRITE") == "1":
            from fido2_test import (
                make_credential_req, get_assertion_req, cbor_decode,
            )
            # MakeCredential: prompt appears on device; tap Approve.
            mc = make_credential_req(rp_id="usb.example", rk=True)
            print("Approve the FIDO MakeCredential prompt on the device...",
                  flush=True)
            cmd, body = fido.exchange(cid, 0x90, b"\x01" + mc, timeout=60.0)
            assert cmd == 0x90 and body and body[0] == 0, body
            val = cbor_decode(body[1:])[0]
            assert val[1] == "packed"
            # GetAssertion for the freshly created relying party.
            gi = get_assertion_req("usb.example", allow=None)
            print("Approve the FIDO GetAssertion prompt on the device...",
                  flush=True)
            cmd, body = fido.exchange(cid, 0x90, b"\x02" + gi, timeout=60.0)
            assert cmd == 0x90 and body and body[0] == 0, body
            # Reset clears the test credential.
            print("Approve the FIDO Reset prompt on the device...",
                  flush=True)
            cmd, body = fido.exchange(cid, 0x90, b"\x07", timeout=60.0)
            assert cmd == 0x90 and body and body[0] == 0, body
    finally:
        fido.close()


# ---- Linux input-event keyboard capture ----

_KEYCODES = {
    2: ("1", "!"), 3: ("2", "@"), 4: ("3", "#"), 5: ("4", "$"),
    6: ("5", "%"), 7: ("6", "^"), 8: ("7", "&"), 9: ("8", "*"),
    10: ("9", "("), 11: ("0", ")"), 12: ("-", "_"), 13: ("=", "+"),
    16: ("q", "Q"), 17: ("w", "W"), 18: ("e", "E"), 19: ("r", "R"),
    20: ("t", "T"), 21: ("y", "Y"), 22: ("u", "U"), 23: ("i", "I"),
    24: ("o", "O"), 25: ("p", "P"), 26: ("[", "{"), 27: ("]", "}"),
    30: ("a", "A"), 31: ("s", "S"), 32: ("d", "D"), 33: ("f", "F"),
    34: ("g", "G"), 35: ("h", "H"), 36: ("j", "J"), 37: ("k", "K"),
    38: ("l", "L"), 39: (";", ":"), 40: ("'", '"'), 41: ("`", "~"),
    43: ("\\", "|"), 44: ("z", "Z"), 45: ("x", "X"), 46: ("c", "C"),
    47: ("v", "V"), 48: ("b", "B"), 49: ("n", "N"), 50: ("m", "M"),
    51: (",", "<"), 52: (".", ">"), 53: ("/", "?"), 57: (" ", " "),
}


def _find_keyboard_event_nodes():
    nodes = []
    for path in sorted(glob.glob("/sys/class/input/event*")):
        try:
            name = Path(path, "device/name").read_text(errors="replace").strip()
            vendor = Path(path, "device/id/vendor").read_text().strip()
            product = Path(path, "device/id/product").read_text().strip()
        except OSError:
            continue
        if "OSM" in name or (vendor == "303a" and product == "8053"):
            nodes.append("/dev/" + os.path.basename(path))
    return nodes


def test_usb_hid_keyboard_events_manual():
    if os.environ.get("OSM_USB_KEYBOARD_MANUAL") != "1":
        pytest.skip("set OSM_USB_KEYBOARD_MANUAL=1 for the interactive keyboard test")
    node = os.environ.get("OSM_USB_KEYBOARD_EVENT")
    if not node:
        nodes = _find_keyboard_event_nodes()
        assert nodes, "no OSM HID keyboard input event node found"
        node = nodes[0]
    expected = os.environ.get("OSM_USB_EXPECT_TEXT", "OSMtest123")
    print(f"\nOn the OSM device open Passwords and send a field containing "
          f"{expected!r} to the keyboard.\nCapturing {node}...", flush=True)
    fd = os.open(node, os.O_RDONLY | os.O_NONBLOCK)
    typed = []
    shift = False
    deadline = time.time() + 90.0
    try:
        while time.time() < deadline and "".join(typed) != expected:
            r, _, _ = select.select([fd], [], [], 0.25)
            if not r:
                continue
            try:
                data = os.read(fd, 24 * 32)
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                raise
            for off in range(0, len(data) - 23, 24):
                _sec, _usec, ev_type, code, value = struct.unpack_from(
                    "<llHHi", data, off)
                if ev_type != 1:  # EV_KEY
                    continue
                if code in (42, 54):  # KEY_LEFTSHIFT / KEY_RIGHTSHIFT
                    shift = value != 0
                    continue
                if value != 1:
                    continue
                pair = _KEYCODES.get(code)
                if pair:
                    typed.append(pair[1 if shift else 0])
    finally:
        os.close(fd)
    text = "".join(typed)
    assert text == expected, f"keyboard typed {text!r}, expected {expected!r}"
