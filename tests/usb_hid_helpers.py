"""Linux hidraw FIDO and evdev HID keyboard helpers for USB hardware tests."""
from __future__ import annotations

import errno
import glob
import os
import select
import struct
import time
from pathlib import Path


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
                 timeout: float = 10.0, on_sent=None):
        for pkt in self._packets(cid, cmd, data):
            self.write_report(pkt)
        if on_sent is not None:
            on_sent()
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
                if rcmd == 0xBB:  # CTAPHID_KEEPALIVE while waiting for UP
                    continue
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
        if "OSM" in name and vendor == "303a" and product == "8053":
            nodes.append("/dev/input/" + os.path.basename(path))
    return nodes
