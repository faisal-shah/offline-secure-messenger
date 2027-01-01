# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
#     "pynacl",
# ]
# ///
"""Firmware-update protocol/security/UI integration tests (desktop simulator).

Uses real Ed25519-signed .osmfw packages built with tools/osm_dev/fw_pack.py.
The desktop OTA HAL streams bytes to fw_slot_image.bin.tmp and commits them
atomically to fw_slot_image.bin instead of rebooting, so the complete
handshake, confirmation prompt, binary windowed stream transfer into the
inactive slot, signature verification, progress UI, error handling,
rollback/abort and cleanup are exercised against the real app/transport code.
"""
from __future__ import annotations

import os
import shutil
import struct
import sys
import tempfile
import time

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "tests"))
sys.path.insert(0, os.path.join(REPO, "tools"))

from osm_touch_helpers import (  # noqa: E402
    CHAR_UUID_RX, TcpClient, make_peer_keys, start_ready,
)
import osm_dev.fw_pack as fw  # noqa: E402

DEV_SEED = fw._read_key_text(fw.DEV_KEY_FILE.read_text())
SEC_VERSION = fw._read_security_version()


def make_image(version: str = "0.2.1", size: int = 4096,
               project: str = "osm_firmware", magic: int = 0xE9,
               desc_magic: int = 0xABCD5432) -> bytes:
    img = bytearray(size)
    img[0] = magic & 0xFF
    struct.pack_into("<I", img, 32, desc_magic)
    v = version.encode("ascii")
    img[48:48 + len(v)] = v
    p = project.encode("ascii")
    img[80:80 + len(p)] = p
    return bytes(img)


def make_package(*, version="0.2.1", build="testbuild", board="es3c35p",
                 seed=DEV_SEED, secure_version=SEC_VERSION,
                 image=None) -> tuple[bytes, bytes, str]:
    if image is None:
        image = make_image(version=version)
    blob = fw.build_package(image, version=version, build=build, board=board,
                            seed=seed, secure_version=secure_version)
    return blob, image, fw.header_b64url(blob)


def poll_until(ca, pending, predicate, timeout=6.0, desc="message"):
    deadline = time.time() + timeout
    while True:
        for i, (_, data) in enumerate(pending):
            if predicate(data):
                return pending.pop(i)[1]
        batch = ca.poll(0.05)
        for i, msg in enumerate(batch):
            if predicate(msg[1]):
                pending.extend(batch[i + 1:])
                return msg[1]
            pending.append(msg)
        if time.time() > deadline:
            raise AssertionError(
                f"timeout waiting for {desc}; pending={[d[:80] for _, d in pending]}")
        time.sleep(0.01)


def wait_text(o, name, needle, timeout=5.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = o.text(name)
        if last and needle in last:
            return last
        time.sleep(0.03)
    raise AssertionError(f"{name} never contained {needle!r}: {last!r}")


def begin_update(ca, blob):
    ca.send_message(CHAR_UUID_RX, b"OSM:FW_BEGIN:" + fw.header_b64url(blob).encode())


def parse_fw_ready(data):
    parts = data.decode().split(":")
    if len(parts) == 6 and parts[:3] == ["OSM", "FW_READY", "2"]:
        max_frame, window, image_size = map(int, parts[3:])
        assert max_frame > 4 and window > 0 and image_size > 0, data
        return {"max_frame": max_frame, "window": window,
                "image_size": image_size}
    raise AssertionError(f"malformed FW_READY: {data!r}")


def wait_for_stream_ack(ca, pending, last_ack, target, timeout=12.0):
    """Wait until cumulative FW_ACK >= target, preserving unrelated messages."""
    deadline = time.time() + timeout
    while True:
        kept = []
        error = None
        for item in pending:
            _, data = item
            if data.startswith(b"OSM:FW_ACK:"):
                last_ack = max(last_ack, int(data.split(b":")[-1]))
            else:
                if data.startswith((b"OSM:FW_ERROR:", b"OSM:FW_DENIED:")):
                    error = data
                kept.append(item)
        pending[:] = kept
        if last_ack >= target:
            return last_ack
        if error is not None:
            raise AssertionError(
                f"firmware update rejected during stream: {error!r}")
        if time.time() >= deadline:
            raise AssertionError(
                f"timeout waiting for stream ACK >= {target}; "
                f"last={last_ack}; pending={[d[:80] for _, d in pending]}")
        pending.extend(ca.poll(0.05))


def send_stream_data(ca, pending, data, start_offset=0, acked=0,
                     max_frame=1024, window=32768, frame_sizes=None,
                     wait_final=True, timeout=15.0):
    """Pipelined host for the binary stream: keep up to window bytes in
    flight, send frames of max_frame-4 bytes (or irregular sizes), and wait
    for cumulative durable ACKs when credit runs out."""
    assert max_frame > 4 and window > 0
    end = start_offset + len(data)
    off = start_offset
    idx = 0
    while off < end or (wait_final and acked < end):
        while off < end and off < acked + window:
            cap = min(max_frame - 4, end - off, acked + window - off)
            if frame_sizes:
                cap = min(cap, int(frame_sizes[idx % len(frame_sizes)]))
            n = max(1, cap)
            ca.send_stream_frame(off, data[off - start_offset:off - start_offset + n])
            off += n
            idx += 1
        if off >= end:
            if not wait_final or acked >= end:
                break
            target = end
        else:
            target = off - window + 1
        acked = wait_for_stream_ack(ca, pending, acked, target, timeout=timeout)
    return acked


def send_stream_image(ca, pending, image, max_frame, window,
                      frame_sizes=None, timeout=15.0):
    return send_stream_data(ca, pending, image, start_offset=0, acked=0,
                            max_frame=max_frame, window=window,
                            frame_sizes=frame_sizes, wait_final=True,
                            timeout=timeout)


def start_update_prompt(ca, pending, blob):
    begin_update(ca, blob)
    poll_until(ca, pending,
               lambda d: d == b"OSM:FW_STATUS:prompt",
               desc="update prompt")


def cleanup(o, ca=None, work=None):
    if ca:
        try:
            ca.disconnect()
        except Exception:
            pass
    if o:
        try:
            o.cleanup()
        except Exception:
            pass
    if work:
        shutil.rmtree(work, ignore_errors=True)


def test_fw_update_full_flow_prompt_progress_and_install():
    work = tempfile.mkdtemp(prefix="osm_fw_full_")
    o = ca = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, image, _ = make_package(version="0.2.1", build="rel-42")
        start_update_prompt(ca, pending, blob)

        assert o.find("update_card") is not None
        assert "Laptop" in (o.text("update_host") or "")
        assert "0.2.1" in (o.text("update_version") or "")
        meta = o.text("update_meta") or ""
        assert "rel-42" in meta and "es3c35p" in meta and "KB" in meta
        warning = (o.text("update_warning") or "")
        assert "inactive" in warning.lower() and "microSD" not in warning

        # Binary stream frames before approval are rejected without aborting.
        ca.send_stream_frame(0, b"AAAA")
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:not_receiving"),
                         desc="stream frame rejected before approval")
        assert err.startswith(b"OSM:FW_ERROR:")
        assert o.find("update_card") is not None

        o.tap_obj("update_install_btn")
        ready = poll_until(ca, pending,
                           lambda d: d.startswith(b"OSM:FW_READY:"),
                           desc="FW_READY")
        assert ready.startswith(b"OSM:FW_READY:2:"), ready
        info = parse_fw_ready(ready)
        assert info["max_frame"] > 4 and info["window"] >= info["max_frame"]
        assert info["image_size"] == len(image)
        send_stream_image(ca, pending, image, info["max_frame"], info["window"])
        installed = poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_INSTALLED:"),
            timeout=10.0, desc="FW_INSTALLED")
        assert installed.decode() == "OSM:FW_INSTALLED:0.2.1:rel-42"
        wait_text(o, "update_stage", "Update installed")
        assert "0.2.1" in (o.text("update_detail") or "")

        slot = os.path.join(work, "fw_slot_image.bin")
        assert os.path.isfile(slot)
        assert open(slot, "rb").read() == image

        # A second update with irregular frame sizes (including 1-byte and
        # sub-header synthetic frames) must hash/verify/copy the exact image.
        o.tap_obj("update_close_btn")
        assert o.find("update_card") is None
        blob2, image2, _ = make_package(
            version="0.2.2", build="odd-frames",
            image=make_image(version="0.2.2", size=5000))
        start_update_prompt(ca, pending, blob2)
        o.tap_obj("update_install_btn")
        ready2 = poll_until(ca, pending,
                            lambda d: d.startswith(b"OSM:FW_READY:"),
                            desc="second FW_READY")
        info2 = parse_fw_ready(ready2)
        assert info2["image_size"] == len(image2)
        pattern = [1, 7, 288, 17, 1234, 43, 2900, 2]
        send_stream_image(ca, pending, image2, info2["max_frame"],
                          info2["window"], frame_sizes=pattern)
        installed2 = poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_INSTALLED:"),
            timeout=10.0, desc="second FW_INSTALLED")
        assert installed2 == b"OSM:FW_INSTALLED:0.2.2:odd-frames"
        assert open(slot, "rb").read() == image2
    finally:
        cleanup(o, ca, work)


def test_fw_update_installed_session_clears_after_hidden_reboot_failure():
    work = tempfile.mkdtemp(prefix="osm_fw_hidden_")
    o = ca = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, image, _ = make_package(version="0.2.1", build="lockhide")
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        info = parse_fw_ready(poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
            desc="hidden-lock ready"))
        send_stream_image(ca, pending, image, info["max_frame"],
                          info["window"])
        poll_until(ca, pending,
                   lambda d: d.startswith(b"OSM:FW_INSTALLED:"),
                   timeout=10.0, desc="hidden-lock installed")
        # Lock before the scheduled reboot so the result modal is hidden and
        # the simulator's failed reboot happens while locked. The installed
        # session must be cleared, not left wedging updates/screen-awake.
        assert "CMD:OK:lock" in o.cmd("CMD:LOCK")
        time.sleep(1.9)
        assert "CMD:OK:unlock" in o.cmd("CMD:UNLOCK:123456")
        assert o.ui_state()["screen"] == "HOME"
        try:
            ca.disconnect()
        except Exception:
            pass
        ca = TcpClient(o.port, "Laptop2")
        assert ca.connect(pair=True, timeout=5), ca.last_error
        pending.clear()
        blob2, _image2, _ = make_package(version="0.2.2", build="afterlock")
        start_update_prompt(ca, pending, blob2)
        assert o.find("update_card") is not None

        # Complete the update while unlocked, let the simulator reboot fail
        # (modal remains with a manual restart hint), then lock: the installed
        # session must clear immediately instead of blocking the next update.
        o.tap_obj("update_install_btn")
        info2 = parse_fw_ready(poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
            desc="second ready"))
        send_stream_image(ca, pending, _image2, info2["max_frame"],
                          info2["window"])
        poll_until(ca, pending,
                   lambda d: d.startswith(b"OSM:FW_INSTALLED:"),
                   timeout=10.0, desc="second installed")
        # Let the scheduled reboot attempt fail while still unlocked; the
        # result modal remains visible awaiting lock/hide.
        time.sleep(1.8)
        assert o.find("update_card") is not None
        assert "CMD:OK:lock" in o.cmd("CMD:LOCK")
        assert "CMD:OK:unlock" in o.cmd("CMD:UNLOCK:123456")
        try:
            ca.disconnect()
        except Exception:
            pass
        ca = TcpClient(o.port, "Laptop3")
        assert ca.connect(pair=True, timeout=5), ca.last_error
        pending.clear()
        blob3, _image3, _ = make_package(version="0.2.3", build="afterlock2")
        start_update_prompt(ca, pending, blob3)
        assert o.find("update_card") is not None
        ca.send_message(CHAR_UUID_RX, b"OSM:FW_ABORT")
        poll_until(ca, pending,
                   lambda d: d.startswith(b"OSM:FW_DENIED:cancelled"),
                   desc="third update cancelled")
    finally:
        if ca:
            try:
                ca.disconnect()
            except Exception:
                pass
        o and o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_fw_update_stream_pipelines_within_window_and_isolates_clients():
    work = tempfile.mkdtemp(prefix="osm_fw_pipe_")
    o = ca = ca2 = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        ca2 = TcpClient(o.port, "Other")
        assert ca2.connect(pair=True, timeout=5)
        image = bytearray(96 * 1024)
        image[0] = 0xE9
        struct.pack_into("<I", image, 32, 0xABCD5432)
        image[48:53] = b"0.2.1"
        image[80:92] = b"osm_firmware"
        blob, image_bytes, _ = make_package(version="0.2.1", build="pipeline",
                                            image=bytes(image))
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        info = parse_fw_ready(poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
            desc="pipeline FW_READY"))
        max_data = info["max_frame"] - 4
        window = info["window"]
        assert window >= max_data * 4
        # A second authenticated host's binary frame must not touch the
        # active receiver or inject a byte into the image stream.
        ca2.send_stream_frame(0, b"X" * 1000)
        # Fill the entire advertised window without waiting for any ACK.
        sent = 0
        frames = 0
        while sent < min(window, len(image_bytes)):
            n = min(max_data, len(image_bytes) - sent, window - sent)
            ca.send_stream_frame(sent, image_bytes[sent:sent + n])
            sent += n
            frames += 1
        assert frames >= 4
        assert ca2.poll(0.2) == []
        acked = wait_for_stream_ack(ca, pending, 0, 1, timeout=6.0)
        assert acked > 0
        # Flow control resumes as durable ACKs free window credit.
        send_stream_data(ca, pending, image_bytes[sent:], start_offset=sent,
                         acked=acked, max_frame=info["max_frame"],
                         window=window)
        installed = poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_INSTALLED:"),
            timeout=10.0, desc="pipeline install")
        assert installed == b"OSM:FW_INSTALLED:0.2.1:pipeline"
        slot = os.path.join(work, "fw_slot_image.bin")
        assert open(slot, "rb").read() == image_bytes
    finally:
        cleanup(o, ca, work)
        if ca2:
            ca2.disconnect()


def test_fw_update_stream_rejects_gap_and_bad_length():
    work = tempfile.mkdtemp(prefix="osm_fw_gap_")
    o = ca = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, image, _ = make_package(version="0.2.1", build="gap")
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        parse_fw_ready(poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
            desc="gap FW_READY"))
        # Valid prefix then a gap at offset 2000 instead of 1000.
        ca.send_stream_frame(0, image[:1000])
        ca.send_stream_frame(2000, image[2000:3000])
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         desc="gap rejected")
        assert err == b"OSM:FW_ERROR:bad_frame", err
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        o.tap_obj("update_close_btn")
    finally:
        cleanup(o, ca, work)


def test_fw_update_deny_cancel_and_retry():
    work = tempfile.mkdtemp(prefix="osm_fw_deny_")
    o = ca = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Phone")
        assert ca.connect(pair=True, timeout=5)
        blob, image, _ = make_package(version="0.2.1")
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_cancel_btn")
        denied = poll_until(ca, pending,
                            lambda d: d == b"OSM:FW_DENIED:user",
                            desc="user denial")
        assert denied == b"OSM:FW_DENIED:user"
        assert o.find("update_card") is None

        # A fresh request works after denial.
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        ready = poll_until(ca, pending,
                           lambda d: d.startswith(b"OSM:FW_READY:"),
                           desc="second FW_READY")
        parse_fw_ready(ready)
        # Wrong stream offset aborts and cleans up the staging file.
        ca.send_stream_frame(5, b"AAAA")
        poll_until(ca, pending,
                   lambda d: d == b"OSM:FW_ERROR:bad_frame",
                   desc="bad offset error")
        wait_text(o, "update_title", "Update Failed")
        wait_text(o, "update_detail", "rejected")
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        o.tap_obj("update_close_btn")
        assert o.find("update_card") is None

        # Retry succeeds after dismissing the error.
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        ready3 = poll_until(ca, pending,
                            lambda d: d.startswith(b"OSM:FW_READY:"),
                            desc="third FW_READY")
        info3 = parse_fw_ready(ready3)
        send_stream_image(ca, pending, image, info3["max_frame"],
                          info3["window"])
        poll_until(ca, pending, lambda d: d.startswith(b"OSM:FW_INSTALLED:"),
                   desc="installed after retry")
        assert os.path.isfile(os.path.join(work, "fw_slot_image.bin"))
    finally:
        cleanup(o, ca, work)


def test_fw_update_prompt_mutual_exclusion_with_pairing_and_fido():
    sys.path.insert(0, os.path.join(REPO, "tests"))
    from fido2_helpers import cbor_encode, decode_hid_messages, hid_packets

    class MiniHid:
        def __init__(self, o):
            self.o = o
            self.msgs = []
            pkt = hid_packets(0xFFFFFFFF, 0x86, bytes(range(8)))[0]
            self._ingest(self.o.cmd("CMD:FIDO_HID:" + pkt.hex()))
            msg = self._take(lambda m: m[1] == 0x86)
            assert msg, self.msgs
            self.cid = struct.unpack(">I", msg[2][8:12])[0]

        def _ingest(self, lines):
            reports = [bytes.fromhex(l[len("CMD:FIDO_HID_OUT:"):])
                       for l in lines if l.startswith("CMD:FIDO_HID_OUT:")]
            self.msgs.extend(decode_hid_messages(reports))

        def _take(self, pred):
            for i, m in enumerate(self.msgs):
                if pred(m):
                    return self.msgs.pop(i)
            return None

        def _drain(self):
            self.o.p.stdin.write(b"CMD:FIDO_STATE\n")
            self.o.p.stdin.flush()
            lines = self.o._read_until(
                lambda s: s.startswith("CMD:FIDO_STATE:"), timeout=2.0)
            self._ingest(lines)

        def send_make_cred(self, rp_id):
            req = {
                1: bytes(range(32)),
                2: {"id": rp_id, "name": rp_id},
                3: {"id": b"user1", "name": "alice",
                    "displayName": "Alice"},
                4: [{"type": "public-key", "alg": -7}],
                7: {"rk": True},
            }
            for pkt in hid_packets(self.cid, 0x90,
                                   bytes([0x01]) + cbor_encode(req)):
                self._ingest(self.o.cmd("CMD:FIDO_HID:" + pkt.hex()))

        def wait_resp(self, timeout=3.0):
            deadline = time.time() + timeout
            while time.time() < deadline:
                msg = self._take(lambda m: m[0] == self.cid and
                                 m[1] in (0x90, 0xBF))
                if msg:
                    return msg
                self._drain()
                time.sleep(0.02)
            raise AssertionError(("FIDO response timeout", self.msgs))

    work = tempfile.mkdtemp(prefix="osm_fw_prompt_excl_")
    o = ca = ca2 = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        pending2 = []
        ca = TcpClient(o.port, "HostA")
        assert ca.connect(pair=False, timeout=5)
        ca.pair_request(host_name="HostA")
        deadline = time.time() + 4
        while time.time() < deadline and not o.find(
                "pair_approve_btn", name_only=True):
            time.sleep(0.02)
        assert o.find("pair_approve_btn", name_only=True)
        o.tap_obj("pair_approve_btn")
        assert ca._wait_auth(b"OSM:PAIR_OK2:", 3.0), ca.last_error
        blob, image, _ = make_package(version="0.2.1")

        # Firmware update request while a pairing prompt is open: denied busy
        # and the pairing prompt remains untouched.
        ca2 = TcpClient(o.port, "HostB")
        assert ca2.connect(pair=False, timeout=5)
        ca2.pair_request(host_name="HostB")
        deadline = time.time() + 4
        while time.time() < deadline and not o.find(
                "pair_approve_btn", name_only=True):
            time.sleep(0.02)
        assert o.find("pair_approve_btn", name_only=True)
        begin_update(ca, blob)
        denied = poll_until(ca, pending,
                            lambda d: d.startswith((b"OSM:FW_DENIED:",
                                                    b"OSM:FW_STATUS:")),
                            desc="FW_BEGIN while pairing prompt")
        assert denied == b"OSM:FW_DENIED:busy", denied
        assert o.find("pair_approve_btn", name_only=True)
        assert o.find("update_card") is None
        o.tap_obj("pair_deny_btn")
        o.wait_for(lambda: o.find("pair_approve_btn", name_only=True) is None,
                   desc="pair prompt closed")
        ca2.disconnect()
        ca2 = None

        # Firmware update request while a FIDO prompt is open: denied busy
        # and the FIDO prompt stays visible.
        hid = MiniHid(o)
        hid.send_make_cred("fido-prompt.example")
        o.wait_for(lambda: o.find("fido_approve_btn", name_only=True),
                   desc="FIDO prompt before update")
        begin_update(ca, blob)
        denied = poll_until(ca, pending,
                            lambda d: d.startswith((b"OSM:FW_DENIED:",
                                                    b"OSM:FW_STATUS:")),
                            desc="FW_BEGIN while FIDO prompt")
        assert denied == b"OSM:FW_DENIED:busy", denied
        assert o.find("fido_approve_btn", name_only=True)
        assert o.find("update_card") is None
        assert any(l.startswith("CMD:OK:fido_up:deny")
                   for l in o.cmd("CMD:FIDO_UP:deny"))
        o.wait_for(lambda: o.find("fido_approve_btn", name_only=True) is None,
                   desc="FIDO prompt closed")

        # Start a firmware update prompt, then attempt pairing and a FIDO
        # request: both must fail busy/error without stacking over the prompt.
        start_update_prompt(ca, pending, blob)
        assert o.find("update_card", name_only=True)
        ca2 = TcpClient(o.port, "HostC")
        assert ca2.connect(pair=False, timeout=5)
        ca2.pair_request(host_name="HostC")
        denied = poll_until(ca2, pending2,
                            lambda d: d.startswith(b"OSM:PAIR_DENIED:"),
                            desc="PAIR2 while update prompt")
        assert denied == b"OSM:PAIR_DENIED:busy", denied
        assert o.find("update_card", name_only=True)
        assert o.find("pair_approve_btn", name_only=True) is None
        ca2.disconnect()
        ca2 = None

        hid.send_make_cred("during-update.example")
        msg = hid.wait_resp()
        assert msg[1] == 0x90 and msg[2] == b"\x27", \
            (msg[1], msg[2].hex())
        assert o.find("update_card", name_only=True)
        assert o.find("fido_approve_btn", name_only=True) is None

        o.tap_obj("update_cancel_btn")
        denied = poll_until(ca, pending,
                            lambda d: d == b"OSM:FW_DENIED:user",
                            desc="update cancel")
        assert denied == b"OSM:FW_DENIED:user"
        assert o.find("update_card") is None
    finally:
        if ca2:
            try:
                ca2.disconnect()
            except Exception:
                pass
        cleanup(o, ca, work)


def test_fw_update_prompt_mutually_exclusive_with_nearby_result():
    work = tempfile.mkdtemp(prefix="osm_fw_nearby_excl_")
    o = ca = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, _image, _ = make_package(version="0.2.1")

        def peer_state():
            for line in o.cmd("CMD:PEER_STATE"):
                if line.startswith("CMD:OK:peer_state:"):
                    return dict(kv.split("=", 1)
                                for kv in line.split(":", 3)[3].split(",")
                                if "=" in kv)
            return {}

        def wait_peer(pred, desc):
            deadline = time.time() + 4
            last = None
            while time.time() < deadline:
                last = peer_state()
                if pred(last):
                    return last
                time.sleep(0.03)
            raise AssertionError((desc, last))

        import base64
        _sk, pk = make_peer_keys()
        pk_b64 = base64.b64encode(pk).decode()
        o.cmd(f"CMD:PEER_SIM_REQUEST:NearbyPeer:OSM-aaaa11112222:{pk_b64}")
        wait_peer(lambda s: s["prompt"] == "1", "nearby prompt")
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(lambda s: s["prompt"] == "2" and s["prompt_status"] == "0",
                  "nearby success result")

        # Success result carries the safety code: update must stay out until
        # the user explicitly dismisses it with OK.
        begin_update(ca, blob)
        denied = poll_until(ca, pending,
                            lambda d: d.startswith((b"OSM:FW_DENIED:",
                                                    b"OSM:FW_STATUS:")),
                            desc="FW_BEGIN while nearby result")
        assert denied == b"OSM:FW_DENIED:busy", denied
        assert o.find("peer_prompt_title", name_only=True)
        assert "Code" in (o.text("peer_prompt_hint") or "")
        assert o.find("update_card") is None

        # Explicit OK dismisses the nearby result; a fresh request works.
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(lambda s: s["prompt"] == "0", "nearby result dismissed")
        start_update_prompt(ca, pending, blob)
        assert o.find("update_card", name_only=True)
        o.tap_obj("update_cancel_btn")
        poll_until(ca, pending, lambda d: d == b"OSM:FW_DENIED:user",
                   desc="update cancel after nearby")
    finally:
        cleanup(o, ca, work)


def test_pairing_denied_over_firmware_update_result_modal():
    work = tempfile.mkdtemp(prefix="osm_fw_pair_result_")
    o = ca = ca2 = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        ca = TcpClient(o.port, "HostA")
        assert ca.connect(pair=False, timeout=5)
        ca.pair_request(host_name="HostA")
        deadline = time.time() + 4
        while time.time() < deadline and not o.find(
                "pair_approve_btn", name_only=True):
            time.sleep(0.02)
        assert o.find("pair_approve_btn", name_only=True)
        o.tap_obj("pair_approve_btn")
        assert ca._wait_auth(b"OSM:PAIR_OK2:", 3.0), ca.last_error

        # Produce an update error result modal via a package signed by an
        # untrusted key (verification fails after the transfer).
        blob, image, _ = make_package(version="0.2.1",
                                      seed=bytes(range(32)))
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        info = parse_fw_ready(poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
            desc="ready for bad-key package"))
        send_stream_image(ca, pending, image, info["max_frame"],
                          info["window"])
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         desc="bad signature result")
        assert err == b"OSM:FW_ERROR:bad_signature", err
        assert o.find("update_card") is not None
        assert (o.text("update_title") or "") == "Update Failed"

        # While the result modal owns the screen, a pairing request must be
        # denied busy instead of stacking its prompt over the result.
        ca2 = TcpClient(o.port, "HostB")
        assert ca2.connect(pair=False, timeout=5)
        ca2.pair_request(host_name="HostB")
        denied = poll_until(ca2, pending,
                            lambda d: d.startswith(b"OSM:PAIR_DENIED:"),
                            desc="PAIR2 over update result modal")
        assert denied == b"OSM:PAIR_DENIED:busy", denied
        assert o.find("update_card") is not None
        assert o.find("pair_approve_btn", name_only=True) is None

        # Dismissing the result modal releases the pairing path.
        o.tap_obj("update_close_btn")
        ca2.pair_request(host_name="HostB")
        deadline = time.time() + 4
        while time.time() < deadline and not o.find(
                "pair_approve_btn", name_only=True):
            time.sleep(0.02)
        assert o.find("pair_approve_btn", name_only=True)
        o.tap_obj("pair_approve_btn")
        assert ca2._wait_auth(b"OSM:PAIR_OK2:", 3.0), ca2.last_error
    finally:
        if ca:
            try:
                ca.disconnect()
            except Exception:
                pass
        if ca2:
            try:
                ca2.disconnect()
            except Exception:
                pass
        cleanup(o, None, work)


def test_fw_update_rejects_bad_signature_and_tamper():
    work = tempfile.mkdtemp(prefix="osm_fw_bad_")
    o = ca = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)

        # Signed by an untrusted key: rejected after full image verification.
        other_seed = bytes(range(32))
        blob, image, _ = make_package(version="0.2.1", seed=other_seed)
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        info = parse_fw_ready(poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
            desc="ready for wrong-key package"))
        send_stream_image(ca, pending, image, info["max_frame"], info["window"])
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         desc="bad signature error")
        assert err == b"OSM:FW_ERROR:bad_signature", err
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        o.tap_obj("update_close_btn")

        # Tampered image byte after signing -> hash mismatch.
        blob, image, _ = make_package(version="0.2.1")
        tampered = bytearray(image)
        tampered[-1] ^= 0x01
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        info = parse_fw_ready(poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
            desc="ready for tampered package"))
        send_stream_image(ca, pending, bytes(tampered), info["max_frame"], info["window"])
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         desc="hash mismatch error")
        assert err == b"OSM:FW_ERROR:hash_mismatch", err
        o.tap_obj("update_close_btn")

        # Signed package whose header version disagrees with the app
        # descriptor is rejected as an invalid image.
        blob, image, _ = make_package(version="0.2.2",
                                      image=make_image(version="0.2.1"))
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        info = parse_fw_ready(poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
            desc="ready for version mismatch"))
        send_stream_image(ca, pending, image, info["max_frame"], info["window"])
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         desc="bad image error")
        assert err == b"OSM:FW_ERROR:bad_image", err
        o.tap_obj("update_close_btn")

        # Signed package whose app descriptor secure_version disagrees with the
        # header is rejected even with a valid signature and image hash.
        sec_img = bytearray(make_image(version="0.2.1"))
        struct.pack_into("<I", sec_img, 36, 2)  # desc+4 secure_version
        blob, image, _ = make_package(version="0.2.1", image=bytes(sec_img))
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        info = parse_fw_ready(poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
            desc="ready for secure_version mismatch"))
        send_stream_image(ca, pending, image, info["max_frame"], info["window"])
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         desc="secure_version mismatch error")
        assert err == b"OSM:FW_ERROR:bad_image", err
    finally:
        cleanup(o, ca, work)


def test_fw_update_header_and_policy_rejections():
    work = tempfile.mkdtemp(prefix="osm_fw_reject_")
    o = ca = bad = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)

        # Header secure_version offset is 16 (magic 8 + version 4 + size 4).
        # The device rejects a lower security version before signature check;
        # fw_pack itself no longer builds such packages.
        lower_sec = bytearray(make_package()[0])
        struct.pack_into("<I", lower_sec, 16, 0)
        cases = [
            (make_package(board="otherboard")[0], b"OSM:FW_DENIED:board"),
            (bytes(lower_sec), b"OSM:FW_DENIED:security"),
        ]
        big_blob = fw.build_package(
            make_image(size=2 * 1024 * 1024 + 1024),
            version="0.2.1", build="big", board="es3c35p", seed=DEV_SEED,
            secure_version=SEC_VERSION)
        cases.append((big_blob, b"OSM:FW_DENIED:size"))
        bad_header = bytearray(make_package()[0])
        bad_header[0] ^= 0xFF
        cases.append((bytes(bad_header), b"OSM:FW_DENIED:format"))
        for blob, expected in cases:
            begin_update(ca, blob)
            resp = poll_until(ca, pending,
                              lambda d: d.startswith(b"OSM:FW_DENIED:"),
                              desc=f"denied {expected}")
            assert resp == expected, (resp, expected)
            assert o.find("update_card") is None

        # Unauthenticated host cannot start an update or trigger a prompt.
        blob, _, _ = make_package(version="0.2.1")
        bad = TcpClient(o.port, "Rogue")
        assert bad.connect(pair=False, timeout=5)
        begin_update(bad, blob)
        time.sleep(0.3)
        assert o.find("update_card") is None

        # Locked device is unreachable: locking drops the existing host
        # connection and closes the transport port, so no update request can
        # reach the firmware-update engine.
        assert "CMD:OK:lock" in o.cmd("CMD:LOCK")
        ls = o.cmd("CMD:LOCK_STATE")
        assert "locked=1" in " ".join(ls) and "transport=0" in " ".join(ls), ls
        assert o.ui_state()["screen"] == "LOCK"
        with pytest.raises(OSError):
            begin_update(ca, blob)
        locked_peer = TcpClient(o.port, "LockedUpdatePeer")
        assert not locked_peer.connect(pair=False, timeout=0.4)
    finally:
        cleanup(o, ca, work)
        if bad:
            bad.disconnect()


def test_fw_update_aborts_mid_transfer_on_low_battery(monkeypatch):
    work = tempfile.mkdtemp(prefix="osm_fw_batt_mid_")
    o = ca = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, image, _ = make_package(version="0.2.1", build="rel-midbatt",
                                      image=make_image(version="0.2.1",
                                                       size=12000))
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        info = parse_fw_ready(poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
            desc="FW_READY for mid-transfer battery test"))
        for i in range(3):
            ca.send_stream_frame(i * 1000, image[i * 1000:(i + 1) * 1000])
        acked = wait_for_stream_ack(ca, pending, 0, 3000)
        assert acked >= 3000
        assert os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        assert "CMD:OK:sim_battery:10" in o.cmd("CMD:SIM_BATTERY:10")
        time.sleep(2.1)
        for i in range(3):
            ca.send_stream_frame(3000 + i * 1000,
                                 image[3000 + i * 1000:3000 + (i + 1) * 1000])
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         timeout=6.0, desc="mid-transfer low-battery error")
        assert err == b"OSM:FW_ERROR:low_battery", err
        wait_text(o, "update_title", "Update Failed")
        assert "Battery too low" in (o.text("update_detail") or "")
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
    finally:
        cleanup(o, ca, work)


def test_fw_update_progress_uses_whole_kilobytes():
    work = tempfile.mkdtemp(prefix="osm_fw_kb_")
    o = ca = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, image, _ = make_package(version="0.2.1", build="rel-kb",
                                      image=make_image(version="0.2.1",
                                                       size=10000))
        start_update_prompt(ca, pending, blob)
        meta = o.text("update_meta") or ""
        assert "10 KB" in meta, meta
        o.tap_obj("update_install_btn")
        info = parse_fw_ready(poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
            desc="FW_READY for KB progress"))
        wait_text(o, "update_detail", "0 KB of 10 KB")
        for i in range(3):
            ca.send_stream_frame(i * 1000, image[i * 1000:(i + 1) * 1000])
        wait_text(o, "update_detail", "3 KB of 10 KB", timeout=3.0)
        assert "MB" not in (o.text("update_detail") or "")
        send_stream_data(ca, pending, image[3000:], start_offset=3000,
                         acked=0, max_frame=info["max_frame"],
                         window=info["window"])
        poll_until(ca, pending, lambda d: d.startswith(b"OSM:FW_INSTALLED:"),
                   desc="KB progress install")
    finally:
        cleanup(o, ca, work)


def test_fw_update_blocks_low_battery(monkeypatch):
    work = tempfile.mkdtemp(prefix="osm_fw_lowbatt_")
    o = ca = None
    pending = []
    try:
        monkeypatch.setenv("OSM_BATTERY_PERCENT", "10")
        o = start_ready("Alice", work_dir=work)
        assert o.text("status_battery") == "10%"
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, _, _ = make_package(version="0.2.1", build="rel-low")
        start_update_prompt(ca, pending, blob)
        assert o.find("update_card") is not None
        o.tap_obj("update_install_btn")
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         desc="low battery error")
        assert err == b"OSM:FW_ERROR:low_battery", err
        wait_text(o, "update_title", "Update Failed")
        assert "Battery too low" in (o.text("update_detail") or "")
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        o.tap_obj("update_close_btn")
        assert o.find("update_card") is None
    finally:
        cleanup(o, ca, work)


def test_fw_update_without_microsd(monkeypatch):
    work = tempfile.mkdtemp(prefix="osm_fw_nosd_")
    o = ca = None
    pending = []
    try:
        monkeypatch.setenv("OSM_SD_DISABLE", "1")
        o = start_ready("Alice", work_dir=work)
        assert "sd=0" in " ".join(o.cmd("CMD:LOCK_STATE"))
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, image, _ = make_package(version="0.2.1")
        start_update_prompt(ca, pending, blob)
        assert o.find("update_card") is not None
        o.tap_obj("update_install_btn")
        ready = poll_until(ca, pending,
                           lambda d: d.startswith(b"OSM:FW_READY:"),
                           desc="ready without microSD")
        info = parse_fw_ready(ready)
        send_stream_image(ca, pending, image, info["max_frame"], info["window"])
        installed = poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_INSTALLED:"),
            timeout=10.0, desc="installed without microSD")
        assert installed == b"OSM:FW_INSTALLED:0.2.1:testbuild"
        slot = os.path.join(work, "fw_slot_image.bin")
        assert os.path.isfile(slot) and open(slot, "rb").read() == image
    finally:
        cleanup(o, ca, work)


def test_fw_update_timeouts_and_disconnect(monkeypatch):
    # Prompt timeout uses the desktop test override.
    work = tempfile.mkdtemp(prefix="osm_fw_ptimeout_")
    o = ca = None
    pending = []
    try:
        monkeypatch.setenv("OSM_FW_PROMPT_TIMEOUT_MS", "300")
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, _, _ = make_package(version="0.2.1")
        start_update_prompt(ca, pending, blob)
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         timeout=3.0, desc="prompt timeout")
        assert err == b"OSM:FW_ERROR:timeout", err
        wait_text(o, "update_detail", "timed out")
        o.tap_obj("update_close_btn")
    finally:
        cleanup(o, ca, work)

    # Receive-inactivity timeout while receiving cleans up the staging file.
    work = tempfile.mkdtemp(prefix="osm_fw_rtimeout_")
    o = ca = None
    pending = []
    try:
        monkeypatch.delenv("OSM_FW_PROMPT_TIMEOUT_MS", raising=False)
        monkeypatch.setenv("OSM_FW_RECV_TIMEOUT_MS", "300")
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, image, _ = make_package(version="0.2.1")
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        poll_until(ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
                   desc="ready before timeout")
        ca.send_stream_frame(0, image[:1000])
        wait_for_stream_ack(ca, pending, 0, 1000)
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         timeout=3.0, desc="stream timeout")
        assert err == b"OSM:FW_ERROR:timeout", err
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        o.tap_obj("update_close_btn")
    finally:
        cleanup(o, ca, work)

    # Absolute transfer deadline rejects a host that trickles chunks forever.
    work = tempfile.mkdtemp(prefix="osm_fw_ttimeout_")
    o = ca = None
    pending = []
    try:
        monkeypatch.delenv("OSM_FW_RECV_TIMEOUT_MS", raising=False)
        monkeypatch.setenv("OSM_FW_TRANSFER_TIMEOUT_MS", "400")
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, image, _ = make_package(version="0.2.1")
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        poll_until(ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
                   desc="ready before transfer deadline")
        ca.send_stream_frame(0, image[:1000])
        wait_for_stream_ack(ca, pending, 0, 1000)
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         timeout=3.0, desc="absolute transfer timeout")
        assert err == b"OSM:FW_ERROR:timeout", err
        wait_text(o, "update_detail", "transfer limit")
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        o.tap_obj("update_close_btn")
    finally:
        cleanup(o, ca, work)
        monkeypatch.delenv("OSM_FW_TRANSFER_TIMEOUT_MS", raising=False)

    # Disconnect mid-transfer cancels and cleans up staging.
    work = tempfile.mkdtemp(prefix="osm_fw_drop_")
    o = ca = None
    pending = []
    try:
        monkeypatch.delenv("OSM_FW_RECV_TIMEOUT_MS", raising=False)
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, image, _ = make_package(version="0.2.1")
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        poll_until(ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
                   desc="ready before drop")
        ca.send_stream_frame(0, image[:1000])
        wait_for_stream_ack(ca, pending, 0, 1000)
        ca.disconnect()
        wait_text(o, "update_detail", "connection lost", timeout=4.0)
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        o.tap_obj("update_close_btn")
    finally:
        cleanup(o, ca, work)


def test_fw_update_duplicate_offset_and_mid_transfer_lock_abort():
    work = tempfile.mkdtemp(prefix="osm_fw_dup_")
    o = ca = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, image, _ = make_package(version="0.2.1", build="dup")
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        info = parse_fw_ready(poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
            desc="dup ready"))
        max_data = info["max_frame"] - 4
        ca.send_stream_frame(0, image[:max_data])
        wait_for_stream_ack(ca, pending, 0, max_data)
        # Re-sending an already accepted offset breaks strict ordering.
        ca.send_stream_frame(0, image[:max_data])
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         desc="duplicate offset rejected")
        assert err == b"OSM:FW_ERROR:bad_frame", err
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        o.tap_obj("update_close_btn")

        # Locking mid-transfer aborts with FW_ERROR:locked and cleans up.
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        info = parse_fw_ready(poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
            desc="lock ready"))
        ca.send_stream_frame(0, image[:1000])
        wait_for_stream_ack(ca, pending, 0, 1000)
        assert "CMD:OK:lock" in o.cmd("CMD:LOCK")
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         desc="lock mid-transfer error")
        assert err == b"OSM:FW_ERROR:locked", err
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        assert o.find("update_card") is None
    finally:
        cleanup(o, ca, work)

def test_fw_update_unpair_mid_transfer_still_notifies_and_cleans_up():
    work = tempfile.mkdtemp(prefix="osm_fw_unpair_")
    o = ca = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, image, _ = make_package(version="0.2.1", build="unpair")
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        poll_until(ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
                   desc="ready before unpair")
        ca.send_stream_frame(0, image[:1000])
        wait_for_stream_ack(ca, pending, 0, 1000)

        # Unpairing clears the app session while the TCP connection remains
        # open; the pending update must still restore link state and notify
        # the still-connected peer that the transfer failed.
        o.cmd(f"CMD:UNPAIR_HOST:{ca.host_id}")
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         timeout=4.0, desc="FW_ERROR after unpair")
        assert err == b"OSM:FW_ERROR:disconnected", err
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        # The aborted transfer must not leave a blocking error modal (which
        # also keeps the screen awake and makes pairing return busy).
        assert o.find("update_card") is None
        ca2 = TcpClient(o.port, "Replacement")
        try:
            assert ca2.connect(pair=True, timeout=5), ca2.last_error
        finally:
            ca2.disconnect()
    finally:
        cleanup(o, ca, work)


def test_fw_update_unpair_at_prompt_and_host_replacement_clear_ui():
    work = tempfile.mkdtemp(prefix="osm_fw_host_gone_")
    o = ca = ca2 = ca3 = None
    pending = []
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)
        blob, _, _ = make_package(version="0.2.1", build="gone")

        # Device-side unpair at the approval prompt sends the pending update
        # owner a terminal error and closes the prompt instead of leaving an
        # Update Failed result modal that blocks future pairing.
        start_update_prompt(ca, pending, blob)
        assert o.find("update_card") is not None
        o.cmd(f"CMD:UNPAIR_HOST:{ca.host_id}")
        err = poll_until(ca, pending,
                         lambda d: d.startswith(b"OSM:FW_ERROR:"),
                         timeout=4.0, desc="prompt unpair error")
        assert err == b"OSM:FW_ERROR:disconnected", err
        o.wait_for(lambda: o.find("update_card") is None,
                   desc="update prompt closed after unpair")
        ca2 = TcpClient(o.port, "AfterUnpair")
        assert ca2.connect(pair=True, timeout=5), ca2.last_error

        # A replacement connection authenticating as the same paired host
        # kicks the old session and must also cancel that host's update.
        start_update_prompt(ca2, pending, blob)
        assert o.find("update_card") is not None
        ca3 = TcpClient(o.port, "Laptop", host_id=ca2.host_id)
        ca3.token = ca2.token
        ca3.device_id = ca2.device_id
        assert ca3.connect(pair=True, timeout=5), ca3.last_error
        o.wait_for(lambda: o.find("update_card") is None,
                   desc="update prompt closed after host replacement")
        # The new session can immediately request and cancel a fresh update.
        update_b, _, _ = make_package(version="0.2.1", build="after-kick")
        start_update_prompt(ca3, pending, update_b)
        assert o.find("update_card") is not None
        ca3.send_message(CHAR_UUID_RX, b"OSM:FW_ABORT")
        denied = poll_until(ca3, pending,
                            lambda d: d == b"OSM:FW_DENIED:cancelled",
                            desc="fresh update cancel after kick")
        assert denied == b"OSM:FW_DENIED:cancelled", denied
        assert o.find("update_card") is None
    finally:
        for client in (ca, ca2, ca3):
            if client:
                try:
                    client.disconnect()
                except Exception:
                    pass
        cleanup(o, None, work)


def _start_failing_update(monkeypatch, env_name, env_value):
    work = tempfile.mkdtemp(prefix="osm_fw_fail_")
    monkeypatch.setenv(env_name, str(env_value))
    o = start_ready("Alice", work_dir=work)
    ca = TcpClient(o.port, "Laptop")
    assert ca.connect(pair=True, timeout=5)
    blob, image, _ = make_package(version="0.2.1", build="failtest")
    pending = []
    start_update_prompt(ca, pending, blob)
    return work, o, ca, pending, blob, image


def _expect_ota_failure(o, ca, pending, error_desc):
    err = poll_until(ca, pending,
                     lambda d: d.startswith(b"OSM:FW_ERROR:"),
                     timeout=6.0, desc=error_desc)
    assert err == b"OSM:FW_ERROR:ota_failed", err
    wait_text(o, "update_title", "Update Failed")
    return err


def test_fw_update_commit_failure_keeps_previous_slot(monkeypatch):
    work = tempfile.mkdtemp(prefix="osm_fw_commit_old_")
    o = ca = None
    pending = []
    try:
        slot = os.path.join(work, "fw_slot_image.bin")
        old_image = b"PREVIOUS-WORKING-OTA-SLOT"
        with open(slot, "wb") as f:
            f.write(old_image)
        monkeypatch.setenv("OSM_OTA_FAIL_COMMIT", "1")
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5)

        # A commit failure must leave the previous slot intact.
        blob, image, _ = make_package(version="0.2.2", build="failing")
        start_update_prompt(ca, pending, blob)
        o.tap_obj("update_install_btn")
        ready = poll_until(ca, pending,
                           lambda d: d.startswith(b"OSM:FW_READY:"),
                           desc="ready before commit failure")
        info = parse_fw_ready(ready)
        send_stream_image(ca, pending, image, info["max_frame"], info["window"])
        _expect_ota_failure(o, ca, pending, "commit failure")
        assert open(slot, "rb").read() == old_image
        assert not os.path.exists(slot + ".tmp")
        o.tap_obj("update_close_btn")
    finally:
        cleanup(o, ca, work)
        monkeypatch.delenv("OSM_OTA_FAIL_COMMIT", raising=False)


def test_fw_update_failure_injection_leaves_slot_untouched(monkeypatch):
    # Begin failure.
    work, o, ca, pending, blob, image = _start_failing_update(
        monkeypatch, "OSM_OTA_FAIL_BEGIN", "1")
    try:
        o.tap_obj("update_install_btn")
        _expect_ota_failure(o, ca, pending, "begin failure")
        wait_text(o, "update_detail", "prepare")
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        o.tap_obj("update_close_btn")
    finally:
        cleanup(o, ca, work)
        monkeypatch.delenv("OSM_OTA_FAIL_BEGIN", raising=False)

    # Write failure part-way through the second chunk.
    work, o, ca, pending, blob, image = _start_failing_update(
        monkeypatch, "OSM_OTA_FAIL_WRITE_AT", "3500")
    try:
        o.tap_obj("update_install_btn")
        poll_until(ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
                   desc="ready before write failure")
        for i in range(3):
            ca.send_stream_frame(i * 1000, image[i * 1000:(i + 1) * 1000])
        wait_for_stream_ack(ca, pending, 0, 3000)
        for off in range(3000, len(image), 1000):
            ca.send_stream_frame(off, image[off:off + 1000])
        _expect_ota_failure(o, ca, pending, "write failure")
        wait_text(o, "update_detail", "flash")
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        o.tap_obj("update_close_btn")
    finally:
        cleanup(o, ca, work)
        monkeypatch.delenv("OSM_OTA_FAIL_WRITE_AT", raising=False)

    # Finish/validation failure after all chunks.
    work, o, ca, pending, blob, image = _start_failing_update(
        monkeypatch, "OSM_OTA_FAIL_FINISH", "1")
    try:
        o.tap_obj("update_install_btn")
        ready = poll_until(ca, pending,
                           lambda d: d.startswith(b"OSM:FW_READY:"),
                           desc="ready before finish failure")
        info = parse_fw_ready(ready)
        send_stream_image(ca, pending, image, info["max_frame"], info["window"])
        _expect_ota_failure(o, ca, pending, "finish failure")
        wait_text(o, "update_detail", "validate")
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        o.tap_obj("update_close_btn")
    finally:
        cleanup(o, ca, work)
        monkeypatch.delenv("OSM_OTA_FAIL_FINISH", raising=False)

    # Commit failure after validation; old boot selection remains.
    work, o, ca, pending, blob, image = _start_failing_update(
        monkeypatch, "OSM_OTA_FAIL_COMMIT", "1")
    try:
        o.tap_obj("update_install_btn")
        ready = poll_until(ca, pending,
                           lambda d: d.startswith(b"OSM:FW_READY:"),
                           desc="ready before commit failure")
        info = parse_fw_ready(ready)
        send_stream_image(ca, pending, image, info["max_frame"], info["window"])
        _expect_ota_failure(o, ca, pending, "commit failure")
        wait_text(o, "update_detail", "select")
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))
        assert not os.path.exists(os.path.join(work, "fw_slot_image.bin.tmp"))
        o.tap_obj("update_close_btn")
    finally:
        cleanup(o, ca, work)
        monkeypatch.delenv("OSM_OTA_FAIL_COMMIT", raising=False)
