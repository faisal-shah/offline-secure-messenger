# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
#     "pynacl",
# ]
# ///
"""Deterministic fuzz/soak and security regression tests for OSM.

Covers:
- .osmfw header/parser fuzz and metadata validation (tools/osm_dev/fw_pack.py)
- Protocol / firmware-update malformed-input and random-header fuzz against the desktop simulator
- Reconnect + malformed-envelope soak loop with process health checks
- PIN lockout cooldown persistence and exponential delay across reboot

Environment:
  OSM_FUZZ_SEED   deterministic PRNG seed (default 0x0F0F)
  OSM_SOAK_ITERS  reconnect/fuzz soak iterations (default 20; scheduled CI 120)
"""
from __future__ import annotations

import base64
import os
import random
import re
import shutil
import socket
import struct
import sys
import tempfile
import time

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "tests"))
sys.path.insert(0, os.path.join(REPO, "tools"))

from osm_touch_helpers import (  # noqa: E402
    CHAR_UUID_RX, OsmProc, TcpClient, start_ready,
)
from fw_update_test import (  # noqa: E402
    parse_fw_ready, send_stream_image, wait_for_stream_ack,
)
import osm_dev.fw_pack as fw  # noqa: E402

DEV_SEED = fw._read_key_text(fw.DEV_KEY_FILE.read_text())
SEC_VERSION = fw._read_security_version()
FUZZ_SEED = int(os.environ.get("OSM_FUZZ_SEED", "0xf0f"), 0)
SOAK_ITERS = max(1, int(os.environ.get("OSM_SOAK_ITERS", "20")))


def make_image(version: str = "0.2.1", size: int = 4096) -> bytes:
    img = bytearray(size)
    img[0] = 0xE9
    struct.pack_into("<I", img, 32, 0xABCD5432)
    v = version.encode("ascii")
    img[48:48 + len(v)] = v
    p = b"osm_firmware"
    img[80:80 + len(p)] = p
    return bytes(img)


def make_package(*, version="0.2.1", build="fuzzbuild", board="es3c35p",
                 seed=DEV_SEED, secure_version=SEC_VERSION, image=None):
    if image is None:
        image = make_image(version=version)
    blob = fw.build_package(image, version=version, build=build, board=board,
                            seed=seed, secure_version=secure_version)
    return blob, image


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
                f"timeout waiting for {desc}; pending={[d[:100] for _, d in pending]}")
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


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


# ---------------------------------------------------------------------------
# Package parser / signing tool fuzz
# ---------------------------------------------------------------------------

def test_fw_package_parser_fuzz():
    blob, image = make_package()
    hdr = fw.verify_package(blob, fw.public_key_bytes(DEV_SEED))
    assert hdr["version"] == "0.2.1" and hdr["image_size"] == len(image)
    assert hdr["secure_version"] == SEC_VERSION

    def rejects(data):
        try:
            fw.verify_package(bytes(data), fw.public_key_bytes(DEV_SEED))
        except ValueError:
            return
        raise AssertionError("mutated package unexpectedly verified")

    # Header field, magic, flags, reserved, truncation and signature checks.
    def mutated(offset, value=0x5A):
        b = bytearray(blob)
        b[offset] = value
        return b

    for off in (0, 4, 8, 0x14, 0xB8, 0xC0, 0x100, len(blob) - 1):
        rejects(mutated(off))
    rejects(blob[:-1])
    rejects(blob + b"\x00")
    rejects(b"")
    rejects(blob[:255])
    rejects(blob[:256])

    # Metadata fields must be non-empty printable ASCII with NUL padding.
    bad_board = bytearray(blob)
    bad_board[0x18:0x38] = b"\x00" * 32
    rejects(bad_board)
    bad_pad = bytearray(blob)
    bad_pad[0x38 + 31] = 0x41  # un-terminated version field
    rejects(bad_pad)
    bad_ascii = bytearray(blob)
    bad_ascii[0x58] = 0x01
    rejects(bad_ascii)
    rejects(blob[:0x78] + b"\x00" * 64 + blob[0xB8:])

    # Package image size / flags / header version mutants.
    for off, val in ((12, 0), (12, 0xFFFFFFFF), (16, 0), (20, 1), (8, 2)):
        b = bytearray(blob)
        struct.pack_into("<I", b, off, val)
        rejects(b)

    # Signing/unpacking parameter validation.
    with pytest.raises(ValueError):
        fw.build_package(b"", version="0.2.1", build="x", board="es3c35p",
                         seed=DEV_SEED, secure_version=SEC_VERSION)
    for kwargs in (
        {"version": ""}, {"version": "x" * 32}, {"version": "caf\u00e9"},
        {"build": ""}, {"board": ""}, {"board": "bad\x1fboard"},
        {"secure_version": -1},
    ):
        args = {"version": "0.2.1", "build": "b", "board": "es3c35p",
                "seed": DEV_SEED, "secure_version": SEC_VERSION}
        args.update(kwargs)
        with pytest.raises(ValueError):
            fw.build_package(image, **args)
    with pytest.raises(ValueError):
        fw.verify_package(blob, b"short")

    # Deterministic mutation fuzz: never crash with anything but ValueError.
    rng = random.Random(FUZZ_SEED)
    for i in range(300):
        if i % 3 == 0:
            raw = bytearray(rng.getrandbits(8) for _ in range(rng.randrange(0, 600)))
            if i % 2 == 0:
                raw[:8] = fw.MAGIC
        elif i % 3 == 1:
            raw = bytearray(blob)
            for _ in range(rng.randrange(1, 5)):
                pos = rng.randrange(len(raw))
                raw[pos] ^= rng.randrange(1, 256)
        else:
            raw = bytearray(blob[:rng.randrange(0, len(blob) + 1)])
        try:
            parsed = fw.parse_header(bytes(raw))
        except ValueError:
            continue
        assert parsed["header_version"] == 1 and parsed["flags"] == 0
        assert 0 < parsed["image_size"] <= len(raw) - fw.HEADER_SIZE
        try:
            fw.verify_package(bytes(raw), fw.public_key_bytes(DEV_SEED))
        except ValueError:
            pass
        else:
            assert raw == bytearray(blob), "unmutated valid package expected"


# ---------------------------------------------------------------------------
# Device firmware-update protocol fuzz
# ---------------------------------------------------------------------------

def test_device_firmware_protocol_fuzz():
    work = tempfile.mkdtemp(prefix="osm_fw_fuzz_")
    o = ca = ca2 = None
    pending: list = []
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "Fuzzer")
        assert ca.connect(pair=True, timeout=5)
        blob, image = make_package()
        header = blob[:fw.HEADER_SIZE]

        # Malformed and mutated begin headers are denied without a prompt.
        variants = [
            b"",
            b"!!!!",
            b64(b"\x00" * 8),
            b64(header[:-1]),
            b64(header + b"\x00"),
            b64(b"\x00" * 256),
        ]
        base = bytearray(header)
        for off, val in ((0, 0xFF), (8, 2), (12, 0), (12, 0x7FFFFFFF),
                         (16, 0), (20, 1), (184, 1)):
            b = bytearray(base)
            if off in (8, 12, 16, 20):
                struct.pack_into("<I", b, off, val)
            else:
                b[off] = val
            variants.append(b64(bytes(b)))
        for field_off in (24, 56, 88):
            b = bytearray(base)
            b[field_off:field_off + 32] = b"\x00" * 32
            variants.append(b64(bytes(b)))
            b = bytearray(base)
            b[field_off] = 0x01
            variants.append(b64(bytes(b)))
        other = fw.build_package(image, version="0.2.1", build="x",
                                 board="otherboard", seed=DEV_SEED,
                                 secure_version=SEC_VERSION)
        variants.append(b64(other[:fw.HEADER_SIZE]))
        # Header secure_version offset is 16 (magic 8 + version 4 + size 4);
        # the device rejects a lower security version before signature checks.
        low = bytearray(fw.build_package(
            image, version="0.2.1", build="x", board="es3c35p",
            seed=DEV_SEED, secure_version=SEC_VERSION))
        struct.pack_into("<I", low, 16, 0)
        variants.append(b64(bytes(low[:fw.HEADER_SIZE])))

        for i, header_b64 in enumerate(variants):
            if isinstance(header_b64, bytes):
                payload = header_b64
            else:
                payload = header_b64.encode()
            ca.send_message(CHAR_UUID_RX, b"OSM:FW_BEGIN:" + payload)
            resp = poll_until(ca, pending,
                              lambda d: d.startswith(b"OSM:FW_DENIED:"),
                              desc=f"denied variant {i}")
            assert resp.startswith(b"OSM:FW_DENIED:"), (i, resp)
            assert o.find("update_card") is None, f"prompt shown for variant {i}"

        # Random header fuzz: mutated 256-byte headers must either be denied
        # before any prompt or (when only signed later) show a cancelable
        # prompt; they must never crash, persist a slot or bypass validation.
        rng_hdr = random.Random(FUZZ_SEED ^ 0x484452)
        for i in range(60):
            raw = bytearray(header)
            for _ in range(rng_hdr.randrange(1, 5)):
                pos = rng_hdr.randrange(len(raw))
                raw[pos] ^= rng_hdr.randrange(1, 256)
            ca.send_message(CHAR_UUID_RX, b"OSM:FW_BEGIN:" +
                            base64.urlsafe_b64encode(bytes(raw)).rstrip(b"="))
            resp = poll_until(
                ca, pending,
                lambda d: d.startswith((b"OSM:FW_DENIED:", b"OSM:FW_STATUS:prompt")),
                desc=f"random header {i}")
            if resp == b"OSM:FW_STATUS:prompt":
                assert o.find("update_card") is not None
                o.tap_obj("update_cancel_btn")
                cancelled = poll_until(
                    ca, pending, lambda d: d == b"OSM:FW_DENIED:user",
                    desc=f"cancel random prompt {i}")
                assert cancelled == b"OSM:FW_DENIED:user"
            else:
                assert resp.startswith(b"OSM:FW_DENIED:"), (i, resp)
            assert o.find("update_card") is None, f"prompt left open {i}"
            assert not os.path.exists(os.path.join(work, "fw_slot_image.bin"))

        # Binary stream frames while idle get not_receiving, not a crash.
        for frame in (struct.pack("<I", 0) + b"AAAA",
                      struct.pack("<I", 1234) + b"BBBBBB"):
            ca.send_stream(frame)
            resp = poll_until(ca, pending,
                              lambda d: d.startswith(b"OSM:FW_ERROR:"),
                              desc=f"idle stream frame {frame[:8]!r}")
            assert resp == b"OSM:FW_ERROR:not_receiving", resp
        # A malformed stream frame from an unauthenticated client is ignored.
        rogue = TcpClient(o.port, "RogueStream")
        assert rogue.connect(pair=False, timeout=5)
        rogue.send_stream(struct.pack("<I", 0) + b"AAAA")
        assert rogue.poll(0.2) == []
        rogue.disconnect()

        # Pair a second host before the update so we can verify it cannot
        # interfere with an in-progress prompt.
        ca2 = TcpClient(o.port, "Other")
        assert ca2.connect(pair=True, timeout=5)

        # Valid prompt; chunks from an authenticated second host and malformed
        # chunks before approval are rejected without dismissing the prompt.
        ca.send_message(CHAR_UUID_RX, b"OSM:FW_BEGIN:" +
                        fw.header_b64url(blob).encode())
        assert poll_until(ca, pending,
                          lambda d: d == b"OSM:FW_STATUS:prompt",
                          desc="valid prompt") == b"OSM:FW_STATUS:prompt"
        assert o.find("update_card") is not None
        ca.send_stream_frame(0, b"AAAA")
        assert poll_until(ca, pending,
                          lambda d: d == b"OSM:FW_ERROR:not_receiving",
                          desc="pre-approval frame") == b"OSM:FW_ERROR:not_receiving"
        # The same host retrying sees busy; a different paired host is
        # ignored and cannot hijack or cancel the pending prompt.
        ca.send_message(CHAR_UUID_RX, b"OSM:FW_BEGIN:" +
                        fw.header_b64url(blob).encode())
        assert poll_until(ca, pending,
                          lambda d: d.startswith(b"OSM:FW_DENIED:"),
                          timeout=3.0, desc="busy denial") == b"OSM:FW_DENIED:busy"
        ca2.send_message(CHAR_UUID_RX, b"OSM:FW_BEGIN:" +
                         fw.header_b64url(blob).encode())
        ca2.send_stream_frame(0, b"AAAA")
        ca2.send_message(CHAR_UUID_RX, b"OSM:FW_ABORT")
        assert ca2.poll(0.3) == []
        assert o.find("update_card") is not None
        # The prompt owner can still cancel; cleanup removes staging file.
        ca.send_message(CHAR_UUID_RX, b"OSM:FW_ABORT")
        assert poll_until(ca, pending,
                          lambda d: d == b"OSM:FW_DENIED:cancelled",
                          desc="prompt cancel") == b"OSM:FW_DENIED:cancelled"
        assert o.find("update_card") is None

        # Malformed binary stream frames during an approved transfer each
        # fail closed and clean up; then a valid transfer still succeeds.
        rng_frames = random.Random(FUZZ_SEED ^ 0x4652)
        malformed_frames = [
            struct.pack("<I", 0),                       # no image bytes
            struct.pack("<I", 5) + b"AAAA",             # wrong offset
            struct.pack("<I", 0xFFFFFFFF) + b"AAAA",    # out of range
            struct.pack("<I", 0) + b"A" * 1021,         # > max_frame
        ]
        for _ in range(6):
            dlen = rng_frames.randrange(0, 16)
            off = rng_frames.choice((0, 1, 7, 0xFFFFFFFF))
            malformed_frames.append(struct.pack("<I", off) +
                                    os.urandom(dlen))
        malformed_frames = [
            f for f in malformed_frames
            if len(f) <= 4 or
            (struct.unpack_from("<I", f, 0)[0] != 0) or
            len(f) - 4 > 1020
        ]
        for idx, frame in enumerate(malformed_frames):
            ca.send_message(CHAR_UUID_RX, b"OSM:FW_BEGIN:" +
                            fw.header_b64url(blob).encode())
            poll_until(ca, pending, lambda d: d == b"OSM:FW_STATUS:prompt",
                       desc=f"prompt {idx}")
            o.tap_obj("update_install_btn")
            poll_until(ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
                       desc=f"ready {idx}")
            try:
                ca.send_stream(frame)
            except OSError:
                pass
            err = poll_until(ca, pending,
                             lambda d: d.startswith(b"OSM:FW_ERROR:"),
                             desc=f"bad frame {idx} {frame[:12]!r}")
            assert err == b"OSM:FW_ERROR:bad_frame", err
            wait_text(o, "update_title", "Update Failed")
            o.tap_obj("update_close_btn")
            assert o.find("update_card") is None

        # Unknown FW commands return a deterministic error while idle.
        rng = random.Random(FUZZ_SEED ^ 0x5151)
        for i in range(25):
            raw = "".join(rng.choice("ABCxyz012:_-!?") for _ in range(rng.randrange(0, 40)))
            payload = f"OSM:FW_{raw}".encode()
            ca.send_message(CHAR_UUID_RX, payload)
            resp = poll_until(ca, pending,
                              lambda d: d.startswith((b"OSM:FW_ERROR:", b"OSM:FW_DENIED:")),
                              desc=f"unknown fw {i}")
            assert resp.startswith(b"OSM:FW_ERROR:unknown") or \
                resp.startswith(b"OSM:FW_ERROR:not_receiving"), (payload, resp)

        # Valid update still works after all malformed traffic.
        ca.send_message(CHAR_UUID_RX, b"OSM:FW_BEGIN:" +
                        fw.header_b64url(blob).encode())
        poll_until(ca, pending, lambda d: d == b"OSM:FW_STATUS:prompt",
                   desc="recovery prompt")
        o.tap_obj("update_install_btn")
        ready = poll_until(ca, pending, lambda d: d.startswith(b"OSM:FW_READY:"),
                           desc="recovery ready")
        info = parse_fw_ready(ready)
        send_stream_image(ca, pending, image, info["max_frame"], info["window"])
        installed = poll_until(
            ca, pending, lambda d: d.startswith(b"OSM:FW_INSTALLED:"),
            timeout=10.0, desc="recovery installed")
        assert installed == b"OSM:FW_INSTALLED:0.2.1:fuzzbuild"
        slot = os.path.join(work, "fw_slot_image.bin")
        assert os.path.isfile(slot) and open(slot, "rb").read() == image
    finally:
        if ca:
            ca.disconnect()
        if ca2:
            ca2.disconnect()
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Protocol / transport fuzz + reconnect soak
# ---------------------------------------------------------------------------

def send_raw_partial(port: int, payload: bytes):
    s = socket.socket()
    try:
        s.settimeout(1.0)
        s.connect(("127.0.0.1", port))
        s.sendall(payload)
    except OSError:
        pass
    finally:
        s.close()


def test_protocol_envelope_fuzz_and_reconnect_soak(monkeypatch):
    work = tempfile.mkdtemp(prefix="osm_soak_")
    o = ca = None
    rng = random.Random(FUZZ_SEED ^ 0xA5A5)
    try:
        o = start_ready("Alice", work_dir=work)
        ca = TcpClient(o.port, "SoakHost")
        assert ca.connect(pair=True, timeout=5)
        assert ca.token
        pending: list = []

        # Raw TCP fragmentation / partial-frame fuzzing on throwaway sockets.
        for i in range(12):
            kind = i % 4
            if kind == 0:
                raw = os.urandom(rng.randrange(1, 64))
            elif kind == 1:
                raw = struct.pack("!IH", rng.randrange(1, 1000), 0xFE03)[:5]
            elif kind == 2:
                body = os.urandom(rng.randrange(1, 32))
                frame = struct.pack("<BH", 1, 0) + struct.pack("<H", 100) + body
                raw = struct.pack("!IH", len(frame), 0xFE03) + frame
            else:
                raw = struct.pack("!IH", 0, 0xFE03)
            send_raw_partial(o.port, raw)

        # Malformed envelopes and arbitrary bytes over the real fragmented
        # protocol: device must stay responsive and recover on reconnect.
        malformed_text = [
            "OSM:", "OSM:UNKNOWN", "OSM:DIAG_REQ:extra",
            "OSM:TIME:", "OSM:TIME:abc:0", "OSM:TIME:1966632000",
            "OSM:TIME:99999999999999999999:99999",
            "OSM:MSG:", "OSM:MSG:!!!!", "OSM:KEY:", "OSM:KEY:AAAA",
            "OSM:DEV_NAME:", "OSM:DEV_NAME:!!!!", "OSM:PAIR", "OSM:PAIR:::::",
            "OSM:HELLO", "OSM:HELLO:::bad", "OSM:UNPAIR::",
            "OSM:FW_BEGIN:", "OSM:FW_ABORT:extra",
            ":" * 64, "OSM:MSG:" + "A" * 3900,
            "OSM:TIME:" + "9" * 3900,
        ]
        for i in range(SOAK_ITERS):
            if i % 5 == 0:
                ca.send_message(CHAR_UUID_RX, os.urandom(rng.randrange(1, 120)))
            if i % 3 == 0:
                ca.send_message(CHAR_UUID_RX, rng.choice(malformed_text).encode())
                ca.send_message(CHAR_UUID_RX,
                                ("OSM:MSG:" + "".join(
                                    rng.choice("abcXYZ019+/=")
                                    for _ in range(rng.randrange(0, 240)))).encode())
            elif i % 3 == 1:
                # Malformed TIME must not move the clock to an absurd epoch;
                # drain any responses to keep the queue bounded.
                ca.send_message(CHAR_UUID_RX, b"OSM:TIME:1966632000:0")
                ca.poll(0.02)
            else:
                ca.send_message(CHAR_UUID_RX, f"OSM:UNKNOWN_{i}".encode())
                ca.poll(0.02)

        # The device must still answer DIAG/STATE and a fresh TCP connection.
        assert o.diag()["locked"] == 0
        assert o.state()["screen"] != "CRASH"
        old_host_id = ca.host_id
        old_token = ca.token
        ca.disconnect()
        ca = TcpClient(o.port, "SoakHost", host_id=old_host_id)
        ca.token = old_token
        # Reconnect via HELLO using the persisted token from the original client.
        assert ca.connect(pair=True, timeout=5)

        # Final soak health: process alive, no panic reset, fresh HELLO works.
        for i in range(5):
            ca.send_message(CHAR_UUID_RX, b"OSM:TIME:1966632%03d:0" % i)
            ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
            batch = ca.poll_until(
                lambda ms: any(d.startswith(b"OSM:DIAG:") for _, d in ms),
                timeout=3.0)
            assert any(d.startswith(b"OSM:DIAG:") for _, d in batch), batch
        diag = o.diag()
        assert "Panic" not in diag["reset"] and "WDT" not in diag["reset"], diag
        assert o.p.poll() is None
    finally:
        if ca:
            ca.disconnect()
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# TOTP URI parser and command fuzz
# ---------------------------------------------------------------------------

def test_totp_uri_parser_fuzz():
    work = tempfile.mkdtemp(prefix="osm_totp_fuzz_")
    o = None
    rng = random.Random(FUZZ_SEED ^ 0x544f5450)
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        alphabet = ("otpauth://totp/abcdefghijklmnopqrstuvwxyz"
                    "0123456789%:?&=/+#.-_ ~!|\x00\xff")
        for i in range(80):
            if i % 2 == 0:
                uri = "otpauth://totp/" + "".join(
                    rng.choice(alphabet) for _ in range(rng.randrange(0, 120)))
            else:
                uri = ("otpauth://totp/alice?secret=" +
                       "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567="
                                          "0189!?- ")
                               for _ in range(rng.randrange(0, 60))) +
                       rng.choice(("", "&issuer=Acme", "&digits=9",
                                   "&period=0", "&algorithm=MD5",
                                   "&foo=bar")))
            line = o.cmd("CMD:TOTP_URI_PARSE:" + uri)[0]
            assert line.startswith(("CMD:OK:totp_uri:", "CMD:ERR:totp_uri:")), \
                (uri, line)
        assert o.p.poll() is None
        assert o.state()["screen"] != "CRASH"
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Security regression: lock cooldown persists across reboot
# ---------------------------------------------------------------------------

def test_lock_cooldown_persists_and_blocks_reboot_unlock(monkeypatch):
    work = tempfile.mkdtemp(prefix="osm_lock_boot_")
    o = o2 = None
    try:
        o = start_ready("Alice", work_dir=work)
        assert "CMD:OK:lock" in o.cmd("CMD:LOCK")
        for _ in range(5):
            assert "CMD:ERR:wrong_pin" in o.cmd("CMD:UNLOCK:000000")
        lines = o.cmd("CMD:LOCK_STATE")
        line = next(l for l in lines if l.startswith("CMD:LOCK_STATE:"))
        assert "failed=5" in line
        assert "locked=1" in line
        m = re.search(r"cooldown=(\d+)", line)
        assert m and int(m.group(1)) > 0, line
        o.stop()
        o = None

        monkeypatch.setenv("OSM_AUTO_UNLOCK_PIN", "")
        o2 = OsmProc(name="Alice", work_dir=work, clean=False)
        o2.start()
        assert o2.ui_state()["screen"] == "LOCK"
        lines = o2.cmd("CMD:LOCK_STATE")
        line = next(l for l in lines if l.startswith("CMD:LOCK_STATE:"))
        assert "locked=1" in line and "failed=5" in line, line
        m = re.search(r"cooldown=(\d+)", line)
        assert m and 20 <= int(m.group(1)) <= 30, line
        # Correct PIN is rejected while the persisted cooldown is active.
        resp = o2.cmd("CMD:UNLOCK:123456")
        assert any(l.startswith("CMD:ERR:cooldown:") for l in resp), resp
        assert o2.ui_state()["screen"] == "LOCK"
    finally:
        if o:
            o.cleanup()
        if o2:
            o2.cleanup()
        shutil.rmtree(work, ignore_errors=True)
