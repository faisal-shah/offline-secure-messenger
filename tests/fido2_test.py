# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "cryptography",
#     "pillow",
#     "pytest",
# ]
# ///
"""FIDO2/U2F security-key prototype tests for the OSM simulator.

Covers CTAPHID framing, BLE FIDO framing, CTAP2 CBOR commands (GetInfo,
MakeCredential, GetAssertion, GetNextAssertion, Reset), ES256 crypto vectors
and signature verification with the `cryptography` package, vault-tier
credential storage/counters/fail-closed behavior, U2F CTAP1 APDUs and the
on-device user-presence prompt through the touch UI.
"""

from __future__ import annotations

import base64
import hashlib
import os
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from fido2_helpers import (  # noqa: E402
    PinProtocolV1, PinProtocolV2, assert_canonical_cbor, ble_fragments,
    cbor_decode, cbor_encode, decode_ble_messages, decode_hid_messages,
    hid_packets, pad_pin, pin_hash,
)

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BINARY = os.path.abspath(
    os.environ.get("OSM_SIM_BINARY")
    or os.path.join(REPO_ROOT, "osm", "build", "secure_communicator")
)

# ---- simulator process + stdin command driver ----

def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class FidoSim:
    def __init__(self, work_dir: str | None = None, env_extra: dict | None = None,
                 auto_unlock: str | None = "123456"):
        self.work_dir = work_dir or tempfile.mkdtemp(prefix="osm_fido_")
        self._owns_dir = work_dir is None
        self.port = free_port()
        env = os.environ.copy()
        env.update({
            "SDL_VIDEODRIVER": "dummy",
            "LD_LIBRARY_PATH": os.environ.get("LD_LIBRARY_PATH", "") + ":" +
                os.path.expanduser("~/opt/sdl2/lib"),
            "OSM_AUTO_PAIR": "1",
            "OSM_SD_DISABLE": "1",
        })
        if auto_unlock:
            env["OSM_AUTO_UNLOCK_PIN"] = auto_unlock
        else:
            env.pop("OSM_AUTO_UNLOCK_PIN", None)
        if env_extra:
            env.update(env_extra)
        fresh = not os.path.exists(os.path.join(self.work_dir, "osm_data.img"))
        self.proc = subprocess.Popen(
            [BINARY, "--port", str(self.port)],
            cwd=self.work_dir, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.buf = b""
        if fresh and auto_unlock:
            # Protocol tests use an unlocked vault without walking the Setup
            # wizard; create the identity so restarts load a normal vault.
            try:
                self.command("CMD:KEYGEN", ("CMD:OK:keygen", "CMD:ERR:"),
                             timeout=5.0)
            except Exception:
                pass

    def _split_buffered(self):
        lines = []
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            lines.append(line.decode(errors="replace").rstrip("\r"))
        return lines

    def command(self, text: str, stop_prefixes: tuple[str, ...],
                timeout: float = 3.0):
        assert self.proc.poll() is None, (
            f"simulator exited: {self.proc.stderr.read().decode(errors='replace')}"
        )
        self.proc.stdin.write((text + "\n").encode())
        self.proc.stdin.flush()
        lines = []
        fd = self.proc.stdout.fileno()
        deadline = time.time() + timeout
        while time.time() < deadline:
            for line in self._split_buffered():
                lines.append(line)
                if any(line.startswith(p) for p in stop_prefixes):
                    return lines
            r, _, _ = select.select([fd], [], [], 0.02)
            if r:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                self.buf += chunk
            if self.proc.poll() is not None:
                break
        raise TimeoutError((text, lines, timeout))

    def state(self):
        lines = self.command("CMD:FIDO_STATE", ("CMD:FIDO_STATE:",))
        out = {}
        for line in lines:
            if line.startswith("CMD:FIDO_STATE:"):
                for kv in line.split(":", 2)[2].split(","):
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        out[k] = int(v)
        return out

    def creds(self):
        lines = self.command("CMD:FIDO_CREDS", ("CMD:FIDO_CREDS:END",))
        creds = []
        for line in lines:
            if line.startswith("CMD:FIDO_CRED:"):
                p = line[len("CMD:FIDO_CRED:"):].split(":")
                creds.append({
                    "index": int(p[0]),
                    "resident": int(p[1]),
                    "sign_count": int(p[2]),
                    "rp_id": base64.urlsafe_b64decode(
                        p[3] + "=" * (-len(p[3]) % 4)).decode()
                        if p[3] != "~" else "",
                    "user_name": base64.urlsafe_b64decode(
                        p[4] + "=" * (-len(p[4]) % 4)).decode()
                        if p[4] != "~" else "",
                    "cred_id": bytes.fromhex(p[5]),
                    "pubkey": bytes.fromhex(p[6]),
                    "user_id": b"" if p[7] == "-" else bytes.fromhex(p[7]),
                    "rp_name": base64.urlsafe_b64decode(
                        p[8] + "=" * (-len(p[8]) % 4)).decode()
                        if len(p) > 8 and p[8] != "~" else "",
                    "user_display": base64.urlsafe_b64decode(
                        p[9] + "=" * (-len(p[9]) % 4)).decode()
                        if len(p) > 9 and p[9] != "~" else "",
                })
        return creds

    def close(self, cleanup: bool | None = None):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                stream.close()
            except Exception:
                pass
        if cleanup is None:
            cleanup = self._owns_dir
        if cleanup:
            shutil.rmtree(self.work_dir, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# ---- CTAPHID host adapter ----

def extract_prefixed(lines, prefix: str):
    return [bytes.fromhex(line[len(prefix):]) for line in lines
            if line.startswith(prefix)]


class HidHost:
    def __init__(self, sim: FidoSim):
        self.sim = sim
        self.cid = None
        self.inbox: list[tuple[int, int, bytes]] = []
        nonce = bytes(range(8))
        self._send_packets(hid_packets(0xFFFFFFFF, 0x86, nonce))
        msg = self.wait(lambda m: m[1] == 0x86, cid=None)
        assert msg[2][:8] == nonce and len(msg[2]) == 17
        self.cid = struct.unpack(">I", msg[2][8:12])[0]
        assert msg[2][12] == 2 and (msg[2][16] & 0x04), msg[2].hex()
        assert msg[0] == 0xFFFFFFFF

    def _ingest_lines(self, lines):
        reports = extract_prefixed(lines, "CMD:FIDO_HID_OUT:")
        for msg in decode_hid_messages(reports):
            self.inbox.append(msg)

    def _send_packets(self, pkts):
        for pkt in pkts:
            lines = self.sim.command(
                "CMD:FIDO_HID:" + pkt.hex(),
                ("CMD:OK:fido_hid", "CMD:ERR:"))
            assert not any(l.startswith("CMD:ERR:") for l in lines), lines
            self._ingest_lines(lines)

    def send(self, cmd: int, data: bytes = b"", cid: int | None = None):
        self._send_packets(hid_packets(self.cid if cid is None else cid,
                                       cmd, data))

    def inject_init_packet(self, cid: int, cmd: int, data: bytes = b"",
                           length: int | None = None):
        pkt = bytearray(64)
        struct.pack_into(">IBH", pkt, 0, cid, cmd,
                         len(data) if length is None else length)
        pkt[7:7 + min(57, len(data))] = data[:57]
        lines = self.sim.command("CMD:FIDO_HID:" + bytes(pkt).hex(),
                                 ("CMD:OK:fido_hid", "CMD:ERR:"))
        self._ingest_lines(lines)

    def send_raw_report(self, report: bytes):
        assert len(report) == 64
        lines = self.sim.command("CMD:FIDO_HID:" + report.hex(),
                                 ("CMD:OK:fido_hid", "CMD:ERR:"))
        self._ingest_lines(lines)
        return lines

    def inject_cancel(self, cid: int | None = None):
        c = self.cid if cid is None else cid
        self.inject_init_packet(c, 0x91)

    def poll(self):
        lines = self.sim.command("CMD:FIDO_STATE", ("CMD:FIDO_STATE:",))
        self._ingest_lines(lines)

    def take(self, predicate):
        for i, m in enumerate(self.inbox):
            if predicate(m):
                return self.inbox.pop(i)
        return None

    def wait(self, predicate, timeout: float = 3.0, cid="self"):
        deadline = time.time() + timeout
        want_cid = self.cid if cid == "self" else cid
        while time.time() < deadline:
            msg = self.take(lambda m: (want_cid is None or m[0] == want_cid)
                            and predicate(m))
            if msg is not None:
                return msg
            self.poll()
            time.sleep(0.01)
        raise AssertionError(f"timeout waiting for CTAPHID message; inbox={self.inbox}")

    def wait_error(self, timeout: float = 2.0):
        msg = self.wait(lambda m: m[1] == 0xBF, timeout=timeout, cid=None)
        return msg[2][0]


def ctap2_call(host: HidHost, sim: FidoSim, cmd: int, payload: bytes = b"",
               action: str | None = None, timeout: float = 4.0):
    host.send(0x90, bytes([cmd]) + payload)
    msg = host.take(lambda m: m[0] == host.cid and m[1] in (0x90, 0xBF))
    if msg is None and action in ("approve", "deny"):
        lines = sim.command(f"CMD:FIDO_UP:{action}",
                            (f"CMD:OK:fido_up:{action}", "CMD:ERR:no_fido_prompt"))
        host._ingest_lines(lines)
    elif msg is None and action == "cancel":
        host.inject_cancel()
    msg = msg or host.wait(lambda m: m[0] == host.cid and m[1] in (0x90, 0xBF),
                           timeout=timeout)
    assert msg[1] == 0x90, f"CTAPHID error {msg[2].hex()}"
    data = msg[2]
    status = data[0]
    body = data[1:]
    val = cbor_decode(body) if body else None
    return status, val, body


def u2f_call(host: HidHost, sim: FidoSim, apdu: bytes,
             action: str | None = None, timeout: float = 4.0):
    host.send(0x83, apdu)
    msg = host.take(lambda m: m[0] == host.cid and m[1] in (0x83, 0xBF))
    if msg is None and action in ("approve", "deny"):
        lines = sim.command(f"CMD:FIDO_UP:{action}",
                            (f"CMD:OK:fido_up:{action}", "CMD:ERR:no_fido_prompt"))
        host._ingest_lines(lines)
    msg = msg or host.wait(lambda m: m[0] == host.cid and m[1] in (0x83, 0xBF),
                           timeout=timeout)
    assert msg[1] == 0x83, f"CTAPHID error {msg[2].hex()}"
    data = msg[2]
    sw = struct.unpack(">H", data[-2:])[0]
    return sw, data[:-2]


# ---- BLE FIDO framing host adapter ----

class BleHost:
    def __init__(self, sim: FidoSim):
        self.sim = sim
        self.inbox: list[tuple[int, bytes]] = []

    def _ingest(self, lines):
        frags = extract_prefixed(lines, "CMD:FIDO_BLE_OUT:")
        self.inbox.extend(decode_ble_messages(frags))

    def send(self, cmd: int, data: bytes = b""):
        for frame in ble_fragments(cmd, data):
            lines = self.sim.command(
                "CMD:FIDO_BLE:" + frame.hex(),
                ("CMD:OK:fido_ble", "CMD:ERR:"))
            assert not any(l.startswith("CMD:ERR:") for l in lines), lines
            self._ingest(lines)

    def send_raw(self, frame: bytes):
        lines = self.sim.command("CMD:FIDO_BLE:" + frame.hex(),
                                 ("CMD:OK:fido_ble", "CMD:ERR:"))
        self._ingest(lines)
        return lines

    def poll(self):
        lines = self.sim.command("CMD:FIDO_STATE", ("CMD:FIDO_STATE:",))
        self._ingest(lines)

    def take(self, predicate):
        for i, m in enumerate(self.inbox):
            if predicate(m):
                return self.inbox.pop(i)
        return None

    def wait(self, predicate, timeout: float = 3.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = self.take(predicate)
            if msg is not None:
                return msg
            self.poll()
            time.sleep(0.01)
        raise AssertionError(f"timeout waiting for BLE FIDO message; inbox={self.inbox}")


# ---- crypto / protocol helpers ----

def make_credential_req(rp_id="example.com", user_id=b"user1",
                        user_name="alice", display_name="Alice",
                        rk=True, exclude=None, alg=-7, options=None,
                        pin_uv_param=None, pin_uv_protocol=None,
                        client_data_hash=None, rp_name=None):
    opts = {"rk": rk}
    if options:
        opts.update(options)
    req = {
        1: client_data_hash if client_data_hash is not None
        else bytes(range(32)),
        2: {"id": rp_id, "name": rp_name if rp_name is not None else rp_id},
        3: {"id": user_id, "name": user_name,
            "displayName": display_name},
        4: [{"type": "public-key", "alg": alg}],
    }
    if exclude is not None:
        req[5] = exclude
    if options is not None and rk != options.get("rk", rk):
        pass
    req[7] = opts
    if pin_uv_param is not None:
        req[8] = pin_uv_param
        req[9] = pin_uv_protocol
    return cbor_encode(req)


def get_assertion_req(rp_id="example.com", allow=None, up=True,
                      extra_options=None, pin_uv_param=None,
                      pin_uv_protocol=None, client_data_hash=None):
    opts = {"up": up}
    if extra_options:
        opts.update(extra_options)
    req = {
        1: rp_id,
        2: client_data_hash if client_data_hash is not None
        else bytes(range(32)),
        5: opts,
    }
    if allow is not None:
        req[3] = allow
    if pin_uv_param is not None:
        req[6] = pin_uv_param
        req[7] = pin_uv_protocol
    return cbor_encode(req)


class ClientPinSession:
    """Host-side clientPIN helper for tests (protocol 1 or 2)."""

    def __init__(self, host, sim, protocol=None):
        self.host = host
        self.sim = sim
        self.protocol = protocol or PinProtocolV2()

    @property
    def version(self):
        return self.protocol.VERSION

    def call(self, body):
        st, val, _ = ctap2_call(self.host, self.sim, 0x06,
                                cbor_encode(body))
        return st, val

    def retries(self):
        st, val = self.call({1: self.version, 2: 1})
        assert st == 0, hex(st)
        return val[3], val.get(4)

    def key_agreement(self):
        st, val = self.call({1: self.version, 2: 2})
        assert st == 0, hex(st)
        ka, shared = self.protocol.encapsulate(val[1])
        return val[1], ka, shared

    def set_pin(self, pin):
        _, ka, shared = self.key_agreement()
        enc = self.protocol.encrypt(shared, pad_pin(pin))
        auth = self.protocol.authenticate(shared, enc)
        st, _ = self.call({1: self.version, 2: 3, 3: ka,
                           5: enc, 4: auth})
        return st

    def change_pin(self, old_pin, new_pin):
        _, ka, shared = self.key_agreement()
        new_enc = self.protocol.encrypt(shared, pad_pin(new_pin))
        old_enc = self.protocol.encrypt(shared, pin_hash(old_pin))
        auth = self.protocol.authenticate(shared, new_enc + old_enc)
        st, _ = self.call({1: self.version, 2: 4, 3: ka,
                           5: new_enc, 6: old_enc, 4: auth})
        return st

    def get_token(self, pin, permissions=None, rp_id=None, sub=None):
        if sub is None:
            sub = 0x09 if permissions is not None else 0x05
        _, ka, shared = self.key_agreement()
        body = {
            1: self.version, 2: sub, 3: ka,
            6: self.protocol.encrypt(shared, pin_hash(pin)),
        }
        if sub == 0x09:
            if permissions is not None:
                body[9] = permissions
            if rp_id is not None:
                body[10] = rp_id
        st, val = self.call(body)
        if st != 0:
            return st, None
        token = self.protocol.validate_token(
            self.protocol.decrypt(shared, val[2]))
        return st, token


def parse_auth_data(auth: bytes):
    assert len(auth) >= 37
    out = {
        "rp_id_hash": auth[:32],
        "flags": auth[32],
        "sign_count": struct.unpack(">I", auth[33:37])[0],
    }
    if auth[32] & 0x40:
        assert len(auth) >= 53
        out["aaguid"] = auth[37:53]
        id_len = struct.unpack(">H", auth[53:55])[0]
        out["cred_id"] = auth[55:55 + id_len]
        rest = auth[55 + id_len:]
        cose = cbor_decode(rest)
        assert cose[1] == 2 and cose[3] == -7 and cose[-1] == 1
        out["x"] = cose[-2]
        out["y"] = cose[-3]
    return out


def verify_es256(x: bytes, y: bytes, msg: bytes, sig: bytes):
    pub = ec.EllipticCurvePublicNumbers(
        int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
    ).public_key()
    pub.verify(sig, msg, ec.ECDSA(hashes.SHA256()))


def make_credential(host: HidHost, sim: FidoSim, **kwargs):
    payload = make_credential_req(**kwargs)
    status, val, body = ctap2_call(host, sim, 0x01, payload, action="approve")
    assert status == 0, status
    assert_canonical_cbor(body)
    assert val[1] == "packed"
    assert set(val[3].keys()) == {"alg", "sig"} and val[3]["alg"] == -7
    auth = parse_auth_data(val[2])
    assert auth["flags"] == 0x41
    assert auth["sign_count"] == 0
    rp_hash = hashlib.sha256(kwargs.get("rp_id", "example.com").encode()).digest()
    assert auth["rp_id_hash"] == rp_hash
    verify_es256(auth["x"], auth["y"], val[2] + bytes(range(32)), val[3]["sig"])
    return auth, val


def u2f_apdu(ins: int, p1: int = 0, p2: int = 0, data: bytes = b"") -> bytes:
    # Extended length APDU used by python-fido2 / browsers over HID.
    return (bytes([0x00, ins, p1, p2, 0x00,
                   (len(data) >> 8) & 0xFF, len(data) & 0xFF])
            + data + b"\x00\x00")


def u2f_register_apdu(challenge: bytes, app_param: bytes) -> bytes:
    return u2f_apdu(0x01, 0, 0, challenge + app_param)


def u2f_auth_apdu(p1: int, challenge: bytes, app_param: bytes,
                  kh: bytes) -> bytes:
    return u2f_apdu(0x02, p1, 0, challenge + app_param + bytes([len(kh)]) + kh)


def der_tlv_len(data: bytes, offset: int):
    b = data[offset]
    if b < 0x80:
        return 1, b
    n = b & 0x7F
    assert 1 <= n <= 4
    val = 0
    for i in range(n):
        val = (val << 8) | data[offset + 1 + i]
    return 1 + n, val


def parse_u2f_registration(resp: bytes):
    assert resp[0] == 0x05
    user_pub = resp[1:66]
    assert user_pub[0] == 0x04
    kh_len = resp[66]
    kh = resp[67:67 + kh_len]
    off = 67 + kh_len
    # X.509 SEQUENCE tag + DER length
    assert resp[off] == 0x30
    llen_bytes, body_len = der_tlv_len(resp, off + 1)
    cert_end = off + 1 + llen_bytes + body_len
    cert = resp[off:cert_end]
    sig = resp[cert_end:]
    cert_obj = x509.load_der_x509_certificate(cert)
    cert_obj.verify_directly_issued_by(cert_obj)
    cert_pub = cert_obj.public_key().public_numbers()
    cert_pub_bytes = (b"\x04" + cert_pub.x.to_bytes(32, "big")
                      + cert_pub.y.to_bytes(32, "big"))
    assert cert_pub_bytes == user_pub
    return user_pub, kh, cert, sig


# ---- tests: CTAPHID + CTAP2 ----

def test_ctaphid_init_ping_framing_and_errors():
    with FidoSim() as sim:
        host = HidHost(sim)

        # INIT on allocated CID returns the same CID and preserves nonce.
        nonce = b"ABCDEFGH"
        host.send(0x86, nonce, cid=host.cid)
        msg = host.wait(lambda m: m[1] == 0x86 and m[0] == host.cid)
        assert msg[2][:8] == nonce
        assert struct.unpack(">I", msg[2][8:12])[0] == host.cid

        # Broadcast INIT allocates a distinct CID.
        host.send(0x86, b"12345678", cid=0xFFFFFFFF)
        msg = host.wait(lambda m: m[1] == 0x86, cid=0xFFFFFFFF)
        cid2 = struct.unpack(">I", msg[2][8:12])[0]
        assert cid2 not in (0, 0xFFFFFFFF, host.cid)

        # PING single-packet and multi-packet echo.
        payload = b"hello fido"
        host.send(0x81, payload)
        msg = host.wait(lambda m: m[1] == 0x81 and m[0] == host.cid)
        assert msg[2] == payload
        big = bytes(range(120))
        host.send(0x81, big)
        msg = host.wait(lambda m: m[1] == 0x81 and m[0] == host.cid)
        assert msg[2] == big

        # WINK responds with an empty WINK.
        host.send(0x88, b"")
        msg = host.wait(lambda m: m[1] == 0x88 and m[0] == host.cid)
        assert msg[2] == b""

        # Unknown channel, invalid command, invalid length, invalid sequence.
        host.inject_init_packet(0x12345678, 0x90, b"\x04")
        assert host.wait_error() == 0x0B

        host.inject_init_packet(host.cid, 0x84, b"\x01")
        assert host.wait_error() == 0x01

        host.send(0x90, b"")
        assert host.wait_error() == 0x03

        # Multi-packet PING then wrong continuation sequence.
        pkt = hid_packets(host.cid, 0x81, bytes(range(100)))
        host._send_packets([pkt[0]])
        bad = bytearray(pkt[1])
        bad[4] = 5  # expected seq 0
        host.send_raw_report(bytes(bad))
        assert host.wait_error() == 0x04

        # INIT with bad length and unknown CID INIT.
        host.inject_init_packet(0xFFFFFFFF, 0x86, b"short", length=5)
        assert host.wait_error() == 0x03

        host.inject_init_packet(0x01020304, 0x86, bytes(range(8)))
        assert host.wait_error() == 0x0B


def test_ctap2_getinfo_canonical_and_status_errors():
    with FidoSim() as sim:
        host = HidHost(sim)
        status, info, body = ctap2_call(host, sim, 0x04)
        assert status == 0
        assert_canonical_cbor(body)
        assert info[1] == ["FIDO_2_0", "U2F_V2"]
        assert len(info[3]) == 16
        assert info[4] == {"rk": True, "up": True, "plat": False,
                           "clientPin": False, "pinUvAuthToken": True,
                           "credMgmt": True}
        assert info[5] == 1024 and info[7] == 16 and info[8] == 32
        assert info[6] == [2, 1]
        assert info[12] is False and info[13] == 4
        assert info[20] == 16  # remaining discoverable credentials

        # Unknown / unsupported commands.
        for cmd in (0x03, 0x05, 0x09, 0x0B, 0x0C, 0x0D):
            status, _, _ = ctap2_call(host, sim, cmd)
            assert status == 0x01, (hex(cmd), hex(status))

        # GetInfo with unexpected trailing body bytes.
        status, _, _ = ctap2_call(host, sim, 0x04, b"\x00")
        assert status == 0x02

        # Malformed CBOR and wrong parameter types.
        status, _, _ = ctap2_call(host, sim, 0x01, b"\xa1")
        assert status in (0x11, 0x12)
        status, _, _ = ctap2_call(host, sim, 0x01, cbor_encode({1: b"short"}))
        assert status == 0x03
        status, _, _ = ctap2_call(host, sim, 0x01, cbor_encode({1: bytes(32)}))
        assert status == 0x14
        # Non-map CBOR.
        status, _, _ = ctap2_call(host, sim, 0x01, b"\x80")
        assert status == 0x11
        # Unsupported algorithm (EdDSA -8).
        status, _, _ = ctap2_call(
            host, sim, 0x01,
            make_credential_req(alg=-8), action=None)
        assert status == 0x26
        # options.up=false is rejected for MakeCredential.
        status, _, _ = ctap2_call(
            host, sim, 0x01,
            make_credential_req(options={"up": False}), action=None)
        assert status == 0x2C
        # uv=true is unsupported (no built-in UV/PIN).
        status, _, _ = ctap2_call(
            host, sim, 0x01,
            make_credential_req(options={"uv": True}), action=None)
        assert status == 0x2C
        # pinUvAuthParam is rejected with PIN_NOT_SET (no clientPIN).
        req = cbor_encode({1: bytes(32), 2: {"id": "example.com"},
                           3: {"id": b"u"}, 4: [{"type": "public-key", "alg": -7}],
                           8: b"\x00" * 16, 9: 1})
        status, _, _ = ctap2_call(host, sim, 0x01, req, action=None)
        assert status == 0x35
        # GetNextAssertion with no prior GetAssertion.
        status, _, _ = ctap2_call(host, sim, 0x08)
        assert status == 0x30


def test_make_credential_get_assertion_es256_and_canonical_cbor():
    with FidoSim() as sim:
        host = HidHost(sim)
        auth, mc = make_credential(host, sim, rp_id="example.com",
                                   user_id=b"user1", user_name="alice", rk=True)

        # Discoverable assertion (allowList omitted) returns credential id,
        # user id only (no name/displayName without UV), signature and counter.
        status, ga, body = ctap2_call(
            host, sim, 0x02, get_assertion_req("example.com"),
            action="approve")
        assert status == 0
        assert_canonical_cbor(body)
        assert ga[1]["type"] == "public-key"
        assert ga[1]["id"] == auth["cred_id"]
        assert ga[4] == {"id": b"user1"}
        ga_auth = parse_auth_data(ga[2])
        assert ga_auth["flags"] == 0x01
        assert ga_auth["sign_count"] == 1
        verify_es256(auth["x"], auth["y"],
                     ga[2] + bytes(range(32)), ga[3])
        assert "numberOfCredentials" not in ga
        assert 5 not in ga

        # AllowList assertion increments the persisted counter.
        allow = [{"type": "public-key", "id": auth["cred_id"]}]
        status, ga2, body = ctap2_call(
            host, sim, 0x02,
            get_assertion_req("example.com", allow=allow), action="approve")
        assert status == 0
        ga2_auth = parse_auth_data(ga2[2])
        assert ga2_auth["flags"] == 0x01 and ga2[4] == {"id": b"user1"}
        assert ga2_auth["sign_count"] == 2
        verify_es256(auth["x"], auth["y"], ga2[2] + bytes(range(32)), ga2[3])

        creds = sim.creds()
        assert len(creds) == 1
        assert creds[0]["resident"] == 1
        assert creds[0]["sign_count"] == 2
        assert creds[0]["rp_id"] == "example.com"
        assert creds[0]["user_name"] == "alice"
        assert creds[0]["user_id"] == b"user1"
        assert creds[0]["cred_id"] == auth["cred_id"]
        assert creds[0]["pubkey"] == auth["x"] + auth["y"]

        # Unknown RP / unknown allowList credential -> NO_CREDENTIALS.
        status, _, _ = ctap2_call(host, sim, 0x02,
                                  get_assertion_req("other.example"),
                                  action=None)
        assert status == 0x2E
        status, _, _ = ctap2_call(
            host, sim, 0x02,
            get_assertion_req("example.com",
                              allow=[{"type": "public-key", "id": b"x" * 32}]),
            action=None)
        assert status == 0x2E

        # Silent authentication (up=false) without an allowList is rejected
        # instead of returning a signed resident assertion without presence.
        status, _, _ = ctap2_call(
            host, sim, 0x02,
            get_assertion_req("example.com", up=False), action=None)
        assert status == 0x2C
        assert sim.state()["pending"] == 0
        assert sim.creds()[0]["sign_count"] == 2

        # Preflight assertion (up=false) with allowList returns up=0 without
        # prompting/UP.
        status, ga3, body = ctap2_call(
            host, sim, 0x02,
            get_assertion_req("example.com", allow=allow, up=False),
            action=None)
        assert status == 0
        assert parse_auth_data(ga3[2])["flags"] == 0x00
        verify_es256(auth["x"], auth["y"], ga3[2] + bytes(range(32)), ga3[3])
        # Preflight also increments the counter (monotonic signatures).
        assert sim.creds()[0]["sign_count"] == 3


def test_non_resident_exclude_list_and_multi_credential_get_next():
    with FidoSim() as sim:
        host = HidHost(sim)

        # Non-resident credential: not discoverable, but allowList works.
        auth1, _ = make_credential(host, sim, rp_id="example.com",
                                   user_id=b"nr", user_name="nonres", rk=False)
        status, _, _ = ctap2_call(host, sim, 0x02,
                                  get_assertion_req("example.com"),
                                  action=None)
        assert status == 0x2E
        allow1 = [{"type": "public-key", "id": auth1["cred_id"]}]
        status, ga, body = ctap2_call(
            host, sim, 0x02,
            get_assertion_req("example.com", allow=allow1),
            action="approve")
        assert status == 0
        assert ga[1]["id"] == auth1["cred_id"]
        assert 4 not in ga  # non-resident
        verify_es256(auth1["x"], auth1["y"], ga[2] + bytes(range(32)), ga[3])

        # excludeList rejects duplicate credential creation (no prompt needed).
        status, _, _ = ctap2_call(
            host, sim, 0x01,
            make_credential_req(exclude=allow1), action=None)
        assert status == 0x19
        # excludeList for another RP does not block.
        auth2, _ = make_credential(
            host, sim, rp_id="other.example", user_id=b"b", user_name="bob",
            rk=True, exclude=allow1)
        assert auth2["cred_id"] != auth1["cred_id"]

        # Two discoverable credentials for the same RP -> numberOfCredentials
        # plus GetNextAssertion ordering (newest first).
        a, _ = make_credential(host, sim, rp_id="multi.example",
                               user_id=b"one", user_name="one", rk=True)
        b, _ = make_credential(host, sim, rp_id="multi.example",
                               user_id=b"two", user_name="two", rk=True)
        status, ga, body = ctap2_call(
            host, sim, 0x02, get_assertion_req("multi.example"),
            action="approve")
        assert status == 0
        assert_canonical_cbor(body)
        assert ga[5] == 2
        assert ga[4] == {"id": b"two"}
        assert ga[1]["id"] == b["cred_id"]
        verify_es256(b["x"], b["y"], ga[2] + bytes(range(32)), ga[3])

        status, ganext, body = ctap2_call(host, sim, 0x08)
        assert status == 0
        assert_canonical_cbor(body)
        assert ganext[1]["id"] == a["cred_id"]
        assert 5 not in ganext and ganext[4] == {"id": b"one"}
        verify_es256(a["x"], a["y"], ganext[2] + bytes(range(32)), ganext[3])

        # Stateful assertion is exhausted -> NOT_ALLOWED.
        status, _, _ = ctap2_call(host, sim, 0x08)
        assert status == 0x30


def test_user_presence_prompt_deny_busy_cancel_keepalive_and_reset():
    with FidoSim() as sim:
        host = HidHost(sim)

        # Pending request: prompt is visible, another request gets busy.
        host.send(0x90, b"\x01" + make_credential_req())
        assert sim.state()["pending"] == 1
        lines = sim.command("CMD:FIDO_STATE", ("CMD:FIDO_STATE:",))
        assert any(l.startswith("CMD:FIDO_STATE:") for l in lines)
        # UI prompt shows action/RP/account labels.
        for widget, text in (("fido_action", "Create passkey"),
                             ("fido_rp", "example.com"),
                             ("fido_account", "alice"),
                             ("fido_hint", "Tap Approve only if")):
            lines = sim.command("CMD:TEXT:" + widget, ("CMD:TEXT:",))
            assert any(text in l for l in lines), (widget, lines)

        # Busy response on another CBOR request while pending.
        host.send(0x90, b"\x04")
        assert host.wait_error() == 0x06

        # Keepalive UP_NEEDED after >=100 ms while pending.
        time.sleep(0.16)
        host.poll()
        assert any(m[1] == 0xBB and m[2] == b"\x02" for m in host.inbox), host.inbox

        # CTAPHID_CANCEL cancels the request with CTAP2_ERR_KEEPALIVE_CANCEL.
        host.inject_cancel()
        msg = host.wait(lambda m: m[0] == host.cid and m[1] == 0x90)
        assert msg[2] == b"\x2d"
        assert sim.state()["pending"] == 0 and sim.state()["creds"] == 0

        # Deny -> OPERATION_DENIED for MakeCredential, no credential stored.
        host.send(0x90, b"\x01" + make_credential_req())
        lines = sim.command("CMD:FIDO_UP:deny",
                            ("CMD:OK:fido_up:deny", "CMD:ERR:"))
        host._ingest_lines(lines)
        msg = host.wait(lambda m: m[0] == host.cid and m[1] == 0x90)
        assert msg[2] == b"\x27"
        assert sim.state()["pending"] == 0 and sim.state()["creds"] == 0

        # Reset requires UP; deny returns OPERATION_DENIED, approve resets.
        auth, _ = make_credential(host, sim, rp_id="reset.example", rk=True)
        assert len(sim.creds()) == 1
        status, _, body = ctap2_call(host, sim, 0x07, action="deny")
        assert status == 0x27
        assert len(sim.creds()) == 1
        status, _, body = ctap2_call(host, sim, 0x07, action="approve")
        assert status == 0 and body == b""
        assert len(sim.creds()) == 0 and sim.state()["creds"] == 0
        status, _, _ = ctap2_call(host, sim, 0x02,
                                  get_assertion_req("reset.example"),
                                  action=None)
        assert status == 0x2E

        # Ensure no prompt remains visible after completion.
        lines = sim.command("CMD:FIND_NAME:fido_approve_btn", ("CMD:RECT:", "CMD:ERR:"))
        assert any(l.startswith("CMD:ERR:") for l in lines)


def test_user_presence_timeout_and_reset_timeout():
    with FidoSim(env_extra={"OSM_FIDO_UP_TIMEOUT_MS": "150"}) as sim:
        host = HidHost(sim)
        # MakeCredential timeout -> USER_ACTION_TIMEOUT, no credential.
        status, _, _ = ctap2_call(
            host, sim, 0x01, make_credential_req(), action=None, timeout=2.0)
        assert status == 0x2F
        assert sim.state()["pending"] == 0 and sim.state()["creds"] == 0
        lines = sim.command("CMD:FIND_NAME:fido_approve_btn", ("CMD:RECT:", "CMD:ERR:"))
        assert any(l.startswith("CMD:ERR:") for l in lines)

        # Reset timeout -> USER_ACTION_TIMEOUT.
        status, _, _ = ctap2_call(host, sim, 0x07, action=None, timeout=2.0)
        assert status == 0x2F


def test_storage_encryption_lock_restart_and_counter_persistence():
    work = tempfile.mkdtemp(prefix="osm_fido_store_")
    sim = FidoSim(work_dir=work)
    try:
        host = HidHost(sim)
        auth, _ = make_credential(host, sim, rp_id="example.com",
                                   user_id=b"persist", user_name="alice", rk=True)
        allow = [{"type": "public-key", "id": auth["cred_id"]}]
        status, ga, _ = ctap2_call(
            host, sim, 0x02, get_assertion_req("example.com", allow=allow),
            action="approve")
        assert status == 0 and sim.creds()[0]["sign_count"] == 1

        # At-rest store is encrypted (OSM2): plaintext identifiers/keys do not
        # appear in the LittleFS image, and no private key appears in logs.
        image = open(os.path.join(work, "osm_data.img"), "rb").read()
        assert b"example.com" not in image
        assert b"OSMFIDO" not in image
        assert auth["x"] not in image and auth["y"] not in image
        # Lock wipes FIDO credentials from RAM; locked operations fail closed.
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        st = sim.state()
        assert st["unlocked"] == 0 and st["creds"] == 0
        host = HidHost(sim)  # lock resets CTAPHID channels
        status, _, _ = ctap2_call(
            host, sim, 0x02, get_assertion_req("example.com", allow=allow),
            action=None)
        assert status == 0x27
        # UNLOCK reloads encrypted store and credential counter. Locking
        # invalidated CTAPHID channels, so the host allocates a fresh one.
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        st = sim.state()
        assert st["unlocked"] == 1 and st["creds"] == 1
        assert sim.creds()[0]["sign_count"] == 1
        host = HidHost(sim)
        status, ga, _ = ctap2_call(
            host, sim, 0x02, get_assertion_req("example.com", allow=allow),
            action="approve")
        assert status == 0 and parse_auth_data(ga[2])["sign_count"] == 2
    finally:
        sim.close(cleanup=False)

    # Restart with same data dir (auto-unlock) -> counter persists (3).
    sim2 = FidoSim(work_dir=work)
    try:
        host2 = HidHost(sim2)
        creds = sim2.creds()
        assert len(creds) == 1 and creds[0]["sign_count"] == 2
        allow = [{"type": "public-key", "id": creds[0]["cred_id"]}]
        status, ga, _ = ctap2_call(
            host2, sim2, 0x02, get_assertion_req("example.com", allow=allow),
            action="approve")
        assert status == 0 and parse_auth_data(ga[2])["sign_count"] == 3
        verify_es256(creds[0]["pubkey"][:32], creds[0]["pubkey"][32:],
                     ga[2] + bytes(range(32)), ga[3])
    finally:
        sim2.close(cleanup=True)
        shutil.rmtree(work, ignore_errors=True)


def test_corrupt_fido_store_fails_closed():
    work = tempfile.mkdtemp(prefix="osm_fido_corrupt_")
    sim = FidoSim(work_dir=work)
    try:
        host = HidHost(sim)
        make_credential(host, sim, rp_id="example.com", rk=True)
        assert len(sim.creds()) == 1
        lines = sim.command("CMD:TEST_CORRUPT:data_fido.dat", ("CMD:OK:", "CMD:ERR:"))
        assert any(l.startswith("CMD:OK:") for l in lines), lines
        # Lock, then unlock must fail closed and keep recovery available.
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        st = sim.state()
        assert st["unlocked"] == 0 and st["creds"] == 0
        lines = sim.command("CMD:RECOVERY_STATE", ("CMD:RECOVERY:",))
        assert any("available=1" in l and "storage=1" in l for l in lines), lines
        # A fresh simulator with the corrupt store also fails closed.
    finally:
        sim.close(cleanup=False)

    sim2 = FidoSim(work_dir=work)
    try:
        st = sim2.state()
        assert st["unlocked"] == 0
        lines = sim2.command("CMD:RECOVERY_STATE", ("CMD:RECOVERY:",))
        assert any("available=1" in l for l in lines), lines
        # Locked device denies the security-key operations instead of
        # silently resetting or exposing credentials.
        host = HidHost(sim2)
        status, _, _ = ctap2_call(host, sim2, 0x02,
                                  get_assertion_req("example.com"),
                                  action=None)
        assert status == 0x27
    finally:
        sim2.close(cleanup=True)
        shutil.rmtree(work, ignore_errors=True)


# ---- tests: U2F / CTAP1 ----

def test_u2f_version_register_authenticate_and_errors():
    with FidoSim() as sim:
        host = HidHost(sim)

        # U2F_VERSION short Case-1/2 and extended encodings.
        for apdu in (bytes.fromhex("0003000000"),
                     bytes.fromhex("0003000001"),
                     bytes.fromhex("0003000080"),
                     bytes.fromhex("000300000000000000")):
            sw, data = u2f_call(host, sim, apdu)
            assert sw == 0x9000 and data == b"U2F_V2"

        challenge = hashlib.sha256(b"challenge").digest()
        app_param = hashlib.sha256(b"https://example.com").digest()

        # Registration requires UP; deny -> 0x6985, no credential.
        sw, data = u2f_call(host, sim, u2f_register_apdu(challenge, app_param),
                            action="deny")
        assert sw == 0x6985 and data == b""
        assert len(sim.creds()) == 0

        # Approve registration; verify self-signed X.509 cert and signature.
        sw, resp = u2f_call(host, sim, u2f_register_apdu(challenge, app_param),
                            action="approve")
        assert sw == 0x9000
        user_pub, kh, cert, sig = parse_u2f_registration(resp)
        cert_pub = x509.load_der_x509_certificate(cert).public_key()
        cert_pub.verify(sig, b"\x00" + app_param + challenge + kh + user_pub,
                        ec.ECDSA(hashes.SHA256()))
        creds = sim.creds()
        assert len(creds) == 1 and creds[0]["resident"] == 0
        assert creds[0]["cred_id"] == kh and creds[0]["sign_count"] == 0
        assert creds[0]["pubkey"] == user_pub[1:]

        # Check-only: valid handle/app -> 0x6985 (UP required); wrong app or
        # wrong handle -> 0x6A80; no prompt involved.
        sw, _ = u2f_call(host, sim, u2f_auth_apdu(0x07, challenge, app_param, kh))
        assert sw == 0x6985
        sw, _ = u2f_call(host, sim, u2f_auth_apdu(
            0x07, challenge, hashlib.sha256(b"other").digest(), kh))
        assert sw == 0x6A80
        sw, _ = u2f_call(host, sim, u2f_auth_apdu(
            0x07, challenge, app_param, b"\x11" * 32))
        assert sw == 0x6A80

        # Enforce UP authentication: deny -> 0x6985; approve -> signature.
        sw, _ = u2f_call(host, sim, u2f_auth_apdu(0x03, challenge, app_param, kh),
                         action="deny")
        assert sw == 0x6985 and sim.creds()[0]["sign_count"] == 0
        sw, resp = u2f_call(
            host, sim, u2f_auth_apdu(0x03, challenge, app_param, kh),
            action="approve")
        assert sw == 0x9000 and resp[0] == 0x01
        counter = struct.unpack(">I", resp[1:5])[0]
        assert counter == 1 and sim.creds()[0]["sign_count"] == 1
        verify_es256(user_pub[1:33], user_pub[33:65],
                     app_param + resp[:5] + challenge, resp[5:])

        # Don't-enforce-UP signing (0x08) works without prompt, up bit = 0.
        sw, resp = u2f_call(
            host, sim, u2f_auth_apdu(0x08, challenge, app_param, kh))
        assert sw == 0x9000 and resp[0] == 0x00
        assert struct.unpack(">I", resp[1:5])[0] == 2
        verify_es256(user_pub[1:33], user_pub[33:65],
                     app_param + resp[:5] + challenge, resp[5:])

        # APDU error cases.
        sw, _ = u2f_call(host, sim, bytes.fromhex("0103000000"))
        assert sw == 0x6E00  # CLA not supported
        sw, _ = u2f_call(host, sim, bytes.fromhex("0009000000"))
        assert sw == 0x6D00  # INS not supported
        sw, _ = u2f_call(host, sim, u2f_auth_apdu(0x03, challenge, app_param, kh)[:10])
        assert sw == 0x6700  # wrong length
        sw, _ = u2f_call(host, sim, u2f_auth_apdu(0x55, challenge, app_param, kh))
        assert sw == 0x6A80  # bad control byte
        sw, data = u2f_call(host, sim, bytes.fromhex("0001"))
        assert sw == 0x6700

        # Cross-version: CTAP2 credential assertable via U2F with matching
        # SHA-256(rp.id) as application parameter, and U2F credential
        # assertable via CTAP2 when app_param == SHA256(rp.id).
        c_auth, _ = make_credential(host, sim, rp_id="cross.example",
                                    rk=False)
        cross_app = hashlib.sha256(b"cross.example").digest()
        sw, resp = u2f_call(
            host, sim, u2f_auth_apdu(0x03, challenge, cross_app,
                                     c_auth["cred_id"]),
            action="approve")
        assert sw == 0x9000
        verify_es256(c_auth["x"], c_auth["y"],
                     cross_app + resp[:5] + challenge, resp[5:])
        # U2F credential registered for app_param == SHA256("u2f-rp.example")
        u2f_rp_app = hashlib.sha256(b"u2f-rp.example").digest()
        sw, resp = u2f_call(host, sim,
                            u2f_register_apdu(challenge, u2f_rp_app),
                            action="approve")
        assert sw == 0x9000
        upub, ukh, _, _ = parse_u2f_registration(resp)
        status, ga, _ = ctap2_call(
            host, sim, 0x02,
            get_assertion_req("u2f-rp.example",
                              allow=[{"type": "public-key", "id": ukh}]),
            action="approve")
        assert status == 0
        verify_es256(upub[1:33], upub[33:65], ga[2] + bytes(range(32)), ga[3])


# ---- tests: BLE FIDO framing ----

def test_ble_fido_partial_reassembly_times_out_and_recovers():
    with FidoSim(env_extra={"OSM_FIDO_BLE_RX_TIMEOUT_MS": "120"}) as sim:
        ble = BleHost(sim)
        payload = bytes(range(130))
        frames = ble_fragments(0x81, payload)
        assert len(frames) >= 2
        ble.send_raw(frames[0])
        assert not ble.inbox
        time.sleep(0.35)  # app poll ticks past the reassembly timeout
        # A stale continuation is ignored instead of completing the request.
        ble.send_raw(frames[1])
        time.sleep(0.1)
        ble.poll()
        assert not [m for m in ble.inbox if m[0] == 0x81], ble.inbox
        # A fresh complete request still works after the timeout reset.
        ble.send(0x81, b"hello")
        msg = ble.wait(lambda m: m[0] == 0x81)
        assert msg[1] == b"hello"


def test_ble_fido_invalid_new_start_abandons_partial_reassembly():
    with FidoSim() as sim:
        ble = BleHost(sim)
        payload = bytes(range(130))
        frames = ble_fragments(0x81, payload)
        assert len(frames) >= 2
        ble.send_raw(frames[0])
        assert not ble.inbox
        # An invalid initialization packet returns its error and abandons the
        # partial request, so a stale continuation cannot complete it.
        ble.send_raw(bytes([0x83, 0x00, 0x00]))  # MSG with zero length
        err = ble.wait(lambda m: m[0] == 0xBF)
        assert err[1] == bytes([0x03])
        for frame in frames[1:]:
            ble.send_raw(frame)
        time.sleep(0.05)
        ble.poll()
        assert not [m for m in ble.inbox if m[0] == 0x81], ble.inbox
        # A fresh complete request still works afterwards.
        ble.send(0x81, b"hello")
        msg = ble.wait(lambda m: m[0] == 0x81)
        assert msg[1] == b"hello"


def test_ble_fido_framing_ping_msg_pending_cancel_busy():
    with FidoSim() as sim:
        ble = BleHost(sim)

        # PING with a payload larger than the 64-byte fragment size exercises
        # input and output fragmentation/continuation sequence numbers.
        payload = bytes(range(130))
        ble.send(0x81, payload)
        msg = ble.wait(lambda m: m[0] == 0x81)
        assert msg[1] == payload

        # MSG carrying CTAP2 GetInfo returns canonical CBOR status+map.
        ble.send(0x83, b"\x04")
        msg = ble.wait(lambda m: m[0] == 0x83)
        assert msg[1][0] == 0x00
        info = assert_canonical_cbor(msg[1][1:])
        assert info[1] == ["FIDO_2_0", "U2F_V2"]

        # Invalid BLE command / length / sequence.
        ble.send_raw(bytes([0x84, 0x00, 0x00]))
        err = ble.wait(lambda m: m[0] == 0xBF)
        assert err[1] == bytes([0x01])
        ble.send_raw(bytes([0x83, 0x00, 0x00]))
        err = ble.wait(lambda m: m[0] == 0xBF)
        assert err[1] == bytes([0x03])
        # Continuation without active request is ignored; bad seq on an
        # active fragmented request produces ERR_INVALID_SEQ.
        ble.send_raw(bytes([0x00, 0xAA]))
        assert not ble.inbox
        mc = make_credential_req(rp_id="ble.example", rk=True)
        frames = ble_fragments(0x83, b"\x01" + mc)
        assert len(frames) >= 2
        for f in frames[:-1]:
            lines = sim.command("CMD:FIDO_BLE:" + f.hex(),
                                ("CMD:OK:fido_ble", "CMD:ERR:"))
            ble._ingest(lines)
        # Send wrong sequence number (expected len(frames)-2).
        expected_seq = (len(frames) - 2) & 0x7F
        wrong_seq = (expected_seq + 1) & 0x7F
        ble.send_raw(bytes([wrong_seq]) + frames[-1][1:])
        err = ble.wait(lambda m: m[0] == 0xBF)
        assert err[1] == bytes([0x04])

        # Full pending request over BLE: busy error, keepalive, cancel ->
        # pending request receives CTAP2_ERR_KEEPALIVE_CANCEL.
        ble.send(0x83, b"\x01" + mc)
        assert sim.state()["pending"] == 1
        ble.send(0x83, b"\x04")
        err = ble.wait(lambda m: m[0] == 0xBF)
        assert err[1] == bytes([0x06])
        time.sleep(0.16)
        ble.poll()
        assert any(m[0] == 0x82 and m[1] == b"\x02" for m in ble.inbox), ble.inbox
        ble.send_raw(bytes([0xBE, 0x00, 0x00]))
        msg = ble.wait(lambda m: m[0] == 0x83)
        assert msg[1] == b"\x2d"
        assert sim.state()["pending"] == 0 and sim.state()["creds"] == 0

        # BLE MakeCredential approve -> valid credential.
        ble.send(0x83, b"\x01" + mc)
        lines = sim.command("CMD:FIDO_UP:approve",
                            ("CMD:OK:fido_up:approve", "CMD:ERR:"))
        ble._ingest(lines)
        msg = ble.wait(lambda m: m[0] == 0x83)
        assert msg[1][0] == 0x00
        val = assert_canonical_cbor(msg[1][1:])
        assert val[1] == "packed"
        auth = parse_auth_data(val[2])
        verify_es256(auth["x"], auth["y"], val[2] + bytes(range(32)),
                     val[3]["sig"])
        assert len(sim.creds()) == 1


def test_user_presence_get_assertion_timeout():
    with FidoSim(env_extra={"OSM_FIDO_UP_TIMEOUT_MS": "1000"}) as sim:
        host = HidHost(sim)
        auth, _ = make_credential(host, sim, rp_id="timeout.example",
                                  user_id=b"t", user_name="timeout", rk=True)
        allow = [{"type": "public-key", "id": auth["cred_id"]}]
        status, _, _ = ctap2_call(
            host, sim, 0x02,
            get_assertion_req("timeout.example", allow=allow),
            action=None, timeout=2.5)
        assert status == 0x2F
        assert sim.state()["pending"] == 0


def test_get_next_assertion_is_bound_to_transport_channel():
    with FidoSim() as sim:
        host = HidHost(sim)
        # Three discoverable credentials for one RP; GetAssertion leaves a
        # stateful GetNextAssertion list bound to the requesting channel.
        creds = []
        for name in ("one", "two", "three"):
            auth, _ = make_credential(host, sim, rp_id="multi.example",
                                      user_id=name.encode(),
                                      user_name=name, rk=True)
            creds.append(auth)
        status, ga, _ = ctap2_call(host, sim, 0x02,
                                   get_assertion_req("multi.example"),
                                   action="approve")
        assert status == 0 and ga[5] == 3
        assert ga[1]["id"] == creds[-1]["cred_id"]

        # Another CTAPHID channel cannot consume the remaining assertions.
        other = HidHost(sim)
        status, _, _ = ctap2_call(other, sim, 0x08, action=None)
        assert status == 0x30
        # A different transport (BLE) also cannot consume them.
        ble = BleHost(sim)
        ble.send(0x83, b"\x08")
        msg = ble.wait(lambda m: m[0] == 0x83)
        assert msg[1][0] == 0x30, msg[1].hex()
        # The original channel can enumerate both remaining credentials and
        # then exhausts the stateful assertion list.
        for expected in (creds[1], creds[0]):
            status, ganext, _ = ctap2_call(host, sim, 0x08, action=None)
            assert status == 0 and ganext[1]["id"] == expected["cred_id"]
        status, _, _ = ctap2_call(host, sim, 0x08, action=None)
        assert status == 0x30


def test_ctap2_rejects_duplicate_cbor_keys_and_invalid_utf8():
    with FidoSim() as sim:
        host = HidHost(sim)
        # Duplicate CBOR map keys and invalid UTF-8 text are rejected before
        # any parsing/prompt side effects.
        dup_key = b"\xa2\x01\x58\x20" + bytes(32) + b"\x01\x58\x20" + bytes(32)
        status, _, _ = ctap2_call(host, sim, 0x01, dup_key, action=None)
        assert status == 0x12
        # Same duplicate key with a non-minimal (non-canonical) encoding.
        noncanon = (b"\xa2\x18\x01\x58\x20" + bytes(32) +
                    b"\x01\x58\x20" + bytes(32))
        status, _, _ = ctap2_call(host, sim, 0x01, noncanon, action=None)
        assert status == 0x12
        status, _, _ = ctap2_call(host, sim, 0x01, b"\xa1\x01\x61\xff",
                                  action=None)
        assert status == 0x12
        # Reserved/non-minimal simple value in one-byte encoding (0xf8 0x00)
        # is rejected as invalid CBOR instead of accepted as OTHER.
        status, _, _ = ctap2_call(host, sim, 0x01, b"\xa1\x01\xf8\x00",
                                  action=None)
        assert status == 0x12, hex(status)
        status, _, _ = ctap2_call(host, sim, 0x01, b"\xa1\x01\xf8\x1f",
                                  action=None)
        assert status == 0x12, hex(status)
        assert sim.state()["pending"] == 0 and sim.creds() == []


def test_ctap2_rejects_display_hostile_unicode():
    with FidoSim() as sim:
        host = HidHost(sim)
        # Bidi formatting and zero-width characters in RP/user labels are
        # rejected rather than displayed or stored.
        status, _, _ = ctap2_call(
            host, sim, 0x01,
            make_credential_req(rp_id="evil\u202egnp.example"),
            action=None)
        assert status == 0x02
        status, _, _ = ctap2_call(
            host, sim, 0x01,
            make_credential_req(user_name="bad\u200bname"),
            action=None)
        assert status == 0x02
        assert sim.state()["pending"] == 0 and sim.creds() == []


def test_ui_prompt_shows_long_rp_in_full_and_init_while_pending():
    with FidoSim() as sim:
        host = HidHost(sim)
        # Long valid RP ID is shown in full (font shrinks) and denying the
        # prompt returns OPERATION_DENIED without creating a credential.
        long_rp = "a" * 52 + ".example"
        host.send(0x90, b"\x01" + make_credential_req(rp_id=long_rp))
        assert sim.state()["pending"] == 1
        lines = sim.command("CMD:TEXT:fido_rp", ("CMD:TEXT:",))
        assert any(line == "CMD:TEXT:" + long_rp for line in lines), lines
        lines = sim.command("CMD:FIDO_UP:deny", ("CMD:OK:fido_up:deny",))
        host._ingest_lines(lines)
        assert sim.state()["pending"] == 0
        resp = host.wait(lambda m: m[0] == host.cid and m[1] == 0x90)
        assert resp[2] == b"\x27"

        # CTAPHID_INIT answers while a request waits for UP; a second request
        # on the same channel gets BUSY; denying completes the pending one.
        host.send(0x90, b"\x01" + make_credential_req())
        assert sim.state()["pending"] == 1
        nonce = b"ABCDEFGH"
        host._send_packets(hid_packets(0xFFFFFFFF, 0x86, nonce))
        msg = host.wait(lambda m: m[1] == 0x86, cid=None)
        assert msg[2][:8] == nonce
        new_cid = struct.unpack(">I", msg[2][8:12])[0]
        assert new_cid not in (0, 0xFFFFFFFF, host.cid)
        host.send(0x90, b"\x04")
        assert host.wait_error() == 0x06
        lines = sim.command("CMD:FIDO_UP:deny", ("CMD:OK:fido_up:deny",))
        host._ingest_lines(lines)
        assert sim.state()["pending"] == 0
        resp = host.wait(lambda m: m[0] == host.cid and m[1] == 0x90)
        assert resp[2] == b"\x27"


def test_ctaphid_and_ble_cancel_during_reassembly_clears_partial():
    with FidoSim() as sim:
        host = HidHost(sim)
        make_credential(host, sim, rp_id="base.example", rk=True)
        baseline = len(sim.creds())
        mc = make_credential_req(rp_id="cancel.example")

        # HID CANCEL during multi-packet reassembly clears the partial request.
        pkts = hid_packets(host.cid, 0x90, b"\x01" + mc)
        assert len(pkts) >= 2
        host._send_packets([pkts[0]])
        host.inject_init_packet(host.cid, 0x91)
        host._send_packets(pkts[1:])
        assert sim.state()["pending"] == 0
        assert len(sim.creds()) == baseline
        status, _, _ = ctap2_call(host, sim, 0x04, action=None)
        assert status == 0

        # BLE CANCEL during reassembly clears the partial request equally.
        ble = BleHost(sim)
        frames = ble_fragments(0x83, b"\x01" + mc)
        assert len(frames) >= 2
        ble.send_raw(frames[0])
        ble.send_raw(bytes([0xBE, 0x00, 0x00]))
        for frame in frames[1:]:
            ble.send_raw(frame)
        assert sim.state()["pending"] == 0
        assert len(sim.creds()) == baseline
        ble.send(0x83, b"\x04")
        msg = ble.wait(lambda m: m[0] == 0x83)
        assert msg[1][0] == 0x00


def test_lock_clears_stale_channels_and_pending_prompt():
    with FidoSim() as sim:
        host = HidHost(sim)
        make_credential(host, sim, rp_id="lock.example", rk=True)
        baseline = len(sim.creds())
        mc = make_credential_req(rp_id="stale.example")

        # Lock mid-reassembly resets transport buffers/channels; old
        # continuation fragments stay ignored after unlock.
        stale_pkts = hid_packets(host.cid, 0x90, b"\x01" + mc)
        assert len(stale_pkts) >= 2
        host._send_packets([stale_pkts[0]])
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        host._ingest_lines(sim.command("CMD:FIDO_STATE", ("CMD:FIDO_STATE:",)))
        host._send_packets(stale_pkts[1:])
        assert sim.state()["pending"] == 0
        assert len(sim.creds()) == baseline
        fresh = HidHost(sim)
        status, _, _ = ctap2_call(fresh, sim, 0x04, action=None)
        assert status == 0

        # Pending UP request during lock gets a terminal response, prompt is
        # hidden and credentials are wiped from RAM until unlock reloads them.
        fresh.send(0x90, b"\x01" + make_credential_req())
        assert sim.state()["pending"] == 1
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        assert sim.state()["pending"] == 0 and sim.state()["creds"] == 0
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        assert sim.state()["creds"] == baseline


# ---- tests: touch UI user-presence prompt ----

def test_ui_presence_prompt_touch_approve_cancel_and_lock():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from osm_touch_helpers import start_ready
    work = tempfile.mkdtemp(prefix="osm_fido_ui_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work)
        assert o.ui_state()["screen"] == "CONTACTS"

        # Send INIT + MakeCredential via the simulator's CTAPHID injection.
        init_lines = o.cmd("CMD:FIDO_HID:" + hid_packets(0xFFFFFFFF, 0x86,
                                                         b"12345678")[0].hex())
        # INIT+request requires parsing HID output lines; use direct stdin
        # reads through o.cmd's generic CMD:OK return.
        # Extract CID from INIT response reports.
        init_reports = extract_prefixed(init_lines, "CMD:FIDO_HID_OUT:")
        init_msg = decode_hid_messages(init_reports)[0]
        cid = struct.unpack(">I", init_msg[2][8:12])[0]

        def ui_send_cbor(cmd_byte: int, payload: bytes):
            for pkt in hid_packets(cid, 0x90, bytes([cmd_byte]) + payload):
                lines = o.cmd("CMD:FIDO_HID:" + pkt.hex())
                # Response may be emitted on the last packet's command.
                # Preserve it by stashing on the OsmProc-like object.
                out = extract_prefixed(lines, "CMD:FIDO_HID_OUT:")
                if out:
                    return decode_hid_messages(out)
            return []

        def ui_drain():
            # Reading state via CMD:STATE also drains spontaneous output lines.
            o.p.stdin.write(b"CMD:FIDO_STATE\n"); o.p.stdin.flush()
            lines = []
            deadline = time.time() + 2.0
            while time.time() < deadline:
                lines.extend(o._read_until(
                    lambda s: s.startswith("CMD:FIDO_STATE:"), timeout=0.2))
                if any(l.startswith("CMD:FIDO_STATE:") for l in lines):
                    break
            return decode_hid_messages(
                extract_prefixed(lines, "CMD:FIDO_HID_OUT:"))

        mc = make_credential_req(rp_id="ui.example", user_id=b"u",
                                 user_name="alice", rk=True)
        msgs = ui_send_cbor(0x01, mc)
        assert not msgs
        # Prompt appears over the current screen and shows the request.
        o.wait_for(lambda: o.find("fido_approve_btn", name_only=True),
                   desc="FIDO presence prompt")
        assert o.text("fido_action") == "Create passkey"
        assert o.text("fido_rp") == "ui.example"
        assert o.text("fido_account") == "alice"
        o.screenshot("fido_01_presence_prompt")

        # A swipe starting on Approve and ending elsewhere must not approve
        # (tap guard); prompt stays visible.
        r = o.find("fido_approve_btn", name_only=True)
        assert r
        o.swipe(r["cx"], r["cy"], r["cx"] - 160, r["cy"] - 120, steps=8)
        assert o.find("fido_approve_btn", name_only=True)
        assert o.state()["contacts"] == []  # still no credential (indirect)

        # Cancel via touch -> prompt closes and returns OPERATION_DENIED.
        rc = o.find("fido_cancel_btn", name_only=True)
        assert rc
        tap_lines = o.tap(rc["cx"], rc["cy"])
        msgs = decode_hid_messages(
            extract_prefixed(tap_lines, "CMD:FIDO_HID_OUT:"))
        if not msgs:
            msgs = ui_drain()
        o.wait_for(lambda: o.find("fido_approve_btn", name_only=True) is None,
                   desc="prompt hidden after cancel")
        assert any(m[1] == 0x90 and m[2] == b"\x27" for m in msgs), msgs
        lines = o.cmd("CMD:FIDO_STATE")
        assert any("pending=0" in l and "creds=0" in l for l in lines), lines

        # Approve via touch -> credential created and response returned.
        msgs = ui_send_cbor(0x01, mc)
        assert not msgs
        o.wait_for(lambda: o.find("fido_approve_btn", name_only=True),
                   desc="FIDO prompt again")
        ra = o.find("fido_approve_btn", name_only=True)
        assert ra
        tap_lines = o.tap(ra["cx"], ra["cy"])
        reports = extract_prefixed(tap_lines, "CMD:FIDO_HID_OUT:")
        if not reports:
            msgs = ui_drain()
        else:
            msgs = decode_hid_messages(reports)
            if not msgs:
                msgs = ui_drain()
        o.wait_for(lambda: o.find("fido_approve_btn", name_only=True) is None,
                   desc="prompt hidden after approve")
        resp = [m for m in msgs if m[1] == 0x90]
        assert resp and resp[0][2][0] == 0x00, msgs
        val = cbor_decode(resp[0][2][1:])
        auth = parse_auth_data(val[2])
        verify_es256(auth["x"], auth["y"], val[2] + bytes(range(32)),
                     val[3]["sig"])
        lines = o.cmd("CMD:FIDO_STATE")
        assert any("creds=1" in l for l in lines), lines

        # Locking wipes FIDO state from RAM and reloads it after unlock.
        o.cmd("CMD:LOCK")
        lines = o.cmd("CMD:FIDO_STATE")
        assert any("unlocked=0" in l and "creds=0" in l for l in lines), lines
        o.cmd("CMD:UNLOCK:123456")
        lines = o.cmd("CMD:FIDO_STATE")
        assert any("unlocked=1" in l and "creds=1" in l for l in lines), lines

        # Locking resets HID channel state; allocate a fresh CID for the test.
        init_lines = o.cmd("CMD:FIDO_HID:" + hid_packets(
            0xFFFFFFFF, 0x86, b"12345678")[0].hex())
        init_reports = extract_prefixed(init_lines, "CMD:FIDO_HID_OUT:")
        init_msg = decode_hid_messages(init_reports)[0]
        cid = struct.unpack(">I", init_msg[2][8:12])[0]

        # A visible FIDO prompt must not reset the vault auto-lock timer every
        # second through its countdown refresh.
        assert "CMD:OK:auto_lock:1" in "\n".join(o.cmd("CMD:SET_AUTO_LOCK:1"))
        mc2 = make_credential_req(rp_id="auto-lock.example", user_id=b"u2",
                                  user_name="bob", rk=True)
        msgs = ui_send_cbor(0x01, mc2)
        assert not msgs
        o.wait_for(lambda: o.find("fido_approve_btn", name_only=True),
                   desc="FIDO prompt for auto-lock check")
        assert "CMD:OK:sim_idle:59000" in "\n".join(o.cmd("CMD:SIM_IDLE:59000"))
        o.wait_for(lambda: o.state()["locked"] == 1, timeout=4.0,
                   desc="auto-lock during FIDO prompt countdown")
        assert o.find("fido_approve_btn", name_only=True) is None
    finally:
        if o:
            try:
                o.cleanup()
            except Exception:
                pass
        shutil.rmtree(work, ignore_errors=True)


# ---- tests: clientPIN / user verification ----

def make_credential_pin(host, sim, pin, pin_value="1234", rp_id="example.com",
                        rp_name=None, user_id=b"u1", user_name="alice",
                        display_name="Alice", rk=True):
    st, token = pin.get_token(pin_value, 0x01, rp_id)
    assert st == 0, hex(st)
    cdh = hashlib.sha256((rp_id + "|").encode() + user_id).digest()
    req = {
        1: cdh,
        2: {"id": rp_id, "name": rp_name if rp_name is not None else rp_id},
        3: {"id": user_id, "name": user_name, "displayName": display_name},
        4: [{"type": "public-key", "alg": -7}],
        7: {"rk": rk},
        8: pin.protocol.authenticate(token, cdh),
        9: pin.version,
    }
    status, val, body = ctap2_call(host, sim, 0x01, cbor_encode(req),
                                   action="approve")
    assert status == 0, hex(status)
    assert_canonical_cbor(body)
    auth = parse_auth_data(val[2])
    assert auth["flags"] == 0x45
    verify_es256(auth["x"], auth["y"], val[2] + cdh, val[3]["sig"])
    return auth, val, cdh


def tap_named_widget(sim, host, name):
    lines = sim.command("CMD:FIND_NAME:" + name, ("CMD:RECT:", "CMD:ERR:"))
    rect = next((l for l in lines if l.startswith("CMD:RECT:")), None)
    assert rect, (name, lines)
    p = rect.split(":")
    x, y = int(p[2]), int(p[3])
    out = sim.command(f"CMD:TAP:{x}:{y}", ("CMD:OK:tap", "CMD:ERR:"))
    host._ingest_lines(out)
    host._ingest_lines(sim.command("CMD:FIDO_STATE", ("CMD:FIDO_STATE:",)))


def test_ctap2_clientpin_pin_spec_and_uv_assertion():
    with FidoSim() as sim:
        host = HidHost(sim)
        pin = ClientPinSession(host, sim, PinProtocolV2())

        status, info, _ = ctap2_call(host, sim, 0x04)
        assert status == 0
        assert info[4]["clientPin"] is False
        assert info[6] == [2, 1]
        assert pin.retries() == (8, False)

        # Unsupported UV-only subcommands and protocol errors.
        for body in ({1: 2, 2: 6}, {1: 2, 2: 7}, {1: 2, 2: 0x20}):
            st, _ = pin.call(body)
            assert st == 0x3E, (body, hex(st))
        st, _ = pin.call({1: 3, 2: 2})
        assert st == 0x02
        st, _ = pin.call({1: 2})
        assert st == 0x14
        st, _, _ = ctap2_call(host, sim, 0x06, b"\xa1")
        assert st in (0x11, 0x12)

        # PIN composition: min 4 code points, max 63 UTF-8 bytes.
        def set_pin_padded(padded64):
            _, ka, shared = pin.key_agreement()
            enc = pin.protocol.encrypt(shared, padded64)
            return pin.call({1: 2, 2: 3, 3: ka, 5: enc,
                             4: pin.protocol.authenticate(shared, enc)})[0]

        assert set_pin_padded(b"abc".ljust(64, b"\0")) == 0x37
        assert set_pin_padded("éüñ".encode("utf-8").ljust(64, b"\0")) == 0x37
        assert set_pin_padded(b"a" * 64) == 0x37
        # Exactly 4 non-ASCII code points (8 bytes) is accepted.
        assert pin.set_pin("éüñé") == 0
        assert pin.set_pin("1234") == 0x33  # PIN already set
        status, info, _ = ctap2_call(host, sim, 0x04)
        assert status == 0 and info[4]["clientPin"] is True

        # Wrong current PIN decrements retries; correct change resets them.
        assert pin.change_pin("0000", "1234") == 0x31
        assert pin.retries() == (7, False)
        assert pin.change_pin("éüñé", "1234") == 0
        assert pin.retries() == (8, False)

        # Legacy getPinToken rejects permissions/rpId parameters.
        _, ka, _ = pin.key_agreement()
        st, _ = pin.call({1: 2, 2: 5, 3: ka, 6: b"\0" * 16, 9: 3})
        assert st == 0x02
        st, _ = pin.call({1: 2, 2: 5, 3: ka, 6: b"\0" * 16, 10: "x"})
        assert st == 0x02

        # Permission validation for getPinUvAuthTokenUsingPinWithPermissions.
        assert pin.call({1: 2, 2: 9, 3: ka, 6: b"\0" * 16})[0] == 0x14
        assert pin.call({1: 2, 2: 9, 3: ka, 6: b"\0" * 16, 9: 0})[0] == 0x02
        for bad_perm in (0x08, 0x10, 0x20):
            st, _ = pin.call({1: 2, 2: 9, 3: ka, 6: b"\0" * 16,
                              9: bad_perm})
            assert st == 0x40, (hex(bad_perm), hex(st))
        # Reserved/unknown permission bits are rejected instead of silently
        # masked into a zero-permission token.
        for bad_perm in (0x40, 0x80, 0x100):
            st, _ = pin.call({1: 2, 2: 9, 3: ka, 6: b"\0" * 16,
                              9: bad_perm})
            assert st == 0x02, (hex(bad_perm), hex(st))
        assert pin.get_token("1234", 0x01)[0] == 0x14  # rpId required for mc
        st, legacy = pin.get_token("1234")
        assert st == 0 and len(legacy) == 32
        assert pin.get_token("0000", 0x03, "example.com")[0] == 0x31
        assert pin.retries() == (7, False)
        # Correct PIN resets retries.
        st, _ = pin.get_token("1234", 0x03, "example.com")
        assert st == 0 and pin.retries() == (8, False)

        # MakeCredential without UV while clientPIN is set -> PUAT_REQUIRED.
        status, _, _ = ctap2_call(
            host, sim, 0x01, make_credential_req(), action=None)
        assert status == 0x36
        # uv=true without built-in UV still rejected with INVALID_OPTION.
        status, _, _ = ctap2_call(
            host, sim, 0x01, make_credential_req(options={"uv": True}),
            action=None)
        assert status == 0x2C

        # Token bound to another RP is rejected; wrong protocol param errors.
        st, other_tok = pin.get_token("1234", 0x01, "other.example")
        assert st == 0
        cdh = hashlib.sha256(b"mc-with-token").digest()
        bad_rp = make_credential_req(
            rp_id="example.com", rp_name="Example RP",
            client_data_hash=cdh,
            pin_uv_param=pin.protocol.authenticate(other_tok, cdh),
            pin_uv_protocol=2)
        status, _, _ = ctap2_call(host, sim, 0x01, bad_rp, action=None)
        assert status == 0x33
        status, _, _ = ctap2_call(
            host, sim, 0x01,
            make_credential_req(pin_uv_param=b"\0" * 32,
                                pin_uv_protocol=1),
            action=None)
        assert status == 0x33

        # MakeCredential with valid token: authData has UP|UV|AT (0x45).
        auth, mc, mc_cdh = make_credential_pin(
            host, sim, pin, rp_id="example.com", rp_name="Example RP",
            user_id=b"u1", user_name="alice", display_name="Alice A")
        assert auth["flags"] == 0x45 and auth["sign_count"] == 0
        # A token is consumed after one UP operation: make a non-resident
        # credential with a token, then reuse that token and expect
        # PIN_AUTH_INVALID without a prompt.
        st, reuse_tok = pin.get_token("1234", 0x01, "example.com")
        assert st == 0
        rcdh = hashlib.sha256(b"reuse-mc").digest()
        rreq = make_credential_req(
            rp_id="example.com", user_id=b"nr", user_name="nonres",
            rk=False, client_data_hash=rcdh,
            pin_uv_param=pin.protocol.authenticate(reuse_tok, rcdh),
            pin_uv_protocol=2)
        status, _, _ = ctap2_call(host, sim, 0x01, rreq, action="approve")
        assert status == 0
        rcdh2 = hashlib.sha256(b"reuse-mc-2").digest()
        reuse_req = make_credential_req(
            rp_id="example.com", user_id=b"nr2", user_name="nonres2",
            rk=False, client_data_hash=rcdh2,
            pin_uv_param=pin.protocol.authenticate(reuse_tok, rcdh2),
            pin_uv_protocol=2)
        assert ctap2_call(host, sim, 0x01, reuse_req, action=None)[0] == 0x33
        assert sim.state()["pending"] == 0

        # GetAssertion with UV token: UP|UV flags and full user entity.
        st, ga_tok = pin.get_token("1234", 0x02, "example.com")
        assert st == 0
        ga_cdh = hashlib.sha256(b"ga-uv").digest()
        ga_req = get_assertion_req(
            "example.com", client_data_hash=ga_cdh,
            pin_uv_param=pin.protocol.authenticate(ga_tok, ga_cdh),
            pin_uv_protocol=2)
        status, ga, body = ctap2_call(host, sim, 0x02, ga_req,
                                      action="approve")
        assert status == 0
        assert_canonical_cbor(body)
        ga_auth = parse_auth_data(ga[2])
        assert ga_auth["flags"] == 0x05 and ga_auth["sign_count"] == 1
        assert ga[4] == {"id": b"u1", "name": "alice",
                         "displayName": "Alice A"}
        verify_es256(auth["x"], auth["y"], ga[2] + ga_cdh, ga[3])
        # Token is consumed after the UP assertion.
        status, _, _ = ctap2_call(host, sim, 0x02, ga_req, action=None)
        assert status == 0x33

        # Preflight assertion (up=false) with UV: flags UV only (0x04),
        # no prompt, counter advances, and token stays usable for the UP op.
        st, pre_tok = pin.get_token("1234", 0x02, "example.com")
        assert st == 0
        pre_cdh = hashlib.sha256(b"ga-uv-pre").digest()
        pre_allow = [{"type": "public-key", "id": auth["cred_id"]}]
        pre = get_assertion_req(
            "example.com", allow=pre_allow, up=False,
            client_data_hash=pre_cdh,
            pin_uv_param=pin.protocol.authenticate(pre_tok, pre_cdh),
            pin_uv_protocol=2)
        status, pga, body = ctap2_call(host, sim, 0x02, pre, action=None)
        assert status == 0
        assert parse_auth_data(pga[2])["flags"] == 0x04
        assert parse_auth_data(pga[2])["sign_count"] == 2
        assert pga[4]["id"] == b"u1"
        assert sim.creds()[0]["sign_count"] == 2
        # Same token may still be used for the UP operation (rolling timer),
        # and consumes after it.
        up_req = get_assertion_req(
            "example.com", client_data_hash=pre_cdh,
            pin_uv_param=pin.protocol.authenticate(pre_tok, pre_cdh),
            pin_uv_protocol=2)
        status, uga, _ = ctap2_call(host, sim, 0x02, up_req,
                                    action="approve")
        assert status == 0
        assert parse_auth_data(uga[2])["flags"] == 0x05
        assert parse_auth_data(uga[2])["sign_count"] == 3

        # An interactive UP-only assertion (no pinUvAuthParam) must not
        # consume an unrelated live pinUvAuthToken.
        st, keep_tok = pin.get_token("1234", 0x01, "example.com")
        assert st == 0
        up_only = get_assertion_req(
            "example.com", client_data_hash=hashlib.sha256(
                b"up-only-assertion").digest())
        status, _, _ = ctap2_call(host, sim, 0x02, up_only,
                                  action="approve")
        assert status == 0
        kcdh = hashlib.sha256(b"token-after-up-only").digest()
        kreq = make_credential_req(
            rp_id="example.com", user_id=b"keep", user_name="keeper",
            rk=False, client_data_hash=kcdh,
            pin_uv_param=pin.protocol.authenticate(keep_tok, kcdh),
            pin_uv_protocol=2)
        status, _, _ = ctap2_call(host, sim, 0x01, kreq, action="approve")
        assert status == 0, hex(status)

        # Changing PIN invalidates outstanding tokens.
        st, old_tok = pin.get_token("1234", 0x02, "example.com")
        assert st == 0
        assert pin.change_pin("1234", "5678") == 0
        cdh3 = hashlib.sha256(b"old-token-after-change").digest()
        req = get_assertion_req(
            "example.com", client_data_hash=cdh3,
            pin_uv_param=pin.protocol.authenticate(old_tok, cdh3),
            pin_uv_protocol=2)
        assert ctap2_call(host, sim, 0x02, req, action=None)[0] == 0x33
        # New PIN works; device vault PIN is unchanged (lock/unlock 123456).
        st, _ = pin.get_token("5678", 0x02, "example.com")
        assert st == 0
        # All three FIDO files are encrypted at rest (no plaintext magic).
        image = open(os.path.join(sim.work_dir, "osm_data.img"), "rb").read()
        assert b"OSMFIDO" not in image
        assert b"OSMFIDOCNT" not in image
        assert b"OSMPIN" not in image
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        assert sim.state()["unlocked"] == 1


def test_clientpin_protocol_one_legacy_flows():
    with FidoSim() as sim:
        host = HidHost(sim)
        pin = ClientPinSession(host, sim, PinProtocolV1())
        assert pin.set_pin("1234") == 0
        st, token = pin.get_token("1234")  # legacy getPinToken (0x05)
        assert st == 0 and len(token) == 32
        cdh = hashlib.sha256(b"proto1-mc").digest()
        req = make_credential_req(
            rp_id="p1.example", user_id=b"u1", user_name="alice",
            client_data_hash=cdh,
            pin_uv_param=pin.protocol.authenticate(token, cdh),
            pin_uv_protocol=1)
        status, val, body = ctap2_call(host, sim, 0x01, req,
                                       action="approve")
        assert status == 0
        assert_canonical_cbor(body)
        auth = parse_auth_data(val[2])
        assert auth["flags"] == 0x45
        verify_es256(auth["x"], auth["y"], val[2] + cdh, val[3]["sig"])

        # getPinToken default permissions mc|ga can be used for assertion
        # without an RP ID; first use binds the RP.
        st, tok = pin.get_token("1234")
        assert st == 0
        ga_cdh = hashlib.sha256(b"proto1-ga").digest()
        ga = get_assertion_req(
            "p1.example", client_data_hash=ga_cdh,
            pin_uv_param=pin.protocol.authenticate(tok, ga_cdh),
            pin_uv_protocol=1)
        status, val, _ = ctap2_call(host, sim, 0x02, ga, action="approve")
        assert status == 0
        assert parse_auth_data(val[2])["flags"] == 0x05
        # A 32-byte protocol-1 signature is invalid (must be 16 bytes).
        st, tok = pin.get_token("1234")
        assert st == 0
        bad = get_assertion_req(
            "p1.example", client_data_hash=ga_cdh,
            pin_uv_param=pin.protocol.authenticate(tok, ga_cdh) + b"\0" * 16,
            pin_uv_protocol=1)
        assert ctap2_call(host, sim, 0x02, bad, action=None)[0] == 0x33
        # changePIN with protocol 1.
        assert pin.change_pin("1234", "5678") == 0
        st, tok = pin.get_token("5678")
        assert st == 0


def test_clientpin_retry_lockout_and_power_cycle_rules():
    work = tempfile.mkdtemp(prefix="osm_fido_pin_lock_")
    sim = FidoSim(work_dir=work)
    try:
        host = HidHost(sim)
        pin = ClientPinSession(host, sim, PinProtocolV2())
        assert pin.set_pin("1234") == 0
        assert pin.retries() == (8, False)

        st, _ = pin.get_token("0000", 0x03, "example.com")
        assert st == 0x31 and pin.retries() == (7, False)
        st, _ = pin.get_token("0000", 0x03, "example.com")
        assert st == 0x31 and pin.retries() == (6, False)
        st, _ = pin.get_token("0000", 0x03, "example.com")
        assert st == 0x34 and pin.retries() == (5, True)
        # PIN_AUTH_BLOCKED takes precedence over a correct PIN until power
        # cycle; retries are not decremented while blocked.
        st, _ = pin.get_token("1234", 0x03, "example.com")
        assert st == 0x34 and pin.retries() == (5, True)
        # getKeyAgreement and getPINRetries remain available while blocked.
        pin.key_agreement()
        # Lock/unlock is not a power cycle: blocked state persists.
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        assert sim.state()["unlocked"] == 0
        assert sim.state()["pin_set"] == 0
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        assert sim.state()["unlocked"] == 1 and sim.state()["pin_set"] == 1
        host = HidHost(sim)
        pin = ClientPinSession(host, sim, PinProtocolV2())
        assert pin.retries() == (5, True)
        assert pin.get_token("1234", 0x03, "example.com")[0] == 0x34
        sim.close(cleanup=False)

        def restart():
            nonlocal sim, host, pin
            sim.close(cleanup=False)
            sim = FidoSim(work_dir=work)
            host = HidHost(sim)
            pin = ClientPinSession(host, sim, PinProtocolV2())

        # Power cycle clears PIN_AUTH_BLOCKED but keeps retry count.
        restart()
        assert pin.retries() == (5, False)
        st, tok = pin.get_token("1234", 0x03, "example.com")
        assert st == 0 and tok is not None
        assert pin.retries() == (8, False)

        # Exhaust retries 8 -> 0 with power cycles needed after each block of
        # three consecutive mismatches.
        st, _ = pin.get_token("0000", 0x03, "example.com")
        assert st == 0x31 and pin.retries() == (7, False)
        st, _ = pin.get_token("0000", 0x03, "example.com")
        assert st == 0x31 and pin.retries() == (6, False)
        st, _ = pin.get_token("0000", 0x03, "example.com")
        assert st == 0x34 and pin.retries() == (5, True)
        restart()
        assert pin.retries() == (5, False)
        st, _ = pin.get_token("0000", 0x03, "example.com")
        assert st == 0x31 and pin.retries() == (4, False)
        st, _ = pin.get_token("0000", 0x03, "example.com")
        assert st == 0x31 and pin.retries() == (3, False)
        st, _ = pin.get_token("0000", 0x03, "example.com")
        assert st == 0x34 and pin.retries() == (2, True)
        restart()
        assert pin.retries() == (2, False)
        st, _ = pin.get_token("0000", 0x03, "example.com")
        assert st == 0x31 and pin.retries() == (1, False)
        st, _ = pin.get_token("0000", 0x03, "example.com")
        assert st == 0x32 and pin.retries() == (0, False)
        # PIN_BLOCKED persists across power cycles and blocks correct PIN,
        # changePIN and token issuance until authenticatorReset.
        assert pin.change_pin("1234", "5678") == 0x32
        restart()
        assert pin.retries() == (0, False)
        st, _ = pin.get_token("1234", 0x03, "example.com")
        assert st == 0x32
        st, _ = pin.get_token("1234")
        assert st == 0x32
        # Never-verified attempt while blocked does not change counter.
        assert pin.retries() == (0, False)
        # Reset (with UP) clears credentials and PIN; retries revert to 8.
        status, _, _ = ctap2_call(host, sim, 0x07, action="approve")
        assert status == 0
        assert pin.retries() == (8, False)
        status, info, _ = ctap2_call(host, sim, 0x04)
        assert status == 0 and info[4]["clientPin"] is False
        assert pin.set_pin("4321") == 0

        # Locked vault denies clientPIN access entirely.
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        host2 = HidHost(sim)
        st, _, _ = ctap2_call(host2, sim, 0x06,
                              cbor_encode({1: 2, 2: 1}))
        assert st == 0x27
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
    finally:
        sim.close(cleanup=True)
        shutil.rmtree(work, ignore_errors=True)


# ---- tests: resident credential management and account selection ----

def cm_call(host, sim, pin, sub, params=None, token=None, cmd=0x0A):
    body = {1: sub}
    if params is not None:
        body[2] = params
    if token is not None:
        msg = bytes([sub])
        if params is not None:
            msg += cbor_encode(params)
        body[3] = pin.version
        body[4] = pin.protocol.authenticate(token, msg)
    status, val, raw = ctap2_call(host, sim, cmd, cbor_encode(body))
    if status == 0 and raw:
        assert_canonical_cbor(raw)
    return status, val, raw


def test_credential_management_enumeration_update_delete_permissions():
    with FidoSim() as sim:
        host = HidHost(sim)
        pin = ClientPinSession(host, sim, PinProtocolV2())
        assert pin.set_pin("1234") == 0
        c1, _, _ = make_credential_pin(
            host, sim, pin, rp_id="example.com", rp_name="Example RP",
            user_id=b"u1", user_name="one", display_name="One Display")
        c2, _, _ = make_credential_pin(
            host, sim, pin, rp_id="example.com", rp_name="Example RP",
            user_id=b"u2", user_name="two", display_name="Two Display")
        c3, _, _ = make_credential_pin(
            host, sim, pin, rp_id="other.example", rp_name="Other RP",
            user_id=b"u3", user_name="three", display_name="Three Display")
        c4, _, _ = make_credential_pin(
            host, sim, pin, rp_id="example.com", rp_name="Example RP",
            user_id=b"u4", user_name="nonres", display_name="Nonres",
            rk=False)
        assert len(sim.creds()) == 4

        st, cm_tok = pin.get_token("1234", 0x04)
        assert st == 0
        st, meta, _ = cm_call(host, sim, pin, 0x01, token=cm_tok)
        assert st == 0 and meta[1] == 3 and meta[2] == 12  # 16 - 4 used

        # Enumerate RPs (2 distinct).
        st, rps0, _ = cm_call(host, sim, pin, 0x02, token=cm_tok)
        assert st == 0 and rps0[5] == 2
        assert rps0[3]["id"] in ("example.com", "other.example")
        assert rps0[4] == hashlib.sha256(rps0[3]["id"].encode()).digest()
        st, rps1, _ = cm_call(host, sim, pin, 0x03)
        assert st == 0 and rps1[3]["id"] in ("example.com", "other.example")
        assert rps1[4] == hashlib.sha256(rps1[3]["id"].encode()).digest()
        assert rps1[3]["id"] != rps0[3]["id"]
        assert cm_call(host, sim, pin, 0x03)[0] == 0x30

        # Stateful enumeration is bound to the originating channel: another
        # channel gets NOT_ALLOWED without consuming the original state.
        st, first_rp, _ = cm_call(host, sim, pin, 0x02, token=cm_tok)
        assert st == 0 and first_rp[5] == 2
        other = HidHost(sim)
        assert cm_call(other, sim, pin, 0x03)[0] == 0x30
        st, second_rp, _ = cm_call(host, sim, pin, 0x03)
        assert st == 0 and second_rp[3]["id"] != first_rp[3]["id"]
        # A new token invalidates / restarts enumeration state.
        st, cm_tok = pin.get_token("1234", 0x04)
        assert st == 0
        st, _, _ = cm_call(host, sim, pin, 0x03)
        assert st == 0x30

        # Enumerate credentials for example.com: two discoverable only.
        ex_hash = hashlib.sha256(b"example.com").digest()
        st, cfirst, _ = cm_call(host, sim, pin, 0x04,
                                {1: ex_hash}, token=cm_tok)
        assert st == 0 and cfirst[9] == 2
        assert cfirst[7]["type"] == "public-key"
        assert cfirst[6]["id"] in (b"u1", b"u2")
        assert "name" in cfirst[6] and "displayName" in cfirst[6]
        assert cfirst[8][3] == -7 and cfirst[8][-1] == 1
        st, csecond, _ = cm_call(host, sim, pin, 0x05)
        assert st == 0 and csecond[6]["id"] in (b"u1", b"u2")
        assert csecond[6]["id"] != cfirst[6]["id"]
        assert csecond[6].get("displayName") is not None
        assert cm_call(host, sim, pin, 0x05)[0] == 0x30
        # Public key matches the stored credential.
        all_creds = {c["cred_id"]: c for c in sim.creds()}
        for entry in (cfirst, csecond):
            pub = all_creds[entry[7]["id"]]["pubkey"]
            assert entry[8][-2] == pub[:32] and entry[8][-3] == pub[32:]

        # updateUserInformation updates name/display and persists/validates.
        st, cm_tok = pin.get_token("1234", 0x04)
        assert st == 0
        upd = {2: {"id": c1["cred_id"], "type": "public-key"},
               3: {"id": b"u1", "name": "uno", "displayName": "Uno Display"}}
        st, _, _ = cm_call(host, sim, pin, 0x07, upd, token=cm_tok)
        assert st == 0
        creds = {c["cred_id"]: c for c in sim.creds()}
        assert creds[c1["cred_id"]]["user_name"] == "uno"
        assert creds[c1["cred_id"]]["user_display"] == "Uno Display"
        bad_uid = {2: {"id": c1["cred_id"], "type": "public-key"},
                   3: {"id": b"other", "name": "x"}}
        assert cm_call(host, sim, pin, 0x07, bad_uid,
                       token=cm_tok)[0] == 0x02
        missing_user = {2: {"id": c1["cred_id"], "type": "public-key"}}
        assert cm_call(host, sim, pin, 0x07, missing_user,
                       token=cm_tok)[0] == 0x14
        missing_cred = {3: {"id": b"u1", "name": "x"}}
        assert cm_call(host, sim, pin, 0x07, missing_cred,
                       token=cm_tok)[0] == 0x14
        nonres_upd = {
            2: {"id": c4["cred_id"], "type": "public-key"},
            3: {"id": b"u4", "name": "changed"},
        }
        assert cm_call(host, sim, pin, 0x07, nonres_upd,
                       token=cm_tok)[0] == 0x2E
        # Wrong pinUvAuthParam for valid token.
        body = {1: 0x06,
                2: {2: {"id": c1["cred_id"], "type": "public-key"}},
                3: pin.version, 4: b"\0" * 32}
        assert ctap2_call(host, sim, 0x0A, cbor_encode(body))[0] == 0x33

        # deleteCredential: requires auth, resident credential only.
        assert cm_call(host, sim, pin, 0x06,
                       {2: {"id": c1["cred_id"],
                            "type": "public-key"}})[0] == 0x36
        st, _, _ = cm_call(host, sim, pin, 0x06,
                           {2: {"id": c1["cred_id"],
                                "type": "public-key"}}, token=cm_tok)
        assert st == 0
        assert c1["cred_id"] not in {c["cred_id"] for c in sim.creds()}
        assert cm_call(host, sim, pin, 0x06,
                       {2: {"id": c1["cred_id"],
                            "type": "public-key"}}, token=cm_tok)[0] == 0x2E
        # Non-resident credential is not managed by CTAP2 credential mgmt.
        assert cm_call(host, sim, pin, 0x06,
                       {2: {"id": c4["cred_id"],
                            "type": "public-key"}}, token=cm_tok)[0] == 0x2E
        assert c4["cred_id"] in {c["cred_id"] for c in sim.creds()}

        # Default getPinToken token (mc|ga) has no cm permission.
        st, default_tok = pin.get_token("1234")
        assert st == 0
        assert cm_call(host, sim, pin, 0x01, token=default_tok)[0] == 0x33
        # Unsupported command 0x41 returns INVALID_COMMAND.
        assert cm_call(host, sim, pin, 0x01, token=default_tok,
                       cmd=0x41)[0] == 0x01

        # RP-restricted cm token (other.example) cannot access example.com
        # credentials or global metadata.
        st, other_tok = pin.get_token("1234", 0x04, "other.example")
        assert st == 0
        assert cm_call(host, sim, pin, 0x01, token=other_tok)[0] == 0x33
        assert cm_call(host, sim, pin, 0x04, {1: ex_hash},
                       token=other_tok)[0] == 0x33
        st, _, _ = cm_call(host, sim, pin, 0x04,
                           {1: hashlib.sha256(b"other.example").digest()},
                           token=other_tok)
        assert st == 0
        assert cm_call(host, sim, pin, 0x06,
                       {2: {"id": c2["cred_id"],
                            "type": "public-key"}}, token=other_tok)[0] == 0x33
        # Update c3 metadata to test persistence across lock/unlock.
        st, other_tok = pin.get_token("1234", 0x04, "other.example")
        assert st == 0
        updc3 = {2: {"id": c3["cred_id"], "type": "public-key"},
                 3: {"id": b"u3", "name": "trois"}}
        assert cm_call(host, sim, pin, 0x07, updc3,
                       token=other_tok)[0] == 0

        # Locked-vault denial for clientPIN, credentialManagement and CTAP2.
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        locked = HidHost(sim)
        assert ctap2_call(locked, sim, 0x04)[0] == 0
        assert ctap2_call(locked, sim, 0x06,
                          cbor_encode({1: 2, 2: 1}))[0] == 0x27
        assert ctap2_call(locked, sim, 0x0A,
                          cbor_encode({1: 1, 3: 2,
                                       4: b"\0" * 32}))[0] == 0x27
        assert ctap2_call(
            locked, sim, 0x01, make_credential_req(), action=None)[0] == 0x27
        assert ctap2_call(
            locked, sim, 0x02, get_assertion_req("example.com"),
            action=None)[0] == 0x27
        assert ctap2_call(locked, sim, 0x07, action=None)[0] == 0x27

        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        unlocked = HidHost(sim)
        pin = ClientPinSession(unlocked, sim, PinProtocolV2())
        assert pin.retries() == (8, False)
        creds = {c["cred_id"]: c for c in sim.creds()}
        assert c3["cred_id"] in creds and creds[c3["cred_id"]]["user_name"] == "trois"
        assert c1["cred_id"] not in creds


def test_account_picker_selection_cancel_and_allowlist():
    with FidoSim() as sim:
        host = HidHost(sim)
        pin = ClientPinSession(host, sim, PinProtocolV2())
        assert pin.set_pin("1234") == 0
        users = [("first", b"u1", "First Display"),
                 ("middle", b"u2", "Middle Display"),
                 ("last", b"u3", "Last Display")]
        for name, uid, disp in users:
            make_credential_pin(host, sim, pin, rp_id="picker.example",
                                rp_name="Picker RP", user_id=uid,
                                user_name=name, display_name=disp)

        # GetAssertion without allowList with PIN set -> on-device picker.
        st, tok = pin.get_token("1234", 0x02, "picker.example")
        assert st == 0
        cdh = hashlib.sha256(b"picker-ga").digest()
        ga = get_assertion_req(
            "picker.example", client_data_hash=cdh,
            pin_uv_param=pin.protocol.authenticate(tok, cdh),
            pin_uv_protocol=2)
        host.send(0x90, b"\x02" + ga)
        time.sleep(0.03)
        assert sim.state()["pending"] == 1
        for i in range(3):
            lines = sim.command(f"CMD:FIND_NAME:fido_picker_row:{i}",
                                ("CMD:RECT:", "CMD:ERR:"))
            assert any(l.startswith("CMD:RECT:") for l in lines), lines
        lines = sim.command("CMD:FIND_NAME:fido_approve_btn",
                            ("CMD:RECT:", "CMD:ERR:"))
        assert any(l.startswith("CMD:ERR:") for l in lines)
        lines = sim.command("CMD:TEXT:fido_picker_rp", ("CMD:TEXT:",))
        assert any(l.endswith("picker.example") for l in lines), lines
        labels = []
        for i in range(3):
            lines = sim.command(f"CMD:TEXT:fido_picker_label:{i}",
                                ("CMD:TEXT:",))
            labels.append([l for l in lines if l.startswith("CMD:TEXT:")][0])
        assert any("first" in l for l in labels)
        assert any("middle" in l for l in labels)
        assert any("last" in l for l in labels)
        sim.command("CMD:SCREENSHOT:fido_picker",
                    ("CMD:OK:screenshot:", "CMD:ERR:"))
        tap_named_widget(sim, host, "fido_picker_row:1")
        msg = host.wait(lambda m: m[0] == host.cid and m[1] in (0x90, 0xBF))
        assert msg[1] == 0x90 and msg[2][0] == 0
        val = assert_canonical_cbor(msg[2][1:])
        assert "numberOfCredentials" not in val and 5 not in val
        assert val.get(6) is True  # userSelected
        assert val[4] == {"id": b"u2", "name": "middle",
                          "displayName": "Middle Display"}
        assert parse_auth_data(val[2])["flags"] == 0x05
        creds = {c["cred_id"]: c for c in sim.creds()}
        mid = next(c for c in creds.values() if c["user_id"] == b"u2")
        assert val[1]["id"] == mid["cred_id"]
        verify_es256(mid["pubkey"][:32], mid["pubkey"][32:],
                     val[2] + cdh, val[3])
        assert mid["sign_count"] == 1
        assert next(c for c in creds.values()
                    if c["user_id"] == b"u1")["sign_count"] == 0
        assert next(c for c in creds.values()
                    if c["user_id"] == b"u3")["sign_count"] == 0

        # Cancel returns OPERATION_DENIED without signing or prompting a
        # second time.
        st, tok = pin.get_token("1234", 0x02, "picker.example")
        assert st == 0
        ga2 = get_assertion_req(
            "picker.example", client_data_hash=cdh,
            pin_uv_param=pin.protocol.authenticate(tok, cdh),
            pin_uv_protocol=2)
        host.send(0x90, b"\x02" + ga2)
        time.sleep(0.03)
        tap_named_widget(sim, host, "fido_picker_cancel_btn")
        msg = host.wait(lambda m: m[0] == host.cid and m[1] in (0x90, 0xBF))
        assert msg[1] == 0x90 and msg[2] == b"\x27"
        assert sim.state()["pending"] == 0
        assert next(c for c in sim.creds()
                    if c["user_id"] == b"u2")["sign_count"] == 1

        # allowList with multiple matching credentials does not show picker,
        # has no userSelected/numberOfCredentials, and returns one assertion.
        st, tok = pin.get_token("1234", 0x02, "picker.example")
        assert st == 0
        allow = [{"type": "public-key",
                  "id": next(c["cred_id"] for c in sim.creds()
                             if c["user_id"] == b"u1")},
                 {"type": "public-key",
                  "id": next(c["cred_id"] for c in sim.creds()
                             if c["user_id"] == b"u3")}]
        ga3 = get_assertion_req(
            "picker.example", allow=allow, client_data_hash=cdh,
            pin_uv_param=pin.protocol.authenticate(tok, cdh),
            pin_uv_protocol=2)
        host.send(0x90, b"\x02" + ga3)
        time.sleep(0.03)
        lines = sim.command("CMD:FIND_NAME:fido_approve_btn",
                            ("CMD:RECT:", "CMD:ERR:"))
        assert any(l.startswith("CMD:RECT:") for l in lines)
        assert not sim_has_widget(sim, "fido_picker_row:0")
        host._ingest_lines(sim.command("CMD:FIDO_UP:approve",
                                       ("CMD:OK:fido_up:approve", "CMD:ERR:")))
        host._ingest_lines(sim.command("CMD:FIDO_STATE", ("CMD:FIDO_STATE:",)))
        msg = host.wait(lambda m: m[0] == host.cid and m[1] == 0x90)
        assert msg[2][0] == 0
        val = cbor_decode(msg[2][1:])
        assert 5 not in val and 6 not in val
        assert val[1]["id"] in (allow[0]["id"], allow[1]["id"])
        assert val[4]["id"] in (b"u1", b"u3")


def sim_has_widget(sim, name):
    lines = sim.command("CMD:FIND_NAME:" + name, ("CMD:RECT:", "CMD:ERR:"))
    return any(l.startswith("CMD:RECT:") for l in lines)


def test_account_picker_timeout():
    with FidoSim(env_extra={"OSM_FIDO_UP_TIMEOUT_MS": "500"}) as sim:
        host = HidHost(sim)
        pin = ClientPinSession(host, sim, PinProtocolV2())
        assert pin.set_pin("1234") == 0
        for name, uid in (("a", b"ua"), ("b", b"ub")):
            make_credential_pin(host, sim, pin, rp_id="timeout.example",
                                user_id=uid, user_name=name)
        st, tok = pin.get_token("1234", 0x02, "timeout.example")
        assert st == 0
        cdh = hashlib.sha256(b"picker-timeout").digest()
        ga = get_assertion_req(
            "timeout.example", client_data_hash=cdh,
            pin_uv_param=pin.protocol.authenticate(tok, cdh),
            pin_uv_protocol=2)
        host.send(0x90, b"\x02" + ga)
        msg = host.wait(lambda m: m[0] == host.cid and m[1] in (0x90, 0xBF),
                        timeout=2.0)
        assert msg[1] == 0x90 and msg[2] == b"\x2f"
        assert sim.state()["pending"] == 0
        assert all(c["sign_count"] == 0 for c in sim.creds())
        assert not sim_has_widget(sim, "fido_picker_row:0")


# ---- tests: counter-store wear separation and corrupt files ----

def test_counter_store_separation_wear_and_persistence():
    work = tempfile.mkdtemp(prefix="osm_fido_counters_")
    sim = FidoSim(work_dir=work)
    try:
        host = HidHost(sim)
        auth, _ = make_credential(host, sim, rp_id="wear.example",
                                  user_id=b"w", user_name="wear", rk=True)
        st = sim.state()
        assert st["cred_writes"] == 1 and st["counter_writes"] == 1
        allow = [{"type": "public-key", "id": auth["cred_id"]}]
        for expected in (1, 2, 3):
            status, ga, _ = ctap2_call(
                host, sim, 0x02,
                get_assertion_req("wear.example", allow=allow),
                action="approve")
            assert status == 0
            assert parse_auth_data(ga[2])["sign_count"] == expected
            st = sim.state()
            # Assertions update only the small counter file.
            assert st["cred_writes"] == 1
            assert st["counter_writes"] == 1 + expected
        assert sim.creds()[0]["sign_count"] == 3

        # Preflight up=false also updates only the counter file.
        status, ga, _ = ctap2_call(
            host, sim, 0x02,
            get_assertion_req("wear.example", allow=allow, up=False),
            action=None)
        assert status == 0 and parse_auth_data(ga[2])["sign_count"] == 4
        st = sim.state()
        assert st["cred_writes"] == 1 and st["counter_writes"] == 5

        # Lock wipes FIDO RAM; unlock reloads credentials/counters/PIN state.
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        st = sim.state()
        assert st["unlocked"] == 0 and st["creds"] == 0 and st["pin_set"] == 0
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        assert sim.creds()[0]["sign_count"] == 4
        host = HidHost(sim)
        status, ga, _ = ctap2_call(
            host, sim, 0x02,
            get_assertion_req("wear.example", allow=allow),
            action="approve")
        assert status == 0 and parse_auth_data(ga[2])["sign_count"] == 5
        sim.close(cleanup=False)

        # Restart: counter persisted; credential file was not rewritten by
        # assertions (stats restart at 0 per process).
        sim = FidoSim(work_dir=work)
        creds = sim.creds()
        assert len(creds) == 1 and creds[0]["sign_count"] == 5
        host = HidHost(sim)
        allow = [{"type": "public-key", "id": creds[0]["cred_id"]}]
        status, ga, _ = ctap2_call(
            host, sim, 0x02,
            get_assertion_req("wear.example", allow=allow),
            action="approve")
        assert status == 0 and parse_auth_data(ga[2])["sign_count"] == 6
        verify_es256(creds[0]["pubkey"][:32], creds[0]["pubkey"][32:],
                     ga[2] + bytes(range(32)), ga[3])
        st = sim.state()
        assert st["cred_writes"] == 0 and st["counter_writes"] == 1
    finally:
        sim.close(cleanup=True)
        shutil.rmtree(work, ignore_errors=True)


def test_pin_save_failure_is_storage_fault_not_blocked():
    with FidoSim() as sim:
        host = HidHost(sim)
        pin = ClientPinSession(host, sim, PinProtocolV2())
        assert pin.set_pin("1234") == 0
        lines = sim.command(
            "CMD:TEST_FAIL_STORAGE:data_fido_pin.dat:write:io",
            ("CMD:OK:", "CMD:ERR:"))
        assert any(l.startswith("CMD:OK:") for l in lines), lines
        # Failed persistence restores the previous counter and reports
        # PROCESSING rather than pretending retries hit zero.
        st, _ = pin.get_token("0000", 0x03, "example.com")
        assert st == 0x21
        st, val, _ = ctap2_call(host, sim, 0x04)
        assert st == 0 and val[4]["clientPin"] is True
        assert pin.retries() == (8, False)
        state = sim.state()
        assert state["storage_error"] == 0
        # Lock/unlock reloads the PIN state, clearing the transient storage
        # fault; the unpersisted mismatch did not consume a retry.
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        host = HidHost(sim)
        pin = ClientPinSession(host, sim, PinProtocolV2())
        assert pin.retries() == (8, False)
        assert pin.change_pin("0000", "1234") == 0x31
        assert pin.retries() == (7, False)
        assert pin.change_pin("1234", "5678") == 0
        assert pin.retries() == (8, False)


def test_missing_counter_file_fails_closed():
    work = tempfile.mkdtemp(prefix="osm_fido_missing_counters_")
    sim = FidoSim(work_dir=work)
    try:
        host = HidHost(sim)
        auth, _ = make_credential(host, sim, rp_id="counter.example",
                                  user_id=b"counter", user_name="counter",
                                  rk=True)
        assert sim.state()["cred_writes"] == 1

        # Assertions advance only the separate counter file and its write
        # count; they must not rewrite the credential snapshot.
        before_assert = sim.state()
        host = HidHost(sim)
        allow = [{"type": "public-key", "id": auth["cred_id"]}]
        status, ga, _ = ctap2_call(
            host, sim, 0x02, get_assertion_req("counter.example", allow=allow),
            action="approve")
        assert status == 0 and parse_auth_data(ga[2])["sign_count"] == 1
        st = sim.state()
        assert st["cred_writes"] == before_assert["cred_writes"], st
        assert st["counter_writes"] > before_assert["counter_writes"], st

        # Once credentials exist the separate counter file is mandatory;
        # deleting it fails closed to protect monotonic signature counters.
        lines = sim.command("CMD:TEST_FIDO_REMOVE_COUNTERS",
                            ("CMD:OK:", "CMD:ERR:"))
        assert any(l.startswith("CMD:OK:") for l in lines), lines
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        st = sim.state()
        assert st["unlocked"] == 0 and st["creds"] == 0, st
        lines = sim.command("CMD:RECOVERY_STATE", ("CMD:RECOVERY:",))
        assert any("available=1" in l and "storage=1" in l for l in lines), lines
    finally:
        sim.close(cleanup=True)
        shutil.rmtree(work, ignore_errors=True)


def test_missing_credentials_with_counters_fails_closed():
    # Partial storage loss: data_fido.dat vanished while the counter file still
    # records a credential. That is corruption (not a first-run empty store).
    work = tempfile.mkdtemp(prefix="osm_fido_missing_creds_")
    sim = None
    try:
        sim = FidoSim(work_dir=work)
        host = HidHost(sim)
        auth, _ = make_credential(host, sim, rp_id="lost.example",
                                  user_id=b"lost", user_name="lost",
                                  rk=True)
        allow = [{"type": "public-key", "id": auth["cred_id"]}]
        status, ga, _ = ctap2_call(
            host, sim, 0x02,
            get_assertion_req("lost.example", allow=allow), action="approve")
        assert status == 0 and parse_auth_data(ga[2])["sign_count"] == 1
        lines = sim.command("CMD:TEST_FIDO_REMOVE_CREDENTIALS",
                            ("CMD:OK:", "CMD:ERR:"))
        assert any(l.startswith("CMD:OK:") for l in lines), lines
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        st = sim.state()
        assert st["unlocked"] == 0 and st["creds"] == 0, st
        lines = sim.command("CMD:RECOVERY_STATE", ("CMD:RECOVERY:",))
        assert any("available=1" in l and "storage=1" in l for l in lines), lines
    finally:
        if sim:
            sim.close(cleanup=True)
        shutil.rmtree(work, ignore_errors=True)

    # A missing credential file with an absent or header-only counter file is
    # the legitimate empty state (first unlock / interrupted first save).
    work2 = tempfile.mkdtemp(prefix="osm_fido_empty_creds_")
    sim2 = None
    try:
        sim2 = FidoSim(work_dir=work2)
        header = base64.urlsafe_b64encode(b"OSMFIDOCNT 1\n").decode().rstrip("=")
        lines = sim2.command(
            f"CMD:TEST_WRITE_VAULT:data_fido_counters.dat:{header}",
            ("CMD:OK:", "CMD:ERR:"))
        assert any(l.startswith("CMD:OK:") for l in lines), lines
        sim2.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        sim2.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        st = sim2.state()
        assert st["unlocked"] == 1 and st["creds"] == 0, st
        assert st["storage_error"] == 0
    finally:
        if sim2:
            sim2.close(cleanup=True)
        shutil.rmtree(work2, ignore_errors=True)


def test_corrupt_pin_and_counter_files_fail_closed():
    # Corrupt counter file -> locked-out fail-closed load/recovery.
    work = tempfile.mkdtemp(prefix="osm_fido_badcnt_")
    sim = FidoSim(work_dir=work)
    try:
        host = HidHost(sim)
        make_credential(host, sim, rp_id="bad.example", rk=True)
        lines = sim.command("CMD:TEST_CORRUPT:data_fido_counters.dat",
                            ("CMD:OK:", "CMD:ERR:"))
        assert any(l.startswith("CMD:OK:") for l in lines), lines
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        st = sim.state()
        assert st["unlocked"] == 0 and st["creds"] == 0
        lines = sim.command("CMD:RECOVERY_STATE", ("CMD:RECOVERY:",))
        assert any("available=1" in l and "storage=1" in l for l in lines), lines
        sim.close(cleanup=False)
        sim2 = FidoSim(work_dir=work)
        try:
            assert sim2.state()["unlocked"] == 0
            lines = sim2.command("CMD:RECOVERY_STATE", ("CMD:RECOVERY:",))
            assert any("available=1" in l for l in lines), lines
            locked_host = HidHost(sim2)
            assert ctap2_call(locked_host, sim2, 0x06,
                              cbor_encode({1: 2, 2: 1}))[0] == 0x27
            assert ctap2_call(
                locked_host, sim2, 0x0A,
                cbor_encode({1: 1, 3: 2, 4: b"\0" * 32}))[0] == 0x27
        finally:
            sim2.close(cleanup=True)
    finally:
        sim.close(cleanup=True)
        shutil.rmtree(work, ignore_errors=True)

    # Corrupt PIN file -> fail closed even with no credentials.
    work2 = tempfile.mkdtemp(prefix="osm_fido_badpin_")
    sim = FidoSim(work_dir=work2)
    try:
        host = HidHost(sim)
        pin = ClientPinSession(host, sim, PinProtocolV2())
        assert pin.set_pin("1234") == 0
        lines = sim.command("CMD:TEST_CORRUPT:data_fido_pin.dat",
                            ("CMD:OK:", "CMD:ERR:"))
        assert any(l.startswith("CMD:OK:") for l in lines), lines
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        st = sim.state()
        assert st["unlocked"] == 0 and st["pin_set"] == 0
        lines = sim.command("CMD:RECOVERY_STATE", ("CMD:RECOVERY:",))
        assert any("available=1" in l and "storage=1" in l for l in lines), lines
        sim.close(cleanup=False)
        sim2 = FidoSim(work_dir=work2)
        try:
            assert sim2.state()["unlocked"] == 0
            lines = sim2.command("CMD:RECOVERY_STATE", ("CMD:RECOVERY:",))
            assert any("available=1" in l and "storage=1" in l
                       for l in lines), lines
        finally:
            sim2.close(cleanup=True)
    finally:
        sim.close(cleanup=True)
        shutil.rmtree(work2, ignore_errors=True)


def test_ui_security_key_pin_credentials_delete_and_reset():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from osm_touch_helpers import start_ready, unlock_via_ui
    work = tempfile.mkdtemp(prefix="osm_fido_ui_depth_")
    o = None

    def ui_fido_state():
        o.p.stdin.write(b"CMD:FIDO_STATE\n")
        o.p.stdin.flush()
        lines = o._read_until(
            lambda s: s.startswith("CMD:FIDO_STATE:"), timeout=2.0)
        for line in lines:
            if line.startswith("CMD:FIDO_STATE:"):
                out = {}
                for kv in line.split(":", 2)[2].split(","):
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        out[k] = int(v)
                return out
        raise AssertionError(("no FIDO state", lines))

    class UiHid:
        def __init__(self, touch):
            self.o = touch
            self.msgs = []
            lines = self.o.cmd("CMD:FIDO_HID:" + hid_packets(
                0xFFFFFFFF, 0x86, b"12345678")[0].hex())
            self._ingest(lines)
            msg = self._take(lambda m: m[1] == 0x86)
            assert msg, self.msgs
            self.cid = struct.unpack(">I", msg[2][8:12])[0]

        def _ingest(self, lines):
            self.msgs.extend(decode_hid_messages(
                extract_prefixed(lines, "CMD:FIDO_HID_OUT:")))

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

        def send(self, cmd, data):
            for pkt in hid_packets(self.cid, 0x90, bytes([cmd]) + data):
                lines = self.o.cmd("CMD:FIDO_HID:" + pkt.hex())
                self._ingest(lines)

        def wait_resp(self, timeout=3.0):
            deadline = time.time() + timeout
            while time.time() < deadline:
                msg = self._take(lambda m: m[0] == self.cid and
                                 m[1] in (0x90, 0xBF))
                if msg:
                    return msg
                self._drain()
                time.sleep(0.02)
            raise AssertionError(("UI HID response timeout", self.msgs))

        def call(self, cmd, payload, approve=False):
            self.send(cmd, payload)
            if approve:
                time.sleep(0.03)
                r = self.o.find("fido_approve_btn", name_only=True)
                assert r, "FIDO approve prompt not visible"
                lines = self.o.tap(r["cx"], r["cy"])
                self._ingest(lines)
            msg = self.wait_resp()
            assert msg[1] == 0x90, msg[2].hex()
            data = msg[2]
            body = data[1:]
            return data[0], (cbor_decode(body) if body else None), body

        def cp(self, body):
            return self.call(0x06, cbor_encode(body))

    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False,
                        open_contacts=False)
        o.tap_obj("home_app_security_key")
        o.wait_for(lambda: o.ui_state().get("screen") == "FIDO",
                   desc="FIDO screen")
        assert o.text("fido_counts") == "Stored credentials: 0 / 16 (16 free)"
        assert o.text("fido_empty") == "No stored credentials."
        assert "Not set" in (o.text("fido_pin_status") or "")
        assert o.text("fido_transport") is not None and \
            "BLE" in o.text("fido_transport")

        # On-device FIDO PIN setup (independent from the vault PIN 123456).
        o.tap_obj("fido_pin_btn")
        assert o.ui_state()["modals"] == "1"
        o.open_textarea("fido_pin_new_input")
        o.type_text("1234")
        o.open_textarea("fido_pin_confirm_input")
        o.type_text("9999")
        o.tap_obj("fido_pin_save_btn")
        assert "do not match" in (o.text("fido_pin_error") or "")
        o.open_textarea("fido_pin_confirm_input")
        o.backspace(4)
        o.type_text("1234")
        o.tap_obj("fido_pin_save_btn")
        o.wait_for(lambda: o.find("fido_pin_save_btn", name_only=True) is None,
                   desc="pin modal closed")
        assert "Set. 8 PIN retries remaining" in (o.text("fido_pin_status") or "")
        assert ui_fido_state()["pin_set"] == 1
        o.screenshot("fido_depth_01_pin_set")

        # Host-side CTAP2 clientPIN + credential creation on the same input.
        hid = UiHid(o)
        proto = PinProtocolV2()

        def pin_token(perms, rpid=None):
            st, val, _ = hid.cp({1: 2, 2: 2})
            assert st == 0, hex(st)
            ka, shared = proto.encapsulate(val[1])
            body = {1: 2, 2: 9, 3: ka,
                    6: proto.encrypt(shared, pin_hash("1234")),
                    9: perms}
            if rpid is not None:
                body[10] = rpid
            st, val, _ = hid.cp(body)
            assert st == 0, hex(st)
            return proto.decrypt(shared, val[2])

        def make_cred(rp, rp_name, user, uid, disp, rk=True):
            tok = pin_token(0x01, rp)
            cdh = hashlib.sha256((rp + "|" + user).encode()).digest()
            req = {
                1: cdh,
                2: {"id": rp, "name": rp_name},
                3: {"id": uid, "name": user, "displayName": disp},
                4: [{"type": "public-key", "alg": -7}],
                7: {"rk": rk},
                8: proto.authenticate(tok, cdh),
                9: 2,
            }
            st, val, _ = hid.call(0x01, cbor_encode(req), approve=True)
            assert st == 0, hex(st)
            return parse_auth_data(val[2])["cred_id"]

        make_cred("example.com", "Example RP", "alice", b"u1", "Alice A")
        bob_cid = make_cred("other.example", "Other RP", "bob", b"u2",
                            "Bob B")
        make_cred("example.com", "Example RP", "carol", b"u3", "Carol C",
                  rk=False)
        o.wait_for(lambda: o.find("fido_cred_row:2", name_only=True),
                   desc="credential rows rendered")
        assert o.text("fido_counts") == "Stored credentials: 3 / 16 (13 free)"
        assert o.text("fido_cred_list_title") == "Stored credentials (3)"
        assert o.text("fido_cred_rp:0") == "example.com"
        assert o.text("fido_cred_rpname:0") == "Example RP"
        assert o.text("fido_cred_user:0") == "alice - Alice A"
        assert o.text("fido_cred_badge:0") == "Resident"
        assert o.text("fido_cred_badge:2") == "Non-resident"
        o.screenshot("fido_depth_02_credential_list")

        # Individual delete requires confirmation; cancel keeps the row.
        o.tap_obj_scroll("fido_cred_delete:0")
        assert o.ui_state()["modals"] == "1"
        assert "example.com" in (o.text("fido_delete_text") or "")
        o.tap_obj("fido_delete_cancel_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "0", desc="delete cancel")
        assert o.find("fido_cred_row:0", name_only=True)
        o.tap_obj_scroll("fido_cred_delete:0")
        assert any(l.startswith("CMD:OK:test_fail_storage") for l in
                   o.cmd("CMD:TEST_FAIL_STORAGE:data_fido.dat:write:io"))
        o.tap_obj("fido_delete_confirm_btn")
        o.wait_for(lambda: "Could not delete" in
                   (o.text("fido_delete_error") or ""),
                   desc="delete failure message")
        assert o.find("fido_cred_row:0", name_only=True)
        assert "3 / 16" in (o.text("fido_counts") or "")
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        # The failed attempt keeps the delete target so confirming retries it.
        o.tap_obj("fido_delete_confirm_btn")
        o.wait_for(lambda: o.find("fido_cred_row:0", name_only=True) is None,
                   desc="row deleted on retry")
        o.wait_for(lambda: o.text("fido_counts") ==
                   "Stored credentials: 2 / 16 (14 free)",
                   desc="counts after delete")
        st = ui_fido_state()
        assert st["creds"] == 2 and st["resident"] == 1
        assert o.text("fido_cred_user:1") == "bob - Bob B"
        assert o.text("fido_cred_user:2") == "carol - Carol C"

        # Open the delete modal for bob, then remove bob from the host via
        # credential management while the modal is open: the UI refresh must
        # immediately update counts/list and close the now-stale modal.
        o.tap_obj_scroll("fido_cred_delete:1")
        assert o.ui_state()["modals"] == "1"
        assert "other.example" in (o.text("fido_delete_text") or "")
        cm_token = pin_token(0x04)
        cm_params = {2: {"id": bob_cid, "type": "public-key"}}
        cm_msg = bytes([0x06]) + cbor_encode(cm_params)
        cm_body = {1: 0x06, 2: cm_params, 3: 2,
                   4: proto.authenticate(cm_token, cm_msg)}
        st, _, _ = hid.call(0x0A, cbor_encode(cm_body))
        assert st == 0, hex(st)
        o.wait_for(lambda: o.text("fido_counts") ==
                   "Stored credentials: 1 / 16 (15 free)",
                   desc="CM delete refreshed UI")
        o.wait_for(lambda: o.ui_state()["modals"] == "0",
                   desc="stale delete modal closed after CM delete")
        assert o.find("fido_cred_row:1", name_only=True) is None
        assert o.find("fido_cred_row:2", name_only=True)
        assert o.text("fido_cred_user:2") == "carol - Carol C"

        # A blank/short Current field is a local input error, not a wrong PIN
        # attempt: reject it without consuming a retry.
        o.tap_obj_scroll("fido_pin_btn")
        o.open_textarea("fido_pin_current_input")
        o.type_text("12")
        o.open_textarea("fido_pin_new_input")
        o.type_text("5678")
        o.open_textarea("fido_pin_confirm_input")
        o.type_text("5678")
        o.tap_obj("fido_pin_save_btn")
        assert "PIN must be 4-63 UTF-8 bytes" in \
            (o.text("fido_pin_error") or "")
        assert ui_fido_state()["pin_retries"] == 8
        o.tap_obj("fido_pin_cancel_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "0", desc="short pin cancel")

        # On-device change PIN: wrong current decrements retries, then a
        # correct change updates the PIN and resets retries.
        o.tap_obj_scroll("fido_pin_btn")
        o.open_textarea("fido_pin_current_input")
        o.type_text("0000")
        o.open_textarea("fido_pin_new_input")
        o.type_text("5678")
        o.open_textarea("fido_pin_confirm_input")
        o.type_text("5678")
        o.tap_obj("fido_pin_save_btn")
        assert "Incorrect current FIDO PIN (7 retries left)" in \
            (o.text("fido_pin_error") or "")
        assert ui_fido_state()["pin_retries"] == 7
        assert "7 PIN retries remaining" in \
            (o.text("fido_pin_status") or "")
        o.tap_obj("fido_pin_cancel_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "0", desc="pin cancel")

        o.tap_obj_scroll("fido_pin_btn")
        o.open_textarea("fido_pin_current_input")
        o.type_text("1234")
        o.open_textarea("fido_pin_new_input")
        o.type_text("5678")
        o.open_textarea("fido_pin_confirm_input")
        o.type_text("5678")
        o.tap_obj("fido_pin_save_btn")
        o.wait_for(lambda: o.find("fido_pin_save_btn", name_only=True) is None,
                   desc="pin changed")
        st = ui_fido_state()
        assert st["pin_set"] == 1 and st["pin_retries"] == 8

        # Host PIN token now uses the new FIDO PIN, not the vault PIN.
        st, old_tok, _ = hid.cp({1: 2, 2: 2})
        _, val, _ = hid.cp({1: 2, 2: 2})
        ka, shared = proto.encapsulate(val[1])
        st, _, _ = hid.cp({1: 2, 2: 9, 3: ka,
                           6: proto.encrypt(shared, pin_hash("1234")),
                           9: 0x03, 10: "example.com"})
        assert st == 0x31
        ka, shared = proto.encapsulate(hid.cp({1: 2, 2: 2})[1][1])
        st, val, _ = hid.cp({1: 2, 2: 9, 3: ka,
                             6: proto.encrypt(shared, pin_hash("5678")),
                             9: 0x03, 10: "example.com"})
        assert st == 0
        assert ui_fido_state()["pin_retries"] == 8

        # Lock/unlock with the vault PIN is unaffected and reloads the FIDO
        # PIN/credentials from encrypted storage.
        o.cmd("CMD:LOCK")
        o.wait_for(lambda: o.ui_state()["screen"] == "LOCK",
                   desc="lock screen")
        assert ui_fido_state()["unlocked"] == 0
        assert ui_fido_state()["pin_set"] == 0
        unlock_via_ui(o, "123456", open_contacts=False)
        st = ui_fido_state()
        assert st["unlocked"] == 1 and st["pin_set"] == 1
        assert st["creds"] == 1 and st["pin_retries"] == 8
        o.tap_obj("home_app_security_key")
        o.wait_for(lambda: o.ui_state().get("screen") == "FIDO",
                   desc="FIDO after unlock")
        o.wait_for(lambda: o.find("fido_cred_row:0", name_only=True),
                   desc="rows after unlock")
        assert o.text("fido_cred_user:0") == "carol - Carol C"

        # A host-triggered reset whose credential save fails restores the old
        # store/PIN and refreshes the on-screen error/counts immediately.
        hid2 = UiHid(o)
        assert any(l.startswith("CMD:OK:test_fail_storage") for l in
                   o.cmd("CMD:TEST_FAIL_STORAGE:data_fido.dat:write:io"))
        st, _, _ = hid2.call(0x07, b"", approve=True)
        assert st == 0x21, hex(st)
        o.wait_for(lambda: "credential store error" in
                   (o.text("fido_status") or ""),
                   desc="host reset failure refreshed FIDO status")
        assert ui_fido_state()["creds"] == 1
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")

        # A local PIN save failure surfaces storage error in both the modal
        # and the redrawn screen status while keeping the modal retryable.
        o.tap_obj_scroll("fido_pin_btn")
        o.open_textarea("fido_pin_current_input")
        o.type_text("5678")
        o.open_textarea("fido_pin_new_input")
        o.type_text("9999")
        o.open_textarea("fido_pin_confirm_input")
        o.type_text("9999")
        assert any(l.startswith("CMD:OK:test_fail_storage") for l in
                   o.cmd("CMD:TEST_FAIL_STORAGE:data_fido_pin.dat:write:io"))
        o.tap_obj("fido_pin_save_btn")
        assert "Could not save FIDO PIN" in (o.text("fido_pin_error") or "")
        assert "FIDO PIN storage error" in (o.text("fido_pin_status") or "")
        assert o.ui_state()["modals"] == "1"
        o.tap_obj("fido_pin_cancel_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "0", desc="pin fail cancel")
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")

        # On-device reset requires confirmation and clears credentials + PIN.
        o.tap_obj_scroll("fido_reset_btn")
        assert o.ui_state()["modals"] == "1"
        warning = o.text("fido_reset_warning") or ""
        assert "Erases all stored FIDO credentials and the FIDO PIN" in warning
        o.tap_obj("fido_reset_cancel_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "0", desc="reset cancel")
        assert ui_fido_state()["creds"] == 1
        # A failed reset keeps the confirmation modal and error visible, and
        # refreshes the underlying credential-store error state.
        o.tap_obj_scroll("fido_reset_btn")
        assert any(l.startswith("CMD:OK:test_fail_storage") for l in
                   o.cmd("CMD:TEST_FAIL_STORAGE:data_fido.dat:write:io"))
        o.tap_obj("fido_reset_confirm_btn")
        o.wait_for(lambda: "Could not reset security key" in
                   (o.text("fido_reset_error") or ""),
                   desc="reset failure error")
        assert o.ui_state()["modals"] == "1"
        assert "credential store error" in (o.text("fido_status") or "")
        assert ui_fido_state()["creds"] == 1
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        o.tap_obj("fido_reset_confirm_btn")
        o.wait_for(lambda: o.find("fido_empty", name_only=True),
                   desc="reset cleared credentials")
        st = ui_fido_state()
        assert st["creds"] == 0 and st["resident"] == 0
        assert st["pin_set"] == 0
        assert o.text("fido_counts") == "Stored credentials: 0 / 16 (16 free)"
        assert "Not set" in (o.text("fido_pin_status") or "")
        # Vault PIN/data still present after FIDO reset.
        o.cmd("CMD:LOCK")
        o.cmd("CMD:UNLOCK:123456")
        assert o.ui_state()["screen"] != "LOCK"
    finally:
        if o:
            try:
                o.cleanup()
            except Exception:
                pass
        shutil.rmtree(work, ignore_errors=True)

def test_failed_first_fido_save_does_not_brick_vault():
    with FidoSim() as sim:
        host = HidHost(sim)
        req = make_credential_req(rp_id="first.example", user_id=b"u1",
                                  user_name="alice")
        lines = sim.command("CMD:TEST_FAIL_STORAGE:data_fido.dat:write:io",
                            ("CMD:OK:", "CMD:ERR:"))
        assert any(l.startswith("CMD:OK:") for l in lines), lines
        status, _, _ = ctap2_call(host, sim, 0x01, req, action="approve")
        assert status == 0x21, hex(status)
        assert sim.state()["creds"] == 0

        # Lock/unlock must recover to a normal empty FIDO store, not fail
        # closed into recovery because a counter entry survived without its
        # credential file.
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        st = sim.state()
        assert st["unlocked"] == 1 and st["creds"] == 0, st
        lines = sim.command("CMD:RECOVERY_STATE", ("CMD:RECOVERY:",))
        assert any("available=0" in l and "storage=0" in l for l in lines), lines

        # A later first credential save works normally.
        host = HidHost(sim)
        auth, _ = make_credential(host, sim, rp_id="first.example",
                                  user_id=b"u1", user_name="alice")
        assert auth["flags"] == 0x41
        assert sim.state()["creds"] == 1


def test_ctap2_reserved_u2f_rp_prefix_rejected_without_store_poisoning():
    with FidoSim() as sim:
        host = HidHost(sim)
        # MakeCredential/GetAssertion must not accept the synthetic U2F store
        # namespace as a CTAP2 RP ID (which store load would reject).
        status, _, _ = ctap2_call(
            host, sim, 0x01,
            make_credential_req(rp_id="u2f:bad", user_id=b"u",
                                user_name="alice"), action=None)
        assert status == 0x02, hex(status)
        assert sim.state()["creds"] == 0
        status, _, _ = ctap2_call(
            host, sim, 0x02, get_assertion_req(rp_id="u2f:AAAA"),
            action=None)
        assert status == 0x02, hex(status)

        # Near-boundary plain "u2f" is not in the reserved prefix and works.
        auth, _ = make_credential(host, sim, rp_id="u2f", user_id=b"u",
                                  user_name="alice")
        assert auth["flags"] == 0x41

        pin = ClientPinSession(host, sim, PinProtocolV2())
        assert pin.set_pin("1234") == 0
        st, _ = pin.get_token("1234", 0x01, "u2f:bad")
        assert st == 0x02, hex(st)
        st, _ = pin.get_token("1234", 0x03, "u2f:")
        assert st == 0x02, hex(st)
        st, _ = pin.get_token("1234", 0x03, "u2f")
        assert st == 0, hex(st)

        # Lock/unlock still loads the vault; stored credential is intact.
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        st_sim = sim.state()
        assert st_sim["unlocked"] == 1 and st_sim["creds"] == 1, st_sim


def test_ctap2_reset_storage_failure_preserves_pin_and_credentials():
    with FidoSim() as sim:
        host = HidHost(sim)
        pin = ClientPinSession(host, sim, PinProtocolV2())
        assert pin.set_pin("1234") == 0
        make_credential_pin(host, sim, pin, "1234", rp_id="example.com")
        assert sim.state()["creds"] == 1
        assert pin.retries() == (8, False)

        lines = sim.command("CMD:TEST_FAIL_STORAGE:data_fido.dat:write:io",
                            ("CMD:OK:", "CMD:ERR:"))
        assert any(l.startswith("CMD:OK:") for l in lines), lines
        status, _, _ = ctap2_call(host, sim, 0x07, action="approve")
        assert status == 0x21, hex(status)
        sim.command("CMD:TEST_FAIL_STORAGE:CLEAR", ("CMD:OK:", "CMD:ERR:"))

        st = sim.state()
        assert st["pin_set"] == 1 and st["creds"] == 1, st
        assert pin.retries() == (8, False)
        # The old PIN still verifies and works after the failed reset.
        st_tok, tok = pin.get_token("1234", 0x01, "example.com")
        assert st_tok == 0 and tok is not None, hex(st_tok)
        # Retrying Reset succeeds and clears both credentials and PIN.
        status, _, _ = ctap2_call(host, sim, 0x07, action="approve")
        assert status == 0, hex(status)
        st = sim.state()
        assert st["pin_set"] == 0 and st["creds"] == 0, st


def test_clientpin_malformed_hash_does_not_consume_retries():
    with FidoSim() as sim:
        host = HidHost(sim)
        pin = ClientPinSession(host, sim, PinProtocolV2())
        assert pin.set_pin("1234") == 0
        assert pin.retries() == (8, False)

        # Truncated/malformed pinHashEnc on legacy getPinToken (0x05),
        # getPinTokenWithPermissions (0x09) and changePIN (0x04).
        _, ka, _ = pin.key_agreement()
        st, _ = pin.call({1: 2, 2: 5, 3: ka, 6: b"\0" * 16})
        assert st == 0x02, hex(st)
        assert pin.retries() == (8, False)
        st, _ = pin.call({1: 2, 2: 9, 3: ka, 6: b"\1" * 16,
                          9: 0x03, 10: "example.com"})
        assert st == 0x02, hex(st)
        assert pin.retries() == (8, False)

        _, ka, shared = pin.key_agreement()
        new_enc = pin.protocol.encrypt(shared, pad_pin("5678"))
        bad_old = b"\0" * 15
        auth = pin.protocol.authenticate(shared, new_enc + bad_old)
        st, _ = pin.call({1: 2, 2: 4, 3: ka, 4: auth, 5: new_enc,
                          6: bad_old})
        assert st == 0x02, hex(st)
        assert pin.retries() == (8, False)

        # A well-formed wrong PIN still decrements retries normally.
        st, _ = pin.get_token("0000", 0x03, "example.com")
        assert st == 0x31 and pin.retries() == (7, False)


def test_pairing_and_fido_prompts_are_mutually_exclusive():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from osm_touch_helpers import TcpClient

    def widget_present(sim, name):
        lines = sim.command("CMD:FIND_NAME:" + name,
                            ("CMD:RECT:", "CMD:ERR:"))
        return any(l.startswith("CMD:RECT:") for l in lines)

    with FidoSim() as sim:
        host = HidHost(sim)
        ca = TcpClient(sim.port, "CA")
        try:
            assert sim.command("CMD:AUTO_PAIR:1",
                               ("CMD:OK:auto_pair:", "CMD:ERR:"))
            req = make_credential_req(rp_id="fido.example", user_id=b"u",
                                      user_name="alice")
            host.send(0x90, bytes([0x01]) + req)
            assert sim.state()["pending"] == 1
            assert widget_present(sim, "fido_approve_btn")

            # PAIR2 while a FIDO prompt is active is denied busy and does not
            # stack a pairing modal.
            assert ca.connect(pair=False)
            ca.pair_request()
            msgs = ca.poll_until(
                lambda ms: any(d.startswith(b"OSM:PAIR_DENIED:")
                               for _, d in ms), timeout=2)
            denied = [d for _, d in msgs if d.startswith(b"OSM:PAIR_DENIED:")]
            assert denied == [b"OSM:PAIR_DENIED:busy"], msgs
            assert not widget_present(sim, "pair_approve_btn")
            assert widget_present(sim, "fido_approve_btn")
            sim.command("CMD:FIDO_UP:deny",
                        ("CMD:OK:fido_up:deny", "CMD:ERR:"))
            host.poll()
            host.inbox.clear()
            assert sim.state()["pending"] == 0
            ca.disconnect()

            # A FIDO request while a pairing prompt is open fails denied
            # instead of overlaying/obscuring the pairing prompt.
            assert sim.command("CMD:AUTO_PAIR:0",
                               ("CMD:OK:auto_pair:0", "CMD:ERR:"))
            ca2 = TcpClient(sim.port, "CA2")
            try:
                assert ca2.connect(pair=False)
                ca2.pair_request()
                deadline = time.time() + 3
                while time.time() < deadline and not widget_present(
                        sim, "pair_approve_btn"):
                    time.sleep(0.02)
                assert widget_present(sim, "pair_approve_btn")
                assert sim.command("CMD:PAIR_APPROVE",
                                   ("CMD:OK:pair_approve", "CMD:ERR:"))
                assert ca2._wait_auth(b"OSM:PAIR_OK2:", 3.0)
                # Pairing prompt closed. Start a fresh pairing prompt on a
                # second host now that auto-pair is disabled.
            finally:
                ca2.disconnect()
            ca3 = TcpClient(sim.port, "CA3")
            try:
                assert ca3.connect(pair=False)
                ca3.pair_request()
                deadline = time.time() + 3
                while time.time() < deadline and not widget_present(
                        sim, "pair_approve_btn"):
                    time.sleep(0.02)
                assert widget_present(sim, "pair_approve_btn")

                host.send(0x90, bytes([0x01]) + make_credential_req(
                    rp_id="blocked.example", user_id=b"b",
                    user_name="bob"))
                msg = host.wait(lambda m: m[0] == host.cid and
                                m[1] in (0x90, 0xBF), timeout=3)
                assert msg[1] == 0x90 and msg[2] == b"\x27", msg[2].hex()
                assert widget_present(sim, "pair_approve_btn")
                assert not widget_present(sim, "fido_approve_btn")
                assert sim.state()["pending"] == 0
                assert sim.command("CMD:PAIR_APPROVE",
                                   ("CMD:OK:pair_approve", "CMD:ERR:"))
                assert ca3._wait_auth(b"OSM:PAIR_OK2:", 3.0)
            finally:
                ca3.disconnect()
        finally:
            ca.disconnect()


def test_fido_prompt_denied_over_firmware_update_result_modal():
    from osm_touch_helpers import CHAR_UUID_RX, TcpClient

    def widget_present(sim, name):
        lines = sim.command("CMD:FIND_NAME:" + name,
                            ("CMD:RECT:", "CMD:ERR:"))
        return any(l.startswith("CMD:RECT:") for l in lines)

    def tap_widget(sim, name):
        lines = sim.command("CMD:FIND_NAME:" + name,
                            ("CMD:RECT:", "CMD:ERR:"))
        rect = [l for l in lines if l.startswith("CMD:RECT:")]
        assert rect, (name, lines)
        cx, cy = map(int, rect[0].split(":")[2:4])
        out = sim.command(f"CMD:TAP:{cx}:{cy}", ("CMD:OK:", "CMD:ERR:"))
        assert not any(l.startswith("CMD:ERR:") for l in out), out

    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )

    img = bytearray(4096)
    img[0] = 0xE9
    struct.pack_into("<I", img, 32, 0xABCD5432)
    img[48:53] = b"0.2.1"
    img[80:92] = b"osm_firmware"
    key_text = open(os.path.join(
        REPO_ROOT, "tools", "osm_dev", "dev_fw_signing_key.hex"),
        encoding="utf-8").read()
    seed = bytes.fromhex(next(line.strip() for line in key_text.splitlines()
                              if line.strip() and not line.startswith("#")))
    sec = int(open(os.path.join(REPO_ROOT, "SECURITY_VERSION"),
                   encoding="utf-8").read().strip())

    def field(text):
        return text.encode("ascii").ljust(32, b"\x00")

    prefix = struct.pack(
        "<8sIIII32s32s32s64s8s", b"OSMFW1\x00\x00", 1, len(img), sec, 0,
        field("es3c35p"), field("0.2.1"), field("fido-result"),
        hashlib.sha512(img).digest(), b"\x00" * 8)
    digest = hashlib.sha512(prefix + img).digest()
    sig = Ed25519PrivateKey.from_private_bytes(seed).sign(digest)
    header = base64.urlsafe_b64encode(prefix + sig).decode().rstrip("=")

    with FidoSim(env_extra={"OSM_OTA_FAIL_BEGIN": "1"}) as sim:
        host = HidHost(sim)
        ca = TcpClient(sim.port, "Host")
        try:
            assert ca.connect(pair=True), ca.last_error
            ca.send_message(CHAR_UUID_RX,
                            b"OSM:FW_BEGIN:" + header.encode())
            msgs = ca.poll_until(
                lambda ms: any(d == b"OSM:FW_STATUS:prompt" for _, d in ms),
                timeout=3.0)
            assert any(d == b"OSM:FW_STATUS:prompt" for _, d in msgs), msgs
            deadline = time.time() + 3.0
            while time.time() < deadline and not widget_present(
                    sim, "update_install_btn"):
                time.sleep(0.02)
            assert widget_present(sim, "update_install_btn")
            tap_widget(sim, "update_install_btn")
            msgs = ca.poll_until(
                lambda ms: any(d.startswith(b"OSM:FW_ERROR:") for _, d in ms),
                timeout=4.0)
            assert any(d == b"OSM:FW_ERROR:ota_failed" for _, d in msgs), msgs
            deadline = time.time() + 3.0
            while time.time() < deadline and not widget_present(
                    sim, "update_card"):
                time.sleep(0.02)
            assert widget_present(sim, "update_card")

            # The update error/result overlay still owns the top layer. A FIDO
            # user-presence request must be denied instead of stacking its
            # prompt over the update result modal.
            host.send(0x90, bytes([0x01]) + make_credential_req(
                rp_id="blocked.example", user_id=b"u",
                user_name="alice"))
            msg = host.wait(lambda m: m[0] == host.cid and
                            m[1] in (0x90, 0xBF), timeout=3)
            assert msg[1] == 0x90 and msg[2] == b"\x27", msg[2].hex()
            assert not widget_present(sim, "fido_approve_btn")
            assert widget_present(sim, "update_card")
            assert sim.state()["pending"] == 0
        finally:
            ca.disconnect()


def test_fido_prompt_preserves_nearby_success_code_and_replaces_failure():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import x25519

    def widget_present(sim, name):
        lines = sim.command("CMD:FIND_NAME:" + name,
                            ("CMD:RECT:", "CMD:ERR:"))
        return any(l.startswith("CMD:RECT:") for l in lines)

    def tap_widget(sim, name):
        lines = sim.command("CMD:FIND_NAME:" + name,
                            ("CMD:RECT:", "CMD:ERR:"))
        rect = [l for l in lines if l.startswith("CMD:RECT:")]
        assert rect, (name, lines)
        cx, cy = map(int, rect[0].split(":")[2:4])
        out = sim.command(f"CMD:TAP:{cx}:{cy}", ("CMD:OK:", "CMD:ERR:"))
        assert not any(l.startswith("CMD:ERR:") for l in out), out

    def peer_state(sim):
        lines = sim.command("CMD:PEER_STATE",
                            ("CMD:OK:peer_state:", "CMD:ERR:"))
        for line in lines:
            if line.startswith("CMD:OK:peer_state:"):
                return dict(kv.split("=", 1)
                            for kv in line.split(":", 3)[3].split(",")
                            if "=" in kv)
        raise AssertionError(lines)

    def wait_peer(sim, pred, desc, timeout=4.0):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            last = peer_state(sim)
            if pred(last):
                return last
            time.sleep(0.03)
        raise AssertionError((desc, last))

    def wait_widget(sim, name, present=True, timeout=3.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if widget_present(sim, name) == present:
                return
            time.sleep(0.03)
        raise AssertionError((name, present, widget_present(sim, name)))

    def peer_pub():
        return x25519.X25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    with FidoSim() as sim:
        host = HidHost(sim)
        try:
            ok_pub = base64.b64encode(peer_pub()).decode()
            lvl = sim.command(
                f"CMD:PEER_SIM_REQUEST:Peer:OSM-aaaa11112222:{ok_pub}",
                ("CMD:OK:peer_request", "CMD:ERR:"))
            assert any(l.startswith("CMD:OK:peer_request") for l in lvl), lvl
            wait_peer(sim, lambda s: s["prompt"] == "1", "nearby prompt")
            wait_widget(sim, "peer_prompt_approve_btn", present=True)
            tap_widget(sim, "peer_prompt_approve_btn")
            wait_peer(sim, lambda s: s["prompt"] == "2" and
                      s["prompt_status"] == "0", "nearby success result")
            assert widget_present(sim, "peer_prompt_title")
            hint = "\n".join(sim.command("CMD:TEXT:peer_prompt_hint",
                                         ("CMD:TEXT:", "CMD:ERR:")))
            assert "Code" in hint, hint

            # A FIDO request while the success code is displayed must be
            # denied instead of dismissing/covering the safety code.
            host.send(0x90, bytes([0x01]) + make_credential_req(
                rp_id="blocked.example", user_id=b"u", user_name="alice"))
            msg = host.wait(lambda m: m[0] == host.cid and
                            m[1] in (0x90, 0xBF), timeout=3)
            assert msg[1] == 0x90 and msg[2] == b"\x27", \
                (msg[1], msg[2].hex())
            assert sim.creds() == []
            assert widget_present(sim, "peer_prompt_title")
            assert not widget_present(sim, "fido_approve_btn")
            hint2 = "\n".join(sim.command("CMD:TEXT:peer_prompt_hint",
                                          ("CMD:TEXT:", "CMD:ERR:")))
            assert "Code" in hint2 and hint2 == hint, hint2

            # Explicit OK dismisses the success result.
            tap_widget(sim, "peer_prompt_approve_btn")
            wait_peer(sim, lambda s: s["prompt"] == "0",
                      "success result dismissed")

            # A failure result is still replaced by the FIDO approval prompt.
            bad_pub = base64.b64encode(peer_pub()).decode()
            lvl = sim.command(
                f"CMD:PEER_SIM_REQUEST:FailPeer:OSM-bbbb11112222:{bad_pub}",
                ("CMD:OK:peer_request", "CMD:ERR:"))
            assert any(l.startswith("CMD:OK:peer_request") for l in lvl), lvl
            wait_peer(sim, lambda s: s["prompt"] == "1", "second nearby prompt")
            wait_widget(sim, "peer_prompt_approve_btn", present=True)
            assert sim.command("CMD:PEER_SIM_REQLINK:0",
                               ("CMD:OK:", "CMD:ERR:"))
            tap_widget(sim, "peer_prompt_approve_btn")
            wait_peer(sim, lambda s: s["prompt"] == "2" and
                      s["prompt_status"] == "6", "nearby failure result")
            assert widget_present(sim, "peer_prompt_title")

            host.send(0x90, bytes([0x01]) + make_credential_req(
                rp_id="afterfail.example", user_id=b"v", user_name="bob"))
            wait_widget(sim, "fido_approve_btn", present=True)
            assert not widget_present(sim, "peer_prompt_title")
            sim.command("CMD:FIDO_UP:deny", ("CMD:OK:fido_up:deny",
                                             "CMD:ERR:"))
            host.poll()
            host.inbox.clear()
            assert sim.state()["pending"] == 0
            assert sim.creds() == []
            lvl = sim.command("CMD:PEER_SIM_REQLINK:1",
                              ("CMD:OK:", "CMD:ERR:"))
            assert not any(l.startswith("CMD:ERR:") for l in lvl), lvl
        finally:
            pass


def test_fido_hid_response_aborts_on_transport_report_failure():
    with FidoSim() as sim:
        host = HidHost(sim)
        payload = bytes(range(200))
        # Allow the first report of a multi-report PING response, then fail.
        assert any(l.startswith("CMD:OK:test_fail_fido_hid_send") for l in
                   sim.command("CMD:TEST_FAIL_FIDO_HID_SEND:1",
                               ("CMD:OK:", "CMD:ERR:")))
        host.send(0x81, payload)
        host.poll()
        assert host.inbox == [], host.inbox
        assert any(l.startswith("CMD:OK:test_fail_fido_hid_send") for l in
                   sim.command("CMD:TEST_FAIL_FIDO_HID_SEND:off",
                               ("CMD:OK:", "CMD:ERR:")))
        # The transport recovers cleanly for the next complete response.
        host.send(0x81, b"ok")
        msg = host.wait(lambda m: m[0] == host.cid and m[1] == 0x81,
                        timeout=3)
        assert msg[2] == b"ok", msg[2]


def test_fido_prompt_held_approve_cannot_authorize_replacement_request():
    with FidoSim() as sim:
        host = HidHost(sim)
        req_a = make_credential_req(rp_id="a.example", user_id=b"a",
                                    user_name="a")
        req_b = make_credential_req(rp_id="b.example", user_id=b"b",
                                    user_name="b")
        host.send(0x90, bytes([0x01]) + req_a)
        assert sim.state()["pending"] == 1
        lines = sim.command("CMD:FIND_NAME:fido_approve_btn",
                            ("CMD:RECT:", "CMD:ERR:"))
        rect = next((l for l in lines if l.startswith("CMD:RECT:")), None)
        assert rect, lines
        p = rect.split(":")
        x, y = int(p[2]), int(p[3])
        assert any(l.startswith("CMD:OK:") for l in sim.command(
            f"CMD:TOUCH_DOWN:{x}:{y}", ("CMD:OK:", "CMD:ERR:")))
        # End request A programmatically while the Approve press stays down.
        sim.command("CMD:FIDO_UP:deny", ("CMD:OK:fido_up:deny", "CMD:ERR:"))
        assert sim.state()["pending"] == 0
        host.poll()
        host.inbox.clear()
        # Request B replaces the prompt; releasing the old press must not
        # approve B, and B must remain pending without a response.
        host.send(0x90, bytes([0x01]) + req_b)
        host.poll()
        assert sim.state()["pending"] == 1
        assert any(l.startswith("CMD:OK:") for l in sim.command(
            "CMD:TOUCH_UP", ("CMD:OK:", "CMD:ERR:")))
        time.sleep(0.15)
        host.poll()
        assert sim.state()["pending"] == 1
        assert not [m for m in host.inbox if m[0] == host.cid and
                    m[1] in (0x90, 0xBF)]
        # A fresh press on the replacement prompt approves B normally.
        tap_named_widget(sim, host, "fido_approve_btn")
        msg = host.wait(lambda m: m[0] == host.cid and
                        m[1] in (0x90, 0xBF), timeout=3)
        assert msg[1] == 0x90 and msg[2][0] == 0, msg[2].hex()
        assert sim.state()["pending"] == 0

