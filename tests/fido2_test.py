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

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BINARY = os.path.abspath(
    os.environ.get("OSM_SIM_BINARY")
    or os.path.join(REPO_ROOT, "osm", "build", "secure_communicator")
)

# ---- CBOR (canonical encoder matching CTAP2 / python-fido2 ordering) ----

def _cbor_head(major: int, n: int) -> bytes:
    m = major << 5
    if n < 24:
        return bytes([m | n])
    if n <= 0xFF:
        return bytes([m | 24, n])
    if n <= 0xFFFF:
        return struct.pack(">BH", m | 25, n)
    if n <= 0xFFFFFFFF:
        return struct.pack(">BI", m | 26, n)
    return struct.pack(">BQ", m | 27, n)


def cbor_encode(value) -> bytes:
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        return _cbor_head(2, len(value)) + bytes(value)
    if isinstance(value, str):
        b = value.encode("utf-8")
        return _cbor_head(3, len(b)) + b
    if isinstance(value, (list, tuple)):
        return _cbor_head(4, len(value)) + b"".join(cbor_encode(v) for v in value)
    if isinstance(value, dict):
        items = [(cbor_encode(k), cbor_encode(v)) for k, v in value.items()]
        items.sort(key=lambda kv: (kv[0][0], len(kv[0]), kv[0]))
        return _cbor_head(5, len(items)) + b"".join(k + v for k, v in items)
    raise TypeError(type(value))


def cbor_decode(data: bytes):
    def parse(i: int, depth: int = 0):
        if depth > 16 or i >= len(data):
            raise ValueError("cbor depth/truncated")
        b = data[i]
        i += 1
        major, ai = b >> 5, b & 0x1F
        if ai < 24:
            v = ai
        elif ai == 24:
            v = data[i]; i += 1
        elif ai == 25:
            v = struct.unpack_from(">H", data, i)[0]; i += 2
        elif ai == 26:
            v = struct.unpack_from(">I", data, i)[0]; i += 4
        elif ai == 27:
            v = struct.unpack_from(">Q", data, i)[0]; i += 8
        else:
            raise ValueError("indefinite length rejected")
        if major == 0:
            return v, i
        if major == 1:
            return -1 - v, i
        if major == 2:
            return data[i:i + v], i + v
        if major == 3:
            return data[i:i + v].decode("utf-8"), i + v
        if major == 4:
            out = []
            for _ in range(v):
                x, i = parse(i, depth + 1)
                out.append(x)
            return out, i
        if major == 5:
            out = {}
            for _ in range(v):
                k, i = parse(i, depth + 1)
                val, i = parse(i, depth + 1)
                out[k] = val
            return out, i
        if major == 7:
            if ai == 20:
                return False, i
            if ai == 21:
                return True, i
            if ai == 22:
                return None, i
        raise ValueError(f"unsupported CBOR major={major} ai={ai}")

    val, end = parse(0)
    if end != len(data):
        raise ValueError("trailing CBOR bytes")
    return val


def assert_canonical_cbor(raw: bytes):
    decoded = cbor_decode(raw)
    assert cbor_encode(decoded) == raw, (
        f"non-canonical CBOR: {raw.hex()} != {cbor_encode(decoded).hex()}"
    )
    return decoded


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

def hid_packets(cid: int, cmd: int, data: bytes = b""):
    pkts = []
    first = data[:57]
    rem = data[57:]
    hdr = struct.pack(">IBH", cid, cmd, len(data))
    pkts.append((hdr + first).ljust(64, b"\0"))
    seq = 0
    while rem:
        chunk = rem[:59]
        rem = rem[59:]
        pkts.append((struct.pack(">I", cid) + bytes([seq & 0x7F]) + chunk)
                    .ljust(64, b"\0"))
        seq += 1
    return pkts


def decode_hid_messages(packets: list[bytes]):
    msgs = []
    i = 0
    while i < len(packets):
        p = packets[i]
        if len(p) != 64:
            i += 1
            continue
        cid = struct.unpack(">I", p[:4])[0]
        first = p[4]
        if first & 0x80:
            cmd = first
            ln = struct.unpack(">H", p[5:7])[0]
            take = min(57, ln)
            chunks = [p[7:7 + take]]
            need = ln - take
            i += 1
            ok = True
            while need > 0 and i < len(packets):
                cont = packets[i]
                i += 1
                if struct.unpack(">I", cont[:4])[0] != cid or (cont[4] & 0x80):
                    ok = False
                    break
                take = min(59, need)
                chunks.append(cont[5:5 + take])
                need -= take
            if ok and need == 0:
                msgs.append((cid, cmd, b"".join(chunks)))
        else:
            i += 1
    return msgs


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

def ble_fragments(cmd: int, data: bytes, max_frag: int = 64):
    frames = []
    first_cap = max_frag - 3
    first = data[:first_cap]
    frames.append(bytes([cmd, len(data) >> 8, len(data) & 0xFF]) + first)
    off = len(first)
    seq = 0
    while off < len(data):
        cap = max_frag - 1
        chunk = data[off:off + cap]
        off += len(chunk)
        frames.append(bytes([seq & 0x7F]) + chunk)
        seq += 1
    return frames


def decode_ble_messages(fragments: list[bytes]):
    msgs = []
    current = None
    for frag in fragments:
        if not frag:
            continue
        if frag[0] & 0x80:
            stat = frag[0]
            ln = (frag[1] << 8) | frag[2]
            data = bytearray(frag[3:3 + min(len(frag) - 3, ln)])
            need = ln - len(data)
            if need <= 0:
                msgs.append((stat, bytes(data)))
                current = None
            else:
                current = [stat, bytearray(data), need]
        elif current is not None:
            take = min(len(frag) - 1, current[2])
            current[1].extend(frag[1:1 + take])
            current[2] -= take
            if current[2] <= 0:
                msgs.append((current[0], bytes(current[1])))
                current = None
    return msgs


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
                        rk=True, exclude=None, alg=-7, options=None):
    opts = {"rk": rk}
    if options:
        opts.update(options)
    req = {
        1: bytes(range(32)),
        2: {"id": rp_id, "name": rp_id},
        3: {"id": user_id, "name": user_name,
            "displayName": display_name},
        4: [{"type": "public-key", "alg": alg}],
    }
    if exclude is not None:
        req[5] = exclude
    if options is not None and rk != options.get("rk", rk):
        pass
    req[7] = opts
    return cbor_encode(req)


def get_assertion_req(rp_id="example.com", allow=None, up=True,
                      extra_options=None):
    opts = {"up": up}
    if extra_options:
        opts.update(extra_options)
    req = {
        1: rp_id,
        2: bytes(range(32)),
        5: opts,
    }
    if allow is not None:
        req[3] = allow
    return cbor_encode(req)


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
        assert info[4] == {"rk": True, "up": True, "plat": False}
        assert info[5] == 1024 and info[7] == 16 and info[8] == 32

        # Unknown / unsupported commands.
        for cmd in (0x03, 0x05, 0x06, 0x09, 0x0A, 0x0B, 0x0C, 0x0D):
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

        # Preflight assertion (up=false) returns up=0 without prompting/UP.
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


def test_fido_hardening_origin_cancel_init_cbor_and_sanitizer():
    with FidoSim() as sim:
        host = HidHost(sim)
        # Three discoverable credentials for one RP; GetAssertion leaves a
        # stateful GetNextAssertion list bound to the requesting channel.
        creds = []
        for i, name in enumerate(("one", "two", "three")):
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
        # The original channel can still enumerate both remaining credentials.
        for expected in (creds[1], creds[0]):
            status, ganext, _ = ctap2_call(host, sim, 0x08, action=None)
            assert status == 0 and ganext[1]["id"] == expected["cred_id"]
        status, _, _ = ctap2_call(host, sim, 0x08, action=None)
        assert status == 0x30

        # Duplicate CBOR map keys and invalid UTF-8 text are rejected before
        # any parsing/prompt side effects.
        dup = cbor_encode({1: bytes(32)})[0:1]
        dup_key = b"\xa2\x01\x58\x20" + bytes(32) + b"\x01\x58\x20" + bytes(32)
        status, _, _ = ctap2_call(host, sim, 0x01, dup_key, action=None)
        assert status == 0x12
        status, _, _ = ctap2_call(host, sim, 0x01, b"\xa1\x01\x61\xff",
                                  action=None)
        assert status == 0x12
        assert sim.state()["pending"] == 0

        # Display-hostile Unicode formatting/bidi controls are rejected.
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
        assert sim.state()["pending"] == 0

        # Long valid RP ID is shown in full on the prompt (font shrinks).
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

        # CTAPHID_INIT remains answerable while a request waits for UP.
        host.send(0x90, b"\x01" + make_credential_req())
        assert sim.state()["pending"] == 1
        nonce = b"ABCDEFGH"
        host._send_packets(hid_packets(0xFFFFFFFF, 0x86, nonce))
        msg = host.wait(lambda m: m[1] == 0x86, cid=None)
        assert msg[2][:8] == nonce
        new_cid = struct.unpack(">I", msg[2][8:12])[0]
        assert new_cid not in (0, 0xFFFFFFFF, host.cid, other.cid)
        host.send(0x90, b"\x04")
        assert host.wait_error() == 0x06
        lines = sim.command("CMD:FIDO_UP:deny", ("CMD:OK:fido_up:deny",))
        host._ingest_lines(lines)
        assert sim.state()["pending"] == 0
        resp = host.wait(lambda m: m[0] == host.cid and m[1] == 0x90)
        assert resp[2] == b"\x27"

        # HID CANCEL during multi-packet reassembly clears the partial request.
        mc = make_credential_req(rp_id="cancel.example")
        pkts = hid_packets(host.cid, 0x90, b"\x01" + mc)
        assert len(pkts) >= 2
        host._send_packets([pkts[0]])
        host.inject_init_packet(host.cid, 0x91)
        host._send_packets(pkts[1:])
        assert sim.state()["pending"] == 0
        assert len(sim.creds()) == 3
        status, _, _ = ctap2_call(host, sim, 0x04, action=None)
        assert status == 0

        # BLE CANCEL during reassembly clears the partial request equally.
        frames = ble_fragments(0x83, b"\x01" + mc)
        assert len(frames) >= 2
        ble.send_raw(frames[0])
        ble.send_raw(bytes([0xBE, 0x00, 0x00]))
        for frame in frames[1:]:
            ble.send_raw(frame)
        assert sim.state()["pending"] == 0
        assert len(sim.creds()) == 3
        ble.send(0x83, b"\x04")
        msg = ble.wait(lambda m: m[0] == 0x83)
        assert msg[1][0] == 0x00

        # Lock mid-reassembly resets transport buffers/channels; unlock works
        # with a fresh channel and old continuation fragments stay ignored.
        stale_pkts = hid_packets(host.cid, 0x90, b"\x01" + mc)
        host._send_packets([stale_pkts[0]])
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        host._ingest_lines(sim.command("CMD:FIDO_STATE", ("CMD:FIDO_STATE:",)))
        host._send_packets(stale_pkts[1:])
        assert sim.state()["pending"] == 0
        assert len(sim.creds()) == 3
        fresh = HidHost(sim)
        status, _, _ = ctap2_call(fresh, sim, 0x04, action=None)
        assert status == 0
        # Pending UP request during lock gets a terminal response/hides prompt.
        fresh.send(0x90, b"\x01" + make_credential_req())
        assert sim.state()["pending"] == 1
        sim.command("CMD:LOCK", ("CMD:OK:lock", "CMD:ERR:"))
        assert sim.state()["pending"] == 0 and sim.state()["creds"] == 0
        sim.command("CMD:UNLOCK:123456", ("CMD:OK:unlock", "CMD:ERR:"))
        assert sim.state()["creds"] == 3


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
    finally:
        if o:
            try:
                o.cleanup()
            except Exception:
                pass
        shutil.rmtree(work, ignore_errors=True)
