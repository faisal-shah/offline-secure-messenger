# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pynacl",
#     "pytest",
# ]
# ///
"""
TCP protocol end-to-end tests for Offline Secure Messenger (desktop simulator).

Exercises real TCP framing/reassembly, protocol v2 pairing/auth, outbox ACK
and persistence, key exchange, encrypted messaging, active-host routing,
locked inbox, microSD encrypted mirror and fail-closed storage guards.
Touch-only UI flows live in ``ui_touch_test.py``; malformed envelope soak lives
in ``fuzz_soak_test.py`` and ``fw_update_test.py``.

Usage:
    ./dev build sim
    uv run --with pytest --with pynacl --with cryptography --no-project \
        pytest tests/e2e_test.py -q
"""

import base64
import json
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import time
import uuid

from proto_v2_helpers import (
    PairingKey, b64url_encode as proto_b64url_encode, compute_auth_mac,
    decrypt_totp_grant, parse_auth_challenge, parse_hello_ok2,
)

# Test-only simulator hooks: auto-approve pairing / unlock vault with a fixed
# PIN. SD emulation is disabled by default; SD tests override OSM_SD_DISABLE.
os.environ["OSM_AUTO_PAIR"] = "1"
os.environ["OSM_AUTO_UNLOCK_PIN"] = "123456"
os.environ.setdefault("OSM_SD_DISABLE", "1")

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BINARY = os.path.abspath(
    os.environ.get("OSM_SIM_BINARY")
    or os.path.join(REPO_ROOT, "osm", "build", "secure_communicator")
)
APP_VERSION = open(os.path.join(REPO_ROOT, "VERSION"), encoding="utf-8").read().strip()

FRAG_FLAG_START = 0x01
FRAG_FLAG_END = 0x02
FRAG_FLAG_ACK = 0x04
CHAR_UUID_TX = 0xFE02
CHAR_UUID_RX = 0xFE03
MTU = 200
ACK_ID_LEN = 8

DATA_FILES = ["device_root.bin", "osm_data.img", "device_clock.json"]


def b64url_encode(data) -> str:
    if isinstance(data, str):
        data = data.encode()
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64url_decode(text: str) -> str:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad).decode()


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_for(fn, timeout: float = 4.0, interval: float = 0.02,
             desc: str = "condition"):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f"timeout waiting for {desc}: last={last!r}")


def make_work(tmp_path, name: str) -> str:
    path = tmp_path / name
    path.mkdir(parents=True, exist_ok=True)
    return str(path)


class TcpClient:
    """Fragmentation-protocol TCP client mimicking the Companion App."""

    def __init__(self, port: int, name: str = "CA", auto_ack: bool = True):
        self.port = port
        self.name = name
        self.host_id = str(uuid.uuid4())
        self.token = None
        self.totp_key = None
        self._pair_key = None
        self.device_id = None
        self.last_error = ""
        self.device_name = None
        self.fw_version = None
        self.build_id = None
        self.sock = None
        self.auto_ack = auto_ack
        self.received = []
        self.acks_received = []
        self._queued = []
        self._rxbuf = bytearray()
        self._asm_buf = bytearray()
        self._asm_seq = 0
        self._asm_active = False

    @staticmethod
    def compute_msg_id(data: bytes) -> bytes:
        import hashlib
        return hashlib.sha512(data).digest()[:ACK_ID_LEN]

    def _send_raw_bytes(self, data: bytes):
        if not self.sock:
            raise OSError("not connected")
        self.sock.setblocking(True)
        try:
            self.sock.sendall(data)
        finally:
            if self.sock:
                self.sock.setblocking(False)

    def send_ack(self, msg_id: bytes):
        frag = struct.pack("<BH", FRAG_FLAG_ACK, 0) + msg_id[:ACK_ID_LEN]
        frame = struct.pack("!IH", len(frag), CHAR_UUID_RX) + frag
        self._send_raw_bytes(frame)

    def send_fragment(self, flags: int, seq: int, payload: bytes = b"",
                      total_len=None, char_uuid: int = CHAR_UUID_RX):
        frag = struct.pack("<BH", flags, seq)
        if total_len is not None:
            frag += struct.pack("<H", total_len)
        frag += payload
        self._send_raw_bytes(struct.pack("!IH", len(frag), char_uuid) + frag)

    def send_raw_frame(self, payload: bytes, char_uuid: int = CHAR_UUID_RX):
        self._send_raw_bytes(struct.pack("!IH", len(payload), char_uuid) + payload)

    def connect(self, timeout: float = 5.0, pair: bool = True) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.sock.settimeout(1.0)
                self.sock.connect(("127.0.0.1", self.port))
                self.sock.setblocking(False)
                break
            except (ConnectionRefusedError, OSError):
                if self.sock:
                    self.sock.close()
                    self.sock = None
                time.sleep(0.05)
        else:
            return False
        if pair:
            if self.token:
                if not self.hello(timeout=3.0):
                    self.disconnect()
                    return False
            elif not self.pair(timeout=3.0):
                self.disconnect()
                return False
        return True

    def pair_request(self, host_name: str | None = None):
        name = host_name or self.name
        self._pair_key = PairingKey()
        self.send_message(
            CHAR_UUID_RX,
            f"OSM:PAIR2:{self.host_id}:{b64url_encode(name)}:"
            f"{proto_b64url_encode(self._pair_key.pub_bytes)}".encode())

    def _parse_auth(self, data: bytes) -> bool:
        text = data.decode(errors="replace")
        if text.startswith("OSM:PAIR_OK2:"):
            if not self._pair_key:
                return False
            try:
                info = self._pair_key.decrypt_pair_ok2(text)
            except Exception:
                return False
            if (info["host_id"] != self.host_id or
                    not re.fullmatch(r"OSM-[0-9A-Fa-f]{12}", info["device_id"])):
                return False
            self.device_id = info["device_id"]
            self.device_name = info["device_name"]
            self.token = info["token"]
            self.totp_key = info["totp_key"]
            self.fw_version = info["version"]
            self.build_id = info["build_id"]
            return True
        if text.startswith("OSM:HELLO_OK2:"):
            try:
                info = parse_hello_ok2(text)
            except Exception:
                return False
            if (info["host_id"] != self.host_id or not self.token or
                    info["device_id"] != self.device_id):
                return False
            try:
                self.totp_key = decrypt_totp_grant(
                    self.token, self.host_id, info["device_id"],
                    info["grant_b64"])
            except Exception:
                return False
            self.device_name = info["device_name"]
            self.fw_version = info["version"]
            self.build_id = info["build_id"]
            return True
        return False

    def _wait_auth(self, prefix: bytes, timeout: float = 3.0) -> bool:
        deadline = time.time() + timeout
        extras = []
        ok = False
        while time.time() < deadline:
            msgs = self._poll_new(timeout=0.1)
            for uuid_, data in msgs:
                if data.startswith(prefix):
                    if self._parse_auth(data):
                        ok = True
                    continue
                if data.startswith((b"OSM:PAIR_DENIED:", b"OSM:PAIR_FULL",
                                    b"OSM:UNPAIRED:", b"OSM:HELLO_ERR:")):
                    self.last_error = data.decode(errors="replace")
                    if extras:
                        self._queued = extras + self._queued
                    return False
                extras.append((uuid_, data))
            if ok:
                break
            if self.sock is None:
                break
        if extras:
            self._queued = extras + self._queued
        return ok

    def pair(self, host_name: str | None = None, timeout: float = 3.0) -> bool:
        self.pair_request(host_name=host_name)
        return self._wait_auth(b"OSM:PAIR_OK2:", timeout)

    def hello(self, host_name: str | None = None, timeout: float = 3.0) -> bool:
        name = host_name or self.name
        if not self.token:
            return False
        self.send_message(
            CHAR_UUID_RX,
            f"OSM:AUTH_REQ:{self.host_id}:{b64url_encode(name)}".encode())
        deadline = time.time() + timeout
        extras = []
        sent_response = False
        ok = False
        while time.time() < deadline and not ok:
            msgs = self._poll_new(timeout=0.1)
            for _, data in msgs:
                text = data.decode(errors="replace")
                if text.startswith("OSM:AUTH_CHALLENGE:") and not sent_response:
                    try:
                        ch = parse_auth_challenge(text)
                        if (ch["host_id"] != self.host_id or
                                (self.device_id and
                                 ch["device_id"] != self.device_id)):
                            self.last_error = text
                            ok = None
                            break
                        self.device_id = ch["device_id"]
                        mac = compute_auth_mac(
                            self.token, self.host_id, self.device_id,
                            ch["nonce"])
                    except Exception:
                        self.last_error = text
                        ok = None
                        break
                    self.send_message(
                        CHAR_UUID_RX,
                        f"OSM:AUTH_RESPONSE:{self.host_id}:{ch['nonce']}:"
                        f"{mac}".encode())
                    sent_response = True
                    continue
                if text.startswith("OSM:HELLO_OK2:"):
                    if self._parse_auth(data):
                        ok = True
                    continue
                if data.startswith((b"OSM:UNPAIRED:", b"OSM:HELLO_ERR:")):
                    self.last_error = text
                    ok = None
                    break
                extras.append((_, data))
            if ok is None or self.sock is None:
                break
        if extras:
            self._queued = extras + self._queued
        return ok is True

    def disconnect(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        self._rxbuf.clear()
        self._asm_buf.clear()
        self._asm_seq = 0
        self._asm_active = False

    def send_message(self, char_uuid: int, data: bytes):
        if isinstance(data, str):
            data = data.encode()
        if not self.sock:
            raise OSError("not connected")
        max_payload = MTU - 3
        offset = 0
        seq = 0
        self.sock.setblocking(True)
        try:
            while offset < len(data):
                is_start = offset == 0
                overhead = 2 if is_start else 0
                chunk_size = min(len(data) - offset, max_payload - overhead)
                is_end = (offset + chunk_size >= len(data))
                flags = 0
                if is_start:
                    flags |= FRAG_FLAG_START
                if is_end:
                    flags |= FRAG_FLAG_END
                frag = struct.pack("<BH", flags, seq)
                if is_start:
                    frag += struct.pack("<H", len(data))
                frag += data[offset:offset + chunk_size]
                self.sock.sendall(struct.pack("!IH", len(frag), char_uuid) + frag)
                offset += chunk_size
                seq += 1
        finally:
            if self.sock:
                self.sock.setblocking(False)

    def _parse_rx(self, messages):
        while len(self._rxbuf) >= 6:
            msg_len, char_uuid = struct.unpack("!IH", self._rxbuf[:6])
            if len(self._rxbuf) < 6 + msg_len:
                break
            frag = bytes(self._rxbuf[6:6 + msg_len])
            del self._rxbuf[:6 + msg_len]
            if len(frag) < 3:
                continue
            flags, seq = struct.unpack("<BH", frag[:3])
            payload = frag[3:]
            if flags & FRAG_FLAG_ACK:
                if len(payload) >= ACK_ID_LEN:
                    self.acks_received.append(payload[:ACK_ID_LEN])
                continue
            if flags & FRAG_FLAG_START:
                self._asm_buf = bytearray()
                self._asm_seq = 0
                self._asm_active = True
                if len(payload) >= 2:
                    payload = payload[2:]
            if not self._asm_active or seq != self._asm_seq:
                self._asm_active = False
                continue
            self._asm_buf.extend(payload)
            self._asm_seq += 1
            if flags & FRAG_FLAG_END:
                complete = bytes(self._asm_buf)
                messages.append((char_uuid, complete))
                if self.auto_ack:
                    try:
                        self.send_ack(self.compute_msg_id(complete))
                    except OSError:
                        pass
                self._asm_active = False
                self._asm_buf = bytearray()

    def _poll_new(self, timeout: float = 0.5):
        messages = []
        if not self.sock:
            return messages
        deadline = time.time() + timeout
        got_data = False
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            wait = remaining if not got_data else min(remaining, 0.02)
            try:
                ready, _, _ = select.select([self.sock], [], [], wait)
            except (OSError, ValueError):
                break
            if not ready:
                if got_data:
                    break
                continue
            try:
                raw = self.sock.recv(65536)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                break
            if not raw:
                break
            got_data = True
            self._rxbuf.extend(raw)
            self._parse_rx(messages)
        self.received.extend(messages)
        return messages

    def poll(self, timeout: float = 0.5):
        messages = list(self._queued)
        self._queued = []
        if not self.sock:
            return messages
        messages.extend(self._poll_new(timeout=timeout))
        return messages

    def poll_until(self, predicate, timeout: float = 3.0):
        collected = []
        deadline = time.time() + timeout
        while time.time() < deadline:
            remaining = max(0.005, min(0.05, deadline - time.time()))
            collected.extend(self.poll(timeout=remaining))
            if predicate(collected):
                return collected
        return collected


class OsmProcess:
    """Manages one desktop simulator subprocess and its stdin protocol."""

    def __init__(self, port: int, name: str = "OSM", work_dir: str = None,
                 auto_pair: bool = True, env_overrides: dict | None = None):
        self.port = port
        self.name = name
        self.auto_pair = auto_pair
        self.proc = None
        self.work_dir = work_dir
        self.env_overrides = env_overrides or {}

    def start(self, clean: bool = True) -> bool:
        if clean:
            base = self.work_dir or "."
            for f in DATA_FILES:
                path = os.path.join(base, f)
                if os.path.exists(path):
                    os.remove(path)
            sd = os.path.join(base, "sdcard")
            if os.path.isdir(sd):
                shutil.rmtree(sd, ignore_errors=True)
        env = os.environ.copy()
        env["SDL_VIDEODRIVER"] = "dummy"
        env["LD_LIBRARY_PATH"] = env.get("LD_LIBRARY_PATH", "") + ":" + \
            os.path.expanduser("~/opt/sdl2/lib")
        env["OSM_AUTO_PAIR"] = "1" if self.auto_pair else "0"
        env.update(self.env_overrides)
        try:
            self.proc = subprocess.Popen(
                [BINARY, "--port", str(self.port)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, env=env, cwd=self.work_dir,
            )
        except FileNotFoundError:
            return False
        # Probe the debug command channel: a locked boot keeps the host
        # transport stopped/unreachable, so the TCP port is intentionally not
        # listening until a PIN unlock starts it.
        resp = self.send_cmd("CMD:UI_STATE", timeout=5.0)
        return "CMD:UI:" in resp and self.proc.poll() is None

    def _stop_proc(self, do_kill: bool = False) -> str:
        err = ""
        if self.proc:
            if self.proc.poll() is None:
                if do_kill:
                    self.proc.kill()
                else:
                    self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
            try:
                err = self.proc.stderr.read().decode(errors="replace")
            except Exception:
                err = ""
            for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                try:
                    stream.close()
                except Exception:
                    pass
            self.proc = None
        return err

    def stop(self) -> str:
        return self._stop_proc(False)

    def kill(self) -> str:
        return self._stop_proc(True)

    def send_cmd(self, cmd: str, timeout: float = 5.0) -> str:
        assert self.proc and self.proc.poll() is None, "OSM not running"
        self.proc.stdin.write(f"{cmd}\n".encode())
        self.proc.stdin.flush()
        is_state = cmd.strip() == "CMD:STATE"
        buf = b""
        fd = self.proc.stdout.fileno()
        deadline = time.time() + timeout
        stops = ("CMD:OK:", "CMD:ERR:", "CMD:IDENTITY:", "CMD:TIME:",
                 "CMD:DEVICE:", "CMD:DIAG:", "CMD:LOCK_STATE:",
                 "CMD:PRIVKEY:", "CMD:RECOVERY_STATE:", "CMD:PM_STATE:",
                 "CMD:TOTP_STATE:", "CMD:RECT:", "CMD:UI:", "CMD:TEXT:")
        while time.time() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.05)
            if ready:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                buf += chunk
                text = buf.decode(errors="replace")
                if is_state:
                    if "CMD:STATE:END" in text:
                        break
                else:
                    if any(line.strip().startswith(stops)
                           for line in text.splitlines()):
                        break
            if self.proc.poll() is not None:
                break
        result = []
        for line in buf.decode(errors="replace").split("\n"):
            line = line.strip()
            if line.startswith("CMD:"):
                result.append(line)
        return "\n".join(result)


# ---- Shared test helpers ----

def start_osm(work_dir: str, name: str = "Alice", port: int | None = None,
              env_overrides: dict | None = None, auto_pair: bool = True,
              clean: bool = True) -> OsmProcess:
    port = port or free_port()
    osm = OsmProcess(port, name, work_dir=work_dir, auto_pair=auto_pair,
                     env_overrides=env_overrides)
    assert osm.start(clean=clean), f"OSM {name} failed to start"
    return osm


def device_pubkey_b64(osm: OsmProcess) -> str:
    resp = osm.send_cmd("CMD:IDENTITY")
    for line in resp.splitlines():
        if line.startswith("CMD:IDENTITY:"):
            return line.split("CMD:IDENTITY:", 1)[1].strip()
    raise AssertionError(f"no identity in {resp!r}")


def device_pubkey(osm: OsmProcess) -> bytes:
    return base64.b64decode(device_pubkey_b64(osm))


def device_privkey(osm: OsmProcess) -> bytes:
    resp = osm.send_cmd("CMD:PRIVKEY")
    for line in resp.splitlines():
        if line.startswith("CMD:PRIVKEY:"):
            return base64.b64decode(line.split("CMD:PRIVKEY:", 1)[1].strip())
    raise AssertionError(f"no private key in {resp!r}")


def parse_state(osm: OsmProcess) -> dict:
    text = osm.send_cmd("CMD:STATE")
    st = {
        "contacts": {}, "contact_list": [], "messages": [],
        "hosts": [], "pending_keys": [], "active_host": "",
        "raw": text,
    }
    for line in text.splitlines():
        if line.startswith("CMD:STATE:"):
            for item in line[len("CMD:STATE:"):].split(","):
                if "=" in item:
                    k, v = item.split("=", 1)
                    val = int(v) if v.lstrip("-").isdigit() else v
                    if k == "contacts":
                        st["contact_count"] = val
                    else:
                        st[k] = val
        elif line.startswith("CMD:ACTIVE_HOST:"):
            st["active_host"] = line[len("CMD:ACTIVE_HOST:"):]
        elif line.startswith("CMD:HOST:"):
            p = line.split(":", 6)
            if len(p) == 7:
                st["hosts"].append({
                    "idx": int(p[2]), "id": p[3],
                    "name": b64url_decode(p[4]),
                    "connected": p[5] == "1", "active": p[6] == "1",
                })
        elif line.startswith("CMD:CONTACT:"):
            _, _, mid, name, status, pub = line.split(":", 5)
            entry = {"id": int(mid), "name": name,
                     "status": status, "pubkey": pub}
            st["contact_list"].append(entry)
            st["contacts"][name] = entry
        elif line.startswith("CMD:PENDING:"):
            p = line.split(":", 3)
            if len(p) == 4:
                st["pending_keys"].append(p[3])
        elif line.startswith("CMD:MSG:"):
            p = line.split(":", 5)
            if len(p) == 6:
                st["messages"].append({
                    "id": int(p[2]), "cid": int(p[3]),
                    "dir": int(p[4]), "text": p[5],
                })
    return st


def wait_state(osm: OsmProcess, predicate, timeout: float = 4.0,
               desc: str = "state"):
    def check():
        st = parse_state(osm)
        return st if predicate(st) else None
    return wait_for(check, timeout=timeout, desc=desc)


def read_clock(osm: OsmProcess) -> dict | None:
    for line in osm.send_cmd("CMD:TIME").splitlines():
        if line.startswith("CMD:TIME:"):
            parts = line[len("CMD:TIME:"):].split(":")
            if len(parts) >= 5:
                return {
                    "epoch": int(parts[0]),
                    "local": ":".join(parts[1:4]),
                    "tz": int(parts[4]),
                }
    return None


def wait_clock_epoch(osm: OsmProcess, epoch: int, timeout: float = 3.0):
    def check():
        clk = read_clock(osm)
        return clk if clk and clk["epoch"] == epoch else None
    return wait_for(check, timeout=timeout, desc=f"clock epoch {epoch}")


def wait_until_count(ca: TcpClient, predicate, count: int = 1,
                     timeout: float = 3.0):
    msgs = ca.poll_until(
        lambda ms: sum(1 for _, d in ms if predicate(d)) >= count,
        timeout=timeout)
    matched = [d for _, d in msgs if predicate(d)]
    assert len(matched) >= count, (
        f"expected {count} matching messages, got {len(matched)}: "
        f"{[d[:100] for _, d in msgs]}")
    return matched


def wait_for_ack(ca: TcpClient, payload: bytes, timeout: float = 2.0):
    msg_id = TcpClient.compute_msg_id(payload)

    def check():
        ca.poll(timeout=0.05)
        return msg_id in ca.acks_received

    wait_for(check, timeout=timeout, desc=f"ACK for {payload[:30]!r}")


def wait_for_prompt(osm: OsmProcess, cmd: str, timeout: float = 3.0) -> str:
    def attempt():
        resp = osm.send_cmd(cmd)
        if "CMD:OK:" in resp:
            return resp
        return None
    return wait_for(attempt, timeout=timeout, desc=cmd)


def make_peer_keypair():
    import nacl.bindings
    sk = nacl.bindings.randombytes(32)
    pk = nacl.bindings.crypto_scalarmult_base(sk)
    return sk, pk


def encrypt_from_peer(plaintext, peer_pub: bytes, peer_sk: bytes) -> str:
    import nacl.bindings
    if isinstance(plaintext, str):
        plaintext = plaintext.encode()
    nonce = nacl.bindings.randombytes(24)
    ct = nacl.bindings.crypto_box(plaintext, nonce, peer_pub, peer_sk)
    return base64.b64encode(nonce + ct).decode()


def decrypt_from_device(cipher_b64: str, device_pub: bytes,
                        peer_sk: bytes) -> str:
    import nacl.bindings
    raw = base64.b64decode(cipher_b64)
    pt = nacl.bindings.crypto_box_open(raw[24:], raw[:24], device_pub, peer_sk)
    return pt.decode()


def parse_msg_envelope(data: bytes) -> tuple[str, str]:
    assert data.startswith(b"OSM:MSG:"), data[:80]
    recipient_b64, cipher = data[len("OSM:MSG:"):].decode().split(":", 1)
    return b64url_decode(recipient_b64), cipher


def parse_key_envelope(data: bytes) -> tuple[str, str]:
    assert data.startswith(b"OSM:KEY:"), data[:80]
    recipient_b64, key = data[len("OSM:KEY:"):].decode().split(":", 1)
    return b64url_decode(recipient_b64), key


def establish_contact(osm: OsmProcess, ca: TcpClient, name: str = "TestPeer",
                      peer_sk: bytes | None = None,
                      dev_pub: bytes | None = None):
    if dev_pub is None:
        dev_pub = device_pubkey(osm)
    resp = osm.send_cmd(f"CMD:ADD:{name}")
    assert f"CMD:OK:add:{name}" in resp, resp
    kex_msgs = wait_until_count(ca, lambda d: d.startswith(b"OSM:KEY:"), 1)
    recipient, key_b64 = parse_key_envelope(kex_msgs[0])
    assert recipient == name and key_b64 == base64.b64encode(dev_pub).decode()
    if peer_sk is None:
        peer_sk, peer_pk = make_peer_keypair()
    else:
        import nacl.bindings
        peer_pk = nacl.bindings.crypto_scalarmult_base(peer_sk)
    ca.send_message(CHAR_UUID_RX,
                    b"OSM:KEY:" + base64.b64encode(peer_pk))
    wait_state(osm, lambda st: st["pending"] >= 1, desc="pending key")
    resp = osm.send_cmd(f"CMD:ASSIGN:{name}")
    assert f"CMD:OK:assign:{name}:ESTABLISHED" in resp, resp
    wait_state(osm, lambda st: st["outbox"] == 0,
               desc="outbox cleared after KEX ACK")
    return peer_sk, peer_pk


def setup_single_peer(tmp_path, tag: str = "single", name: str = "Alice",
                      contact: str = "TestPeer", env_overrides=None):
    work = make_work(tmp_path, tag)
    osm = start_osm(work, name, env_overrides=env_overrides)
    ca = TcpClient(osm.port, "CA")
    try:
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        assert ca.connect(), "CA failed to connect"
        dev_pub = device_pubkey(osm)
        peer_sk, peer_pk = establish_contact(osm, ca, contact, dev_pub=dev_pub)
        return {"work": work, "osm": osm, "port": osm.port, "ca": ca,
                "dev_pub": dev_pub, "peer_sk": peer_sk, "peer_pk": peer_pk,
                "contact": contact}
    except Exception:
        ca.disconnect()
        osm.stop()
        raise


def cleanup_ctx(ctx: dict | None, restart: bool = False):
    if not ctx:
        return
    ca = ctx.get("ca")
    if ca:
        try:
            ca.disconnect()
        except Exception:
            pass
    osm = ctx.get("osm")
    if osm:
        osm.stop()


def send_from_osm(osm: OsmProcess, contact: str, text: str) -> int:
    resp = osm.send_cmd(f"CMD:SEND:{contact}:{text}")
    assert f"CMD:OK:send:{contact}:" in resp, resp
    return int(resp.rsplit(":", 1)[-1])


def collect_osm_msgs(ca: TcpClient, count: int, timeout: float = 3.0):
    msgs = wait_until_count(
        ca, lambda d: d.startswith(b"OSM:MSG:"), count, timeout=timeout)
    return msgs[:count]


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_tcp_framing_boundaries_and_malformed_fragments(tmp_path):
    work = make_work(tmp_path, "framing")
    osm = start_osm(work, "OSM-Frame")
    ca = TcpClient(osm.port, "CA-Frame")
    try:
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        assert ca.connect(), "CA failed to connect"

        # Set a known clock via a valid frame, then prove malformed fragments
        # are rejected without changing state.
        epoch1 = 1966632100
        epoch1_env = f"OSM:TIME:{epoch1}:0".encode()
        ca.send_message(CHAR_UUID_RX, epoch1_env)
        wait_clock_epoch(osm, epoch1)
        wait_for_ack(ca, epoch1_env)

        ca.acks_received.clear()
        epoch_bad = 1966632999
        bad_time = f"OSM:TIME:{epoch_bad}:0".encode()
        # 1- and 2-byte fragments (too short for the 3-byte header).
        ca.send_raw_frame(b"\x00")
        ca.send_raw_frame(b"\x01\x00")
        # START with no total-length field.
        ca.send_fragment(FRAG_FLAG_START, 0)
        # START|END declaring total_len=0 with payload that must be ignored.
        ca.send_fragment(FRAG_FLAG_START | FRAG_FLAG_END, 0, bad_time,
                         total_len=0)
        # Orphan continuation sequence without a START.
        ca.send_fragment(0, 999, bad_time)
        # Abort an active reassembly with a mismatched sequence number.
        ca.send_fragment(FRAG_FLAG_START, 0, bad_time[:4],
                         total_len=len(bad_time))
        ca.send_fragment(0, 5, bad_time[4:])

        # Synchronise on the same TCP connection with DIAG_REQ: all malformed
        # frames above were processed first.  They must not have moved the
        # clock or produced ACKs.
        diag_env = b"OSM:DIAG_REQ"
        ca.send_message(CHAR_UUID_RX, diag_env)
        diag_msgs = wait_until_count(ca, lambda d: d.startswith(b"OSM:DIAG:"), 1)
        assert json.loads(diag_msgs[0].decode()[len("OSM:DIAG:"):])["fw"] == APP_VERSION
        clk = read_clock(osm)
        assert epoch1 <= clk["epoch"] <= epoch1 + 5, clk
        assert ca.acks_received == [TcpClient.compute_msg_id(diag_env)], \
            ca.acks_received

        # Transport message-size boundary: 4096 bytes is reassembled and
        # acknowledged; 4097 is rejected (no ACK) and does not wedge the link.
        accepted = b"OSM:FW_ABORT" + b" " * (4096 - len("OSM:FW_ABORT"))
        ca.acks_received.clear()
        ca.send_message(CHAR_UUID_RX, accepted)
        wait_for_ack(ca, accepted)

        oversized = b"OSM:FW_ABORT" + b" " * (4097 - len("OSM:FW_ABORT"))
        ca.acks_received.clear()
        ca.send_message(CHAR_UUID_RX, oversized)
        ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
        wait_until_count(ca, lambda d: d.startswith(b"OSM:DIAG:"), 1)
        wait_for_ack(ca, b"OSM:DIAG_REQ")
        assert TcpClient.compute_msg_id(oversized) not in ca.acks_received
        assert ca.acks_received == [TcpClient.compute_msg_id(b"OSM:DIAG_REQ")]

        # Malformed/out-of-range TIME envelopes leave the clock untouched.
        for bad in (b"OSM:TIME:bogus", b"OSM:TIME:0:0",
                    b"OSM:TIME:4102444800:0", b"OSM:TIME:1966632000:9999",
                    b"OSM:TIME:1966632000:-300junk"):
            ca.send_message(CHAR_UUID_RX, bad)
        ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
        wait_until_count(ca, lambda d: d.startswith(b"OSM:DIAG:"), 1)
        clk = read_clock(osm)
        assert epoch1 <= clk["epoch"] <= epoch1 + 5, clk

        # A valid frame still works after all malformed traffic.
        epoch2 = epoch1 + 10
        ca.send_message(CHAR_UUID_RX, f"OSM:TIME:{epoch2}:0".encode())
        wait_clock_epoch(osm, epoch2)
        assert osm.proc.poll() is None, "OSM crashed on malformed frames"
    finally:
        ca.disconnect()
        osm.stop()


LOW_ORDER_X25519_POINTS = [
    bytes(32),
    bytes([1]) + bytes(31),
    bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    bytes.fromhex("ec" + "ff" * 30 + "7f"),
    bytes.fromhex("ed" + "ff" * 30 + "7f"),
    bytes.fromhex("ee" + "ff" * 30 + "7f"),
]


def test_low_order_public_keys_rejected(tmp_path):
    osm = start_osm(make_work(tmp_path, "loworder"), "OSM-LowOrder")
    ca = None
    try:
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        _, good_pk = make_peer_keypair()
        good_b64 = base64.b64encode(good_pk).decode()
        assert "CMD:OK:add_contact:Good" in osm.send_cmd(
            f"CMD:ADD_CONTACT:Good:2:{good_b64}")
        for i, key in enumerate(LOW_ORDER_X25519_POINTS):
            assert len(key) == 32
            resp = osm.send_cmd(
                f"CMD:ADD_CONTACT:Low{i}:2:{base64.b64encode(key).decode()}")
            assert "CMD:ERR:invalid_contact_pubkey" in resp, (
                i, key.hex(), resp)

        ca = TcpClient(osm.port, "CA-LowOrder")
        assert ca.connect(), ca.last_error
        _, pending_pk = make_peer_keypair()
        pending_b64 = base64.b64encode(pending_pk).decode()
        low_env = b"OSM:KEY:" + base64.b64encode(LOW_ORDER_X25519_POINTS[2])
        ca.send_message(CHAR_UUID_RX, low_env)
        good_env = b"OSM:KEY:" + pending_b64.encode()
        ca.send_message(CHAR_UUID_RX, good_env)
        st = wait_state(osm, lambda s: len(s["pending_keys"]) == 1,
                        desc="only valid pending key queued")
        assert st["pending_keys"] == [pending_b64], st["pending_keys"]
    finally:
        if ca:
            ca.disconnect()
        osm.stop()


def test_send_without_valid_peer_key_fails_without_plaintext_enqueue(tmp_path):
    osm = start_osm(make_work(tmp_path, "nokey"), "OSM-NoKey")
    try:
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        # Established contact with an empty public key (possible via a legacy
        # or imported record) must refuse encryption instead of substituting
        # an unencrypted placeholder envelope.
        assert "CMD:OK:add_contact:NoKey" in osm.send_cmd(
            "CMD:ADD_CONTACT:NoKey:2:")
        assert "CMD:ERR:send_msg_add_failed" in osm.send_cmd(
            "CMD:SEND:NoKey:secret")
        st = parse_state(osm)
        assert not st["messages"] and st["outbox"] == 0, st

        # The conversation UI shows visible feedback and keeps the draft.
        out = osm.send_cmd("CMD:UI_COMPOSE:NoKey:keep-draft")
        assert "CMD:OK:ui_compose:NoKey" in out, out
        assert osm.send_cmd("CMD:TEXT:conversation_feedback").endswith(
            "Could not encrypt message")
        st = parse_state(osm)
        assert not st["messages"] and st["outbox"] == 0, st
    finally:
        osm.stop()


def test_input_validation_and_partial_tcp_frames(tmp_path):
    work = make_work(tmp_path, "validation")
    osm = start_osm(work, "OSM-Valid")
    ca = None
    raw = None
    try:
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        ident = osm.send_cmd("CMD:IDENTITY")
        pub = ident.split("CMD:IDENTITY:", 1)[1].strip()

        # Invalid imported identity must not replace the working keypair.
        assert "CMD:ERR:set_identity_invalid" in osm.send_cmd(
            "CMD:SET_IDENTITY:not-base64!!:also-bad!!")
        assert osm.send_cmd("CMD:IDENTITY") == ident

        # Contact names/status/keys are validated at every entry point.
        assert "CMD:ERR:invalid_contact_name" in osm.send_cmd(
            'CMD:ADD_CONTACT:Bad"Name:2:' + pub)
        assert "CMD:ERR:invalid_contact_name" in osm.send_cmd(
            "CMD:ADD_CONTACT:Bad\\Name:2:" + pub)
        assert "CMD:ERR:invalid_contact_status" in osm.send_cmd(
            "CMD:ADD_CONTACT:Alice:9:" + pub)
        assert "CMD:ERR:invalid_contact_pubkey" in osm.send_cmd(
            "CMD:ADD_CONTACT:Alice:2:notbase64")
        assert "CMD:OK:add_contact:" in osm.send_cmd(
            "CMD:ADD_CONTACT:" + "B" * 63 + ":2:" + pub)
        assert "CMD:ERR:invalid_contact_name" in osm.send_cmd(
            "CMD:ADD_CONTACT:" + "C" * 64 + ":2:" + pub)
        assert "CMD:OK:add_contact:Alice" in osm.send_cmd(
            "CMD:ADD_CONTACT:Alice:2:" + pub)
        assert "CMD:ERR:contact_exists" in osm.send_cmd(
            "CMD:ADD_CONTACT:Alice:2:" + pub)
        assert "CMD:ERR:add_failed" in osm.send_cmd("CMD:ADD:Alice")
        assert "CMD:ERR:add_failed" in osm.send_cmd('CMD:ADD:Bad"Name')
        assert "CMD:ERR:invalid_contact_name" in osm.send_cmd(
            'CMD:RENAME:Alice:Bad"Name')
        assert "CMD:ERR:invalid_contact_name" in osm.send_cmd(
            "CMD:RENAME:Alice:" + "A" * 64)

        # Message text over MAX_TEXT_LEN-1 is rejected, not truncated.
        assert "CMD:ERR:send_msg_add_failed" in osm.send_cmd(
            "CMD:SEND:Alice:" + "X" * 1024)
        state = osm.send_cmd("CMD:STATE")
        assert state.count("CMD:MSG:") == 0, state
        assert "CMD:OK:send:Alice:" in osm.send_cmd(
            "CMD:SEND:Alice:" + "Y" * 1023)
        st = parse_state(osm)
        assert len(st["messages"]) == 1 and st["messages"][0]["text"] == "Y" * 1023

        # Invalid targets fail gracefully without breaking the device.
        assert "CMD:ERR:contact_not_found:Missing" in osm.send_cmd(
            "CMD:SEND:Missing:hello")
        assert "CMD:ERR:contact_not_found:GhostPeer" in osm.send_cmd(
            "CMD:COMPLETE:GhostPeer")
        assert "CMD:ERR:no_pending_keys" in osm.send_cmd("CMD:ASSIGN:GhostPeer")
        assert "CMD:ERR:msg_not_found:nope" in osm.send_cmd(
            "CMD:DELETE_MSG:nope")
        assert "CMD:OK:add:RealPeer" in osm.send_cmd("CMD:ADD:RealPeer")

        # Pair a host, then split a TCP frame across single-byte writes.
        ca = TcpClient(osm.port, "Laptop")
        assert ca.connect(), "CA failed to pair/connect"
        ca.poll(timeout=0.2)  # drain the queued RealPeer KEX
        epoch = 1966632100
        payload = f"OSM:TIME:{epoch}:0".encode()
        frag = (struct.pack("<BH", FRAG_FLAG_START | FRAG_FLAG_END, 0) +
                struct.pack("<H", len(payload)) + payload)
        frame = struct.pack("!IH", len(frag), CHAR_UUID_RX) + frag
        ca.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        ca.sock.setblocking(True)
        try:
            for b in frame:
                ca.sock.sendall(bytes([b]))
                time.sleep(0.001)
        finally:
            ca.sock.setblocking(False)
        wait_clock_epoch(osm, epoch)

        # Malformed START (no total-length field) is ignored and does not
        # wedge reassembly for the next valid message.
        ca.send_raw_frame(struct.pack("<BH", FRAG_FLAG_START, 0) + b"\x00")
        epoch2 = epoch + 10
        ca.send_message(CHAR_UUID_RX, f"OSM:TIME:{epoch2}:0".encode())
        wait_clock_epoch(osm, epoch2)

        # Oversized TCP frame disconnects only that bad client.
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.settimeout(2)
        raw.connect(("127.0.0.1", osm.port))
        raw.sendall(struct.pack("!IH", 5000, CHAR_UUID_RX) + b"x" * 16)
        raw.settimeout(1)
        closed = False
        for _ in range(20):
            try:
                data = raw.recv(256)
                if data == b"":
                    closed = True
                    break
            except ConnectionResetError:
                closed = True
                break
            except socket.timeout:
                continue
        assert closed, "OSM did not close connection after oversized frame"
        raw.close()
        raw = None

        ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
        diag = wait_until_count(ca, lambda d: d.startswith(b"OSM:DIAG:"), 1)[0]
        assert json.loads(diag.decode()[len("OSM:DIAG:"):])["fw"] == APP_VERSION
        assert osm.proc.poll() is None
    finally:
        if raw:
            raw.close()
        if ca:
            ca.disconnect()
        osm.stop()


def test_diag_and_host_protocol(tmp_path):
    work = make_work(tmp_path, "diag")
    osm = start_osm(work, "OSM-A")
    ca = ca2 = rogue = None
    try:
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        ca = TcpClient(osm.port, "Laptop")
        assert ca.connect(), ca.last_error
        assert ca.device_id and re.fullmatch(r"OSM-[0-9A-Fa-f]{12}", ca.device_id)
        assert ca.fw_version == APP_VERSION and ca.build_id
        dev = osm.send_cmd("CMD:DEVICE")
        assert ca.device_id in dev and ":1" in dev

        # Diagnostics request is answered directly over TX, not via outbox.
        ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
        diag_msg = wait_until_count(ca, lambda d: d.startswith(b"OSM:DIAG:"), 1)[0]
        diag = json.loads(diag_msg.decode()[len("OSM:DIAG:"):])
        assert diag["fw"] == APP_VERSION and diag["build"] == ca.build_id, diag
        for key in ("reset", "uptime", "heap_free", "heap_total",
                    "storage_total", "tasks"):
            assert key in diag, (key, diag)
        assert isinstance(diag["tasks"], list) and diag["tasks"]
        assert parse_state(osm)["outbox"] == 0

        # Device name update is broadcast to connected hosts.
        assert "CMD:OK:set_name" in osm.send_cmd("CMD:SET_NAME:Lab Unit")
        name_msg = wait_until_count(
            ca, lambda d: d.startswith(b"OSM:DEV_NAME:"), 1)[0]
        assert b64url_decode(name_msg.decode()[len("OSM:DEV_NAME:"):]) == "Lab Unit"

        # Unpaired socket cannot query diagnostics, send messages or set time.
        baseline = read_clock(osm)["epoch"]
        rogue = TcpClient(osm.port, "Rogue")
        assert rogue.connect(pair=False), "raw socket failed"
        rogue.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
        rogue.send_message(CHAR_UUID_RX, b"OSM:MSG:Unauthenticated")
        rogue.send_message(CHAR_UUID_RX, b"OSM:TIME:1966632000:0")
        time.sleep(0.15)
        rogue_msgs = rogue.poll(timeout=0.05)
        assert not any(d.startswith(b"OSM:DIAG:") for _, d in rogue_msgs)
        clk = read_clock(osm)
        assert baseline <= clk["epoch"] <= baseline + 3, (baseline, clk)
        assert osm.proc.poll() is None

        # Wrong auth MAC for a known host is rejected without authenticating.
        rogue.send_message(
            CHAR_UUID_RX,
            f"OSM:AUTH_REQ:{ca.host_id}:{b64url_encode('Rogue')}".encode())
        chal_msgs = wait_until_count(
            rogue, lambda d: d.startswith(b"OSM:AUTH_CHALLENGE:"), 1, timeout=2)
        nonce = chal_msgs[0].decode().split(":")[-1]
        bad_mac = base64.urlsafe_b64encode(bytes(32)).decode().rstrip("=")
        rogue.send_message(
            CHAR_UUID_RX,
            f"OSM:AUTH_RESPONSE:{ca.host_id}:{nonce}:{bad_mac}".encode())
        rej = rogue.poll_until(
            lambda ms: any(d.startswith(b"OSM:UNPAIRED:") for _, d in ms),
            timeout=2)
        assert rej, "bad AUTH_RESPONSE MAC was not rejected"

        # Active-host routing: establish one contact, pair a second host and
        # switch the active host; envelopes go only to the active host.
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        establish_contact(osm, ca, "Peer")
        ca2 = TcpClient(osm.port, "Phone")
        assert ca2.connect(), ca2.last_error
        st = parse_state(osm)
        assert len(st["hosts"]) == 2
        assert st["active_host"] == ca.host_id
        send_from_osm(osm, "Peer", "to laptop")
        envs = collect_osm_msgs(ca, 1)
        recipient, cipher = parse_msg_envelope(envs[0])
        assert recipient == "Peer" and "to laptop" not in cipher
        assert not any(d.startswith(b"OSM:MSG:") for _, d in ca2.poll(0.15))
        wait_state(osm, lambda s: s["outbox"] == 0, desc="laptop ACK")
        assert "CMD:OK:set_active_host" in osm.send_cmd(
            f"CMD:SET_ACTIVE_HOST:{ca2.host_id}")
        send_from_osm(osm, "Peer", "to phone")
        envs2 = collect_osm_msgs(ca2, 1)
        recipient2, _ = parse_msg_envelope(envs2[0])
        assert recipient2 == "Peer"
        assert not any(d.startswith(b"OSM:MSG:") for _, d in ca.poll(0.15))
        wait_state(osm, lambda s: s["outbox"] == 0, desc="phone ACK")

        # Host-initiated unpair removes the second host.
        ca2.send_message(CHAR_UUID_RX, f"OSM:UNPAIR:{ca2.host_id}".encode())
        ack = ca2.poll_until(
            lambda ms: any(d.startswith(b"OSM:UNPAIRED:") and b":ok" in d
                           for _, d in ms), timeout=2)
        assert ack, "UNPAIR ack missing"
        st = wait_state(osm, lambda s: len(s["hosts"]) == 1, desc="host removed")
        assert st["active_host"] == ca.host_id

        # Device-initiated unpair notifies the connected host.
        assert "CMD:OK:unpair_host" in osm.send_cmd(
            f"CMD:UNPAIR_HOST:{ca.host_id}")
        removed = ca.poll_until(
            lambda ms: any(d.startswith(b"OSM:UNPAIRED:") and b":removed" in d
                           for _, d in ms), timeout=2)
        assert removed, "device unpair notification missing"
        wait_state(osm, lambda s: len(s["hosts"]) == 0, desc="all hosts removed")
    finally:
        for c in (ca, ca2, rogue):
            if c:
                c.disconnect()
        osm.stop()


def test_manual_pair_approval_and_deny(tmp_path):
    osm = start_osm(make_work(tmp_path, "manual"), "OSM-Manual",
                    auto_pair=False)
    ca = denied = None
    try:
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        ca = TcpClient(osm.port, "Manual")
        assert ca.connect(pair=False), "socket failed"
        ca.pair_request("Manual")
        wait_for_prompt(osm, "CMD:PAIR_APPROVE")
        assert ca._wait_auth(b"OSM:PAIR_OK2:", timeout=3), "pair approval failed"
        assert ca.token and ca.device_id

        denied = TcpClient(osm.port, "Denied")
        assert denied.connect(pair=False)
        denied.pair_request("Denied")
        wait_for_prompt(osm, "CMD:PAIR_DENY")
        msgs = denied.poll_until(
            lambda ms: any(d.startswith(b"OSM:PAIR_DENIED:") for _, d in ms),
            timeout=2)
        assert msgs, "denial not delivered"
        st = parse_state(osm)
        assert len(st["hosts"]) == 1 and st["hosts"][0]["id"] == ca.host_id
    finally:
        for c in (ca, denied):
            if c:
                c.disconnect()
        osm.stop()


def test_anonymous_kex_pending_dedup_outbound_metadata_and_persistence(tmp_path):
    work = make_work(tmp_path, "kex_pending")
    port = free_port()
    osm = start_osm(work, "OSM-Key", port=port)
    ca = None
    try:
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        assert osm.send_cmd("CMD:SET_NAME:OSM-Key") in ("CMD:OK:set_name",)
        dev_pub_b64 = device_pubkey_b64(osm)
        ca = TcpClient(port, "CA-Key")
        assert ca.connect(), ca.last_error

        # Outbound KEX carries recipient metadata and the device pubkey.
        resp = osm.send_cmd("CMD:ADD:Bob")
        assert "CMD:OK:add:Bob" in resp, resp
        kex = wait_until_count(ca, lambda d: d.startswith(b"OSM:KEY:"), 1)[0]
        recipient, key_b64 = parse_key_envelope(kex)
        assert recipient == "Bob" and key_b64 == dev_pub_b64
        assert b"OSM-Key" not in kex
        wait_state(osm, lambda s: s["outbox"] == 0, desc="KEX ACKed")

        # Anonymous inbound KEX queues once and dedupes repeats.
        sk1, pk1 = make_peer_keypair()
        env1 = b"OSM:KEY:" + base64.b64encode(pk1)
        ca.send_message(CHAR_UUID_RX, env1)
        st = wait_state(osm, lambda s: s["pending"] == 1, desc="first pending")
        assert st["pending_keys"] == [base64.b64encode(pk1).decode()]
        ca.send_message(CHAR_UUID_RX, env1)
        ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
        wait_until_count(ca, lambda d: d.startswith(b"OSM:DIAG:"), 1)
        assert parse_state(osm)["pending"] == 1

        # Alternate base64 spellings of the same key (unpadded and with
        # nonzero unused trailing bits) must not bypass duplicate detection.
        canon = base64.b64encode(pk1)
        unpadded = canon.rstrip(b"=")
        alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        idx = alphabet.index(canon[42])
        altered = canon[:42] + bytes([alphabet[idx | 1]])
        assert base64.b64decode(altered + b"=") == pk1
        for alias in (unpadded, altered):
            ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + alias)
        ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
        wait_until_count(ca, lambda d: d.startswith(b"OSM:DIAG:"), 1)
        st = parse_state(osm)
        assert st["pending"] == 1
        assert st["pending_keys"] == [canon.decode()]

        sk2, pk2 = make_peer_keypair()
        ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + base64.b64encode(pk2))
        st = wait_state(osm, lambda s: s["pending"] == 2, desc="second pending")

        # Pending keys survive restart and stay deduped after reload.
        ca.disconnect()
        osm.stop()
        osm = OsmProcess(port, "OSM-Key", work_dir=work)
        assert osm.start(clean=False), "restart failed"
        st = parse_state(osm)
        assert st["pending"] == 2
        assert st["pending_keys"] == [base64.b64encode(pk1).decode(),
                                      base64.b64encode(pk2).decode()]
        ca = TcpClient(port, "CA-Key")
        ca.host_id = ca.host_id  # new host pairs; pending keys are device-wide
        assert ca.connect(), ca.last_error
        ca.send_message(CHAR_UUID_RX, env1)
        ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
        wait_until_count(ca, lambda d: d.startswith(b"OSM:DIAG:"), 1)
        assert parse_state(osm)["pending"] == 2

        # Assigning binds the queued peer key to the existing contact.
        resp = osm.send_cmd("CMD:ASSIGN:Bob")
        assert "CMD:OK:assign:Bob:ESTABLISHED" in resp, resp
        st = parse_state(osm)
        assert st["contacts"]["Bob"]["status"] == "ESTABLISHED"
        assert st["contacts"]["Bob"]["pubkey"] == base64.b64encode(pk1).decode()
        assert st["pending"] == 1
    finally:
        if ca:
            ca.disconnect()
        osm.stop()


def test_lock_notifies_connected_hosts_and_stops_transport(tmp_path):
    work = make_work(tmp_path, "lock_notice")
    osm = start_osm(work, "OSM-Lock")
    ca = TcpClient(osm.port, "CA")
    try:
        assert "CMD:OK:keygen" in osm.send_cmd("CMD:KEYGEN")
        assert ca.connect(), "CA failed to connect"
        assert "CMD:OK:lock" in osm.send_cmd("CMD:LOCK")
        msgs = ca.poll_until(
            lambda received: any(d == b"OSM:LOCKED"
                                for _, d in received), timeout=2.0)
        assert any(d == b"OSM:LOCKED" for _, d in msgs), msgs
        # Locked devices stop the transport: the old socket stops working and
        # the TCP port stops accepting connections.
        deadline = time.time() + 2.0
        closed = False
        while time.time() < deadline:
            try:
                ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
                ca.poll(timeout=0.05)
            except OSError:
                closed = True
                break
            if not ca.sock:
                closed = True
                break
            # Device may take a poll tick to close; retry briefly.
            time.sleep(0.05)
        assert closed or not any(
            d.startswith(b"OSM:DIAG:")
            for _, d in ca.poll(timeout=0.05))
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(0.3)
        try:
            refused = probe.connect_ex(("127.0.0.1", osm.port)) != 0
        finally:
            probe.close()
        assert refused, "locked device unexpectedly accepts TCP connections"
    finally:
        ca.disconnect()
        osm.stop()


def test_ciphertext_replay_aliases_and_malformed_message_ack(tmp_path):
    ctx = setup_single_peer(tmp_path, "replay_alias")
    osm, ca = ctx["osm"], ctx["ca"]
    try:
        pub, sk = ctx["dev_pub"], ctx["peer_sk"]
        # Find a ciphertext with base64 padding so it has a non-padded alias.
        text = "Alias replay message"
        for idx in range(10):
            candidate = f"{text} {idx}"
            cipher = encrypt_from_peer(candidate, pub, sk)
            if cipher.endswith("="):
                text = candidate
                break
        else:
            raise AssertionError("could not produce padded base64 ciphertext")
        env = f"OSM:MSG:{cipher}".encode()
        alias = f"OSM:MSG:{cipher.rstrip('=')}".encode()
        ca.send_message(CHAR_UUID_RX, env)
        wait_for_ack(ca, env)
        ca.send_message(CHAR_UUID_RX, alias)
        wait_for_ack(ca, alias)
        st = wait_state(osm, lambda s: any(m["text"] == text
                                           for m in s["messages"]),
                        desc="first alias message stored")
        assert sum(1 for m in st["messages"] if m["text"] == text) == 1
        time.sleep(0.15)
        st = parse_state(osm)
        assert sum(1 for m in st["messages"] if m["text"] == text) == 1

        # Permanently malformed ciphertext must be ACKed/dropped even when a
        # pending key exists, instead of retrying forever.
        _, peer_pk = make_peer_keypair()
        ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + base64.b64encode(peer_pk))
        wait_state(osm, lambda s: len(s["pending_keys"]) == 1,
                   desc="pending key present")
        malformed = b"OSM:MSG:!!!"
        before = len(parse_state(osm)["messages"])
        ca.send_message(CHAR_UUID_RX, malformed)
        wait_for_ack(ca, malformed)
        time.sleep(0.1)
        assert len(parse_state(osm)["messages"]) == before
    finally:
        cleanup_ctx(ctx)


def test_outbox_retries_unacked_envelope_while_connection_stays_up(tmp_path):
    ctx = setup_single_peer(tmp_path, "outbox_retry",
                            env_overrides={"OSM_OUTBOX_RETRY_MS": "250"})
    osm, ca = ctx["osm"], ctx["ca"]
    try:
        ca.auto_ack = False
        contact = ctx["contact"]
        send_from_osm(osm, contact, "retry while connected")
        seen = []
        deadline = time.time() + 3.0
        while time.time() < deadline and len(seen) < 2:
            for _, data in ca.poll(timeout=0.1):
                if data.startswith(b"OSM:MSG:"):
                    seen.append(data)
        assert len(seen) >= 2, seen
        assert seen[0] == seen[1], (seen[0][:80], seen[1][:80])
        ca.send_ack(ca.compute_msg_id(seen[0]))
        wait_state(osm, lambda s: s["outbox"] == 0,
                   desc="ACK clears retried outbox entry")
    finally:
        cleanup_ctx(ctx)


def test_full_kex_bidirectional_encrypted_messaging_and_replay(tmp_path):
    alice = bob = None
    ca_a = ca_b = None
    try:
        alice = start_osm(make_work(tmp_path, "alice"), "Alice")
        bob = start_osm(make_work(tmp_path, "bob"), "Bob")
        assert alice.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        assert bob.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        pub_a, sk_a = device_pubkey(alice), device_privkey(alice)
        pub_b, sk_b = device_pubkey(bob), device_privkey(bob)
        ca_a, ca_b = TcpClient(alice.port, "CA-Alice"), TcpClient(bob.port, "CA-Bob")
        assert ca_a.connect() and ca_b.connect()

        # Full KEX: Alice ADD -> Bob CREATE/COMPLETE -> Alice ASSIGN.
        assert "CMD:OK:add:Bob" in alice.send_cmd("CMD:ADD:Bob")
        a_kex = wait_until_count(ca_a, lambda d: d.startswith(b"OSM:KEY:"), 1)[0]
        recipient, key_b64 = parse_key_envelope(a_kex)
        assert recipient == "Bob" and key_b64 == base64.b64encode(pub_a).decode()
        ca_b.send_message(CHAR_UUID_RX, a_kex)
        wait_state(bob, lambda s: s["pending"] == 1, desc="Bob pending key")
        assert "PENDING_RECEIVED" in bob.send_cmd("CMD:CREATE:Alice")
        assert "CMD:OK:complete:Alice:ESTABLISHED" in bob.send_cmd(
            "CMD:COMPLETE:Alice")
        b_kex = wait_until_count(ca_b, lambda d: d.startswith(b"OSM:KEY:"), 1)[0]
        recipient, key_b64 = parse_key_envelope(b_kex)
        assert recipient == "Alice" and key_b64 == base64.b64encode(pub_b).decode()
        ca_a.send_message(CHAR_UUID_RX, b_kex)
        wait_state(alice, lambda s: s["pending"] == 1, desc="Alice pending key")
        assert "CMD:OK:assign:Bob:ESTABLISHED" in alice.send_cmd(
            "CMD:ASSIGN:Bob")
        st_a = wait_state(alice, lambda s: s["outbox"] == 0, desc="Alice outbox clear")
        st_b = wait_state(bob, lambda s: s["outbox"] == 0, desc="Bob outbox clear")
        assert st_a["contacts"]["Bob"]["status"] == "ESTABLISHED"
        assert st_a["contacts"]["Bob"]["pubkey"] == base64.b64encode(pub_b).decode()
        assert st_b["contacts"]["Alice"]["status"] == "ESTABLISHED"
        assert st_b["contacts"]["Alice"]["pubkey"] == base64.b64encode(pub_a).decode()

        # Inbound encrypted messages both directions, whitespace tolerance and
        # ciphertext replay dedupe.
        a_to_b = ["Hello Bob, first msg!", "Second message to Bob"]
        for text in a_to_b:
            cipher = encrypt_from_peer(text, pub_b, sk_a)
            ca_b.send_message(CHAR_UUID_RX, f"OSM:MSG:{cipher}".encode())
            wait_state(bob, lambda s, t=text: any(m["text"] == t for m in s["messages"]),
                       desc=f"Bob decrypted {text!r}")
        b_to_a = ["Hi Alice, replying!", "Bob's second reply"]
        for text in b_to_a:
            cipher = encrypt_from_peer(text, pub_a, sk_b)
            ca_a.send_message(CHAR_UUID_RX, f"OSM:MSG:{cipher}".encode())
            wait_state(alice, lambda s, t=text: any(m["text"] == t for m in s["messages"]),
                       desc=f"Alice decrypted {text!r}")

        ws_cipher = encrypt_from_peer("Whitespace OK", pub_b, sk_a)
        ca_b.send_message(CHAR_UUID_RX,
                          f"OSM:MSG:{ws_cipher}\n\r  ".encode())
        wait_state(bob, lambda s: any(m["text"] == "Whitespace OK" for m in s["messages"]),
                   desc="whitespace-trimmed message")

        # Decrypted plaintext that is not valid UTF-8 is dropped/ACKed and
        # must not enter history (which would poison the next vault load).
        bad_utf8 = encrypt_from_peer(b"bad\xff", pub_b, sk_a)
        ca_b.send_message(CHAR_UUID_RX,
                          f"OSM:MSG:{bad_utf8}".encode())
        marker = encrypt_from_peer("after invalid utf8", pub_b, sk_a)
        ca_b.send_message(CHAR_UUID_RX,
                          f"OSM:MSG:{marker}".encode())
        wait_state(bob, lambda s: any(m["text"] == "after invalid utf8"
                                      for m in s["messages"]),
                   desc="message after invalid utf8")
        st_b = parse_state(bob)
        assert len(st_b["messages"]) == 4, st_b["messages"]
        assert all("\ufffd" not in m["text"] for m in st_b["messages"])

        dup_cipher = encrypt_from_peer("Replay duplicate test", pub_b, sk_a)
        dup_env = f"OSM:MSG:{dup_cipher}".encode()
        ca_b.send_message(CHAR_UUID_RX, dup_env)
        ca_b.send_message(CHAR_UUID_RX, dup_env)
        ca_b.send_message(CHAR_UUID_RX, b"OSM:MSG:after-replay")
        wait_state(bob, lambda s: any(m["text"] == "Replay duplicate test"
                                      for m in s["messages"]),
                   desc="replay message stored")
        st_b = parse_state(bob)
        assert sum(1 for m in st_b["messages"]
                   if m["text"] == "Replay duplicate test") == 1

        # Outbound encryption and recipient metadata both directions.
        send_from_osm(alice, "Bob", "Outbound from Alice")
        out_a = collect_osm_msgs(ca_a, 1)[0]
        recip, cipher = parse_msg_envelope(out_a)
        assert recip == "Bob"
        assert decrypt_from_device(cipher, pub_a, sk_b) == "Outbound from Alice"
        wait_state(alice, lambda s: s["outbox"] == 0, desc="Alice outbox ACK")

        send_from_osm(bob, "Alice", "Outbound from Bob")
        out_b = collect_osm_msgs(ca_b, 1)[0]
        recip, cipher = parse_msg_envelope(out_b)
        assert recip == "Alice"
        assert decrypt_from_device(cipher, pub_b, sk_a) == "Outbound from Bob"
        wait_state(bob, lambda s: s["outbox"] == 0, desc="Bob outbox ACK")

        # Queued messages while both hosts are offline are delivered on
        # reconnect and decrypt after cross-relay.
        ca_a.disconnect()
        ca_b.disconnect()
        send_from_osm(alice, "Bob", "Offline A2B")
        send_from_osm(bob, "Alice", "Offline B2A")
        wait_state(alice, lambda s: s["outbox"] == 1, desc="Alice queued")
        wait_state(bob, lambda s: s["outbox"] == 1, desc="Bob queued")
        assert ca_a.connect() and ca_b.connect()
        env_a = collect_osm_msgs(ca_a, 1)[0]
        env_b = collect_osm_msgs(ca_b, 1)[0]
        assert parse_msg_envelope(env_a)[0] == "Bob"
        assert parse_msg_envelope(env_b)[0] == "Alice"
        ca_b.send_message(CHAR_UUID_RX, env_a)
        ca_a.send_message(CHAR_UUID_RX, env_b)
        wait_state(bob, lambda s: any(m["text"] == "Offline A2B"
                                      for m in s["messages"]),
                   desc="Bob offline delivered")
        wait_state(alice, lambda s: any(m["text"] == "Offline B2A"
                                        for m in s["messages"]),
                   desc="Alice offline delivered")
        wait_state(alice, lambda s: s["outbox"] == 0, desc="Alice offline ACK")
        wait_state(bob, lambda s: s["outbox"] == 0, desc="Bob offline ACK")

        # Plaintext must never appear in process logs.
        err_alice = alice.stop()
        err_bob = bob.stop()
        for text in a_to_b + b_to_a + ["Whitespace OK", "Outbound from Alice",
                                       "Outbound from Bob", "Offline A2B",
                                       "Offline B2A"]:
            assert text not in err_alice and text not in err_bob, text
    finally:
        for c in (ca_a, ca_b):
            if c:
                c.disconnect()
        for o in (alice, bob):
            if o:
                o.stop()


def test_offline_outbox_delivery_and_restart_persistence(tmp_path):
    work = make_work(tmp_path, "offline")
    port = free_port()
    osm = start_osm(work, "OSM-Offline", port=port)
    ca = None
    try:
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        ca = TcpClient(port, "CA-Offline")
        assert ca.connect(), ca.last_error
        dev_pub = device_pubkey(osm)
        peer_sk, peer_pk = make_peer_keypair()

        # KEX interrupted before delivery is resent on reconnect.
        assert "CMD:OK:add:Peer" in osm.send_cmd("CMD:ADD:Peer")
        wait_state(osm, lambda s: s["outbox"] == 1, desc="queued KEX")
        ca.disconnect()
        assert ca.connect(), ca.last_error
        kex = wait_until_count(ca, lambda d: d.startswith(b"OSM:KEY:"), 1)[0]
        assert parse_key_envelope(kex)[0] == "Peer"
        ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + base64.b64encode(peer_pk))
        wait_state(osm, lambda s: s["pending"] == 1, desc="pending after reconnect")
        assert "CMD:OK:assign:Peer:ESTABLISHED" in osm.send_cmd("CMD:ASSIGN:Peer")
        wait_state(osm, lambda s: s["outbox"] == 0, desc="KEX ACK clears outbox")

        # Offline messages arrive in FIFO order after reconnect.
        ca.disconnect()
        texts = [f"queued msg {i}" for i in range(5)]
        for t in texts:
            send_from_osm(osm, "Peer", t)
        wait_state(osm, lambda s: s["outbox"] == 5, desc="5 queued")
        assert ca.connect(), ca.last_error
        envs = collect_osm_msgs(ca, 5)
        decrypted = [decrypt_from_device(parse_msg_envelope(e)[1], dev_pub, peer_sk)
                     for e in envs]
        assert decrypted == texts
        wait_state(osm, lambda s: s["outbox"] == 0, desc="ACK clears queue")

        # SIGKILL persistence: queued outbox survives an ungraceful kill.
        ca.disconnect()
        persist = [f"after kill {i}" for i in range(3)]
        for t in persist:
            send_from_osm(osm, "Peer", t)
        wait_state(osm, lambda s: s["outbox"] == 3, desc="3 queued before kill")
        osm.kill()
        assert os.path.exists(os.path.join(work, "osm_data.img"))
        osm = OsmProcess(port, "OSM-Offline", work_dir=work)
        assert osm.start(clean=False), "restart after SIGKILL failed"
        ca.disconnect()
        assert ca.connect(), "CA reconnect after restart failed"
        envs = collect_osm_msgs(ca, 3)
        decrypted = [decrypt_from_device(parse_msg_envelope(e)[1], dev_pub, peer_sk)
                     for e in envs]
        assert decrypted == persist
        wait_state(osm, lambda s: s["outbox"] == 0, desc="restart outbox ACK")
    finally:
        if ca:
            ca.disconnect()
        if osm:
            osm.stop()


def test_ack_outbox_clearing_restart_and_out_of_order(tmp_path):
    ctx = setup_single_peer(tmp_path, "ack")
    osm, ca = ctx["osm"], ctx["ca"]
    work = ctx["work"]
    try:
        # Manual out-of-order ACKs clear every queued envelope.
        ca.poll(timeout=0.05)
        ca.acks_received.clear()
        ca.auto_ack = False
        for i in range(3):
            send_from_osm(osm, ctx["contact"], f"ooo msg {i}")
        wait_state(osm, lambda s: s["outbox"] == 3, desc="3 sent unacked")
        msgs = collect_osm_msgs(ca, 3)
        assert len(ca.acks_received) == 0
        for msg in reversed(msgs):
            ca.send_ack(TcpClient.compute_msg_id(msg))
            time.sleep(0.01)
        wait_state(osm, lambda s: s["outbox"] == 0, desc="out-of-order ACK clear")
        ca.auto_ack = True

        # Empty outbox persists across restart.
        ca.disconnect()
        osm.stop()
        port = ctx["port"]
        osm = OsmProcess(port, "Alice", work_dir=work)
        assert osm.start(clean=False), "restart failed"
        assert ca.connect(), ca.last_error
        assert parse_state(osm)["outbox"] == 0
        assert len(parse_state(osm)["messages"]) == 3

        # Offline queue ACKed after restart, then empty state persists again.
        ca.disconnect()
        send_from_osm(osm, ctx["contact"], "after restart 1")
        send_from_osm(osm, ctx["contact"], "after restart 2")
        wait_state(osm, lambda s: s["outbox"] == 2, desc="2 queued")
        assert ca.connect(), ca.last_error
        collect_osm_msgs(ca, 2)
        wait_state(osm, lambda s: s["outbox"] == 0, desc="ACKed after restart")
        ca.disconnect()
        osm.stop()
        osm = OsmProcess(port, "Alice", work_dir=work)
        assert osm.start(clean=False), "second restart failed"
        assert parse_state(osm)["outbox"] == 0
    finally:
        ctx["osm"], ctx["ca"] = osm, ca
        cleanup_ctx(ctx)


def test_outbox_overflow_fifo_eviction_at_limit(tmp_path):
    ctx = setup_single_peer(tmp_path, "overflow")
    osm, ca = ctx["osm"], ctx["ca"]
    try:
        ca.disconnect()
        texts = [f"Overflow msg {i:02d}" for i in range(35)]
        for t in texts:
            send_from_osm(osm, ctx["contact"], t)
        wait_state(osm, lambda s: s["outbox"] == 32, desc="outbox capped at 32")
        assert ca.connect(), ca.last_error
        envs = collect_osm_msgs(ca, 32)
        decrypted = [decrypt_from_device(parse_msg_envelope(e)[1],
                                         ctx["dev_pub"], ctx["peer_sk"])
                     for e in envs]
        assert decrypted == texts[3:], (decrypted[:3], decrypted[-3:])
        wait_state(osm, lambda s: s["outbox"] == 0, desc="overflow ACKed")
    finally:
        cleanup_ctx(ctx)


def test_kex_enqueued_while_outbox_full(tmp_path):
    ctx = setup_single_peer(tmp_path, "kexfull")
    osm, ca = ctx["osm"], ctx["ca"]
    try:
        ca.disconnect()
        fills = [f"Fill msg {i:02d}" for i in range(32)]
        for t in fills:
            send_from_osm(osm, ctx["contact"], t)
        wait_state(osm, lambda s: s["outbox"] == 32, desc="outbox full")
        resp = osm.send_cmd("CMD:ADD:NewPeer")
        assert "CMD:OK:add:NewPeer" in resp, resp
        assert parse_state(osm)["outbox"] == 32
        assert ca.connect(), ca.last_error
        msgs = ca.poll_until(
            lambda ms: sum(1 for _, d in ms
                           if d.startswith((b"OSM:MSG:", b"OSM:KEY:"))) >= 32,
            timeout=3)
        envs = [d for _, d in msgs
                if d.startswith((b"OSM:MSG:", b"OSM:KEY:"))]
        assert len(envs) == 32, len(envs)
        keys = [e for e in envs if e.startswith(b"OSM:KEY:")]
        assert len(keys) == 1 and parse_key_envelope(keys[0])[0] == "NewPeer"
        texts = [decrypt_from_device(parse_msg_envelope(e)[1],
                                     ctx["dev_pub"], ctx["peer_sk"])
                 for e in envs if e.startswith(b"OSM:MSG:")]
        assert texts == fills[1:], (len(texts), texts[:2], texts[-2:])
        wait_state(osm, lambda s: s["outbox"] == 0, desc="full outbox ACKed")
    finally:
        cleanup_ctx(ctx)


def test_rapid_reconnect_and_stale_socket(tmp_path):
    ctx = setup_single_peer(tmp_path, "reconnect")
    osm, ca = ctx["osm"], ctx["ca"]
    work = ctx["work"]
    port = ctx["port"]
    try:
        for i in range(5):
            ca.disconnect()
            assert ca.connect(), f"reconnect failed cycle {i}: {ca.last_error}"
            send_from_osm(osm, ctx["contact"], f"cycle msg {i}")
            env = collect_osm_msgs(ca, 1)[0]
            assert decrypt_from_device(parse_msg_envelope(env)[1],
                                       ctx["dev_pub"], ctx["peer_sk"]) == \
                f"cycle msg {i}"
            wait_state(osm, lambda s: s["outbox"] == 0, desc="cycle ACKed")

        # Kill the device while the host socket is still open; the stale
        # socket must not wedge a fresh client after restart.
        osm.kill()
        try:
            ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
            stale = ca.poll(timeout=0.2)
            assert not any(d.startswith(b"OSM:DIAG:") for _, d in stale)
        except OSError:
            pass
        ca.disconnect()
        osm = OsmProcess(port, "Alice", work_dir=work)
        assert osm.start(clean=False), "restart failed"
        fresh = TcpClient(port, "FreshCA")
        try:
            assert fresh.connect(), fresh.last_error
            fresh.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
            diag = wait_until_count(
                fresh, lambda d: d.startswith(b"OSM:DIAG:"), 1)[0]
            assert json.loads(diag.decode()[len("OSM:DIAG:"):])["fw"] == APP_VERSION
        finally:
            fresh.disconnect()
    finally:
        ctx["osm"] = osm
        cleanup_ctx(ctx)


def test_simultaneous_kex_both_sides_establish(tmp_path):
    alice = bob = None
    ca_a = ca_b = None
    try:
        alice = start_osm(make_work(tmp_path, "sim_a"), "Alice")
        bob = start_osm(make_work(tmp_path, "sim_b"), "Bob")
        assert alice.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        assert bob.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        pub_a, pub_b = device_pubkey_b64(alice), device_pubkey_b64(bob)
        ca_a, ca_b = TcpClient(alice.port, "CA-A"), TcpClient(bob.port, "CA-B")
        assert ca_a.connect() and ca_b.connect()

        assert "CMD:OK:add:Bob" in alice.send_cmd("CMD:ADD:Bob")
        assert "CMD:OK:add:Alice" in bob.send_cmd("CMD:ADD:Alice")
        kex_a = wait_until_count(ca_a, lambda d: d.startswith(b"OSM:KEY:"), 1)[0]
        kex_b = wait_until_count(ca_b, lambda d: d.startswith(b"OSM:KEY:"), 1)[0]
        ca_b.send_message(CHAR_UUID_RX, kex_a)
        ca_a.send_message(CHAR_UUID_RX, kex_b)
        wait_state(alice, lambda s: s["pending"] == 1, desc="Alice pending")
        wait_state(bob, lambda s: s["pending"] == 1, desc="Bob pending")
        assert "CMD:OK:assign:Bob:ESTABLISHED" in alice.send_cmd("CMD:ASSIGN:Bob")
        assert "CMD:OK:assign:Alice:ESTABLISHED" in bob.send_cmd("CMD:ASSIGN:Alice")
        st_a = wait_state(alice, lambda s: s["outbox"] == 0, desc="Alice clear")
        st_b = wait_state(bob, lambda s: s["outbox"] == 0, desc="Bob clear")
        assert len(st_a["contacts"]) == 1
        assert st_a["contacts"]["Bob"]["status"] == "ESTABLISHED"
        assert st_a["contacts"]["Bob"]["pubkey"] == pub_b
        assert len(st_b["contacts"]) == 1
        assert st_b["contacts"]["Alice"]["status"] == "ESTABLISHED"
        assert st_b["contacts"]["Alice"]["pubkey"] == pub_a
    finally:
        for c in (ca_a, ca_b):
            if c:
                c.disconnect()
        for o in (alice, bob):
            if o:
                o.stop()


def test_contact_and_message_crud_and_delete_readd(tmp_path):
    work = make_work(tmp_path, "crud")
    osm = start_osm(work, "OSM-CRUD")
    ca = None
    try:
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        pub = device_pubkey_b64(osm)
        ca = TcpClient(osm.port, "CA-CRUD")
        assert ca.connect(), ca.last_error
        assert "CMD:OK:add_contact:ReaddPeer" in osm.send_cmd(
            f"CMD:ADD_CONTACT:ReaddPeer:2:{pub}")
        send_from_osm(osm, "ReaddPeer", "message one")
        send_from_osm(osm, "ReaddPeer", "message two")
        collect_osm_msgs(ca, 2)
        wait_state(osm, lambda s: s["outbox"] == 0, desc="messages ACKed")
        st = parse_state(osm)
        assert len(st["messages"]) == 2

        assert "CMD:OK:delete:ReaddPeer" in osm.send_cmd("CMD:DELETE:ReaddPeer")
        st = parse_state(osm)
        assert st["contacts"] == {} and st["messages"] == [] and st["outbox"] == 0

        assert "CMD:OK:add_contact:ReaddPeer" in osm.send_cmd(
            f"CMD:ADD_CONTACT:ReaddPeer:2:{pub}")
        send_from_osm(osm, "ReaddPeer", "keep this")
        send_from_osm(osm, "ReaddPeer", "delete this")
        collect_osm_msgs(ca, 2)
        wait_state(osm, lambda s: s["outbox"] == 0, desc="new messages ACKed")
        st = parse_state(osm)
        assert {m["text"] for m in st["messages"]} == {"keep this", "delete this"}

        assert "CMD:OK:delete_msg" in osm.send_cmd("CMD:DELETE_MSG:delete this")
        st = parse_state(osm)
        assert [m["text"] for m in st["messages"]] == ["keep this"]
        assert "CMD:ERR:msg_not_found:delete this" in osm.send_cmd(
            "CMD:DELETE_MSG:delete this")

        assert "CMD:OK:renamed" in osm.send_cmd("CMD:RENAME:ReaddPeer:NewName")
        st = parse_state(osm)
        assert "NewName" in st["contacts"] and "ReaddPeer" not in st["contacts"]
        assert "CMD:ERR:contact_not_found" in osm.send_cmd(
            "CMD:RENAME:Ghost:Whatever")
        assert "CMD:ERR:invalid_contact_name" in osm.send_cmd(
            'CMD:RENAME:NewName:Bad"Name')
        send_from_osm(osm, "NewName", "after rename")
        collect_osm_msgs(ca, 1)
        wait_state(osm, lambda s: s["outbox"] == 0, desc="renamed ACKed")
        assert "after rename" in [m["text"] for m in parse_state(osm)["messages"]]
    finally:
        if ca:
            ca.disconnect()
        osm.stop()


def test_delete_contact_purges_only_its_queued_envelopes(tmp_path):
    work = make_work(tmp_path, "delpurge")
    port = free_port()
    osm = start_osm(work, "OSM-Del", port=port)
    ca = None
    try:
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        ca = TcpClient(port, "CA-Del")
        assert ca.connect(), ca.last_error
        for _ in range(2):
            _, pk = make_peer_keypair()
            ca.send_message(CHAR_UUID_RX,
                            b"OSM:KEY:" + base64.b64encode(pk))
        wait_state(osm, lambda s: s["pending"] == 2, desc="2 pending keys")
        ca.poll(timeout=0.2)  # drain ACKs/notifications
        ca.disconnect()

        for name in ("DelPeer", "DelPeerTwo"):
            resp = osm.send_cmd(f"CMD:ADD:{name}")
            assert f"CMD:OK:add:{name}" in resp, resp
            resp = osm.send_cmd(f"CMD:ASSIGN:{name}")
            assert "ESTABLISHED" in resp, resp
            resp = osm.send_cmd(f"CMD:SEND:{name}:queued for {name}")
            assert f"CMD:OK:send:{name}" in resp, resp
        st = parse_state(osm)
        assert len(st["contacts"]) == 2 and st["outbox"] == 4, st

        assert "CMD:OK:delete:DelPeer" in osm.send_cmd("CMD:DELETE:DelPeer")
        st = parse_state(osm)
        assert len(st["contacts"]) == 1 and "DelPeerTwo" in st["contacts"]
        assert st["outbox"] == 2, st

        # Purge + unrelated envelopes survive restart and deliver only for
        # the remaining contact.
        osm.stop()
        osm = OsmProcess(port, "OSM-Del", work_dir=work)
        assert osm.start(clean=False), "restart failed"
        st = parse_state(osm)
        assert len(st["contacts"]) == 1 and st["outbox"] == 2
        assert "DelPeerTwo" in st["contacts"]
        assert ca.connect(), ca.last_error
        msgs = ca.poll_until(
            lambda ms: sum(1 for _, d in ms
                           if d.startswith((b"OSM:KEY:", b"OSM:MSG:"))) >= 2,
            timeout=3)
        envs = [d.decode() for _, d in msgs
                if d.startswith((b"OSM:KEY:", b"OSM:MSG:"))]
        assert len(envs) == 2, envs
        for env in envs:
            if env.startswith("OSM:KEY:"):
                recip, _ = parse_key_envelope(env.encode())
            else:
                recip, _ = parse_msg_envelope(env.encode())
            assert recip == "DelPeerTwo", env
        assert any(e.startswith("OSM:KEY:") for e in envs)
        assert any(e.startswith("OSM:MSG:") for e in envs)
        wait_state(osm, lambda s: s["outbox"] == 0, desc="routed envelopes ACKed")
    finally:
        if ca:
            ca.disconnect()
        osm.stop()


def test_lock_vault_at_rest_locked_inbox_and_boot_lock(tmp_path):
    work = make_work(tmp_path, "lock")
    port = free_port()
    osm = start_osm(work, "OSM-Lock", port=port)
    ca = rogue = None
    try:
        ls = osm.send_cmd("CMD:LOCK_STATE")
        assert "locked=0" in ls and "pin=1" in ls, ls
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        dev_pub = device_pubkey(osm)
        ca = TcpClient(port, "Laptop")
        assert ca.connect(), ca.last_error
        peer_sk, peer_pk = make_peer_keypair()
        assert "CMD:OK:add:Confidant" in osm.send_cmd("CMD:ADD:Confidant")
        kex = wait_until_count(ca, lambda d: d.startswith(b"OSM:KEY:"), 1)[0]
        assert parse_key_envelope(kex)[0] == "Confidant"
        ca.send_message(CHAR_UUID_RX,
                        b"OSM:KEY:" + base64.b64encode(peer_pk))
        wait_state(osm, lambda s: s["pending"] == 1, desc="pending key")
        assert "CMD:OK:assign:Confidant:ESTABLISHED" in osm.send_cmd(
            "CMD:ASSIGN:Confidant")
        wait_state(osm, lambda s: s["outbox"] == 0, desc="KEX ACKed")

        tag = uuid.uuid4().hex
        secret1 = f"ATREST-SECRET-{tag}"
        cipher1 = encrypt_from_peer(secret1, dev_pub, peer_sk)
        ca.send_message(CHAR_UUID_RX, f"OSM:MSG:{cipher1}".encode())
        wait_state(osm, lambda s: any(m["text"] == secret1 for m in s["messages"]),
                   desc="inbound secret stored")
        out_secret = f"OUTBOUND-SECRET-{uuid.uuid4().hex}"
        send_from_osm(osm, "Confidant", out_secret)
        collect_osm_msgs(ca, 1)
        wait_state(osm, lambda s: s["outbox"] == 0, desc="outbound ACKed")

        st = parse_state(osm)
        assert any(m["text"] == out_secret for m in st["messages"])
        img_path = os.path.join(work, "osm_data.img")
        img = open(img_path, "rb").read()
        for needle in (secret1, out_secret, "Confidant"):
            assert needle.encode() not in img

        host_id, token, device_id = ca.host_id, ca.token, ca.device_id

        # Lock clears the vault from RAM, stops the transport (port closed /
        # unreachable) and shows the lock screen.
        assert "CMD:OK:lock" in osm.send_cmd("CMD:LOCK")
        ls = osm.send_cmd("CMD:LOCK_STATE")
        assert "locked=1" in ls and "inbox=0" in ls and \
            "transport=0" in ls, ls
        st = parse_state(osm)
        assert st["contacts"] == {} and st["messages"] == []
        assert st["screen"] == "LOCK" and secret1 not in st["raw"] and \
            out_secret not in st["raw"]
        assert "CMD:ERR:no_identity" in osm.send_cmd("CMD:PRIVKEY")
        assert len(st["hosts"]) == 1  # device-tier metadata still usable

        # While locked no host can connect: the TCP listener is closed, the
        # old connection was dropped, and no pairing denial/ACK is sent.
        rogue = TcpClient(port, "Intruder")
        assert not rogue.connect(pair=False, timeout=0.4)
        assert rogue.sock is None
        # The already-connected host's socket was closed by the device.
        ca.sock.settimeout(1.0)
        old_closed = False
        try:
            while True:
                raw = ca.sock.recv(4096)
                if not raw:
                    old_closed = True
                    break
        except (ConnectionResetError, BrokenPipeError):
            old_closed = True
        except socket.timeout:
            raise AssertionError(
                "locked device left the existing TCP connection open")
        assert old_closed
        ca.disconnect()
        ca = None
        assert len(parse_state(osm)["hosts"]) == 1
        diag = json.loads(osm.send_cmd("CMD:DIAG").split("CMD:DIAG:", 1)[1])
        assert diag["locked"] == 1 and diag["sd_mounted"] == 0, diag

        # Wrong PIN fails; correct PIN unlocks, starts the transport and
        # remounts/restores the vault. A real host can then reconnect and the
        # message history is intact.
        assert "CMD:ERR:wrong_pin" in osm.send_cmd("CMD:UNLOCK:000000")
        ls = osm.send_cmd("CMD:LOCK_STATE")
        assert "locked=1" in ls and "failed=1" in ls, ls
        assert "CMD:OK:unlock" in osm.send_cmd("CMD:UNLOCK:123456")
        ls = osm.send_cmd("CMD:LOCK_STATE")
        assert "locked=0" in ls and "transport=1" in ls, ls
        st = parse_state(osm)
        assert st["locked"] == 0 and st["inbox"] == 0 and st["screen"] == "HOME"
        assert secret1 in st["raw"] and out_secret in st["raw"]
        ca = TcpClient(port, "Laptop")
        ca.host_id = host_id
        ca.token = token
        ca.device_id = device_id
        assert ca.connect(pair=True, timeout=5), ca.last_error
        secret2 = f"AFTER-UNLOCK-{uuid.uuid4().hex}"
        cipher2 = encrypt_from_peer(secret2, dev_pub, peer_sk)
        ca.send_message(CHAR_UUID_RX, f"OSM:MSG:{cipher2}".encode())
        wait_state(osm, lambda s: any(m["text"] == secret2
                                      for m in s["messages"]),
                   desc="inbound after unlock")

        ca.disconnect()
        ca = None
        err = osm.stop()
        osm = None
        for sec in (secret1, secret2, out_secret):
            assert sec not in err, sec
        img = open(img_path, "rb").read()
        for needle in (secret1, secret2, out_secret, "Confidant"):
            assert needle.encode() not in img, needle
        assert len(open(os.path.join(work, "device_root.bin"), "rb").read()) == 32

        # Restart without auto-unlock: boots locked/unreachable, then unlocks
        # and restores the vault.
        osm2 = OsmProcess(port, "OSM-Lock", work_dir=work,
                          env_overrides={"OSM_AUTO_UNLOCK_PIN": ""})
        assert osm2.start(clean=False), "restart failed"
        try:
            ls = osm2.send_cmd("CMD:LOCK_STATE")
            assert "locked=1" in ls and "pin=1" in ls and \
                "transport=0" in ls, ls
            st = parse_state(osm2)
            assert st["contacts"] == {} and st["screen"] == "LOCK"
            assert secret1 not in st["raw"]
            boot_probe = TcpClient(port, "BootProbe")
            assert not boot_probe.connect(pair=False, timeout=0.4)
            assert "CMD:OK:unlock" in osm2.send_cmd("CMD:UNLOCK:123456")
            ls = osm2.send_cmd("CMD:LOCK_STATE")
            assert "locked=0" in ls and "transport=1" in ls, ls
            st = parse_state(osm2)
            assert st["locked"] == 0
            assert secret1 in st["raw"] and secret2 in st["raw"] and \
                out_secret in st["raw"]

            # Five wrong PINs start cooldown; correct PIN is rejected.
            assert "CMD:OK:lock" in osm2.send_cmd("CMD:LOCK")
            for _ in range(5):
                assert "CMD:ERR:wrong_pin" in osm2.send_cmd("CMD:UNLOCK:111111")
            assert "CMD:ERR:cooldown:" in osm2.send_cmd("CMD:UNLOCK:123456")
            ls = osm2.send_cmd("CMD:LOCK_STATE")
            assert "cooldown=" in ls and "cooldown=0" not in ls, ls
        finally:
            osm2.stop()
    finally:
        if ca:
            ca.disconnect()
        if rogue:
            rogue.disconnect()
        if osm:
            osm.stop()


def test_sd_encrypted_mirror_and_fallback(tmp_path):
    work = make_work(tmp_path, "sd")
    port = free_port()
    sd_env = {"OSM_SD_DISABLE": "0"}
    no_sd_env = {"OSM_SD_DISABLE": "1"}
    osm = start_osm(work, "OSM-SD", port=port, env_overrides=sd_env)
    ca = None
    try:
        ls = osm.send_cmd("CMD:LOCK_STATE")
        assert "sd=1" in ls and "sd_total=0" not in ls and "sd_free=0" not in ls
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        dev_pub = device_pubkey(osm)
        ca = TcpClient(port, "Laptop")
        assert ca.connect(), ca.last_error
        peer_sk, peer_pk = make_peer_keypair()
        assert "CMD:OK:add:SDContact" in osm.send_cmd("CMD:ADD:SDContact")
        kex = wait_until_count(ca, lambda d: d.startswith(b"OSM:KEY:"), 1)[0]
        ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + base64.b64encode(peer_pk))
        wait_state(osm, lambda s: s["pending"] == 1, desc="pending key")
        assert "CMD:OK:assign:SDContact:ESTABLISHED" in osm.send_cmd(
            "CMD:ASSIGN:SDContact")
        wait_state(osm, lambda s: s["outbox"] == 0, desc="KEX ACKed")

        secret = f"SD-SECRET-{uuid.uuid4().hex}"
        cipher = encrypt_from_peer(secret, dev_pub, peer_sk)
        ca.send_message(CHAR_UUID_RX, f"OSM:MSG:{cipher}".encode())
        wait_state(osm, lambda s: any(m["text"] == secret for m in s["messages"]),
                   desc="secret stored")
        sd_file = os.path.join(work, "sdcard", "osm_messages.dat")
        assert os.path.exists(sd_file), "SD encrypted archive missing"
        sd_raw = open(sd_file, "rb").read()
        assert sd_raw.startswith(b"OSM2") and (len(sd_raw) - 32) % 4112 == 0
        assert secret.encode() not in sd_raw and b"SDContact" not in sd_raw
        img_path = os.path.join(work, "osm_data.img")
        assert secret.encode() not in open(img_path, "rb").read()

        ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
        diag_msg = wait_until_count(ca, lambda d: d.startswith(b"OSM:DIAG:"), 1)[0]
        dj = json.loads(diag_msg.decode()[len("OSM:DIAG:"):])
        assert dj["sd_mounted"] == 1 and dj["sd_total"] > 0, dj

        # Lock unmounts the microSD and stops the transport; unlock remounts
        # the card and restarts transport with the encrypted history intact.
        assert "CMD:OK:lock" in osm.send_cmd("CMD:LOCK")
        ls = osm.send_cmd("CMD:LOCK_STATE")
        assert "locked=1" in ls and "sd=0" in ls and "transport=0" in ls, ls
        dj = json.loads(osm.send_cmd("CMD:DIAG").split("CMD:DIAG:", 1)[1])
        assert dj["locked"] == 1 and dj["sd_mounted"] == 0, dj
        assert "CMD:OK:unlock" in osm.send_cmd("CMD:UNLOCK:123456")
        ls = osm.send_cmd("CMD:LOCK_STATE")
        assert "locked=0" in ls and "sd=1" in ls and "transport=1" in ls, ls
        assert any(m["text"] == secret for m in parse_state(osm)["messages"])
        ca.disconnect()
        ca = None
        osm.stop()
        osm = None

        # A newer authenticated SD archive is adopted at boot and synced back
        # to internal storage, so removing the card keeps the history.
        img_at_secret = open(img_path, "rb").read()
        osm = start_osm(work, "OSM-SD", port=port, env_overrides=sd_env,
                        clean=False)
        send_from_osm(osm, "SDContact", "sd-newer-only")
        assert "sd-newer-only" in parse_state(osm)["raw"]
        osm.stop()
        osm = None
        with open(img_path, "wb") as f:
            f.write(img_at_secret)
        osm = start_osm(work, "OSM-SD", port=port, env_overrides=sd_env,
                        clean=False)
        st = parse_state(osm)
        assert secret in st["raw"] and "sd-newer-only" in st["raw"]
        osm.stop()
        osm = None
        osm = start_osm(work, "OSM-SD", port=port, env_overrides=no_sd_env,
                        clean=False)
        st = parse_state(osm)
        assert secret in st["raw"] and "sd-newer-only" in st["raw"]
        osm.stop()
        osm = None

        # A stale valid SD mirror must not override newer internal history.
        sd_stale = open(sd_file, "rb").read()
        osm = start_osm(work, "OSM-SD", port=port, env_overrides=no_sd_env,
                        clean=False)
        send_from_osm(osm, "SDContact", "newer-internal-only")
        assert "newer-internal-only" in parse_state(osm)["raw"]
        osm.stop()
        osm = None
        assert open(sd_file, "rb").read() == sd_stale
        osm = start_osm(work, "OSM-SD", port=port, env_overrides=sd_env,
                        clean=False)
        st = parse_state(osm)
        assert secret in st["raw"] and "newer-internal-only" in st["raw"]
        osm.stop()
        osm = None

        # Corrupt SD copy: rejected, falls back to encrypted internal copy.
        with open(sd_file, "r+b") as f:
            f.seek(64)
            b0 = f.read(1)
            f.seek(64)
            f.write(bytes([b0[0] ^ 0xFF]))
        osm = start_osm(work, "OSM-SD", port=port, env_overrides=sd_env,
                        clean=False)
        st = parse_state(osm)
        assert secret in st["raw"]
        rec = osm.send_cmd("CMD:RECOVERY_STATE")
        assert "available=0" in rec and "storage=0" in rec, rec
        osm.stop()
        osm = None

        # SD absent/disabled: internal encrypted copy still loads.
        osm = start_osm(work, "OSM-SD", port=port, env_overrides=no_sd_env,
                        clean=False)
        assert "sd=0" in osm.send_cmd("CMD:LOCK_STATE")
        assert secret in parse_state(osm)["raw"]
        osm.stop()
        osm = None
    finally:
        if ca:
            ca.disconnect()
        if osm:
            osm.stop()


def test_config_corruption_guards(tmp_path):
    base = make_work(tmp_path, "guards")

    # 1) Setting auto-lock before a PIN exists must not persist a bad lock file.
    d1 = os.path.join(base, "prepin")
    os.makedirs(d1)
    osm = OsmProcess(free_port(), "OSM-PrePin", work_dir=d1,
                     env_overrides={"OSM_AUTO_UNLOCK_PIN": ""})
    assert osm.start(), "OSM failed to start"
    try:
        ls = osm.send_cmd("CMD:LOCK_STATE")
        assert "locked=0" in ls and "pin=0" in ls, ls
        assert "CMD:ERR:invalid_minutes" in osm.send_cmd("CMD:SET_AUTO_LOCK:15")
    finally:
        osm.stop()
    osm = OsmProcess(free_port(), "OSM-PrePin", work_dir=d1,
                     env_overrides={"OSM_AUTO_UNLOCK_PIN": "123456"})
    assert osm.start(clean=False), "OSM restart failed"
    try:
        ls = osm.send_cmd("CMD:LOCK_STATE")
        assert "locked=0" in ls and "pin=1" in ls and "corrupt=0" in ls, ls
    finally:
        osm.stop()

    # 2) Corrupt LittleFS image: refuse to format over user data.
    d2 = os.path.join(base, "badimg")
    os.makedirs(d2)
    img_path = os.path.join(d2, "osm_data.img")
    corrupt = b"CORRUPT-LITTLEFS-IMAGE" + b"\x00" * 8192
    with open(img_path, "wb") as f:
        f.write(corrupt)
    osm = OsmProcess(free_port(), "OSM-BadImg", work_dir=d2,
                     env_overrides={"OSM_AUTO_UNLOCK_PIN": "123456"})
    assert osm.start(clean=False), "OSM should still boot with storage error"
    try:
        ls = osm.send_cmd("CMD:LOCK_STATE")
        assert "locked=1" in ls and "corrupt=1" in ls, ls
        rec = osm.send_cmd("CMD:RECOVERY_STATE")
        assert "available=1" in rec, rec
    finally:
        osm.stop()
    assert open(img_path, "rb").read() == corrupt, "corrupt image was overwritten"

    # 3) Corrupt root key file: fail closed, do not rotate/overwrite it.
    d3 = os.path.join(base, "badroot")
    os.makedirs(d3)
    root_path = os.path.join(d3, "device_root.bin")
    with open(root_path, "wb") as f:
        f.write(b"short-root")
    osm = OsmProcess(free_port(), "OSM-BadRoot", work_dir=d3,
                     env_overrides={"OSM_AUTO_UNLOCK_PIN": "123456"})
    assert osm.start(clean=False), "OSM should start in fail-closed mode"
    try:
        ls = osm.send_cmd("CMD:LOCK_STATE")
        assert "locked=1" in ls and "corrupt=1" in ls, ls
    finally:
        osm.stop()
    assert open(root_path, "rb").read() == b"short-root", "root key was rotated"


def test_pending_key_queue_full_defers_until_assigned(tmp_path):
    work = make_work(tmp_path, "pending_full")
    port = free_port()
    osm = start_osm(work, "OSM-Pending", port=port)
    ca = None
    try:
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        ca = TcpClient(port, "CA-Pending")
        assert ca.connect(), ca.last_error
        keys = []
        for _ in range(8):
            _, pk = make_peer_keypair()
            keys.append(pk)
            ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + base64.b64encode(pk))
        st = wait_state(osm, lambda s: s["pending"] == 8, desc="pending queue full")
        assert st["pending_keys"] == [base64.b64encode(k).decode() for k in keys]

        # A 9th distinct key is deferred: no ACK, queue unchanged.
        _, pk9 = make_peer_keypair()
        env9 = b"OSM:KEY:" + base64.b64encode(pk9)
        ca.poll(timeout=0.05)
        ca.acks_received.clear()
        ca.send_message(CHAR_UUID_RX, env9)
        ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
        wait_until_count(ca, lambda d: d.startswith(b"OSM:DIAG:"), 1)
        wait_for_ack(ca, b"OSM:DIAG_REQ")
        assert TcpClient.compute_msg_id(env9) not in ca.acks_received
        assert parse_state(osm)["pending"] == 8

        # Consuming one entry lets the retried key through and ACKs it.
        assert "CMD:OK:create:First" in osm.send_cmd("CMD:CREATE:First")
        assert parse_state(osm)["pending"] == 7
        ca.acks_received.clear()
        ca.send_message(CHAR_UUID_RX, env9)
        wait_for_ack(ca, env9)
        st = wait_state(osm, lambda s: s["pending"] == 8, desc="retried key queued")
        assert base64.b64encode(pk9).decode() in st["pending_keys"]
    finally:
        if ca:
            ca.disconnect()
        osm.stop()


def test_ciphertext_replay_dedupe_survives_restart(tmp_path):
    ctx = setup_single_peer(tmp_path, "replay")
    osm, ca, work, port = ctx["osm"], ctx["ca"], ctx["work"], ctx["port"]
    try:
        text = "Replay durable secret"
        cipher = encrypt_from_peer(text, ctx["dev_pub"], ctx["peer_sk"])
        env = f"OSM:MSG:{cipher}".encode()
        ca.acks_received.clear()
        ca.send_message(CHAR_UUID_RX, env)
        wait_for_ack(ca, env)
        st = wait_state(osm, lambda s: any(m["text"] == text for m in s["messages"]),
                        desc="message stored")
        assert len(st["messages"]) == 1

        ca.disconnect()
        osm.stop()
        osm = OsmProcess(port, "Alice", work_dir=work)
        assert osm.start(clean=False), "restart failed"
        assert ca.connect(), ca.last_error
        ca.acks_received.clear()
        ca.send_message(CHAR_UUID_RX, env)
        wait_for_ack(ca, env)
        st = parse_state(osm)
        assert sum(1 for m in st["messages"] if m["text"] == text) == 1
        assert len(st["messages"]) == 1

        fresh = encrypt_from_peer("Fresh after replay", ctx["dev_pub"],
                                  ctx["peer_sk"])
        ca.send_message(CHAR_UUID_RX, f"OSM:MSG:{fresh}".encode())
        st = wait_state(osm, lambda s: len(s["messages"]) == 2,
                        desc="new message stored")
        assert [m["text"] for m in st["messages"]] == [text,
                                                       "Fresh after replay"]
    finally:
        ctx["osm"], ctx["ca"] = osm, ca
        cleanup_ctx(ctx)


def test_active_host_offline_queues_without_switching(tmp_path):
    work = make_work(tmp_path, "active_offline")
    osm = start_osm(work, "OSM-Active")
    ca_a = ca_b = None
    try:
        assert osm.send_cmd("CMD:KEYGEN").startswith("CMD:OK:keygen")
        dev_pub = device_pubkey(osm)
        ca_a = TcpClient(osm.port, "Laptop")
        assert ca_a.connect(), ca_a.last_error
        peer_sk, _ = establish_contact(osm, ca_a, "Peer", dev_pub=dev_pub)
        ca_b = TcpClient(osm.port, "Phone")
        assert ca_b.connect(), ca_b.last_error
        st = parse_state(osm)
        assert len(st["hosts"]) == 2 and st["active_host"] == ca_a.host_id

        ca_a.disconnect()
        send_from_osm(osm, "Peer", "queued for offline active host")
        wait_state(osm, lambda s: s["outbox"] == 1, desc="message queued")
        assert not any(d.startswith(b"OSM:MSG:") for _, d in ca_b.poll(0.2))
        st = parse_state(osm)
        assert st["active_host"] == ca_a.host_id

        assert ca_a.connect(), ca_a.last_error
        env = collect_osm_msgs(ca_a, 1)[0]
        assert decrypt_from_device(parse_msg_envelope(env)[1],
                                   dev_pub, peer_sk) == \
            "queued for offline active host"
        assert not any(d.startswith(b"OSM:MSG:") for _, d in ca_b.poll(0.15))
        wait_state(osm, lambda s: s["outbox"] == 0, desc="queued message ACKed")
    finally:
        for c in (ca_a, ca_b):
            if c:
                c.disconnect()
        osm.stop()
