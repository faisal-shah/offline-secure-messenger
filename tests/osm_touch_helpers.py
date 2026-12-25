"""Helpers for touch-driven UI end-to-end tests of the OSM simulator."""

import base64
import hashlib
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import uuid

from proto_v2_helpers import (
    PairingKey, b64url_encode as proto_b64url_encode, compute_auth_mac,
    decrypt_totp_grant, parse_auth_challenge, parse_hello_ok2,
)

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BINARY = os.path.abspath(
    os.environ.get("OSM_SIM_BINARY")
    or os.path.join(REPO_ROOT, "osm", "build", "secure_communicator")
)
SHOT_DIR = os.path.abspath(
    os.environ.get("OSM_SCREENSHOT_DIR")
    or os.path.join(REPO_ROOT, "tests", "screenshots")
)

SCREEN_W = 320
SCREEN_H = 480
UI_KB_H = 208
UI_KB_TOP = SCREEN_H - UI_KB_H

def b64url_encode(data):
    if isinstance(data, str):
        data = data.encode()
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64url_decode(text):
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad).decode()


# Protocol constants (must match osm/src/transport/transport.h)
FRAG_FLAG_START = 0x01
FRAG_FLAG_END = 0x02
FRAG_FLAG_ACK = 0x04
CHAR_UUID_TX = 0xFE02
CHAR_UUID_RX = 0xFE03
CHAR_UUID_FW = 0xFE06
MTU = 200
ACK_ID_LEN = 8


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TcpClient:
    """Fragmentation-protocol TCP client mimicking the Companion App."""

    def __init__(self, port, name="CA", host_id=None):
        self.port = port
        self.name = name
        self.host_id = host_id or str(uuid.uuid4())
        self.token = None
        self.totp_key = None
        self.protocol = 0
        self._pair_key = None
        self.device_id = None
        self.last_error = ""
        self.device_name = None
        self.fw_version = None
        self.build_id = None
        self.sock = None
        self.received = []
        self.acks_received = []
        self._queued = []
        self._rxbuf = bytearray()
        self._asm_buf = bytearray()
        self._asm_seq = 0
        self._asm_active = False

    @staticmethod
    def compute_msg_id(data: bytes) -> bytes:
        return hashlib.sha512(data).digest()[:ACK_ID_LEN]

    def connect(self, timeout=5.0, pair=True, host_name=None):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1.0)
                s.connect(("127.0.0.1", self.port))
                s.setblocking(False)
                self.sock = s
                break
            except OSError:
                try:
                    s.close()
                except Exception:
                    pass
                time.sleep(0.1)
        else:
            return False
        if pair:
            if self.token:
                if not self.hello(host_name=host_name, timeout=3.0):
                    self.disconnect()
                    return False
            elif not self.pair(host_name=host_name, timeout=3.0):
                self.disconnect()
                return False
        return True

    def pair_request(self, host_name=None):
        name = host_name or self.name
        self._pair_key = PairingKey()
        self.send_message(
            CHAR_UUID_RX,
            f"OSM:PAIR2:{self.host_id}:{b64url_encode(name)}:"
            f"{proto_b64url_encode(self._pair_key.pub_bytes)}".encode())

    def _match_auth_prefix(self, prefix: bytes, data: bytes) -> bool:
        if data.startswith(prefix):
            return True
        # Existing tests use the pre-v2 prefix constant when awaiting PAIR_OK.
        if prefix == b"OSM:PAIR_OK:" and data.startswith(b"OSM:PAIR_OK2:"):
            return True
        return False

    def _parse_auth(self, data):
        text = data.decode(errors="replace") if isinstance(data, bytes) else data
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
            self.protocol = 2
            self.fw_version = info["version"]
            self.build_id = info["build_id"]
            return True
        if text.startswith("OSM:PAIR_OK:"):
            parts = text[len("OSM:PAIR_OK:"):].split(":")
            if len(parts) < 4:
                return False
            self.device_id = parts[0]
            self.device_name = b64url_decode(parts[1])
            self.token = parts[2]
            self.protocol = 1
            if len(parts) >= 6:
                self.fw_version = parts[4]
                self.build_id = parts[5]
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
            self.protocol = 2
            return True
        if text.startswith("OSM:HELLO_OK:"):
            parts = text[len("OSM:HELLO_OK:"):].split(":")
            if len(parts) < 2:
                return False
            self.device_id = parts[0]
            self.device_name = b64url_decode(parts[1])
            self.protocol = 1
            if len(parts) >= 4:
                self.fw_version = parts[2]
                self.build_id = parts[3]
            return True
        return False

    def _wait_auth(self, prefix, timeout=3.0):
        deadline = time.time() + timeout
        extras = []
        ok = False
        while time.time() < deadline:
            msgs = self._poll_new(0.1)
            for _, d in msgs:
                if self._match_auth_prefix(prefix, d):
                    if self._parse_auth(d):
                        ok = True
                    continue
                if d.startswith((b"OSM:PAIR_DENIED:", b"OSM:PAIR_FULL",
                                 b"OSM:UNPAIRED:", b"OSM:HELLO_ERR:")):
                    self.last_error = d.decode(errors="replace")
                    if extras:
                        self._queued = extras + self._queued
                    return False
                extras.append((_, d))
            if ok:
                break
            if self.sock is None:
                break
        if extras:
            self._queued = extras + self._queued
        return ok

    def pair(self, host_name=None, timeout=3.0):
        self.pair_request(host_name=host_name)
        return self._wait_auth(b"OSM:PAIR_OK:", timeout)

    def hello(self, host_name=None, timeout=3.0, legacy=False):
        name = host_name or self.name
        if not self.token:
            return False
        if legacy:
            self.send_message(
                CHAR_UUID_RX,
                f"OSM:HELLO:{self.host_id}:{self.token}:"
                f"{b64url_encode(name)}".encode())
            return self._wait_auth(b"OSM:HELLO_OK:", timeout)
        self.send_message(
            CHAR_UUID_RX,
            f"OSM:AUTH_REQ:{self.host_id}:{b64url_encode(name)}".encode())
        deadline = time.time() + timeout
        extras = []
        sent_response = False
        ok = False
        while time.time() < deadline and not ok:
            msgs = self._poll_new(0.1)
            for _, d in msgs:
                text = d.decode(errors="replace")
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
                if text.startswith(("OSM:HELLO_OK2:", "OSM:HELLO_OK:")):
                    if self._parse_auth(d):
                        ok = True
                    continue
                if d.startswith((b"OSM:UNPAIRED:", b"OSM:HELLO_ERR:")):
                    self.last_error = text
                    ok = None
                    break
                extras.append((_, d))
            if ok is None or self.sock is None:
                break
        if extras:
            self._queued = extras + self._queued
        return ok is True

    def hello_legacy(self, host_name=None, timeout=3.0):
        return self.hello(host_name=host_name, timeout=timeout, legacy=True)

    def disconnect(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def send_ack(self, msg_id):
        frag = struct.pack("<BH", FRAG_FLAG_ACK, 0) + msg_id[:ACK_ID_LEN]
        frame = struct.pack("!IH", len(frag), CHAR_UUID_RX) + frag
        self._send_raw(frame)

    def send_stream(self, frame: bytes):
        """Send one unfragmented binary firmware-stream frame on 0xFE06."""
        if not isinstance(frame, (bytes, bytearray)) or not frame:
            raise ValueError("empty firmware stream frame")
        self._send_raw(struct.pack("!IH", len(frame), CHAR_UUID_FW) + bytes(frame))

    def send_stream_frame(self, offset: int, data: bytes):
        self.send_stream(struct.pack("<I", offset) + bytes(data))

    def _send_raw(self, data):
        if not self.sock:
            raise OSError("not connected")
        self.sock.setblocking(True)
        try:
            self.sock.settimeout(2.0)
            self.sock.sendall(data)
        finally:
            self.sock.setblocking(False)

    def send_message(self, char_uuid, data):
        if isinstance(data, str):
            data = data.encode()
        max_payload = MTU - 3
        offset = 0
        seq = 0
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
            frame = struct.pack("!IH", len(frag), char_uuid) + frag
            self._send_raw(frame)
            offset += chunk_size
            seq += 1

    def _parse_frames(self, messages):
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
                try:
                    self.send_ack(self.compute_msg_id(complete))
                except OSError:
                    pass
                self._asm_active = False
                self._asm_buf = bytearray()

    def _poll_new(self, timeout=0.5):
        new_messages = []
        if not self.sock:
            return new_messages
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                raw = self.sock.recv(8192)
                if not raw:
                    break
                self._rxbuf.extend(raw)
                self._parse_frames(new_messages)
            except BlockingIOError:
                time.sleep(0.01)
            except OSError:
                break
        self.received.extend(new_messages)
        return new_messages

    def poll(self, timeout=0.5):
        messages = list(self._queued)
        self._queued = []
        if not self.sock:
            return messages
        messages.extend(self._poll_new(timeout))
        return messages

    def poll_until(self, predicate, timeout=3.0):
        """Collect messages until predicate(messages_so_far) is true."""
        collected = []
        deadline = time.time() + timeout
        while time.time() < deadline:
            collected.extend(self.poll(timeout=0.15))
            if predicate(collected):
                return collected
        return collected


class OsmProc:
    """Drives one OSM simulator process through its stdin command protocol."""

    def __init__(self, name="Alice", work_dir=None, port=None, clean=True,
                 auto_pair=True):
        self.auto_pair = auto_pair
        self.name = name
        self.port = port or free_port()
        if work_dir is None:
            work_dir = tempfile.mkdtemp(prefix=f"osm_ui_{name.lower()}_")
            self._owns_dir = True
        else:
            self._owns_dir = False
        self.work_dir = work_dir
        if clean:
            for f in ("osm_data.img", "device_root.bin"):
                path = os.path.join(self.work_dir, f)
                if os.path.exists(path):
                    os.remove(path)
            sd = os.path.join(self.work_dir, "sdcard")
            if os.path.isdir(sd):
                shutil.rmtree(sd, ignore_errors=True)
        self.p = None
        self.buf = b""
        self.kb_mode = "lower"

    def start(self):
        env = os.environ.copy()
        env["SDL_VIDEODRIVER"] = "dummy"
        env["LD_LIBRARY_PATH"] = os.environ.get("LD_LIBRARY_PATH", "") + ":" + \
            os.path.expanduser("~/opt/sdl2/lib")
        env["OSM_AUTO_PAIR"] = "1" if self.auto_pair else "0"
        cmd = [BINARY, "--port", str(self.port)]
        if self.name:
            cmd += ["--name", self.name]
        self.p = subprocess.Popen(
            cmd, cwd=self.work_dir, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        # Wait until the TCP listener accepts connections.
        deadline = time.time() + 5.0
        while time.time() < deadline:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.3)
                s.connect(("127.0.0.1", self.port))
                s.close()
                time.sleep(0.05)
                return self
            except OSError:
                if self.p.poll() is not None:
                    raise RuntimeError(
                        f"OSM {self.name} exited early: "
                        + self.p.stderr.read().decode(errors="replace"))
                time.sleep(0.05)
        raise RuntimeError(f"OSM {self.name} did not start on port {self.port}")

    def _read_until(self, stop_fn, timeout=3.0):
        lines = []
        deadline = time.time() + timeout
        fd = self.p.stdout.fileno()
        while time.time() < deadline:
            while b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                s = line.decode(errors="replace").rstrip("\r")
                lines.append(s)
                if stop_fn(s):
                    return lines
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                self.buf += chunk
            if self.p.poll() is not None:
                break
        return lines

    def cmd(self, c, timeout=3.0):
        assert self.p and self.p.poll() is None, f"OSM {self.name} is not running"
        self.p.stdin.write((c + "\n").encode())
        self.p.stdin.flush()
        prefixes = ("CMD:OK:", "CMD:ERR:", "CMD:RECT:", "CMD:UI:", "CMD:TEXT:",
                    "CMD:IDENTITY:", "CMD:TIME:", "CMD:DEVICE:", "CMD:DIAG:")
        return self._read_until(lambda s: s.startswith(prefixes), timeout)

    def state_lines(self, timeout=3.0):
        self.p.stdin.write(b"CMD:STATE\n")
        self.p.stdin.flush()
        return self._read_until(lambda s: s.strip() == "CMD:STATE:END", timeout)

    def state(self):
        lines = self.state_lines()
        st = {
            "contacts": [], "messages": [], "pending_keys": [], "unread": {},
            "outbox": 0, "pending": 0, "screen": "?",
            "active_host": "", "hosts": [],
        }
        msg_ts = {}
        for line in lines:
            l = line.strip()
            if l.startswith("CMD:STATE:contacts="):
                parts = l[len("CMD:STATE:"):]
                for kv in parts.split(","):
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        if k == "screen":
                            st["screen"] = v
                        elif k == "contacts":
                            st["contact_count"] = int(v)
                        else:
                            try:
                                st[k] = int(v)
                            except ValueError:
                                pass
            elif l.startswith("CMD:CONTACT:"):
                p = l[len("CMD:CONTACT:"):].split(":", 3)
                if len(p) == 4:
                    st["contacts"].append({
                        "id": int(p[0]), "name": p[1], "status": p[2],
                        "pubkey": p[3],
                    })
            elif l.startswith("CMD:UNREAD:"):
                p = l[len("CMD:UNREAD:"):].split(":", 1)
                if len(p) == 2:
                    st["unread"][p[0]] = int(p[1])
            elif l.startswith("CMD:PENDING:"):
                p = l[len("CMD:PENDING:"):].split(":", 1)
                if len(p) == 2:
                    st["pending_keys"].append(p[1])
            elif l.startswith("CMD:MSG:"):
                p = l[len("CMD:MSG:"):].split(":", 3)
                if len(p) == 4:
                    st["messages"].append({
                        "id": int(p[0]), "cid": int(p[1]),
                        "dir": int(p[2]), "text": p[3], "ts": 0,
                    })
            elif l.startswith("CMD:MSGTS:"):
                p = l[len("CMD:MSGTS:"):].split(":", 1)
                if len(p) == 2:
                    msg_ts[int(p[0])] = int(p[1])
            elif l.startswith("CMD:ACTIVE_HOST:"):
                st["active_host"] = l[len("CMD:ACTIVE_HOST:"):]
            elif l.startswith("CMD:HOST:"):
                p = l[len("CMD:HOST:"):].split(":", 4)
                if len(p) == 5:
                    st["hosts"].append({
                        "idx": int(p[0]), "id": p[1],
                        "name": b64url_decode(p[2]),
                        "connected": p[3] == "1", "active": p[4] == "1",
                    })
        for m in st["messages"]:
            m["ts"] = msg_ts.get(m["id"], 0)
        return st

    def clock(self):
        lines = self.cmd("CMD:TIME")
        for l in lines:
            if l.startswith("CMD:TIME:"):
                p = l[len("CMD:TIME:"):].split(":")
                if len(p) >= 4:
                    # epoch : YYYY-MM-DDTHH : MM : SS : tz_min
                    epoch = int(p[0])
                    local = ":".join(p[1:4])
                    tz = int(p[4])
                    return {"epoch": epoch, "local": local, "tz": tz}
        return None

    def device_info(self):
        for l in self.cmd("CMD:DEVICE"):
            if l.startswith("CMD:DEVICE:"):
                p = l[len("CMD:DEVICE:"):].split(":")
                if len(p) >= 4:
                    return {
                        "id": p[0],
                        "name": b64url_decode(p[1]),
                        "active_host": b64url_decode(p[2]),
                        "host_count": int(p[3]),
                    }
        return None

    def diag(self):
        import json
        for l in self.cmd("CMD:DIAG"):
            if l.startswith("CMD:DIAG:"):
                return json.loads(l[len("CMD:DIAG:"):])
        return None

    def ui_state(self):
        lines = self.cmd("CMD:UI_STATE")
        for l in lines:
            if l.startswith("CMD:UI:"):
                d = {}
                for kv in l[len("CMD:UI:"):].split(","):
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        d[k] = v
                return d
        return {}

    def find(self, query, sub=False, name_only=False):
        if name_only:
            c = f"CMD:FIND_NAME:{query}"
        elif sub:
            c = f"CMD:FIND_SUB:{query}"
        else:
            c = f"CMD:FIND:{query}"
        for l in self.cmd(c):
            if l.startswith("CMD:RECT:"):
                p = list(map(int, l.split(":")[2:]))
                return {
                    "cx": p[0], "cy": p[1],
                    "x1": p[2], "y1": p[3], "x2": p[4], "y2": p[5],
                }
        return None

    def tap(self, x, y):
        assert 0 <= x < SCREEN_W and 0 <= y < SCREEN_H, (x, y)
        return self.cmd(f"CMD:TAP:{x}:{y}")

    def touch_down(self, x, y):
        assert 0 <= x < SCREEN_W and 0 <= y < SCREEN_H, (x, y)
        return self.cmd(f"CMD:TOUCH_DOWN:{x}:{y}")

    def touch_move(self, x, y):
        assert 0 <= x < SCREEN_W and 0 <= y < SCREEN_H, (x, y)
        return self.cmd(f"CMD:TOUCH_MOVE:{x}:{y}")

    def touch_up(self):
        return self.cmd("CMD:TOUCH_UP")

    def tap_obj(self, query, sub=False, name_only=True):
        r = self.find(query, sub=sub, name_only=name_only)
        assert r, f"widget not found on {self.name}: {query!r}"
        self.tap(r["cx"], r["cy"])
        return r

    def scroll_into_view(self, query, name_only=True, top=84, bottom=472,
                         max_swipes=8):
        """Scroll the active scrollable screen until the widget lies inside
        the usable viewport (below status/header, above the screen edge)."""
        r = None
        for _ in range(max_swipes):
            r = self.find(query, name_only=name_only)
            if not r:
                return None
            if r["y1"] >= top and r["y2"] <= bottom:
                return r
            if r["cy"] > bottom:
                self.swipe(160, 430, 160, 220, steps=8)
            else:
                self.swipe(160, 180, 160, 390, steps=8)
            time.sleep(0.05)
        r = self.find(query, name_only=name_only)
        assert r and r["y1"] >= top and r["y2"] <= bottom, (query, r)
        return r

    def tap_obj_scroll(self, query, name_only=True, top=84, bottom=472):
        r = self.scroll_into_view(query, name_only=name_only,
                                  top=top, bottom=bottom)
        assert r, f"widget not found on {self.name}: {query!r}"
        self.tap(r["cx"], r["cy"])
        return r

    def keypos(self, key):
        for l in self.cmd("CMD:KEYPOS:" + key):
            if l.startswith("CMD:RECT:"):
                p = list(map(int, l.split(":")[2:]))
                return {"cx": p[0], "cy": p[1]}
        return None

    def tap_key(self, key):
        r = self.keypos(key)
        assert r, f"keyboard key not found on {self.name}: {key!r} " \
                  f"(mode {self.kb_mode}, state {self.ui_state()})"
        self.tap(r["cx"], r["cy"])

    def open_textarea(self, name):
        r = self.find(name, name_only=True)
        assert r, f"textarea not found: {name}"
        self.tap(r["cx"], r["cy"])
        st = self.ui_state()
        assert st.get("keyboard") == "1" and st.get("ta") == name, \
            f"keyboard did not open for {name}: {st}"
        # The keyboard opens to lowercase for text fields and numbers for
        # fields marked numeric (date/time inputs).
        if self.keypos("q") is not None:
            self.kb_mode = "lower"
        elif self.keypos("1") is not None:
            self.kb_mode = "num"
        else:
            self.kb_mode = "lower"
        return r

    def _ensure_letters(self):
        if self.kb_mode in ("lower", "upper"):
            return
        if self.kb_mode == "sym":
            self.tap_key("ABC")
            self.kb_mode = "lower"
        if self.kb_mode == "num":
            self.tap_key("#+=")
            self.kb_mode = "sym"
            self.tap_key("ABC")
            self.kb_mode = "lower"

    def _ensure_mode(self, want):
        if want in ("lower", "upper"):
            self._ensure_letters()
            if self.kb_mode != want:
                self.tap_key("Shift")
                self.kb_mode = want
        elif want == "num":
            if self.kb_mode in ("lower", "upper"):
                self.tap_key("123")
                self.kb_mode = "num"
            elif self.kb_mode == "sym":
                self.tap_key("ABC")
                self.kb_mode = "lower"
                self.tap_key("123")
                self.kb_mode = "num"
        elif want == "sym":
            if self.kb_mode in ("lower", "upper"):
                self.tap_key("123")
                self.kb_mode = "num"
                self.tap_key("#+=")
                self.kb_mode = "sym"
            elif self.kb_mode == "num":
                self.tap_key("#+=")
                self.kb_mode = "sym"

    def type_text(self, text):
        num_chars = "0123456789-_.,!?:;'\"()@#$%&*/\\"
        sym_chars = "[]{}<>+=~`^|"
        for ch in text:
            if ch == " ":
                self.tap_key("Space")   # present on every page
            elif ch.islower():
                self._ensure_mode("lower")
                self.tap_key(ch)
            elif ch.isupper():
                self._ensure_mode("upper")
                self.tap_key(ch)
            elif ch in num_chars:
                self._ensure_mode("num")
                self.tap_key(ch)
            elif ch in sym_chars:
                self._ensure_mode("sym")
                self.tap_key(ch)
            else:
                raise ValueError(f"unsupported character for keyboard: {ch!r}")

    def press_enter(self):
        self.tap_key("ENTER")

    def backspace(self, count=1):
        for _ in range(count):
            self.tap_key("BKSP")

    def text(self, name):
        for l in self.cmd("CMD:TEXT:" + name):
            if l.startswith("CMD:TEXT:"):
                return l[len("CMD:TEXT:"):]
        return None

    def swipe(self, x1, y1, x2, y2, steps=10):
        self.cmd(f"CMD:SWIPE:{x1}:{y1}:{x2}:{y2}:{steps}")

    def long_press_obj(self, query, hold_ms=650, name_only=True):
        r = self.find(query, name_only=name_only)
        assert r, f"widget not found: {query}"
        self.touch_down(r["cx"], r["cy"])
        time.sleep(hold_ms / 1000.0)
        self.touch_up()
        return r

    def swipe_right_on_row(self, query, distance=140, name_only=True):
        r = self.find(query, name_only=name_only)
        assert r, f"row not found: {query}"
        x1 = max(20, r["x1"] + 20)
        x2 = min(SCREEN_W - 20, x1 + distance)
        self.swipe(x1, r["cy"], x2, r["cy"], steps=8)
        return r

    def screenshot(self, name, save_png=True):
        tmp = os.path.join(self.work_dir, "screenshots", f"{name}.bmp")
        self.cmd(f"CMD:SCREENSHOT:{name}")
        assert os.path.exists(tmp), f"screenshot missing: {tmp}"
        if not save_png:
            return tmp
        try:
            from PIL import Image
        except ImportError:
            return tmp
        os.makedirs(SHOT_DIR, exist_ok=True)
        out = os.path.join(SHOT_DIR, f"{name}.png")
        Image.open(tmp).save(out)
        return out

    def wait_for(self, fn, timeout=4.0, interval=0.05, desc="condition"):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            last = fn()
            if last:
                return last
            time.sleep(interval)
        raise AssertionError(f"timeout waiting for {desc} (last={last!r})")

    def stop(self):
        err = ""
        if self.p:
            if self.p.poll() is None:
                self.p.terminate()
                try:
                    self.p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.p.kill()
                    self.p.wait()
            err = self.p.stderr.read().decode(errors="replace")
            for s in (self.p.stdin, self.p.stdout, self.p.stderr):
                try:
                    s.close()
                except Exception:
                    pass
            self.p = None
        return err

    def cleanup(self):
        self.stop()
        if self._owns_dir:
            shutil.rmtree(self.work_dir, ignore_errors=True)


PIN_SETUP = "123456"

def complete_pin_setup(o, pin=PIN_SETUP):
    """Enter and confirm a PIN in the Setup wizard's PIN modal."""
    o.open_textarea("setup_pin_input")
    o.type_text(pin)
    o.open_textarea("setup_pin_confirm")
    o.type_text(pin)
    o.tap_obj("setup_pin_save_btn")
    o.wait_for(lambda: o.ui_state().get("screen") == "HOME",
               desc="home after PIN setup")


def swipe_home(o):
    """Swipe up from the bottom edge to return to the Home launcher."""
    if o.ui_state().get("screen") == "HOME":
        return
    o.swipe(160, 470, 160, 300, steps=10)
    o.wait_for(lambda: o.ui_state().get("screen") == "HOME",
               desc="home after bottom-edge swipe")


def unlock_via_ui(o, pin=PIN_SETUP, open_contacts=True):
    """Unlock the lock screen through the touch keyboard."""
    assert o.ui_state().get("screen") == "LOCK", o.ui_state()
    o.open_textarea("lock_pin_input")
    o.type_text(pin)
    o.tap_obj("unlock_btn")
    o.wait_for(lambda: o.ui_state().get("screen") == "HOME",
               desc="home after PIN unlock")
    assert o.ui_state().get("keyboard") == "0"
    if open_contacts:
        o.tap_obj("home_app_contacts")
        o.wait_for(lambda: o.ui_state().get("screen") == "CONTACTS",
                   desc="contacts after home tile")


def start_ready(name="Alice", work_dir=None, port=None, auto_pair=True,
                open_contacts=True):
    """Launch a fresh OSM and go through the touch Setup wizard + PIN setup."""
    o = OsmProc(name=name, work_dir=work_dir, port=port, auto_pair=auto_pair)
    o.start()
    if o.ui_state().get("screen") == "SETUP":
        o.tap_obj("generate_keypair_btn")
        o.tap_obj("setup_continue_btn")
        complete_pin_setup(o)
    assert o.ui_state().get("screen") == "HOME", o.ui_state()
    if open_contacts:
        o.tap_obj("home_app_contacts")
        o.wait_for(lambda: o.ui_state().get("screen") == "CONTACTS",
                   desc="contacts after home tile")
    return o


def make_peer_keys():
    import nacl.bindings
    sk = nacl.bindings.randombytes(32)
    pk = nacl.bindings.crypto_scalarmult_base(sk)
    return sk, pk


def encrypt_from_peer(plaintext, peer_sk, osm_pub):
    import nacl.bindings
    nonce = nacl.bindings.randombytes(24)
    ct = nacl.bindings.crypto_box(plaintext.encode(), nonce, osm_pub, peer_sk)
    return base64.b64encode(nonce + ct).decode()


def osm_pubkey(o):
    lines = o.cmd("CMD:IDENTITY")
    for l in lines:
        if l.startswith("CMD:IDENTITY:"):
            return l.split("CMD:IDENTITY:", 1)[1].strip()
    raise AssertionError("no identity")


def establish_pair_via_ui(alice, bob, ca_alice, ca_bob):
    """Touch-driven full KEX between two running OSM instances with CAs."""
    # Alice: Contacts -> + Add -> type Bob -> Create -> Key Exchange
    alice.tap_obj("add_contact_btn")
    alice.open_textarea("contact_name_input")
    alice.type_text("Bob")
    alice.screenshot("kex_01_name_typed")
    alice.tap_obj("modal_ok_btn")
    assert alice.ui_state().get("screen") == "KEY_EXCHANGE"
    alice.screenshot("kex_02_alice_pending")

    msgs = ca_alice.poll_until(
        lambda ms: any(d.startswith(b"OSM:KEY:") for _, d in ms), timeout=3)
    kex = [d for _, d in msgs if d.startswith(b"OSM:KEY:")]
    assert kex, "Alice did not emit OSM:KEY"
    assert osm_pubkey(alice).encode() in kex[0]

    ca_bob.send_message(CHAR_UUID_RX, kex[0])
    bob.wait_for(lambda: bob.state().get("pending") == 1, desc="Bob pending key")
    assert bob.ui_state().get("screen") == "ASSIGN_KEY"
    bob.screenshot("kex_03_bob_assign_key")

    # Bob: Create New Contact -> type Alice -> Create -> Key Exchange
    bob.tap_obj("assign_new_contact_btn")
    bob.open_textarea("assign_contact_name_input")
    bob.type_text("Alice")
    bob.tap_obj("assign_create_btn")
    assert bob.ui_state().get("screen") == "KEY_EXCHANGE"
    bob.screenshot("kex_04_bob_pending_received")

    # Complete exchange on Bob
    bob.tap_obj("kex_action_btn")
    st_bob = bob.state()
    assert any(c["name"] == "Alice" and c["status"] == "ESTABLISHED"
               for c in st_bob["contacts"]), st_bob
    bob.screenshot("kex_05_bob_established")

    msgs = ca_bob.poll_until(
        lambda ms: any(d.startswith(b"OSM:KEY:") for _, d in ms), timeout=3)
    kex_bob = [d for _, d in msgs if d.startswith(b"OSM:KEY:")]
    assert kex_bob, "Bob did not emit OSM:KEY"
    assert osm_pubkey(bob).encode() in kex_bob[0]

    # Deliver Bob's key to Alice -> Assign Key -> assign to pending Bob
    ca_alice.send_message(CHAR_UUID_RX, kex_bob[0])
    alice.wait_for(lambda: alice.state().get("pending") == 1, desc="Alice pending key")
    assert alice.ui_state().get("screen") == "ASSIGN_KEY"
    alice.screenshot("kex_06_alice_assign_existing")
    alice.tap_obj("assign:Bob")
    st_a = alice.state()
    assert any(c["name"] == "Bob" and c["status"] == "ESTABLISHED"
               for c in st_a["contacts"]), st_a
    assert alice.ui_state().get("screen") == "CONTACTS"
    alice.screenshot("kex_07_alice_established")

    for ca in (ca_alice, ca_bob):
        ca.poll(timeout=0.3)   # drain any ACK notifications


def pair_host_via_ui(device, ca, name=None, approve=True):
    """Pair a TcpClient with manual device UI approval/denial."""
    ca.pair_request(host_name=name)
    device.wait_for(
        lambda: device.find("pair_approve_btn", name_only=True),
        desc="pairing approval prompt")
    device.tap_obj("pair_approve_btn" if approve else "pair_deny_btn")
    if not approve:
        msgs = ca.poll_until(
            lambda ms: any(d.startswith(b"OSM:PAIR_DENIED:") for _, d in ms),
            timeout=2)
        assert any(d.startswith(b"OSM:PAIR_DENIED:") for _, d in msgs)
        return False
    return ca._wait_auth(b"OSM:PAIR_OK:", 3.0)
