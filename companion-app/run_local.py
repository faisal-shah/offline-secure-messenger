#!/usr/bin/env python3
"""Serve the static OSM Companion web app and bridge it to local OSM simulator
instances over TCP (ports 19200-19209).

Usage:
    ./companion-app/run_local.py [--port 8787] [--no-open]

The browser app detects the bridge automatically and lists running simulators
in the sidebar. Pairing still asks for approval on the simulated OSM device.
"""
import argparse
import base64
import binascii
import json
import math
import mimetypes
import os
import socket
import struct
import threading
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.abspath(__file__))
SIM_PORT_START = 19200
SIM_PORT_END = 19209
CHAR_UUID_RX = 0xFE03
CHAR_UUID_FW = 0xFE06
# Keep in sync with tools/ci/stage_web.py WEB_FILES.
STATIC_FILES = (
    "index.html",
    "styles.css",
    "app.js",
    "protocol.js",
    "transports.js",
    "firmware.js",
    "totp.js",
    "vendor/jsQR.js",
    "vendor/JSQR_LICENSE.txt",
    "vendor/README.md",
    "manifest.webmanifest",
    "sw.js",
    "icons/icon-192.png",
    "icons/icon-512.png",
)
STATIC_FILE_SET = frozenset(STATIC_FILES)

_sessions = {}
_sessions_lock = threading.Lock()
_SESSION_IDLE_SECONDS = 30.0
_MAX_SESSIONS = 16


class BridgeSession:
    def __init__(self, port):
        self.id = uuid.uuid4().hex
        self.port = port
        self.events = []
        self.next_seq = 1
        self.closed = False
        self.cond = threading.Condition()
        self.send_lock = threading.Lock()
        self.last_seen = time.monotonic()
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=3.0)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.settimeout(None)
        self.thread = threading.Thread(target=self._read_loop, daemon=True)
        self.thread.start()

    def _emit(self, fragment):
        with self.cond:
            self.events.append({"seq": self.next_seq, "data": base64.b64encode(fragment).decode()})
            self.next_seq += 1
            # Bound the replay buffer if the browser never polls the session.
            if len(self.events) > 512:
                self.events = self.events[-512:]
            self.cond.notify_all()

    def _read_loop(self):
        try:
            while True:
                header = self._recv_exact(6)
                if not header:
                    break
                msg_len, _char_uuid = struct.unpack("!IH", header)
                if msg_len == 0 or msg_len > 65536:
                    break
                payload = self._recv_exact(msg_len)
                if payload is None:
                    break
                self._emit(payload)
        except OSError:
            pass
        finally:
            self.close(mark_closed=True)

    def _recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def send_fragment(self, fragment, char_uuid=CHAR_UUID_RX):
        self.last_seen = time.monotonic()
        frame = struct.pack("!IH", len(fragment), char_uuid) + fragment
        with self.send_lock:
            if self.closed:
                raise OSError("session closed")
            self.sock.sendall(frame)

    def poll(self, after, timeout):
        self.last_seen = time.monotonic()
        deadline = time.time() + timeout
        with self.cond:
            while True:
                pending = [e for e in self.events if e["seq"] > after]
                if pending or self.closed:
                    break
                remaining = deadline - time.time()
                if remaining <= 0:
                    break
                self.cond.wait(remaining)
            pending = [e for e in self.events if e["seq"] > after]
            overflow = bool(self.events and self.events[0]["seq"] > after + 1)
            return pending, self.closed, overflow

    def close(self, mark_closed=True):
        with self.cond:
            already = self.closed
            self.closed = True
        # Never block on send_lock: a sendall() stuck on a stalled peer holds
        # it. Shutting the socket down from here unblocks that writer.
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
        if mark_closed and not already:
            with self.cond:
                self.cond.notify_all()
        with _sessions_lock:
            if _sessions.get(self.id) is self:
                _sessions.pop(self.id, None)


def prune_sessions(now=None):
    """Drop idle browser sessions so reloads/closes do not leak simulator slots."""
    now = time.monotonic() if now is None else now
    stale = []
    with _sessions_lock:
        for sid, sess in list(_sessions.items()):
            if now - sess.last_seen > _SESSION_IDLE_SECONDS:
                stale.append(sess)
                _sessions.pop(sid, None)
    for sess in stale:
        sess.close(mark_closed=True)


def probe_simulators():
    devices = []
    for port in range(SIM_PORT_START, SIM_PORT_END + 1):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.05)
        try:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                devices.append({"port": port, "label": f"OSM simulator :{port}"})
        finally:
            s.close()
    return devices


class BridgeHandler(BaseHTTPRequestHandler):
    server_version = "OSMCompanionBridge/1.0"

    def log_message(self, fmt, *args):
        # Keep stdout quiet except for explicit errors.
        pass

    def _send_json(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _host_ok(self):
        host = self.headers.get("Host", "")
        if not host or host != host.strip() or any(ch in host for ch in "/@ "):
            return False
        if host.startswith("["):
            end = host.find("]")
            if end < 0:
                return False
            name = host[:end + 1].lower()
            rest = host[end + 1:]
            if name != "[::1]" or (rest and not rest.startswith(":")):
                return False
            port = rest[1:] if rest else ""
        else:
            if host.count(":") > 1:
                return False
            name, sep, port = host.partition(":")
            if name.lower() not in ("127.0.0.1", "localhost"):
                return False
            if not sep:
                port = ""
        if port:
            if not port.isdigit() or int(port) != self.server.server_port:
                return False
        elif self.server.server_port != 80:
            return False
        return True

    def _url_origin_ok(self, value):
        try:
            parsed = urlparse(value)
            if parsed.scheme != "http":
                return False
            if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
                return False
            port = parsed.port if parsed.port is not None else 80
            return port == self.server.server_port
        except ValueError:
            return False

    def _request_headers_ok(self):
        if not self._host_ok():
            return False
        origin = self.headers.get("Origin")
        if origin is not None and not self._url_origin_ok(origin):
            return False
        referer = self.headers.get("Referer")
        if referer and not self._url_origin_ok(referer):
            return False
        return True

    def _require_json_content(self):
        ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        return ctype == "application/json"

    def _read_json(self, limit=65536):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length < 0 or length > limit:
            raise ValueError("invalid content length")
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw.decode("utf-8"))

    def _discard_body(self, limit=65536):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if 0 < length <= limit:
            self.rfile.read(length)
        elif length > limit:
            self.close_connection = True

    def do_GET(self):
        if not self._request_headers_ok():
            self._send_json(403, {"error": "forbidden"})
            return
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/devices":
            prune_sessions()
            self._send_json(200, {"devices": probe_simulators()})
            return
        if path.startswith("/api/session/") and path.endswith("/poll"):
            session_id = path.split("/")[3]
            with _sessions_lock:
                session = _sessions.get(session_id)
            if not session:
                self._send_json(404, {"error": "unknown session"})
                return
            qs = parse_qs(parsed.query)
            try:
                after = int(qs.get("after", ["0"])[0])
            except ValueError:
                after = 0
            if after < 0:
                after = 0
            try:
                timeout = float(qs.get("timeout", ["8"])[0])
            except ValueError:
                timeout = 8.0
            if not math.isfinite(timeout):
                timeout = 8.0
            timeout = max(0.0, min(timeout, 15.0))
            events, closed, overflow = session.poll(after, timeout)
            self._send_json(200, {"events": events, "closed": closed,
                                  "overflow": overflow})
            return
        self._serve_static(path)

    def do_POST(self):
        if not self._request_headers_ok():
            self._send_json(403, {"error": "forbidden"})
            return
        if not self._require_json_content():
            self._discard_body()
            self._send_json(415, {"error": "Content-Type must be application/json"})
            return
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/connect":
            prune_sessions()
            with _sessions_lock:
                if len(_sessions) >= _MAX_SESSIONS:
                    self._discard_body()
                    self._send_json(429, {"error": "too many bridge sessions"})
                    return
            try:
                data = self._read_json()
                if not isinstance(data, dict):
                    raise ValueError("JSON object required")
                raw_port = data.get("port")
                if isinstance(raw_port, bool) or not isinstance(raw_port, int):
                    raise ValueError("simulator port must be an integer")
                if not (SIM_PORT_START <= raw_port <= SIM_PORT_END):
                    raise ValueError("simulator port out of range")
                session = BridgeSession(raw_port)
            except (OSError, ValueError, TypeError, json.JSONDecodeError) as e:
                self._send_json(400, {
                    "error": "Simulator not reachable "
                             f"(if the OSM device is locked, unlock it): {e}"})
                return
            closed_early = False
            with _sessions_lock:
                if len(_sessions) >= _MAX_SESSIONS:
                    over_cap = True
                elif session.closed:
                    over_cap = False
                    closed_early = True
                else:
                    over_cap = False
                    _sessions[session.id] = session
            if over_cap:
                session.close(mark_closed=True)
                self._send_json(429, {"error": "too many bridge sessions"})
                return
            if closed_early:
                self._send_json(400, {"error": "Simulator closed connection"})
                return
            self._send_json(200, {"session": session.id, "label": f"OSM simulator :{raw_port}"})
            return

        if path.startswith("/api/session/"):
            parts = path.strip("/").split("/")
            if len(parts) == 4:
                session_id, action = parts[2], parts[3]
                with _sessions_lock:
                    session = _sessions.get(session_id)
                if not session:
                    self._send_json(404, {"error": "unknown session"})
                    return
                if action == "send":
                    try:
                        data = self._read_json()
                        if not isinstance(data, dict) or not isinstance(data.get("data"), str):
                            raise ValueError("data string required")
                        uuid = data.get("uuid", CHAR_UUID_RX)
                        if isinstance(uuid, bool) or not isinstance(uuid, int) or \
                                uuid not in (CHAR_UUID_RX, CHAR_UUID_FW):
                            raise ValueError("invalid characteristic UUID")
                        fragment = base64.b64decode(data["data"], validate=True)
                        limit = 1024 if uuid == CHAR_UUID_FW else 512
                        if len(fragment) > limit:
                            raise ValueError("fragment too large")
                        session.send_fragment(fragment, uuid)
                    except (OSError, ValueError, KeyError, TypeError, binascii.Error, json.JSONDecodeError) as e:
                        self._send_json(400, {"error": str(e)})
                        return
                    self._send_json(200, {"ok": True})
                    return
                if action == "disconnect":
                    self._discard_body()
                    session.close(mark_closed=True)
                    with _sessions_lock:
                        _sessions.pop(session_id, None)
                    self._send_json(200, {"ok": True})
                    return
        self._discard_body()
        self._send_json(404, {"error": "not found"})

    def _serve_static(self, path):
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        if rel not in STATIC_FILE_SET:
            self.send_error(404)
            return
        full = os.path.join(ROOT, rel)
        try:
            with open(full, "rb") as f:
                body = f.read()
        except OSError:
            self.send_error(404)
            return
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        if rel.endswith(".webmanifest"):
            ctype = "application/manifest+json"
        elif rel.endswith(".js"):
            ctype = "text/javascript"
        if (ctype.startswith("text/") or
                ctype in ("application/javascript", "application/json", "application/manifest+json")):
            ctype += "; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


def main():
    def port_number(value):
        try:
            port = int(value, 10)
        except ValueError as exc:
            raise argparse.ArgumentTypeError("port must be an integer") from exc
        if not 1 <= port <= 65535:
            raise argparse.ArgumentTypeError("port must be between 1 and 65535")
        return port

    parser = argparse.ArgumentParser(description="Serve OSM Companion web app with simulator bridge")
    parser.add_argument("--port", type=port_number, default=8787, help="local web port (default 8787)")
    parser.add_argument("--no-open", action="store_true", help="do not open a browser")
    args = parser.parse_args()

    httpd = ThreadingHTTPServer(("127.0.0.1", args.port), BridgeHandler)
    httpd.daemon_threads = True
    url = f"http://127.0.0.1:{args.port}/"
    print(f"OSM Companion web app: {url}")
    print("Simulator bridge watches TCP ports 19200-19209.")
    print("Start a simulator with: ./osm/build/secure_communicator")
    if not args.no_open:
        threading.Thread(target=lambda: (time.sleep(0.3), webbrowser.open(url)), daemon=True).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        with _sessions_lock:
            sessions = list(_sessions.values())
            _sessions.clear()
        for s in sessions:
            s.close()


if __name__ == "__main__":
    main()
