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
import json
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

_sessions = {}
_sessions_lock = threading.Lock()


class BridgeSession:
    def __init__(self, port):
        self.id = uuid.uuid4().hex
        self.port = port
        self.events = []
        self.next_seq = 1
        self.closed = False
        self.cond = threading.Condition()
        self.send_lock = threading.Lock()
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=3.0)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.settimeout(None)
        self.thread = threading.Thread(target=self._read_loop, daemon=True)
        self.thread.start()

    def _emit(self, fragment):
        with self.cond:
            self.events.append({"seq": self.next_seq, "data": base64.b64encode(fragment).decode()})
            self.next_seq += 1
            self.cond.notify_all()

    def _read_loop(self):
        try:
            while True:
                header = self._recv_exact(6)
                if not header:
                    break
                msg_len, _char_uuid = struct.unpack("!IH", header)
                if msg_len > 65536:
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

    def send_fragment(self, fragment):
        frame = struct.pack("!IH", len(fragment), CHAR_UUID_RX) + fragment
        with self.send_lock:
            if self.closed:
                raise OSError("session closed")
            self.sock.sendall(frame)

    def poll(self, after, timeout):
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
            if len(self.events) > 512:
                self.events = self.events[-256:]
            return pending, self.closed

    def close(self, mark_closed=True):
        with self.send_lock:
            already = self.closed
            self.closed = True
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
        self.wfile.write(body)

    def _read_json(self, limit=65536):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length < 0 or length > limit:
            raise ValueError("invalid content length")
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/devices":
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
                timeout = float(qs.get("timeout", ["8"])[0])
            except ValueError:
                after, timeout = 0, 8.0
            timeout = max(0.0, min(timeout, 15.0))
            events, closed = session.poll(after, timeout)
            self._send_json(200, {"events": events, "closed": closed})
            return
        self._serve_static(path)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/connect":
            try:
                data = self._read_json()
                port = int(data.get("port"))
                if not (SIM_PORT_START <= port <= SIM_PORT_END):
                    raise ValueError("simulator port out of range")
                session = BridgeSession(port)
            except (OSError, ValueError, json.JSONDecodeError) as e:
                self._send_json(400, {"error": f"Simulator not reachable: {e}"})
                return
            with _sessions_lock:
                _sessions[session.id] = session
            self._send_json(200, {"session": session.id, "label": f"OSM simulator :{port}"})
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
                        fragment = base64.b64decode(data["data"])
                        if len(fragment) > 512:
                            raise ValueError("fragment too large")
                        session.send_fragment(fragment)
                    except (OSError, ValueError, KeyError, json.JSONDecodeError) as e:
                        self._send_json(400, {"error": str(e)})
                        return
                    self._send_json(200, {"ok": True})
                    return
                if action == "disconnect":
                    session.close(mark_closed=True)
                    with _sessions_lock:
                        _sessions.pop(session_id, None)
                    self._send_json(200, {"ok": True})
                    return
        self._send_json(404, {"error": "not found"})

    def _serve_static(self, path):
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        full = os.path.realpath(os.path.join(ROOT, rel))
        if not full.startswith(os.path.realpath(ROOT) + os.sep):
            self.send_error(403)
            return
        if not os.path.isfile(full):
            self.send_error(404)
            return
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        try:
            with open(full, "rb") as f:
                body = f.read()
        except OSError:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def main():
    parser = argparse.ArgumentParser(description="Serve OSM Companion web app with simulator bridge")
    parser.add_argument("--port", type=int, default=8787, help="local web port (default 8787)")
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
