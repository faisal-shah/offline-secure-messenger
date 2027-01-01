# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
# ]
# ///
"""HTTP API boundary tests for companion-app/run_local.py."""
import base64
import http.client
import importlib.util
import json
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

RUN_LOCAL = Path(__file__).resolve().parents[1] / "run_local.py"


@pytest.fixture()
def bridge_module():
    spec = importlib.util.spec_from_file_location("osm_run_local", RUN_LOCAL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    yield mod
    with mod._sessions_lock:
        sessions = list(mod._sessions.values())
        mod._sessions.clear()
    for sess in sessions:
        try:
            sess.close(mark_closed=True)
        except Exception:
            pass


@pytest.fixture()
def http_server(bridge_module):
    server = ThreadingHTTPServer(("127.0.0.1", 0), bridge_module.BridgeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    yield bridge_module, port
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def request(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        res = conn.getresponse()
        raw = res.read()
        return res.status, raw
    finally:
        conn.close()


class FakeSession:
    def __init__(self, now=None):
        self.closed = False
        self.last_seen = time.monotonic() if now is None else now
        self.sent = []
        self.sent_uuids = []
        self.poll_timeouts = []
        self.close_calls = 0

    def send_fragment(self, fragment, char_uuid=0xFE03):
        if self.closed:
            raise OSError("closed")
        self.sent.append(fragment)
        self.sent_uuids.append(char_uuid)

    def poll(self, after, timeout):
        self.poll_timeouts.append(timeout)
        return [], self.closed, getattr(self, "overflow", False)

    def close(self, mark_closed=True):
        self.close_calls += 1
        self.closed = True


def post_json(port, path, obj):
    body = json.dumps(obj).encode()
    return request(port, "POST", path, body,
                   {"Content-Type": "application/json"})


def test_connect_and_send_reject_non_object_json(http_server):
    mod, port = http_server
    for payload in (b"[]", b"42", b'"text"', b"null", b"{"):
        status, _ = request(port, "POST", "/api/connect", payload,
                            {"Content-Type": "application/json"})
        assert status == 400, (payload, status)
    for bad_port in (True, False, 99999, "19200", 19200.5, 1e999, None):
        status, _ = post_json(port, "/api/connect", {"port": bad_port})
        assert status == 400, (bad_port, status)

    sess = FakeSession()
    with mod._sessions_lock:
        mod._sessions["testsession"] = sess
    for payload in (b"[]", b"42", b'"text"', b"null"):
        status, _ = request(port, "POST", "/api/session/testsession/send",
                            payload, {"Content-Type": "application/json"})
        assert status == 400, (payload, status)
    status, _ = post_json(port, "/api/session/testsession/send", {"data": 5})
    assert status == 400
    status, _ = post_json(port, "/api/session/testsession/send",
                          {"data": "!!notbase64!!"})
    assert status == 400
    assert sess.sent == []
    status, _ = post_json(port, "/api/session/testsession/send",
                          {"data": base64.b64encode(b"\x00\x01\x02").decode()})
    assert status == 200
    assert sess.sent == [b"\x00\x01\x02"]
    assert sess.sent_uuids == [0xFE03]
    status, _ = post_json(port, "/api/session/testsession/send",
                          {"data": base64.b64encode(b"x" * 513).decode()})
    assert status == 400
    status, _ = post_json(port, "/api/session/testsession/send",
                          {"data": base64.b64encode(b"x" * 1024).decode(),
                           "uuid": 0xFE06})
    assert status == 200
    assert sess.sent_uuids[-1] == 0xFE06 and len(sess.sent[-1]) == 1024
    status, _ = post_json(port, "/api/session/testsession/send",
                          {"data": base64.b64encode(b"x").decode(),
                           "uuid": 0xFE02})
    assert status == 400


def test_poll_timeout_normalization_and_idle_prune(http_server):
    mod, port = http_server
    sess = FakeSession()
    with mod._sessions_lock:
        mod._sessions["polls"] = sess
    for raw, expected in (("nan", 8.0), ("inf", 8.0), ("-inf", 8.0),
                          ("1e999", 8.0), ("-5", 0.0), ("999", 15.0),
                          ("0.25", 0.25), ("bogus", 8.0)):
        status, body = request(
            port, "GET", f"/api/session/polls/poll?after=0&timeout={raw}")
        assert status == 200
        assert json.loads(body)["events"] == []
        assert sess.poll_timeouts[-1] == expected, (raw, sess.poll_timeouts)

    # An invalid timeout must not reset a valid after cursor.
    sess.poll_timeouts.clear()
    status, body = request(
        port, "GET", "/api/session/polls/poll?after=42&timeout=bogus")
    assert status == 200
    assert sess.poll_timeouts[-1] == 8.0
    assert json.loads(body)["events"] == []

    old = FakeSession(now=100.0)
    fresh = FakeSession(now=200.0)
    with mod._sessions_lock:
        mod._sessions["old"] = old
        mod._sessions["fresh"] = fresh
    mod.prune_sessions(now=215.0)
    assert old.closed and old.close_calls >= 1
    assert not fresh.closed
    with mod._sessions_lock:
        assert "old" not in mod._sessions and "fresh" in mod._sessions


def test_emit_buffer_is_bounded(bridge_module):
    sess = object.__new__(bridge_module.BridgeSession)
    sess.events = []
    sess.next_seq = 1
    sess.closed = False
    sess.cond = threading.Condition()
    for i in range(600):
        sess._emit(bytes([i & 0xFF]))
    assert len(sess.events) == 512
    assert sess.events[-1]["seq"] == 600
    assert sess.next_seq == 601
    assert sess.events[0]["seq"] == 89
    # A stale cursor learns that events were dropped instead of silently
    # resynchronizing to a partial frame stream.
    events, closed, overflow = sess.poll(0, 0)
    assert overflow is True and len(events) == 600 - 88
    events, closed, overflow = sess.poll(600, 0)
    assert overflow is False and events == []


def test_bridge_rejects_foreign_host_origin_and_non_json(http_server):
    mod, port = http_server
    status, _ = request(port, "GET", "/api/devices",
                        headers={"Host": "evil.example"})
    assert status == 403
    status, _ = request(port, "POST", "/api/connect",
                        body=b'{"port":19200}',
                        headers={"Content-Type": "application/json",
                                 "Origin": "http://evil.example"})
    assert status == 403
    status, _ = request(port, "POST", "/api/connect",
                        body=b'{"port":19200}',
                        headers={"Content-Type": "text/plain"})
    assert status == 415
    status, _ = request(port, "GET", "/api/devices",
                        headers={"Referer": "http://evil.example/x"})
    assert status == 403
    status, _ = request(port, "GET", "/api/devices",
                        headers={"Origin": f"http://127.0.0.1:{port}",
                                 "Referer": f"http://127.0.0.1:{port}/"})
    assert status == 200


def test_closed_bridge_session_is_removed_from_registry(bridge_module):
    import socket
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    sim_port = listener.getsockname()[1]
    try:
        sess = bridge_module.BridgeSession(sim_port)
        with bridge_module._sessions_lock:
            bridge_module._sessions[sess.id] = sess
        conn, _ = listener.accept()
        conn.close()
        deadline = time.time() + 3.0
        while time.time() < deadline and not sess.closed:
            time.sleep(0.02)
        assert sess.closed
        deadline = time.time() + 2.0
        while time.time() < deadline:
            with bridge_module._sessions_lock:
                if sess.id not in bridge_module._sessions:
                    break
            time.sleep(0.02)
        with bridge_module._sessions_lock:
            assert sess.id not in bridge_module._sessions
    finally:
        listener.close()


def test_static_files_allowlist_matches_stage_web(bridge_module):
    stage_web = Path(__file__).resolve().parents[2] / "tools" / "ci" / "stage_web.py"
    spec = importlib.util.spec_from_file_location("osm_stage_web", stage_web)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert tuple(bridge_module.STATIC_FILES) == tuple(mod.WEB_FILES)


def test_static_server_serves_only_allowlisted_app_files(http_server):
    mod, port = http_server
    for path in (
        "/", "/index.html", "/styles.css", "/app.js", "/protocol.js",
        "/transports.js", "/firmware.js", "/totp.js", "/manifest.webmanifest",
        "/sw.js", "/icons/icon-192.png", "/icons/icon-512.png",
        "/vendor/jsQR.js", "/vendor/JSQR_LICENSE.txt", "/vendor/README.md",
    ):
        status, body = request(port, "GET", path)
        assert status == 200, (path, status)
        assert body, path
    status, body = request(port, "GET", "/")
    assert b"OSM Companion" in body
    assert b'rel="manifest" href="./manifest.webmanifest"' in body
    for path in (
        "/run_local.py", "/README.md", "/tests/ui_test.py",
        "/tests/protocol.test.mjs", "/__pycache__/run_local.cpython-312.pyc",
        "/firmware/manifest.json",
        "/firmware/releases/v0.2.0/osm_firmware-dev.osmfw",
        "/../run_local.py", "/vendor/../app.js", "/%2e%2e/run_local.py",
        "/..%2frun_local.py",
    ):
        status, _ = request(port, "GET", path)
        assert status == 404, (path, status)


def test_bridge_caps_sessions_and_reports_overflow(http_server, monkeypatch):
    mod, port = http_server
    sess = FakeSession()
    sess.overflow = True
    with mod._sessions_lock:
        mod._sessions["overflow"] = sess
    status, body = request(
        port, "GET", "/api/session/overflow/poll?after=0&timeout=0")
    assert status == 200
    data = json.loads(body)
    assert data["overflow"] is True

    monkeypatch.setattr(mod, "_MAX_SESSIONS", 1)
    status, body = post_json(port, "/api/connect", {"port": 19200})
    assert status == 429 and "too many" in body.decode()

def test_bridge_close_does_not_wait_for_blocked_sender(bridge_module):
    class BlockingSock:
        def __init__(self):
            self.started = threading.Event()
            self.release = threading.Event()
            self.shutdown_called = False
            self.close_called = False

        def sendall(self, data):
            self.started.set()
            self.release.wait(3.0)

        def shutdown(self, how):
            self.shutdown_called = True

        def close(self):
            self.close_called = True

    sess = object.__new__(bridge_module.BridgeSession)
    sess.id = "blocked-send"
    sess.port = 19200
    sess.events = []
    sess.next_seq = 1
    sess.closed = False
    sess.cond = threading.Condition()
    sess.send_lock = threading.Lock()
    sess.last_seen = time.monotonic()
    sock = BlockingSock()
    sess.sock = sock
    with bridge_module._sessions_lock:
        bridge_module._sessions["blocked-send"] = sess

    sender = threading.Thread(target=sess.send_fragment,
                              args=(b"payload",), daemon=True)
    sender.start()
    assert sock.started.wait(1.0), "sender did not block"
    closed = threading.Event()

    def do_close():
        sess.close()
        closed.set()

    closer = threading.Thread(target=do_close, daemon=True)
    closer.start()
    assert closed.wait(1.0), "close() deadlocked behind send_lock"
    assert sock.shutdown_called and sock.close_called
    assert sess.closed
    sock.release.set()
    sender.join(1.0)
    # A subsequent send must observe the closed state.
    try:
        sess.send_fragment(b"after-close")
        raise AssertionError("send after close unexpectedly succeeded")
    except OSError as exc:
        assert "closed" in str(exc).lower()

