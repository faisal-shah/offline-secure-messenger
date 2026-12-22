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
        self.poll_timeouts = []
        self.close_calls = 0

    def send_fragment(self, fragment):
        if self.closed:
            raise OSError("closed")
        self.sent.append(fragment)

    def poll(self, after, timeout):
        self.poll_timeouts.append(timeout)
        return [], self.closed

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
    status, _ = post_json(port, "/api/connect", {"port": True})
    assert status == 400
    status, _ = post_json(port, "/api/connect", {"port": 99999})
    assert status == 400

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
    status, _ = post_json(port, "/api/session/testsession/send",
                          {"data": base64.b64encode(b"x" * 513).decode()})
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
    sess.cond = threading.Condition()
    for i in range(600):
        sess._emit(bytes([i & 0xFF]))
    assert len(sess.events) <= 512
    assert sess.events[-1]["seq"] == 600
    assert sess.next_seq == 601
