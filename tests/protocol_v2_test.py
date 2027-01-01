# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "cryptography",
#     "pynacl",
#     "pytest",
# ]
# ///
"""Protocol v2 security tests on the desktop simulator: encrypted pairing,
challenge-HMAC reconnect auth, replay/expiry rejection and locked behavior."""
from __future__ import annotations

import base64
import os
import re
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from osm_touch_helpers import (  # noqa: E402
    CHAR_UUID_RX, TcpClient, b64url_encode, start_ready, unlock_via_ui,
)
from proto_v2_helpers import (  # noqa: E402
    PairingKey, b64url_decode_bytes, compute_auth_mac, parse_auth_challenge,
)
from totp_test_helpers import (  # noqa: E402
    provision_entry, totp_entry, totp_state,
)


def _send_and_wait(ca, data, prefixes, timeout=3.0):
    ca.send_message(CHAR_UUID_RX, data)
    msgs = []
    deadline = time.time() + timeout
    while time.time() < deadline:
        msgs += ca._poll_new(0.1)
        for _, d in msgs:
            if d.startswith(prefixes):
                return d
    raise AssertionError(f"no response matching {prefixes!r}: {msgs!r}")


def test_pairing_v2_encrypts_secrets_and_rejects_other_pair_requests():
    work = tempfile.mkdtemp(prefix="osm_v2_pair_")
    o = ca = old_client = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5), ca.last_error
        assert re.fullmatch(r"[0-9a-f]{32}", ca.token)
        assert re.fullmatch(r"[0-9a-f]{64}", ca.totp_key)
        assert ca.token not in ca.totp_key
        assert len(o.state()["hosts"]) == 1

        # The pairing response carries the secrets only inside AES-GCM.
        pair_msgs = [d for _, d in ca.received if d.startswith(b"OSM:PAIR_OK2:")]
        assert pair_msgs, ca.received
        env = pair_msgs[-1].decode()
        assert ca.token not in env and ca.totp_key not in env
        assert len(b64url_decode_bytes(env.split(":")[9])) >= 16

        # Any non-PAIR2 pairing envelope must not create a host or secret.
        old_client = TcpClient(o.port, "OldApp")
        assert old_client.connect(pair=False)
        old_client.send_message(
            CHAR_UUID_RX,
            f"OSM:PAIR:{old_client.host_id}:{b64url_encode('OldApp')}".encode())
        time.sleep(0.3)
        got = old_client._poll_new(0.2)
        assert not any(d.startswith(b"OSM:PAIR_OK") for _, d in got), got
        assert len(o.state()["hosts"]) == 1

        # Invalid P-256 host public key is rejected without a prompt/host.
        rogue = TcpClient(o.port, "Rogue")
        assert rogue.connect(pair=False)
        bad_pub = bytes([0x04]) + bytes(64)
        rogue.send_message(
            CHAR_UUID_RX,
            f"OSM:PAIR2:{rogue.host_id}:{b64url_encode('Rogue')}:"
            f"{b64url_encode(bad_pub)}".encode())
        time.sleep(0.3)
        assert len(o.state()["hosts"]) == 1
        rogue.disconnect()
    finally:
        for p in (ca, old_client):
            if p:
                try:
                    p.disconnect()
                except Exception:
                    pass
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_challenge_auth_and_replay_rejection():
    work = tempfile.mkdtemp(prefix="osm_v2_auth_")
    o = ca = rogue = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5), ca.last_error
        hid, did, tok = ca.host_id, ca.device_id, ca.token
        ca.disconnect()

        rogue = TcpClient(o.port, "Rogue")
        assert rogue.connect(pair=False)
        # Unknown host does not receive a challenge.
        d = _send_and_wait(
            rogue,
            f"OSM:AUTH_REQ:nope-host-12:{b64url_encode('R')}".encode(),
            (b"OSM:UNPAIRED:",))
        assert b":unknown" in d
        # Valid host receives a random challenge; wrong MAC is rejected and
        # clears the pending challenge (replay of a late valid response fails).
        rogue.send_message(CHAR_UUID_RX,
                           f"OSM:AUTH_REQ:{hid}:{b64url_encode('Laptop')}".encode())
        deadline = time.time() + 3
        chal = None
        while time.time() < deadline and chal is None:
            for _, d in rogue._poll_new(0.1):
                if d.startswith(b"OSM:AUTH_CHALLENGE:"):
                    chal = parse_auth_challenge(d.decode())
        assert chal and chal["device_id"] == did
        bad_mac = base64.urlsafe_b64encode(bytes(32)).decode().rstrip("=")
        d = _send_and_wait(
            rogue,
            f"OSM:AUTH_RESPONSE:{hid}:{chal['nonce']}:{bad_mac}".encode(),
            (b"OSM:UNPAIRED:",))
        assert b":unknown" in d

        # Second challenge: valid MAC from the real token succeeds, then a
        # replayed response on a fresh connection (without challenge) fails.
        rogue.send_message(CHAR_UUID_RX,
                           f"OSM:AUTH_REQ:{hid}:{b64url_encode('Laptop')}".encode())
        chal2 = None
        deadline = time.time() + 3
        while time.time() < deadline and chal2 is None:
            for _, d in rogue._poll_new(0.1):
                if d.startswith(b"OSM:AUTH_CHALLENGE:"):
                    chal2 = parse_auth_challenge(d.decode())
        assert chal2 and chal2["nonce"] != chal["nonce"]
        good_mac = compute_auth_mac(tok, hid, did, chal2["nonce"])
        rogue.send_message(
            CHAR_UUID_RX,
            f"OSM:AUTH_RESPONSE:{hid}:{chal2['nonce']}:{good_mac}".encode())
        deadline = time.time() + 3
        ok = False
        while time.time() < deadline:
            for _, d in rogue._poll_new(0.1):
                if d.startswith(b"OSM:HELLO_OK2:"):
                    ok = True
        assert ok
        rogue.disconnect()

        rogue = TcpClient(o.port, "Rogue2")
        assert rogue.connect(pair=False)
        replay = f"OSM:AUTH_RESPONSE:{hid}:{chal2['nonce']}:{good_mac}".encode()
        rogue.send_message(CHAR_UUID_RX, replay)
        deadline = time.time() + 1.0
        got = []
        while time.time() < deadline:
            got += rogue._poll_new(0.1)
        assert not any(d.startswith(b"OSM:HELLO_OK2:") for _, d in got), got

        # Challenge expiry: after AUTH_CHALLENGE_TIMEOUT_MS a valid response
        # is rejected.
        rogue.send_message(CHAR_UUID_RX,
                           f"OSM:AUTH_REQ:{hid}:{b64url_encode('Laptop')}".encode())
        chal3 = None
        deadline = time.time() + 3
        while time.time() < deadline and chal3 is None:
            for _, d in rogue._poll_new(0.1):
                if d.startswith(b"OSM:AUTH_CHALLENGE:"):
                    chal3 = parse_auth_challenge(d.decode())
        assert chal3
        time.sleep(10.3)
        late_mac = compute_auth_mac(tok, hid, did, chal3["nonce"])
        d = _send_and_wait(
            rogue,
            f"OSM:AUTH_RESPONSE:{hid}:{chal3['nonce']}:{late_mac}".encode(),
            (b"OSM:UNPAIRED:",))
        assert b":expired" in d or b":unknown" in d

        # A response with an old/mismatched nonce on a fresh challenge for the
        # same host reports expired (the companion keeps its pairing token and
        # retries) rather than unknown (which would wipe the local pairing).
        rogue.send_message(CHAR_UUID_RX,
                           f"OSM:AUTH_REQ:{hid}:{b64url_encode('Laptop')}".encode())
        chal4 = None
        deadline = time.time() + 3
        while time.time() < deadline and chal4 is None:
            for _, d in rogue._poll_new(0.1):
                if d.startswith(b"OSM:AUTH_CHALLENGE:"):
                    chal4 = parse_auth_challenge(d.decode())
        assert chal4 and chal4["nonce"] != chal3["nonce"]
        stale_mac = compute_auth_mac(tok, hid, did, chal3["nonce"])
        d = _send_and_wait(
            rogue,
            f"OSM:AUTH_RESPONSE:{hid}:{chal3['nonce']}:{stale_mac}".encode(),
            (b"OSM:UNPAIRED:",))
        assert b":expired" in d and b":unknown" not in d
    finally:
        for p in (ca, rogue):
            if p:
                try:
                    p.disconnect()
                except Exception:
                    pass
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_locked_device_unreachable_and_restarts_after_unlock():
    work = tempfile.mkdtemp(prefix="osm_v2_locked_")
    o = ca = newcomer = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5), ca.last_error
        token, hid, did = ca.token, ca.host_id, ca.device_id
        ca.disconnect()
        ca = None
        assert o.cmd("CMD:LOCK") == ["CMD:OK:lock"]
        ls = o.cmd("CMD:LOCK_STATE")
        line = next(l for l in ls if l.startswith("CMD:LOCK_STATE:"))
        assert "locked=1" in line and "transport=0" in line, line

        # While locked the device is unreachable: neither an existing host
        # reconnect nor a new pairing can open a transport connection, so no
        # PAIR_DENIED/auth response is emitted.
        ca = TcpClient(o.port, "Laptop", host_id=hid)
        ca.token = token
        ca.device_id = did
        assert not ca.connect(pair=True, timeout=0.4)
        newcomer = TcpClient(o.port, "Newcomer")
        assert not newcomer.connect(pair=False, timeout=0.4)
        assert len(o.state()["hosts"]) == 1

        # Unlock restarts the transport; challenge-response auth works again
        # and provisioning functions for the existing host.
        unlock_via_ui(o, open_contacts=False)
        ls = o.cmd("CMD:LOCK_STATE")
        line = next(l for l in ls if l.startswith("CMD:LOCK_STATE:"))
        assert "locked=0" in line and "transport=1" in line, line
        ca = TcpClient(o.port, "Laptop", host_id=hid)
        ca.token = token
        ca.device_id = did
        assert ca.connect(pair=True, timeout=5), ca.last_error
        entry = totp_entry()
        assert provision_entry(o, ca, entry) == "OSM:TOTP_OK:1"
        assert totp_state(o)["entries"] == 1
    finally:
        for p in (ca, newcomer):
            if p:
                try:
                    p.disconnect()
                except Exception:
                    pass
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)
