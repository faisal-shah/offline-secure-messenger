# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "cryptography",
#     "pynacl",
#     "pytest",
# ]
# ///
"""Protocol v2 security, migration and legacy compatibility tests on the
desktop simulator."""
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
    PairingKey, b64url_decode_bytes, parse_auth_challenge,
)
from totp_test_helpers import (  # noqa: E402
    TOTP_OK_SECRET, encrypt_totp_envelope, provision_entry,
    send_totp_envelope, totp_entry, totp_state,
)


def _host_entry(o, host_id):
    lines = o.cmd("CMD:HOST_STATE")
    for l in lines:
        if l.startswith("CMD:HOST_ENTRY:") and f":{host_id}:" in l:
            m = re.search(r":proto=(\d):totp=(\d+)$", l)
            if m:
                return int(m.group(1)), int(m.group(2))
    raise AssertionError(f"host entry not found: {host_id}: {lines!r}")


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


def test_pairing_v2_encrypts_secrets_and_rejects_legacy_pair():
    work = tempfile.mkdtemp(prefix="osm_v2_pair_")
    o = ca = legacy = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5), ca.last_error
        assert ca.protocol == 2
        assert re.fullmatch(r"[0-9a-f]{32}", ca.token)
        assert re.fullmatch(r"[0-9a-f]{64}", ca.totp_key)
        assert ca.token not in ca.totp_key
        assert _host_entry(o, ca.host_id) == (2, 1)

        # The pairing response carries the secrets only inside AES-GCM.
        pair_msgs = [d for _, d in ca.received if d.startswith(b"OSM:PAIR_OK2:")]
        assert pair_msgs, ca.received
        env = pair_msgs[-1].decode()
        assert ca.token not in env and ca.totp_key not in env
        assert len(b64url_decode_bytes(env.split(":")[9])) >= 16

        # Legacy clear-token PAIR must be denied without emitting PAIR_OK.
        legacy = TcpClient(o.port, "OldApp")
        assert legacy.connect(pair=False)
        # Old apps send a clear-token PAIR message; new firmware denies it.
        legacy.send_message(
            CHAR_UUID_RX,
            f"OSM:PAIR:{legacy.host_id}:{b64url_encode('OldApp')}".encode())
        deadline = time.time() + 3.0
        got = []
        while time.time() < deadline:
            got += legacy._poll_new(0.1)
            if any(d.startswith(b"OSM:PAIR_DENIED:") for _, d in got):
                break
        assert any(d.startswith(b"OSM:PAIR_DENIED:legacy") for _, d in got), got
        assert not any(d.startswith(b"OSM:PAIR_OK") for _, d in got)
        assert len(o.state()["hosts"]) == 1

        # Invalid P-256 host public key is rejected without a prompt.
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
        for p in (ca, legacy):
            if p:
                try:
                    p.disconnect()
                except Exception:
                    pass
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_legacy_host_migration_auth_and_totp_upgrade():
    work = tempfile.mkdtemp(prefix="osm_v2_migrate_")
    o = ca = ca2 = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        host_id = "legacy-host-1234"
        token = "0123456789abcdef0123456789abcdef"
        assert "CMD:OK:legacy_host" in o.cmd(
            f"CMD:TEST_LEGACY_HOST:{host_id}:"
            f"{b64url_encode('Old Laptop')}:{token}")
        assert _host_entry(o, host_id) == (1, 0)

        # Old app path: legacy token HELLO still works for pre-upgrade records.
        ca = TcpClient(o.port, "Old Laptop", host_id=host_id)
        ca.token = token
        assert ca.connect(pair=False), ca.last_error
        assert ca.hello_legacy(timeout=3), ca.last_error
        assert ca.protocol == 1
        ca.disconnect()

        # New app with the same stored token upgrades via challenge-HMAC.
        ca2 = TcpClient(o.port, "Old Laptop", host_id=host_id)
        ca2.token = token
        assert ca2.connect(pair=True, timeout=5), ca2.last_error
        assert ca2.protocol == 2
        assert re.fullmatch(r"[0-9a-f]{64}", ca2.totp_key)
        assert ca2.totp_key != token
        assert _host_entry(o, host_id) == (2, 1)
        upgraded_totp = ca2.totp_key
        ca2.disconnect()

        # Once upgraded, the legacy clear-token HELLO is rejected.
        ca2 = TcpClient(o.port, "Old Laptop", host_id=host_id)
        ca2.token = token
        ca2.device_id = o.device_info()["id"]
        assert ca2.connect(pair=False)
        ca2.send_message(
            CHAR_UUID_RX,
            f"OSM:HELLO:{host_id}:{token}:{b64url_encode('Old Laptop')}".encode())
        deadline = time.time() + 3.0
        got = []
        while time.time() < deadline:
            got += ca2._poll_new(0.1)
            if any(d.startswith(b"OSM:UNPAIRED:") for _, d in got):
                break
        assert any(d.startswith(b"OSM:UNPAIRED:") for _, d in got), got
        assert not any(d.startswith(b"OSM:HELLO_OK") for _, d in got)
        ca2.disconnect()

        # v2 reconnect still works and re-issues the same TOTP key grant.
        ca2 = TcpClient(o.port, "Old Laptop", host_id=host_id)
        ca2.token = token
        ca2.device_id = o.device_info()["id"]
        assert ca2.connect(pair=True, timeout=5), ca2.last_error
        assert ca2.totp_key == upgraded_totp

        # Legacy TOTP v1 provisioning is rejected for upgraded hosts; v2 works.
        entry = totp_entry()
        legacy_env = encrypt_totp_envelope(token, host_id, ca2.device_id, entry)
        assert send_totp_envelope(ca2, legacy_env) == "OSM:TOTP_ERR:bad_crypto"
        assert provision_entry(o, ca2, entry) == "OSM:TOTP_OK:1"
        assert totp_state(o)["entries"] == 1

        # Tokenless unpair is accepted on the authenticated v2 session.
        ca2.send_message(CHAR_UUID_RX, f"OSM:UNPAIR:{host_id}".encode())
        r = ca2.poll_until(
            lambda ms: any(d.startswith(b"OSM:UNPAIRED:") for _, d in ms),
            timeout=3)
        assert any(d == f"OSM:UNPAIRED:{host_id}:ok".encode() for _, d in r)
        assert _host_entry_fails(o, host_id)
    finally:
        for p in (ca, ca2):
            if p:
                try:
                    p.disconnect()
                except Exception:
                    pass
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def _host_entry_fails(o, host_id):
    lines = o.cmd("CMD:HOST_STATE")
    return not any(f":{host_id}:" in l for l in lines)


def test_legacy_token_unpair_and_replay_challenge_rejection():
    work = tempfile.mkdtemp(prefix="osm_v2_auth_")
    o = ca = rogue = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        host_id = "legacy-unpair-99"
        token = "fedcba9876543210fedcba9876543210"
        assert "CMD:OK:legacy_host" in o.cmd(
            f"CMD:TEST_LEGACY_HOST:{host_id}:"
            f"{b64url_encode('Old Phone')}:{token}")
        ca = TcpClient(o.port, "Old Phone", host_id=host_id)
        ca.token = token
        assert ca.connect(pair=False), ca.last_error
        assert ca.hello_legacy(timeout=3), ca.last_error
        # Pre-upgrade legacy UNPAIR with token remains accepted once.
        ca.send_message(CHAR_UUID_RX, f"OSM:UNPAIR:{host_id}:{token}".encode())
        r = ca.poll_until(
            lambda ms: any(d.startswith(b"OSM:UNPAIRED:") for _, d in ms),
            timeout=3)
        assert any(d == f"OSM:UNPAIRED:{host_id}:ok".encode() for _, d in r)
        ca.disconnect()

        # New pairing for auth challenge security checks.
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5), ca.last_error
        hid, did, tok = ca.host_id, ca.device_id, ca.token
        ca.disconnect()

        rogue = TcpClient(o.port, "Rogue")
        assert rogue.connect(pair=False)
        # Unknown host does not receive a challenge.
        d = _send_and_wait(rogue, f"OSM:AUTH_REQ:nope-host-12:{b64url_encode('R')}".encode(),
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
        from proto_v2_helpers import compute_auth_mac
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
        replay = F"OSM:AUTH_RESPONSE:{hid}:{chal2['nonce']}:{good_mac}".encode()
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


def test_locked_device_allows_challenge_auth_but_denies_pair2():
    work = tempfile.mkdtemp(prefix="osm_v2_locked_")
    o = ca = newcomer = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True, timeout=5), ca.last_error
        token, hid, did = ca.token, ca.host_id, ca.device_id
        ca.disconnect()
        assert o.cmd("CMD:LOCK") == ["CMD:OK:lock"]

        # Reconnect auth works while locked (needed for locked inbox/clock).
        ca = TcpClient(o.port, "Laptop", host_id=hid)
        ca.token = token
        ca.device_id = did
        assert ca.connect(pair=True, timeout=5), ca.last_error

        # New PAIR2 is denied while locked and emits no secrets.
        newcomer = TcpClient(o.port, "Newcomer")
        assert newcomer.connect(pair=False)
        key = PairingKey()
        newcomer.send_message(
            CHAR_UUID_RX,
            f"OSM:PAIR2:{newcomer.host_id}:{b64url_encode('Newcomer')}:"
            f"{b64url_encode(key.pub_bytes)}".encode())
        deadline = time.time() + 3
        got = []
        while time.time() < deadline:
            got += newcomer._poll_new(0.1)
            if any(x.startswith(b"OSM:PAIR_DENIED:") for _, x in got):
                break
        assert any(x == b"OSM:PAIR_DENIED:locked" for _, x in got), got

        # Unlock restores provisioning functionality for the existing host.
        unlock_via_ui(o, open_contacts=False)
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
