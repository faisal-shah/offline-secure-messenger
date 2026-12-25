"""Helpers for TOTP authenticator device/protocol tests."""

import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from osm_touch_helpers import (  # noqa: E402,F401
    CHAR_UUID_RX, TcpClient, b64url_decode, b64url_encode, swipe_home,
)

TOTP_OK_SECRET = "JBSWY3DPEHPK3PXP"  # base32("1234567890")
TOTP_RFC_SHA1 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
TOTP_RFC_SHA256 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA"
TOTP_RFC_SHA512 = (
    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA"
)


def open_authenticator(o):
    """Return Home via the bottom-edge swipe and open the Authenticator tile."""
    swipe_home(o)
    o.tap_obj("home_app_auth")
    o.wait_for(lambda: o.ui_state()["screen"] == "TOTP",
               desc="TOTP screen from home tile")


def _parse_kv(lines, marker):
    for line in lines:
        if marker in line:
            body = line.split(marker, 1)[1]
            out = {}
            for item in body.split(","):
                if "=" in item:
                    k, v = item.split("=", 1)
                    out[k] = v
            return out
    raise AssertionError(f"missing {marker} in {lines!r}")


def totp_state(o):
    d = _parse_kv(o.cmd("CMD:TOTP_STATE"), "totp_state:")
    return {
        "entries": int(d["entries"]),
        "locked": d["locked"] == "1",
        "vault": d["vault"] == "1",
    }


def totp_add_raw(o, title, secret):
    """Tap + and add a raw Base32 entry through the touch keyboard."""
    assert o.ui_state()["screen"] == "TOTP", o.ui_state()
    o.tap_obj("totp_add_btn")
    assert o.ui_state()["modals"] == "1"
    o.open_textarea("totp_new_title_input")
    o.type_text(title)
    o.open_textarea("totp_new_uri_input")
    o.type_text(secret)
    o.tap_obj("totp_new_save_btn")
    assert o.ui_state()["modals"] == "0", (
        o.ui_state(), o.text("totp_new_error"))
    assert o.ui_state()["keyboard"] == "0"


def totp_add_uri(o, uri, title=""):
    assert o.ui_state()["screen"] == "TOTP", o.ui_state()
    o.tap_obj("totp_add_btn")
    if title:
        o.open_textarea("totp_new_title_input")
        o.type_text(title)
    o.open_textarea("totp_new_uri_input")
    o.type_text(uri)
    o.tap_obj("totp_new_save_btn")
    return o.ui_state()["modals"] == "0"


def totp_calc(o, algorithm, digits, period, epoch, secret):
    lines = o.cmd(f"CMD:TOTP_CALC:{algorithm}:{digits}:{period}:{epoch}:{secret}")
    assert lines, "no response to CMD:TOTP_CALC"
    line = lines[0]
    if line.startswith("CMD:OK:totp_calc:"):
        return line.split("CMD:OK:totp_calc:", 1)[1]
    raise AssertionError(line)


def base32_decode(secret):
    s = "".join(ch for ch in secret.upper() if ch not in " \t\r\n-")
    s = s.rstrip("=")
    pad = "=" * ((8 - len(s) % 8) % 8)
    return base64.b32decode(s + pad)


def expected_totp(secret_b32, timestamp, digits=6, period=30, algorithm="SHA1"):
    counter = int(timestamp) // int(period)
    digest = {
        "SHA1": hashlib.sha1,
        "SHA256": hashlib.sha256,
        "SHA512": hashlib.sha512,
    }[algorithm.upper()]
    mac = hmac.new(base32_decode(secret_b32),
                   struct.pack(">Q", counter), digest).digest()
    offset = mac[-1] & 0x0F
    binary = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    code = binary % (10 ** int(digits))
    return str(code).zfill(int(digits))


def assert_totp_text_matches(o, widget, secret_b32, digits=6, period=30,
                             algorithm="SHA1"):
    """Read the device clock + displayed code, allowing a second boundary."""
    clk = o.clock()
    code = o.text(widget)
    assert code and code.isdigit() and len(code) == int(digits), (widget, code)
    expected = {
        expected_totp(secret_b32, clk["epoch"] + delta, digits, period, algorithm)
        for delta in (-1, 0, 1, 2)
    }
    assert code in expected, (clk, code, expected)
    return code


def totp_entry(**overrides):
    entry = {
        "v": 1,
        "title": "ACME",
        "issuer": "ACME",
        "account": "alice@example.com",
        "secret": TOTP_OK_SECRET,
        "algorithm": "SHA1",
        "digits": 6,
        "period": 30,
    }
    entry.update(overrides)
    return entry


def totp_plaintext(entry):
    # Match companion-app/totp.js buildTotpProvisionPlaintext order/format.
    obj = {
        "v": 1,
        "title": entry.get("title", ""),
        "issuer": entry.get("issuer", ""),
        "account": entry.get("account", ""),
        "secret": entry.get("secret", ""),
        "algorithm": entry.get("algorithm", "SHA1"),
        "digits": entry.get("digits", 6),
        "period": entry.get("period", 30),
    }
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def encrypt_totp_envelope(token, host_id, device_id, entry, nonce=None,
                          key_token=None, aad_host=None, aad_device=None,
                          plaintext=None, totp_key=None, key_totp=None,
                          version=None):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if totp_key is not None or key_totp is not None or version == 2:
        ver = 2
        totp_for_key = key_totp if key_totp is not None else totp_key
        key = hashlib.sha256(
            b"OSM:TOTP-KEY-V2:" + totp_for_key.encode()).digest()
    else:
        ver = 1
        token_for_key = key_token if key_token is not None else token
        key = hashlib.sha256(
            b"OSM:TOTP-KEY-V1:" + token_for_key.encode()).digest()
    pts = plaintext if plaintext is not None else totp_plaintext(entry)
    if not isinstance(pts, bytes):
        pts = pts.encode()
    iv = nonce if nonce is not None else os.urandom(12)
    aad_host = aad_host if aad_host is not None else host_id
    aad_device = aad_device if aad_device is not None else device_id
    aad = f"OSM:TOTP:{ver}:{aad_host}:{aad_device}".encode()
    ct = AESGCM(key).encrypt(iv, pts, aad)
    return (f"OSM:TOTP:{ver}:{host_id}:"
            f"{base64.urlsafe_b64encode(iv).decode().rstrip('=')}:"
            f"{base64.urlsafe_b64encode(ct).decode().rstrip('=')}")


def send_totp_envelope(ca, envelope, timeout=3.0):
    ca.send_message(CHAR_UUID_RX, envelope.encode())
    msgs = ca.poll_until(
        lambda collected: any(
            d.startswith((b"OSM:TOTP_OK:", b"OSM:TOTP_ERR:"))
            for _, d in collected),
        timeout=timeout)
    for _, d in msgs:
        if d.startswith((b"OSM:TOTP_OK:", b"OSM:TOTP_ERR:")):
            return d.decode()
    raise AssertionError(f"no TOTP response in {msgs!r}")


def provision_entry(o, ca, entry, **kwargs):
    if kwargs.get("version") == 1 or not getattr(ca, "totp_key", None):
        envelope = encrypt_totp_envelope(
            ca.token, ca.host_id, ca.device_id, entry, **kwargs)
    else:
        envelope = encrypt_totp_envelope(
            ca.token, ca.host_id, ca.device_id, entry,
            totp_key=ca.totp_key, **kwargs)
    return send_totp_envelope(ca, envelope)


def wait_new_entry(o, expected_count, timeout=4.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if totp_state(o)["entries"] == expected_count:
            return
        time.sleep(0.05)
    raise AssertionError(
        f"timed out waiting for {expected_count} entries: {totp_state(o)}")
