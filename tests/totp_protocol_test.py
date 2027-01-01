# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "cryptography",
#     "pytest",
# ]
# ///
"""TOTP RFC vectors, URL parser and authenticated provisioning protocol tests
on the desktop simulator."""
import base64
import json
import os
import shutil
import sys
import tempfile
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from osm_touch_helpers import (  # noqa: E402
    TcpClient, b64url_decode, start_ready, unlock_via_ui,
)
from totp_test_helpers import (  # noqa: E402
    TOTP_OK_SECRET, TOTP_RFC_SHA1, TOTP_RFC_SHA256, TOTP_RFC_SHA512,
    encrypt_totp_envelope, expected_totp, provision_entry,
    send_totp_envelope, totp_calc, totp_entry, totp_plaintext, totp_state,
)

RFC_VECTORS = {
    "SHA1": (TOTP_RFC_SHA1, {
        59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
        1234567890: "89005924", 2000000000: "69279037",
        20000000000: "65353130",
    }),
    "SHA256": (TOTP_RFC_SHA256, {
        59: "46119246", 1111111109: "68084774", 1111111111: "67062674",
        1234567890: "91819424", 2000000000: "90698825",
        20000000000: "77737706",
    }),
    "SHA512": (TOTP_RFC_SHA512, {
        59: "90693936", 1111111109: "25091201", 1111111111: "99943326",
        1234567890: "93441116", 2000000000: "38618901",
        20000000000: "47863826",
    }),
}


def test_totp_rfc_vectors_and_uri_parser_on_device():
    work = tempfile.mkdtemp(prefix="osm_totp_vec_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        for alg, (secret, vectors) in RFC_VECTORS.items():
            for ts, code in vectors.items():
                assert totp_calc(o, alg, 8, 30, ts, secret) == code, (alg, ts)
            # 6-digit default and 7-digit truncation follow the same RFC core.
            assert totp_calc(o, alg, 6, 30, 59, secret) == \
                expected_totp(secret, 59, 6, 30, alg)
            assert totp_calc(o, alg, 7, 30, 59, secret) == \
                expected_totp(secret, 59, 7, 30, alg)
        # Base32 tolerance: lowercase, spaces/hyphens, padding, custom period.
        assert totp_calc(o, "SHA1", 6, 60, 59,
                         "jbsw-y3dp ehpk 3pxp") == \
            expected_totp("JBSWY3DPEHPK3PXP", 59, 6, 60, "SHA1")
        # Invalid debug inputs are rejected without crashing.
        assert o.cmd("CMD:TOTP_CALC:SHA1:5:30:59:JBSWY3DPEHPK3PXP")[0].startswith("CMD:ERR:")
        assert o.cmd("CMD:TOTP_CALC:MD5:6:30:59:JBSWY3DPEHPK3PXP")[0].startswith("CMD:ERR:")
        assert o.cmd("CMD:TOTP_CALC:SHA1:6:0:59:JBSWY3DPEHPK3PXP")[0].startswith("CMD:ERR:")
        assert o.cmd("CMD:TOTP_CALC:SHA1:6:30:59:notbase32!")[0].startswith("CMD:ERR:")

        # URI parser: percent decoding, escaping, defaults and query params.
        uri = ("otpauth://totp/ACME%20Co:alice%2Bops%40example.com"
               "?secret=jbsw%20y3dp%20ehpk%203pxp&issuer=ACME%20Co"
               "&algorithm=sha256&digits=8&period=60")
        line = o.cmd("CMD:TOTP_URI_PARSE:" + uri)[0]
        assert line.startswith("CMD:OK:totp_uri:"), line
        kv = dict(item.split("=", 1) for item in line.split("totp_uri:", 1)[1].split(","))
        assert kv["alg"] == "SHA256"
        assert kv["digits"] == "8" and kv["period"] == "60"
        assert b64url_decode(kv["issuer"]) == "ACME Co"
        assert b64url_decode(kv["account"]) == "alice+ops@example.com"
        assert kv["secret_len"] == "10"
        assert TOTP_OK_SECRET not in line  # never echoed

        line = o.cmd("CMD:TOTP_URI_PARSE:"
                     "otpauth://totp/Bank%3A%20Ops:bob?secret=JBSWY3DPEHPK3PXP")[0]
        assert line.startswith("CMD:OK:totp_uri:"), line
        kv = dict(item.split("=", 1) for item in line.split("totp_uri:", 1)[1].split(","))
        assert b64url_decode(kv["issuer"]) == "Bank: Ops"
        assert b64url_decode(kv["account"]) == "bob"
        assert kv["alg"] == "SHA1" and kv["digits"] == "6" and kv["period"] == "30"

        # Rejections are explicit and do not depend on prefix/type confusion.
        rejects = {
            "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1": "HOTP",
            "otpauth://steam/x?secret=JBSWY3DPEHPK3PXP": "Unsupported otpauth type",
            "https://totp/x?secret=JBSWY3DPEHPK3PXP": "Not an otpauth",
            "otpauth://totp/alice": "Missing secret",
            "otpauth://totp/alice?secret=bad!": "not valid Base32",
            "otpauth://totp/alice?secret=JBSWY3DP": "10-64 bytes",
            "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&algorithm=MD5":
                "Unsupported algorithm",
            "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&digits=5":
                "Digits must be",
            "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&period=0":
                "Period must be",
            "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Other":
                "does not match",
            "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP":
                "duplicate",
            "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&foo=bar":
                "Unsupported or duplicate",
            "otpauth://totp/alice?secret=%ZZ": "percent-encoding",
            "otpauth://totp/:alice?secret=JBSWY3DPEHPK3PXP": "Missing account",
            "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP#frag":
                "Unsupported or duplicate",
        }
        for bad, needle in rejects.items():
            out = o.cmd("CMD:TOTP_URI_PARSE:" + bad)[0]
            assert out.startswith("CMD:ERR:totp_uri:"), (bad, out)
            assert needle in out, (bad, out)
        # Oversized literal fields are rejected.
        out = o.cmd("CMD:TOTP_URI_PARSE:otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&issuer="
                    + "i" * 64)[0]
        assert out.startswith("CMD:ERR:totp_uri:"), out
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_totp_provisioning_auth_locked_errors_and_full():
    work = tempfile.mkdtemp(prefix="osm_totp_proto_")
    o = ca = rogue = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        assert totp_state(o) == {"entries": 0, "locked": False, "vault": True}

        # No paired/authenticated host: explicit denial, nothing stored.
        rogue = TcpClient(o.port, "Rogue")
        assert rogue.connect(pair=False)
        rogue_env = encrypt_totp_envelope(
            "0" * 64, "rogue-host-id", o.device_info()["id"], totp_entry())
        assert send_totp_envelope(rogue, rogue_env) == "OSM:TOTP_ERR:unauth"
        assert totp_state(o)["entries"] == 0
        rogue.disconnect()
        rogue = None

        ca = TcpClient(o.port, "CA")
        assert ca.connect(pair=True), ca.last_error
        assert len(ca.token) == 32
        ca_host_id, ca_token, ca_device_id = (
            ca.host_id, ca.token, ca.device_id)

        first = totp_entry()
        assert provision_entry(o, ca, first) == "OSM:TOTP_OK:1"
        assert totp_state(o)["entries"] == 1

        # Same entry replayed is idempotent (no duplicate, same entry ID).
        assert provision_entry(o, ca, first) == "OSM:TOTP_OK:1"
        assert totp_state(o)["entries"] == 1

        # Wrong key, tampered ciphertext/AAD, and unsupported version rejection.
        bad_key_env = encrypt_totp_envelope(
            "f" * 64, ca.host_id, ca.device_id, first)
        assert send_totp_envelope(ca, bad_key_env) == \
            "OSM:TOTP_ERR:bad_crypto"
        v1_env = (f"OSM:TOTP:1:{ca.host_id}:aaaaaaaaaaaaaa:"
                  + base64.urlsafe_b64encode(bytes(16)).decode().rstrip("="))
        assert send_totp_envelope(ca, v1_env) == "OSM:TOTP_ERR:invalid"
        env = encrypt_totp_envelope(ca.totp_key, ca.host_id, ca.device_id,
                                    totp_entry(title="Tamper"))
        parts = env.split(":")
        parts[4] = parts[4][:-1] + ("A" if parts[4][-1] != "A" else "B")
        assert send_totp_envelope(ca, ":".join(parts)) == \
            "OSM:TOTP_ERR:bad_crypto"
        env = encrypt_totp_envelope(ca.totp_key, ca.host_id, ca.device_id,
                                    totp_entry(title="WrongAAD"),
                                    aad_device="OSM-000000000000")
        assert send_totp_envelope(ca, env) == "OSM:TOTP_ERR:bad_crypto"
        env = encrypt_totp_envelope(ca.totp_key, ca.host_id, ca.device_id,
                                    totp_entry(title="OtherHost"))
        assert send_totp_envelope(
            ca, env.replace(f":{ca.host_id}:", ":another-host:", 1)
        ) == "OSM:TOTP_ERR:unauth"

        for bad in [
            "OSM:TOTP:2:%s:aaaaaaaaaaaaaa:AAAA" % ca.host_id,
            "OSM:TOTP:1:%s:notb64!:AAAA" % ca.host_id,
            "OSM:TOTP:1:%s:aaaa:AAAA:extra" % ca.host_id,
            f"OSM:TOTP:1:{ca.host_id}::AAAA",
        ]:
            assert send_totp_envelope(ca, bad) == "OSM:TOTP_ERR:invalid", bad

        # Malformed/unsupported decrypted payloads are rejected cleanly.
        invalid_payloads = [
            totp_entry(title=""),
            totp_entry(secret="not-base32!"),
            totp_entry(algorithm="MD5"),
            totp_entry(digits=9),
            totp_entry(period=0),
            "not json at all",
            '{"v":1,"title":"Missing"}',
        ]
        base_pt = totp_plaintext(first)
        invalid_payloads += [
            base_pt.replace('"title":"ACME"', r'"title":"Ok\u0000junk"'),
            base_pt.replace('"issuer":"ACME"', r'"issuer":"Bank\u0000junk"'),
            base_pt.replace('"account":"alice@example.com"',
                            r'"account":"alice\u0000junk"'),
            base_pt.replace('"algorithm":"SHA1"',
                            r'"algorithm":"SHA1\u0000junk"'),
            base_pt.encode().replace(b'"title":"ACME"', b'"title":"Ok\xff"'),
            base_pt.replace('"title":"ACME"', r'"title":"\ud800"'),
        ]
        for payload in invalid_payloads:
            if isinstance(payload, dict):
                pt = totp_plaintext(payload)
            else:
                pt = payload
            env = encrypt_totp_envelope(ca.totp_key, ca.host_id, ca.device_id,
                                        first, plaintext=pt)
            assert send_totp_envelope(ca, env) == "OSM:TOTP_ERR:invalid", pt
        assert totp_state(o)["entries"] == 1

        # Locked device: unreachable transport, RAM wiped; unlock remounts
        # and restarts transport so the host can reconnect and provision.
        assert o.cmd("CMD:LOCK") == ["CMD:OK:lock"]
        assert totp_state(o) == {"entries": 0, "locked": True, "vault": False}
        locked_probe = TcpClient(o.port, "LockedProbe")
        assert not locked_probe.connect(pair=False, timeout=0.4)
        ca.disconnect()
        ca = None
        second = totp_entry(title="Second", account="bob@example.com",
                            secret="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        unlock_via_ui(o)
        assert totp_state(o) == {"entries": 1, "locked": False, "vault": True}
        ca = TcpClient(o.port, "CA", host_id=ca_host_id)
        ca.token = ca_token
        ca.device_id = ca_device_id
        assert ca.connect(pair=True, timeout=5), ca.last_error
        assert provision_entry(o, ca, second) == "OSM:TOTP_OK:2"
        assert totp_state(o)["entries"] == 2

        # Fill to capacity; the 17th entry is refused.
        for i in range(14):
            e = totp_entry(
                title=f"Entry {i + 3}",
                issuer="Bulk",
                account=f"user{i + 3}@example.com",
                secret=TOTP_RFC_SHA1,
                digits=7 if i % 2 else 6,
                period=60 if i % 3 else 30,
                algorithm=["SHA1", "SHA256", "SHA512"][i % 3],
            )
            if i == 0:
                e["secret"] = TOTP_RFC_SHA256
            elif i == 1:
                e["secret"] = TOTP_RFC_SHA512
            out = provision_entry(o, ca, e)
            assert out == f"OSM:TOTP_OK:{i + 3}", out
        assert totp_state(o)["entries"] == 16
        overflow = totp_entry(title="Overflow", account="overflow@example.com",
                              secret=TOTP_RFC_SHA1)
        assert provision_entry(o, ca, overflow) == "OSM:TOTP_ERR:full"
        assert totp_state(o)["entries"] == 16

        err = o.stop()
        o = None
        # No plaintext TOTP secrets or entry metadata in logs.
        for needle in (TOTP_OK_SECRET, "ACME", "alice@example.com",
                       "Second", "bob@example.com", "Bulk",
                       "user3@example.com"):
            assert needle not in err, (needle, err)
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


def test_totp_provisioning_accepts_non_bmp_unicode_and_escapes():
    work = tempfile.mkdtemp(prefix="osm_totp_unicode_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        ca = TcpClient(o.port, "CA")
        assert ca.connect(pair=True), ca.last_error

        # Literal UTF-8 non-BMP text (browser JSON.stringify output).
        emoji = totp_entry(title="📱 Phone", issuer="ACME 📱",
                           account="📱@example.com")
        assert provision_entry(o, ca, emoji) == "OSM:TOTP_OK:1"
        assert provision_entry(o, ca, emoji) == "OSM:TOTP_OK:1"
        assert totp_state(o)["entries"] == 1

        # JSON surrogate-pair escapes (ensure_ascii=True encoders).
        escaped_entry = totp_entry(title="📞 Desk", issuer="ACME 📞",
                                   account="desk@example.com")
        obj = {k: escaped_entry[k] for k in (
            "v", "title", "issuer", "account", "secret", "algorithm",
            "digits", "period")}
        escaped = json.dumps(obj, separators=(",", ":"), ensure_ascii=True)
        assert "\\ud83d\\udcde" in escaped
        env = encrypt_totp_envelope(ca.totp_key, ca.host_id, ca.device_id,
                                    escaped_entry, plaintext=escaped)
        assert send_totp_envelope(ca, env) == "OSM:TOTP_OK:2"
        assert totp_state(o)["entries"] == 2

        # Lone/malformed surrogates remain rejected.
        for bad_title in (
            r'"title":"\ud83d"',
            r'"title":"\udcde"',
            r'"title":"\ud83dX"',
            r'"title":"\ud83d\u0041"',
        ):
            bad = totp_plaintext(totp_entry()).replace(
                '"title":"ACME"', bad_title)
            assert '"title":"ACME"' not in bad
            env = encrypt_totp_envelope(ca.totp_key, ca.host_id, ca.device_id,
                                        totp_entry(), plaintext=bad)
            assert send_totp_envelope(ca, env) == "OSM:TOTP_ERR:invalid", bad
        assert totp_state(o)["entries"] == 2
    finally:
        if ca:
            try:
                ca.disconnect()
            except Exception:
                pass
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)
