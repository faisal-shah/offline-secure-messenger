"""Protocol v2 test helpers: P-256 ECDH pairing, HMAC auth, TOTP v2."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

P256 = ec.SECP256R1()
TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")
TOTP_KEY_RE = re.compile(r"^[0-9a-f]{64}$")


def b64url_encode(data) -> str:
    if isinstance(data, str):
        data = data.encode()
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64url_decode_bytes(text: str) -> bytes:
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise ValueError("invalid base64url")
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def bytes_to_b64url(data: bytes) -> str:
    return b64url_encode(data)


class PairingKey:
    def __init__(self):
        self.private_key = ec.generate_private_key(P256)
        self.pub_bytes = self.private_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )

    def decrypt_pair_ok2(self, payload: str) -> dict:
        prefix = "OSM:PAIR_OK2:"
        if not payload.startswith(prefix):
            raise ValueError("not PAIR_OK2")
        parts = payload[len(prefix):].split(":")
        if len(parts) != 8:
            raise ValueError("malformed PAIR_OK2")
        device_id, name_b64, version, build_id, host_id, pub_b64, nonce_b64, cipher_b64 = parts
        dev_pub = b64url_decode_bytes(pub_b64)
        nonce = b64url_decode_bytes(nonce_b64)
        cipher = b64url_decode_bytes(cipher_b64)
        if len(dev_pub) != 65 or dev_pub[0] != 0x04 or len(nonce) != 12:
            raise ValueError("invalid PAIR_OK2 fields")
        peer = ec.EllipticCurvePublicKey.from_encoded_point(P256, dev_pub)
        shared = self.private_key.exchange(ec.ECDH(), peer)
        key = hashlib.sha256(
            b"OSM:PAIR-KEY-V2:" + shared + self.pub_bytes + dev_pub
        ).digest()
        aad = f"OSM:PAIR2:1:{host_id}:{device_id}".encode()
        pt = AESGCM(key).decrypt(nonce, cipher, aad)
        m = re.fullmatch(rb"([0-9a-f]{32}):([0-9a-f]{64})", pt)
        if not m:
            raise ValueError("malformed pairing secrets")
        return {
            "device_id": device_id,
            "device_name": b64url_decode_bytes(name_b64).decode(),
            "version": version,
            "build_id": build_id,
            "host_id": host_id,
            "token": m.group(1).decode(),
            "totp_key": m.group(2).decode(),
        }


def compute_auth_mac(token: str, host_id: str, device_id: str, nonce: str) -> str:
    if not TOKEN_RE.fullmatch(token or ""):
        raise ValueError("invalid host token")
    key = bytes.fromhex(token)
    msg = f"OSM:AUTH-V1:{host_id}:{device_id}:{nonce}".encode()
    return b64url_encode(hmac.new(key, msg, hashlib.sha256).digest())


def decrypt_totp_grant(token: str, host_id: str, device_id: str, grant_b64: str) -> str:
    blob = b64url_decode_bytes(grant_b64)
    if len(blob) != 92:
        raise ValueError("invalid TOTP grant")
    nonce, cipher = blob[:12], blob[12:]
    material = f"OSM:TOTP-GRANT-V1:{token}:{host_id}:{device_id}".encode()
    key = hashlib.sha256(material).digest()
    aad = f"OSM:TOTP-GRANT-V1:{host_id}:{device_id}".encode()
    pt = AESGCM(key).decrypt(nonce, cipher, aad)
    totp_key = pt.decode()
    if not TOTP_KEY_RE.fullmatch(totp_key):
        raise ValueError("invalid TOTP key")
    return totp_key


def parse_hello_ok2(payload: str) -> dict:
    prefix = "OSM:HELLO_OK2:"
    if not payload.startswith(prefix):
        raise ValueError("not HELLO_OK2")
    parts = payload[len(prefix):].split(":")
    if len(parts) != 6:
        raise ValueError("malformed HELLO_OK2")
    device_id, name_b64, version, build_id, host_id, grant_b64 = parts
    return {
        "device_id": device_id,
        "device_name": b64url_decode_bytes(name_b64).decode(),
        "version": version,
        "build_id": build_id,
        "host_id": host_id,
        "grant_b64": grant_b64,
    }


def parse_auth_challenge(payload: str) -> dict:
    prefix = "OSM:AUTH_CHALLENGE:"
    if not payload.startswith(prefix):
        raise ValueError("not AUTH_CHALLENGE")
    parts = payload[len(prefix):].split(":")
    if len(parts) != 3:
        raise ValueError("malformed AUTH_CHALLENGE")
    device_id, host_id, nonce = parts
    if len(b64url_decode_bytes(nonce)) != 16:
        raise ValueError("invalid nonce")
    return {"device_id": device_id, "host_id": host_id, "nonce": nonce}


def encrypt_totp_envelope_v2(totp_key: str, host_id: str, device_id: str,
                             plaintext: bytes | str, nonce: bytes | None = None,
                             aad_host: str | None = None,
                             aad_device: str | None = None,
                             key_totp: str | None = None,
                             version: int = 2) -> str:
    key_material = key_totp if key_totp is not None else totp_key
    if not TOTP_KEY_RE.fullmatch(key_material or ""):
        raise ValueError("invalid TOTP key")
    key = hashlib.sha256(
        f"OSM:TOTP-KEY-V2:{key_material}".encode()
    ).digest()
    pts = plaintext.encode() if isinstance(plaintext, str) else plaintext
    iv = nonce if nonce is not None else os.urandom(12)
    ah = aad_host if aad_host is not None else host_id
    ad = aad_device if aad_device is not None else device_id
    aad = f"OSM:TOTP:{version}:{ah}:{ad}".encode()
    ct = AESGCM(key).encrypt(iv, pts, aad)
    return (f"OSM:TOTP:{version}:{host_id}:"
            f"{b64url_encode(iv)}:{b64url_encode(ct)}")
