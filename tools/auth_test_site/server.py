#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["cryptography"]
# ///
"""Local password + TOTP + WebAuthn test site for OSM device testing.

Run:
    uv run --with cryptography --no-project python3 tools/auth_test_site/server.py

Open http://localhost:8790/ (localhost is a WebAuthn secure context).
The server binds 127.0.0.1 only and stores accounts/credentials in memory; it
is a test harness, not a production identity provider.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import secrets
import struct
import threading
import time
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

STATIC_DIR = Path(__file__).resolve().parent / "static"
RP_NAME = "OSM Auth Test Site"
PBKDF2_ITERS = 120_000
SESSION_COOKIE = "osm_auth_site_sid"
FLOW_TTL_S = 120.0


class CborError(ValueError):
    pass


def _cbor_parse_at(data: bytes, pos: int, depth: int):
    if depth > 16:
        raise CborError("CBOR too deep")
    if pos >= len(data):
        raise CborError("CBOR truncated")
    ib = data[pos]
    pos += 1
    major, ai = ib >> 5, ib & 0x1F
    if ai < 24:
        n = ai
    elif ai == 24:
        if pos + 1 > len(data):
            raise CborError("CBOR short uint8")
        n = data[pos]
        pos += 1
    elif ai == 25:
        if pos + 2 > len(data):
            raise CborError("CBOR short uint16")
        n = int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
    elif ai == 26:
        if pos + 4 > len(data):
            raise CborError("CBOR short uint32")
        n = int.from_bytes(data[pos:pos + 4], "big")
        pos += 4
    elif ai == 27:
        if pos + 8 > len(data):
            raise CborError("CBOR short uint64")
        n = int.from_bytes(data[pos:pos + 8], "big")
        pos += 8
    else:
        raise CborError("CBOR indefinite/unsupported additional info")

    if major == 0:
        return n, pos
    if major == 1:
        return -1 - n, pos
    if major == 2:
        if pos + n > len(data):
            raise CborError("CBOR short byte string")
        return bytes(data[pos:pos + n]), pos + n
    if major == 3:
        if pos + n > len(data):
            raise CborError("CBOR short text string")
        try:
            return data[pos:pos + n].decode("utf-8"), pos + n
        except UnicodeDecodeError as exc:
            raise CborError("CBOR invalid UTF-8") from exc
    if major == 4:
        if n > 512:
            raise CborError("CBOR array too large")
        out = []
        for _ in range(n):
            item, pos = _cbor_parse_at(data, pos, depth + 1)
            out.append(item)
        return out, pos
    if major == 5:
        if n > 512:
            raise CborError("CBOR map too large")
        out = {}
        for _ in range(n):
            key, pos = _cbor_parse_at(data, pos, depth + 1)
            val, pos = _cbor_parse_at(data, pos, depth + 1)
            if not isinstance(key, (int, str, bytes)):
                raise CborError("CBOR invalid map key")
            if key in out:
                raise CborError("CBOR duplicate map key")
            out[key] = val
        return out, pos
    if major == 6:
        raise CborError("CBOR tags unsupported")
    if major == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai in (22, 23):
            return None, pos
        raise CborError("CBOR float/simple unsupported")
    raise CborError("CBOR unsupported major type")


def cbor_decode(data: bytes):
    """Decode one definite-length CBOR item and reject trailing bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise CborError("CBOR input must be bytes")
    value, end = _cbor_parse_at(bytes(data), 0, 0)
    if end != len(data):
        raise CborError("CBOR trailing bytes")
    return value


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(text: str) -> bytes:
    if not isinstance(text, str) or any(
            c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            for c in text):
        raise ValueError("invalid base64url")
    return base64.urlsafe_b64decode(text + "=" * ((4 - len(text) % 4) % 4))


def b32encode(data: bytes) -> str:
    return base64.b32encode(data).decode("ascii").rstrip("=")


def b32decode(text: str) -> bytes:
    clean = "".join(text.upper().split()).rstrip("=")
    clean += "=" * ((8 - len(clean) % 8) % 8)
    try:
        return base64.b32decode(clean, casefold=True)
    except Exception as exc:
        raise ValueError("invalid Base32") from exc


def totp_at(secret_b32: str, timestamp: float | None = None,
            period: int = 30, digits: int = 6) -> str:
    """RFC 6238 HMAC-SHA1 TOTP (compatible with the OSM Authenticator)."""
    if timestamp is None:
        timestamp = time.time()
    key = b32decode(secret_b32)
    counter = int(timestamp) // period
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def verify_totp(secret_b32: str, code: str) -> bool:
    code = (code or "").strip().replace(" ", "")
    if len(code) != 6 or not code.isdigit():
        return False
    now = time.time()
    for step in (-1, 0, 1):
        expected = totp_at(secret_b32, now + step * 30)
        if hmac.compare_digest(code, expected):
            return True
    return False


def es256_public_key(x: bytes, y: bytes):
    if len(x) != 32 or len(y) != 32:
        raise ValueError("invalid P-256 coordinates")
    return ec.EllipticCurvePublicNumbers(
        int.from_bytes(x, "big"), int.from_bytes(y, "big"),
        ec.SECP256R1()).public_key()


def verify_es256_signature(public_key, signature: bytes, data: bytes) -> bool:
    try:
        public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def password_hash(password: str, salt: bytes, iterations: int = PBKDF2_ITERS) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                               iterations, dklen=32)


@dataclass
class Credential:
    credential_id: bytes
    public_key: ec.EllipticCurvePublicKey
    sign_count: int = 0
    transports: list[str] = field(default_factory=list)
    resident: bool = True
    created_at: float = field(default_factory=time.time)


@dataclass
class User:
    username: str
    password_salt: bytes
    password_hash: bytes
    totp_secret: str
    totp_enabled: bool = False
    credentials: dict[bytes, Credential] = field(default_factory=dict)

    @property
    def user_handle(self) -> bytes:
        return hashlib.sha256(
            b"osm-auth-test-user:" + self.username.encode()).digest()[:16]

    def public_dict(self) -> dict:
        return {
            "username": self.username,
            "totp_enabled": self.totp_enabled,
            "credential_count": len(self.credentials),
            "credentials": [
                {"id": b64url_encode(cid), "created_at": c.created_at,
                 "sign_count": c.sign_count, "resident": c.resident}
                for cid, c in self.credentials.items()
            ],
        }


class AuthState:
    def __init__(self):
        self.lock = threading.RLock()
        self.users: dict[str, User] = {}
        self.sessions: dict[str, str] = {}
        self.flows: dict[str, dict] = {}

    def cleanup(self):
        now = time.time()
        for fid in [k for k, v in self.flows.items() if v["expires"] <= now]:
            self.flows.pop(fid, None)

    def user_for_session(self, sid: str | None) -> User | None:
        if not sid:
            return None
        with self.lock:
            username = self.sessions.get(sid)
            return self.users.get(username) if username else None

    def new_session(self, username: str) -> str:
        sid = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[sid] = username
        return sid

    def drop_session(self, sid: str | None):
        if sid:
            with self.lock:
                self.sessions.pop(sid, None)

    def new_flow(self, kind: str, rp_id: str, origin: str,
                 username: str | None = None,
                 resident: bool | None = None) -> tuple[str, bytes]:
        with self.lock:
            self.cleanup()
            flow_id = secrets.token_urlsafe(18)
            challenge = secrets.token_bytes(32)
            self.flows[flow_id] = {
                "kind": kind,
                "challenge": challenge,
                "rp_id": rp_id,
                "origin": origin,
                "username": username,
                "resident": resident,
                "expires": time.time() + FLOW_TTL_S,
            }
        return flow_id, challenge

    def take_flow(self, flow_id: str, kind: str) -> dict | None:
        with self.lock:
            self.cleanup()
            flow = self.flows.get(flow_id)
            if not flow or flow["kind"] != kind or flow["expires"] <= time.time():
                self.flows.pop(flow_id, None)
                return None
            self.flows.pop(flow_id, None)
            return flow


@dataclass
class RequestContext:
    rp_id: str
    origin: str


def parse_auth_data(auth_data: bytes, require_attested: bool):
    if len(auth_data) < 37:
        raise ValueError("authenticator data too short")
    rp_hash = auth_data[:32]
    flags = auth_data[32]
    sign_count = int.from_bytes(auth_data[33:37], "big")
    if not (flags & 0x01):
        raise ValueError("user presence flag not set")
    out = {
        "rp_id_hash": rp_hash,
        "flags": flags,
        "sign_count": sign_count,
        "credential_id": None,
        "public_key": None,
    }
    pos = 37
    if flags & 0x40:
        if not require_attested:
            # Assertions do not normally carry attested credential data.
            raise ValueError("unexpected attested credential data")
        if len(auth_data) < pos + 18:
            raise ValueError("attested credential data truncated")
        pos += 16  # AAGUID
        cid_len = int.from_bytes(auth_data[pos:pos + 2], "big")
        pos += 2
        if cid_len == 0 or cid_len > 1023 or pos + cid_len > len(auth_data):
            raise ValueError("invalid credential id length")
        out["credential_id"] = auth_data[pos:pos + cid_len]
        pos += cid_len
        cose, pos = _cbor_parse_at(auth_data, pos, 0)
        if not isinstance(cose, dict):
            raise ValueError("credential public key is not a COSE map")
        if cose.get(1) != 2 or cose.get(3) != -7 or cose.get(-1) != 1:
            raise ValueError("credential key must be ES256/P-256")
        x, y = cose.get(-2), cose.get(-3)
        if not isinstance(x, bytes) or not isinstance(y, bytes):
            raise ValueError("credential key coordinates missing")
        out["public_key"] = es256_public_key(x, y)
    elif require_attested:
        raise ValueError("attested credential data flag not set")
    if pos < len(auth_data):
        # Extensions are allowed; signature covers the full authData bytes.
        pass
    return out


def verify_registration(credential: dict, flow: dict) -> tuple[bytes, Credential]:
    if not isinstance(credential, dict) or credential.get("type") != "public-key":
        raise ValueError("malformed credential")
    raw_id = b64url_decode(credential.get("rawId", ""))
    cred_id = b64url_decode(credential.get("id", "")) if credential.get("id") else raw_id
    if raw_id != cred_id or not cred_id or len(cred_id) > 1023:
        raise ValueError("invalid credential id")
    response = credential.get("response")
    if not isinstance(response, dict):
        raise ValueError("missing response")
    client_data_raw = b64url_decode(response.get("clientDataJSON", ""))
    att_obj_raw = b64url_decode(response.get("attestationObject", ""))
    try:
        client_data = json.loads(client_data_raw.decode("utf-8"))
    except Exception as exc:
        raise ValueError("invalid clientDataJSON") from exc
    if not isinstance(client_data, dict):
        raise ValueError("invalid clientDataJSON")
    if client_data.get("type") != "webauthn.create":
        raise ValueError("unexpected clientData type")
    if client_data.get("challenge") != b64url_encode(flow["challenge"]):
        raise ValueError("challenge mismatch")
    if client_data.get("origin") != flow["origin"]:
        raise ValueError("origin mismatch")
    if client_data.get("crossOrigin") is True:
        raise ValueError("cross-origin client data rejected")
    try:
        att_obj = cbor_decode(att_obj_raw)
    except CborError as exc:
        raise ValueError(f"invalid attestationObject: {exc}") from exc
    if not isinstance(att_obj, dict):
        raise ValueError("invalid attestationObject")
    fmt = att_obj.get("fmt")
    att_stmt = att_obj.get("attStmt")
    auth_data = att_obj.get("authData")
    if not isinstance(fmt, str) or not isinstance(att_stmt, dict) or not isinstance(auth_data, bytes):
        raise ValueError("malformed attestationObject")
    parsed = parse_auth_data(auth_data, require_attested=True)
    if parsed["rp_id_hash"] != hashlib.sha256(flow["rp_id"].encode()).digest():
        raise ValueError("RP ID hash mismatch")
    if parsed["credential_id"] != cred_id:
        raise ValueError("credential ID mismatch")
    public_key = parsed["public_key"]
    if fmt == "none":
        if att_stmt:
            raise ValueError("non-empty attStmt for none attestation")
    elif fmt == "packed":
        alg = att_stmt.get("alg")
        sig = att_stmt.get("sig")
        if alg != -7 or not isinstance(sig, bytes):
            raise ValueError("unsupported packed attestation")
        if "x5c" in att_stmt:
            raise ValueError("x5c attestation not supported by this test site")
        client_hash = hashlib.sha256(client_data_raw).digest()
        if not verify_es256_signature(public_key, sig, auth_data + client_hash):
            raise ValueError("attestation self-signature invalid")
    else:
        raise ValueError(f"unsupported attestation format: {fmt}")
    transports = response.get("transports")
    if not isinstance(transports, list) or not all(isinstance(t, str) for t in transports):
        transports = []
    return cred_id, Credential(
        credential_id=cred_id, public_key=public_key,
        sign_count=parsed["sign_count"], transports=transports[:8],
        resident=flow.get("resident") is not False)


def verify_assertion(credential: dict, flow: dict, state: AuthState):
    if not isinstance(credential, dict) or credential.get("type") != "public-key":
        raise ValueError("malformed credential")
    cred_id = b64url_decode(credential.get("id", ""))
    raw_id = b64url_decode(credential.get("rawId", "")) if credential.get("rawId") else cred_id
    if raw_id != cred_id or not cred_id:
        raise ValueError("invalid credential id")
    response = credential.get("response")
    if not isinstance(response, dict):
        raise ValueError("missing response")
    client_data_raw = b64url_decode(response.get("clientDataJSON", ""))
    auth_data = b64url_decode(response.get("authenticatorData", ""))
    signature = b64url_decode(response.get("signature", ""))
    try:
        client_data = json.loads(client_data_raw.decode("utf-8"))
    except Exception as exc:
        raise ValueError("invalid clientDataJSON") from exc
    if not isinstance(client_data, dict):
        raise ValueError("invalid clientDataJSON")
    if client_data.get("type") != "webauthn.get":
        raise ValueError("unexpected clientData type")
    if client_data.get("challenge") != b64url_encode(flow["challenge"]):
        raise ValueError("challenge mismatch")
    if client_data.get("origin") != flow["origin"]:
        raise ValueError("origin mismatch")
    if client_data.get("crossOrigin") is True:
        raise ValueError("cross-origin client data rejected")
    parsed = parse_auth_data(auth_data, require_attested=False)
    if parsed["rp_id_hash"] != hashlib.sha256(flow["rp_id"].encode()).digest():
        raise ValueError("RP ID hash mismatch")

    with state.lock:
        owner = None
        cred = None
        for user in state.users.values():
            if cred_id in user.credentials:
                owner, cred = user, user.credentials[cred_id]
                break
        if owner is None:
            raise ValueError("unknown credential")
        if flow.get("username") and flow["username"] != owner.username:
            raise ValueError("credential does not belong to requested user")
        if cred.sign_count and parsed["sign_count"] and parsed["sign_count"] <= cred.sign_count:
            raise ValueError("signature counter did not increase")
        client_hash = hashlib.sha256(client_data_raw).digest()
        if not verify_es256_signature(cred.public_key, signature, auth_data + client_hash):
            raise ValueError("assertion signature invalid")
        user_handle = response.get("userHandle")
        if user_handle:
            uh = b64url_decode(user_handle)
            if uh != owner.user_handle:
                raise ValueError("user handle mismatch")
        cred.sign_count = max(cred.sign_count, parsed["sign_count"])
    return owner


class Handler(BaseHTTPRequestHandler):
    server_version = "OSMAuthTestSite/1.0"
    protocol_version = "HTTP/1.0"

    @property
    def state(self) -> AuthState:
        return self.server.state  # type: ignore[attr-defined]

    def log_message(self, fmt, *args):
        if getattr(self.server, "verbose", False):  # type: ignore[attr-defined]
            super().log_message(fmt, *args)

    def _origin_ctx(self) -> RequestContext:
        host = (self.headers.get("Host") or "").strip()
        if host.startswith("["):
            raise ValueError("IPv6 Host not supported; use localhost")
        hostname, _, port = host.partition(":")
        hostname = hostname.lower()
        if hostname not in ("localhost", "127.0.0.1"):
            raise ValueError("Host must be localhost or 127.0.0.1")
        if port and (not port.isdigit() or int(port) != self.server.server_port):  # type: ignore[attr-defined]
            raise ValueError("Host port mismatch")
        origin = f"http://{hostname}:{self.server.server_port}"  # type: ignore[attr-defined]
        rp_id = hostname
        return RequestContext(rp_id=rp_id, origin=origin)

    def _cookie_sid(self) -> str | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        c = SimpleCookie()
        try:
            c.load(raw)
        except Exception:
            return None
        m = c.get(SESSION_COOKIE)
        return m.value if m else None

    def _send(self, status: int, body: bytes, content_type: str,
              headers: dict[str, str] | None = None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _json(self, status: int, obj: dict, headers: dict[str, str] | None = None):
        self._send(status, json.dumps(obj).encode("utf-8"),
                   "application/json; charset=utf-8", headers)

    def _error(self, status: int, message: str):
        self._json(status, {"error": message})

    def _read_json(self) -> dict:
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise ValueError("Content-Type must be application/json")
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0 or length > 1_000_000:
            raise ValueError("invalid request body size")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ValueError("invalid JSON body") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON object required")
        return data

    def _check_post_origin(self, ctx: RequestContext):
        origin = self.headers.get("Origin")
        if origin is not None and origin != ctx.origin:
            raise ValueError("cross-origin request rejected")

    def _require_user(self) -> tuple[User | None, str | None]:
        sid = self._cookie_sid()
        user = self.state.user_for_session(sid)
        return user, sid

    def do_GET(self):
        path = urlparse(self.path).path
        try:
            if path == "/api/health":
                self._json(200, {"ok": True, "service": "osm-auth-test-site"})
                return
            if path == "/api/me":
                user, _ = self._require_user()
                if not user:
                    self._error(401, "not signed in")
                else:
                    self._json(200, {"user": user.public_dict()})
                return
            if path == "/api/totp/setup":
                user, _ = self._require_user()
                if not user:
                    self._error(401, "not signed in")
                    return
                self._json(200, {
                    "secret": user.totp_secret,
                    "otpauth_uri": (
                        f"otpauth://totp/{user.username}?secret={user.totp_secret}"
                        f"&issuer=OSM%20Auth%20Test%20Site&algorithm=SHA1&digits=6&period=30"
                    ),
                    "enabled": user.totp_enabled,
                })
                return
            if path == "/api/webauthn/credentials":
                user, _ = self._require_user()
                if not user:
                    self._error(401, "not signed in")
                else:
                    self._json(200, {"credentials": user.public_dict()["credentials"]})
                return
            static_map = {
                "/": ("index.html", "text/html; charset=utf-8"),
                "/index.html": ("index.html", "text/html; charset=utf-8"),
                "/app.js": ("app.js", "application/javascript; charset=utf-8"),
                "/styles.css": ("styles.css", "text/css; charset=utf-8"),
            }
            if path in static_map:
                name, ctype = static_map[path]
                file = STATIC_DIR / name
                self._send(200, file.read_bytes(), ctype)
                return
            self._error(404, "not found")
        except Exception as exc:  # noqa: BLE001
            self._error(400, str(exc))

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            ctx = self._origin_ctx()
            self._check_post_origin(ctx)
            data = self._read_json()
            if path == "/api/register":
                self._handle_register(data)
                return
            if path == "/api/login/password":
                self._handle_password_login(data)
                return
            if path == "/api/logout":
                sid = self._cookie_sid()
                self.state.drop_session(sid)
                self._json(200, {"ok": True}, {
                    "Set-Cookie": f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax",
                })
                return
            if path == "/api/totp/confirm":
                self._handle_totp_confirm(data)
                return
            if path == "/api/webauthn/register/options":
                self._handle_wa_register_options(ctx, data)
                return
            if path == "/api/webauthn/register/verify":
                self._handle_wa_register_verify(data)
                return
            if path == "/api/webauthn/login/options":
                self._handle_wa_login_options(ctx, data)
                return
            if path == "/api/webauthn/login/verify":
                self._handle_wa_login_verify(data)
                return
            self._error(404, "not found")
        except ValueError as exc:
            self._error(400, str(exc))
        except Exception as exc:  # noqa: BLE001
            self._error(500, f"server error: {exc}")

    def _validate_username(self, value) -> str:
        if not isinstance(value, str) or not (3 <= len(value) <= 32):
            raise ValueError("username must be 3-32 characters")
        if not all(c.isalnum() or c in "._-" for c in value):
            raise ValueError("username may contain letters, digits, ._-")
        return value

    def _set_session(self, username: str) -> str:
        sid = self.state.new_session(username)
        self._pending_cookie = f"{SESSION_COOKIE}={sid}; Path=/; HttpOnly; SameSite=Lax"
        return sid

    def _handle_register(self, data: dict):
        username = self._validate_username(data.get("username"))
        password = data.get("password")
        if not isinstance(password, str) or len(password) < 8 or len(password) > 128:
            raise ValueError("password must be 8-128 characters")
        with self.state.lock:
            if username in self.state.users:
                self._error(409, "username already exists")
                return
            salt = secrets.token_bytes(16)
            user = User(
                username=username,
                password_salt=salt,
                password_hash=password_hash(password, salt),
                totp_secret=b32encode(secrets.token_bytes(20)),
            )
            self.state.users[username] = user
        self._set_session(username)
        self._json(200, {
            "ok": True,
            "user": user.public_dict(),
            "totp": {
                "secret": user.totp_secret,
                "otpauth_uri": (
                    f"otpauth://totp/{username}?secret={user.totp_secret}"
                    f"&issuer=OSM%20Auth%20Test%20Site&algorithm=SHA1&digits=6&period=30"
                ),
                "enabled": False,
            },
        }, {"Set-Cookie": self._pending_cookie})

    def _handle_password_login(self, data: dict):
        username = data.get("username")
        password = data.get("password")
        code = data.get("code", "")
        if not isinstance(username, str) or not isinstance(password, str):
            raise ValueError("username and password required")
        with self.state.lock:
            user = self.state.users.get(username)
            if not user:
                self._error(401, "Invalid username or password")
                return
            expected = password_hash(password, user.password_salt)
            if not hmac.compare_digest(expected, user.password_hash):
                self._error(401, "Invalid username or password")
                return
            if user.totp_enabled:
                if not isinstance(code, str) or not code.strip():
                    self._error(401, "TOTP code required")
                    return
                if not verify_totp(user.totp_secret, code):
                    self._error(401, "Invalid TOTP code")
                    return
        self._set_session(username)
        self._json(200, {"ok": True, "user": user.public_dict()},
                   {"Set-Cookie": self._pending_cookie})

    def _handle_totp_confirm(self, data: dict):
        user, _ = self._require_user()
        if not user:
            self._error(401, "not signed in")
            return
        code = data.get("code")
        if not isinstance(code, str) or not verify_totp(user.totp_secret, code):
            self._error(400, "Invalid TOTP code")
            return
        user.totp_enabled = True
        self._json(200, {"ok": True, "user": user.public_dict()})

    def _handle_wa_register_options(self, ctx: RequestContext, data: dict):
        user, _ = self._require_user()
        if not user:
            self._error(401, "not signed in")
            return
        resident = data.get("resident_key", True)
        if not isinstance(resident, bool):
            raise ValueError("resident_key must be a boolean")
        flow_id, challenge = self.state.new_flow(
            "register", ctx.rp_id, ctx.origin, username=user.username,
            resident=resident)
        exclude = [{"type": "public-key", "id": b64url_encode(cid)}
                   for cid in user.credentials]
        self._json(200, {
            "flow_id": flow_id,
            "publicKey": {
                "rp": {"name": RP_NAME, "id": ctx.rp_id},
                "user": {
                    "id": b64url_encode(user.user_handle),
                    "name": user.username,
                    "displayName": user.username,
                },
                "challenge": b64url_encode(challenge),
                "pubKeyCredParams": [
                    {"type": "public-key", "alg": -7},
                ],
                "timeout": 60000,
                "attestation": "none",
                "authenticatorSelection": {
                    "residentKey": "required" if resident else "discouraged",
                    "requireResidentKey": resident,
                    "userVerification": "discouraged",
                },
                "excludeCredentials": exclude,
            },
        })

    def _handle_wa_register_verify(self, data: dict):
        user, _ = self._require_user()
        if not user:
            self._error(401, "not signed in")
            return
        flow = self.state.take_flow(str(data.get("flow_id", "")), "register")
        if not flow or flow.get("username") != user.username:
            self._error(400, "registration challenge expired or invalid")
            return
        try:
            cid, cred = verify_registration(data.get("credential"), flow)
        except ValueError as exc:
            self._error(400, f"registration verification failed: {exc}")
            return
        with self.state.lock:
            if cid in user.credentials:
                self._error(409, "credential already registered")
                return
            user.credentials[cid] = cred
        self._json(200, {"ok": True, "user": user.public_dict()})

    def _handle_wa_login_options(self, ctx: RequestContext, data: dict):
        username = data.get("username") or None
        if username is not None and not isinstance(username, str):
            raise ValueError("invalid username")
        allow = []
        with self.state.lock:
            user = self.state.users.get(username) if username else None
            if user:
                allow = [{"type": "public-key", "id": b64url_encode(cid)}
                         for cid in user.credentials]
        flow_id, challenge = self.state.new_flow(
            "login", ctx.rp_id, ctx.origin, username=username)
        self._json(200, {
            "flow_id": flow_id,
            "publicKey": {
                "challenge": b64url_encode(challenge),
                "rpId": ctx.rp_id,
                "timeout": 60000,
                "userVerification": "discouraged",
                "allowCredentials": allow,
            },
        })

    def _handle_wa_login_verify(self, data: dict):
        flow = self.state.take_flow(str(data.get("flow_id", "")), "login")
        if not flow:
            self._error(400, "login challenge expired or invalid")
            return
        try:
            user = verify_assertion(data.get("credential"), flow, self.state)
        except ValueError as exc:
            self._error(401, f"assertion verification failed: {exc}")
            return
        self._set_session(user.username)
        self._json(200, {"ok": True, "user": user.public_dict()},
                   {"Set-Cookie": self._pending_cookie})

    def do_HEAD(self):
        self.do_GET()


def make_server(host="127.0.0.1", port=8790, verbose=False) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.state = AuthState()  # type: ignore[attr-defined]
    httpd.verbose = verbose  # type: ignore[attr-defined]
    return httpd


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8790)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    if args.host not in ("127.0.0.1", "localhost"):
        parser.error("refusing to bind non-loopback host")
    httpd = make_server(args.host, args.port, verbose=args.verbose)
    print(f"OSM Auth Test Site: http://localhost:{args.port}/", flush=True)
    print("Test-only in-memory server; Ctrl+C stops it.", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
