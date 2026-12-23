# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pynacl",
# ]
# ///
"""Sign and inspect OSM firmware update packages (.osmfw).

Container layout (all integers little-endian):
  0x00  8   magic "OSMFW1\\0\\0"
  0x08  u32 header version (1)
  0x0c  u32 image size (bytes, without header)
  0x10  u32 minimum security version
  0x14  u32 flags (must be 0)
  0x18  32  board id (ASCII, NUL padded)
  0x38  32  version string (ASCII, NUL padded)
  0x58  32  build id string (ASCII, NUL padded)
  0x78  64  SHA-512 of image bytes
  0xb8  8   reserved (must be 0)
  0xc0  64  Ed25519 signature over SHA-512(header[0:0xc0] || image)
  0x100 ... raw ESP32-S3 application image

The device verifies the SHA-512, Ed25519 signature with its embedded update
public key, the board/version metadata and ESP-IDF image integrity before it
switches OTA partitions.  Development builds use the checked-in development
key; production builds embed only the production public key and sign with
OSM_FW_SIGNING_KEY (GitHub Actions repository secret)."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

from nacl.signing import SigningKey, VerifyKey

MAGIC = b"OSMFW1\x00\x00"
HEADER_SIZE = 256
PREFIX_SIZE = 192
HDR_FMT = "<8sIIII32s32s32s64s8s"
assert struct.calcsize(HDR_FMT) == PREFIX_SIZE
DEV_KEY_FILE = Path(__file__).with_name("dev_fw_signing_key.hex")
SECURITY_VERSION_FILE = Path(__file__).resolve().parents[2] / "SECURITY_VERSION"


def _read_security_version() -> int:
    try:
        text = SECURITY_VERSION_FILE.read_text(encoding="utf-8").strip()
        value = int(text, 10)
    except (OSError, ValueError) as exc:
        raise ValueError("SECURITY_VERSION must contain a positive integer") from exc
    if value < 1:
        raise ValueError("SECURITY_VERSION must be >= 1")
    return value


def _decode_field(raw: bytes, name: str) -> str:
    nul = raw.find(b"\x00")
    if nul <= 0 or raw[nul:] != b"\x00" * (32 - nul):
        raise ValueError(f"invalid {name} field (must be 1-31 NUL-padded ASCII bytes)")
    text = raw[:nul]
    if any(b < 0x20 or b > 0x7e for b in text):
        raise ValueError(f"invalid {name} field (non-printable byte)")
    return text.decode("ascii")


def _ascii_field(value: str, field: str, max_len: int = 31) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be printable ASCII")
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"{field} must be 1-{max_len} printable ASCII characters") from exc
    if not raw or len(raw) > max_len or any(b < 0x20 or b > 0x7e for b in raw):
        raise ValueError(f"{field} must be 1-{max_len} printable ASCII characters")
    return raw.ljust(32, b"\x00")


def _read_key_text(text: str) -> bytes:
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            raw = bytes.fromhex(line)
        except ValueError as exc:
            raise ValueError("signing key must be a hex-encoded 32-byte seed") from exc
        if len(raw) != 32:
            raise ValueError("signing key must be 32 bytes")
        return raw
    raise ValueError("empty signing key")


def load_signing_key(key_file: str | None = None, env: str | None = None,
                     dev_key: bool = False) -> bytes:
    if dev_key:
        return _read_key_text(DEV_KEY_FILE.read_text())
    env = env or "OSM_FW_SIGNING_KEY"
    value = os.environ.get(env, "")
    if value.strip():
        return _read_key_text(value)
    if key_file:
        return _read_key_text(Path(key_file).read_text())
    raise SystemExit(
        "No signing key: pass --dev-key for a development package, "
        "--key-file PATH, or set OSM_FW_SIGNING_KEY")


def public_key_bytes(seed: bytes) -> bytes:
    return bytes(SigningKey(seed).verify_key)


def build_package(image: bytes, *, version: str, build: str, board: str,
                  seed: bytes, secure_version: int = 1,
                  flags: int = 0) -> bytes:
    if not image:
        raise ValueError("image is empty")
    if secure_version < 0 or secure_version > 0xffffffff:
        raise ValueError("secure_version out of range")
    image_hash = hashlib.sha512(image).digest()
    prefix = struct.pack(
        HDR_FMT, MAGIC, 1, len(image), secure_version, flags,
        _ascii_field(board, "board"), _ascii_field(version, "version"),
        _ascii_field(build, "build"), image_hash, b"\x00" * 8)
    digest = hashlib.sha512(prefix + image).digest()
    signature = SigningKey(seed).sign(digest).signature
    return prefix + signature + image


def parse_header(blob: bytes) -> dict:
    if len(blob) < HEADER_SIZE:
        raise ValueError("truncated header")
    (magic, ver, image_size, secure_version, flags, board, version,
     build, image_sha512, reserved) = struct.unpack(HDR_FMT, blob[:PREFIX_SIZE])
    sig = blob[PREFIX_SIZE:HEADER_SIZE]
    if magic != MAGIC:
        raise ValueError("bad magic (not an .osmfw package)")
    if ver != 1:
        raise ValueError(f"unsupported header version {ver}")
    if flags != 0:
        raise ValueError("unsupported header flags")
    if reserved != b"\x00" * 8:
        raise ValueError("nonzero reserved header bytes")
    if image_size == 0:
        raise ValueError("image size must be nonzero")
    if len(blob) != HEADER_SIZE + image_size:
        raise ValueError("file length does not match image size in header")
    return {
        "header_version": ver,
        "image_size": image_size,
        "secure_version": secure_version,
        "flags": flags,
        "board": _decode_field(board, "board"),
        "version": _decode_field(version, "version"),
        "build": _decode_field(build, "build"),
        "image_sha512": image_sha512,
        "signature": sig,
    }


def verify_package(blob: bytes, public_key: bytes) -> dict:
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
        raise ValueError("public key must be 32 bytes")
    hdr = parse_header(blob)
    image = blob[HEADER_SIZE:]
    if len(image) != hdr["image_size"]:
        raise ValueError("file length does not match image size in header")
    if hashlib.sha512(image).digest() != hdr["image_sha512"]:
        raise ValueError("image SHA-512 mismatch")
    digest = hashlib.sha512(blob[:PREFIX_SIZE] + image).digest()
    try:
        VerifyKey(public_key).verify(digest, hdr["signature"])
    except Exception as exc:
        raise ValueError("signature verification failed") from exc
    hdr["public_key"] = public_key.hex()
    return hdr


def header_b64url(blob: bytes) -> str:
    return base64.urlsafe_b64encode(blob[:HEADER_SIZE]).decode().rstrip("=")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("pack", help="build a signed .osmfw package")
    ps.add_argument("--image", required=True, type=Path)
    ps.add_argument("--output", required=True, type=Path)
    ps.add_argument("--version", required=True)
    ps.add_argument("--build", default="dev")
    ps.add_argument("--board", default="es3c35p")
    ps.add_argument("--secure-version", type=int, default=None)
    ps.add_argument("--dev-key", action="store_true",
                    help="use the checked-in development signing key")
    ps.add_argument("--key-file", type=Path)
    ps.add_argument("--key-env", default="OSM_FW_SIGNING_KEY")

    pk = sub.add_parser("keygen", help="generate a 32-byte Ed25519 seed")
    pk.add_argument("--output", required=True, type=Path)
    pk.add_argument("--public-hex", action="store_true")

    pi = sub.add_parser("inspect", help="verify and print package metadata")
    pi.add_argument("package", type=Path)
    pi.add_argument("--pubkey-hex")
    pi.add_argument("--dev-key", action="store_true")

    args = ap.parse_args()
    if args.cmd == "pack":
        seed = load_signing_key(args.key_file, args.key_env, args.dev_key)
        secure_version = (args.secure_version if args.secure_version is not None
                          else _read_security_version())
        blob = build_package(
            args.image.read_bytes(), version=args.version, build=args.build,
            board=args.board, seed=seed, secure_version=secure_version)
        args.output.write_bytes(blob)
        print(json.dumps({
            "output": str(args.output),
            "bytes": len(blob),
            "image_size": len(blob) - HEADER_SIZE,
            "version": args.version,
            "build": args.build,
            "board": args.board,
            "secure_version": secure_version,
            "public_key_hex": public_key_bytes(seed).hex(),
        }))
        return 0
    if args.cmd == "keygen":
        seed = os.urandom(32)
        args.output.write_text("# OSM firmware Ed25519 signing seed (keep secret)\n" +
                               seed.hex() + "\n")
        os.chmod(args.output, 0o600)
        if args.public_hex:
            print(public_key_bytes(seed).hex())
        else:
            print(f"wrote {args.output}")
        return 0
    if args.cmd == "inspect":
        blob = args.package.read_bytes()
        pub = None
        if args.pubkey_hex:
            pub = bytes.fromhex(args.pubkey_hex)
        elif args.dev_key:
            pub = public_key_bytes(_read_key_text(DEV_KEY_FILE.read_text()))
        hdr = verify_package(blob, pub) if pub else parse_header(blob)
        out = {k: v for k, v in hdr.items() if k not in ("image_sha512", "signature")}
        out["image_sha512"] = hdr["image_sha512"].hex()
        out["header_b64url"] = header_b64url(blob)
        out["file_bytes"] = len(blob)
        print(json.dumps(out))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
