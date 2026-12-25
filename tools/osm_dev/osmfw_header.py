"""Shared .osmfw container constants and header-prefix unpacking (stdlib only).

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
"""
from __future__ import annotations

import struct

MAGIC = b"OSMFW1\x00\x00"
HEADER_SIZE = 256
PREFIX_SIZE = 192
HDR_FMT = "<8sIIII32s32s32s64s8s"
assert struct.calcsize(HDR_FMT) == PREFIX_SIZE


def decode_field(raw: bytes, name: str) -> str:
    nul = raw.find(b"\x00")
    if nul <= 0 or raw[nul:] != b"\x00" * (32 - nul):
        raise ValueError(
            f"invalid {name} field (must be 1-31 NUL-padded ASCII bytes)")
    text = raw[:nul]
    if any(b < 0x20 or b > 0x7e for b in text):
        raise ValueError(f"invalid {name} field (non-printable byte)")
    return text.decode("ascii")


def unpack_prefix(blob: bytes):
    if len(blob) < PREFIX_SIZE:
        raise ValueError("truncated header")
    return struct.unpack(HDR_FMT, blob[:PREFIX_SIZE])
