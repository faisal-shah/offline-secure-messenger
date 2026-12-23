#!/usr/bin/env python3
"""Build the same-origin firmware catalog (files + manifest.json) for Pages."""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MAGIC = b"OSMFW1\x00\x00"
HDR_FMT = "<8sIIII32s32s32s64s8s"
PREFIX_SIZE = 192
HEADER_SIZE = 256


def parse_header(blob: bytes) -> dict:
    if len(blob) < HEADER_SIZE:
        raise ValueError("truncated header")
    (magic, ver, image_size, secure_version, flags, board, version,
     build, image_sha512, reserved) = struct.unpack(HDR_FMT, blob[:PREFIX_SIZE])
    if magic != MAGIC or ver != 1 or flags != 0 or reserved != b"\x00" * 8:
        raise ValueError("invalid .osmfw header")
    if len(blob) != HEADER_SIZE + image_size:
        raise ValueError("file size does not match header")
    def field(raw: bytes, name: str) -> str:
        end = raw.find(b"\x00")
        if end <= 0:
            raise ValueError(f"invalid {name} field")
        text = raw[:end].decode("ascii")
        if not all(0x20 <= ord(ch) <= 0x7e for ch in text):
            raise ValueError(f"invalid {name} field")
        return text
    return {
        "board": field(board, "board"),
        "version": field(version, "version"),
        "build": field(build, "build"),
        "secure_version": secure_version,
        "image_size": image_size,
        "image_sha512": image_sha512.hex(),
    }


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument(
        "--entry", action="append", default=[],
        metavar="PROFILE=PATH",
        help="dev or prod package path (repeatable)")
    args = ap.parse_args(argv)

    out = args.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    packages = []
    for text in args.entry:
        if "=" not in text:
            ap.error(f"bad --entry (want PROFILE=PATH): {text}")
        profile, raw_path = text.split("=", 1)
        if profile not in ("dev", "prod"):
            ap.error(f"unknown profile in --entry: {profile}")
        src = Path(raw_path).resolve()
        if not src.is_file():
            continue
        blob = src.read_bytes()
        meta = parse_header(blob)
        dest_name = f"osm_firmware-{profile}.osmfw"
        shutil.copy2(src, out / dest_name)
        packages.append({
            "profile": profile,
            "key": profile,
            "board": meta["board"],
            "version": meta["version"],
            "build": meta["build"],
            "secure_version": meta["secure_version"],
            "image_size": meta["image_size"],
            "file": dest_name,
            "size": len(blob),
            "sha256": sha256_bytes(blob),
        })
    packages.sort(key=lambda p: (p["profile"], p["board"]))
    manifest = {"schema": 1, "packages": packages}
    (out / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Firmware catalog: {len(packages)} package(s) in {out}")
    for p in packages:
        print(f"  {p['file']} v{p['version']} build {p['build']} {p['board']} {p['size']} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
