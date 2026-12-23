#!/usr/bin/env python3
"""Pack a built ESP-IDF application image into a signed .osmfw update file."""
from __future__ import annotations

import argparse
import os
import struct
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from osm_dev import fw_pack  # noqa: E402


def read_version() -> str:
    path = REPO_ROOT / "VERSION"
    if not path.is_file():
        raise SystemExit("VERSION file is missing")
    value = path.read_text(encoding="utf-8").strip()
    if not value:
        raise SystemExit("VERSION file is empty")
    return value


def read_security_version() -> int:
    path = REPO_ROOT / "SECURITY_VERSION"
    if not path.is_file():
        return 1
    text = path.read_text(encoding="utf-8").strip()
    try:
        value = int(text, 10)
    except ValueError as exc:
        raise SystemExit("SECURITY_VERSION must be an integer") from exc
    if value < 1:
        raise SystemExit("SECURITY_VERSION must be >= 1")
    return value


def git_build_id() -> str:
    try:
        rev = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
            text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        return "dev"
    try:
        dirty = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "status", "--porcelain",
             "--untracked-files=no"], text=True,
            stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        dirty = ""
    return f"{rev}-dirty" if dirty else rev


def validate_image(path: Path, *, version: str, profile: str,
                   secure_version: int) -> None:
    data = path.read_bytes()
    if len(data) < 288 or data[0] != 0xE9:
        raise SystemExit(f"{path} is not an ESP32-S3 application image")
    desc = data[32:32 + 256]
    magic = struct.unpack_from("<I", desc, 0)[0]
    if magic != 0xABCD5432:
        raise SystemExit(f"{path} has no esp_app_desc_t descriptor")
    img_secure = struct.unpack_from("<I", desc, 4)[0]
    img_version = desc[16:48].split(b"\x00", 1)[0].decode("ascii", "replace")
    img_project = desc[48:80].split(b"\x00", 1)[0].decode("ascii", "replace")
    if img_project != "osm_firmware":
        raise SystemExit(f"{path} project name is {img_project!r}, expected osm_firmware")
    if img_version != version:
        raise SystemExit(
            f"{path} version {img_version!r} does not match VERSION {version!r}")
    if profile == "prod" and img_secure != secure_version:
        raise SystemExit(
            f"production image secure_version {img_secure} does not match "
            f"SECURITY_VERSION {secure_version} (check CONFIG_BOOTLOADER_APP_SECURE_VERSION)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--profile", choices=("dev", "prod"), required=True)
    ap.add_argument("--image", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--version", help="defaults to VERSION")
    ap.add_argument("--build-id", help="defaults to git short hash[-dirty]")
    ap.add_argument("--board", default="es3c35p")
    ap.add_argument("--secure-version", type=int)
    ap.add_argument("--key-file", type=Path)
    args = ap.parse_args(argv)

    image = args.image.resolve()
    if not image.is_file():
        ap.error(f"image not found: {image}")
    version = args.version or read_version()
    build_id = args.build_id or git_build_id()
    secure_version = (args.secure_version if args.secure_version is not None
                      else read_security_version())
    if secure_version < 1:
        ap.error("secure version must be >= 1")
    validate_image(image, version=version, profile=args.profile,
                   secure_version=secure_version)

    key_file = args.key_file.expanduser().resolve() if args.key_file else None
    key_label = args.profile
    try:
        if key_file is not None:
            if not key_file.is_file():
                ap.error(f"key file not found: {key_file}")
            seed = fw_pack._read_key_text(key_file.read_text())
            key_label = "custom"
        elif args.profile == "dev":
            seed = fw_pack._read_key_text(fw_pack.DEV_KEY_FILE.read_text())
        else:
            env = os.environ.get("OSM_FW_SIGNING_KEY", "")
            if env.strip():
                seed = fw_pack._read_key_text(env)
            else:
                ap.error("production packages require OSM_FW_SIGNING_KEY or --key-file")
    except ValueError as exc:
        ap.error(str(exc))

    blob = fw_pack.build_package(
        image.read_bytes(), version=version, build=build_id,
        board=args.board, seed=seed, secure_version=secure_version)
    out = args.out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(blob)
    print(f"Packed {args.profile} package {out} ({len(blob)} bytes, "
          f"v{version}, build {build_id}, board {args.board}, key {key_label})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
