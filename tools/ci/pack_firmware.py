#!/usr/bin/env python3
"""Pack a built ESP-IDF application image into a signed .osmfw update file."""
from __future__ import annotations

import argparse
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT / "tools" / "ci"))

from osm_dev import fw_pack  # noqa: E402
import gen_update_keys  # noqa: E402

DEV_MAX_IMAGE_SIZE = 0x200000   # ES3C35P 2 MB OTA slot (default dev target)
PROD_MAX_IMAGE_SIZE = 0x200000  # ES3C35P 2 MB production OTA slot (2 MB default layout)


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


def load_and_validate_image(path: Path, *, version: str, profile: str,
                            secure_version: int) -> bytes:
    data = path.read_bytes()
    if len(data) < 288 or data[0] != 0xE9:
        raise SystemExit(f"{path} is not an ESP32-S3 application image")
    limit = DEV_MAX_IMAGE_SIZE if profile == "dev" else PROD_MAX_IMAGE_SIZE
    if len(data) > limit:
        raise SystemExit(
            f"{path} is {len(data)} bytes, exceeding the "
            f"{limit}-byte OTA slot limit")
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
    return data


def expected_update_keys(profile: str, update_keys_file: Path | None) -> list[bytes]:
    if update_keys_file is not None:
        try:
            parsed = gen_update_keys.parse_update_keys(
                update_keys_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SystemExit(f"invalid --update-keys-file: {exc}") from exc
        return [key for _, key in parsed]
    header = (REPO_ROOT / "osm" / "src" / "fw_update_pubkey.h").read_text()
    label = "prod" if profile == "prod" else "dev"
    match = re.search(
        r'\{\s*"' + re.escape(label) + r'",\s*\{(.*?)\},\s*\}',
        header, re.S)
    if not match:
        raise SystemExit(f"could not read the built-in {label} update key")
    vals = re.findall(r"0x([0-9a-fA-F]{2})", match.group(1))
    if len(vals) != 32:
        raise SystemExit(f"built-in {label} update key is malformed")
    return [bytes(int(v, 16) for v in vals)]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--profile", choices=("dev", "prod"), required=True)
    ap.add_argument("--image", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--version", help="defaults to VERSION")
    ap.add_argument("--build-id", help="defaults to git short hash[-dirty]")
    ap.add_argument("--board", default="es3c35p")
    ap.add_argument("--secure-version", type=int)
    ap.add_argument("--key-file", type=Path,
                    help="Ed25519 signing seed file (overrides OSM_FW_SIGNING_KEY)")
    ap.add_argument("--update-keys-file", type=Path,
                    help="public update trust table to verify the signing seed "
                         "against (required for custom-key firmware)")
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
    image_data = load_and_validate_image(
        image, version=version, profile=args.profile,
        secure_version=secure_version)

    key_file = args.key_file.expanduser().resolve() if args.key_file else None
    keys_file = (args.update_keys_file.expanduser().resolve()
                 if args.update_keys_file else None)
    if keys_file is not None and not keys_file.is_file():
        ap.error(f"update keys file not found: {keys_file}")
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

    pubkey = fw_pack.public_key_bytes(seed)
    trusted = expected_update_keys(args.profile, keys_file)
    if pubkey not in trusted:
        source = keys_file if keys_file else f"built-in {args.profile} trust table"
        ap.error("signing key is not present in the firmware update trust table "
                 f"({source}); pass --update-keys-file for custom-key builds")

    blob = fw_pack.build_package(
        image_data, version=version, build=build_id,
        board=args.board, seed=seed, secure_version=secure_version)
    out = args.out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(blob)
    print(f"Packed {args.profile} package {out} ({len(blob)} bytes, "
          f"v{version}, build {build_id}, board {args.board}, key {key_label})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
