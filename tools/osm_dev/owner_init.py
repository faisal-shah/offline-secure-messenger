# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pynacl",
# ]
# ///
"""Generate an offline self-owned OSM key bundle (no hardware access).

Creates owner-only files for a blank, owner-provisioned device:

  update_signing_key.hex       Ed25519 seed used to sign .osmfw packages
  update_keys.conf             public trust table consumed by the firmware build
  secure_boot_signing_key.pem  RSA-3072 Secure Boot v2 key (when espsecure.py is
                               available and --no-secure-boot-key is not passed)
  hmac_up_key.bin              optional per-device 32-byte HMAC_UP root template
                               (--with-device-root-key; burn and delete it)
  README.txt                   owner provisioning checklist and warnings

This tool never touches a serial port or eFuse. Review docs/OWNERSHIP.md and
docs/PRODUCTION_PROVISIONING.md before burning anything.
"""
from __future__ import annotations

import argparse
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT / "tools" / "ci"))

import fw_pack  # noqa: E402
import gen_update_keys  # noqa: E402


def write_new_file(path: Path, data: bytes, mode: int = 0o600) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    except Exception:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.chmod(path, mode)


def build_readme(out_dir: Path, update_key_path: Path,
                 update_keys_path: Path, secure_boot_path: Path | None,
                 hmac_path: Path | None) -> str:
    lines = [
        "OSM self-owned device key bundle",
        "=================================",
        "",
        "Keep this directory offline (mode 700) and back up the private keys.",
        "Never commit private keys or burn them onto development boards.",
        "",
        "Files:",
        f"  update_signing_key.hex   Ed25519 update signing seed: {update_key_path}",
        f"  update_keys.conf         public update key table: {update_keys_path}",
    ]
    if secure_boot_path:
        lines.append(
            f"  secure_boot_signing_key.pem  Secure Boot v2 RSA-3072 key: {secure_boot_path}")
    else:
        lines.append(
            "  secure_boot_signing_key.pem  not generated; create it with:")
        lines.append(
            "    espsecure.py generate_signing_key --version 2 --scheme rsa3072 <path>")
    if hmac_path:
        lines.append(
            f"  hmac_up_key.bin          one-device eFuse HMAC_UP root template: {hmac_path}")
        lines.append(
            "    Burn this into a blank device's free key block, then delete the file.")
        lines.append(
            "    Generate a fresh random key for every device; never reuse across devices.")
    lines.extend([
        "",
        "Build owner firmware (from the repository root):",
        f"  ./dev firmware build --prod --signing-key {secure_boot_path or '<secure_boot_signing_key.pem>'} \\",
        f"      --update-keys-file {update_keys_path}",
        "",
        "Provision a BLANK board with your own Secure Boot, flash-encryption,",
        "HMAC_UP root and anti-rollback policy following docs/PRODUCTION_PROVISIONING.md.",
        "Do not run eFuse commands on an already-provisioned or data-bearing device.",
        "",
        "Sign .osmfw updates with your seed (packing checks that the seed",
        "matches update_keys.conf):",
        "  uv run --with pynacl --no-project python3 tools/ci/pack_firmware.py \\",
        "      --profile prod --image firmware/build-prod/osm_firmware.bin \\",
        f"      --key-file {update_key_path} \\",
        f"      --update-keys-file {update_keys_path} --out <package>.osmfw",
        "",
        "Update key rotation: build a bridge release with old+new public keys in",
        "update_keys.conf signed by the old seed, then switch signing to the new seed.",
    ])
    return "\n".join(lines) + "\n"


def generate_bundle(out_dir: Path, *, label: str, secure_boot_key: bool,
                    device_root_key: bool, espsecure: str | None) -> dict:
    if not gen_update_keys.LABEL_RE.fullmatch(label):
        raise ValueError("label must be 1-15 letters, digits, '_' or '-'")
    created_dir = not out_dir.exists()
    if not created_dir:
        if not out_dir.is_dir():
            raise ValueError(f"output path exists and is not a directory: {out_dir}")
        if any(out_dir.iterdir()):
            raise ValueError(f"output directory is not empty: {out_dir}")
    else:
        out_dir.mkdir(parents=True, mode=0o700)
    os.chmod(out_dir, 0o700)

    try:
        seed = secrets.token_bytes(32)
        pub_hex = fw_pack.public_key_bytes(seed).hex()
        update_seed_path = out_dir / "update_signing_key.hex"
        write_new_file(
            update_seed_path,
            ("# OSM firmware Ed25519 signing seed (keep secret)\n" + seed.hex() + "\n").encode(),
            0o600)
        update_keys_path = out_dir / "update_keys.conf"
        keys_text = f"{label}={pub_hex}\n"
        gen_update_keys.parse_update_keys(keys_text)
        write_new_file(update_keys_path, keys_text.encode(), 0o600)

        secure_boot_path: Path | None = None
        if secure_boot_key and espsecure:
            target = out_dir / "secure_boot_signing_key.pem"
            res = subprocess.run(
                [espsecure, "generate_signing_key", "--version", "2",
                 "--scheme", "rsa3072", str(target)],
                text=True, capture_output=True)
            if res.returncode != 0:
                raise RuntimeError(
                    f"espsecure.py failed to generate Secure Boot key: {res.stderr.strip()}")
            if not target.is_file():
                raise RuntimeError(
                    "espsecure.py reported success but did not create the Secure Boot key")
            os.chmod(target, 0o600)
            secure_boot_path = target

        hmac_path: Path | None = None
        if device_root_key:
            hmac_path = out_dir / "hmac_up_key.bin"
            write_new_file(hmac_path, secrets.token_bytes(32), 0o600)

        readme = build_readme(out_dir, update_seed_path, update_keys_path,
                              secure_boot_path, hmac_path)
        write_new_file(out_dir / "README.txt", readme.encode(), 0o600)

        return {
            "out": str(out_dir),
            "update_signing_key": str(update_seed_path),
            "update_keys_conf": str(update_keys_path),
            "update_public_key_hex": pub_hex,
            "secure_boot_signing_key": str(secure_boot_path) if secure_boot_path else None,
            "hmac_up_key": str(hmac_path) if hmac_path else None,
            "label": label,
        }
    except Exception:
        # Never leave a partial key bundle behind (and keep a pre-existing
        # empty directory empty). Cleanup failures are secondary to the
        # original error.
        try:
            for entry in out_dir.iterdir():
                if entry.is_file() or entry.is_symlink():
                    entry.unlink()
                elif entry.is_dir():
                    shutil.rmtree(entry)
            if created_dir:
                out_dir.rmdir()
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path,
                        help="new or empty directory for the owner key bundle (mode 700)")
    parser.add_argument("--label", default="owner",
                        help="update trust-table key label (default owner)")
    parser.add_argument("--no-secure-boot-key", action="store_true",
                        help="do not generate the RSA-3072 Secure Boot PEM")
    parser.add_argument("--with-device-root-key", action="store_true",
                        help="also generate one 32-byte HMAC_UP root template")
    parser.add_argument("--espsecure", default=None,
                        help="path to espsecure.py (defaults to PATH lookup)")
    args = parser.parse_args(argv)

    out_dir = args.out.expanduser().resolve()
    espsecure = args.espsecure or shutil.which("espsecure.py")
    if args.espsecure and not Path(args.espsecure).is_file():
        parser.error(f"espsecure.py not found: {args.espsecure}")
    try:
        result = generate_bundle(
            out_dir, label=args.label,
            secure_boot_key=not args.no_secure_boot_key,
            device_root_key=args.with_device_root_key,
            espsecure=espsecure)
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"Owner key bundle created at {result['out']}")
    print(f"  update seed: {result['update_signing_key']}")
    print(f"  update keys: {result['update_keys_conf']} (label {result['label']})")
    print(f"  public key : {result['update_public_key_hex']}")
    if result["secure_boot_signing_key"]:
        print(f"  Secure Boot key: {result['secure_boot_signing_key']}")
    else:
        print("  Secure Boot key: not generated (use espsecure.py or pass --espsecure)")
    if result["hmac_up_key"]:
        print(f"  HMAC_UP template: {result['hmac_up_key']} (one device only; burn then delete)")
    print(f"  checklist  : {Path(result['out']) / 'README.txt'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
