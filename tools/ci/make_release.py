#!/usr/bin/env python3
"""Assemble GitHub Release assets, SHA256SUMS and release notes from staged firmware."""
from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from firmware_assets import (  # noqa: E402
    PROFILES,
    staged_elf_file,
    staged_package_file,
    staged_release_files,
)
from output_guard import validate_output_path  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")


def reset_dir(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git(*args: str) -> str | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(REPO_ROOT), *args],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return result.stdout.strip()


def read_version() -> str:
    path = REPO_ROOT / "VERSION"
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ValueError("VERSION file is missing or unreadable") from exc
    if not value:
        raise ValueError("VERSION file is empty")
    return value


def validate_release_tag(tag: str, version: str) -> None:
    if not RELEASE_TAG_RE.fullmatch(tag):
        raise ValueError(
            f"release tag {tag!r} must match vMAJOR.MINOR.PATCH")
    if tag[1:] != version:
        raise ValueError(
            f"release tag {tag!r} does not match VERSION {version!r}")


def collect_staged(staged: Path) -> dict[str, Path]:
    files: dict[str, Path] = {}
    for path in sorted(staged.rglob("*")):
        if not path.is_file():
            continue
        if path.name in files:
            raise ValueError(f"duplicate staged file: {path.name}")
        files[path.name] = path
    return files


def release_profiles(files: dict[str, Path]) -> list[str]:
    known = {
        name
        for profile in PROFILES
        for name in (*staged_release_files(profile), staged_elf_file(profile),
                     staged_package_file(profile))
    }
    unexpected = sorted(set(files) - known)
    if unexpected:
        raise ValueError(f"unexpected staged files: {', '.join(unexpected)}")

    for profile in PROFILES:
        present = [
            name
            for name in (*staged_release_files(profile), staged_elf_file(profile),
                         staged_package_file(profile))
            if name in files
        ]
        required = staged_release_files(profile)
        if profile == "dev":
            missing = [name for name in required if name not in files]
            if missing:
                raise ValueError(
                    f"missing dev firmware assets: {', '.join(missing)}"
                )
        elif present:
            missing = [name for name in required if name not in files]
            if missing:
                raise ValueError(
                    f"incomplete production firmware assets: {', '.join(missing)}"
                )
            # A complete production build is all-or-nothing.
        # If no production files are present, the production profile was skipped.
    return [
        profile
        for profile in PROFILES
        if all(name in files for name in staged_release_files(profile))
    ]


def build_notes(
    *,
    tag: str,
    commit: str,
    commit_date: str | None,
    changelog: str,
    profiles: list[str],
    packages: dict[str, str | None] | None = None,
) -> str:
    packages = packages or {}
    lines = [
        f"# Offline Secure Messenger {tag}",
        "",
        f"Firmware release built from commit `{commit}`"
        + (f" ({commit_date})" if commit_date else "")
        + ".",
        "",
        "## Firmware images",
        "",
        "### Development (`-dev`, ES3C35P development boards)",
        "",
        "Development images burn no eFuses and keep USB-Serial/JTAG and JTAG "
        "enabled. They use the NVS device root and must not be shipped on "
        "customer devices.",
        "",
        "- `osm_firmware-dev.bin` — application image",
        "- `bootloader-dev.bin` — bootloader",
        "- `partition-table-dev.bin` — partition table",
        "- `ota_data_initial-dev.bin` — initial OTA data",
        "- `flash_args-dev.txt` / `flasher_args-dev.json` — flash offsets and settings",
        *(["- `osm_firmware-dev.osmfw` — signed Bluetooth update package (development key)"] if packages.get("dev") else []),
        "",
        "Flash from the directory containing the downloaded assets:",
        "",
        "```bash",
        "esptool.py --chip esp32s3 -p /dev/ttyACM0 write_flash @flash_args-dev.txt",
        "```",
        "",
    ]
    if "prod" in profiles:
        lines.extend([
            "### Production (`-prod`, provisioned ES3C35P devices only)",
            "",
            "Production images enable Secure Boot v2, flash encryption in release "
            "mode, the eFuse HMAC_UP device root, and debug/download lockdown. "
            "Flash only on provisioned production hardware; never flash a "
            "production image on a development board. See "
            "`docs/PRODUCTION_PROVISIONING.md`.",
            "",
            "- `osm_firmware-prod.bin` — signed production application image",
            "- `bootloader-prod.bin` — signed production bootloader",
            "- `partition-table-prod.bin` — production partition table",
            "- `ota_data_initial-prod.bin` — initial OTA data",
            "- `flash_args-prod.txt` / `flasher_args-prod.json` — flash offsets and settings",
            *(["- `osm_firmware-prod.osmfw` — signed Bluetooth update package (production key)"] if packages.get("prod") else []),
            "",
            "Flash from the directory containing the downloaded assets:",
            "",
            "```bash",
            "esptool.py --chip esp32s3 -p /dev/ttyACM0 write_flash @flash_args-prod.txt",
            "```",
            "",
        ])
    else:
        lines.extend([
            "### Production (`-prod`)",
            "",
            "Production firmware was not built for this release because the "
            "production signing key secret is not configured.",
            "",
        ])
    lines.extend([
        "## Upgrade notes",
        "",
        "- **FIDO2/U2F prototype store format:** current firmware accepts only\n"
        "  the `OSMFIDO 2` credential store and its mandatory counter file;\n"
        "  `OSMFIDO 1` prototype stores are rejected without migration. A device\n"
        "  that stored FIDO2/U2F credentials in the old format must erase its\n"
        "  internal data and be re-provisioned after updating (or be re-provisioned\n"
        "  from scratch). Recovery erases internal OSM pairing, identity, messages,\n"
        "  Password Manager and Authenticator data as well; those data formats\n"
        "  otherwise remain unchanged.",
        "",
        "## Verification",
        "",
        "All attached firmware assets are listed in `SHA256SUMS`:",
        "",
        "```bash",
        "sha256sum -c SHA256SUMS",
        "```",
        "",
        "## Changes",
        "",
        changelog or "No commit summary available.",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True, help="release tag (for example v0.2.0)")
    parser.add_argument("--staged", required=True, help="directory with downloaded firmware artifacts")
    parser.add_argument("--out", required=True, help="release output directory")
    args = parser.parse_args(argv)

    if not args.tag.strip():
        parser.error("tag must not be empty")
    try:
        validate_release_tag(args.tag, read_version())
    except ValueError as exc:
        parser.error(str(exc))
    staged = Path(args.staged).resolve()
    if not staged.is_dir():
        parser.error(f"staged directory not found: {staged}")
    try:
        out = validate_output_path(
            args.out, repo_root=REPO_ROOT, action="write into",
            extra_protected=(staged,),
        )
    except ValueError as exc:
        parser.error(str(exc))

    try:
        files = collect_staged(staged)
        profiles = release_profiles(files)
    except ValueError as exc:
        parser.error(str(exc))

    reset_dir(out / "assets")

    release_names: list[str] = []
    for profile in profiles:
        release_names.extend(staged_release_files(profile))
    for name in release_names:
        shutil.copy2(files[name], out / "assets" / name)
    packages: dict[str, str | None] = {}
    for profile in profiles:
        pkg = staged_package_file(profile)
        if pkg in files:
            shutil.copy2(files[pkg], out / "assets" / pkg)
            release_names.append(pkg)
            packages[profile] = pkg
        else:
            packages[profile] = None

    checksum_lines: list[str] = []
    for name in sorted(release_names):
        checksum_lines.append(f"{sha256_file(out / 'assets' / name)}  {name}")
    (out / "assets" / "SHA256SUMS").write_text(
        "\n".join(checksum_lines) + "\n", encoding="utf-8"
    )

    commit = git("rev-parse", "HEAD") or "unknown"
    commit_date = git("show", "-s", "--format=%cI", "HEAD")
    tag_commit = git("rev-parse", "--verify", "--quiet", f"{args.tag}^{{commit}}")
    target = args.tag if tag_commit else "HEAD"
    previous = git("describe", "--tags", "--abbrev=0", "--match", "v*", f"{target}^")
    revision_range = f"{previous}..{target}" if previous else target
    changelog = git(
        "log", "--no-merges", "--pretty=format:- %s (%h)", "-n", "100", revision_range
    )

    notes = build_notes(
        tag=args.tag,
        commit=commit,
        commit_date=commit_date,
        changelog=changelog or "",
        profiles=profiles,
        packages=packages,
    )
    (out / "RELEASE_NOTES.md").write_text(notes, encoding="utf-8")

    print(f"Release {args.tag}: profiles={','.join(profiles)}")
    print(f"Assets in {out / 'assets'}:")
    for path in sorted((out / "assets").iterdir()):
        print(f"  {path.name} ({path.stat().st_size} bytes)")
    print(f"Notes: {out / 'RELEASE_NOTES.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
