#!/usr/bin/env python3
"""Stage ESP-IDF build outputs for CI artifacts and GitHub Releases."""
from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

from firmware_assets import (
    FLASH_ARGS_TEMPLATE,
    FLASHER_ARGS_TEMPLATE,
    IMAGE_ASSETS,
    PROFILES,
    image_path_map,
    staged_elf_file,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def reset_dir(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def rewrite_path(raw: str, mapping: dict[str, str]) -> str:
    if raw in mapping:
        return mapping[raw]
    basename = Path(raw).name
    matches = [dest for src, dest in mapping.items() if Path(src).name == basename]
    if len(matches) == 1:
        return matches[0]
    raise ValueError(f"unexpected firmware image path in flash args: {raw!r}")


def rewrite_flash_args(text: str, mapping: dict[str, str]) -> str:
    lines: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("--"):
            lines.append(line)
            continue
        parts = stripped.split(maxsplit=1)
        if len(parts) != 2 or not parts[0].startswith("0x"):
            raise ValueError(f"unexpected flash_args line: {line!r}")
        lines.append(f"{parts[0]} {rewrite_path(parts[1], mapping)}")
    result = "\n".join(lines) + "\n"
    expected = {Path(dest).name for dest in mapping.values()}
    missing = sorted(name for name in expected if name not in result)
    if missing:
        raise ValueError(f"flash_args is missing images: {', '.join(missing)}")
    return result


def rewrite_flasher_args(text: str, mapping: dict[str, str]) -> str:
    data = json.loads(text)
    flash_files = data.get("flash_files")
    if not isinstance(flash_files, dict) or not flash_files:
        raise ValueError("flasher_args.json has no flash_files map")
    data["flash_files"] = {
        offset: rewrite_path(str(path), mapping)
        for offset, path in flash_files.items()
    }
    for key in ("bootloader", "app", "partition-table", "otadata"):
        entry = data.get(key)
        if isinstance(entry, dict) and "file" in entry:
            entry["file"] = rewrite_path(str(entry["file"]), mapping)
    return json.dumps(data, indent=4) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, required=True)
    parser.add_argument("--build-dir", required=True, help="ESP-IDF build directory")
    parser.add_argument("--out", required=True, help="staging output directory")
    parser.add_argument("--elf", action="store_true", help="also stage osm_firmware.elf")
    args = parser.parse_args(argv)

    firmware_dir = REPO_ROOT / "firmware"
    build_dir = Path(args.build_dir).resolve()
    out = Path(args.out).resolve()
    if not build_dir.is_dir():
        parser.error(f"build directory not found: {build_dir}")
    for protected in (REPO_ROOT, firmware_dir, build_dir):
        if out == protected or out in protected.parents:
            parser.error(f"refusing to stage into protected directory: {out}")
    if out == firmware_dir or firmware_dir in out.parents:
        parser.error(f"refusing to stage into firmware source tree: {out}")
    for name in ("osm", "companion-app", "tools", "tests", "docs", ".github"):
        protected = REPO_ROOT / name
        if out == protected or protected in out.parents:
            parser.error(f"refusing to stage into protected directory: {out}")
    if build_dir in out.parents:
        parser.error(f"output directory must be outside the build directory: {out}")

    mapping = image_path_map(args.profile)
    required = [src for src, _ in IMAGE_ASSETS] + ["flash_args", "flasher_args.json"]
    if args.elf:
        required.append("osm_firmware.elf")
    missing = [rel for rel in required if not (build_dir / rel).is_file()]
    if missing:
        parser.error(
            f"missing build outputs in {build_dir}: {', '.join(missing)}"
        )

    try:
        flash_args_text = rewrite_flash_args(
            (build_dir / "flash_args").read_text(encoding="utf-8"), mapping
        )
        flasher_args_text = rewrite_flasher_args(
            (build_dir / "flasher_args.json").read_text(encoding="utf-8"), mapping
        )
    except ValueError as exc:
        parser.error(str(exc))

    reset_dir(out)
    for src, dest_template in IMAGE_ASSETS:
        dest = dest_template.format(profile=args.profile)
        shutil.copy2(build_dir / src, out / dest)

    flash_args_name = FLASH_ARGS_TEMPLATE.format(profile=args.profile)
    flasher_args_name = FLASHER_ARGS_TEMPLATE.format(profile=args.profile)
    (out / flash_args_name).write_text(flash_args_text, encoding="utf-8")
    (out / flasher_args_name).write_text(flasher_args_text, encoding="utf-8")

    staged = [dest.format(profile=args.profile) for _, dest in IMAGE_ASSETS]
    staged += [flash_args_name, flasher_args_name]
    if args.elf:
        elf_name = staged_elf_file(args.profile)
        shutil.copy2(build_dir / "osm_firmware.elf", out / elf_name)
        staged.append(elf_name)

    print(f"Staged {args.profile} firmware in {out}")
    for name in staged:
        print(f"  {name} ({(out / name).stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
