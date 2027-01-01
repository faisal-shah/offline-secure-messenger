#!/usr/bin/env python3
"""Stage the static Companion web app for Pages and CI artifacts."""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from output_guard import validate_output_path  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
WEB_FILES = (
    "index.html",
    "styles.css",
    "app.js",
    "protocol.js",
    "transports.js",
    "firmware.js",
    "totp.js",
    "vendor/jsQR.js",
    "vendor/JSQR_LICENSE.txt",
    "vendor/README.md",
    "manifest.webmanifest",
    "sw.js",
    "icons/icon-192.png",
    "icons/icon-512.png",
)


def reset_dir(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, help="output directory (for example _site)")
    parser.add_argument(
        "--source",
        default=str(REPO_ROOT / "companion-app"),
        help="static app source directory (default: companion-app/)",
    )
    args = parser.parse_args(argv)

    source = Path(args.source).resolve()
    if not source.is_dir():
        parser.error(f"source directory not found: {source}")
    try:
        out = validate_output_path(
            args.out, repo_root=REPO_ROOT, action="stage into",
            extra_protected=(source,),
        )
    except ValueError as exc:
        parser.error(str(exc))

    missing = [name for name in WEB_FILES if not (source / name).is_file()]
    if missing:
        parser.error(f"missing static app files in {source}: {', '.join(missing)}")
    for name in WEB_FILES:
        src = source / name
        resolved = src.resolve()
        if src.is_symlink() or not resolved.is_relative_to(source):
            parser.error(f"refusing to copy symlinked static app file: {name}")

    reset_dir(out)
    for name in WEB_FILES:
        dest = out / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / name, dest)

    print(f"Staged {len(WEB_FILES)} static web files in {out}")
    for name in WEB_FILES:
        print(f"  {name} ({(out / name).stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
