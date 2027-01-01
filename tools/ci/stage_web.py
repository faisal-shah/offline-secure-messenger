#!/usr/bin/env python3
"""Stage the static Companion web app for Pages and CI artifacts."""
from __future__ import annotations

import argparse
import shutil
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PROTECTED_SOURCE_DIRS = (
    "firmware", "osm", "companion-app", "tools", "tests", "docs", ".github",
)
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
    out = Path(args.out).resolve()
    if not source.is_dir():
        parser.error(f"source directory not found: {source}")

    # Never wipe the repository, the source tree, another source tree, or an
    # ancestor of any of them.
    for protected in (REPO_ROOT, source):
        if out == protected or out in protected.parents:
            parser.error(f"refusing to stage into protected directory: {out}")
    if source in out.parents:
        parser.error(f"output directory must be outside the source tree: {out}")
    for name in PROTECTED_SOURCE_DIRS:
        protected = REPO_ROOT / name
        if out == protected or protected in out.parents:
            parser.error(f"refusing to stage into protected directory: {out}")

    missing = [name for name in WEB_FILES if not (source / name).is_file()]
    if missing:
        parser.error(f"missing static app files in {source}: {', '.join(missing)}")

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
