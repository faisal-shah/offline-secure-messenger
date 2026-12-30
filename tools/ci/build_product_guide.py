#!/usr/bin/env python3
"""Render docs/product-guide.html to docs/OSM-Product-Guide.pdf with headless Chrome."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_HTML = REPO_ROOT / "docs" / "product-guide.html"
DEFAULT_PDF = REPO_ROOT / "docs" / "OSM-Product-Guide.pdf"


def find_browser(explicit: str | None) -> str:
    candidates = []
    if explicit:
        candidates.append(explicit)
    for name in ("google-chrome", "chromium", "chromium-browser", "chrome"):
        found = shutil.which(name)
        if found:
            candidates.append(found)
    for path in candidates:
        if Path(path).is_file() and os.access(path, os.X_OK):
            return path
    raise RuntimeError(
        "no Chrome/Chromium binary found; pass --browser or install Chrome")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--html", type=Path, default=DEFAULT_HTML)
    parser.add_argument("--out", type=Path, default=DEFAULT_PDF)
    parser.add_argument("--browser", help="Chrome/Chromium executable")
    args = parser.parse_args(argv)

    html = args.html.resolve()
    out = args.out.resolve()
    if not html.is_file():
        parser.error(f"HTML source not found: {html}")
    if out.suffix.lower() != ".pdf":
        parser.error("output path must end in .pdf")
    asset_dir = html.parent / "guide-assets"
    if not asset_dir.is_dir():
        parser.error(f"guide assets directory not found: {asset_dir}")
    try:
        browser = find_browser(args.browser)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="osm-guide-chrome-") as profile:
        cmd = [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--no-sandbox",
            "--allow-file-access-from-files",
            "--run-all-compositor-stages-before-draw",
            "--virtual-time-budget=3000",
            "--no-pdf-header-footer",
            f"--user-data-dir={profile}",
            f"--print-to-pdf={out}",
            html.as_uri(),
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        print(result.stdout[-4000:], file=sys.stderr)
        print(result.stderr[-4000:], file=sys.stderr)
        print(f"error: Chrome exited with {result.returncode}", file=sys.stderr)
        return 1
    if not out.is_file() or out.stat().st_size < 10_000:
        print(f"error: PDF was not produced at {out}", file=sys.stderr)
        return 1
    print(f"Wrote {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
