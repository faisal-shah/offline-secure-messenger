#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["playwright>=1.48", "pillow>=10"]
# ///
"""Render the P63 pictures in docs/brief.html from the 3D assembly viewer.

Uses the installed Chrome. Run with: uv run tools/ci/brief_hardware.py
"""
from __future__ import annotations

import base64
import io
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parents[2]
VIEWER = REPO_ROOT / "hardware" / "mechanical" / "outputs" / "OSM-P63.html"
OUT = REPO_ROOT / "docs"


def main() -> None:
    with sync_playwright() as run:
        browser = run.chromium.launch(channel="chrome", args=["--enable-unsafe-swiftshader"])
        page = browser.new_page(viewport={"width": 1670, "height": 1250}, device_scale_factor=2)
        page.goto(VIEWER.as_uri())
        page.wait_for_selector("#view[data-leaves]", timeout=60000)
        for view in ("board", "inside"):
            page.locator(f'[data-go="{view}"]').first.evaluate("e => e.click()")
            page.wait_for_timeout(500)
            raw = page.locator("#view canvas").first.evaluate("c => c.toDataURL().split(',')[1]")
            image = Image.open(io.BytesIO(base64.b64decode(raw))).convert("RGBA")
            image = image.crop(image.getbbox())
            target = OUT / f"brief-p63-{view}.webp"
            image.save(target, quality=92)
            print(f"Wrote {target} {image.size}")
        browser.close()


if __name__ == "__main__":
    main()
