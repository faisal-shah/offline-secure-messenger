#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["playwright>=1.48", "pillow>=10"]
# ///
"""Render the P63 pictures in docs/brief.html from the 3D assembly viewer.

Orange marks the parts that hold plaintext or keys, as in docs/brief-board.js.
Uses the installed Chrome. Run with: uv run tools/ci/brief_hardware.py
"""
from __future__ import annotations

import base64
import io
import json
from pathlib import Path
import re
import tempfile

from PIL import Image
from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parents[2]
VIEWER = REPO_ROOT / "hardware" / "mechanical" / "outputs" / "OSM-P63.html"
OUT = REPO_ROOT / "docs"

HOT = "#ff6a1a"
HOT_REFS = {"U1", "U6", "J1"}
HOT_LAYERS = {"14", "61"}
LAYER_COLORS = {"11": "#2a2f34", "12": "#2a2f34", "31": "#c9cdd1", "37": "#dfe2e4",
                "51": "#eef0f1", "71": "#aeb4b9"}
REF_COLORS = {"PCB": "#3a4046", "Pads": "#c9cdd1", "U4": "#dfe2e4"}


def color(part: dict) -> str:
    layer = part["title"][:2]
    ref = part.get("ref")
    if ref in HOT_REFS or (part["g"] != "20" and layer in HOT_LAYERS):
        return HOT
    if ref in REF_COLORS:
        return REF_COLORS[ref]
    if part["g"] == "20":
        return "#8d959c" if ref[0] in "CRDQY" else "#b9bfc4"
    return LAYER_COLORS.get(layer, "#b9bfc4")


def recolored_viewer() -> str:
    page = VIEWER.read_text(encoding="utf-8")
    match = re.search(r'id="payload">(.*?)</script>', page, re.S)
    payload = json.loads(match[1])
    for part in payload["parts"]:
        part["color"] = color(part)
    data = json.dumps(payload).replace("<", "\\u003c")
    return page[: match.start(1)] + data + page[match.end(1):]


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="osm-brief-") as tmp, sync_playwright() as run:
        source = Path(tmp) / "viewer.html"
        source.write_text(recolored_viewer(), encoding="utf-8")
        browser = run.chromium.launch(channel="chrome", args=["--enable-unsafe-swiftshader"])
        page = browser.new_page(viewport={"width": 1670, "height": 1250}, device_scale_factor=2)
        page.goto(source.as_uri())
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
