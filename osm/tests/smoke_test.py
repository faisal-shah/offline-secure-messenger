#!/usr/bin/env python3
"""
Smoke test for the OSM 320x480 touch simulator.

Runs the built-in --test mode, validates all 33 screenshots are generated,
checks pass/fail output, verifies screenshot sizes (non-empty 320x480 renders)
and that the LittleFS image was persisted.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = REPO_ROOT / "build"
BINARY = BUILD_DIR / "secure_communicator"
SCREENSHOT_DIR = BUILD_DIR / "screenshots"

EXPECTED_SCREENSHOTS = [
    "01_contacts_empty.bmp",
    "02_contacts_empty.bmp",
    "03_contact_alice_pending.bmp",
    "04_key_exchange_pending.bmp",
    "05_key_exchange_complete.bmp",
    "06_contacts_established.bmp",
    "07_conversation_screen.bmp",
    "08_message_sent.bmp",
    "09_inbox_after_send.bmp",
    "10_conversation_sent.bmp",
    "11_conversation_received.bmp",
    "12_inbox_unread.bmp",
    "13_contacts_bob_pending.bmp",
    "14_contacts_bob_established.bmp",
    "15_contacts_with_contacts.bmp",
    "16_inbox_both_contacts.bmp",
    "17_contacts_after_reload.bmp",
    "18_final_conversation.bmp",
    "19_interactive_key_exchange.bmp",
    "20_interactive_contacts_after_back.bmp",
    "21_interactive_established.bmp",
    "22_interactive_conversation_sent.bmp",
    "23_interactive_inbox.bmp",
    "24_interactive_conversation.bmp",
    "25_interactive_contacts_final.bmp",
    "26_interactive_two_contacts.bmp",
    "27_interactive_inbox_unread.bmp",
    "28_interactive_contacts_unread.bmp",
    "29_persistence_contacts_reload.bmp",
    "30_msg_deleted.bmp",
    "31_thread_deleted.bmp",
    "32_contact_deleted.bmp",
    "33_setup_screen.bmp",
]

MIN_BMP_SIZE = 50000  # 320x480 32-bit BMP is ~614KB


def main():
    errors = []

    # 1. Check binary exists
    if not BINARY.exists():
        print(f"FAIL: Binary not found at {BINARY}")
        print("Run: cd build && cmake .. && make -j$(nproc)")
        sys.exit(1)

    # 2. Clean old screenshots and the LittleFS image for a fresh run
    for f in SCREENSHOT_DIR.glob("*.bmp"):
        f.unlink()
    img = BUILD_DIR / "osm_data.img"
    if img.exists():
        img.unlink()

    # 3. Run --test mode
    print("Running built-in test suite...")
    os.chdir(BUILD_DIR)
    result = subprocess.run(
        [str(BINARY), "--test"],
        capture_output=True, text=True, timeout=60
    )

    output = result.stdout + result.stderr
    print(output)
    if result.returncode != 0:
        errors.append(f"--test exited with code {result.returncode}")

    # 4. Parse test results
    match = re.search(r"TEST RESULTS: (\d+) passed, (\d+) failed", output)
    if not match:
        errors.append("Could not parse test results from output")
    else:
        passed = int(match.group(1))
        failed = int(match.group(2))
        if failed > 0:
            errors.append(f"{failed} test(s) failed")
        print(f"Test results: {passed} passed, {failed} failed")

    # 5. Verify screenshots exist and have valid size
    print("\nVerifying screenshots...")
    for name in EXPECTED_SCREENSHOTS:
        path = SCREENSHOT_DIR / name
        if not path.exists():
            errors.append(f"Missing screenshot: {name}")
            print(f"  MISS: {name}")
        else:
            size = path.stat().st_size
            if size < MIN_BMP_SIZE:
                errors.append(f"Screenshot too small ({size}B): {name}")
                print(f"  SMALL: {name} ({size} bytes)")
            else:
                print(f"  OK: {name} ({size:,} bytes)")

    # 6. Verify persistence (LittleFS image on disk)
    print("\nVerifying persistent storage...")
    img = BUILD_DIR / "osm_data.img"
    if not img.exists():
        errors.append("Missing LittleFS image: osm_data.img")
        print("  MISS: osm_data.img")
    elif img.stat().st_size < 65536:
        errors.append(f"LittleFS image too small: {img.stat().st_size} bytes")
        print(f"  SMALL: osm_data.img ({img.stat().st_size} bytes)")
    else:
        print(f"  OK: osm_data.img ({img.stat().st_size:,} bytes)")

    # 7. Summary
    print("\n" + "=" * 50)
    if errors:
        print(f"SMOKE TEST FAILED ({len(errors)} error(s)):")
        for e in errors:
            print(f"  - {e}")
        sys.exit(1)
    else:
        print("SMOKE TEST PASSED — all screenshots and data verified!")
        sys.exit(0)


if __name__ == "__main__":
    main()
