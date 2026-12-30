# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
#     "playwright",
#     "pynacl",
#     "bleak",
# ]
# ///
"""Hardware signed-OTA E2E test through the Companion web app over BLE.

Drives the static Companion App in headless Chromium against a real ESP32-S3
board's BLE GATT peripheral through:

  Web app -> localhost bridge -> BLE/TCP proxy -> real BLE GATT -> firmware

and drives the device confirmation prompt / results through the debug-only
USB-Serial/JTAG console (CONFIG_OSM_DEBUG_UI=y). The firmware image is the
current dev build; packages are real Ed25519-signed .osmfw files built with
tools/osm_dev/fw_pack.py.

Covered on physical hardware:
  * browser-side hash / board guards
  * device prompt metadata, device denial and web-app cancellation
  * device-side bad-signature, metadata mismatch and invalid-image rejection
    (small packages, so each is a real BLE transfer without a full image)
  * reset mid-transfer leaves the running slot selected and bootable
  * real signed update ota_0 -> ota_1 and ota_1 -> ota_0 over BLE
  * automatic reboot into the new slot, boot confirmation persisted across a
    further software reset, and host-token HELLO reconnection after reboot

Gated so normal test runs skip it:

    OSM_HARDWARE_OTA_TEST=1 OSM_PORT=/dev/ttyACM0 \
    uv run --with pytest --with playwright --with pynacl --with cryptography --with bleak \
        --no-project pytest tests/firmware_ota_test.py -v -s

Environment overrides:
    OSM_PORT         serial port (default /dev/ttyACM*)
    OSM_HW_PIN       unlock PIN (default 123456)
    OSM_BLE_NAME     BLE peripheral name (default OSM-F3BC)
    OSM_FW_IMAGE     firmware image to package (default firmware/build/osm_firmware.bin)
    OSM_SCREENSHOT_DIR  save browser screenshots if set
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

from osm_dev import fw_pack  # noqa: E402
from osm_dev.hw_ui import FirmwareUi, wait_for_console  # noqa: E402

pytestmark = pytest.mark.skipif(
    os.environ.get("OSM_HARDWARE_OTA_TEST") != "1",
    reason="set OSM_HARDWARE_OTA_TEST=1 to run signed OTA against a connected board",
)

PROXY = REPO / "tools" / "osm_dev" / "ble_tcp_proxy.py"
BRIDGE = REPO / "companion-app" / "run_local.py"
SHOT_DIR = os.environ.get("OSM_SCREENSHOT_DIR")
DEV_SEED = fw_pack._read_key_text(fw_pack.DEV_KEY_FILE.read_text())
APP_VERSION = (REPO / "VERSION").read_text(encoding="utf-8").strip()
APP_SECURE_VERSION = fw_pack._read_security_version()


def _pick_virtual_port() -> int:
    for port in range(19209, 19199, -1):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", port))
            return port
        except OSError:
            continue
        finally:
            sock.close()
    raise RuntimeError("No free simulator port in 19200-19209")


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.2)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def _wait_port(port: int, timeout: float = 25.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _port_open(port):
            return
        time.sleep(0.1)
    raise AssertionError(f"port {port} did not open")


def _wait_bridge(web_port: int, want_port: int, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{web_port}/api/devices", timeout=1) as resp:
                data = json.loads(resp.read().decode())
            ports = {d["port"] for d in data.get("devices", [])}
            if want_port in ports:
                return
        except Exception:
            pass
        time.sleep(0.2)
    raise AssertionError(f"web bridge did not list virtual port {want_port}")


def _stop(proc: subprocess.Popen | None) -> None:
    if not proc:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    for stream in (proc.stdout, proc.stderr):
        try:
            if stream:
                stream.close()
        except Exception:
            pass


def _tail(path: Path, lines: int = 30) -> str:
    try:
        return "\n".join(path.read_text(errors="replace").splitlines()[-lines:])
    except OSError:
        return ""


def _count_lines(path: Path, needle: str) -> int:
    try:
        return path.read_text(errors="replace").count(needle)
    except OSError:
        return 0


def _wait_log_count(path: Path, needle: str, want: int,
                    timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _count_lines(path, needle) > want:
            return
        time.sleep(0.15)
    raise AssertionError(
        f"log {path} did not reach >{want} occurrences of {needle!r}:\n{_tail(path)}")


def _open_board(port: str | None, timeout: float = 45.0,
                identity: dict | None = None) -> FirmwareUi:
    return wait_for_console(port, identity=identity, timeout=timeout,
                            ready_timeout=2.5)


def _reopen_board(ui: FirmwareUi | None, port: str | None,
                  timeout: float = 45.0) -> FirmwareUi:
    identity = dict(ui.usb) if ui is not None and ui.usb else None
    if ui is not None:
        try:
            ui.close()
        except Exception:
            pass
    return _open_board(port, identity=identity, timeout=timeout)


def _cmd(ui: FirmwareUi, line: str, timeout: float = 10.0) -> str:
    try:
        return ui.cmd(line, timeout)
    except TimeoutError:
        # USB-Serial/JTAG can briefly lag behind a reset or flash write; drain
        # any late line and retry once rather than failing the whole OTATest.
        time.sleep(0.3)
        ui._drain(0.3)
        ui.buf = b""
        return ui.cmd(line, timeout)


def _diag(ui: FirmwareUi) -> dict:
    resp = _cmd(ui, "CMD:DIAG")
    assert resp.startswith("CMD:DIAG:"), resp
    return json.loads(resp[len("CMD:DIAG:"):])


def _find_rect(ui: FirmwareUi, name: str) -> dict[str, int] | None:
    resp = _cmd(ui, "CMD:FIND_NAME:" + name)
    if resp in ("CMD:ERR:not_found", "CMD:ERR:key_not_found"):
        return None
    if not resp.startswith("CMD:RECT:"):
        raise RuntimeError(resp)
    p = list(map(int, resp[len("CMD:RECT:"):].split(":")))
    return {"cx": p[0], "cy": p[1], "x1": p[2], "y1": p[3],
            "x2": p[4], "y2": p[5]}


def _text(ui: FirmwareUi, name: str) -> str:
    resp = _cmd(ui, "CMD:TEXT:" + name)
    if not resp.startswith("CMD:TEXT:"):
        raise RuntimeError(resp)
    return resp[len("CMD:TEXT:"):]


def _wait_widget(ui: FirmwareUi, name: str, present: bool = True,
                 timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        found = _find_rect(ui, name) is not None
        if found == present:
            return
        time.sleep(0.25)
    raise AssertionError(
        f"timeout waiting for {name} {'present' if present else 'hidden'}")


def _lock_state(ui: FirmwareUi) -> dict[str, int]:
    resp = _cmd(ui, "CMD:LOCK_STATE")
    assert resp.startswith("CMD:LOCK_STATE:"), resp
    out: dict[str, int] = {}
    for item in resp[len("CMD:LOCK_STATE:"):].split(","):
        if "=" in item:
            key, value = item.split("=", 1)
            out[key] = int(value)
    return out


def _fw_state(ui: FirmwareUi) -> dict[str, str]:
    resp = _cmd(ui, "CMD:FW_STATE")
    assert resp.startswith("CMD:FW_STATE:"), resp
    out: dict[str, str] = {}
    for item in resp[len("CMD:FW_STATE:"):].split(","):
        if "=" in item:
            key, value = item.split("=", 1)
            out[key] = value
    return out


def _wait_widget_hosts_zero(ui: FirmwareUi, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _lock_state(ui)["hosts"] == 0:
            return
        time.sleep(0.25)
    raise AssertionError("hardware host still paired after web-app unpair")


def _unlock_if_locked(ui: FirmwareUi, pin: str) -> None:
    lk = _lock_state(ui)
    assert lk["pin"] == 1, lk
    if lk["locked"]:
        ui.open_textarea("lock_pin_input")
        ui.type_text(pin)
        ui.tap_obj("unlock_btn", timeout=60.0)
    lk = _lock_state(ui)
    assert lk["locked"] == 0 and lk["identity"] == 1, lk


def _wait_device_prompt(ui: FirmwareUi, build: str, version: str,
                        timeout: float = 15.0) -> None:
    _wait_widget(ui, "update_card", timeout=timeout)
    host = _text(ui, "update_host")
    ver = _text(ui, "update_version")
    meta = _text(ui, "update_meta")
    warning = _text(ui, "update_warning")
    assert host.startswith("From ") and len(host) > 5, host
    assert version in ver, (version, ver)
    assert build in meta and "es3c35p" in meta, (build, meta)
    assert "inactive firmware slot" in warning.lower(), warning


def _close_web_failure_modal(page) -> None:
    page.wait_for_selector(".modal-card .fw-step.failed", timeout=10000)
    page.locator('.modal-card button:has-text("Close")').click()
    page.wait_for_selector(".modal-overlay", state="detached", timeout=5000)


def _close_web_installed_modal(page) -> None:
    page.wait_for_selector(".modal-card .fw-step.ok", timeout=120000)
    assert "Update installed" in page.locator(".modal-card .fw-step").inner_text()
    page.locator('.modal-card button:has-text("Done")').click()
    page.wait_for_selector(".modal-overlay", state="detached", timeout=5000)


def _select_package(page, work: Path, blob: bytes, name: str) -> None:
    path = work / name
    path.write_bytes(blob)
    page.set_input_files("#fw-file", str(path))
    page.wait_for_selector("#fw-info:not(.hidden)", timeout=5000)
    page.wait_for_function(
        "() => !document.getElementById('fw-install-btn').disabled",
        timeout=5000)


def _start_install(page, ui: FirmwareUi, build: str,
                   version: str = APP_VERSION) -> None:
    page.locator("#fw-install-btn").click()
    page.wait_for_function(
        "() => document.querySelector('.modal-card .fw-step')?.textContent"
        ".includes('Waiting for approval')",
        timeout=5000)
    _wait_device_prompt(ui, build, version)


def _make_fake_image(version: str = APP_VERSION, size: int = 512,
                     bad_segment_count: bool = True) -> bytes:
    img = bytearray(size)
    img[0] = 0xE9
    if bad_segment_count:
        img[1] = 0xFF  # far above ESP_IMAGE_MAX_SEGMENTS -> verification fails
    struct.pack_into("<I", img, 32, 0xABCD5432)
    vb = version.encode("ascii")
    img[48:48 + len(vb)] = vb
    pb = b"osm_firmware"
    img[80:80 + len(pb)] = pb
    return bytes(img)


def _wait_web_connected(page) -> None:
    page.wait_for_function(
        "document.getElementById('dev-state').textContent === 'Connected'",
        timeout=10000)


def _reconnect_web(page) -> None:
    page.wait_for_function(
        "document.getElementById('dev-state').textContent !== 'Connected'",
        timeout=15000)
    page.locator("#dev-connect-btn").click()
    _wait_web_connected(page)
    page.locator("#tab-device").click()
    page.wait_for_selector("#diag-content:not(.hidden)", timeout=8000)


def _run_rejected_update(page, ui: FirmwareUi, work: Path, *,
                         blob: bytes, filename: str, build: str,
                         expected_web_text: str, expected_code: str,
                         version: str = APP_VERSION) -> None:
    slot_before = _diag(ui)["fw_slot"]
    _select_package(page, work, blob, filename)
    _start_install(page, ui, build, version)
    ui.tap_obj("update_install_btn")
    page.wait_for_selector(".modal-card .fw-step.failed", timeout=20000)
    detail = page.locator(".modal-card .fw-detail").first.inner_text()
    assert expected_web_text.lower() in detail.lower(), detail
    st = _fw_state(ui)
    assert st["state"] == "6" and st["error"] == expected_code, st
    assert _diag(ui)["fw_slot"] == slot_before
    assert _text(ui, "update_title") == "Update Failed"
    ui.tap_obj("update_close_btn")
    _wait_widget(ui, "update_card", present=False, timeout=5)
    assert _fw_state(ui)["state"] == "0"
    _close_web_failure_modal(page)


def _run_full_update(page, ui, port, work: Path, proxy_log: Path, *,
                     blob: bytes, filename: str, build: str,
                     expected_slot: str, timeout: float = 1200.0):
    slot_before = _diag(ui)["fw_slot"]
    assert slot_before != expected_slot
    connects_before = _count_lines(proxy_log, "BLE connected:")
    _select_package(page, work, blob, filename)
    _start_install(page, ui, build)
    ui.tap_obj("update_install_btn")

    t0 = time.time()
    seen_states: set[int] = set()
    received_samples: list[int] = []
    printed_received = -1
    last_step = ""
    installed_state: dict[str, str] | None = None
    while time.time() - t0 < timeout:
        step = ""
        if page.locator(".modal-card .fw-step").count():
            step = page.locator(".modal-card .fw-step").inner_text()
        if step != last_step:
            if step:
                detail = ""
                if page.locator(".modal-card .fw-detail").count():
                    detail = page.locator(".modal-card .fw-detail").first.inner_text()
                print(f"  web step: {step} | {detail.splitlines()[0] if detail else ''}",
                      flush=True)
            last_step = step
        st = _fw_state(ui)
        state = int(st["state"])
        seen_states.add(state)
        received = int(st["received"])
        if state == 2 and (not received_samples or received > received_samples[-1]):
            if printed_received < 0 or received - printed_received >= 16 * 1024:
                size_total = max(1, int(st["size"]))
                print(f"  device progress: {round(received / 1024)} KB / "
                      f"{round(size_total / 1024)} KB "
                      f"({100.0 * received / size_total:.0f}%) "
                      f"after {time.time() - t0:.1f}s", flush=True)
                printed_received = received
            received_samples.append(received)
        if step == "Update installed":
            installed_state = st
            break
        if "Update failed" in step:
            detail = page.locator(".modal-card .fw-detail").first.inner_text()
            raise AssertionError(f"firmware update failed: {detail} state={st}")
        time.sleep(0.8)
    else:
        raise AssertionError(f"firmware update timed out after {timeout}s; "
                             f"state={_fw_state(ui)}")

    elapsed = time.time() - t0
    print(f"  update transfer+install completed in {elapsed:.1f}s; "
          f"states={sorted(seen_states)} samples={len(received_samples)}")
    assert 2 in seen_states, seen_states
    assert received_samples and received_samples[-1] > 0
    if installed_state and installed_state.get("state") == "5":
        assert int(installed_state["received"]) == int(installed_state["size"])
    detail = page.locator(".modal-card .fw-detail").first.inner_text()
    assert f"v{APP_VERSION}" in detail and build in detail, detail
    _close_web_installed_modal(page)

    # Device reboots itself ~1.5s after commit into the locked state, so BLE
    # stays off until the device is unlocked on the touchscreen. Reconnect the
    # debug console, verify the running slot and unlock; only then does BLE
    # start and the proxy reconnect.
    time.sleep(2.0)
    ui = _reopen_board(ui, port)
    diag = _diag(ui)
    assert diag["fw_slot"] == expected_slot, diag
    assert diag["fw"] == APP_VERSION, diag
    lk = _lock_state(ui)
    assert lk["pin"] == 1 and lk["locked"] == 1, lk
    assert lk.get("transport") == 0 and lk.get("sd") == 0, lk
    _unlock_if_locked(ui, PIN)
    lk = _lock_state(ui)
    assert lk["locked"] == 0 and lk.get("transport") == 1, lk
    _wait_log_count(proxy_log, "BLE connected:", connects_before, timeout=45.0)
    assert _diag(ui)["fw_slot"] == expected_slot

    # A second reset proves the new image confirmed boot; otherwise the
    # bootloader would roll back to the previously confirmed slot.
    connects_before = _count_lines(proxy_log, "BLE connected:")
    ui.reset()
    time.sleep(2.0)
    ui = _reopen_board(ui, port)
    assert _diag(ui)["fw_slot"] == expected_slot
    lk = _lock_state(ui)
    assert lk["locked"] == 1 and lk.get("transport") == 0, lk
    _unlock_if_locked(ui, PIN)
    _wait_log_count(proxy_log, "BLE connected:", connects_before, timeout=45.0)
    return ui


PIN = os.environ.get("OSM_HW_PIN", "123456")


def test_hardware_webapp_signed_ota():
    port = os.environ.get("OSM_PORT")
    ble_name = os.environ.get("OSM_BLE_NAME", "OSM-F3BC")
    image_path = Path(os.environ.get(
        "OSM_FW_IMAGE", str(REPO / "firmware" / "build" / "osm_firmware.bin")))
    assert image_path.is_file(), f"firmware image not found: {image_path}"
    fw_image = image_path.read_bytes()
    assert len(fw_image) > 512, len(fw_image)

    work = Path(tempfile.mkdtemp(prefix="osm_hw_ota_"))
    proxy_log = work / "proxy.log"
    bridge_log = work / "bridge.log"
    proxy = bridge = None
    browser = None
    ui: FirmwareUi | None = None

    def screenshot(page, name: str) -> None:
        if SHOT_DIR:
            Path(SHOT_DIR).mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(Path(SHOT_DIR) / name), full_page=True)

    try:
        ui = _open_board(port)
        if _find_rect(ui, "update_close_btn"):
            ui.tap_obj("update_close_btn")
            _wait_widget(ui, "update_card", present=False, timeout=5)
        ui.unpair_all()
        _unlock_if_locked(ui, PIN)
        # Start from a clean update-engine state and confirmed running slot.
        ui.reset()
        ui.close()
        time.sleep(0.8)
        ui = _open_board(port)
        _unlock_if_locked(ui, PIN)
        lk = _lock_state(ui)
        assert lk["pin"] == 1 and lk["corrupt"] == 0, lk
        diag0 = _diag(ui)
        assert diag0["ota_supported"] == 1 and diag0["update_key"] == "dev", diag0
        slot0 = diag0["fw_slot"]
        assert slot0 in ("ota_0", "ota_1"), slot0
        slot1 = "ota_1" if slot0 == "ota_0" else "ota_0"
        print(f"board: slot={slot0}, fw={diag0['fw']} build={diag0['build']}, "
              f"image={len(fw_image)} bytes")

        # Real signed packages from the current dev image (two builds for the
        # two A/B directions) plus tiny rejected packages.
        pkg_a = fw_pack.build_package(
            fw_image, version=APP_VERSION, build="hw-ota-a",
            board="es3c35p", seed=DEV_SEED,
            secure_version=APP_SECURE_VERSION)
        pkg_b = fw_pack.build_package(
            fw_image, version=APP_VERSION, build="hw-ota-b",
            board="es3c35p", seed=DEV_SEED,
            secure_version=APP_SECURE_VERSION)
        fake_ok_meta = _make_fake_image(APP_VERSION)
        pkg_bad_sig = fw_pack.build_package(
            fake_ok_meta, version=APP_VERSION, build="hw-badsig",
            board="es3c35p", seed=bytes(range(32)),
            secure_version=APP_SECURE_VERSION)
        pkg_bad_desc = fw_pack.build_package(
            fake_ok_meta, version="9.9.9", build="hw-baddesc",
            board="es3c35p", seed=DEV_SEED,
            secure_version=APP_SECURE_VERSION)
        pkg_bad_image = fw_pack.build_package(
            fake_ok_meta, version=APP_VERSION, build="hw-badimg",
            board="es3c35p", seed=DEV_SEED,
            secure_version=APP_SECURE_VERSION)
        pkg_bad_board = fw_pack.build_package(
            fake_ok_meta, version=APP_VERSION, build="hw-badbrd",
            board="es3c99", seed=DEV_SEED,
            secure_version=APP_SECURE_VERSION)
        pkg_bad_hash = bytearray(fw_pack.build_package(
            fake_ok_meta, version=APP_VERSION, build="hw-badhash",
            board="es3c35p", seed=DEV_SEED,
            secure_version=APP_SECURE_VERSION))
        pkg_bad_hash[-1] ^= 0x01

        vport = _pick_virtual_port()
        pf = open(proxy_log, "w", encoding="utf-8")
        proxy = subprocess.Popen(
            [sys.executable, str(PROXY), "--port", str(vport),
             "--name", ble_name],
            cwd=REPO, text=True, stdout=pf, stderr=subprocess.STDOUT)
        pf.close()
        _wait_port(vport, timeout=30.0)
        if proxy.poll() is not None:
            raise AssertionError(f"BLE proxy exited:\n{_tail(proxy_log)}")
        connects = _count_lines(proxy_log, "BLE connected:")

        web_port = _free_port()
        bf = open(bridge_log, "w", encoding="utf-8")
        bridge = subprocess.Popen(
            [sys.executable, str(BRIDGE), "--port", str(web_port), "--no-open"],
            cwd=REPO, text=True, stdout=bf, stderr=subprocess.STDOUT)
        bf.close()
        _wait_bridge(web_port, vport)
        url = f"http://127.0.0.1:{web_port}/"

        with sync_playwright() as pw:
            chrome = shutil.which("google-chrome") or shutil.which("chromium")
            launch = {"headless": True}
            if chrome:
                launch["executable_path"] = chrome
            browser = pw.chromium.launch(**launch)
            ctx = browser.new_context(viewport={"width": 1280, "height": 840})
            ctx.grant_permissions(
                ["clipboard-read", "clipboard-write"], origin=url.rstrip("/"))
            page = ctx.new_page()
            page.set_default_timeout(10000)
            errors: list[str] = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(url)
            page.wait_for_function(
                f"document.querySelectorAll('.sim-row').length >= 1 && "
                f"document.body.textContent.includes(':{vport}')",
                timeout=8000)

            # Pair the browser host with the real board over BLE.
            page.locator(f".sim-row:has-text(':{vport}') button").click()
            _wait_widget(ui, "pair_approve_btn", timeout=15)
            ui.tap_obj("pair_approve_btn")
            page.wait_for_selector(".device-item.selected", timeout=10000)
            _wait_web_connected(page)
            page.locator("#tab-device").click()
            page.wait_for_selector("#diag-content:not(.hidden)", timeout=8000)
            assert APP_VERSION in page.locator("#diag-content").inner_text()
            print("PASS: web app paired with physical board over BLE")

            # Browser-side package guards (no BLE traffic to device).
            bad_hash_path = work / "bad_hash.osmfw"
            bad_hash_path.write_bytes(bytes(pkg_bad_hash))
            page.set_input_files("#fw-file", str(bad_hash_path))
            page.wait_for_selector("#fw-note:not(.hidden)", timeout=5000)
            assert "sha-512" in page.locator("#fw-note").inner_text().lower()
            assert page.locator("#fw-install-btn").is_disabled()
            bad_board_path = work / "bad_board.osmfw"
            bad_board_path.write_bytes(pkg_bad_board)
            page.set_input_files("#fw-file", str(bad_board_path))
            page.wait_for_function(
                "() => document.getElementById('fw-note').textContent"
                ".toLowerCase().includes('package is for board')", timeout=4000)
            assert page.locator("#fw-install-btn").is_disabled()
            screenshot(page, "hwota_01_guards.png")
            print("PASS: browser rejected corrupt hash and wrong-board package")

            # Prompt metadata + device denial.
            _select_package(page, work, pkg_a, "ota_a.osmfw")
            _start_install(page, ui, "hw-ota-a")
            assert "Web App" in _text(ui, "update_host")
            screenshot(page, "hwota_02_device_prompt.png")
            ui.tap_obj("update_cancel_btn")
            _wait_widget(ui, "update_card", present=False, timeout=8)
            assert _fw_state(ui)["state"] == "0"
            page.wait_for_selector(".modal-card .fw-step.failed", timeout=8000)
            detail = page.locator(".modal-card .fw-detail").first.inner_text()
            assert "declined" in detail.lower(), detail
            _close_web_failure_modal(page)
            print("PASS: device prompt metadata and device-side denial")

            # Cancel from the web app while the device prompt is up.
            _select_package(page, work, pkg_a, "ota_a_cancel.osmfw")
            _start_install(page, ui, "hw-ota-a")
            page.locator('.modal-card button:has-text("Cancel")').click()
            page.wait_for_selector(".modal-overlay", state="detached", timeout=5000)
            _wait_widget(ui, "update_card", present=False, timeout=10)
            assert _fw_state(ui)["state"] == "0"
            print("PASS: web-app cancellation aborted the device prompt")

            # Tiny signed packages exercise device-side rejection paths over
            # real BLE without transferring a full image.
            _run_rejected_update(
                page, ui, work, blob=pkg_bad_sig, filename="bad_sig.osmfw",
                build="hw-badsig",
                expected_web_text="signature is not valid",
                expected_code="bad_signature")
            print("PASS: device rejected bad Ed25519 signature")
            _run_rejected_update(
                page, ui, work, blob=pkg_bad_desc, filename="bad_desc.osmfw",
                build="hw-baddesc", version="9.9.9",
                expected_web_text="not valid firmware",
                expected_code="bad_image")
            print("PASS: device rejected package/image metadata mismatch")
            _run_rejected_update(
                page, ui, work, blob=pkg_bad_image, filename="bad_img.osmfw",
                build="hw-badimg",
                expected_web_text="could not install",
                expected_code="ota_failed")
            print("PASS: device rejected invalid ESP image without committing")
            assert _diag(ui)["fw_slot"] == slot0

            # Start a real transfer, then reset mid-transfer to prove the
            # inactive slot write is not selected until verified/committed.
            _select_package(page, work, pkg_a, "ota_a_reset.osmfw")
            _start_install(page, ui, "hw-ota-a")
            ui.tap_obj("update_install_btn")
            deadline = time.time() + 30.0
            aborted_progress = 0
            while time.time() < deadline:
                st = _fw_state(ui)
                if int(st["state"]) == 2 and int(st["received"]) >= 6000:
                    aborted_progress = int(st["received"])
                    break
                time.sleep(0.15)
            assert aborted_progress >= 6000, "transfer never reached 6 KB"
            print(f"  resetting device mid-transfer at {aborted_progress} bytes")
            connects = _count_lines(proxy_log, "BLE connected:")
            ui.reset()
            time.sleep(2.0)
            ui = _reopen_board(ui, port)
            diag = _diag(ui)
            assert diag["fw_slot"] == slot0, diag
            assert _fw_state(ui)["state"] == "0"
            lk = _lock_state(ui)
            assert lk["pin"] == 1 and lk["corrupt"] == 0, lk
            assert lk["locked"] == 1 and lk.get("transport") == 0, lk
            _unlock_if_locked(ui, PIN)
            lk = _lock_state(ui)
            assert lk["locked"] == 0 and lk.get("transport") == 1, lk
            _wait_log_count(proxy_log, "BLE connected:", connects, timeout=45.0)
            page.wait_for_selector(".modal-card .fw-step.failed", timeout=12000)
            fail_detail = page.locator(".modal-card .fw-detail").first.inner_text()
            assert "connection" in fail_detail.lower() or "update" in fail_detail.lower(), fail_detail
            _close_web_failure_modal(page)
            _reconnect_web(page)
            print("PASS: reset mid-transfer kept old slot, storage and pairing")

            # Real signed OTA A -> B slot.
            ui = _run_full_update(
                page, ui, port, work, proxy_log,
                blob=pkg_a, filename="ota_a_full.osmfw", build="hw-ota-a",
                expected_slot=slot1)
            screenshot(page, "hwota_03_installed.png")
            print(f"PASS: signed OTA over BLE installed and booted {slot1}; "
                  "boot confirmation survived another reset")
            _reconnect_web(page)
            print("PASS: web app reconnected with stored host token after OTA reboot")

            # Real signed OTA B -> A slot (full A/B round trip).
            ui = _run_full_update(
                page, ui, port, work, proxy_log,
                blob=pkg_b, filename="ota_b_full.osmfw", build="hw-ota-b",
                expected_slot=slot0)
            screenshot(page, "hwota_04_second.png")
            print(f"PASS: second signed OTA over BLE returned to {slot0}; "
                  "boot confirmation survived another reset")
            _reconnect_web(page)
            assert _diag(ui)["fw_slot"] == slot0

            # Unpair through the web app and verify the device forgot the host.
            page.locator("#tab-device").click()
            page.locator("#unpair-btn").click()
            page.wait_for_selector(".modal-overlay")
            page.locator('.modal-card button:has-text("Unpair device")').click()
            page.wait_for_function(
                "document.querySelectorAll('.device-item').length === 0",
                timeout=8000)
            _wait_widget_hosts_zero(ui, timeout=10)
            print("PASS: web-app unpair removed hardware host after OTA cycles")
            assert not errors, f"page errors: {errors}"
            browser.close()
            browser = None
    finally:
        if browser:
            try:
                browser.close()
            except Exception:
                pass
        if ui is not None:
            try:
                ui.close()
            except Exception:
                pass
        _stop(bridge)
        _stop(proxy)
        shutil.rmtree(work, ignore_errors=True)
