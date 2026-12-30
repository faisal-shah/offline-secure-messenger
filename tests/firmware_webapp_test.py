# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
#     "playwright",
#     "pynacl",
#     "bleak",
# ]
# ///
"""Hardware Companion web-app E2E test (BLE -> local bridge -> browser).

Drives the real static companion web app in headless Chromium against the
ESP32-S3 board's BLE GATT peripheral through:
  * tools/osm_dev/ble_tcp_proxy.py (BLE GATT <-> virtual simulator TCP port),
  * companion-app/run_local.py (localhost bridge serving the static app),
  * tools/osm_dev/hw_ui.py (debug touch console on USB-Serial/JTAG for pairing
    approval and hardware UI checks).

Requires a board already provisioned with a PIN + identity (for example after
tests/firmware_ui_test.py) and the dev firmware with CONFIG_OSM_DEBUG_UI=y.
Gated so normal test runs skip it:

    OSM_HARDWARE_WEBAPP_TEST=1 \
    uv run --with pytest --with playwright --with pynacl --with cryptography --with bleak \
        --no-project pytest tests/firmware_webapp_test.py -v

Environment overrides:
    OSM_PORT        serial port (default /dev/ttyACM*)
    OSM_HW_PIN      unlock PIN (default 123456)
    OSM_BLE_NAME    BLE peripheral name (default OSM-F3BC)
    OSM_SCREENSHOT_DIR  save key browser screenshots if set
"""
from __future__ import annotations

import base64
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import nacl.bindings
import pytest
from playwright.sync_api import sync_playwright

APP_VERSION = (Path(__file__).resolve().parent.parent / "VERSION").read_text(
    encoding="utf-8").strip()

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

from osm_dev.hw_ui import FirmwareUi, wait_for_console  # noqa: E402

sys.path.insert(0, str(REPO / "tests"))
from totp_test_helpers import expected_totp  # noqa: E402

pytestmark = pytest.mark.skipif(
    os.environ.get("OSM_HARDWARE_WEBAPP_TEST") != "1",
    reason="set OSM_HARDWARE_WEBAPP_TEST=1 to run against a connected board",
)

PROXY = REPO / "tools" / "osm_dev" / "ble_tcp_proxy.py"
BRIDGE = REPO / "companion-app" / "run_local.py"
SHOT_DIR = os.environ.get("OSM_SCREENSHOT_DIR")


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


def _wait_port(port: int, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _port_open(port):
            return True
        time.sleep(0.1)
    return False


def _wait_bridge(web_port: int, want_ports: set[int],
                 timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{web_port}/api/devices",
                    timeout=1) as resp:
                data = __import__("json").loads(resp.read().decode())
            ports = {d["port"] for d in data.get("devices", [])}
            if want_ports.issubset(ports):
                return
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"web bridge did not list virtual simulator ports {want_ports}")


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


def _screenshot(page, name: str) -> None:
    if SHOT_DIR:
        Path(SHOT_DIR).mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(Path(SHOT_DIR) / name), full_page=True)


def _encrypt_from_peer(plaintext: str, peer_sk: bytes, osm_pub: bytes) -> str:
    nonce = nacl.bindings.randombytes(24)
    ct = nacl.bindings.crypto_box(plaintext.encode(), nonce, osm_pub, peer_sk)
    return base64.b64encode(nonce + ct).decode()


def test_hardware_companion_webapp_e2e():
    pin = os.environ.get("OSM_HW_PIN", "123456")
    ble_name = os.environ.get("OSM_BLE_NAME", "OSM-F3BC")
    work = Path(tempfile.mkdtemp(prefix="osm_hw_web_"))
    proxy_log = work / "proxy.log"
    bridge_log = work / "bridge.log"
    proxy = bridge = None
    browser = None
    ui = wait_for_console(os.environ.get("OSM_PORT"), timeout=25.0,
                          ready_timeout=15.0)
    try:
        lk = ui.lock_state()
        if lk["pin"] == 0:
            pytest.skip("hardware board has no PIN configured; run setup first")
        if lk["locked"]:
            ui.open_textarea("lock_pin_input")
            ui.type_text(pin)
            ui.tap_obj("unlock_btn", timeout=60.0)
        lk = ui.lock_state()
        assert lk["locked"] == 0 and lk["identity"] == 1, lk

        # Deterministic contact setup; add a synthetic established peer.
        try:
            ui.delete_contact("WebPeer")
        except RuntimeError:
            pass
        peer_sk = nacl.bindings.randombytes(32)
        peer_pk = nacl.bindings.crypto_scalarmult_base(peer_sk)
        ui.add_contact("WebPeer", 2, base64.b64encode(peer_pk).decode())
        osm_pub = base64.b64decode(ui.identity())

        # Start BLE -> virtual TCP simulator port bridge.
        vport = _pick_virtual_port()
        proxy_cmd = [
            sys.executable, str(PROXY), "--port", str(vport),
            "--name", ble_name,
        ]
        pf = open(proxy_log, "w", encoding="utf-8")
        proxy = subprocess.Popen(proxy_cmd, cwd=REPO, text=True,
                                 stdout=pf, stderr=subprocess.STDOUT)
        pf.close()
        if not _wait_port(vport, timeout=25.0):
            raise AssertionError(
                f"BLE proxy did not become ready:\n{_tail(proxy_log)}")
        if proxy.poll() is not None:
            raise AssertionError(f"BLE proxy exited:\n{_tail(proxy_log)}")

        # Start the localhost web bridge serving the static companion app.
        web_port = _free_port()
        bf = open(bridge_log, "w", encoding="utf-8")
        bridge = subprocess.Popen(
            [sys.executable, str(BRIDGE), "--port", str(web_port), "--no-open"],
            cwd=REPO, text=True, stdout=bf, stderr=subprocess.STDOUT,
        )
        bf.close()
        _wait_bridge(web_port, {vport})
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
            page.set_default_timeout(8000)
            errors: list[str] = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(url)
            page.wait_for_function(
                "document.querySelectorAll('.sim-row').length >= 1",
                timeout=7000)
            row = page.locator(f".sim-row:has-text(':{vport}')")
            assert row.count() == 1, f"virtual hardware row missing for :{vport}"
            assert page.locator("#mode-pill").inner_text() == "Simulator bridge"
            row.locator("button").click()

            # Approve pairing on the real hardware touch UI.
            ui.wait_for(lambda: ui.find_rect("pair_approve_btn"),
                        timeout=10.0, desc="hardware pairing prompt")
            ui.tap_obj("pair_approve_btn")
            page.wait_for_selector(".device-item.selected", timeout=7000)
            page.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Connected'",
                timeout=7000)
            dev_id = page.locator("#dev-id").inner_text().strip()
            assert re.search(r"OSM-[0-9A-F]{12}", dev_id), dev_id
            dev_name = page.locator("#dev-name").inner_text().strip()
            assert dev_name, "device name empty"
            lk = ui.lock_state()
            assert lk["hosts"] >= 1 and lk["connected_hosts"] >= 1, lk
            _screenshot(page, "hwweb_01_connected.png")

            # Hardware diagnostics rendered in the browser.
            page.locator("#tab-device").click()
            page.wait_for_selector("#diag-content:not(.hidden)", timeout=6000)
            diag_upper = page.locator("#panel-device").inner_text().upper()
            assert f"V{APP_VERSION}" in diag_upper, diag_upper[:300]
            assert "INTERNAL HEAP" in diag_upper
            assert "PSRAM" in diag_upper and "NOT PRESENT" not in diag_upper
            assert "FLASH — STORAGE" in diag_upper
            assert "MICROSD" in diag_upper
            assert "BATTERY" in diag_upper
            sd_resp = ui.cmd("CMD:SD")
            if "mounted=1" in sd_resp:
                sd_title = page.locator("#sd-chip").get_attribute("title") or ""
                assert "microSD mounted" in sd_title and "free of" in sd_title, sd_title
            else:
                sd_classes = page.locator("#sd-chip").get_attribute("class") or ""
                assert "hidden" in sd_classes, (sd_resp, sd_classes)
            _screenshot(page, "hwweb_02_diagnostics.png")

            # Authenticator: provision a TOTP entry over authenticated BLE
            # from the Companion App, verify live code on the hardware UI,
            # then delete it via the device UI.
            page.locator("#tab-totp").click()
            totp_uri = ("otpauth://totp/OSM%20QA:webuser%40example.com"
                        "?secret=JBSWY3DPEHPK3PXP&issuer=OSM%20QA"
                        "&algorithm=SHA256&digits=8&period=30")
            page.locator("#totp-input").fill(totp_uri)
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=4000)
            assert page.locator("#totp-preview-name").inner_text() == \
                "OSM QA: webuser@example.com"
            assert page.locator("#totp-preview-algorithm").inner_text() == "SHA256"
            assert page.locator("#totp-preview-digits").inner_text() == "8"
            page.locator("#totp-send-btn").click()
            page.wait_for_function(
                "document.getElementById('totp-status').textContent.includes('Saved on device (entry #')",
                timeout=7000)
            _screenshot(page, "hwweb_06_totp_saved.png")

            if ui.ui_state()["screen"] != "HOME":
                ui.swipe(160, 470, 160, 300, steps=10, step_ms=10)
                ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME",
                            timeout=5.0, desc="HOME before Authenticator")
            ui.tap_obj("home_app_auth")
            ui.wait_for(lambda: ui.ui_state()["screen"] == "TOTP",
                        timeout=5.0, desc="hardware TOTP screen")
            assert ui.text("totp_entry_name:1").startswith("OSM QA: webuser")
            assert ui.text("totp_entry_meta:1").startswith("OSM QA - webuser")
            def totp_code_matches():
                code = ui.text("totp_entry_code:1")
                if len(code) != 8 or not code.isdigit():
                    return False
                now = int(time.time())
                allowed = {
                    expected_totp("JBSWY3DPEHPK3PXP", now + delta,
                                  digits=8, period=30, algorithm="SHA256")
                    for delta in (-2, -1, 0, 1, 2)
                }
                return code in allowed
            ui.wait_for(totp_code_matches, timeout=6.0,
                        desc="live on-device TOTP code matching downloaded entry")
            ui.tap_obj("totp_entry_row:1")
            ui.wait_for(lambda: ui.ui_state()["screen"] == "TOTP_ENTRY",
                        timeout=5.0, desc="hardware TOTP entry")
            assert ui.text("totp_entry_title").startswith("OSM QA: webuser")
            assert ui.text("totp_meta") == "SHA256 - 8 digits - 30 s"
            ui.tap_obj("totp_edit_btn")
            ui.tap_obj("totp_delete_entry_btn")
            assert ui.ui_state()["modals"] == "1"
            ui.tap_obj("totp_delete_confirm_btn")
            ui.wait_for(lambda: ui.ui_state()["screen"] == "TOTP",
                        timeout=5.0, desc="TOTP list after delete")
            assert ui.find_rect("totp_empty")
            ui.tap_obj("back_btn")
            ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME",
                        timeout=5.0, desc="HOME after TOTP delete")

            # Device -> webapp queue with recipient metadata + clipboard copy.
            page.locator("#tab-queue").click()
            ui.send_message("WebPeer", "hardware to webapp")
            card = page.locator(".queue-card", has_text="For WebPeer")
            card.wait_for(timeout=6000)
            assert "For WebPeer" in card.locator(".recipient-pill").inner_text()
            cipher_text = card.locator(".cipher-box").inner_text()
            assert cipher_text.startswith("OSM:MSG:"), cipher_text[:80]
            assert "hardware to webapp" not in cipher_text
            card.locator("button:has-text('Copy')").click()
            card.locator("button:has-text('Copied')").wait_for(timeout=3000)
            clipboard = page.evaluate("navigator.clipboard.readText()")
            assert clipboard == cipher_text
            _screenshot(page, "hwweb_03_queue.png")

            # Webapp -> hardware encrypted message decrypts + ACKs.
            plaintext = "hardware web message"
            ciphertext = _encrypt_from_peer(plaintext, peer_sk, osm_pub)
            page.locator("#tab-send").click()
            page.locator("#paste-input").fill(ciphertext)
            page.locator("#send-btn").click()
            ui.wait_for(lambda: ui.recv_count("WebPeer") >= 1, timeout=10.0,
                        desc="hardware decrypts webapp message")
            page.wait_for_selector("#outbox-section.hidden", state="attached",
                                   timeout=5000)
            assert "hardware web message" not in ciphertext
            _screenshot(page, "hwweb_04_send.png")

            # Unpair from the webapp removes the pairing on hardware.
            page.locator("#tab-device").click()
            page.locator("#unpair-btn").click()
            page.wait_for_selector(".modal-overlay")
            page.locator(".modal-card button:has-text('Unpair device')").click()
            page.wait_for_function(
                "document.querySelectorAll('.device-item').length === 0",
                timeout=7000)
            ui.wait_for(lambda: ui.lock_state()["hosts"] == 0, timeout=6.0,
                        desc="hardware host removed by webapp unpair")

            # Locked hardware is unreachable: BLE stops, SD unmounts, the live
            # browser connection drops, and a new pair attempt cannot reach it.
            ui.delete_contact("WebPeer")
            ble_before = ui.cmd("CMD:BLE_STATE")
            assert "running=1" in ble_before and "link=1" in ble_before, ble_before
            log_before = proxy_log.read_text(errors="replace")
            disconnects_before = log_before.count("BLE disconnected")
            assert disconnects_before == 0 or log_before.rstrip().endswith(
                "BLE connected:"), log_before
            ui.lock_device()
            lk = ui.lock_state()
            assert lk["locked"] == 1 and lk.get("transport") == 0, lk
            assert lk.get("sd") == 0, lk
            ble_state = ui.cmd("CMD:BLE_STATE")
            assert "running=0" in ble_state and "transport=0" in ble_state, ble_state
            state_resp = ui.cmd("CMD:STATE")
            assert "sd_mounted=0" in state_resp, state_resp
            deadline = time.time() + 20.0
            while time.time() < deadline:
                try:
                    log_now = proxy_log.read_text(errors="replace")
                    if log_now.count("BLE disconnected") > disconnects_before:
                        break
                except OSError:
                    pass
                time.sleep(0.2)
            else:
                raise AssertionError(
                    f"BLE did not disconnect on lock:\n{_tail(proxy_log)}")
            # The browser session was dropped by the proxy when BLE stopped;
            # the unpaired device list is already empty, so retry pairing.
            page.wait_for_function(
                "document.querySelectorAll('.device-item').length === 0",
                timeout=4000)
            assert not ui.find_rect("pair_approve_btn"), \
                "locked hardware exposed a pairing prompt"
            page.locator(f".sim-row:has-text(':{vport}') button").click()
            page.wait_for_function(
                "() => { const t = document.getElementById('toast').textContent.toLowerCase();"
                " return t.includes('unlock') || t.includes('connection'); }",
                timeout=8000)
            toast = page.locator("#toast").inner_text()
            assert "unlock" in toast.lower() or "connection" in toast.lower(), toast
            page.wait_for_selector(".modal-overlay", state="detached",
                                   timeout=4000)
            assert not ui.find_rect("pair_approve_btn")
            _screenshot(page, "hwweb_05_locked_unreachable.png")
            assert not errors, f"page errors: {errors}"
            browser.close()
            browser = None
    finally:
        try:
            shutil.rmtree(work, ignore_errors=True)
        except Exception:
            pass
        if browser:
            try:
                browser.close()
            except Exception:
                pass
        _stop(bridge)
        _stop(proxy)
        if ui:
            try:
                lk = ui.lock_state()
                if lk.get("pin") and lk.get("identity") and not lk.get("locked"):
                    try:
                        ui.delete_contact("WebPeer")
                    except Exception:
                        pass
            except Exception:
                pass
            ui.close()
