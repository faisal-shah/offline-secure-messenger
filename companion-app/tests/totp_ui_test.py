#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "playwright",
#     "cryptography",
#     "pillow",
# ]
# ///
"""Playwright Companion UI test for Authenticator provisioning: URI/Base32
preview, QR image pick/drop/paste decode (vendored jsQR), encrypted send to a
live simulator over the local bridge, locked denial, and device verification."""
import base64
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from osm_touch_helpers import (  # noqa: E402
    free_port, open_settings_app, start_ready, unlock_via_ui,
)
from totp_test_helpers import totp_state  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

SHOTS = Path(os.environ.get("OSM_SCREENSHOT_DIR", str(ROOT / "tests" / "screenshots")))
BRIDGE = ROOT / "companion-app" / "run_local.py"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def pick_sim_port():
    for p in range(19200, 19210):
        s = socket.socket()
        s.settimeout(0.05)
        try:
            if s.connect_ex(("127.0.0.1", p)) != 0:
                return p
        finally:
            s.close()
    raise RuntimeError("no free simulator port in 19200-19209")


def wait_bridge(web_port, want_port, timeout=8):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{web_port}/api/devices", timeout=1) as r:
                data = __import__("json").loads(r.read().decode())
            ports = {d["port"] for d in data.get("devices", [])}
            if want_port in ports:
                return
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError("local bridge did not see simulator")


def wait_text(page, selector, text, timeout=8000):
    page.wait_for_function(
        "([sel, txt]) => { const n = document.querySelector(sel);"
        " return n && n.textContent.includes(txt); }",
        arg=[selector, text], timeout=timeout)


def preview_hidden(page):
    return page.locator("#totp-preview.hidden").count() == 1


def main():
    SHOTS.mkdir(parents=True, exist_ok=True)
    work = tempfile.mkdtemp(prefix="osm_totp_web_")
    port = pick_sim_port()
    web_port = free_port()
    sim = None
    bridge = None
    browser = None
    page_errors = []
    old_sd = os.environ.get("OSM_SD_DISABLE")
    os.environ["OSM_SD_DISABLE"] = "1"
    try:
        sim = start_ready("Alice", work_dir=work, port=port, auto_pair=False)
        bridge = subprocess.Popen(
            [sys.executable, str(BRIDGE), "--port", str(web_port), "--no-open"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        wait_bridge(web_port, port)
        url = f"http://127.0.0.1:{web_port}/"
        with sync_playwright() as pw:
            chrome = shutil.which("google-chrome") or shutil.which("chromium")
            launch_args = {"headless": True}
            if chrome:
                launch_args["executable_path"] = chrome
            browser = pw.chromium.launch(**launch_args)
            ctx = browser.new_context(viewport={"width": 1320, "height": 900})
            ctx.grant_permissions(
                ["clipboard-read", "clipboard-write"], origin=url.rstrip("/"))
            page = ctx.new_page()
            page.on("pageerror", lambda e: page_errors.append(str(e)))
            page.goto(url)
            page.wait_for_function(
                "document.querySelectorAll('.sim-row').length >= 1", timeout=6000)

            # Pair the simulator through the device touchscreen approval.
            page.locator(".sim-row button").first.click()
            sim.wait_for(lambda: sim.find("pair_approve_btn", name_only=True),
                         desc="pair prompt")
            sim.tap_obj("pair_approve_btn")
            page.wait_for_selector(".device-item.selected", timeout=5000)
            page.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Connected'",
                timeout=5000)
            assert page.locator("#dev-state").inner_text() == "Connected"

            # Authenticator tab initial state.
            page.locator("#tab-totp").click()
            assert page.locator("#panel-totp").is_visible()
            assert preview_hidden(page)
            assert page.locator("#totp-send-btn").is_disabled()
            page.screenshot(path=str(SHOTS / "totp_web_01_empty.png"))

            # Invalid HOTP URI rejected with clear message, no preview.
            hotp = ("otpauth://hotp/ACME:alice?secret=JBSWY3DPEHPK3PXP"
                    "&counter=1")
            page.locator("#totp-input").fill(hotp)
            wait_text(page, "#totp-error", "HOTP is not supported")
            assert preview_hidden(page)
            assert page.locator("#totp-send-btn").is_disabled()
            page.locator("#totp-input").fill("")
            page.wait_for_function(
                "document.getElementById('totp-error').classList.contains('hidden')")
            assert preview_hidden(page)

            # 1) Paste otpauth URI with percent-escaped label/issuer + params.
            uri = ("otpauth://totp/ACME%20Co:alice%2Bops%40example.com"
                   "?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co"
                   "&algorithm=SHA256&digits=8&period=60")
            page.locator("#totp-input").fill(uri)
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            assert page.locator("#totp-preview-name").inner_text() == \
                "ACME Co: alice+ops@example.com"
            assert page.locator("#totp-preview-issuer").inner_text() == "ACME Co"
            assert page.locator("#totp-preview-account").inner_text() == \
                "alice+ops@example.com"
            assert page.locator("#totp-preview-algorithm").inner_text() == "SHA256"
            assert page.locator("#totp-preview-digits").inner_text() == "8"
            assert page.locator("#totp-preview-period").inner_text() == "60 s"
            masked = page.locator("#totp-preview-secret").inner_text()
            assert "JBSWY3DPEHPK3PXP" not in masked and "•" in masked
            assert not page.locator("#totp-send-btn").is_disabled()
            page.screenshot(path=str(SHOTS / "totp_web_02_uri_preview.png"))
            page.locator("#totp-send-btn").click()
            wait_text(page, "#totp-status", "Saved on device (entry #1).")
            assert totp_state(sim)["entries"] == 1
            page.screenshot(path=str(SHOTS / "totp_web_03_uri_sent.png"))
            print("PASS: pasted otpauth URI encrypted provisioning")

            # 2) Raw Base32 secret with optional metadata and defaults.
            page.locator("#totp-input").fill("")
            page.locator("#totp-name-input").fill("Cloud Prod")
            page.locator("#totp-issuer-input").fill("Ops")
            page.locator("#totp-account-input").fill("bob@example.com")
            page.locator("#totp-algorithm-select").select_option("SHA512")
            page.locator("#totp-digits-select").select_option("7")
            page.locator("#totp-period-input").fill("45")
            page.locator("#totp-input").fill("gezd gnbv gy3t qojq")
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            assert page.locator("#totp-preview-name").inner_text() == "Cloud Prod"
            assert page.locator("#totp-preview-issuer").inner_text() == "Ops"
            assert page.locator("#totp-preview-account").inner_text() == \
                "bob@example.com"
            assert page.locator("#totp-preview-algorithm").inner_text() == "SHA512"
            assert page.locator("#totp-preview-digits").inner_text() == "7"
            assert page.locator("#totp-preview-period").inner_text() == "45 s"
            assert "GEZDGNBVGY3TQOJQ" not in page.locator("#totp-preview-secret").inner_text()
            page.screenshot(path=str(SHOTS / "totp_web_04_base32_preview.png"))
            page.locator("#totp-send-btn").click()
            wait_text(page, "#totp-status", "Saved on device (entry #2).")
            assert totp_state(sim)["entries"] == 2
            print("PASS: raw Base32 with optional fields provisioning")

            # 3) Pick a QR image file (generated fixture).
            page.locator("#totp-input").fill("")
            page.locator("#totp-qr-input").set_input_files(
                str(FIXTURES / "totp_qr_sha256.png"))
            wait_text(page, "#totp-qr-status", "QR decoded")
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            assert page.locator("#totp-input").input_value().startswith(
                "otpauth://totp/Cloud%20Ops:bob%40example.com?")
            assert page.locator("#totp-preview-name").inner_text() == \
                "Cloud Ops: bob@example.com"
            assert page.locator("#totp-preview-issuer").inner_text() == "Cloud Ops"
            assert page.locator("#totp-preview-algorithm").inner_text() == "SHA256"
            assert page.locator("#totp-preview-digits").inner_text() == "8"
            assert page.locator("#totp-preview-period").inner_text() == "60 s"
            page.screenshot(path=str(SHOTS / "totp_web_05_qr_picked.png"))
            page.locator("#totp-send-btn").click()
            wait_text(page, "#totp-status", "Saved on device (entry #3).")
            assert totp_state(sim)["entries"] == 3
            print("PASS: QR image pick/decode/provision")

            # Black-on-transparent QR PNG must decode as well (composited on
            # white before jsQR reads RGB bytes).
            page.locator("#totp-input").fill("")
            page.locator("#totp-qr-input").set_input_files(
                str(FIXTURES / "totp_qr_transparent.png"))
            wait_text(page, "#totp-qr-status", "QR decoded")
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            assert page.locator("#totp-preview-name").inner_text() == \
                "Cloud Ops: bob@example.com"
            print("PASS: transparent QR image decodes")

            def dispatch_image_event(event_type, fixture_name, target_selector="document"):
                b64 = base64.b64encode((FIXTURES / fixture_name).read_bytes()).decode()
                page.evaluate(
                    """([b64, targetSel, evType]) => {
                      const bin = atob(b64);
                      const bytes = new Uint8Array(bin.length);
                      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                      const file = new File([bytes], "qr.png", { type: "image/png" });
                      const dt = new DataTransfer();
                      dt.items.add(file);
                      const target = targetSel === "document"
                        ? document : document.querySelector(targetSel);
                      if (evType === "drop") {
                        target.dispatchEvent(new DragEvent("drop", {
                          bubbles: true, cancelable: true, dataTransfer: dt }));
                      } else {
                        const ev = new Event("paste", { bubbles: true, cancelable: true });
                        Object.defineProperty(ev, "clipboardData", { value: dt });
                        target.dispatchEvent(ev);
                      }
                    }""",
                    [b64, target_selector, event_type])

            # 4) Drop a QR image on the drop zone.
            page.locator("#totp-input").fill("")
            dispatch_image_event("drop", "totp_qr_sha1.png", "#totp-drop")
            wait_text(page, "#totp-qr-status", "QR decoded")
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            assert page.locator("#totp-preview-name").inner_text() == \
                "ACME Co: alice+ops@example.com"
            page.screenshot(path=str(SHOTS / "totp_web_06_qr_dropped.png"))

            # Dropping an image outside the highlighted zone is still handled
            # by the app instead of letting the browser navigate to the file.
            page.locator("#totp-input").fill("")
            page.locator("#totp-qr-status").evaluate(
                "n => { n.textContent = ''; }")
            dispatch_image_event("drop", "totp_qr_sha256.png", "document")
            wait_text(page, "#totp-qr-status", "QR decoded")
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            assert page.locator("#totp-preview-name").inner_text() == \
                "Cloud Ops: bob@example.com"

            # 5) Paste a QR image from the clipboard (synthetic ClipboardEvent).
            page.locator("#totp-input").fill("")
            dispatch_image_event("paste", "totp_qr_sha256.png")
            wait_text(page, "#totp-qr-status", "QR decoded")
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            assert page.locator("#totp-preview-name").inner_text() == \
                "Cloud Ops: bob@example.com"
            print("PASS: QR image drop and paste decode")

            # 5b) A failed QR decode after a valid preview leaves the old
            # input/preview active but says so explicitly (no silent swap).
            page.locator("#totp-input").fill("JBSWY3DPEHPK3PXP")
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            old_input = page.locator("#totp-input").input_value()
            old_name = page.locator("#totp-preview-name").inner_text()
            page.locator("#totp-qr-input").set_input_files(
                str(FIXTURES / "totp_not_qr.png"))
            wait_text(page, "#totp-qr-status", "Existing input was left unchanged")
            assert page.locator("#totp-input").input_value() == old_input
            assert page.locator("#totp-preview-name").inner_text() == old_name
            assert page.locator("#totp-preview").is_visible()

            # 5b2) A decoded QR with invalid TOTP content also leaves the
            # existing valid input/preview untouched and reports why.
            page.locator("#totp-qr-input").set_input_files(
                str(FIXTURES / "totp_qr_invalid_hotp.png"))
            wait_text(page, "#totp-qr-status", "Existing input was left unchanged")
            assert "HOTP is not supported" in page.locator("#totp-qr-status").inner_text()
            assert page.locator("#totp-input").input_value() == old_input
            assert page.locator("#totp-preview-name").inner_text() == old_name
            assert page.locator("#totp-preview").is_visible()

            # 5c) Rapid back-to-back QR selections: the last started decode
            # wins; an earlier slow decode cannot overwrite the newer preview.
            page.locator("#totp-input").fill("")
            page.wait_for_selector("#totp-preview.hidden", state="attached",
                                   timeout=3000)
            page.locator("#totp-qr-input").set_input_files(
                str(FIXTURES / "totp_qr_sha1.png"))
            page.locator("#totp-qr-input").set_input_files(
                str(FIXTURES / "totp_qr_sha256.png"))
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            page.wait_for_function(
                "document.getElementById('totp-preview-name').textContent"
                " === 'Cloud Ops: bob@example.com'", timeout=4000)
            wait_text(page, "#totp-qr-status", "QR decoded")
            assert page.locator("#totp-preview-name").inner_text() == \
                "Cloud Ops: bob@example.com"
            print("PASS: QR failure semantics and decode race ordering")

            # Invalid QR content and non-QR images show clear errors.
            page.locator("#totp-input").fill("")
            page.locator("#totp-qr-input").set_input_files(
                str(FIXTURES / "totp_qr_invalid_hotp.png"))
            wait_text(page, "#totp-qr-status", "HOTP is not supported")
            assert preview_hidden(page)
            wait_text(page, "#totp-error", "HOTP is not supported")
            assert page.locator("#totp-send-btn").is_disabled()
            page.locator("#totp-input").fill("")
            page.locator("#totp-qr-input").set_input_files(
                str(FIXTURES / "totp_not_qr.png"))
            wait_text(page, "#totp-qr-status", "No QR code found")
            assert preview_hidden(page)
            assert page.locator("#totp-send-btn").is_disabled()
            page.screenshot(path=str(SHOTS / "totp_web_07_qr_invalid.png"))
            print("PASS: invalid/non-QR image feedback")

            # 6) Locking makes the device unreachable: the live connection
            # drops, the UI shows offline/unlock guidance and disables send.
            page.locator("#totp-qr-status").evaluate(
                "n => { n.textContent = ''; n.style.color = ''; }")
            page.locator("#totp-input").fill("JBSWY3DPEHPK3PXP")
            page.locator("#totp-name-input").fill("Locked Test")
            page.locator("#totp-issuer-input").fill("VaultCo")
            page.locator("#totp-account-input").fill("locked@example.com")
            page.locator("#totp-algorithm-select").select_option("SHA1")
            page.locator("#totp-digits-select").select_option("6")
            page.locator("#totp-period-input").fill("30")
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            assert page.locator("#totp-preview-name").inner_text() == "Locked Test"
            assert sim.cmd("CMD:LOCK") == ["CMD:OK:lock"]
            assert totp_state(sim) == {"entries": 0, "locked": True, "vault": False}
            page.wait_for_function(
                "document.getElementById('dev-state').textContent !== 'Connected'",
                timeout=5000)
            wait_text(page, "#totp-status", "Unlock the OSM device")
            assert page.locator("#totp-send-btn").is_disabled()
            page.screenshot(path=str(SHOTS / "totp_web_08_locked_unreachable.png"))
            unlock_via_ui(sim)
            assert totp_state(sim) == {"entries": 3, "locked": False, "vault": True}
            page.locator("#dev-connect-btn").click()
            page.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Connected'",
                timeout=5000)
            page.locator("#totp-send-btn").click()
            wait_text(page, "#totp-status", "Saved on device (entry #4).")
            assert totp_state(sim)["entries"] == 4
            print("PASS: locked-device unreachable, unlock reconnect and ACK")

            # Intentional Disconnect must not surface lock/unlock error text in
            # the Authenticator status, and reconnecting clears old status.
            page.locator("#dev-connect-btn").click()
            page.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Offline'",
                timeout=5000)
            assert page.locator("#totp-status").inner_text() == ""
            assert "Unlock the OSM device" not in \
                page.locator("#panel-totp").inner_text()
            page.locator("#dev-connect-btn").click()
            page.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Connected'",
                timeout=5000)
            assert page.locator("#totp-status").inner_text() == ""

            # Unpairing and re-pairing the same device must not bring back a
            # stale per-device Authenticator status message.
            page.locator("#tab-device").click()
            page.locator("#unpair-btn").click()
            page.locator(".modal-card button:has-text('Unpair device')").click()
            page.wait_for_function(
                "document.querySelectorAll('.device-item').length === 0",
                timeout=5000)
            page.locator(".sim-row button").first.click()
            sim.wait_for(lambda: sim.find("pair_approve_btn", name_only=True),
                         desc="re-pair prompt after unpair")
            sim.tap_obj("pair_approve_btn")
            page.wait_for_selector(".device-item.selected", timeout=5000)
            page.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Connected'",
                timeout=5000)
            page.locator("#tab-totp").click()
            assert page.locator("#totp-status").inner_text() == ""
            print("PASS: intentional disconnect and unpair clear stale TOTP status")

            # Disconnecting while a provisioning send is still awaiting the
            # device response must keep the status clear: the rejected pending
            # promise must not write "Connection lost..." or an error toast
            # after the parent already handled the intentional disconnect.
            page.locator("#totp-input").fill("JBSWY3DPEHPK3PXP")
            page.locator("#totp-name-input").fill("Pending Test")
            page.locator("#totp-qr-status").evaluate(
                "n => { n.textContent = ''; n.style.color = ''; }")
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            old_input = page.locator("#totp-input").input_value()
            old_preview = page.locator("#totp-preview-name").inner_text()
            # Blur the edited fields before starting the decode so clicking Send
            # cannot emit a native change event that legitimately cancels it.
            page.evaluate("() => document.activeElement?.blur()")
            # Hold a QR decode in flight until a send is pending: the late
            # decode must not mutate the locked form or replace the preview.
            page.evaluate("""() => {
              window.__origCreateImageBitmap = window.createImageBitmap;
              window.__qrGate = new Promise((resolve) => {
                window.__releaseQrDecode = resolve;
              });
              window.createImageBitmap = (file, ...args) =>
                window.__qrGate.then(() =>
                  window.__origCreateImageBitmap(file, ...args));
            }""")
            page.locator("#totp-qr-input").set_input_files(
                str(FIXTURES / "totp_qr_sha1.png"))
            wait_text(page, "#totp-qr-status", "Decoding QR image")
            os.kill(sim.p.pid, signal.SIGSTOP)
            try:
                page.locator("#totp-send-btn").click()
                wait_text(page, "#totp-status", "Encrypting and sending")
                page.wait_for_function(
                    "document.querySelector('#totp-send-btn').textContent"
                    ".includes('Sending')", timeout=5000)
                for sel in (
                    "#totp-input", "#totp-name-input", "#totp-issuer-input",
                    "#totp-account-input", "#totp-algorithm-select",
                    "#totp-digits-select", "#totp-period-input",
                    "#totp-qr-input",
                ):
                    assert page.locator(sel).is_disabled(), sel
                assert page.locator("#totp-drop").get_attribute(
                    "aria-disabled") == "true"
                page.evaluate("window.__releaseQrDecode()")
                wait_text(page, "#totp-qr-status",
                          "QR scan ignored while sending.")
                assert page.locator("#totp-input").input_value() == old_input
                assert page.locator("#totp-preview-name").inner_text() == \
                    old_preview
                time.sleep(0.25)
                page.locator("#dev-connect-btn").click()
                page.wait_for_function(
                    "document.getElementById('dev-state').textContent"
                    " === 'Offline'", timeout=5000)
                page.wait_for_function(
                    "!document.getElementById('totp-input').disabled",
                    timeout=3000)
                for sel in (
                    "#totp-input", "#totp-name-input", "#totp-issuer-input",
                    "#totp-account-input", "#totp-algorithm-select",
                    "#totp-digits-select", "#totp-period-input",
                ):
                    assert not page.locator(sel).is_disabled(), sel
                assert page.locator("#totp-drop").get_attribute(
                    "aria-disabled") == "false"
                time.sleep(0.25)
                assert page.locator("#totp-status").inner_text() == ""
                assert "Connection lost" not in \
                    page.locator("#toast").inner_text()
            finally:
                os.kill(sim.p.pid, signal.SIGCONT)
                page.evaluate("""() => {
                  if (window.__origCreateImageBitmap) {
                    window.createImageBitmap = window.__origCreateImageBitmap;
                    delete window.__origCreateImageBitmap;
                    delete window.__releaseQrDecode;
                    delete window.__qrGate;
                  }
                }""")
            print("PASS: pending TOTP disconnect keeps state clear")

            # Confirm the provisioned entries actually appear on the device UI.
            open_settings_app(sim)
            sim.tap_obj("hosts_tab_device")
            sim.tap_obj_scroll("totp_btn")
            assert sim.ui_state()["screen"] == "TOTP"
            names = sim.cmd("CMD:TEXT:totp_entry_name:1")
            assert names and names[0].startswith("CMD:TEXT:")
            sim.screenshot("totp_web_device_entries")
            assert page_errors == [], page_errors
            print("TOTP WEB UI TEST PASSED")
            browser.close()
            browser = None
    finally:
        if browser:
            try:
                browser.close()
            except Exception:
                pass
        if bridge:
            bridge.terminate()
            try:
                bridge.wait(timeout=3)
            except subprocess.TimeoutExpired:
                bridge.kill()
                bridge.wait()
        if sim:
            sim.cleanup()
        if old_sd is None:
            os.environ.pop("OSM_SD_DISABLE", None)
        else:
            os.environ["OSM_SD_DISABLE"] = old_sd
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
