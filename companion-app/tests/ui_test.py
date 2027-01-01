#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "playwright",
#     "pynacl",
#     "pillow",
# ]
# ///
"""Browser UI E2E test for the static Companion web app against real OSM
simulators through companion-app/run_local.py.

Run:
    SDL_VIDEODRIVER=dummy uv run --with playwright --with pynacl --with pillow \\
        --no-project python companion-app/tests/ui_test.py
"""
import base64
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))

from osm_touch_helpers import (  # noqa: E402
    encrypt_from_peer, free_port, make_peer_keys, osm_pubkey, start_ready,
    unlock_via_ui,
)
from playwright.sync_api import sync_playwright  # noqa: E402
import osm_dev.fw_pack as fw_pack  # noqa: E402
from totp_test_helpers import totp_state  # noqa: E402

SHOTS = Path(os.environ.get("OSM_SCREENSHOT_DIR", str(ROOT / "tests" / "screenshots")))
BRIDGE = ROOT / "companion-app" / "run_local.py"
APP_VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
APP_SECURE_VERSION = fw_pack._read_security_version()


def pick_sim_ports(count=2):
    ports = []
    for p in range(19200, 19210):
        if len(ports) >= count:
            break
        s = socket.socket()
        s.settimeout(0.05)
        try:
            if s.connect_ex(("127.0.0.1", p)) != 0:
                ports.append(p)
        finally:
            s.close()
    assert len(ports) == count, f"need {count} free simulator ports in 19200-19209"
    return ports


def assert_eq(actual, expected, msg=""):
    assert actual == expected, f"{msg}: expected {expected!r}, got {actual!r}"


def wait_bridge(web_port, want_ports, timeout=8):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{web_port}/api/devices", timeout=1) as r:
                data = __import__("json").loads(r.read().decode())
            ports = {d["port"] for d in data.get("devices", [])}
            if set(want_ports).issubset(ports):
                return
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError("local bridge did not see simulators")


def install_mock_serial(ctx, sim_port):
    """Expose a Web Serial port backed by the local bridge for sim_port. The
    mock port applies the real firmware USB-CDC framing on both directions so
    WebSerialLink and the app's USB pairing/reconnect paths run end to end."""
    script = """(simPort => {
      class MockSerialPort {
        constructor() {
          this.readable = null;
          this.writable = null;
          this._session = null;
          this._seq = 0;
          this._closed = true;
          this._portOpen = false;
          this._controller = null;
          this._pollAbort = null;
        }
        getInfo() { return { usbVendorId: 0x303A, usbProductId: 0x8053 }; }
        async open() {
          if (this._portOpen)
            throw new DOMException('The port is already open.', 'InvalidStateError');
          this._portOpen = true;
          let res;
          try {
            res = await fetch('/api/connect', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ port: simPort }),
            });
            if (!res.ok)
              throw new DOMException('Failed to open serial port', 'NetworkError');
          } catch (e) {
            this._portOpen = false;
            throw e;
          }
          const data = await res.json();
          this._session = data.session;
          this._seq = 0;
          this._closed = false;
          this._controller = null;
          this.readable = new ReadableStream({
            start: (c) => { this._controller = c; },
            cancel: () => { this._closed = true; },
          });
          this.writable = new WritableStream({
            write: async (chunk) => {
              const bytes = chunk instanceof Uint8Array
                ? chunk : new Uint8Array(chunk);
              if (bytes.length < 6) throw new Error('short USB frame');
              const view = new DataView(bytes.buffer, bytes.byteOffset,
                                         bytes.byteLength);
              const len = view.getUint32(0, false);
              if (len === 0 || 6 + len > bytes.length)
                throw new Error('bad USB frame');
              const uuid = view.getUint16(4, false);
              const payload = bytes.subarray(6, 6 + len);
              let bin = '';
              for (const b of payload) bin += String.fromCharCode(b);
              const r = await fetch(`/api/session/${this._session}/send`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ data: btoa(bin), uuid }),
              });
              await r.arrayBuffer();
              if (!r.ok) throw new DOMException('USB write failed', 'NetworkError');
            },
            close: () => { this._closed = true; },
          });
          this._pollLoop();
        }
        async _pollLoop() {
          const session = this._session;
          this._pollAbort = new AbortController();
          while (!this._closed && this._session === session) {
            let data;
            try {
              const res = await fetch(
                `/api/session/${session}/poll?after=${this._seq}&timeout=8`,
                { cache: 'no-store', signal: this._pollAbort.signal });
              if (!res.ok) break;
              data = await res.json();
            } catch { break; }
            for (const evt of data.events || []) {
              if (typeof evt.seq !== 'number' || evt.seq <= this._seq) continue;
              this._seq = evt.seq;
              if (this._closed) return;
              const bin = atob(evt.data);
              const payload = new Uint8Array(bin.length);
              for (let i = 0; i < bin.length; i++) payload[i] = bin.charCodeAt(i);
              const frame = new Uint8Array(6 + payload.length);
              const view = new DataView(frame.buffer);
              view.setUint32(0, payload.length, false);
              view.setUint16(4, 0xFE02, false);
              frame.set(payload, 6);
              try { this._controller.enqueue(frame); } catch { return; }
            }
            if (data.closed || data.overflow) break;
          }
        }
        async close() {
          this._closed = true;
          this._portOpen = false;
          try { this._pollAbort?.abort(); } catch {}
          try { this._controller?.close(); } catch {}
          const session = this._session;
          this._session = null;
          if (session) {
            fetch(`/api/session/${session}/disconnect`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: '{}',
            }).then((r) => r.arrayBuffer()).catch(() => {});
          }
        }
      }
      const port = new MockSerialPort();
      Object.defineProperty(navigator, 'serial', {
        configurable: true,
        value: {
          requestPort: async () => port,
          getPorts: async () => [port],
        },
      });
    })(%d);""" % sim_port
    ctx.add_init_script(script)


def main():
    SHOTS.mkdir(parents=True, exist_ok=True)
    sim_a_dir = tempfile.mkdtemp(prefix="osm_web_a_")
    sim_b_dir = tempfile.mkdtemp(prefix="osm_web_b_")
    port_a, port_b = pick_sim_ports(2)
    web_port = free_port()
    sim_a = sim_b = None
    bridge = None
    browser = None
    page_errors = []
    old_batt = os.environ.get("OSM_BATTERY_PERCENT")
    os.environ["OSM_BATTERY_PERCENT"] = "67"
    old_sd = os.environ.get("OSM_SD_DISABLE")

    def screenshot(page, name):
        page.screenshot(path=str(SHOTS / name))

    try:
        sim_a = start_ready("Alice", work_dir=sim_a_dir, port=port_a, auto_pair=False)
        os.environ["OSM_SD_DISABLE"] = "1"
        old_ukey = os.environ.get("OSM_DIAG_UPDATE_KEY")
        try:
            os.environ["OSM_SD_DISABLE"] = "1"
            # Model a prod-key device in diagnostics so the UI can verify
            # cross-profile catalog package blocking on device switch.
            os.environ["OSM_DIAG_UPDATE_KEY"] = "prod"
            sim_b = start_ready("Bob", work_dir=sim_b_dir, port=port_b, auto_pair=False)
        finally:
            if old_ukey is None:
                os.environ.pop("OSM_DIAG_UPDATE_KEY", None)
            else:
                os.environ["OSM_DIAG_UPDATE_KEY"] = old_ukey
            if old_sd is None:
                os.environ.pop("OSM_SD_DISABLE", None)
            else:
                os.environ["OSM_SD_DISABLE"] = old_sd
        # Pending key exchange created before pairing must reach the web queue
        # once the host pairs (regression for back-to-back PAIR_OK2/OSM:KEY).
        sim_a.cmd("CMD:UI_ADD_CONTACT:PrePair")
        assert sim_a.state()["outbox"] >= 1
        bridge = subprocess.Popen(
            [sys.executable, str(BRIDGE), "--port", str(web_port), "--no-open"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        wait_bridge(web_port, [port_a, port_b])
        url = f"http://127.0.0.1:{web_port}/"

        with sync_playwright() as pw:
            chrome = shutil.which("google-chrome") or shutil.which("chromium")
            launch_args = {"headless": True}
            if chrome:
                launch_args["executable_path"] = chrome
            browser = pw.chromium.launch(**launch_args)
            ctx = browser.new_context(viewport={"width": 1280, "height": 840})
            ctx.grant_permissions(
                ["clipboard-read", "clipboard-write"], origin=url.rstrip("/"))
            page = ctx.new_page()
            page.on("pageerror", lambda e: page_errors.append(str(e)))
            page.goto(url)
            page.wait_for_function(
                "document.querySelectorAll('.sim-row').length >= 2", timeout=6000)
            assert_eq(page.locator("#mode-pill").inner_text(), "Simulator bridge")
            assert page.locator("#empty-state").is_visible()
            assert not page.locator("#unsupported-banner").is_visible()
            assert page.locator("#sd-chip.hidden").count() == 1
            assert_eq(page.locator(".sim-row").count(), 2)
            screenshot(page, "web_01_initial.png")
            print("PASS: initial page, bridge detection")

            # Overlapping bridge discovery responses must not let an older
            # response overwrite a newer device list.
            page.evaluate("""() => {
              window.__origBridgeFetch = window.fetch.bind(window);
              window.__bridgeCalls = 0;
              window.__bridgeSecondDone = false;
              window.__bridgeGate = new Promise((resolve) => {
                window.__releaseStaleBridge = resolve;
              });
              window.fetch = (url, opts) => {
                const u = String(url);
                if (u.endsWith('/api/devices')) {
                  const call = ++window.__bridgeCalls;
                  if (call === 1) {
                    return window.__bridgeGate.then(() =>
                      new Response(JSON.stringify({ devices: [] }), {
                        status: 200,
                        headers: { 'Content-Type': 'application/json' },
                      }));
                  }
                  return window.__origBridgeFetch(url, opts).then((res) => {
                    if (call >= 2) window.__bridgeSecondDone = true;
                    return res;
                  });
                }
                return window.__origBridgeFetch(url, opts);
              };
            }""")
            page.wait_for_function("window.__bridgeCalls >= 1", timeout=4000)
            page.wait_for_function(
                "window.__bridgeSecondDone === true", timeout=4000)
            assert page.locator("#sim-panel:not(.hidden)").count() == 1
            page.evaluate("window.__releaseStaleBridge()")
            page.wait_for_timeout(250)
            assert page.locator("#sim-panel:not(.hidden)").count() == 1
            assert_eq(page.locator(".sim-row").count(), 2)
            page.evaluate("""() => {
              window.fetch = window.__origBridgeFetch;
              delete window.__origBridgeFetch;
              delete window.__bridgeCalls;
              delete window.__bridgeSecondDone;
              delete window.__bridgeGate;
              delete window.__releaseStaleBridge;
            }""")
            print("PASS: stale bridge refresh ignored")

            # Pair simulator A through device UI approval
            page.locator(f".sim-row:has-text(':{port_a}') button").click()
            page.wait_for_selector(".modal-overlay .spinner", timeout=3000)
            assert "Approve the pairing request" in page.locator(".modal-card").inner_text()
            screenshot(page, "web_02_pairing_waiting.png")
            sim_a.wait_for(lambda: sim_a.find("pair_approve_btn", name_only=True),
                           desc="sim A pair prompt")
            sim_a.tap_obj("pair_approve_btn")
            page.wait_for_selector(".device-item.selected", timeout=5000)
            page.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Connected'",
                timeout=5000)
            assert_eq(page.locator("#dev-name").inner_text(), "Alice")
            assert sim_a.device_info()["id"] in page.locator("#dev-id").inner_text()
            st = sim_a.state()
            assert_eq(len(st["hosts"]), 1)
            assert_eq(st["hosts"][0]["name"], "Web App")
            # Queued OSM:KEY arrives after PAIR_OK2 and renders in the queue.
            kex_card = page.locator(".queue-card", has_text="Key exchange for PrePair")
            kex_card.wait_for(timeout=5000)
            assert kex_card.locator(".cipher-box").inner_text().startswith("OSM:KEY:")
            assert_eq(page.locator("#queue-count").inner_text(), "1")
            # Battery and microSD telemetry from diagnostics appear in top bar.
            page.wait_for_selector("#battery-chip:not(.hidden)", timeout=5000)
            assert_eq(page.locator("#battery-chip-text").inner_text(), "67%")
            page.wait_for_selector("#sd-chip:not(.hidden)", timeout=5000)
            sd_title = page.locator("#sd-chip").get_attribute("title") or ""
            assert "microSD mounted" in sd_title and "free of" in sd_title, sd_title
            screenshot(page, "web_03_device_connected.png")
            # Dismiss the KEX card and remove the pre-pair contact.
            kex_card.locator("button[title='Remove from queue']").click()
            page.wait_for_function(
                "document.querySelectorAll('.queue-card').length === 0", timeout=3000)
            sim_a.cmd("CMD:DELETE:PrePair")
            print("PASS: local bridge pairing with device approval")

            # Rename the browser host; validation errors keep the modal open
            page.locator("#host-settings-btn").click()
            page.wait_for_selector("#host-name-input")
            page.wait_for_function(
                "document.activeElement && document.activeElement.id === 'host-name-input'")
            page.locator("#host-name-input").fill('bad"name')
            page.locator(".modal-card button:has-text('Save name')").click()
            assert page.locator(".modal-overlay").count() == 1
            assert "without control characters" in page.locator(".modal-error").inner_text()
            assert_eq(page.locator("#host-name-chip").inner_text(), "Web App")
            # Keyboard focus is trapped in the dialog and restored on Escape.
            page.keyboard.press("Shift+Tab")
            assert_eq(page.evaluate(
                "document.activeElement && document.activeElement.textContent.trim()"),
                "Save name")
            page.keyboard.press("Escape")
            page.wait_for_selector(".modal-overlay", state="detached", timeout=2000)
            assert_eq(page.evaluate("document.activeElement.id"), "host-settings-btn")

            page.locator("#host-settings-btn").click()
            page.wait_for_selector("#host-name-input")
            page.locator("#host-name-input").fill("Desk Browser")
            page.locator(".modal-card button:has-text('Save name')").click()
            page.wait_for_selector(".modal-overlay", state="detached", timeout=2000)
            sim_a.wait_for(lambda: sim_a.state()["hosts"][0]["name"] == "Desk Browser",
                           desc="host rename on device")
            assert_eq(page.locator("#host-name-chip").inner_text(), "Desk Browser")
            assert "Desk Browser" in page.locator("#pairing-info").inner_text()

            # Device rename is broadcast to the web app
            sim_a.cmd("CMD:SET_NAME:Living Room")
            page.wait_for_function(
                "document.getElementById('dev-name').textContent === 'Living Room'",
                timeout=3000)
            assert "Living Room" in page.locator(".device-item.selected").inner_text()

            # Device message with recipient metadata appears in queue
            peer_sk, peer_pk = make_peer_keys()
            sim_a.cmd(f"CMD:ADD_CONTACT:Bob:2:{base64.b64encode(peer_pk).decode()}")
            sim_a.cmd("CMD:SEND:Bob:Hello from device")
            page.wait_for_selector(".queue-card", timeout=4000)
            assert "For Bob" in page.locator(".queue-card .recipient-pill").inner_text()
            cipher_text = page.locator(".queue-card .cipher-box").inner_text()
            assert cipher_text.startswith("OSM:MSG:")
            assert "Hello from device" not in cipher_text
            assert_eq(page.locator("#queue-count").inner_text(), "1")
            assert page.locator(".device-item.selected .queue-badge").is_visible()
            screenshot(page, "web_04_queue_item.png")

            # Copy to clipboard
            page.locator(".queue-card button:has-text('Copy')").click()
            page.wait_for_function(
                "document.querySelector('.queue-card .btn.primary span').textContent === 'Copied'",
                timeout=2000)
            clip = page.evaluate("navigator.clipboard.readText()")
            assert_eq(clip, cipher_text)
            print("PASS: queue recipient metadata + clipboard copy")

            # Browser acceptance/save failure must withhold the transport ACK:
            # the device keeps the envelope queued and the browser rolls back
            # the unsaved queue item.
            page.evaluate("""() => {
              window.__origSetItem = Storage.prototype.setItem;
              Storage.prototype.setItem = function(k, v) {
                if (String(k) === 'osm.companion.v1') {
                  const e = new Error('QuotaExceededError');
                  e.name = 'QuotaExceededError';
                  throw e;
                }
                return window.__origSetItem.call(this, k, v);
              };
            }""")
            sim_a.cmd("CMD:SEND:Bob:drop if unsaved")
            sim_a.wait_for(lambda: sim_a.state()["outbox"] == 1,
                           desc="device keeps unACKed envelope queued")
            time.sleep(0.3)
            assert_eq(page.locator(".queue-card").count(), 1)
            assert "Could not save local data" in page.locator("#toast").inner_text()
            # Queue dismiss and browser host rename must also roll back on a
            # local save failure instead of claiming success.
            page.locator(".queue-card button[title='Remove from queue']").click()
            page.wait_for_function(
                "document.getElementById('toast').textContent.includes('Could not save local data')",
                timeout=2000)
            assert_eq(page.locator(".queue-card").count(), 1)
            page.locator("#host-settings-btn").click()
            page.wait_for_selector("#host-name-input")
            page.locator("#host-name-input").fill("Unsaved Host")
            page.locator(".modal-card button:has-text('Save name')").click()
            page.wait_for_function(
                "document.querySelector('.modal-error').textContent.includes('Could not save the browser name')",
                timeout=2000)
            assert page.locator(".modal-overlay").count() == 1
            assert_eq(page.locator("#host-name-chip").inner_text(), "Desk Browser")
            page.keyboard.press("Escape")
            page.wait_for_selector(".modal-overlay", state="detached", timeout=2000)
            time.sleep(0.2)
            assert_eq(sim_a.state()["hosts"][0]["name"], "Desk Browser")
            page.evaluate("""() => {
              Storage.prototype.setItem = window.__origSetItem;
              delete window.__origSetItem;
            }""")
            # The simulator outbox stays pending until the token reconnect
            # resets and resends it; once the browser save succeeds it ACKs.
            assert_eq(sim_a.state()["outbox"], 1)
            print("PASS: browser ACK withheld on failed local save and resent")

            # Reload persists devices/queue; Connect uses HELLO token (no new host)
            saved = page.evaluate(
                "JSON.parse(localStorage.getItem('osm.companion.v1'))")
            saved_dev = saved["devices"][0]
            assert "lastSeen" not in saved_dev, saved_dev
            assert saved_dev["diag"] and "tasks" not in saved_dev["diag"], saved_dev
            assert all("preview" not in item for item in saved_dev["fromDevice"])
            assert all("preview" not in item and "copyText" in item
                       for item in saved_dev["fromDevice"])
            page.reload()
            page.wait_for_selector(".device-item.selected", timeout=4000)
            assert_eq(page.locator("#dev-name").inner_text(), "Living Room")
            assert_eq(page.locator(".queue-card .cipher-box").inner_text(), cipher_text)
            page.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Offline'",
                timeout=3000)
            # Offline unpair confirmation warns that removal is local-only.
            page.locator("#tab-device").click()
            page.locator("#unpair-btn").click()
            page.wait_for_selector(".modal-overlay")
            assert "offline" in page.locator(".modal-card").inner_text().lower()
            page.locator(".modal-card button:has-text('Cancel')").click()
            page.wait_for_selector(".modal-overlay", state="detached", timeout=2000)
            page.locator("#tab-queue").click()
            page.locator("#dev-connect-btn").click()
            page.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Connected'",
                timeout=5000)
            st = sim_a.state()
            assert_eq(len(st["hosts"]), 1)
            assert st["hosts"][0]["connected"]
            sim_a.wait_for(lambda: sim_a.state()["outbox"] == 0,
                           desc="retried device envelope ACKed after reconnect")
            page.wait_for_function(
                "document.querySelectorAll('.queue-card').length === 2",
                timeout=4000)
            print("PASS: localStorage persistence + token reconnect")

            # Send tab: bare ciphertext gets wrapped as OSM:MSG and decrypted
            osm_pub = base64.b64decode(osm_pubkey(sim_a))
            ct = encrypt_from_peer("web to device", peer_sk, osm_pub)
            page.locator("#tab-send").click()
            page.locator("#paste-input").fill(ct)
            screenshot(page, "web_05_send_tab.png")
            page.locator("#send-btn").click()
            sim_a.wait_for(
                lambda: any(m["text"] == "web to device" for m in sim_a.state()["messages"]),
                desc="device decrypted web message")
            page.wait_for_selector("#outbox-section.hidden", state="attached", timeout=3000)
            # Invalid paste is rejected with an inline error
            page.locator("#paste-input").fill("not valid because spaces")
            page.locator("#send-btn").click()
            assert "whitespace" in page.locator("#send-hint").inner_text()
            assert_eq(page.locator("#paste-input").input_value(), "not valid because spaces")
            # Empty envelopes and oversized pastes are rejected without clearing input.
            page.locator("#paste-input").fill("OSM:MSG:")
            page.locator("#send-btn").click()
            assert "no payload" in page.locator("#send-hint").inner_text()
            assert_eq(page.locator("#paste-input").input_value(), "OSM:MSG:")
            huge = "A" * 20000
            page.locator("#paste-input").evaluate(
                "(el, v) => { el.value = v; el.dispatchEvent(new Event('input')); }", huge)
            page.locator("#send-btn").click()
            assert "too long" in page.locator("#send-hint").inner_text()
            assert page.locator("#paste-input").input_value() == huge
            page.locator("#paste-input").fill("")
            print("PASS: paste/send validation and delivery ACK")

            # A draft edited while a send is in flight must be preserved, and
            # a rapid double click must enqueue only one envelope.
            ct_hold = encrypt_from_peer("draft race old", peer_sk, osm_pub)
            ct_new = encrypt_from_peer("draft race new", peer_sk, osm_pub)
            page.locator("#tab-send").click()
            page.locator("#paste-input").fill(ct_hold)
            page.evaluate("""() => {
              window.__origFetchSend = window.fetch.bind(window);
              let held = false;
              window.__releaseSend = null;
              window.fetch = (url, opts) => {
                const u = String(url);
                if (!held && u.includes('/api/session/') && u.endsWith('/send')) {
                  held = true;
                  return new Promise((resolve) => {
                    window.__releaseSend = () =>
                      resolve(window.__origFetchSend(url, opts));
                  });
                }
                return window.__origFetchSend(url, opts);
              };
            }""")
            page.evaluate("""() => {
              const b = document.getElementById('send-btn');
              b.click();
              b.click();
            }""")
            page.wait_for_function(
                "typeof window.__releaseSend === 'function'", timeout=4000)
            assert page.locator("#send-btn").is_disabled()
            queued_now = page.evaluate(
                "(() => { const s = JSON.parse(localStorage.getItem("
                "'osm.companion.v1')); const d = s.devices.find("
                "(x) => x.id === s.selectedDeviceId); return d.toDevice.map("
                "(x) => x.envelope); })()")
            assert_eq(
                len([e for e in queued_now if e == f"OSM:MSG:{ct_hold}"]), 1)
            page.locator("#paste-input").fill(ct_new)
            page.evaluate("window.__releaseSend()")
            sim_a.wait_for(
                lambda: any(m["text"] == "draft race old"
                            for m in sim_a.state()["messages"]),
                desc="in-flight draft-envelope delivered")
            page.wait_for_function(
                "!document.getElementById('send-btn').disabled", timeout=4000)
            assert_eq(page.locator("#paste-input").input_value(), ct_new)
            page.locator("#send-btn").click()
            sim_a.wait_for(
                lambda: any(m["text"] == "draft race new"
                            for m in sim_a.state()["messages"]),
                desc="edited draft envelope delivered")
            page.wait_for_function(
                "document.getElementById('paste-input').value === ''",
                timeout=4000)
            page.evaluate("""() => {
              window.fetch = window.__origFetchSend;
              delete window.__origFetchSend;
              delete window.__releaseSend;
            }""")
            page.wait_for_selector("#outbox-section.hidden", state="attached",
                                   timeout=4000)
            print("PASS: in-flight draft edit preserved and double-click deduped")

            # Write failure while "connected" surfaces an error, disconnects
            # cleanly and keeps the queued envelope for delivery after reconnect.
            send_route = "**/api/session/*/send"
            def fail_send(route):
                route.fulfill(status=500, content_type="application/json", body="{}")
            page.route(send_route, fail_send)
            ct_fail = encrypt_from_peer("queued after failed send", peer_sk, osm_pub)
            page.locator("#tab-send").click()
            page.locator("#paste-input").fill(ct_fail)
            page.locator("#send-btn").click()
            page.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Offline'",
                timeout=3000)
            assert "Send failed" in page.locator("#toast").inner_text()
            assert page.locator("#outbox-section:not(.hidden) .outbox-item").count() == 1
            assert "Queued until the device connects." in page.locator(
                "#panel-send").inner_text()
            page.unroute(send_route, fail_send)
            page.locator("#dev-connect-btn").click()
            page.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Connected'",
                timeout=5000)
            sim_a.wait_for(
                lambda: any(m["text"] == "queued after failed send"
                            for m in sim_a.state()["messages"]),
                desc="queued send after reconnect")
            page.wait_for_selector("#outbox-section.hidden", state="attached", timeout=3000)
            print("PASS: write failure feedback, cleanup and queue recovery")

            # Diagnostics tab reflects device snapshot
            page.locator("#tab-device").click()
            page.wait_for_selector("#diag-content:not(.hidden)", timeout=3000)
            diag_text = page.locator("#panel-device").inner_text()
            diag_upper = diag_text.upper()
            assert f"V{APP_VERSION}" in diag_upper
            assert "SIMULATOR" in diag_upper
            assert "INTERNAL HEAP" in diag_upper
            assert "FLASH — STORAGE" in diag_upper
            assert "MICROSD" in diag_upper
            assert "Mounted ·" in diag_text and "free" in diag_text.lower()
            assert "encrypted mirror" in diag_text.lower()
            assert "TASKS" in diag_upper
            assert "Desk Browser" in diag_text
            assert "BATTERY" in diag_upper and "67%" in diag_text
            assert "GPIO8" in diag_text
            assert "CRASH GUARD" in diag_upper and "0 / 3 RESETS" in diag_upper
            screenshot(page, "web_06_diagnostics.png")
            print("PASS: diagnostics screen")

            # Firmware update: reject invalid file, upload signed package,
            # approve on the OSM simulator, verify completion and slot image.
            bad_fw = Path(sim_a_dir) / "not_firmware.osmfw"
            bad_fw.write_bytes(b"not an osm firmware package" * 20)
            page.set_input_files("#fw-file", str(bad_fw))
            page.wait_for_selector("#fw-note:not(.hidden)", timeout=3000)
            assert "not an osm firmware package" in page.locator("#fw-note").inner_text().lower()
            assert page.locator("#fw-install-btn").is_disabled()
            fw_img = bytearray(4096)
            fw_img[0] = 0xE9
            struct.pack_into("<I", fw_img, 32, 0xABCD5432)
            fw_img[48:53] = b"0.2.1"
            fw_img[80:92] = b"osm_firmware"
            seed = fw_pack._read_key_text(fw_pack.DEV_KEY_FILE.read_text())
            blob = fw_pack.build_package(bytes(fw_img), version="0.2.1",
                                         build="web-e2e", board="es3c35p",
                                         seed=seed,
                                         secure_version=APP_SECURE_VERSION)
            fw_file = Path(sim_a_dir) / "update.osmfw"
            fw_file.write_bytes(blob)
            page.set_input_files("#fw-file", str(fw_file))
            page.wait_for_selector("#fw-info:not(.hidden)", timeout=4000)
            info = page.locator("#fw-info").inner_text()
            assert "0.2.1" in info and "web-e2e" in info and "es3c35p" in info
            assert not page.locator("#fw-install-btn").is_disabled()
            screenshot(page, "web_06b_firmware_ready.png")
            # Cancel a pending request, then immediately retry: the browser
            # must drain the abort response before starting the next request
            # so the old FW_DENIED:cancelled cannot fail the new update.
            page.locator("#fw-install-btn").click()
            page.wait_for_selector(".modal-overlay", timeout=3000)
            sim_a.wait_for(lambda: sim_a.find("update_card", name_only=True),
                           desc="first firmware update prompt on device")
            page.locator('.modal-card button:has-text("Cancel")').click()
            page.wait_for_selector(".modal-overlay", state="detached", timeout=3000)
            page.wait_for_function(
                "!document.getElementById('fw-install-btn').disabled",
                timeout=5000)
            sim_a.wait_for(lambda: not sim_a.find("update_card", name_only=True),
                           desc="cancelled device prompt closed")
            # Hold the device's verifying/installing messages after the final
            # ACK is delivered to the browser, so we can observe the window
            # where cancellation must already be unavailable.
            page.evaluate("""() => {
              window.__origFetchFwHold = window.fetch.bind(window);
              window.__fwHoldSeen = false;
              window.__fwHoldRelease = false;
              window.__fwHoldWaiters = [];
              const fragText = (b64) => {
                const bin = atob(b64);
                const bytes = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                const flags = bytes[0] || 0;
                const off = (flags & 1) ? 5 : 3;
                return new TextDecoder().decode(bytes.slice(off));
              };
              window.fetch = async (url, opts) => {
                const u = String(url);
                const isPoll = u.includes('/api/session/') && u.includes('/poll?');
                if (isPoll && window.__fwHoldSeen && !window.__fwHoldRelease) {
                  await new Promise((resolve) =>
                    window.__fwHoldWaiters.push(resolve));
                }
                const res = await window.__origFetchFwHold(url, opts);
                if (isPoll && !window.__fwHoldSeen && res.ok) {
                  let data = null;
                  try { data = await res.clone().json(); } catch {}
                  if (data && Array.isArray(data.events)) {
                    const idx = data.events.findIndex((evt) => {
                      try {
                        return fragText(evt.data)
                          .includes('OSM:FW_STATUS:verifying');
                      } catch { return false; }
                    });
                    if (idx >= 0) {
                      window.__fwHoldSeen = true;
                      return new Response(JSON.stringify({
                        ...data, events: data.events.slice(0, idx),
                      }), { status: 200,
                        headers: { 'Content-Type': 'application/json' } });
                    }
                  }
                }
                return res;
              };
            }""")
            page.locator("#fw-install-btn").click()
            page.wait_for_selector(".modal-overlay", timeout=3000)
            sim_a.wait_for(lambda: sim_a.find("update_card", name_only=True),
                           desc="firmware update prompt on device")
            assert "0.2.1" in (sim_a.text("update_version") or "")
            assert "web-e2e" in (sim_a.text("update_meta") or "")
            page.wait_for_function(
                "document.querySelector('.modal-card .fw-step')?.textContent.includes('Waiting for approval')",
                timeout=3000)
            sim_a.tap_obj("update_install_btn")
            page.wait_for_function(
                "window.__fwHoldSeen === true", timeout=12000)
            page.wait_for_function(
                "document.querySelector('.modal-card .fw-step')?.textContent"
                ".includes('Verifying update on device')", timeout=5000)
            assert page.locator(
                ".modal-card button:has-text('Cancel')").count() == 0, \
                "Cancel must be removed once the final ACK is durable"
            assert page.locator("#fw-install-btn").is_disabled()
            page.evaluate("""() => {
              window.__fwHoldRelease = true;
              for (const resolve of window.__fwHoldWaiters.splice(0)) resolve();
            }""")
            page.wait_for_selector(".modal-card .fw-step.ok", timeout=12000)
            assert "Update installed" in page.locator(".modal-card .fw-step").inner_text()
            screenshot(page, "web_06c_firmware_installed.png")
            slot = Path(sim_a_dir) / "fw_slot_image.bin"
            assert slot.is_file() and slot.read_bytes() == bytes(fw_img)
            page.locator('.modal-card button:has-text("Done")').click()
            page.wait_for_selector(".modal-overlay", state="detached", timeout=3000)
            page.evaluate("""() => {
              window.fetch = window.__origFetchFwHold;
              delete window.__origFetchFwHold;
              delete window.__fwHoldSeen;
              delete window.__fwHoldRelease;
              delete window.__fwHoldWaiters;
            }""")
            # Simulator stays in the installed state instead of rebooting;
            # dismiss the device result so a later update can start.
            sim_a.tap_obj("update_close_btn")
            print("PASS: signed firmware update upload, approve, verify and install")

            # Stable release catalog (built from GitHub Releases): list
            # multiple versions, default to latest, allow selecting an older
            # release and load its same-origin package.
            catalog_pkgs = []
            catalog_assets = {}
            for tag, version, build in [
                    ("v0.2.2", "0.2.2", "cat-new"),
                    ("v0.2.1", "0.2.1", "cat-old")]:
                img = bytearray(1024)
                img[0] = 0xE9
                struct.pack_into("<I", img, 32, 0xABCD5432)
                img[48:53] = version.encode()
                img[80:92] = b"osm_firmware"
                blob = fw_pack.build_package(bytes(img), version=version,
                                             build=build, board="es3c35p",
                                             seed=seed,
                                             secure_version=APP_SECURE_VERSION)
                rel_file = f"releases/{tag}/osm_firmware-dev.osmfw"
                catalog_assets[rel_file] = blob
                catalog_pkgs.append({
                    "profile": "dev", "key": "dev", "channel": "stable",
                    "release": tag, "released_at": "2026-12-24T00:00:00Z",
                    "board": "es3c35p", "version": version, "build": build,
                    "secure_version": APP_SECURE_VERSION, "image_size": 1024,
                    "file": rel_file, "size": len(blob),
                    "sha256": hashlib.sha256(blob).hexdigest(),
                })
            catalog_manifest = {
                "schema": 2, "channel": "stable",
                "releases": [{"tag": p["release"], "channel": "stable"}
                             for p in catalog_pkgs],
                "packages": catalog_pkgs,
            }
            def serve_manifest(route):
                route.fulfill(status=200, content_type="application/json",
                              body=json.dumps(catalog_manifest))
            page.route("**/firmware/manifest.json", serve_manifest)
            def make_asset_handler(body):
                def handler(route):
                    route.fulfill(status=200,
                                  content_type="application/octet-stream",
                                  body=body)
                return handler
            for rel_file, blob in catalog_assets.items():
                page.route(f"**/firmware/{rel_file}",
                           make_asset_handler(blob))
            page.locator("#fw-check-btn").click()
            page.wait_for_selector("#fw-release-select:not(.hidden)", timeout=3000)
            assert "Latest stable release v0.2.2" in page.locator("#fw-latest-text").inner_text()
            assert page.locator("#fw-release-select option").count() == 2
            opts = page.locator("#fw-release-select option").all_inner_texts()
            assert "v0.2.2" in opts[0] and "cat-new" in opts[0], opts
            assert "v0.2.1" in opts[1] and "cat-old" in opts[1], opts
            page.locator("#fw-release-select").select_option(
                label=opts[1])
            assert "Selected stable release v0.2.1" in page.locator("#fw-latest-text").inner_text()
            assert_eq(page.locator("#fw-latest-btn").inner_text(), "Use selected")
            page.locator("#fw-latest-btn").click()
            page.wait_for_selector("#fw-info:not(.hidden)", timeout=3000)
            info = page.locator("#fw-info").inner_text()
            assert "0.2.1" in info and "cat-old" in info, info

            # Overlapping catalog refresh: a still-pending failing refresh must
            # neither strip the in-flight download's update-key metadata nor
            # wipe the newer catalog when its stale failure arrives.
            page.evaluate("""() => {
              window.__origFetch = window.fetch.bind(window);
              window.__manifestCalls = 0;
              window.__manifest2Done = false;
              window.__manifestGate = new Promise((resolve) => {
                window.__releaseManifest = resolve;
              });
              window.fetch = (url, opts) => {
                if (String(url).endsWith('/firmware/manifest.json')) {
                  window.__manifestCalls++;
                  if (window.__manifestCalls === 1) {
                    return window.__manifestGate.then(
                      () => new Response('unavailable', { status: 503 }));
                  }
                  return window.__origFetch(url, opts).then((res) => {
                    window.__manifest2Done = true;
                    return res;
                  });
                }
                return window.__origFetch(url, opts);
              };
            }""")
            page.locator("#fw-check-btn").click()
            page.wait_for_function(
                "window.__manifestCalls === 1 && typeof window.__releaseManifest === 'function'",
                timeout=3000)
            page.locator("#fw-latest-btn").click()
            page.wait_for_timeout(300)
            assert "0.2.1" in page.locator("#fw-info").inner_text()
            page.locator("#fw-check-btn").click()
            page.wait_for_function("window.__manifest2Done === true", timeout=3000)
            page.wait_for_timeout(100)
            page.evaluate("""() => {
              window.fetch = window.__origFetch;
              delete window.__origFetch;
              window.__releaseManifest();
              delete window.__releaseManifest;
            }""")
            page.wait_for_timeout(200)
            assert page.locator("#fw-latest.hidden").count() == 0
            assert "No stable firmware release catalog" not in \
                page.locator("#toast").inner_text()
            page.unroute("**/firmware/manifest.json", serve_manifest)
            print("PASS: stable release catalog lists and selects released versions")

            # Failed pairing decryption must not roll back state mutations
            # (an inbound device envelope) that happened while the pairing
            # decrypt promise was pending.
            before_race = page.locator(".queue-card").count()
            assert before_race == 2, before_race
            page.evaluate("""() => {
              window.__origSubtleDecrypt = SubtleCrypto.prototype.decrypt;
              let release;
              window.__decryptGate = new Promise(resolve => { release = resolve; });
              window.__releaseDecrypt = () => release();
              window.__decryptReached = false;
              window.__failDecryptOnce = true;
              SubtleCrypto.prototype.decrypt = async function(...args) {
                const out = await window.__origSubtleDecrypt.apply(this, args);
                window.__decryptReached = true;
                await window.__decryptGate;
                if (window.__failDecryptOnce) {
                  window.__failDecryptOnce = false;
                  throw new Error('forced pairing decrypt failure');
                }
                return out;
              };
            }""")
            page.locator(f".sim-row:has-text(':{port_b}') button").click()
            sim_b.wait_for(lambda: sim_b.find("pair_approve_btn", name_only=True),
                           desc="sim B race pair prompt")
            sim_b.tap_obj("pair_approve_btn")
            page.wait_for_function("window.__decryptReached === true", timeout=4000)
            # While pairing decrypt is suspended, device A delivers a new
            # ciphertext envelope that updates the persisted browser state.
            sim_a.cmd("CMD:SEND:Bob:race during pairing")
            page.wait_for_function(
                f"document.querySelectorAll('.queue-card').length === {before_race + 1}",
                timeout=4000)
            page.evaluate("window.__releaseDecrypt()")
            page.wait_for_selector(".modal-overlay", state="detached", timeout=3000)
            page.wait_for_function(
                "document.getElementById('toast').textContent.includes('Could not verify the encrypted pairing response')",
                timeout=3000)
            assert_eq(page.locator(".device-item").count(), 1)
            assert_eq(page.locator(".queue-card").count(), before_race + 1)
            saved_race = page.evaluate(
                "JSON.parse(localStorage.getItem('osm.companion.v1'))")
            assert len(saved_race["devices"]) == 1
            assert len(saved_race["devices"][0]["fromDevice"]) == before_race + 1
            # Remove the host record created by the failed local pairing.
            st_b = sim_b.state()
            assert len(st_b["hosts"]) == 1, st_b["hosts"]
            for host in st_b["hosts"]:
                sim_b.cmd(f"CMD:UNPAIR_HOST:{host['id']}")
            page.evaluate("""() => {
              SubtleCrypto.prototype.decrypt = window.__origSubtleDecrypt;
              delete window.__origSubtleDecrypt;
              delete window.__releaseDecrypt;
              delete window.__decryptGate;
              delete window.__decryptReached;
              delete window.__failDecryptOnce;
            }""")
            print("PASS: failed pairing rollback preserves concurrent inbound state")

            # Pair second simulator; queues are independent per device
            page.locator(f".sim-row:has-text(':{port_b}') button").click()
            sim_b.wait_for(lambda: sim_b.find("pair_approve_btn", name_only=True),
                           desc="sim B pair prompt")
            sim_b.tap_obj("pair_approve_btn")
            page.wait_for_function(
                "document.querySelectorAll('.device-item').length === 2", timeout=5000)
            page.locator(".device-item", has_text="Bob").click()
            page.wait_for_function(
                "document.getElementById('dev-name').textContent === 'Bob'",
                timeout=3000)
            page.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Connected'",
                timeout=4000)
            # Bob has no card: no top-bar SD icon and diagnostics say not mounted.
            assert page.locator("#sd-chip.hidden").count() == 1
            page.locator("#tab-device").click()
            page.wait_for_selector("#diag-content:not(.hidden)", timeout=3000)
            bob_diag = page.locator("#panel-device").inner_text()
            assert "Not mounted" in bob_diag
            assert "Internal encrypted history in use" in bob_diag
            # The catalog package selected for dev-key Alice must be blocked
            # on prod-key Bob before transfer (not fail later as bad_signature).
            assert page.locator("#fw-install-btn").is_disabled()
            note = page.locator("#fw-note").inner_text()
            assert 'signed for the "dev" update key' in note and '"prod"' in note, note
            page.locator("#tab-queue").click()
            sim_b.cmd(f"CMD:ADD_CONTACT:Carol:2:{base64.b64encode(peer_pk).decode()}")
            sim_b.cmd("CMD:SEND:Carol:for bob device")
            page.wait_for_selector(".queue-card:has-text('For Carol')", timeout=4000)
            assert_eq(page.locator("#queue-count").inner_text(), "1")
            page.locator(".device-item", has_text="Living Room").click()
            page.wait_for_selector(".queue-card:has-text('For Bob')", timeout=2000)
            assert "For Carol" not in page.locator("#queue-list").inner_text()
            page.locator(".device-item", has_text="Bob").click()

            # A failed local save while switching devices must keep the
            # current device selected and preserve its in-progress drafts.
            page.locator("#tab-send").click()
            page.locator("#paste-input").fill("OSM:MSG:keep-bob-draft")
            page.locator("#tab-totp").click()
            page.locator("#totp-input").fill(
                "otpauth://totp/Keep:bob?secret=JBSWY3DPEHPK3PXP")
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            page.evaluate("""() => {
              window.__origSetItemDevice = Storage.prototype.setItem;
              Storage.prototype.setItem = function(k, v) {
                if (String(k) === 'osm.companion.v1') {
                  const e = new Error('QuotaExceededError');
                  e.name = 'QuotaExceededError';
                  throw e;
                }
                return window.__origSetItemDevice.call(this, k, v);
              };
            }""")
            page.locator(".device-item", has_text="Living Room").click()
            page.wait_for_function(
                "document.getElementById('toast').textContent.includes('Could not save local data')",
                timeout=2000)
            assert_eq(page.locator("#dev-name").inner_text(), "Bob")
            assert page.locator(".device-item.selected", has_text="Bob").count() == 1
            assert page.locator("#tab-totp").get_attribute("aria-selected") == "true"
            assert_eq(page.locator("#paste-input").input_value(),
                      "OSM:MSG:keep-bob-draft")
            assert_eq(page.locator("#totp-input").input_value(),
                      "otpauth://totp/Keep:bob?secret=JBSWY3DPEHPK3PXP")
            assert page.locator("#totp-preview:not(.hidden)").count() == 1
            page.locator(".sim-row:has-text('Living Room') button").click()
            assert_eq(page.locator("#dev-name").inner_text(), "Bob")
            assert page.locator("#totp-preview:not(.hidden)").count() == 1
            page.evaluate("""() => {
              Storage.prototype.setItem = window.__origSetItemDevice;
              delete window.__origSetItemDevice;
            }""")
            page.evaluate("""() => {
              const t = document.getElementById('toast');
              t.textContent = '';
              t.classList.add('hidden');
            }""")
            print("PASS: failed device switch preserves selection and drafts")

            # Switching devices (sidebar or simulator panel) clears the
            # previous device's paste draft and TOTP provisioning preview.
            page.locator("#tab-send").click()
            page.locator("#paste-input").fill("OSM:MSG:stale-for-bob")
            page.locator("#tab-totp").click()
            page.locator("#totp-input").fill(
                "otpauth://totp/Stale:bob?secret=JBSWY3DPEHPK3PXP")
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            page.locator(".sim-row:has-text('Living Room') button").click()
            page.wait_for_function(
                "document.getElementById('dev-name').textContent === 'Living Room'",
                timeout=3000)
            assert_eq(page.locator("#paste-input").input_value(), "")
            assert_eq(page.locator("#totp-input").input_value(), "")
            assert page.locator("#totp-preview.hidden").count() == 1
            page.locator("#tab-send").click()
            page.locator("#paste-input").fill("OSM:MSG:stale-for-alice")
            page.locator("#tab-totp").click()
            page.locator("#totp-input").fill(
                "otpauth://totp/Stale:alice?secret=JBSWY3DPEHPK3PXP")
            page.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            page.locator(".device-item", has_text="Bob").click()
            page.wait_for_function(
                "document.getElementById('dev-name').textContent === 'Bob'",
                timeout=3000)
            assert_eq(page.locator("#paste-input").input_value(), "")
            assert_eq(page.locator("#totp-input").input_value(), "")
            assert page.locator("#totp-preview.hidden").count() == 1

            # Per-device Authenticator status survives switching devices.
            assert "CMD:OK:lock" in sim_b.cmd("CMD:LOCK")
            page.wait_for_function(
                "document.getElementById('totp-status').textContent.includes('Connection lost')",
                timeout=4000)
            page.locator(".device-item", has_text="Living Room").click()
            page.wait_for_function(
                "document.getElementById('dev-name').textContent === 'Living Room'",
                timeout=3000)
            page.locator("#tab-totp").click()
            assert_eq(page.locator("#totp-status").inner_text(), "")
            page.locator(".device-item", has_text="Bob").click()
            page.wait_for_function(
                "document.getElementById('dev-name').textContent === 'Bob'",
                timeout=3000)
            assert "Connection lost" in page.locator("#totp-status").inner_text()
            unlock_via_ui(sim_b)
            page.wait_for_function(
                "document.querySelectorAll('.sim-row').length >= 2",
                timeout=6000)
            screenshot(page, "web_07_multi_device.png")
            print("PASS: multiple devices with independent queues")
            print("PASS: per-device TOTP status survives device switching")

            # Second host in a separate browser context pairs with same device
            ctx2 = browser.new_context(viewport={"width": 430, "height": 900})
            page2 = ctx2.new_page()
            page2.on("pageerror", lambda e: page_errors.append(str(e)))
            page2.goto(url)
            page2.wait_for_function(
                "document.querySelectorAll('.sim-row').length >= 2", timeout=6000)
            page2.locator(f".sim-row:has-text(':{port_a}') button").click()
            sim_a.wait_for(lambda: sim_a.find("pair_approve_btn", name_only=True),
                           desc="second host pair prompt")
            sim_a.tap_obj("pair_approve_btn")
            page2.wait_for_selector(".device-item.selected", timeout=5000)
            page2.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Connected'",
                timeout=5000)
            st = sim_a.state()
            assert_eq(len(st["hosts"]), 2)
            host1 = [h for h in st["hosts"] if h["name"] == "Desk Browser"][0]
            host2 = [h for h in st["hosts"] if h["name"] == "Web App"][0]
            assert host1["id"] != host2["id"]

            # Route device message only to active host (the phone context)
            sim_a.cmd(f"CMD:SET_ACTIVE_HOST:{host2['id']}")
            before_page2 = page2.locator(".queue-card").count()
            sim_a.cmd("CMD:SEND:Bob:to phone")
            page2.wait_for_function(
                f"document.querySelectorAll('.queue-card').length === {before_page2 + 1}",
                timeout=4000)
            page2.wait_for_selector(".queue-card:has-text('For Bob')", timeout=2000)
            page2.screenshot(path=str(SHOTS / "web_08_second_host_mobile.png"), full_page=True)
            assert page2.evaluate(
                "document.documentElement.scrollWidth <= window.innerWidth + 1"), \
                "mobile layout overflows horizontally"

            # Device unpairs the second host -> web app marks unpaired, keeps queue
            sim_a.cmd(f"CMD:UNPAIR_HOST:{host2['id']}")
            page2.wait_for_selector("#unpaired-banner:not(.hidden)", timeout=4000)
            assert_eq(page2.locator("#dev-state").inner_text(), "Unpaired")
            assert page2.locator(".queue-card").count() >= 1
            page2.screenshot(path=str(SHOTS / "web_09_unpaired_on_device.png"))
            # Pair again from the banner
            page2.locator("#repair-btn").click()
            sim_a.wait_for(lambda: sim_a.find("pair_approve_btn", name_only=True),
                           desc="repair pair prompt")
            sim_a.tap_obj("pair_approve_btn")
            page2.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Connected'",
                timeout=5000)
            assert_eq(len(sim_a.state()["hosts"]), 2)
            print("PASS: multi-host routing, device-side unpair and re-pair")

            # Unpair from page1 (Desk Browser); device forgets only that host
            page.locator(".device-item", has_text="Living Room").click()
            page.locator("#tab-device").click()
            page.locator("#unpair-btn").click()
            page.wait_for_selector(".modal-overlay")
            assert "Unpair Living Room?" in page.locator(".modal-card").inner_text()
            page.wait_for_timeout(250)
            page.screenshot(path=str(SHOTS / "web_10_unpair_confirm.png"))
            # Hold the unpair request and confirm twice in the same task. Only
            # one unpair may run, the button must disable while pending, and
            # no stale timeout may overwrite the success toast later.
            page.evaluate("""() => {
              window.__origFetchUnpair = window.fetch.bind(window);
              window.__unpairSends = [];
              window.__unpairHold = true;
              window.fetch = (url, opts) => {
                const u = String(url);
                if (window.__unpairHold && u.includes('/api/session/') &&
                    u.endsWith('/send')) {
                  return new Promise((resolve) => {
                    window.__unpairSends.push(() =>
                      resolve(window.__origFetchUnpair(url, opts)));
                  });
                }
                return window.__origFetchUnpair(url, opts);
              };
            }""")
            page.evaluate("""() => {
              const btn = [...document.querySelectorAll('.modal-card button')]
                .find((b) => b.textContent.includes('Unpair device'));
              btn.click();
              btn.click();
            }""")
            page.wait_for_function(
                "window.__unpairSends.length >= 1", timeout=3000)
            page.wait_for_timeout(150)
            assert_eq(page.evaluate("window.__unpairSends.length"), 1)
            assert page.locator("#unpair-btn").is_disabled()
            page.evaluate("""() => {
              window.__unpairHold = false;
              for (const release of window.__unpairSends.splice(0)) release();
            }""")
            page.wait_for_function(
                "document.querySelectorAll('.device-item').length === 1", timeout=4000)
            st = sim_a.state()
            assert_eq(len(st["hosts"]), 1)
            assert_eq(st["hosts"][0]["id"], host2["id"])
            page.wait_for_timeout(2300)
            assert_eq(page.locator("#toast").inner_text(),
                      "Unpaired from the OSM device.")
            page.evaluate("""() => {
              window.fetch = window.__origFetchUnpair;
              delete window.__origFetchUnpair;
              delete window.__unpairSends;
              delete window.__unpairHold;
            }""")
            print("PASS: host-side unpair removes pairing on both sides")

            # Page2 unpaired and removed locally as last step
            page2.locator("#tab-device").click()
            page2.locator("#unpair-btn").click()
            page2.locator(".modal-card button:has-text('Unpair device')").click()
            page2.wait_for_function(
                "document.querySelectorAll('.device-item').length === 0", timeout=4000)
            sim_a.wait_for(lambda: sim_a.state()["hosts"] == [],
                           desc="all hosts unpaired")

            # Locked device is unreachable: transport port closes, discovery
            # drops it, and bridge connect guidance tells the user to unlock.
            assert "CMD:OK:lock" in sim_a.cmd("CMD:LOCK")
            lock_lines = sim_a.cmd("CMD:LOCK_STATE")
            assert "locked=1" in " ".join(lock_lines) and \
                "transport=0" in " ".join(lock_lines), lock_lines
            deadline = time.time() + 3.0
            while time.time() < deadline:
                probe = socket.socket()
                probe.settimeout(0.1)
                refused = probe.connect_ex(("127.0.0.1", port_a)) != 0
                probe.close()
                if refused:
                    break
                time.sleep(0.05)
            assert refused, "locked simulator TCP port still accepts connections"
            bridge_error = page.evaluate(
                """async (port) => {
                    const r = await fetch('./api/connect', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ port })
                    });
                    return { status: r.status, body: await r.json() };
                }""", port_a)
            assert bridge_error["status"] == 400, bridge_error
            assert "unlock" in bridge_error["body"]["error"].lower(), bridge_error
            page.wait_for_function(
                f"!Array.from(document.querySelectorAll('.sim-row'))"
                f".some(r => r.textContent.includes(':{port_a}'))",
                timeout=5000)
            screenshot(page, "web_11_locked_unreachable.png")
            unlock_via_ui(sim_a)
            wait_bridge(web_port, [port_a])
            page.wait_for_function(
                f"Array.from(document.querySelectorAll('.sim-row'))"
                f".some(r => r.textContent.includes(':{port_a}'))",
                timeout=5000)
            print("PASS: locked device unreachable and rediscovers after unlock")

            # Pair, reconnect, provision TOTP and install firmware over a
            # Web Serial port that speaks the firmware USB CDC framing.
            ctx_usb = browser.new_context(viewport={"width": 1280, "height": 840})
            install_mock_serial(ctx_usb, port_a)
            page_usb = ctx_usb.new_page()
            page_usb.on("pageerror", lambda e: page_errors.append(str(e)))
            page_usb.goto(url)
            page_usb.wait_for_selector("#pair-usb-btn:not(.hidden)", timeout=4000)
            assert not page_usb.locator("#pair-usb-btn").is_disabled()
            page_usb.locator("#pair-usb-btn").click()
            page_usb.wait_for_selector(".modal-overlay .spinner", timeout=3000)
            sim_a.wait_for(lambda: sim_a.find("pair_approve_btn", name_only=True),
                           desc="USB pair prompt")
            sim_a.tap_obj("pair_approve_btn")
            page_usb.wait_for_selector(".device-item.selected", timeout=5000)
            page_usb.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Connected'",
                timeout=5000)
            rec = page_usb.evaluate(
                "JSON.parse(localStorage.getItem('osm.companion.v1')).devices[0]")
            assert rec["usb"] is True and rec["bridgePort"] is None, rec
            assert "Web Serial" in page_usb.locator("#pairing-info").inner_text()
            assert_eq(len(sim_a.state()["hosts"]), 1)
            screenshot(page_usb, "web_11_usb_connected.png")
            print("PASS: Web Serial USB CDC pairing with device approval")

            # Reload and reconnect via the granted serial port (no new host).
            page_usb.reload()
            page_usb.wait_for_selector(".device-item.selected", timeout=4000)
            page_usb.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Offline'",
                timeout=3000)
            page_usb.locator("#dev-connect-btn").click()
            page_usb.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Connected'",
                timeout=5000)
            assert_eq(len(sim_a.state()["hosts"]), 1)
            assert sim_a.state()["hosts"][0]["connected"]

            # Disconnect then immediately reconnect in the same task while the
            # previous Web Serial port shutdown is still draining: the new
            # connect must await the port close before calling open().
            page_usb.evaluate("""() => {
              const btn = document.getElementById('dev-connect-btn');
              btn.click();
              btn.click();
            }""")
            page_usb.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Connected'",
                timeout=6000)
            assert_eq(len(sim_a.state()["hosts"]), 1)
            assert sim_a.state()["hosts"][0]["connected"]

            # TOTP provisioning over the USB CDC v2 encrypted envelope.
            page_usb.locator("#tab-totp").click()
            page_usb.locator("#totp-input").fill(
                "otpauth://totp/USB%20Key:webusb?secret=JBSWY3DPEHPK3PXP"
                "&issuer=USB%20Key")
            page_usb.wait_for_selector("#totp-preview:not(.hidden)", timeout=3000)
            page_usb.locator("#totp-send-btn").click()
            page_usb.wait_for_function(
                "document.getElementById('totp-status').textContent.includes('Saved on device (entry #1).')",
                timeout=8000)
            assert_eq(totp_state(sim_a)["entries"], 1)
            print("PASS: TOTP provisioning over Web Serial USB CDC")

            # Signed firmware update over the same USB CDC transport.
            page_usb.locator("#tab-device").click()
            usb_img = bytearray(4096)
            usb_img[0] = 0xE9
            struct.pack_into("<I", usb_img, 32, 0xABCD5432)
            usb_img[48:53] = b"0.3.1"
            usb_img[80:92] = b"osm_firmware"
            usb_blob = fw_pack.build_package(
                bytes(usb_img), version="0.3.1", build="web-usb",
                board="es3c35p", seed=seed,
                secure_version=APP_SECURE_VERSION)
            usb_file = Path(sim_a_dir) / "update_usb.osmfw"
            usb_file.write_bytes(usb_blob)
            page_usb.set_input_files("#fw-file", str(usb_file))
            page_usb.wait_for_selector("#fw-info:not(.hidden)", timeout=4000)
            assert "0.3.1" in page_usb.locator("#fw-info").inner_text()
            page_usb.locator("#fw-install-btn").click()
            page_usb.wait_for_selector(".modal-overlay", timeout=3000)
            sim_a.wait_for(lambda: sim_a.find("update_card", name_only=True),
                           desc="firmware prompt over USB")
            sim_a.tap_obj("update_install_btn")
            page_usb.wait_for_selector(".modal-card .fw-step.ok", timeout=12000)
            assert "Update installed" in page_usb.locator(".modal-card .fw-step").inner_text()
            assert slot.read_bytes() == bytes(usb_img)
            page_usb.locator('.modal-card button:has-text("Done")').click()
            page_usb.wait_for_selector(".modal-overlay", state="detached", timeout=3000)
            screenshot(page_usb, "web_11_usb_ota_installed.png")
            print("PASS: signed firmware update over Web Serial USB CDC")
            # Locking the device notifies the open USB CDC link explicitly so
            # the app leaves Connected and shows unlock guidance immediately.
            assert "CMD:OK:lock" in sim_a.cmd("CMD:LOCK")
            page_usb.wait_for_function(
                "document.getElementById('dev-state').textContent === 'Offline'",
                timeout=5000)
            assert "Unlock it on the device" in page_usb.locator("body").inner_text()
            ctx_usb.close()

            # Bound persisted queue/field normalization: legacy preview/lastSeen
            # fields and extra items are dropped on load/save, and diagnostics
            # task rows are omitted from localStorage.
            ctx_cap = browser.new_context(viewport={"width": 1280, "height": 840})
            page_cap = ctx_cap.new_page()
            page_cap.on("pageerror", lambda e: page_errors.append(str(e)))
            page_cap.goto(url)
            page_cap.evaluate("""() => {
              const items = Array.from({ length: 205 }, (_, i) => ({
                id: `item-${i}`, msgId: "", kind: "msg", recipient: "",
                copyText: `OSM:MSG:item-${i}`, preview: "legacy",
                ts: 1000 + i,
              }));
              localStorage.setItem("osm.companion.v1", JSON.stringify({
                version: 1,
                host: { id: "host-cap-test", name: "Cap Tester" },
                selectedDeviceId: "OSM-001122334455",
                devices: [{
                  id: "OSM-001122334455", name: "Cap Device",
                  token: "a".repeat(32), totpKey: "b".repeat(64),
                  paired: true, lastSeen: 12345, fromDevice: items,
                  toDevice: [
                    { id: "bad-empty", msgId: "", envelope: "", ts: 1 },
                    { id: "bad-huge", msgId: "", envelope: "X".repeat(5000), ts: 2 },
                    { id: "bad-space", msgId: "", envelope: "not valid spaces", ts: 3 },
                  ],
                  diag: { fw: "0.4.0", tasks: [{ name: "t", stack_free: 1 }] },
                  diagUpdated: 55,
                }],
              }));
            }""")
            page_cap.reload()
            page_cap.wait_for_selector(".device-item.selected", timeout=4000)
            assert page_cap.locator(".queue-card").count() == 200
            # Persisted diagnostics task rows must not render as live data
            # before a fresh save strips them.
            page_cap.locator("#tab-device").click()
            page_cap.wait_for_selector("#diag-content:not(.hidden)", timeout=3000)
            assert page_cap.locator("#diag-tasks .task-row").count() == 0
            assert "No task statistics reported." in page_cap.locator("#diag-tasks").inner_text()
            page_cap.locator("#tab-queue").click()
            page_cap.locator(".queue-card button[title='Remove from queue']").first.click()
            saved = page_cap.evaluate(
                "JSON.parse(localStorage.getItem('osm.companion.v1'))")
            cap_dev = saved["devices"][0]
            assert len(cap_dev["fromDevice"]) == 199
            assert cap_dev["toDevice"] == [], cap_dev["toDevice"]
            assert "lastSeen" not in cap_dev
            assert "preview" not in cap_dev["fromDevice"][0]
            assert "tasks" not in cap_dev["diag"]
            ctx_cap.close()
            print("PASS: localStorage normalization and bounded queue/diagnostics")

            # Corrupt local data is backed up before replacement; if the
            # backup write fails, the original payload stays untouched and
            # the warning says so.
            ctx_corrupt = browser.new_context(viewport={"width": 900, "height": 700})
            ctx_corrupt.add_init_script("""(() => {
              if (!localStorage.getItem('__corrupt_seeded')) {
                localStorage.setItem('osm.companion.v1', '{corrupt');
                localStorage.setItem('__corrupt_seeded', '1');
              }
            })()""")
            page_corrupt = ctx_corrupt.new_page()
            page_corrupt.goto(url)
            page_corrupt.wait_for_function(
                "document.getElementById('toast').textContent.includes('backup was kept')",
                timeout=4000)
            assert page_corrupt.evaluate(
                "localStorage.getItem('osm.companion.v1.corrupt')") == "{corrupt"
            ctx_corrupt.close()

            ctx_nobackup = browser.new_context(viewport={"width": 900, "height": 700})
            ctx_nobackup.add_init_script("""(() => {
              const orig = Storage.prototype.setItem;
              Storage.prototype.setItem = function(k, v) {
                if (k === 'osm.companion.v1.corrupt')
                  throw new DOMException('quota', 'QuotaExceededError');
                return orig.call(this, k, v);
              };
              if (!localStorage.getItem('__corrupt_seeded')) {
                localStorage.setItem('osm.companion.v1', '{corrupt');
                localStorage.setItem('__corrupt_seeded', '1');
              }
            })()""")
            page_nobackup = ctx_nobackup.new_page()
            page_nobackup.goto(url)
            page_nobackup.wait_for_function(
                "document.getElementById('toast').textContent.includes('original data was left untouched')",
                timeout=4000)
            assert_eq(page_nobackup.evaluate(
                "localStorage.getItem('osm.companion.v1')"), "{corrupt")
            ctx_nobackup.close()
            print("PASS: corrupt local data backup failure preserves original")

            # Unsupported browser + no bridge displays guidance
            ctx3 = browser.new_context(viewport={"width": 900, "height": 700})
            ctx3.add_init_script(
                "Object.defineProperty(navigator, 'bluetooth', { value: undefined, configurable: true });"
                "Object.defineProperty(navigator, 'serial', { value: undefined, configurable: true });")
            ctx3.route("**/api/devices", lambda route: route.abort())
            page3 = ctx3.new_page()
            page3.goto(url)
            page3.wait_for_selector("#unsupported-banner:not(.hidden)", timeout=4000)
            assert page3.locator("#pair-btn").is_disabled()
            page3.screenshot(path=str(SHOTS / "web_11_unsupported.png"))
            ctx3.close()
            ctx2.close()
            ctx.close()
            browser.close()
            browser = None

        assert not page_errors, f"page errors: {page_errors}"
        print("WEB UI TEST PASSED")
    finally:
        if browser:
            try:
                browser.close()
            except Exception:
                pass
        if bridge:
            bridge.terminate()
            try:
                bridge.wait(timeout=2)
            except subprocess.TimeoutExpired:
                bridge.kill()
        if sim_a:
            sim_a.cleanup()
        if sim_b:
            sim_b.cleanup()
        shutil.rmtree(sim_a_dir, ignore_errors=True)
        shutil.rmtree(sim_b_dir, ignore_errors=True)
        if old_batt is None:
            os.environ.pop("OSM_BATTERY_PERCENT", None)
        else:
            os.environ["OSM_BATTERY_PERCENT"] = old_batt
        if old_sd is None:
            os.environ.pop("OSM_SD_DISABLE", None)
        else:
            os.environ["OSM_SD_DISABLE"] = old_sd


if __name__ == "__main__":
    main()
