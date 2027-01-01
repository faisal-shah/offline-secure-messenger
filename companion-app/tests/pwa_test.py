#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "playwright",
#     "pynacl",
# ]
# ///
"""Browser PWA test for the static Companion app: manifest, service worker
registration, offline shell launch, cache version invalidation, firmware
catalog/package network pass-through, and graceful behavior when service
workers are unavailable.

Runs against a temporary staged copy of companion-app/ served under a
GitHub Pages-style project subpath on localhost (no simulator required).
"""
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import osm_dev.fw_pack as fw_pack  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

SHOTS = Path(os.environ.get("OSM_SCREENSHOT_DIR", str(ROOT / "tests" / "screenshots")))
PREFIX = "/offline-secure-messenger"
STAGE_WEB = ROOT / "tools" / "ci" / "stage_web.py"
MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".png": "image/png",
    ".json": "application/json; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
}
SHELL_PATHS = {
    "index.html", "styles.css", "app.js", "protocol.js", "transports.js",
    "firmware.js", "totp.js", "vendor/jsQR.js", "manifest.webmanifest",
    "icons/icon-192.png", "icons/icon-512.png",
}


class SiteHandler(BaseHTTPRequestHandler):
    server_version = "OSMPwaTest/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body, ctype="application/octet-stream",
              cache_control="no-store"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache_control)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        self.server.requests.append(path)
        delay = self.server.delay_paths.get(path)
        if delay:
            time.sleep(delay)
        status = self.server.status_paths.get(path)
        if status:
            self._send(status, b"server error", "text/plain; charset=utf-8")
            return
        prefix = self.server.prefix

        if path in ("/api/devices", f"{prefix}/api/devices"):
            self._send(200, b'{"devices":[]}', "application/json; charset=utf-8")
            return
        if path == f"{prefix}/firmware/manifest.json":
            self._send(200, self.server.firmware_manifest,
                       "application/json; charset=utf-8")
            return
        if path.startswith(f"{prefix}/firmware/"):
            rel = path[len(f"{prefix}/firmware/"):]
            blob = self.server.firmware_files.get(rel)
            if blob is not None:
                self._send(200, blob, "application/octet-stream")
            else:
                self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        if path == prefix:
            self.send_response(308)
            self.send_header("Location", prefix + "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path.startswith(prefix + "/"):
            rel = path[len(prefix) + 1:] or "index.html"
        elif path == "/":
            rel = "index.html"
        else:
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return

        root = Path(self.server.site_root).resolve()
        full = (root / rel).resolve()
        if full != root and root not in full.parents:
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        if not full.is_file():
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        body = full.read_bytes()
        ctype = MIME_TYPES.get(full.suffix.lower(), "application/octet-stream")
        cache_control = (self.server.shell_cache_control
                         if rel in SHELL_PATHS else "no-store")
        if path in getattr(self.server, "body_stall_paths", ()):
            # Send valid headers and a partial body, then stall: probes that
            # the service-worker timeout covers response body delivery too.
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache_control)
            self.end_headers()
            try:
                self.wfile.write(body[:10])
                self.wfile.flush()
                time.sleep(6.0)
                self.wfile.write(body[10:])
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        self._send(200, body, ctype, cache_control)


def build_firmware_fixture():
    image = bytearray(4096)
    image[0] = 0xE9
    struct.pack_into("<I", image, 32, 0xABCD5432)
    image[48:53] = b"0.2.2"
    image[80:92] = b"osm_firmware"
    seed = fw_pack._read_key_text(fw_pack.DEV_KEY_FILE.read_text())
    secure_version = fw_pack._read_security_version()
    blob = fw_pack.build_package(
        bytes(image), version="0.2.2", build="pwa-e2e", board="es3c35p",
        seed=seed, secure_version=secure_version)
    rel_file = "releases/v0.2.2/osm_firmware-dev.osmfw"
    manifest = {
        "schema": 2,
        "channel": "stable",
        "releases": [{"tag": "v0.2.2", "channel": "stable"}],
        "packages": [{
            "profile": "dev", "key": "dev", "channel": "stable",
            "release": "v0.2.2", "released_at": "2026-12-25T00:00:00Z",
            "board": "es3c35p", "version": "0.2.2", "build": "pwa-e2e",
            "secure_version": secure_version, "image_size": 4096,
            "file": rel_file, "size": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
        }],
    }
    return manifest, {rel_file: blob}


def cache_keys(page):
    return page.evaluate("() => caches.keys()")


def cache_paths(page, cache_name):
    return page.evaluate("""async (name) => {
      const cache = await caches.open(name);
      return (await cache.keys()).map((req) => new URL(req.url).pathname);
    }""", cache_name)


def request_count(server, path):
    return sum(1 for p in server.requests if p == f"{PREFIX}{path}")


def main():
    SHOTS.mkdir(parents=True, exist_ok=True)
    work = tempfile.mkdtemp(prefix="osm_pwa_")
    site = Path(work) / "site"
    server = None
    browser = None
    page_errors = []
    try:
        subprocess.run(
            [sys.executable, str(STAGE_WEB), "--out", str(site)],
            check=True, capture_output=True, text=True)
        for rel in SHELL_PATHS:
            assert (site / rel).is_file(), f"stage_web missing {rel}"
        sw_text = (site / "sw.js").read_text(encoding="utf-8")
        ver_match = re.search(
            r'const SHELL_VERSION = "(v([0-9]+))";', sw_text)
        assert ver_match, "sw.js SHELL_VERSION missing"
        shell_version = ver_match.group(1)
        shell_version_num = int(ver_match.group(2))

        manifest, firmware_files = build_firmware_fixture()
        server = ThreadingHTTPServer(("127.0.0.1", 0), SiteHandler)
        server.daemon_threads = True
        server.site_root = str(site)
        server.prefix = PREFIX
        server.requests = []
        server.delay_paths = {}
        server.status_paths = {}
        server.body_stall_paths = set()
        # Shell assets are served cacheable so the runtime network-first
        # service-worker fetch must bypass the HTTP cache (cache: no-store).
        server.shell_cache_control = "public, max-age=3600"
        server.firmware_manifest = json.dumps(manifest).encode()
        server.firmware_files = firmware_files
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_address[1]}{PREFIX}/"

        with sync_playwright() as pw:
            chrome = shutil.which("google-chrome") or shutil.which("chromium")
            launch_args = {"headless": True}
            if chrome:
                launch_args["executable_path"] = chrome
            browser = pw.chromium.launch(**launch_args)
            ctx = browser.new_context(viewport={"width": 1280, "height": 840})
            page = ctx.new_page()
            page.on("pageerror", lambda e: page_errors.append(str(e)))
            page.goto(url, wait_until="load")

            # 1) Manifest link, JSON and relative icon URLs.
            link_href = page.locator('link[rel="manifest"]').get_attribute("href")
            assert link_href == "./manifest.webmanifest", link_href
            manifest_info = page.evaluate("""async () => {
              const link = document.querySelector('link[rel="manifest"]');
              const href = link ? link.href : '';
              const res = href ? await fetch(href) : null;
              const data = res && res.ok ? await res.json() : null;
              const icons = [];
              if (data && Array.isArray(data.icons)) {
                for (const icon of data.icons) {
                  const iconUrl = new URL(icon.src, href).href;
                  const r = await fetch(iconUrl);
                  icons.push({
                    src: icon.src,
                    status: r.status,
                    type: r.headers.get('content-type') || '',
                    bytes: (await r.arrayBuffer()).byteLength,
                    purpose: icon.purpose || '',
                  });
                }
              }
              return {
                href, status: res ? res.status : 0,
                ctype: res ? (res.headers.get('content-type') || '') : '',
                manifest: data, icons,
              };
            }""")
            assert manifest_info["href"].endswith(f"{PREFIX}/manifest.webmanifest"), manifest_info
            assert manifest_info["status"] == 200, manifest_info
            assert "manifest+json" in manifest_info["ctype"].lower(), manifest_info
            mf = manifest_info["manifest"]
            assert mf and mf.get("name") == "OSM Companion", mf
            assert mf.get("start_url") == "./" and mf.get("scope") == "./", mf
            assert mf.get("display") == "standalone", mf
            assert len(manifest_info["icons"]) == 3, manifest_info
            icon_purposes = []
            for icon in manifest_info["icons"]:
                assert icon["src"].startswith("./icons/"), icon
                assert icon["status"] == 200 and icon["type"] == "image/png", icon
                assert icon["bytes"] > 100, icon
                assert icon["purpose"] in ("any", "maskable"), icon
                icon_purposes.append(icon["purpose"])
            assert sorted(icon_purposes) == ["any", "any", "maskable"], icon_purposes
            print("PASS: manifest link, relative start/scope and icons")

            # 2) Service worker registers under the project subpath, activates
            #    and controls the page; cache contains only shell assets.
            reg = page.evaluate("""async () => {
              const reg = await navigator.serviceWorker.ready;
              if (!navigator.serviceWorker.controller) {
                await new Promise((resolve) => {
                  navigator.serviceWorker.addEventListener(
                    'controllerchange', () => resolve(), { once: true });
                  setTimeout(resolve, 3000);
                });
              }
              const deadline = Date.now() + 3000;
              while (reg.active && reg.active.state !== 'activated' &&
                     Date.now() < deadline) {
                await new Promise((resolve) => setTimeout(resolve, 50));
              }
              return {
                scope: reg.scope,
                script: reg.active ? reg.active.scriptURL : '',
                state: reg.active ? reg.active.state : '',
                controlled: !!navigator.serviceWorker.controller,
              };
            }""")
            assert reg["scope"] == url, reg
            assert reg["script"] == f"{url}sw.js", reg
            assert reg["state"] == "activated" and reg["controlled"], reg
            keys = cache_keys(page)
            assert keys == [f"osm-companion-shell-{shell_version}"], keys
            cache_name = keys[0]
            expected_cache = {f"{PREFIX}/{p}" for p in SHELL_PATHS}
            paths = set(cache_paths(page, cache_name))
            assert paths == expected_cache, (sorted(paths), sorted(expected_cache))
            print("PASS: service worker registration and versioned shell cache")

            # 3) Seed localStorage state (queued ciphertext only) and reload
            #    online so the shell renders a device and its queue.
            seeded = {
                "version": 1,
                "host": {"id": "host-pwa-test", "name": "Offline Host"},
                "selectedDeviceId": "OSM-001122334455",
                "devices": [{
                    "id": "OSM-001122334455",
                    "name": "Offline Device",
                    "token": "a" * 32,
                    "totpKey": "b" * 64,
                    "paired": True,
                    "fromDevice": [{
                        "id": "item-1", "msgId": "m1", "kind": "msg",
                        "recipient": "Alice",
                        "copyText": "OSM:MSG:offline-ciphertext",
                        "ts": 1700000000000,
                    }],
                    "toDevice": [],
                    "diag": {
                        "fw": "0.6.0", "board": "es3c35p", "update_key": "dev",
                        "locked": 0, "ota_supported": 1,
                    },
                    "diagUpdated": 1700000000000,
                }],
            }
            page.evaluate("(state) => localStorage.setItem('osm.companion.v1', JSON.stringify(state))",
                          seeded)
            page.reload(wait_until="load")
            page.wait_for_function(
                "document.getElementById('dev-name')?.textContent === 'Offline Device'",
                timeout=5000)
            page.locator("#tab-device").click()
            page.wait_for_selector("#fw-latest:not(.hidden)", timeout=5000)

            # 4) Firmware catalog/package stay network requests with SHA-256
            #    verification; nothing firmware-related enters Cache Storage.
            catalog_before = request_count(server, "/firmware/manifest.json")
            refreshed = json.loads(json.dumps(manifest))
            refreshed["packages"][0]["build"] = "pwa-e2e-refreshed"
            server.firmware_manifest = json.dumps(refreshed).encode()
            page.locator("#fw-check-btn").click()
            page.wait_for_function(
                "() => document.getElementById('fw-latest-text').textContent.includes('pwa-e2e-refreshed')",
                timeout=4000)
            assert request_count(server, "/firmware/manifest.json") == catalog_before + 1
            assert "Latest stable release v0.2.2" in page.locator("#fw-latest-text").inner_text()
            server.firmware_manifest = json.dumps(manifest).encode()
            fw_path = "/firmware/releases/v0.2.2/osm_firmware-dev.osmfw"
            fw_before = request_count(server, fw_path)
            page.locator("#fw-latest-btn").click()
            page.wait_for_selector("#fw-info:not(.hidden)", timeout=6000)
            info = page.locator("#fw-info").inner_text()
            assert "v0.2.2" in info and "pwa-e2e" in info and "es3c35p" in info, info
            assert request_count(server, fw_path) == fw_before + 1
            assert page.locator("#fw-file-name").inner_text() == \
                "releases/v0.2.2/osm_firmware-dev.osmfw"
            assert set(cache_paths(page, cache_name)) == expected_cache
            cached_fw = page.evaluate("""async () => ({
              catalog: !!(await caches.match(new URL('./firmware/manifest.json', location.href).href)),
              package: !!(await caches.match(new URL('./firmware/releases/v0.2.2/osm_firmware-dev.osmfw', location.href).href)),
              api: !!(await caches.match(new URL('./api/devices', location.href).href)),
            })""")
            assert cached_fw == {"catalog": False, "package": False, "api": False}, cached_fw
            print("PASS: firmware catalog/package network flow and no caching")

            # 5) Offline reload serves the cached shell, styles, app and
            #    localStorage-backed queue; catalog is unavailable offline.
            ctx.set_offline(True)
            page.reload(wait_until="load", timeout=10000)
            page.wait_for_function(
                "document.getElementById('dev-name')?.textContent === 'Offline Device'",
                timeout=5000)
            assert page.locator(".device-item").count() == 1
            assert page.locator(".queue-card").count() == 1
            assert "Alice" in page.locator(".queue-card").inner_text()
            assert page.evaluate(
                "JSON.parse(localStorage.getItem('osm.companion.v1')).host.id") == "host-pwa-test"
            assert page.evaluate("document.styleSheets.length >= 1")
            bg = page.evaluate(
                "getComputedStyle(document.querySelector('.topbar')).backgroundColor")
            assert bg not in ("rgba(0, 0, 0, 0)", "transparent"), bg
            assert page.evaluate("!!navigator.serviceWorker.controller")
            page.locator("#tab-device").click()
            assert page.locator("#fw-latest.hidden").count() == 1
            page.locator("#fw-check-btn").click()
            page.wait_for_function(
                "document.getElementById('toast').textContent.includes('No stable firmware release catalog')",
                timeout=3000)
            assert page.locator("#fw-latest.hidden").count() == 1
            page.screenshot(path=str(SHOTS / "pwa_offline.png"))
            print("PASS: cached offline shell reload and localStorage queue")

            # 5b) A stalled shell request times out (~3 s) and falls back to
            #     the cached shell instead of hanging on a flaky network.
            ctx.set_offline(False)
            styles_file = site / "styles.css"
            styles_orig = styles_file.read_text(encoding="utf-8")
            styles_file.write_text(styles_orig + "\n/* timeout-probe */\n",
                                  encoding="utf-8")
            server.delay_paths[f"{PREFIX}/styles.css"] = 6.0
            started = time.monotonic()
            cached_css = page.evaluate(
                "() => fetch('./styles.css', { cache: 'no-store' })"
                ".then((r) => r.text())")
            elapsed = time.monotonic() - started
            server.delay_paths.clear()
            styles_file.write_text(styles_orig, encoding="utf-8")
            assert cached_css == styles_orig, "expected cached stylesheet"
            assert "timeout-probe" not in cached_css
            assert elapsed < 5.0, elapsed
            print("PASS: stalled shell request falls back to cache")

            # 5b2) A response that sends headers + a partial body and then
            # stalls must also fall back to cache within the timeout.
            styles_file.write_text(styles_orig + "\n/* body-stall-probe */\n",
                                  encoding="utf-8")
            server.body_stall_paths.add(f"{PREFIX}/styles.css")
            started = time.monotonic()
            cached_css2 = page.evaluate(
                "() => fetch('./styles.css', { cache: 'no-store' })"
                ".then((r) => r.text())")
            elapsed2 = time.monotonic() - started
            server.body_stall_paths.clear()
            styles_file.write_text(styles_orig, encoding="utf-8")
            assert cached_css2 == styles_orig, "expected cached stylesheet"
            assert "body-stall-probe" not in cached_css2
            assert elapsed2 < 5.0, elapsed2
            print("PASS: stalled shell response body falls back to cache")

            # 5c) HTTP error responses (503) from the server also fall back to
            #     the cached shell instead of replacing it with an error page.
            server.status_paths[f"{PREFIX}/app.js"] = 503
            server.status_paths[f"{PREFIX}/index.html"] = 503
            cached_js = page.evaluate(
                "() => fetch('./app.js', { cache: 'no-store' }).then((r) => r.text())")
            assert cached_js == (site / "app.js").read_text(encoding="utf-8")
            page.reload(wait_until="load")
            page.wait_for_function(
                "document.getElementById('dev-name')?.textContent === 'Offline Device'",
                timeout=5000)
            assert page.title() == "OSM Companion"
            server.status_paths.clear()
            print("PASS: HTTP error shell responses fall back to cache")

            # 5d) Runtime shell fetches bypass the HTTP cache even when the
            # server marks assets cacheable. Without cache: no-store the
            # service worker could re-cache a stale HTTP-cached stylesheet
            # and never reach the network.
            styles_file = site / "styles.css"
            styles_file.write_text(styles_orig + "\n/* no-store-probe */\n",
                                   encoding="utf-8")
            before_styles = request_count(server, "/styles.css")
            try:
                fresh_css = page.evaluate(
                    "() => fetch('./styles.css').then((r) => r.text())")
                assert "no-store-probe" in fresh_css, "stale HTTP-cached CSS served"
                assert request_count(server, "/styles.css") > before_styles
                cached_css = page.evaluate("""async (name) => {
                  const cache = await caches.open(name);
                  const res = await cache.match(
                    new URL('./styles.css', location.href).href);
                  return res ? await res.text() : '';
                }""", cache_name)
                assert "no-store-probe" in cached_css
            finally:
                styles_file.write_text(styles_orig, encoding="utf-8")
            restored_css = page.evaluate(
                "() => fetch('./styles.css', { cache: 'no-store' }).then((r) => r.text())")
            assert restored_css == styles_orig
            print("PASS: runtime shell fetch bypasses HTTP cache")

            # 6) Update shell + bump service worker version; old cache must be
            #    deleted and the offline shell must serve the new content.
            ctx.set_offline(False)
            sw_file = site / "sw.js"
            sw_old = sw_file.read_text(encoding="utf-8")
            old_decl = f'const SHELL_VERSION = "{shell_version}";'
            new_version = f"v{shell_version_num + 1}"
            assert old_decl in sw_old
            sw_file.write_text(
                sw_old.replace(old_decl,
                               f'const SHELL_VERSION = "{new_version}";'),
                encoding="utf-8")
            index_file = site / "index.html"
            index_old = index_file.read_text(encoding="utf-8")
            assert "<title>OSM Companion</title>" in index_old
            index_file.write_text(
                index_old.replace("<title>OSM Companion</title>",
                                  "<title>OSM Companion Updated</title>"),
                encoding="utf-8")
            page.reload(wait_until="load")
            assert page.title() == "OSM Companion Updated"
            page.evaluate("""async () => {
              const reg = await navigator.serviceWorker.getRegistration();
              if (reg) await reg.update();
            }""")
            updated = page.evaluate("""async (newVersion) => {
              const deadline = Date.now() + 10000;
              while (Date.now() < deadline) {
                const keys = (await caches.keys()).sort();
                if (keys.length === 1 && keys[0].endsWith(`-${newVersion}`)) {
                  const cache = await caches.open(keys[0]);
                  const idx = await cache.match(
                    new URL('./index.html', location.href).href);
                  const text = idx ? await idx.text() : '';
                  if (text.includes('OSM Companion Updated')) {
                    return {
                      keys,
                      controller: !!navigator.serviceWorker.controller,
                    };
                  }
                }
                await new Promise((resolve) => setTimeout(resolve, 150));
              }
              return { timeout: true, keys: await caches.keys() };
            }""", new_version)
            assert not updated.get("timeout"), updated
            assert updated["keys"] == [f"osm-companion-shell-{new_version}"], updated
            assert updated["controller"] is True, updated
            ctx.set_offline(True)
            page.reload(wait_until="load", timeout=10000)
            assert page.title() == "OSM Companion Updated"
            page.wait_for_function(
                "document.getElementById('dev-name')?.textContent === 'Offline Device'",
                timeout=5000)
            assert page.evaluate("!!navigator.serviceWorker.controller")
            ctx.close()
            print("PASS: cache version update/invalidation and updated offline shell")

            # 7) App still loads when service workers are unavailable
            #    (insecure-context guard and rejected registration).
            ctx_nosw = browser.new_context(viewport={"width": 900, "height": 700})
            ctx_nosw.add_init_script(
                "Object.defineProperty(navigator, 'serviceWorker', "
                "{ value: undefined, configurable: true });")
            page_nosw = ctx_nosw.new_page()
            nosw_errors = []
            page_nosw.on("pageerror", lambda e: nosw_errors.append(str(e)))
            page_nosw.goto(url, wait_until="load")
            page_nosw.wait_for_selector("#empty-state", timeout=4000)
            assert page_nosw.locator("#pair-btn").count() == 1
            page_nosw.wait_for_timeout(200)
            assert not nosw_errors, nosw_errors
            ctx_nosw.close()

            ctx_blocked = browser.new_context(
                viewport={"width": 900, "height": 700},
                service_workers="block")
            page_blocked = ctx_blocked.new_page()
            blocked_errors = []
            page_blocked.on("pageerror", lambda e: blocked_errors.append(str(e)))
            page_blocked.goto(url, wait_until="load")
            page_blocked.wait_for_selector("#empty-state", timeout=4000)
            page_blocked.wait_for_timeout(200)
            assert not blocked_errors, blocked_errors
            ctx_blocked.close()
            print("PASS: app tolerates unavailable service workers")

            browser.close()
            browser = None

        assert not page_errors, f"page errors: {page_errors}"
        print("PWA TEST PASSED")
    finally:
        if browser:
            try:
                browser.close()
            except Exception:
                pass
        if server:
            server.shutdown()
            server.server_close()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
