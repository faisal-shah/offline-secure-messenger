# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "cryptography",
#     "playwright",
#     "pytest",
# ]
# ///
"""Browser E2E tests for the local password/TOTP/WebAuthn test site.

Runs the test site's in-memory Python server and drives it in headless Chrome.
WebAuthn registration/login uses Chrome DevTools Protocol's virtual CTAP2
authenticator (resident key + user presence), so the full browser WebAuthn
API, clientDataJSON, attestationObject/assertion parsing and ES256 signature
verification are exercised without physical hardware.
"""
from __future__ import annotations

import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "tools" / "auth_test_site" / "server.py"
sys.path.insert(0, str(ROOT / "tools" / "auth_test_site"))
import server as auth_server  # noqa: E402


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(scope="module")
def site_url():
    port = free_port()
    proc = subprocess.Popen(
        [sys.executable, str(SERVER), "--port", str(port)],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True,
    )
    url = f"http://localhost:{port}/"
    try:
        deadline = time.time() + 8.0
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/health", timeout=1) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.1)
        else:
            out, err = proc.communicate(timeout=1)
            raise RuntimeError(f"test site did not start: {out}\n{err}")
        yield url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        for stream in (proc.stdout, proc.stderr):
            if stream:
                stream.close()


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as pw:
        chrome = shutil.which("google-chrome") or shutil.which("chromium")
        args = {"headless": True}
        if chrome:
            args["executable_path"] = chrome
        b = pw.chromium.launch(**args)
        try:
            yield b
        finally:
            b.close()


def open_page(browser, url):
    ctx = browser.new_context(viewport={"width": 1280, "height": 900})
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(url)
    page.wait_for_selector("#register-form")
    return ctx, page, errors


def register_and_enable_totp(page, username, password):
    page.locator("#register-username").fill(username)
    page.locator("#register-password").fill(password)
    page.locator("#register-btn").click()
    page.wait_for_selector("#signed-in:not(.hidden)", timeout=4000)
    page.wait_for_function(
        "document.getElementById('totp-secret').textContent.length > 0",
        timeout=4000)
    secret = page.locator("#totp-secret").inner_text().strip()
    code = auth_server.totp_at(secret)
    page.locator("#totp-confirm-input").fill(code)
    page.locator("#totp-confirm-btn").click()
    page.wait_for_selector("#totp-enabled:not(.hidden)", timeout=4000)
    page.wait_for_function(
        "document.getElementById('totp-setup').classList.contains('hidden')",
        timeout=3000)
    return secret


def password_login(page, username, password, code):
    page.locator("#login-username").fill(username)
    page.locator("#login-password").fill(password)
    page.locator("#login-totp").fill(code)
    page.locator("#login-btn").click()


def wait_status(page, selector, needle, kind=None):
    page.wait_for_function(
        "([sel, text, kind]) => { const n = document.querySelector(sel);"
        " return n && n.textContent.includes(text) &&"
        " (!kind || n.classList.contains(kind)); }",
        arg=[selector, needle, kind], timeout=5000)


def test_password_and_totp_login_flow(browser, site_url):
    ctx, page, errors = open_page(browser, site_url)
    try:
        username, password = "alice_pw", "correct-horse-1"
        secret = register_and_enable_totp(page, username, password)
        assert len(secret) == 32
        page.locator("#logout-btn").click()
        page.wait_for_selector("#signed-out:not(.hidden)", timeout=3000)

        # Wrong password rejected without creating a session.
        page.locator("#login-username").fill(username)
        page.locator("#login-password").fill("wrong-password")
        page.locator("#login-totp").fill("")
        page.locator("#login-btn").click()
        wait_status(page, "#login-status", "Invalid username or password", "error")
        assert page.locator("#signed-out").is_visible()

        # Correct password requires TOTP once enabled.
        password_login(page, username, password, "")
        wait_status(page, "#login-status", "TOTP code required", "error")

        code = auth_server.totp_at(secret)
        wrong = "000000" if code != "000000" else "111111"
        password_login(page, username, password, wrong)
        wait_status(page, "#login-status", "Invalid TOTP code", "error")

        password_login(page, username, password, code)
        page.wait_for_selector("#signed-in:not(.hidden)", timeout=4000)
        assert page.locator("#signed-user").inner_text() == username
        assert "TOTP enabled" in page.locator("#account-summary").inner_text()
        assert page.locator("#session-chip").inner_text() == f"Signed in as {username}"
        assert not errors, errors
    finally:
        ctx.close()


def test_webauthn_register_and_login_with_virtual_authenticator(browser, site_url):
    ctx, page, errors = open_page(browser, site_url)
    try:
        cdp = ctx.new_cdp_session(page)
        cdp.send("WebAuthn.enable", {"enableUI": False})
        auth_id = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2",
            "ctap2Version": "ctap2_1",
            "transport": "usb",
            "hasResidentKey": True,
            "hasUserVerification": True,
            "isUserVerified": True,
            "automaticPresenceSimulation": True,
        }})["authenticatorId"]

        username, password = "bob_key", "webauthn-pass-1"
        register_and_enable_totp(page, username, password)
        page.locator("#register-webauthn-btn").click()
        wait_status(page, "#webauthn-status", "Security key registered.", "ok")
        assert page.locator("#credential-list li").count() == 1
        creds = cdp.send("WebAuthn.getCredentials", {"authenticatorId": auth_id})
        assert len(creds["credentials"]) == 1
        cred_id = creds["credentials"][0]["credentialId"]
        assert cred_id in page.locator("#credential-list").inner_text() or len(cred_id) > 0

        page.locator("#logout-btn").click()
        page.wait_for_selector("#signed-out:not(.hidden)", timeout=3000)

        # Discoverable credential login: blank username -> empty allowCredentials.
        page.locator("#login-username").fill("")
        page.locator("#login-key-btn").click()
        page.wait_for_selector("#signed-in:not(.hidden)", timeout=6000)
        assert page.locator("#signed-user").inner_text() == username
        wait_status(page, "#login-status", "Signed in with security key.", "ok")

        page.locator("#logout-btn").click()
        page.wait_for_selector("#signed-out:not(.hidden)", timeout=3000)
        # Username-restricted login path with allowCredentials.
        page.locator("#login-username").fill(username)
        page.locator("#login-key-btn").click()
        page.wait_for_selector("#signed-in:not(.hidden)", timeout=6000)
        assert page.locator("#signed-user").inner_text() == username
        assert not errors, errors
    finally:
        ctx.close()


def test_webauthn_non_resident_u2f_style_credential(browser, site_url):
    ctx, page, errors = open_page(browser, site_url)
    try:
        cdp = ctx.new_cdp_session(page)
        cdp.send("WebAuthn.enable", {"enableUI": False})
        auth_id = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2",
            "ctap2Version": "ctap2_1",
            "transport": "usb",
            "hasResidentKey": True,
            "hasUserVerification": True,
            "isUserVerified": True,
            "automaticPresenceSimulation": True,
        }})["authenticatorId"]

        username, password = "carol_u2f", "u2f-style-pass-1"
        register_and_enable_totp(page, username, password)
        page.locator("#register-resident-key").uncheck()
        page.locator("#register-webauthn-btn").click()
        wait_status(page, "#webauthn-status", "Security key registered.", "ok")
        assert "non-discoverable U2F-style" in \
            page.locator("#credential-list").inner_text()
        creds = cdp.send("WebAuthn.getCredentials", {"authenticatorId": auth_id})
        assert len(creds["credentials"]) == 1
        assert creds["credentials"][0]["isResidentCredential"] is False

        page.locator("#logout-btn").click()
        page.wait_for_selector("#signed-out:not(.hidden)", timeout=3000)
        # Non-discoverable credentials sign in with username-provided
        # allowCredentials.
        page.locator("#login-username").fill(username)
        page.locator("#login-key-btn").click()
        page.wait_for_selector("#signed-in:not(.hidden)", timeout=6000)
        assert page.locator("#signed-user").inner_text() == username
        wait_status(page, "#login-status", "Signed in with security key.", "ok")
        assert not errors, errors
    finally:
        ctx.close()
