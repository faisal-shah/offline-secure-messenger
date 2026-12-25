# Local Auth Test Site

`tools/auth_test_site/` is a loopback-only test site for exercising the OSM
device's Password Manager, TOTP Authenticator and FIDO2/U2F security-key
paths against a real browser and the real board. It is a test harness, not a
production identity provider: it binds `127.0.0.1`, stores all accounts,
credentials and sessions in memory, and uses `http://localhost`, which Chrome
treats as a secure context for WebAuthn and Web Serial.

## Run

```bash
uv run --with cryptography --no-project python3 tools/auth_test_site/server.py
# open http://localhost:8790/
```

Options: `--host localhost` (default `127.0.0.1`), `--port 8790`,
`--verbose`. Any other bind host is refused.

## Flows implemented

| Flow | Endpoints | Notes |
|---|---|---|
| Account registration | `POST /api/register` | PBKDF2-SHA256 password hash, random 20-byte Base32 TOTP secret |
| Password + TOTP login | `POST /api/login/password` | TOTP required after enablement; ±1 × 30 s step accepted (RFC 6238 HMAC-SHA1, 6 digits) |
| TOTP setup/confirm | `GET /api/totp/setup`, `POST /api/totp/confirm` | Shows secret and `otpauth://` URI; confirms with a live code |
| WebAuthn registration | `POST /api/webauthn/register/options`, `/verify` | ES256/P-256 only; resident/discoverable by default, `resident_key: false` registers a non-discoverable U2F-style credential |
| WebAuthn login | `POST /api/webauthn/login/options`, `/verify` | Usernameless discoverable login when no username is supplied; non-discoverable keys require the username so `allowCredentials` is offered |
| Session/logout | cookie `osm_auth_site_sid`, `GET /api/me`, `POST /api/logout` | `HttpOnly; SameSite=Lax`; Origin and Host are validated |
| Diagnostics | `GET /api/health`, `GET /api/webauthn/credentials` | In-memory credential list and signature counters |

The server verifies the full WebAuthn ceremony client-side data: challenge,
origin, `crossOrigin`, RP ID hash, user-presence flag, ES256 attestation
(`none` or `packed` self-attestation), credential ID consistency, assertion
signature, user handle (when returned), and monotonic signature counters. The
frontend supports both "Register security key" modes and lets you pick the
device's TOTP entry source when testing the Authenticator.

## Automated browser tests

```bash
uv run --with pytest --with cryptography --with playwright --no-project \
    pytest tests/auth_site_test.py -q
```

`tests/auth_site_test.py` starts the server, drives Chromium headless with a
CDP virtual CTAP2 authenticator (resident key + user presence) and covers:

- registration, TOTP confirmation, wrong-password/wrong-TOTP rejections and
  password+TOTP login;
- discoverable FIDO2 registration and usernameless + username-scoped login;
- non-discoverable U2F-style registration (`isResidentCredential=false`) and
  `allowCredentials` login.

`./dev test authsite` runs the same suite through the test runner; it is also
included in the `standard` group.

## Hardware end-to-end tests

### BLE FIDO + device TOTP (`tests/auth_site_hardware_test.py`)

Gated by `OSM_HARDWARE_AUTH_SITE_TEST=1`. Requires the dev board in
USB-Serial/JTAG mode with PIN `123456`, touchscreen debug console
(`CONFIG_OSM_DEBUG_UI=y`), and a BlueZ-bonded host (default address
`CC:68:C7:8D:F3:BE`, override `OSM_BLE_ADDRESS`):

```bash
OSM_HARDWARE_AUTH_SITE_TEST=1 uv run --with pytest --with cryptography \
    --with bleak --with pyserial --no-project \
    pytest tests/auth_site_hardware_test.py -q
```

It verifies:

1. **Password/TOTP**: syncs the device clock through the Date & Time screen,
   provisions the site's TOTP secret into the OSM Authenticator, logs into the
   site using the code rendered on the device, then deletes the test entry.
2. **FIDO2 over BLE FIDO GATT**: CTAP2 `MakeCredential` (rk=true) verified by
   the site's attestation check, usernameless `GetAssertion` verified by the
   site's ES256 assertion check, then `Reset`.
3. **U2F-style over BLE**: `MakeCredential` with rk=false, username-scoped
   `GetAssertion` with `allowList`, then `Reset`.

### USB composite FIDO + keyboard + CDC (`tests/usb_composite_hardware_test.py`)

Gated by `OSM_HARDWARE_USB_TEST=1`. If the board is in USJ mode the module
fixture arms a one-shot composite boot automatically; otherwise it attaches to
the active `303a:8053` composite device. The dev-only debug console multiplexed
on the CDC interface drives unlock and on-device approvals:

```bash
OSM_HARDWARE_USB_TEST=1 uv run --with pytest --with pyserial --with pynacl \
    --with cryptography --with pillow --with bleak --with pyusb --no-project \
    pytest tests/usb_composite_hardware_test.py -q -s
```

Coverage:

- protocol v2 pairing, DIAG, TOTP v2 provisioning + UI verification/delete,
  challenge-response reconnect auth, and debug/Protocol stream demultiplexing
  on one CDC port;
- FIDO HID flows against this site (resident and U2F-style non-resident) plus
  `U2F_VERSION`;
- Password Manager → USB HID keyboard output validated through Linux evdev
  for `OSMtest123` (including Shift);
- signed OTA with the real `firmware/build/osm_firmware.bin`, reboot into the
  inactive slot and persisted host record.

## Security notes

- Test-only: memory-only accounts, no rate limiting, no persistence, fixed
  local origin. Never expose beyond `localhost`.
- TOTP replay protection and account recovery are intentionally out of scope.
- The device must only use development firmware and a development signing key
  during these tests; never burn production eFuses or provision production
  secrets on a bench board.
