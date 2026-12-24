# TOTP Authenticator Exploration (Feature Branch)

Status: implemented on `feature/password-manager-fido`; shared C application
code builds for the desktop simulator and ESP32-S3 firmware, with a static
Companion App provisioning UI and encrypted vault-tier storage. The device
generates codes fully offline from the device clock; no network is required.

## 1. Standards and exact conventions

### 1.1 RFC 4226 / RFC 6238

- HOTP (RFC 4226) is `HMAC(K, counter)` with the standard dynamic truncation:
  `offset = digest[len - 1] & 0x0f`, 31-bit big-endian value masked with
  `0x7fffffff`, then `value mod 10^digits`.
- TOTP (RFC 6238) uses `counter = floor(unix_seconds / period)` encoded as an
  8-byte big-endian integer. Defaults: `period = 30` seconds, `digits = 6`,
  algorithm `SHA1`. Supported algorithms: `SHA1` (HMAC-SHA-1), `SHA256`
  (HMAC-SHA-256), `SHA512` (HMAC-SHA-512). Supported digits: `6`, `7`, `8`;
  `period` range `1..300` seconds.
- Crypto uses mbedTLS (`mbedtls_md_hmac` / SHA-1/256/512) in the shared C code
  and WebCrypto HMAC in the Companion test helpers. Shared C is tested against
  the RFC 6238 SHA-1/SHA-256/SHA-512 vectors at `T=59`, `1111111109`,
  `1111111111`, `1234567890`, `2000000000`, `20000000000`, straight from the
  shared `totp_generate_code()` path (simulator `CMD:TOTP_CALC`).
- Device clock source is `hal_time_now()` (simulator host clock with settable
  offset; firmware ESP32-S3 internal RTC / NVS clock). If
  `!hal_time_is_set()` (epoch outside 2000-01-01..2100-01-01), the UI shows
  `------` plus a "Device clock is not set" warning instead of a misleading
  code; setting time in **Date & Time** or syncing `OSM:TIME` refreshes codes.
- Codes display as zero-padded decimal strings; the device updates codes,
  remaining seconds (`period - (epoch % period)`) and the progress bar once per
  second from `app_transport_poll()`'s 1-second tick.

### 1.2 `otpauth://` Key URI format

Accepted form: `otpauth://totp/<label>?secret=...&issuer=...&algorithm=...&digits=...&period=...`

- Scheme and type are case-insensitive; only `totp` is accepted. `otpauth://hotp/...`
  is rejected with "HOTP is not supported; only TOTP"; other types/schemes are
  rejected with clear errors.
- `<label>` is required and is split at the first **raw** `:` (before
  percent-decoding, matching the Key URI issuer-prefix convention) into
  optional `issuer:account`; otherwise the whole decoded label is the account.
  Both parts are percent-decoded (`%XX`, UTF-8 validated; invalid encoding is
  rejected). `+` is literal plus (not form-space). Account must be 1-63 UTF-8
  bytes with no control characters; issuer optional 1-63 bytes; issuer prefix
  must match the `issuer` query parameter if both are present.
- Query parameters are case-sensitive keys, with no duplicate/unknown
  parameters and no fragments (`#`). Values are percent-decoded:
  - `secret` required: RFC 4648 Base32 (`A-Z`, `2-7`), case-insensitive,
    ignores ASCII whitespace and hyphens, optional valid trailing padding
    accepted; canonicalized to uppercase unpadded Base32. Decoded length
    must be `10..64` bytes (80 bits minimum, rejects tiny/oversized secrets;
    trailing non-zero pad bits are rejected).
  - `issuer` optional non-empty 1-63 bytes (see mismatch rule above).
  - `algorithm` optional `SHA1` (default), `SHA256` or `SHA512`.
  - `digits` optional `6` (default), `7` or `8`.
  - `period` optional integer `1..300` seconds (default `30`).
- Entry **name/title** is derived from `issuer`/`account` (`issuer: account`,
  truncated safely to 47 UTF-8 bytes) unless the device local-add modal's
  optional name or the Companion raw-Base32 name overrides it. Titles are
  1-47 visible bytes without control characters.
- Device local add accepts either a pasted `otpauth://` URI or a raw Base32
  secret (with optional entry name); the same C parser validates both. Raw
  Base32 entries default to title `TOTP entry`, SHA1/6/30, empty issuer/account.

The C parser (`osm/src/totp.c`) and JavaScript parser (`companion-app/totp.js`)
implement the same rules/limits and error semantics; standalone URI tests
cover percent decoding/escaping, defaults, malformed percent escapes,
issuer/label mismatches, unsupported algorithms/digits/periods, duplicate and
unknown parameters, HOTP rejection, and oversized fields.

## 2. QR code images in the Companion App

- Vendored library: **jsQR 1.4.0** (`companion-app/vendor/jsQR.js`,
  unmodified `dist/jsQR.js` from the upstream 1.4.0 package,
  <https://github.com/cozmo/jsQR>), licensed **Apache-2.0**; full license text
  is in `companion-app/vendor/JSQR_LICENSE.txt` and attribution in
  `companion-app/vendor/README.md`. The browser loads it as a classic script
  (`./vendor/jsQR.js`) before the ES module app; there is no runtime CDN or
  network dependency. `tools/ci/stage_web.py` stages `totp.js` and the
  `vendor/` files with the app (10 files total for Pages/CI).
- The Authenticator tab accepts:
  1. a pasted `otpauth://totp/...` URI,
  2. a pasted raw Base32 secret with optional name/issuer/account and
     algorithm/digits/period controls (defaults SHA1/6/30),
  3. a QR image picked via file input, dropped on the drop zone, or pasted
     from the clipboard when the Authenticator tab is active.
- Image handling is local: `createImageBitmap`/Image → canvas (scaled to max
  1400 px) → `getImageData()` → `jsQR(...)`; the decoded text is inserted
  into the provisioning input and re-parsed with the same validator. Non-image files,
  images >8 MB, QR images with no code, and QR codes containing HOTP/unsupported
  URIs produce explicit errors. The image bytes never leave the browser.
- Tested with committed PNG fixtures generated by
  `companion-app/tests/make_qr_fixtures.py` (`uv run --with qrcode --with
  pillow --no-project python3 companion-app/tests/make_qr_fixtures.py`):
  `totp_qr_sha1.png`, `totp_qr_sha256.png`, `totp_qr_invalid_hotp.png`,
  `totp_not_qr.png`. Node tests decode the generated PNGs directly through
  the vendored library (with a small PNG reader) and Playwright tests pick,
  drop, and paste them in the real UI.

## 3. Companion preview and provisioning protocol

### 3.1 Preview

The parsed entry is shown before sending: Name, Issuer, Account, Algorithm,
Digits, Period, and a masked Secret (`•••••••• (N Base32 chars)`); raw secret
characters are never placed in the preview text. The Send button is enabled
only when the preview is valid and the selected device is paired and connected.

### 3.2 Wire format

New authenticated message:

```
OSM:TOTP:1:<host_id>:<nonce_b64url>:<ciphertext_b64url>
```

- `host_id` must equal the authenticated session's paired host ID.
- `nonce_b64url`: 16 base64url chars = 12 random bytes (96-bit AES-GCM IV).
- `ciphertext_b64url`: AES-256-GCM ciphertext || 16-byte tag (WebCrypto
  layout), base64url unpadded, bounded so the whole envelope is ≤ 2047 bytes
  (the existing OSM envelope/TCP/`MAX_CIPHER_LEN` limit, also checked in JS).
- Key derivation: `K = SHA-256(UTF-8("OSM:TOTP-KEY-V1:" || pairing_token))`,
  where `pairing_token` is the 32-hex per-host secret stored in the device's
  encrypted device-tier host record and in the browser's
  `localStorage["osm.companion.v1"]`.
- Additional authenticated data: `AAD = UTF-8("OSM:TOTP:1:" || host_id || ":" ||
  device_id)`; this binds the ciphertext to the host and OSM device ID.
- Plaintext is a strict JSON object:
  `{"v":1,"title":"...","issuer":"...","account":"...","secret":"<canonical Base32>","algorithm":"SHA1|SHA256|SHA512","digits":6|7|8,"period":1..300}`
  (JSON escaping supported; unknown/duplicate/missing fields, invalid
  title/issuer/account/secret/algorithm/digits/period, `\u0000`/control
  escapes and invalid UTF-8 are rejected).

Device responses (envelopes over the existing TX characteristic/queue):

- Success: `OSM:TOTP_OK:<entry_id>` (no title/issuer/account/secret echoed).
- Errors: `OSM:TOTP_ERR:<code>` with `unauth`, `locked`, `bad_crypto`,
  `invalid`, `full`, `storage`.

### 3.3 Authentication, locked behavior, duplicates and logging

- `on_ca_message()` intercepts `OSM:TOTP:` before the generic unauthenticated
  and locked branches:
  - unauthenticated session → `OSM:TOTP_ERR:unauth`, nothing stored, transport
    ACKed so the host gets an explicit result;
  - authenticated but locked or vault key not ready → `OSM:TOTP_ERR:locked`,
    nothing queued or stored; after unlock the Companion can retry;
  - malformed outer envelope (version/host/nonce/ciphertext encoding/size) →
    `OSM:TOTP_ERR:invalid`; valid encoding but wrong token/AAD/tampered tag →
    `OSM:TOTP_ERR:bad_crypto`.
- An unlocked device accepts the authenticated encrypted entry directly (no
  extra on-device confirmation prompt): the threat model already trusts a
  paired host token to unlock-session control; the vault must be unlocked,
  the host must be authenticated, and the payload is rejected if the vault key
  is not ready. The device UI list refreshes live if visible.
- Duplicate provisioning is idempotent: an entry with the same issuer, account,
  secret, algorithm, digits and period returns `OSM:TOTP_OK:<existing_id>`
  without adding another row. Capacity is 16 entries (`OSM:TOTP_ERR:full`).
- No TOTP secret, title, issuer, account, outer envelope or decrypted JSON is
  logged. The CA→OSM log prints `[control envelope]` for `OSM:TOTP:`; device
  logs only generic "TOTP entry provisioned"/rejection messages. Responses
  echo only the numeric entry ID or an error code. The raw secret is wiped
  from the C decrypted plaintext buffer/parsed struct after use, and the browser
  does not persist TOTP entries or secrets (in-memory preview only; the input
  textarea necessarily holds pasted/decoded text while editing).

### 3.4 Security properties and limitations (no link-encryption claim)

- The existing OSM transport (TCP simulator/BLE GATT) is **not encrypted at the
  link layer** and has no NimBLE bonding/LESC. No link encryption was added.
  What protects this protocol is application-layer AES-256-GCM using the
  per-host pairing token as the key seed plus GCM authentication of
  host/device IDs and ciphertext. The token itself is created and returned in
  `OSM:PAIR_OK` over that same unencrypted link during initial pairing, and
  is also sent in `OSM:HELLO` on every reconnect under the existing transport
  design (accepted G2 residual risk). A passive/active attacker present at
  pairing or on any later reconnect can capture the token, impersonate the
  host, and derive the TOTP key to decrypt/inject provisioning envelopes.
  Treat the link/trusted radio as the trust boundary until G2 link security or
  challenge-response authentication is implemented; hardware BLE bonding/LESC
  is out of scope.
- A paired host with the token is authorized to provision entries while the
  device is unlocked; no physical confirmation or per-entry PIN re-auth is
  requested. Replaying a captured submission re-adds an entry only if it was
  deleted (same fields are otherwise idempotent); a compromised host token can
  add entries regardless.
- Browser-side state: pasted URI/secret lives in page memory and the form
  input while provisioning; it is not written to localStorage. QR decoding is
  local canvas work; a malicious image only yields text parsed by the strict
  URI parser.
- Device at-rest storage relies on the existing `OSM2` encrypted vault tier;
  RAM/wiping relies on the device PIN/lock lifecycle and lacks a secure
  element/tamper protection (same limits as the password manager). On-device
  codes are displayed in plaintext on the touchscreen and can be
  shoulder-surfed/screenshot-captured; there is no per-code HID output or
  anti-screenshot mechanism.

## 4. Device UI and storage

### 4.1 UI flow

Navigation: **Home → Authenticator** tile, or
**Contacts → Device & Hosts → Device tab → Authenticator** (`totp_btn`,
scroll the Device tab). New screens `SCR_TOTP` (list) and `SCR_TOTP_ENTRY`
share the existing status bar/header/back/modal/touch keyboard conventions.
Back from the list returns to Home (or Device & Hosts when opened there).

- List (`osm/src/screens/scr_totp.c`): header `Authenticator`, `+`
  (`totp_add_btn`), scrollable `totp_list`, empty state `totp_empty`. Rows
  `totp_entry_row:<id>` show title `totp_entry_name:<id>`, issuer/account or
  fallback `totp_entry_meta:<id>`, live code `totp_entry_code:<id>`, countdown
  `totp_entry_remaining:<id>` and progress bar `totp_entry_progress:<id>`.
  Codes update every second; tapping a row opens the entry.
- Add modal: `totp_new_title_input` (optional), `totp_new_uri_input`
  (`otpauth://` URI or Base32 secret), `totp_new_error`,
  `totp_new_cancel_btn`, `totp_new_save_btn`. It validates through the shared
  C parser (`totp_parse_uri` / `totp_decode_secret`), rejects duplicates,
  and fits above the 208 px keyboard.
- Entry (`osm/src/screens/scr_totp_entry.c`): header edit icon `totp_edit_btn`
  ↔ done `totp_done_btn`; code card shows `totp_entry_title`,
  `totp_entry_subtitle`, large `totp_code`, `totp_progress`, `totp_remaining`,
  hidden `totp_clock_warning` when the clock is unset; details card shows
  `totp_meta` (`SHA1 - 6 digits - 30 s` style ASCII separators), `totp_issuer`,
  `totp_account`, masked `totp_secret_masked` (`Secret masked (N bytes)`) and
  `totp_entry_hint`. Edit mode reveals `totp_rename_entry_btn` and
  `totp_delete_entry_btn`: rename modal (`totp_rename_input`,
  `totp_rename_error`, `totp_rename_cancel_btn`, `totp_rename_save_btn`);
  delete confirmation (`totp_delete_prompt`, `totp_delete_cancel_btn`,
  `totp_delete_confirm_btn`).

### 4.2 Encrypted storage and lifecycle

- File: `data_totp.json` in `SEC_TIER_VAULT` via
  `secure_storage_write()/read()` (`OSM2` chunked XSalsa20-Poly1305 under
  `K_vault`, random per-file salt, authenticated length, atomic temp+rename).
  File name is not secret; contents/lengths are encrypted.
- State: `g_app.totp_entries[MAX_TOTP_ENTRIES]`, `totp_count`,
  `next_totp_id`; limit 16 entries; each entry stores `id`, `title`, `issuer`,
  `account`, raw decoded secret bytes (≤64), algorithm, digits, period.
- Serialization: strict fixed-schema JSON (`version: 1`, `entries`) with
  escaped strings and canonical Base32 secrets. The strict parser rejects
  truncated/trailing data, unknown/missing keys, out-of-range algorithm/
  digits/period, invalid secrets/titles/accounts, duplicate IDs and oversized
  values; any failure wipes RAM and returns false.
- Fail-closed integration: `app_load_vault()` loads `totp_load()` and treats
  failure as corrupt vault (`storage_corrupt`/`storage_error`, locks vault key,
  leaves lock screen offering existing **Erase and recover**); missing identity
  vault-data check includes `data_totp.json`. Saves happen immediately on
  add/rename/delete/provisioning and roll back RAM from the encrypted file on
  write failure (`storage_error`, `storage_full` on `LFS_ERR_NOSPC`).
- Lock/erase: `app_clear_vault()` wipes all TOTP entries and secrets;
  `app_clear_ui_sensitive()` wipes TOTP modal inputs, hides modals and clears
  all entry labels; screen-leave cleanup also masks inactive entry/list text on
  Home swipe or navigation. `app_lock_device()`, unlock reload, `app_deinit()`
  (saves when unlocked) and factory/recovery erase all route through the same
  cleanup. Factory erase removes LittleFS/NVS; microSD is not used for TOTP
  data. Secrets never appear in titles/labels/logs/debug commands.
- Validation hardening: titles/labels/accounts/issuers are UTF-8 validated
  with byte limits (UI feedback names the byte budget; URI input accepts up to
  `TOTP_MAX_URI_LEN`); field labels are validated before any copy; ID
  `UINT32_MAX` is rejected and allocation skips/avoids collisions; if a save
  fails and rollback load also fails, the vault is marked corrupt and locks
  fail-closed (recovery erase) instead of remaining unlocked with empty RAM.
- Clock UI: both list and entry show an explicit unset-clock warning; the
  Date & Time screen refreshes TOTP list/entry on return so codes reappear
  immediately after setting the clock.

## 5. Validation performed

- `./dev test standard --no-build` — passed: tooling 12, Node 29 (protocol/transport/firmware/TOTP/RFC/QR), bridge 5, builtin 99 checks + 33 screenshots + smoke, touch 43, firmware_update 10, fuzz 4, fido2 13, E2E 59, webui (12 browser flows + 6 Authenticator/QR scenarios).
- Touch suites (43 tests in 144.77 s) include TOTP protocol/UI/data coverage: RFC 6238 SHA1/SHA256/SHA512 vectors through shared C code; URI percent-decoding/escaping/defaults/HOTP/unsupported/invalid secrets/errors; Base32 tolerance; authenticated provisioning success, idempotent duplicate, unauth/no-host denial, wrong token/tamper/AAD/crypto, malformed envelopes, invalid decrypted JSON, `\u0000`/control escapes, invalid UTF-8 and duplicate/missing/oversized fields, locked denial + unlock retry, capacity full; device UI add via raw Base32 and URI, duplicate rejection, live code/countdown tick, entry view metadata/masked secret, rename validation/save, delete cancel/confirm, persistence across reload, lock/modal wipe and swipe-leave cleanup; encrypted-at-rest scan for title/issuer/account/secret, log redaction, RAM wipe on lock/wrong PIN, restore after unlock, corrupt `data_totp.json` fail-closed + recovery erase, factory erase removing store.
- Companion web UI (`companion-app/tests/totp_ui_test.py`): URI/Base32 preview, QR file/drop/paste decode with generated fixtures via vendored jsQR, invalid/non-QR feedback, failed-QR-after-valid-preview status (existing input explicitly left unchanged), rapid two-file decode race (newest started wins), send ACK `#N`, device entry verification, locked-device error and retry after unlock.
- `./dev test asan` — passed in 252.3 s (built-in 99, touch/Home 30, 4 critical E2E, firmware_update 10, fuzz 4, fido2 13).
- `tools/ci/static_analysis.py` — 62 simulator C sources and 21 firmware C sources, 0 analyzer findings.
- Firmware builds: dev **1,520,800 B (`0x1734a0`)** — 27.5% free in each 2 MB ES3C35P OTA slot, 13,472 B over the optional dev 4 MB FH4R2 slot; QEMU **997,696 B (`0xf3940`)** — 4.9% free in its 1 MB factory slot; signed production **1,445,888 B (`0x161000`)** — unchanged aligned image, 61,440 B raw headroom in the 4 MB production slot (zero aligned growth). Shared firmware sources include `totp.c`, `data/totp_store.c`, `scr_totp.c`, `scr_totp_entry.c`, `text_util.c`; sdkconfig defaults enable `CONFIG_MBEDTLS_SHA1_C`, `CONFIG_MBEDTLS_SHA512_C`, `CONFIG_MBEDTLS_GCM_C`. QEMU firmware tests passed 122/122.
- Physical dev board (final 0.3.0 dev image, no fuses burned, PIN `123456`): UI erase/fresh-setup 2/2 (74.68 s); feature UI 1/1 (43.71 s: Home tiles/swipe, Security Key screen, Password Manager CRUD/HID stub, local TOTP add/swipe Home/lock/unlock/delete); storage/persistence 1/1 (48.15 s); Companion web-app E2E over BLE 1/1 (39.06 s: encrypted TOTP provisioning from the browser, live on-device SHA256/8-digit code matching RFC output, deletion via touch UI, message decrypt/ACK, web unpair, locked pairing denial); recovery/watchdog 1/1 (78.48 s, destructive erase skipped).
- Fixtures generated with `qrcode`/`pillow`; Node tests additionally decode generated PNG files through `vendor/jsQR.js` (including non-QR image). Screenshots inspected for device empty/list/entry/edit/fail-closed/erase states and Companion URI/QR/locked views.
- Not run: real USB HID output from the firmware (stub reports no keyboard), production-fuse provisioning, physical power-cut/fault injection, peripheral camera capture beyond synthetic file/drop/paste events.
## 6. Known gaps / next steps

- No BLE bonding/LESC or link encryption; provisioning confidentiality depends
  on the pairing token secret and pairing ceremony (as documented above).
- No physical confirmation prompt per provisioning request; a paired host can
  add entries whenever the vault is unlocked. Add a device approval modal
  (`OSM:TOTP_OK` after touch approve) if the threat model requires it.
- No HOTP/steam/other OTP types, no issuer/account editing on-device (rename
  only; delete/re-add or reprovision to change metadata), no entry search,
  reordering, export/backup, or secret display/QR export.
- Codes are visible on screen; no auto-hide/screenshot protection, no HID
  output for codes, no PIN re-auth per entry.
- No camera-based QR scanning (image file/drop/paste only); jsQR handles static
  images with the 1400 px cap and 8 MB input limit.
- Replayed captured provisioning envelopes can re-add a deleted entry while
  the host token remains valid; a replay cache/nonce ledger is not persisted.
- TOTP provisioning key derivation inherits the same unencrypted-link token
  exposure as `OSM:HELLO` (see §3.4 / G2); no separate link-bound secret.
- Clock accuracy depends on manual/Companion time sync and the device RTC (no
  battery-backed RTC); unset clock shows a warning instead of codes.
- No anti-phishing verification of issuer/account (e.g. mismatch warnings),
  and secrets/titles are stored as encrypted JSON via OSM2 (no per-entry
  keys). A stolen unlocked device/PIN/root remains the primary risk, same as
  the password manager.
