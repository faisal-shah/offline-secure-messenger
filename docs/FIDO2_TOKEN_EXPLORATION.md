# FIDO2 / U2F Security-Key Token Exploration

Status: implemented in the shared C application, desktop simulator and
ESP32-S3 firmware (`osm/src/fido/`, `screens/scr_fido_prompt.c`,
`tests/fido2_test.py`). Firmware wires BLE FIDO GATT service `0xFFFD` and the
USB-OTG composite FIDO HID interface (usage page `0xF1D0`, 64-byte reports);
see [`USB_OTG_COMPOSITE.md`](USB_OTG_COMPOSITE.md). It is a prototype
security key (no secure element/certification) and does not change OSM
pairing, messaging, vault, firmware-update or lock behavior.

## 1. Feasibility summary

| Question | Finding |
|---|---|
| Can the ESP32-S3 act as a FIDO2/U2F authenticator? | Yes at the protocol/crypto level. CTAP2 (`FIDO_2_0` + `U2F_V2`) over CBOR and CTAP1/U2F APDUs work in the simulator and use mbedTLS P-256/ECDSA, also available in ESP-IDF v5.5. |
| Is it a secure-element security key? | No. ESP32-S3 has no isolated secure element, no tamper mesh, no hardware key-use policy, and no certified TRNG. Production eFuse `HMAC_UP` + Secure Boot v2 + flash encryption protect the OSM vault at rest and in transit from flash dumps, but FIDO private keys still live in RAM while unlocked and software ECDSA runs on the app MCU. Dev boards expose JTAG/serial and are not theft-resistant. |
| Does P-256 work on the target? | Yes via mbedTLS ECP/ECDSA/SHA-256 (`libmbedcrypto` on host, IDF `mbedtls` component on firmware). ESP32-S3 has no dedicated ECC sign accelerator, so signing is software big-integer math; measure latency/power on hardware. Firmware dev image grew from 1,400,400 B to 1,445,152 B (`0x160d20`, 31% of the 2 MB OTA slot free). Static FIDO state (~15.5 KB) is placed in PSRAM via `EXT_RAM_BSS_ATTR` to preserve internal heap. |
| Can the touchscreen provide user presence? | Yes. A top-layer modal shows the operation, RP ID, account, warning, 30 s countdown and Cancel/Approve buttons. Touch taps go through the existing tap-release guard; screen wake and keep-awake are handled; denial/timeout returns the correct CTAP2/U2F errors. |
| Can existing NimBLE support FIDO BLE? | Yes; implemented. Firmware registers service `0xFFFD` alongside OSM GATT `0xFE00`, HOGP `0x1812` and DIS, with Control Point/Length/Revision/Status characteristics. NimBLE enables LE Secure Connections and persisted bonds; FIDO and HOGP require bonded encrypted links and share the 4-connection time-multiplexed slot budget with OSM GATT. |
| Can USB HID coexist with dev flashing/console? | Not simultaneously on the shared GPIO19/20 PHY, so firmware time-shares it. Dev builds default to USB-Serial/JTAG and enter a one-shot NVS-flagged USB-OTG composite (CDC-ACM OSM + HID keyboard + FIDO HID, `303a:8053`) with inactivity-timeout/reset recovery back to USB-Serial/JTAG. Production builds boot the composite by default and rely on signed BLE/USB updates plus production ROM-download policy. |

## 2. Standards and protocol mappings

### 2.1 CTAP2 (FIDO2)

- Message encoding: definite-length canonical CBOR. Top-level CTAP2 command request/response maps use integer keys; nested WebAuthn entities (`rp`, `user`, descriptors, `attStmt`) use text keys. Response CBOR is emitted in canonical key order so strict clients (`python-fido2` `strict_cbor`) accept it.
- Implemented commands:
  - `authenticatorMakeCredential` (`0x01`): requires `clientDataHash`, `rp.id`, `user.id`, ES256 (`alg: -7`) in `pubKeyCredParams`; options `rk` (default false) and `up` (must be true); `excludeList`; no `pinUvAuthParam` (returns `CTAP2_ERR_PIN_NOT_SET`). Returns `fmt: "packed"` with **self-attestation** (`attStmt {"alg": -7, "sig": DER ECDSA}` signed by the credential key, no `x5c`). `authData` flags = `UP|AT` (`0x41`), AAGUID placeholder `OSM-FIDO2-TOK1\0\0`, ES256 COSE key.
  - `authenticatorGetAssertion` (`0x02`): `rpId`, `clientDataHash`, optional `allowList`, options `up`/`uv`. With no `allowList`, searches discoverable (`rk`) credentials only; with `allowList`, matches credential IDs bound to the RP hash. Returns credential descriptor, `authData` (`rpIdHash|flags|signCount`), DER signature over `authData||clientDataHash`; for discoverable credentials returns `user {"id": userHandle}` only (no name/displayName without UV, per spec). Multiple discoverable credentials return `numberOfCredentials` and support `authenticatorGetNextAssertion`; `up=false` performs a preflight assertion with UP flag clear and no prompt.
  - `authenticatorGetInfo` (`0x04`): `versions ["FIDO_2_0","U2F_V2"]`, fixed AAGUID, options `rk: true`, `up: true`, `plat: false` (no `clientPin`/`uv`), `maxMsgSize 1024`, `maxCredentialCountInList 16`, `maxCredentialIdLength 32`. Available while locked.
  - `authenticatorGetNextAssertion` (`0x08`): returns the next assertion from the last discoverable `GetAssertion` (30 s state timer), bound to the originating transport/channel; another CTAPHID channel or BLE link gets `CTAP2_ERR_NOT_ALLOWED`, otherwise the state list is consumed/exhausted.
  - `authenticatorReset` (`0x07`): requires user-presence confirmation; wipes all credentials via the encrypted store; timeout returns `CTAP2_ERR_USER_ACTION_TIMEOUT`.
- Status/error behavior: malformed/duplicate-key/invalid-UTF-8 CBOR -> `0x11/0x12`; bad field lengths -> `0x03`; missing params -> `0x14`; unsupported algorithm -> `0x26`; unsupported options (`uv`, `up=false` for MakeCredential) -> `0x2C`; duplicate `excludeList` match -> `0x19`; no credential -> `0x2E`; explicit user denial -> `0x27`; user-presence timeout -> `0x2F` for MakeCredential/GetAssertion/Reset (U2F -> `6985`); host cancel -> `0x2D` (U2F -> `6985`); locked vault -> `0x27`; unknown command -> `0x01`.
- No `clientPIN`, built-in UV, credential management, extensions, `FIDO_2_1` features or enterprise attestation; security-key PIN is the OSM vault unlock (FIDO operations only work while the vault is unlocked).

### 2.2 CTAP1 / U2F APDU

ISO 7816-4 short and extended APDUs are accepted (extended form used by browsers/python-fido2):

| Command | INS / P1 | Response |
|---|---|---|
| `U2F_REGISTER` | `INS=0x01`, P1=P2=0, 64 bytes (`challenge[32]||appParam[32]`) | `0x05 || userPubKey(65) || khLen || keyHandle || X.509 cert DER || DER ECDSA sig` + `9000`; requires UP; deny/timeout -> `6985` |
| `U2F_VERSION` | `INS=0x03`, P1=P2=0 | Short Case-1/2 (`0003000000`, `0003000001`, `0003000080`) and extended encodings return `U2F_V2` + `9000`; malformed lengths -> `6700` |
| `U2F_AUTHENTICATE` | `INS=0x02`, P1 `0x03` enforce UP, `0x07` check-only, `0x08` sign without UP; data `challenge || appParam || khLen || keyHandle` | success `UPbyte || counter(4 BE) || DER sig` + `9000`; check-only valid -> `6985`; bad handle/app/RP/control -> `6A80`; deny/timeout -> `6985`; P1=0x08 no prompt, UP byte `0x00` |
| `U2F_VERSION` | `INS=0x03`, no data | `U2F_V2` + `9000` (works locked) |

- Registration signature base: `0x00 || appParam || challenge || keyHandle || userPubKey`. Authentication base: `appParam || UPbyte || counter || challenge`.
- Registration attestation uses a minimal self-signed X.509 v3 certificate (CN `OSM FIDO2 Prototype`, P-256 key, `ecdsa-with-SHA256`, validity 2020-2049) with the credential key itself; it is not a vendor CA certificate.
- Key handle = 32-byte credential ID. Cross-version compatibility is supported: credential lookup matches on `rp_id_hash`, which is the U2F application parameter for U2F-created credentials and `SHA-256(rpId)` for CTAP2-created credentials, so `appParam == SHA-256(rpId)` works across CTAP1/CTAP2.
- Error statuses: `9000` OK, `6700` wrong length, `6985` conditions not satisfied/UP required, `6986` command not allowed (locked U2F), `6A80` wrong data/bad key handle, `6D00` INS unsupported, `6E00` CLA unsupported, `6F00` internal/storage failure.

### 2.3 CTAPHID USB HID framing

- Fixed 64-byte HID reports with FIDO usage page `0xF1D0`, usage `0x01`.
- Init packet: `CID(4, big-endian) || CMD(1, bit7 set) || BCNT(2, big-endian) || data(<=57)`.
- Continuation packet: `CID(4) || SEQ(0x00..0x7f) || data(<=59)`. Max reassembled payload in this implementation: 2048 bytes.
- Commands on wire: `PING 0x81`, `MSG 0x83` (U2F APDU), `LOCK 0x84` (unsupported), `INIT 0x86`, `WINK 0x88`, `CBOR 0x90`, `CANCEL 0x91`, `KEEPALIVE 0xBB`, `ERROR 0xBF`.
- Broadcast CID `0xFFFFFFFF`; allocated CIDs 1..8 channels; INIT payload 8-byte nonce -> response `nonce || newCID || version=2 || 1/0/0 || capabilities=0x04` (CBOR; `MSG` also supported).
- Keepalive `0xBB` status `0x02` (UP needed) sent every 100 ms while a request waits for user presence; `CANCEL` cancels the active request and replies with CTAP2 `KEEPALIVE_CANCEL` (`0x2D`) or U2F `6985`.
- HID transport errors: `0x01` invalid command, `0x03` invalid length, `0x04` invalid sequence, `0x06` channel busy, `0x0B` invalid channel; another channel's request while a transaction is pending gets busy. `fido_hid.c` implements reassembly, response fragmentation, channel allocation and keepalive.

### 2.4 BLE FIDO service and framing

Protocol reference: FIDO CTAP 2.1 §11.4.

- GATT service UUID `0xFFFD`; characteristics:
  - `F1D0FFF1-DEAA-ECEE-B42F-C9BA7ED623BB` FIDO Control Point (write)
  - `F1D0FFF2-DEAA-ECEE-B42F-C9BA7ED623BB` FIDO Status (notify)
  - `F1D0FFF3-DEAA-ECEE-B42F-C9BA7ED623BB` FIDO Control Point Length (read, 2 bytes)
  - `F1D0FFF4-DEAA-ECEE-B42F-C9BA7ED623BB` FIDO Service Revision Bitfield (read/write)
  - `0x2A28` FIDO Service Revision (`"1.0"`)
- Commands/statuses: `PING 0x81`, `KEEPALIVE 0x82`, `MSG 0x83` (CTAP2 message or U2F APDU; this prototype detects APDU by first byte `0x00`), `CANCEL 0xBE`, `ERROR 0xBF` with error codes matching CTAPHID (`0x01`, `0x03`, `0x04`, `0x06`, `0x7F`).
- Frame: init `CMD(bit7 set) || HLEN || LLEN || data`; continuation `SEQ(0x00..0x7f) || data`, sequence wraps at 0x7f. Responses use the same stat/len/data layout; keepalive is `82 00 01 <status>`.
- Spec requires LE Security Mode 1 Level 2/3 (encrypted, preferably authenticated pairing) before FIDO messages, bonded-client handling and a deliberate pairing-mode gesture. `fido_ble.c` implements the host-testable framing only; NimBLE GATT, bonding/security and advertising remain hardware work.

### 2.5 Browser / OS compatibility considerations

- **USB HID** is the broadest path: Chrome/Edge/Firefox/Safari on Windows/macOS/Linux/ChromeOS and native platform WebAuthn APIs generally support FIDO HID security keys; legacy U2F fallback is covered by CTAP1.
- **BLE FIDO** has much narrower, platform-dependent support (native platform FIDO clients, selective desktop/Android support) and adds OS-level Bluetooth pairing/bonding UX; WebBluetooth does not expose FIDO. Validate per target OS before relying on it.
- UP-only authenticator (`clientPin`/`uv` absent): WebAuthn `userVerification: "discouraged"`/UP-only flows work; RPs requiring UV/PIN will reject the device. Some OSes/browsers may require PIN setup for discoverable credentials or may show warnings; test with real platform clients.
- Self-attestation (`packed` without `x5c`) and U2F self-signed certificates are accepted by generic WebAuthn/U2F clients for normal registration, but enterprise attestation policies or RPs requiring trusted attestation will not accept them; AAGUID is a placeholder and not registered with the FIDO Alliance.
- No FIDO certification/metadata; do not advertise certification or enterprise readiness.

## 3. Architecture and code map

```mermaid
flowchart LR
    HOST[Browser / OS FIDO client] -->|CTAPHID 64-byte reports| HID[fido_hid.c]
    HOST -->|BLE FIDO GATT frames| BLE[fido_ble.c]
    HID -->|CBOR / U2F APDU| CORE[fido.c CTAP2/U2F core]
    BLE -->|MSG payload| CORE
    CORE -->|ES256 keygen/sign, SHA-256| CRYPTO[fido_crypto.c via mbedTLS]
    CORE -->|U2F self-signed cert| X509[fido_x509.c]
    CORE -->|canonical CBOR decode/encode| CBOR[fido_cbor.c]
    CORE -->|credentials + counters| STORE[fido_store.c]
    STORE -->|OSM2 AEAD vault tier| VAULT[secure_storage.c data_fido.dat]
    CORE -->|UP prompt hooks| UI[scr_fido_prompt.c top-layer modal]
    UI -->|Approve / Cancel| CORE
```

Files:
- `osm/src/fido/fido_crypto.[ch]` — mbedTLS P-256 keygen/import/public validation/DER ECDSA-SHA256; SHA-256 helper.
- `osm/src/fido/fido_x509.[ch]` — minimal self-signed X.509 v3 certificate DER builder for U2F attestation.
- `osm/src/fido/fido_cbor.[ch]` — definite-length CBOR reader (rejects indefinite/tags, bounds counts/depth) and canonical encoder.
- `osm/src/fido/fido_store.[ch]` — credential model, encrypted store load/save, public metadata enumeration; `fido_extram.h` places large static state in firmware PSRAM.
- `osm/src/fido/fido.[ch]` — CTAP2/U2F command handlers, single pending user-presence state machine, keepalives/timeout, credential counters, reset.
- `osm/src/fido/fido_hid.[ch]` — CTAPHID framing/channel/transaction layer.
- `osm/src/fido/fido_ble.[ch]` — BLE FIDO fragment reassembly/response framing.
- `osm/src/screens/scr_fido_prompt.[ch]` — touch UP confirmation modal (action, RP ID, account, warning, 30 s countdown bar, Cancel/Approve).
- `osm/src/screens/scr_fido.[ch]` — **Security Key** app screen opened from the Home tile, showing credential-store status, stored/discoverable counts and the prototype transport notice; Back returns Home.
- `osm/src/app.c` — vault lifecycle integration (`fido_load` on unlock, `fido_wipe` on lock/erase, fail-closed storage load), prompt hooks, app poll keepalive/timeout, and desktop-only `CMD:FIDO_*` test hooks.
- `tests/fido2_test.py` — host protocol/crypto/storage/UI tests; `tools/osm_dev/test_runner.py` adds the `fido2` suite to `quick`, `standard` and `asan`.

### 3.1 Credential model and user presence

Each credential stores `resident` (discoverable), 32-byte `cred_id`/key handle, P-256 private scalar/public point, `rp_id` + `rp_id_hash`, optional `rp_name`, user handle/name/display name, `sign_count`, `created_at`. Maximum 16 credentials. Resident credentials are discoverable without `allowList`; non-resident credentials require `allowList` (they are still kept in the encrypted on-device store rather than wrapped into a stateless key handle). Per-credential `sign_count` increments before signing and is persisted before any response; save failure rolls back and returns an error.

User presence:
- A request that needs UP stores parsed parameters and the response sink in one global pending slot. The prompt hook shows the modal and wakes/keeps the screen awake; other requests while pending receive busy errors.
- Approve signs/persists/sends the response; explicit denial returns CTAP2 `OPERATION_DENIED` (`0x27`) or U2F `6985`; timeout (default 30,000 ms; desktop-only test override `OSM_FIDO_UP_TIMEOUT_MS=50..120000`) returns `0x2F` (`USER_ACTION_TIMEOUT`) for MakeCredential/GetAssertion/Reset and `6985` for U2F. CTAPHID/BLE keepalive `UP_NEEDED` is emitted every 100 ms. Lock/wipe cancels a pending request with a terminal error and clears prompt/transports; `CTAPHID_INIT` remains answerable while another request waits for UP; `CANCEL` clears partial multi-packet reassembly on both transports.
- Lock/erase cancels a pending request with a terminal error, hides the prompt, resets prototype transport channels/reassembly and wipes RAM credential/pending state; locked operations return `0x27` (CTAP2) or `0x6986` (U2F).

### 3.2 Storage format and fail-closed handling

Stored in vault tier (`SEC_TIER_VAULT`) through existing `secure_storage` (`OSM2`: chunked XSalsa20-Poly1305, per-file salt, authenticated length, temp+rename) under `data_fido.dat`. Plaintext inside OSM2:

```
OSMFIDO 1
R <resident 0|1> <sign_count> <created_at> <rp_id_b64url> <rp_name_b64url> <user_id_b64url> <user_name_b64url> <user_display_b64url> <cred_id_b64url> <priv_b64url> <pub_x_b64url> <pub_y_b64url> <rp_hash_b64url>
```

- Empty fields are `~`; binary fields are unpadded base64url.
- Load is length-bounded (never scans past the decrypted buffer), rejects embedded NUL/trailing garbage/over-limit records/duplicates, validates UTF-8 metadata, verifies each `rp_id_hash` matches `SHA-256(rp_id)` or the synthetic `u2f:<base64url(app_param)>` encoding, and verifies P-256 public points and private/public keypair consistency with cooperative yields between credentials. Any parse/AEAD/read failure returns `CORRUPT`; `app_load_vault()` fails closed with the existing recovery-erase flow instead of overwriting or regenerating credentials. A failed Reset save reload failure locks FIDO operations closed (`unlocked=0`, storage error).
- Writes happen only after credentials/counters are generated; on failure the in-memory change is rolled back and no signature/attestation is released. Key/certificate/JSON-work buffers are zeroed; logs never include credential private keys, and `CMD:FIDO_CREDS` exposes only public metadata. The store is encrypted at rest; `data_fido.dat` holds no plaintext RP IDs or keys inside `osm_data.img`.

## 4. Validation performed

- `./dev test standard --no-build`: tooling 12, Node 29, bridge 5, builtin 99 checks + 33 screenshots + smoke, touch 43, firmware_update 10, fuzz/soak 4, **fido2 13**, E2E 59, Playwright web UI (12 browser flows + 6 Authenticator/QR scenarios) — all passed.
- `./dev test asan`: passed in 238.9 s (built-in 99, touch/Home 30 in 92.45 s, 4 critical E2E in 52.39 s, firmware update 10, fuzz 4, fido2 13 in 24.14 s) under ASan/UBSan.
- `tools/ci/static_analysis.py`: GCC `-fanalyzer` over 63 first-party simulator C sources and 25 firmware C sources, 0 findings.
- Current firmware builds: dev 1,588,848 B (`0x183e70`, 24% free in a 2 MB ES3C35P slot), QEMU 1,014,176 B (`0xf79d0`, ~3% free in its 1 MB factory slot), signed production 1,314,816 B (`0x141000`, -Os, ~196 KiB headroom in `0x170000`). QEMU firmware suite (updated to protocol v2 pairing/auth) passed 122/122 across three boots. Current standard suite (Node 36, touch 49 incl. protocol v2, FIDO2 13, E2E 59, webui incl. Web Serial CDC mock) passed. Bench board BLE phase validated raw HOGP reports over BlueZ UHID and BLE FIDO GATT PING/U2F_VERSION/GetInfo/MakeCredential/GetAssertion/Reset with on-device approval; USB-OTG composite hardware was activated on the bench and FIDO HID INIT/PING/CTAP2 GetInfo/U2F_VERSION passed over hidraw while locked. USB HID MakeCredential/GetAssertion user-presence prompts and the fixed USJ-recovery path still need physical re-test (see `USB_OTG_COMPOSITE.md`).
- Physical dev board (final 0.3.0 dev image, no fuses burned, PIN `123456`): UI erase/fresh-setup 2/2 passed in 74.68 s; feature UI 1/1 passed in 43.71 s (Home launcher tiles/edge swipe/back targets, Security Key status screen, Password Manager CRUD + no-keyboard HID feedback, TOTP local add/delete across lock/unlock); storage/persistence 1/1 passed in 48.15 s; Companion web-app E2E over BLE 1/1 passed in 39.06 s (pairing on real touchscreen, diagnostics, encrypted Authenticator provisioning + live on-device TOTP code verified, message decrypt/ACK, web unpair, locked pairing denial); recovery/watchdog 1/1 passed in 78.48 s (destructive erase skipped).
- FIDO2 coverage now includes: explicit deny `0x27` vs user-presence timeout `0x2F` for MakeCredential/GetAssertion/Reset (U2F timeout `6985`); GetNextAssertion channel/transport origin binding (second HID channel and BLE rejected with `0x30`); HID/BLE `CANCEL` during multi-packet reassembly; `CTAPHID_INIT` allowed while a request waits for UP; lock mid-reassembly/UP resets channels and reassembly, unlock requires a fresh `INIT`, pending lock cancels cleanly; duplicate CBOR map keys, invalid UTF-8 text, bidi/format controls rejected; long valid RP ID shown in full; U2F Case-1/2/extended VERSION encodings; store length bounds/trailing data/UTF-8/RP-hash consistency checks; failed Reset save reload fails closed; canonical CBOR response re-encode, ES256/U2F signatures with Python `cryptography`, encrypted-at-rest scans, corrupt-store fail-closed and touch prompt/count refresh/wipe checks.

Current validation: `./dev test standard` passed (Node 36, touch 49, FIDO2 13, E2E 59, webui incl. Web Serial CDC mock, dev/QEMU/prod firmware builds and QEMU 122/122 protocol-v2 checks). Bench hardware over BLE FIDO GATT was validated on the dev board (PING, U2F_VERSION, CTAP2 GetInfo, fragmented MakeCredential/GetAssertion/Reset with on-device approval via the debug console). Not yet validated: physical USB-OTG FIDO HID with a host/WebAuthn client (tracked in `USB_OTG_COMPOSITE.md`), real OS/browser WebAuthn over BLE/USB, ESP32-S3 P-256 latency/power, production-fuse builds or fault/power-cut injection on the FIDO store. The test-only debug approval command used for bench BLE validation is dev-only and absent from production.
## 5. Security limitations and known gaps

- **No secure element / tamper resistance.** Private keys exist in RAM while unlocked and in encrypted flash; software ECDSA is vulnerable to firmware compromise, side-channel/EM/fault attacks and invasive probing. Production OSM hardening (Secure Boot v2, flash encryption, `HMAC_UP` root, anti-rollback, ROM download lockdown) still leaves this ceiling. No FIPS/Common Criteria/FIDO certification; AAGUID is a placeholder.
- **Attestation:** CTAP2 uses packed self-attestation with no `x5c`; U2F uses a self-signed certificate from the credential key; no vendor/batch attestation key or privacy CA, no enterprise attestation. RPs/enterprise policies requiring trusted attestation will reject or ignore it.
- **No user verification / PIN:** `clientPin` and `uv` are not supported; UP-only. RPs requiring UV fail. Device unlock (vault PIN) gates all FIDO operations; there is no independent FIDO PIN, credential-management command, account picker (first/newest credential + `GetNextAssertion` only), or on-device credential list/delete UI (only CTAP2 Reset and full-device erase).
- **Protocol subset:** only ES256 (`-7`), no extensions (`hmac-secret`, `credBlob`, `largeBlobKey`, `credProtect`), no `FIDO_2_1`, no `authenticatorSelection`, no `LOCK`; `excludeList` returns `CREDENTIAL_EXCLUDED` without requiring a touch (minor CTAP2 privacy deviation); multiple discoverable credentials use the no-display flow rather than a device picker. Signature counter is per-credential uint32 and refuses to wrap at `UINT32_MAX`. Every assertion/sign-without-UP rewrites the full encrypted credential store (~16 KB max) just to persist the monotonic counter; this is a prototype wear/latency limitation (batch or separate counter record not implemented). Prompt display rejects bidi/format/control code points and shrinks the RP-ID font for long valid IDs.
- **Transports (implemented):** firmware registers BLE FIDO GATT service `0xFFFD` (control point `F1D0FFF1..F4`, status `2A28`, bonded encrypted link required) and the USB-OTG composite FIDO HID interface (usage page `0xF1D0`, 64-byte IN/OUT reports via TinyUSB). Desktop `CMD:FIDO_*` hooks remain test-only simulator aids. Dev builds retain USB-Serial/JTAG as default and select the USB composite via one-shot NVS flag with timeout/reset recovery; production boots composite by default. Residual validation: physical OS/browser WebAuthn over BLE/USB HID still needs a real host test, and BLE Just Works initial pairing lacks MITM protection (see `USB_OTG_COMPOSITE.md`).
- **Memory/state limits:** 16 credentials, single global pending request, 2048-byte max CTAPHID/BLE message (`maxMsgSize` 1024 advertised), 8 CTAPHID channels, 100 ms keepalive tick driven by app poll, 30 s `GetNextAssertion` state timer bound to its transport/channel. Lock/unlock invalidates CTAPHID channels and clears transport reassembly buffers; hosts must re-`INIT`.

## 6. Next steps for BLE/USB hardware enablement

1. **USB HID profile (implemented):** TinyUSB composite with CDC-ACM, boot HID keyboard and FIDO HID (64-byte IN/OUT) uses `esp_tinyusb`; OUT reports queue to the app task, IN reports use bounded `tud_hid_n_report` waits; dev keeps USB-Serial/JTAG via one-shot NVS activation and production defaults to composite. Remaining: real-host HID/WebAuthn/OS compatibility and power/PHY behavior on hardware.
2. **BLE FIDO GATT service (implemented):** NimBLE registers `0xFFFD` control point/status, requires bonded encrypted links, shares the 4-connection slot budget with OSM GATT/HOGP, and feeds `fido_ble_on_fragment`. Remaining: Windows/macOS/Linux/Android WebAuthn host validation and optional passkey pairing UX beyond Just Works.
3. **OS/browser validation and compatibility:** test USB HID on Windows (Chrome/Edge/Windows Hello APIs), macOS (Chrome/Safari), Linux (Chrome/Firefox), ChromeOS; test BLE on supported Android/desktop platforms; verify discoverable credentials, UP-only behavior, self-attestation acceptance, multiple credentials, user presence prompts and lock policy; consider `clientPIN` mapped to device PIN or an independent FIDO PIN and a credential picker/management UI if discoverable credentials become a product requirement.
4. **Security hardening:** evaluate an external secure element or dedicated key storage for FIDO private keys and attestation keys; derive/isolate FIDO keys from a dedicated hardware root label; review PSRAM/RAM exposure, ECDSA side-channel/constant-time behavior, RNG health, physical tamper model and attestation strategy (registered AAGUID, vendor cert chain, privacy considerations); document threat model before any user-facing claim.
5. **Protocol completion if pursued:** implement PIN/UV policy, credential management, account selection, common extensions, and decide whether non-resident keys should be wrapped into stateless key handles instead of stored on-device.
