# FIDO2 / U2F Security-Key Token Exploration

Status: implemented in the shared C application, desktop simulator and
ESP32-S3 firmware (`osm/src/fido/`, `screens/scr_fido.c`,
`screens/scr_fido_prompt.c`, `tests/fido2_test.py`). Firmware wires BLE FIDO
GATT service `0xFFFD` and the USB-OTG composite FIDO HID interface (usage page
`0xF1D0`, 64-byte reports); see [`USB_OTG_COMPOSITE.md`](USB_OTG_COMPOSITE.md).
It is a prototype security key (no secure element/certification) with CTAP2
clientPIN/user verification (independent FIDO PIN), resident-credential
management and an on-device Security Key management screen. It does not
change OSM pairing, messaging, vault, firmware-update or lock behavior.

> **Store-format upgrade note (0.6.0):** firmware accepts only the current
> `OSMFIDO 2` credential store (`data_fido.dat` with its mandatory
> `data_fido_counters.dat` counter file once credentials exist). The old
> prototype `OSMFIDO 1` store is rejected without migration. A device holding
> `OSMFIDO 1` credentials fails closed at unlock and must have its internal
> data erased and be re-provisioned (for example through the lock-screen
> **Erase and recover** flow, or a full flash erase/re-provisioning); this
> erases all internal OSM data, not only the FIDO credentials, while leaving
> microSD and one-way eFuse keys untouched.

## 1. Feasibility summary

| Question | Finding |
|---|---|
| Can the ESP32-S3 act as a FIDO2/U2F authenticator? | Yes at the protocol/crypto level. CTAP2 (`FIDO_2_0` + `U2F_V2`) over CBOR, CTAP2 clientPIN (PIN/UV auth protocols 1 and 2), credential management and CTAP1/U2F APDUs work in the simulator and use mbedTLS P-256/ECDSA/AES/HMAC, also available in ESP-IDF v5.5. |
| Is it a secure-element security key? | No. ESP32-S3 has no isolated secure element, no tamper mesh, no hardware key-use policy, and no certified TRNG. Production eFuse `HMAC_UP` + Secure Boot v2 + flash encryption protect the OSM vault at rest and in transit from flash dumps, but FIDO private keys and the FIDO PIN verifier still live in RAM while unlocked and in the encrypted vault file, and software ECDSA/AES run on the app MCU. Dev boards expose JTAG/serial and are not theft-resistant. |
| Does P-256 work on the target? | Yes via mbedTLS ECP/ECDSA/SHA-256/AES (`libmbedcrypto` on host, IDF `mbedtls` component on firmware). ESP32-S3 has no dedicated ECC sign accelerator, so signing is software big-integer math; measure latency/power on hardware. The 0.6.2 release snapshot dev image is 1,648,592 B (`0x1927d0`), `0x6d830` B (448,560 B / ~21.4%) free in each 2 MB ES3C35P OTA slot. Large FIDO static buffers stay in PSRAM via `EXT_RAM_BSS_ATTR`; PIN/UV token state and key-agreement keys are small internal-RAM statics. |
| Can the touchscreen provide user presence? | Yes. A top-layer modal shows the operation, RP ID, account, warning, 30 s countdown and Cancel/Approve buttons; a multi-discoverable GetAssertion with a FIDO PIN configured shows an on-device account picker instead. Touch taps go through the existing tap-release guard; screen wake and keep-awake are handled; denial/timeout returns the correct CTAP2/U2F errors. |
| Can existing NimBLE support FIDO BLE? | Yes; implemented. Firmware registers service `0xFFFD` alongside OSM GATT `0xFE00`, HOGP `0x1812` and DIS, with Control Point/Length/Revision/Status characteristics. NimBLE enables LE Secure Connections and persisted bonds; FIDO and HOGP require bonded encrypted links and share the 4-connection time-multiplexed slot budget with OSM GATT. |
| Can USB HID coexist with dev flashing/console? | Not simultaneously on the shared GPIO19/20 PHY, so firmware time-shares it. Dev builds default to USB-Serial/JTAG and enter a one-shot NVS-flagged USB-OTG composite (CDC-ACM OSM + HID keyboard + FIDO HID, `303a:8053`) with inactivity-timeout/reset recovery back to USB-Serial/JTAG. Production builds boot the composite by default and rely on signed BLE/USB updates plus production ROM-download policy. |

## 2. Standards and protocol mappings

### 2.1 CTAP2 (FIDO2)

- Message encoding: definite-length canonical CBOR. Top-level CTAP2 command request/response maps use integer keys; nested WebAuthn entities (`rp`, `user`, descriptors, `attStmt`, credential-management entities) use text keys. Response CBOR is emitted in canonical key order so strict clients (`python-fido2` `strict_cbor`) accept it.
- Advertised versions: `["FIDO_2_0", "U2F_V2"]`. `FIDO_2_1` is deliberately not advertised (it would require features kept out of scope, such as `hmac-secret` and `credProtect`).
- `authenticatorGetInfo` (`0x04`): options `rk: true`, `up: true`, `plat: false`, `credMgmt: true`, `clientPin: <true iff a FIDO PIN is set>`, `pinUvAuthToken: true`; `pinUvAuthProtocols: [2, 1]` (protocol two preferred); `maxMsgSize 1024`; `maxCredentialCountInList 16`; `maxCredentialIdLength 32`; `forcePINChange: false`; `minPINLength 4`; `remainingDiscoverableCredentials` = 16 - stored credential count. Locked devices stop BLE (so BLE FIDO is unavailable) and disable OSM CDC; the USB FIDO HID function remains enumerated, but all FIDO HID input reports are ignored with no CTAPHID response while locked, the FIDO report queue/channel state is cleared at lock, and vault-tier FIDO state is wiped from RAM (unlock restores normal CTAPHID/CTAP2 operation).
- `authenticatorMakeCredential` (`0x01`):
  - Requires `clientDataHash`, `rp.id`, `user.id`, ES256 (`alg: -7`) in `pubKeyCredParams`; options `rk` (default false), `up` (must be true; `false` -> `INVALID_OPTION`); `excludeList`.
  - clientPIN user verification: `pinUvAuthParam` = `authenticate(pinUvAuthToken, clientDataHash)` with `pinUvAuthProtocol` (1 or 2; absent -> `MISSING_PARAMETER`, unsupported -> `INVALID_PARAMETER`). Token must be active, have the `mc` permission and match/ bind its permissions RP ID. Invalid/missing-when-PIN-set token: `PIN_AUTH_INVALID` (`0x33`) or `PUAT_REQUIRED` (`0x36`) when a PIN is configured and no UV was supplied (FIDO_2_0 requires UV for MakeCredential when clientPIN is set). `pinUvAuthParam` takes precedence over the `uv` option; `uv: true` without built-in UV returns `INVALID_OPTION` (`0x2C`). While PIN is not set, a non-empty `pinUvAuthParam` returns `PIN_NOT_SET` (`0x35`).
  - Zero-length `pinUvAuthParam`: returns `PIN_NOT_SET` (PIN unset) or `PIN_INVALID` (PIN set) immediately; the spec's optional UP probe before this error is not performed (see limitations).
  - `authData` flags: `UP|AT` (`0x41`) without UV, `UP|UV|AT` (`0x45`) with verified clientPIN. Returns `fmt: "packed"` with **self-attestation** (`attStmt {"alg": -7, "sig": DER ECDSA}` signed by the credential key, no `x5c`), AAGUID placeholder `OSM-FIDO2-TOK1\0\0`, ES256 COSE key.
  - An operation authenticated with `pinUvAuthParam` consumes the
    pinUvAuthToken permissions on success; an interactive UP-only assertion
    (no `pinUvAuthParam`) does not consume an unrelated token.
- `authenticatorGetAssertion` (`0x02`):
  - Requires `rpId`, `clientDataHash`; optional `allowList`, `pinUvAuthParam`/`pinUvAuthProtocol` (keys 6/7), options `up`/`uv`, extensions ignored (unsupported). Silent authentication (`up=false`) requires an explicit `allowList` (returns `INVALID_OPTION` without one); it never prompts or increments the counter without a matching allowList credential.
  - clientPIN UV: same token verification as MakeCredential using `ga` permission and RP ID binding; `authData` flags `UP|UV` (`0x05`) for interactive, or `UV` only (`0x04`) for `up=false` preflight. With UV, returned discoverable `user` includes `id`, `name` and `displayName` when non-empty; without UV only `id` is returned. Invalid/missing-when-supplied token errors match MakeCredential (`PIN_NOT_SET` if PIN is not set). UP-only assertions remain allowed when a PIN is set if no `pinUvAuthParam`/`uv` is requested.
  - With no `allowList`, searches discoverable (`rk`) credentials only; with `allowList`, matches credential IDs bound to the RP hash. Returns credential descriptor, `authData` (`rpIdHash|flags|signCount`), DER signature over `authData||clientDataHash`.
  - **Account selection:** when a FIDO PIN is configured, `up` is true, no `allowList` is given and multiple discoverable credentials match, the authenticator shows an on-device account picker listing each matching account (user name/displayName or user-ID fallback). Selecting an account counts as user presence, returns that credential with `userSelected: true` (`0x06`), omits `numberOfCredentials`, and includes full user info only when UV was performed. Cancel returns `OPERATION_DENIED` (`0x27`); timeout returns `USER_ACTION_TIMEOUT` (`0x2F`, default 30 s, test override `OSM_FIDO_UP_TIMEOUT_MS=50..120000`). Without a FIDO PIN configured (or for `up=false`/preflight), multiple discoverable credentials use the no-display flow: newest credential first, `numberOfCredentials` (`0x05`) plus `authenticatorGetNextAssertion`; `allowList` assertions return one credential with no picker and no `numberOfCredentials`.
  - A successful assertion authenticated with `pinUvAuthParam` consumes the
    pinUvAuthToken permissions; a preflight (`up=false`) or an interactive
    UP-only assertion (no `pinUvAuthParam`) does not, so the same token may be
    used for the following operation within the rolling 30 s usage window.
- `authenticatorGetInfo`/`authenticatorGetNextAssertion` (`0x08`): returns the next assertion from the last discoverable `GetAssertion` (30 s state timer), bound to the originating transport/channel and preserving the assertion's UV flag; another CTAPHID channel or BLE link gets `CTAP2_ERR_NOT_ALLOWED` (`0x30`).
- `authenticatorReset` (`0x07`): requires user-presence confirmation; wipes all credentials, the counter file, the FIDO PIN and PIN retry/power-cycle block state via the encrypted stores; timeout returns `CTAP2_ERR_USER_ACTION_TIMEOUT`.
- `authenticatorClientPIN` (`0x06`): see 2.2.
- `authenticatorCredentialManagement` (`0x0A` only; command `0x41` is unsupported and returns `CTAP1_ERR_INVALID_COMMAND` `0x01`): see 2.3.
- Status/error behavior: malformed/duplicate-key/invalid-UTF-8 CBOR -> `0x11/0x12`; bad field lengths -> `0x03`; missing params -> `0x14`; unsupported algorithm -> `0x26`; unsupported options -> `0x2C`; duplicate `excludeList` match -> `0x19`; no credential -> `0x2E`; explicit user denial -> `0x27`; user-presence timeout -> `0x2F` (U2F -> `6985`); host cancel -> `0x2D` (U2F -> `6985`); locked vault -> `0x27`; unknown command -> `0x01`; unknown subcommand -> `0x3E`.

### 2.2 CTAP2 clientPIN and PIN/UV auth protocols

The FIDO PIN is **independent** of the device vault PIN: it is configured only through CTAP2 `clientPIN` or the on-device Security Key screen, stored in vault-tier `data_fido_pin.dat`, and never unlocks or decrypts the OSM vault. Unlocking the vault is still required before any FIDO operation (including clientPIN) is accepted.

- Request map keys: `1 pinUvAuthProtocol` (optional, default 1), `2 subCommand` (required), `3 keyAgreement` (COSE P-256 key `{1:2, 3:-25, -1:1, -2:x, -3:y}`), `4 pinUvAuthParam`, `5 newPinEnc`, `6 pinHashEnc`, `9 permissions`, `10 rpId`.
- Response map keys: `1 keyAgreement` COSE key, `2 pinUvAuthToken` encrypted with the shared secret, `3 pinRetries`, `4 powerCycleState`, `5 uvRetries` (not returned; no built-in UV).
- Subcommands:
  - `0x01 getPINRetries`: returns `{3: pinRetries, 4: powerCycleState}`. Works before PIN setup (`8`, false).
  - `0x02 getKeyAgreement`: returns `{1: COSE key}` for the selected protocol.
  - `0x03 setPIN`: requires `keyAgreement`, `newPinEnc`, `pinUvAuthParam` = `authenticate(sharedSecret, newPinEnc)`. Fails `PIN_AUTH_INVALID` if a PIN is already set. Decrypts 64-byte padded PIN, validates policy (`PIN_POLICY_VIOLATION 0x37`), stores `LEFT(SHA-256(PIN), 16)`, resets retries to 8, persists, invalidates tokens.
  - `0x04 changePIN`: requires `keyAgreement`, `newPinEnc`, `pinHashEnc`, `pinUvAuthParam` = `authenticate(sharedSecret, newPinEnc || pinHashEnc)`. Checks PIN set (`PIN_NOT_SET 0x35`), retries/lockout (`PIN_BLOCKED 0x32`, `PIN_AUTH_BLOCKED 0x34`), decrypts/compares old hash (`PIN_INVALID 0x31` on mismatch, decrementing retries), validates new PIN policy, enforces `forcePINChange` non-reuse when set (currently always false), stores new hash, resets retries, invalidates all tokens.
  - `0x05 getPinToken` (legacy): requires `keyAgreement`, `pinHashEnc`; rejects `permissions` or `rpId` with `INVALID_PARAMETER` (`0x02`); verifies PIN and issues a token with default `mc|ga` permissions (`0x03`) and no bound RP ID (bound to the first RP used).
  - `0x09 getPinUvAuthTokenUsingPinWithPermissions`: requires `keyAgreement`, `pinHashEnc`, `permissions` (non-zero) and an `rpId` when `mc` or `ga` is requested. Defined but unsupported permissions `be` (`0x08`), `lbw` (`0x10`), `acfg` (`0x20`) return `UNAUTHORIZED_PERMISSION` (`0x40`); undefined bits are ignored. Returns a token with `mc`/`ga`/`cm` permissions and optional permissions RP ID.
  - `0x06 getPinUvAuthTokenUsingUvWithPermissions` and `0x07 getUVRetries`: `INVALID_SUBCOMMAND` (`0x3E`); this authenticator has no built-in UV (`uv` option absent).
- PIN/UV auth protocol one: shared secret = `SHA-256(Z)` (P-256 ECDH x-coordinate); AES-256-CBC with all-zero IV, no padding; `authenticate` = first 16 bytes of HMAC-SHA-256; token 32 bytes (accepts 16 or 32 when decrypting).
- PIN/UV auth protocol two: shared secret = `HKDF-SHA-256(salt=zeros32, IKM=Z, info="CTAP2 HMAC key") || HKDF-SHA-256(..., info="CTAP2 AES key")`; AES-256-CBC with random 16-byte IV prefix and `aesKey = secret[32..64]`; `authenticate` = full HMAC-SHA-256 with `hmacKey = secret[0..32]`; token 32 bytes. Both protocols are implemented via mbedTLS primitives; protocol two is preferred.
- Token state: random token per issuance; issuing a token invalidates all previous tokens; 32-byte tokens; rolling usage timer (first use within 30 s of issuance, each use within 30 s of the previous, absolute max 10 minutes); permissions and optional RP-ID hash are bound to the token. A successful MakeCredential/GetAssertion authenticated with `pinUvAuthParam` consumes/invalidates the token (`PIN_AUTH_INVALID` on reuse); UP-only operations without `pinUvAuthParam` leave an unrelated token intact. `verify` also rejects tokens that are not in use/expired/permission-mismatched/RP-mismatched.
- PIN composition: valid UTF-8, no NUL bytes, at least 4 Unicode code points and at most 63 UTF-8 bytes (CTAP2.1 max; stricter than 63 code points for multi-byte scripts), padded on the right with `0x00` to 64 bytes. No complexity policy or Unicode normalization beyond accepting host-normalized input.
- Retry/lockout semantics (CTAP2.1):
  - `pinRetries` starts/reset at 8 and is persisted on every wrong PIN attempt (survives power cycles).
  - Each wrong PIN decrements `pinRetries`; a correct PIN resets retries to 8 and clears consecutive mismatches.
  - Three consecutive mismatches (since power-on or last success) return `PIN_AUTH_BLOCKED` (`0x34`); `getPINRetries` reports `powerCycleState: true`. PIN verification operations return `PIN_AUTH_BLOCKED` until a real power cycle (device reset/reboot or simulator process restart). Device lock/unlock is not a power cycle and preserves the blocked state; retries are not decremented while blocked. A power cycle clears the consecutive-mismatch block but keeps the persisted retry count.
  - `pinRetries == 0` returns `PIN_BLOCKED` (`0x32`) and persists across power cycles; all PIN verification/change operations fail with `PIN_BLOCKED` and `getPINRetries` reports 0 with `powerCycleState: false`. Recovery requires `authenticatorReset` (with UP) or erasing the device; reset restores retries to 8 and PIN unset.
  - A wrong PIN immediately invalidates the protocol key-agreement key and all tokens. If persisting the decremented retry count fails, the previous counter state is restored, a distinct PIN storage-fault state is surfaced (`OPERATION_DENIED`-free regular `PIN` commands return `PROCESSING 0x21`; `getPINRetries`/`getKeyAgreement` remain readable and UI reports the storage fault rather than blocking), and lock/unlock or restart reloads the persisted state.
- Permission/RP binding: a token issued without an RP ID via `getPinToken` binds to the first RP used for `mc`/`ga`; restricted tokens reject other RPs. `cm` tokens without RP ID can manage all RPs; with RP ID they are limited to that RP (metadata/enumerateRPsBegin require no RP restriction).
- Locked vault: all clientPIN subcommands (including getPINRetries/getKeyAgreement) return `OPERATION_DENIED` (`0x27`); PIN state/tokens/keys are wiped from RAM on lock and reloaded after unlock. Lock/unlock invalidates outstanding tokens.
- On-device management (Security Key screen): FIDO PIN status (not set / set with retries left / temporarily blocked after 3 mismatches / blocked with 0 retries / PIN storage fault), Set/Change PIN modal with masked password fields using the on-screen keyboard (change requires current PIN and enforces the same retry/block rules), and Reset security key (confirmed). Host PIN entry remains the normal CTAP2 path; the authenticator does not display a PIN keypad for host operations.

### 2.3 CTAP2 credential management

- Advertised via `credMgmt: true` option in `GetInfo`; command `0x0A` is the only credential-management entry point and is implemented with `pinUvAuthParam` authentication (`subCommand || cbor(subCommandParams)` using the cm-permission pinUvAuthToken and `pinUvAuthProtocol`). Command `0x41` is unsupported and returns `CTAP1_ERR_INVALID_COMMAND` (`0x01`). Authentication requires the `cm` permission: a default legacy `getPinToken` (`0x05`) token carries only `mc|ga` and is rejected with `PIN_AUTH_INVALID` (`0x33`), while permissioned `0x09` tokens may be used with `cm` and optional RP scoping.
- Subcommands:
  - `0x01 getCredsMetadata`: requires `cm` permission, no permissions RP ID; returns `{1: existingResidentCredentialsCount, 2: maxPossibleRemainingResidentCredentialsCount}` (capacity is shared 16-slot storage, so remaining = 16 - total stored credentials).
  - `0x02 enumerateRPsBegin` / `0x03 enumerateRPsGetNextRP`: requires `cm`, no RP ID restriction; lists distinct RPs of discoverable credentials as `{3: rp entity {id, name?}, 4: rpIDHash, 5: totalRPs}` then `{3, 4}` per RP; `NO_CREDENTIALS` when none; stateful iteration is 30 s, bound to originating transport/channel and the token generation (new token/lock/expiry clears it); exhaustion returns `NOT_ALLOWED` (`0x30`).
  - `0x04 enumerateCredentialsBegin` / `0x05 enumerateCredentialsGetNextCredential`: takes `subCommandParams {1: rpIDHash}`, requires `cm` (token RP ID if present must match), returns `{6: user entity (id, name?, displayName?), 7: credential descriptor, 8: COSE ES256 public key, 9: totalCredentials}` for the first credential, then `{6,7,8}`; enumerates only discoverable (`resident`) credentials; no credentials -> `NO_CREDENTIALS`.
  - `0x06 deleteCredential`: `subCommandParams {2: credential descriptor}`; requires `cm` and matching token RP ID if restricted; deletes a matching discoverable credential from the encrypted store (structural save updates both credential and counter files; failure rolls back/RAM reloads and returns `PROCESSING`); missing -> `NO_CREDENTIALS`; non-discoverable credentials are not managed via CTAP2 credential management.
  - `0x07 updateUserInformation`: `subCommandParams {2: credential descriptor, 3: user entity}`; requires `cm`/RP match; matching discoverable credential's user `id` must match supplied id (`INVALID_PARAMETER 0x02` otherwise); updates/clears `name` and `displayName` (absent/empty removes) and persists; missing -> `NO_CREDENTIALS`.
- Missing `pinUvAuthParam` on authenticated subcommands returns `PUAT_REQUIRED` (`0x36`); bad token/auth returns `PIN_AUTH_INVALID` (`0x33`); unsupported subcommand -> `INVALID_SUBCOMMAND` (`0x3E`).
- On-device Security Key screen lists all stored credentials (including non-resident U2F/allowList credentials that CTAP2 credential management does not expose): RP ID and name, user name/display or user-ID fallback, Resident/Non-resident badge, capacity counts, confirmed individual delete via modal (targeted by credential ID, not row index), FIDO PIN status/change and confirmed Reset security key. Deletion invalidates pending/host state; locked device clears rows/modals/PIN inputs.

### 2.4 CTAP1 / U2F APDU

ISO 7816-4 short and extended APDUs are accepted (extended form used by browsers/python-fido2):

| Command | INS / P1 | Response |
|---|---|---|
| `U2F_REGISTER` | `INS=0x01`, P1=P2=0, 64 bytes (`challenge[32]||appParam[32]`) | `0x05 || userPubKey(65) || khLen || keyHandle || X.509 cert DER || DER ECDSA sig` + `9000`; requires UP; deny/timeout -> `6985` |
| `U2F_VERSION` | `INS=0x03`, P1=P2=0 | Short Case-1/2 (`0003000000`, `0003000001`, `0003000080`) and extended encodings return `U2F_V2` + `9000`; malformed lengths -> `6700` |
| `U2F_AUTHENTICATE` | `INS=0x02`, P1 `0x03` enforce UP, `0x07` check-only, `0x08` sign without UP; data `challenge || appParam || khLen || keyHandle` | success `UPbyte || counter(4 BE) || DER sig` + `9000`; check-only valid -> `6985`; bad handle/app/RP/control -> `6A80`; deny/timeout -> `6985`; P1=0x08 no prompt, UP byte `0x00` |

- Registration signature base: `0x00 || appParam || challenge || keyHandle || userPubKey`. Authentication base: `appParam || UPbyte || counter || challenge`.
- Registration attestation uses a minimal self-signed X.509 v3 certificate (CN `OSM FIDO2 Prototype`, P-256 key, `ecdsa-with-SHA256`, validity 2020-2049) with the credential key itself; it is not a vendor CA certificate.
- Key handle = 32-byte credential ID. Cross-version compatibility is supported: credential lookup matches on `rp_id_hash`, which is the U2F application parameter for U2F-created credentials and `SHA-256(rpId)` for CTAP2-created credentials, so `appParam == SHA-256(rpId)` works across CTAP1/CTAP2. U2F signature counters also persist through the separate counter file.
- Error statuses: `9000` OK, `6700` wrong length, `6985` conditions not satisfied/UP required, `6986` command not allowed (locked U2F), `6A80` wrong data/bad key handle, `6D00` INS unsupported, `6E00` CLA unsupported, `6F00` internal/storage failure.

### 2.5 CTAPHID USB HID framing

- Fixed 64-byte HID reports with FIDO usage page `0xF1D0`, usage `0x01`.
- Init packet: `CID(4, big-endian) || CMD(1, bit7 set) || BCNT(2, big-endian) || data(<=57)`.
- Continuation packet: `CID(4) || SEQ(0x00..0x7f) || data(<=59)`. Max reassembled payload in this implementation: 2048 bytes.
- Commands on wire: `PING 0x81`, `MSG 0x83` (U2F APDU), `LOCK 0x84` (unsupported), `INIT 0x86`, `WINK 0x88`, `CBOR 0x90`, `CANCEL 0x91`, `KEEPALIVE 0xBB`, `ERROR 0xBF`.
- Broadcast CID `0xFFFFFFFF`; allocated CIDs 1..8 channels; INIT payload 8-byte nonce -> response `nonce || newCID || version=2 || 1/0/0 || capabilities=0x04` (CBOR; `MSG` also supported).
- Keepalive `0xBB` status `0x02` (UP needed) sent every 100 ms while a request waits for user presence; `CANCEL` cancels the active request and replies with CTAP2 `KEEPALIVE_CANCEL` (`0x2D`) or U2F `6985`.
- HID transport errors: `0x01` invalid command, `0x03` invalid length, `0x04` invalid sequence, `0x06` channel busy, `0x0B` invalid channel; another channel's request while a transaction is pending gets busy. `fido_hid.c` implements reassembly, response fragmentation, channel allocation and keepalive.

### 2.6 BLE FIDO service and framing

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

### 2.7 Browser / OS compatibility considerations

- **USB HID** is the broadest path: Chrome/Edge/Firefox/Safari on Windows/macOS/Linux/ChromeOS and native platform WebAuthn APIs generally support FIDO HID security keys; legacy U2F fallback is covered by CTAP1.
- **BLE FIDO** has much narrower, platform-dependent support (native platform FIDO clients, selective desktop/Android support) and adds OS-level Bluetooth pairing/bonding UX; WebBluetooth does not expose FIDO. Validate per target OS before relying on it.
- clientPIN protocol 2 and protocol 1 are advertised; platforms supporting UV/PIN can obtain a pinUvAuthToken and satisfy `userVerification: "required"` without built-in UV. UP-only requests still work when no PIN is configured. On-device account selection triggers when a FIDO PIN is configured and multiple discoverable credentials match; without a PIN the standard no-display multi-assertion enumeration remains.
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
    CORE -->|clientPIN, ECDH/AES-CBC/HMAC| PIN[fido_pin.c vault PIN state + tokens]
    CORE -->|U2F self-signed cert| X509[fido_x509.c]
    CORE -->|canonical CBOR decode/encode| CBOR[fido_cbor.c]
    CORE -->|credentials + credential mgmt| STORE[fido_store.c]
    CORE -->|account picker / UP prompt hooks| UI[scr_fido_prompt.c]
    PIN -->|OSM2 data_fido_pin.dat| VAULT[secure_storage.c vault tier]
    STORE -->|OSM2 data_fido.dat + data_fido_counters.dat| VAULT
    SCREEN[scr_fido.c Security Key screen] -->|PIN set/change, list/delete, reset| CORE
```

Files:
- `osm/src/fido/fido_crypto.[ch]` — mbedTLS P-256 keygen/import/public validation/DER ECDSA-SHA256; SHA-256 helper.
- `osm/src/fido/fido_x509.[ch]` — minimal self-signed X.509 v3 certificate DER builder for U2F attestation.
- `osm/src/fido/fido_cbor.[ch]` — definite-length CBOR reader (rejects indefinite/tags, bounds counts/depth) and canonical encoder.
- `osm/src/fido/fido_store.[ch]` — credential model, encrypted credential store (`data_fido.dat`), separate encrypted counter store (`data_fido_counters.dat`), public metadata enumeration, write counters for wear validation.
- `osm/src/fido/fido_pin.[ch]` — independent FIDO PIN state (`data_fido_pin.dat`), PIN/UV auth protocols 1 and 2 (P-256 ECDH, HKDF-SHA-256, AES-256-CBC, HMAC-SHA-256), clientPIN subcommand handling, retry/lockout/power-cycle state, pinUvAuthToken state/permission/RP checks and token verification helpers, on-device PIN helpers.
- `osm/src/fido/fido.[ch]` — CTAP2/U2F command handlers (including clientPIN and credential management dispatch), account picker state, single pending user-presence/picker state machine, keepalives/timeout, credential counters, reset, on-device local actions/state snapshots.
- `osm/src/fido/fido_hid.[ch]` — CTAPHID framing/channel/transaction layer.
- `osm/src/fido/fido_ble.[ch]` — BLE FIDO fragment reassembly/response framing.
- `osm/src/fido/fido_extram.h` — places large static state in PSRAM on firmware builds.
- `osm/src/screens/scr_fido_prompt.[ch]` — touch UP confirmation modal (action, RP ID, account, warning, 30 s countdown bar, Cancel/Approve) and multi-account picker (scrollable account rows, Cancel, countdown).
- `osm/src/screens/scr_fido.[ch]` — **Security Key** app screen opened from the Home tile: capacity/status card, independent FIDO PIN card with Set/Change PIN modal and reset key confirmation, credential list with metadata and confirmed per-row delete. Delete dialogs capture the credential ID and resolve it at confirmation (not the row index) so a host-side store change cannot redirect the delete. Back returns Home.
- `osm/src/app.c` — vault lifecycle integration (`fido_load` on unlock, `fido_wipe` on lock/erase), prompt hooks, app poll keepalive/timeout, desktop-only `CMD:FIDO_*` test hooks (`CMD:FIDO_STATE` includes PIN/counter fields including `pin_storage_error`; `CMD:FIDO_CREDS` includes RP name/user display metadata).
- `osm/src/security/lock.c`, `osm/src/app.c` — missing-lock/vault corruption checks include `data_fido_pin.dat`/counter files; `data_fido_pin.dat` and `data_fido_counters.dat` are vault-tier files.
- `tests/fido2_test.py` (37 tests) — host protocol/crypto/storage/UI tests; `tests/fido2_helpers.py` has dependency-light CBOR/framing plus host-side PinProtocolV1/V2 helpers; `tools/osm_dev/test_runner.py` runs the `fido2` suite in `quick`, `standard` and `asan`.

### 3.1 Credential model, account selection and user presence

Each credential stores `resident` (discoverable), 32-byte `cred_id`/key handle, P-256 private scalar/public point, `rp_id` + `rp_id_hash`, optional `rp_name`, user handle/name/display name, `sign_count`, `created_at`. Maximum 16 credentials shared by CTAP2 and U2F. Resident credentials are discoverable without `allowList`; non-resident credentials require `allowList` (they are still kept in the encrypted on-device store rather than wrapped into stateless key handles). Per-credential `sign_count` increments before signing and is persisted to the counter file before any response; save failure rolls back and returns an error.

User presence and selection:
- A request that needs UP stores parsed parameters and the response sink in one global pending slot. The prompt hook shows the modal and wakes/keeps the screen awake; other requests while pending receive busy errors.
- Approve signs/persists/sends the response; explicit denial returns CTAP2 `OPERATION_DENIED` (`0x27`) or U2F `6985`; timeout (default 30,000 ms; desktop-only test override `OSM_FIDO_UP_TIMEOUT_MS=50..120000`) returns `0x2F` (`USER_ACTION_TIMEOUT`) for MakeCredential/GetAssertion/Reset and `6985` for U2F. CTAPHID/BLE keepalive `UP_NEEDED` is emitted every 100 ms. Lock/wipe cancels a pending request with a terminal error and clears prompt/transports; `CTAPHID_INIT` remains answerable while another request waits for UP; `CANCEL` clears partial multi-packet reassembly on both transports.
- With a FIDO PIN configured and multiple discoverable credentials matching an interactive GetAssertion, the pending UI shows the account picker; selecting a row calls `fido_picker_select()`, which signs for that credential and returns `userSelected: true`. Cancel/deny returns `0x27`; timeout `0x2F`.
- Lock/erase cancels a pending request with a terminal error, hides the prompt/picker, resets prototype transport channels/reassembly and wipes RAM credential/PIN/token/pending state; locked operations return `0x27` (CTAP2) or `0x6986` (U2F).

### 3.2 Storage format, wear reduction and fail-closed handling

Vault-tier (`SEC_TIER_VAULT`) through `secure_storage` (`OSM2`: chunked XSalsa20-Poly1305, per-file salt, authenticated length, temp+rename):

- `data_fido.dat` (`OSMFIDO 2`) credentials:
  ```
  OSMFIDO 2
  R <resident 0|1> <sign_count> <created_at> <rp_id> <rp_name> <user_id> <user_name> <user_display> <cred_id> <priv> <pub_x> <pub_y> <rp_hash>
  ```
  Empty fields are `~`; binary fields are unpadded base64url. The `sign_count` in this line is the last structural snapshot (credential create/delete/update/reset). The store requires the current `OSMFIDO 2` header; any other header (including `OSMFIDO 1`) is rejected as corrupt without migration and requires erasing/re-provisioning internal storage. Once credentials exist, `data_fido_counters.dat` is mandatory and load fails closed if it is missing; when present, `max(snapshot, counter)` is merged.
- `data_fido_counters.dat` (`OSMFIDOCNT 1`) small signature-counter overlay:
  ```
  OSMFIDOCNT 1
  C <sign_count> <cred_id_b64url>
  ```
  One line per currently used credential (unknown stale entries are ignored).
- `data_fido_pin.dat` (`OSMPIN 1`):
  ```
  OSMPIN 1
  SET 1
  HASH <32 lowercase hex = LEFT(SHA-256(PIN),16)>
  RETRIES <0..8>
  FORCE <0|1>
  ```
  or `OSMPIN 1` / `SET 0` when unset.

Wear/consistency design:
- Structural changes (credential create, delete, metadata update, reset) write `data_fido.dat` (`fido_store_save`); normal assertions and U2F sign operations write only `data_fido_counters.dat` (`fido_store_save_counters`), which is one small OSM2 chunk (~4 KiB) regardless of credential count, instead of rewriting the full credential store (up to ~16 KiB at 16 credentials). `CMD:FIDO_STATE` exposes `cred_writes`/`counter_writes`; tests assert assertions increment only the counter-file write counter. On-device delete dialogs identify credentials by credential ID (not slot index), so a host-side store change while the confirmation is open cannot redirect deletion to a newly allocated credential.
- Structural saves maintain monotonicity across a crash between the two atomic renames: the credential file snapshot carries current sign counts and load merges `max(snapshot, counter)`. When creating the very first counter file, counters are written before the credential file so a credential store never exists without its mandatory counter file; once the counter file exists, the credential snapshot is written first and the counter file synced after. Load fails closed (`CORRUPT`) if credentials exist but the counter file is missing, or if either file is malformed/tampered/truncated/duplicated. Counter updates use temp+rename and roll back the in-RAM sign_count on write failure before any signature is released.
- Tradeoff: counters stay contiguous and strictly monotonic across sudden power loss (updating the counter file before each response); a batched/high-water reservation scheme could reduce writes further but would skip counter values after reboot. Normal assertions rewrite only `data_fido_counters.dat` (one ~4 KiB chunk regardless of credential count), not the full credential store. U2F `sign_count` and CTAP2 `sign_count` share the same counter overlay.
- Load is length-bounded (never scans past the decrypted buffer), rejects embedded NUL/trailing garbage/over-limit records/duplicates, validates UTF-8 metadata, verifies each `rp_id_hash` matches `SHA-256(rp_id)` or the synthetic `u2f:<base64url(app_param)>` encoding, and verifies P-256 public points and private/public keypair consistency with cooperative yields between credentials. Because `u2f:` is the synthetic U2F namespace, CTAP2 MakeCredential/GetAssertion and clientPIN `rpId` validation reject RP IDs beginning with `u2f:` (`INVALID_PARAMETER 0x02`) before prompting or store writes, preventing a crafted CTAP2 credential from poisoning the store and bricking vault unlock. PIN file parse requires exact header/SET/HASH/RETRIES/FORCE format; malformed/hash-length/retry-range errors fail closed. Any parse/AEAD/read failure returns `CORRUPT`; `app_load_vault()` fails closed with the existing recovery-erase flow instead of overwriting or regenerating credentials/PIN. A failed Reset save reload failure locks FIDO operations closed (`unlocked=0`, storage error).
- Writes happen only after credentials/counters/PIN state are validated; on failure in-memory changes are rolled back and no signature/attestation is released. Reset clears/saves the credential store first and only then clears the PIN (`SET 0`), so a failed credential-store reset keeps both credentials and the old PIN/retry protection intact, while a failed PIN reset after credentials were cleared leaves the old PIN in force (never credentials usable without a PIN); failed saves reload disk state (and corrupt reload fails closed). Malformed/truncated `pinHashEnc` (wrong protocol length/decrypt failure) returns `INVALID_PARAMETER 0x02` without decrementing retries, and on-device Change PIN validates the current field format before hashing so a blank/short field is a local input error; valid-length wrong PIN guesses still decrement retries. Key/certificate/PIN-work buffers are zeroed; logs never include credential private keys or PINs, and `CMD:FIDO_CREDS` exposes only public metadata. The store/PIN/counter files are encrypted at rest; `osm_data.img` holds no plaintext RP IDs, keys or PIN verifier.
- Prompt arbitration and BLE reassembly: a pairing request while a FIDO prompt/request is pending is refused with `PAIR_DENIED:busy`, and a FIDO request while a host pairing prompt is open is denied (`0x27`) rather than stacking a second top-layer approval modal. BLE FIDO partial multi-fragment requests time out after 5 s (desktop override `OSM_FIDO_BLE_RX_TIMEOUT_MS`), clearing the partial buffer so the firmware BLE owner releases for other bonded connections. Malformed initialization packets (short header, unknown command, invalid length) also clear any active partial reassembly before returning the framing error, so stale continuation fragments cannot complete a previous request.
- Lock/erase wipes RAM credentials, counters, PIN verifier/retry state, PIN/UV tokens, key-agreement keys and pending state; authentication-block state (3 consecutive mismatches until power cycle) is intentionally kept in RAM across lock/unlock but cleared by process restart/reboot. PIN retries and blocked-at-zero state persist on disk. Reset and full device erase remove all three FIDO files (or overwrite them unset/empty).

## 4. Validation performed

Sizes, build IDs and timings in this section are snapshots of the validated 0.6.2 working tree, not current-tree measurements.

- Targeted FIDO2 suite on the simulator: 0.6.2 release snapshot standard run passed **29 tests in 31.89 s** (`./dev test standard --no-build`, `tests/fido2_test.py`). Coverage includes all prior CTAPHID/BLE/CTAP2/U2F, prompt/cancel/timeout, corrupt-store and touch-UI cases plus:
  - clientPIN protocol 2 and 1 set/change/getToken/getPinToken, permission validation (`mc`/`ga`/`cm`; unauthorized `be`/`lbw`/`acfg`), RP-restricted tokens, token consumption after UP ops, UV flags/`authData` 0x45/0x05/0x04, full user entity with UV, PIN composition (4 code points, 63-byte limit, UTF-8), wrong PIN retry decrement/8-retry exhaustion, `PIN_AUTH_BLOCKED` after 3 consecutive mismatches with persistence across lock/unlock and clearing only on process power-cycle restart, `PIN_BLOCKED` at 0 persisting across power cycles, Reset recovery;
  - credential management metadata/RP enumeration/credential enumeration/update/delete, channel/token-generation state isolation, RP-restricted `cm` tokens, command `0x0A` only (default legacy `getPinToken` `0x05` token without `cm` rejected `0x33`; unsupported `0x41` returns `INVALID_COMMAND` `0x01`), non-discoverable exclusion, and locked-vault denial (`0x27`) across clientPIN/CM/MakeCredential/GetAssertion/Reset;
  - multi-discoverable account picker selection (`userSelected`, no `numberOfCredentials`, signature verified, cancel `0x27`, timeout `0x2F`, `allowList` non-picker flow);
  - counter-store separation (`cred_writes` unchanged on assertions, `counter_writes` increments, persistence across lock/unlock and restart), mandatory missing-counter fail-closed, PIN-save failure storage-fault recovery without fake retry exhaustion, and corrupt counter/PIN file fail-closed recovery paths;
  - on-device Security Key screen: PIN setup/change (masked fields, wrong current decrements retries, new PIN accepted by host, device vault PIN still unlocks), credential list metadata/badges/capacity, per-row confirmed delete targeted by credential ID, confirmed Reset key, and lock/unlock reload.
- ASan/UBSan simulator suite: final 0.6.2 run passed all **29 FIDO2 tests in 38.13 s** under `OSM_SIM_BINARY=osm/build-asan/secure_communicator` (`ASAN_OPTIONS=detect_leaks=0`) as part of the 287.8 s ASan suite (builtin 100, touch/Home 40, storage 20, 4 critical E2E, firmware_update 14, fuzz 5, FIDO2 29).
- Static analysis: final `tools/ci/static_analysis.py --scope simulator` (66 first-party simulator C files) and `--scope firmware` (25 firmware C files) both passed with 0 findings.
- Firmware builds: final 0.6.2 dev build `d1701f8-dirty`, `firmware/build/osm_firmware.bin` = **1,648,592 B (`0x1927d0`)**, `0x6d830` B (448,560 B / ~21.4%) free in each 2 MB ES3C35P OTA slot (includes `fido_pin.c` AES/HMAC/HKDF code). The locally built Secure Boot-signed production image (local signing key; not flashed, no eFuses burned) is 1,380,352 B / `0x151000` (unsigned 1,376,256 B / `0x150000` + 4 KiB signature), leaving 716,800 B / `0xaf000` / ~34% free in each 2 MB ES3C35P OTA slot; a `.osmfw` adds the 256-byte header (1,380,608 B total), and CI publishes production packages only when repository update-signing secrets are configured. 0.6.2 release snapshot QEMU (`./dev firmware qemu-test`) passed **125/125** checks across 3 boots in **74.5 s** (`RESULT:PASS pass=125 fail=0`), app **934,240 B (`0xe4160`, 114,336 B / `0x1bea0` ~10.9% free in its 1 MB factory slot)** with `CONFIG_COMPILER_OPTIMIZATION_SIZE=y` in `sdkconfig.qemu.defaults` (regenerate stale `sdkconfig.qemu` with `--fresh-config`).
- Final hardware validation on the 0.6.2 dev board (build `d1701f8-dirty`, 1,648,592 B, no eFuses burned, production never flashed): BLE auth-site hardware (`OSM_HARDWARE_AUTH_SITE_TEST=1 ... auth_site_hardware_test.py`) passed **3/3 in 57.96 s** (device TOTP code login, BLE FIDO resident + U2F-style, CTAP2 Reset); USB composite (`OSM_HARDWARE_USB_TEST=1 ... usb_composite_hardware_test.py`) passed **5/5 in 72.29 s** exercising FIDO HID against the local auth site, CDC protocol v2 pairing/auth/TOTP/debug mux, USB HID keyboard capture and signed USB OTA (image 1,648,592 B, `max_frame=1024`, `window=32768`, stream 20.50 s, stream+verify/install 21.41 s, 75.1 KB/s, version 0.6.2 build `usb-hardware`; leaves board in USJ mode). This hardware coverage exercises BLE/USB FIDO protocol flows but does not validate clientPIN/credential-management UI against a real host OS/browser WebAuthn client; host compatibility remains a gap. Full final validation metrics are in `docs/HARDENING.md`.

## 5. Security limitations and known gaps

- **No secure element / tamper resistance.** Private keys, PIN verifier and tokens exist in RAM while unlocked and in encrypted flash; software ECDSA/AES are vulnerable to firmware compromise, side-channel/EM/fault attacks and invasive probing. Production OSM hardening (Secure Boot v2, flash encryption, `HMAC_UP` root, anti-rollback, ROM download lockdown) still leaves this ceiling. No FIPS/Common Criteria/FIDO certification; AAGUID is a placeholder. PIN/UV token and key-agreement state are small internal-RAM statics; credentials remain in PSRAM.
- **Attestation:** CTAP2 uses packed self-attestation with no `x5c`; U2F uses a self-signed certificate from the credential key; no vendor/batch attestation key or privacy CA, no enterprise attestation. RPs/enterprise policies requiring trusted attestation will reject or ignore it.
- **Pin/UV subset:** clientPIN protocol 1/2 with host-entered PIN and on-device PIN management is implemented; there is no built-in biometric/PIN UI for host operations (`uv` option absent) and `getUVRetries`/UV token subcommands return `INVALID_SUBCOMMAND`. `forcePINChange` is always false (no `authenticatorConfig`/`setMinPINLength` command); minimum PIN length is fixed at 4 code points and maximum 63 UTF-8 bytes (stricter than 63 code points for multi-byte scripts), with no PIN complexity or NFC normalization beyond the host-provided bytes. The spec-recommended on-device display consent prompt for permissioned pinUvAuthToken issuance (`getPinToken`/`getPinUvAuthTokenUsingPinWithPermissions`) is not implemented: PIN entry is performed on the host and MakeCredential/GetAssertion still require an on-device UP tap/picker, while credential-management commands authenticated with a `cm` token do not collect an extra on-device tap. Zero-length `pinUvAuthParam` returns `PIN_NOT_SET`/`PIN_INVALID` immediately without the optional UP probe/tap. Power-cycle rules are session-based: a real reboot/process restart clears `PIN_AUTH_BLOCKED` (retries persist), while lock/unlock preserves it; `PIN_BLOCKED` at 0 retries requires Reset/erase. Retry-counter persistence occurs on mismatch (not pre-decremented before comparison), so a long power cut between comparison and atomic save can avoid consuming one retry while the vault is locked; unlocking the vault remains required for FIDO PIN operations.
- **Protocol subset:** only ES256 (`-7`), no extensions (`hmac-secret`, `credBlob`, `largeBlobKey`, `credProtect`), no `FIDO_2_1` version advertisement, no `authenticatorSelection`, no `LOCK`; `credMgmt` option is advertised while versions remain `FIDO_2_0`/`U2F_V2` (platforms that gate credential management strictly on `FIDO_2_1` may not use it; command `0x0A` is the only credential-management entry point and `0x41` returns `INVALID_COMMAND` `0x01`). Non-discoverable credentials are not exposed through CTAP2 credential management (only the on-device UI lists/deletes them). `excludeList` returns `CREDENTIAL_EXCLUDED` without requiring a touch. Account picker appears when a FIDO PIN is configured; without a PIN multiple discoverable credentials use the no-display `numberOfCredentials`/`GetNextAssertion` flow. Self-attestation and U2F self-signed cert unchanged.
- **Counter storage tradeoff:** per-assertion counter persistence writes one small encrypted OSM2 chunk (~4 KiB) before each response to preserve contiguous monotonic counters across power loss; batching/high-water reservations would write less but skip counter values after reboot. `data_fido_counters.dat` is mandatory when credentials exist; physically deleting it fails closed. Structural save + counter sync are two atomic renames, with credential-snapshot max merge preserving monotonicity across an interrupted pair.
- **Transports (implemented):** firmware registers BLE FIDO GATT service `0xFFFD` (control point `F1D0FFF1..F4`, status `2A28`, bonded encrypted link required) and the USB-OTG composite FIDO HID interface (usage page `0xF1D0`, 64-byte IN/OUT reports via TinyUSB). Desktop `CMD:FIDO_*` hooks remain test-only simulator aids. Dev builds retain USB-Serial/JTAG as default and select the USB composite via one-shot NVS flag with timeout/reset recovery; production boots composite by default. Residual validation: physical OS/browser WebAuthn (including clientPIN prompts, account picker and credential management) over BLE/USB HID still needs a real host test, and BLE Just Works initial pairing lacks MITM protection (see `USB_OTG_COMPOSITE.md`).
- **Memory/state limits:** 16 credentials shared by resident/non-resident CTAP2 and U2F, single global pending request/picker, 2048-byte max CTAPHID/BLE message (`maxMsgSize` 1024 advertised), 8 CTAPHID channels, 100 ms keepalive tick driven by app poll, 30 s `GetNextAssertion` / credential-management enumeration state timers. Lock/unlock invalidates CTAPHID channels, wipes vault FIDO RAM (credentials, PIN, tokens) and clears transport reassembly buffers; hosts must re-`INIT` and re-obtain pinUvAuthTokens after unlock.

## 6. Next steps for BLE/USB hardware enablement

1. **USB HID profile (implemented):** TinyUSB composite with CDC-ACM, boot HID keyboard and FIDO HID (64-byte IN/OUT) uses `esp_tinyusb`; OUT reports queue to the app task, IN reports use bounded `tud_hid_n_report` waits; dev keeps USB-Serial/JTAG via one-shot NVS activation and production defaults to composite. Remaining: real-host HID/WebAuthn/PIN/credential-management compatibility and power/PHY behavior on hardware.
2. **BLE FIDO GATT service (implemented):** NimBLE registers `0xFFFD` control point/status, requires bonded encrypted links, shares the 4-connection slot budget with OSM GATT/HOGP, and feeds `fido_ble_on_fragment`. Remaining: Windows/macOS/Linux/Android WebAuthn host validation and optional passkey pairing UX beyond Just Works.
3. **OS/browser validation and compatibility:** test USB HID on Windows (Chrome/Edge/Windows Hello APIs), macOS (Chrome/Safari), Linux (Chrome/Firefox), ChromeOS; test BLE on supported Android/desktop platforms; verify discoverable credentials, clientPIN protocol 1/2 PIN setup/change/tokens, retries/power-cycle behavior, account picker, credential management, self-attestation acceptance, UP-only behavior, lock policy and device-UI delete/reset.
4. **Security hardening:** evaluate an external secure element or dedicated key storage for FIDO private keys/PIN verifier/attestation keys; derive/isolate FIDO keys from a dedicated hardware root label; review PSRAM/RAM exposure, ECDSA/AES side-channel/constant-time behavior, RNG health, physical tamper model and attestation strategy (registered AAGUID, vendor cert chain, privacy considerations); consider an on-device consent prompt for credential-management/token permissions and an optional `setMinPINLength`/`forcePINChange` configuration flow. Document threat model before any user-facing claim.
5. **Protocol completion if pursued:** implement optional extensions (`hmac-secret`, `credBlob`, `largeBlobKey`, `credProtect`), decide whether to advertise `FIDO_2_1`, wrap non-resident keys into stateless key handles instead of storing them on-device, and evaluate batched counter reservations if flash write amplification becomes a measured issue.
