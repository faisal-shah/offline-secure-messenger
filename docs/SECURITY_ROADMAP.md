# OSM Security Roadmap and Hardware-Wallet Comparison

This document compares OSM with the secure-element class of hardware crypto
wallets and records the forward hardware/security plan. It answers one
question directly: can an attacker who physically possesses a locked OSM device
steal the protected assets?

- **Current development board (default build):** no. It is a bench device with
  no fuses burned, an NVS device root, JTAG and the debug console enabled.
- **Production-provisioned ES3C35P:** it resists the documented non-invasive
  theft model (flash read, reflash, PIN guessing, debug access) within stated
  assumptions, but it does not meet the secure-element/tamper-resistant
  hardware-wallet bar. The single-chip ESP32-S3 architecture has a hard
  ceiling.
- **Forward plan:** a minimal-MCU reference architecture with an independent
  secure element and a separated BLE network coprocessor on a narrow,
  constrained protocol. It is a proposal, not a commitment, and every stage has
  explicit decision gates and unverified assumptions below.

Status vocabulary:

- **Current:** implemented in the shared app and/or firmware and documented.
  "Production-provisioned current" means implemented in build configuration
  and procedure; physical production-fuse validation is still outstanding
  (G4 in [`DECISIONS.md`](DECISIONS.md)).
- **Provisioning step:** procedure/configuration exists; never run on
  development boards or in CI; irreversible.
- **Proposal:** not implemented or validated; requires a product/engineering
  decision and the stated gate.
- **Gap / accepted risk:** known limitation of the current platform.

Repository basis: `VERSION` 0.6.2, `SECURITY_VERSION` 1. Related documents:
[`DECISIONS.md`](DECISIONS.md), [`PRODUCTION_PROVISIONING.md`](PRODUCTION_PROVISIONING.md),
[`OWNERSHIP.md`](OWNERSHIP.md), [`ARCHITECTURE.md`](ARCHITECTURE.md),
[`USER_GUIDE.md`](USER_GUIDE.md), [`../firmware/README.md`](../firmware/README.md),
[`../osm/DESIGN.md`](../osm/DESIGN.md), [`../README.md`](../README.md).

## 1. Purpose, threat model and product-security bar

### 1.1 Assets

| Asset | Current location / protection |
|---|---|
| Identity X25519 private key | Vault tier (`data_identity.json`), `OSM2` under `K_vault`, RAM only while unlocked |
| Vault plaintext and key | Contacts, messages, outbox, pending keys under `K_vault`; random `K_vault` wrapped in `data_lock.json`; vault plaintext/key wiped on lock |
| Device root and device-tier data | Per-device eFuse `HMAC_UP` root in production; `K_device` protects host tokens, lock config, device settings and the legacy locked inbox (`data_locked_inbox.json`, upgrade compatibility only; no new writes while locked) |
| Firmware integrity and update trust | Secure Boot v2, release flash encryption, eFuse anti-rollback, embedded Ed25519 update key table |
| Availability and privacy metadata | No cloud/backup/escrow; recipient-tagged envelopes, BLE presence/name, diagnostics, timing and envelope size |

### 1.2 Threat model baseline

The hardware-wallet baseline is: an attacker who physically possesses the
locked device cannot extract keys or plaintext, clone the device, or make it
sign/decrypt/approve, even with power cycling, unlimited PIN attempts, flash
read/reflash, debug/USB access and RF sniffing, at a cost below the value of
the protected assets. Higher assurance tiers add tamper detection/response and
independent lab testing.

| Adversary | In scope | Current position |
|---|---|---|
| Non-invasive physical thief (locked device, power cycles, PIN guesses, USB/JTAG/UART, flash dump/reflash, BLE sniff, microSD removal) | Yes | Production-provisioned ES3C35P is designed for this class; default dev boards are not; physical validation pending |
| Digital/remote attacker (malicious ciphertext envelopes, BLE stack/parser bugs, malicious browser/companion, malicious update package, signing-key compromise) | Yes | Payloads E2E encrypted; companion sees ciphertext/metadata; device verifies signed packages; runtime memory-corruption and BLE-link gaps remain |
| Invasive/lab physical attacker (decapsulation, micro-probing, EM side channel, fault/glitch injection, board bus probing) | Explicit out of scope for ESP32-S3 | No secure element, tamper mesh, tamper wipe or fault hardening |
| Coercion / unlocked powered device | Out of scope for lock guarantees; no duress PIN or plausible deniability | Unlocked device trusts firmware, display, touch and RAM |
| Supply-chain attacker / malicious vendor firmware | Trust model depends on provisioning | Factory-provisioned units trust vendor boot/update keys; owner-provisioned hardware trusts owner keys |

Assumptions and distinctions:

- The user has configured a PIN and has not opened or tampered with the device
  in the baseline non-invasive model.
- "Digital" compromise is separated from physical possession. A memory-safety
  bug reachable over BLE or from a malicious card/envelope is a digital
  compromise with physical consequences if it reaches device keys or the HMAC
  oracle.
- Malicious signed firmware (vendor or owner key holder) is unbounded: it can
  observe PIN entry and use the HMAC peripheral. Only owner-provisioned
  hardware with owner-controlled keys avoids vendor trust
  ([`OWNERSHIP.md`](OWNERSHIP.md)).
- Production-provisioned means per-device HMAC_UP root, Secure Boot v2,
  release flash encryption, anti-rollback, ROM download lockdown, JTAG policy
  and production firmware with the debug console removed. The exception is a
  device that is still a development board or has unburned/missing fuses.

### 1.3 Offline-messaging specifics relative to a wallet

- **Plaintext only on device:** identity, contacts, messages, outbox and
  pending keys exist only on the OSM device. The Companion App stores host
  identity, paired records/tokens, ciphertext queues and diagnostics in
  browser storage; it never holds plaintext or device keys.
- **No cloud, no escrow, no recovery:** no account, key escrow, remote wipe,
  PIN recovery or seed recovery. Losing the device, damaging it, corrupting
  storage or forgetting the PIN means permanent data loss. A wallet's seed
  backup avoids that availability loss but creates a portable theft/coercion
  target; OSM's choice trades recoverability for no exportable seed.
- **E2E channel and metadata:** message payloads use TweetNaCl X25519
  authenticated encryption (`crypto_box` with long-term identity keys; no
  ratchet/forward secrecy currently). Envelopes carry recipient metadata
  (`OSM:MSG:<recipient>:<cipher>`, `OSM:KEY:<recipient>:<pubkey>`) visible to
  the companion and channel. Hiding envelope existence, timing, size or
  recipient metadata is an explicit non-goal.
- **State and pending messages:** locking protects historical messages,
  contacts, identity, outbox, pending keys, host sessions and microSD use: the
  locked device stops BLE (no advertising/connections), disables OSM USB CDC
  and unmounts microSD and deinitializes its SDMMC host (card rail has no
  controllable switch), so hosts cannot deliver ciphertext or query
  diagnostics while locked. Paired host records and the legacy
  `data_locked_inbox.json` (up to 32 entries from older firmware) still exist
  at rest under `K_device`; those device-tier fields remain part of the
  physical/flash attack surface but are not reachable over the network while
  locked.
- **Firmware authenticity and anti-downgrade:** physical approval on-device,
  Ed25519-signed `.osmfw`, image hash/descriptor checks, inactive-slot
  streaming, boot-confirmation rollback and eFuse anti-rollback. If runtime
  firmware is compromised, all on-device confirmations become untrustworthy.
- **Transaction/confirmation analog:** OSM composes messages on the device and
  shows pairing and firmware-update confirmation prompts on the touch screen.
  There is no out-of-band key-fingerprint/safety-number verification workflow
  and no secure-element-bound trusted display.

Non-goals for this document: implementing any change now, claiming
certification, removing any current restriction, or promising invasive-attack
resistance on ESP32-S3. Existing non-goals in [`DECISIONS.md`](DECISIONS.md)
(no cloud/escrow/recovery, no duress PIN, no recipient-metadata hiding, no
remote wipe) remain unless an open decision below changes them.

## 2. Hardware-wallet comparison

### 2.1 What ESP32-S3 provides and what it lacks

**Provides (accurate capability summary):** six 256-bit eFuse key blocks with
read/write protection and purposes; per-device `HMAC_UP` key usable through the
HMAC peripheral without reading key bytes; Secure Boot v2 (RSA-3072 or ECDSA
P-256) with public-key digest in eFuse; AES-128-XTS release-mode flash
encryption with key in eFuse; 16-bit eFuse anti-rollback counter (currently
`SECURITY_VERSION` 1); one-way eFuse ROM-download disable; hardware RNG via
`esp_fill_random`; ESP-IDF memory-protection (IRAM/DRAM split) and lock;
brownout detector and watchdogs.

**Lacks:** a dedicated secure element or isolated key store independent of the
application MCU; hardware-enforced PIN verification and attempt counter;
tamper mesh, battery-backed RTC/monotonic counter or tamper wipe;
fault-injection/EM/side-channel hardening or certification; a hardware
key-use policy restricting what firmware can do with the root (the eFuse key
is an HMAC oracle to any running code); privilege/secure-world separation
between BLE stack, app and keys (FreeRTOS tasks share RAM/buses/peripherals);
certified TRNG/DRBG or device attestation. External flash and the in-package
PSRAM are physically probeable; flash encryption covers flash only, not PSRAM
or RAM. Development boards burn no fuses and expose JTAG/serial/debug console.

### 2.2 Comparison table

The wallet column describes the secure-element class as the reference bar;
consumer hardware wallets vary, and MCU-only wallets share some ESP32-S3
limitations. The OSM column reflects the current implemented design and
production provisioning configuration; production fuses are not yet validated
on physical samples.

| Property | Secure-element-class hardware wallet | OSM on current ES3C35P | Gap / roadmap |
|---|---|---|---|
| Secure element / key isolation | Keys/seeds held in an isolated SE; key-use happens inside; secrets never export | eFuse `HMAC_UP` root is read-protected at rest and used via HMAC peripheral, but identity private key and `K_vault` sit in RAM while unlocked; any running firmware can invoke the HMAC oracle and derive root/device keys | No isolated keystore; G1; hard ceiling §4; stage c |
| PIN and attempt throttling | SE verifies PIN with hardware attempt counter and hard lockout/wipe policy; key derivation in SE | Hardware-accelerated PBKDF2-HMAC-SHA512, 96,000 iterations (~2.3 s KDF, ~3.1 s end-to-end unlock), 16-byte salt, 6–12 digit numeric PIN entered on a large CSPRNG-scrambled numeric keypad (re-shuffled each open/field switch to disperse smudges); software failure counter/cooldown persisted in device tier and re-armed at boot; no hardware attempt counter | G5; software cooldown is DoS-able and not an offline bound; PIN entropy critical; stage a/c |
| Display, confirmation, anti-phishing | Some SE-bound trusted display/buttons; transaction details verified independently of main MCU | Touch UI (ST77922/ST7123) driven by same MCU; on-device confirmation of pairing and firmware metadata/version/size; PIN entered over I2C touch bus to MCU; malicious signed firmware or MCU compromise can observe/forge prompts | No SE-bound trusted display/PIN path; stage c/e |
| Secure boot, signed update, rollback | SE-assisted secure boot; signed firmware; rollback/anti-rollback | Secure Boot v2 bootloader+app; Ed25519-signed `.osmfw` with SHA-512, board/version/descriptor/`secure_version`; physical approval; A/B slots; `esp_ota_end`; boot-confirm rollback; 16-bit eFuse anti-rollback | Implemented in production config; physical validation pending (G4/G7); finite anti-rollback bumps; update verifier is same MCU; stage b |
| Flash / at-rest encryption | SE-wrapped keys and/or encrypted storage | Release flash encryption (AES-XTS eFuse key) over flash partitions plus app-layer `OSM2` chunked XSalsa20-Poly1305 AEAD (per-file salt, authenticated length, atomic temp+rename); locked vault/RAM/UI wiped | PSRAM/RAM plaintext while unlocked not encrypted; invasive extraction unaddressed; stage a/c |
| RNG | Dedicated TRNG/DRBG in SE with health tests/certification | ESP32-S3 hardware RNG (`esp_fill_random`); production HMAC root generated on provisioning host via `/dev/urandom` and burned; no external certification | On-die, shares MCU fault surface; certified SE RNG in stage c |
| Tamper / fault / side channel | Shields, sensors, fault detectors, glitch hardening; lab side-channel testing on higher tiers | No tamper mesh, battery RTC, tamper wipe or dedicated fault/EM countermeasure; brownout is reset only; reset reason/time informational (clock restored from NVS/host) | G1/G13; explicitly out of scope for ESP32-S3; optional tier stage e |
| Key backup / recovery | Seed phrase backup/restore; user choosable; backup is a portable theft target | No backup, seed, escrow or PIN recovery; microSD is only a device-bound encrypted history mirror; lost PIN/device/storage is unrecoverable; on-device erase requires unlock | Deliberate availability trade-off; open decision §7 |
| Connectivity / RF stack attack surface | Often no radio or isolated radio/USB/NFC with small stack | BLE controller + NimBLE host + USB TinyUSB stack + app + keys on same MCU; HOGP/FIDO require bonded encrypted links and OSM GATT uses protocol v2 ECDH-encrypted pairing + challenge-HMAC auth (accepting unbonded links); Just Works first-pairing MITM remains; USB composite trusts physical access while unlocked; locked device stops BLE/OSM CDC, suppresses USB FIDO replies/HID output, and unmounts microSD (SDMMC host deinitialized; card rail has no controllable switch; legacy inbox only); screen-off slows BLE advertising; WiFi unused, BLE central/observer disabled | G2/D19/D20; radio boundary absent; host OS/browser validation pending; stage a/d |
| Provisioning / supply chain / attestation | Factory SE personalization, key injection under HSM, device attestation, audited records | Manual offline per-device eFuse provisioning (HMAC_UP, Secure Boot digest, flash XTS, anti-rollback, ROM DL, JTAG policy); no HSM/fixture/attestation; signing keys in files/CI secrets; reproducible unsigned builds and owner update-key override exist; 3 of 6 key blocks used | G4/G11/G12/G19; physical validation, HSM signing, attestation, owner-provisioned edition; stage b/c |
| Certifications / assurance | CC/PSA/FIPS-type certification, independent pen test/fault evaluation (varies by product) | None; simulator/QEMU suites plus gated hardware tests; full two-way BLE OTA on dev firmware/dev-signed packages passed; hub power-fault coverage includes post-transfer verify/commit, post-commit cold boot, factory-erase recovery, PIN setup/cooldown, pairing prompt and TOTP; production-sample acceptance, production-key/DLE/2M timing and forced-rollback HIL pending; no hardware-in-the-loop CI | G4/G7/G19; stage b/e |

**Verdict:** a production-provisioned ES3C35P is a reasonable low-cost
embedded secure device for the documented non-invasive theft model: flash
confidentiality, verified boot/update, downgrade refusal and a software PIN
gate are real protections. It is not equivalent to a secure-element wallet
against runtime compromise, board/lab probing, fault/side-channel attack,
malicious signed firmware, or offline PIN guessing after root compromise. The
default development board provides none of the fuse-backed protections and
must never hold real data.

## 3. Maximal security on the current ESP32-S3 ES3C35P

### 3.1 Two baselines and current implemented posture

- **Development board as shipped/default (current):** no fuses burned, random
  root in NVS `osmdev/root`, no Secure Boot/flash encryption/anti-rollback,
  JTAG and ROM download open, `CONFIG_OSM_DEBUG_UI=y` debug console can inject
  touches and report UI/PIN state. Any real vault or key is extractable by a
  physical attacker. There is no software-only hardening that makes the
  default dev profile theft-resistant; keep it bench-only.
- **Same ES3C35P hardware, production-provisioned (maximal realistic current
  hardware):** burn a per-device HMAC_UP root, Secure Boot v2 digest, release
  flash-encryption key, anti-rollback secure version and ROM-download disable,
  lock JTAG per policy, compile out the debug console and use production
  firmware. This is irreversible, converts the board into a production unit,
  and is the only meaningful "max security" on this board. The procedure
  exists in [`PRODUCTION_PROVISIONING.md`](PRODUCTION_PROVISIONING.md); its
  physical acceptance checks are not yet recorded in this repository (G4).
- **Current implemented posture (production profile and shared app):**
  - Per-device eFuse `HMAC_UP` root consumed through `esp_hmac_calculate()`
    with label `osm-device-root-v1`; `K_device` and PIN-wrap base derived from
    it; absent/failing root fails closed; development NVS fallback is rejected
    by `CONFIG_OSM_REQUIRE_EFUSE_ROOT=y`.
  - `K_vault` random 256-bit, wrapped by PBKDF2-HMAC-SHA512(PIN, per-vault
    16-byte salt, 96,000 iterations) combined with the device root; `OSM2`
    chunked AEAD storage under `K_device`/`K_vault`; vault plaintext, keys and
    UI text wiped on lock; corrupt/missing storage/root/lock fails closed.
  - Persistent failed-attempt counter and cooldown: five failures start 30 s,
    doubling per further failure to 5 min, re-armed at boot from state; 6–12
    numeric digits; auto-lock default 5 min.
  - Production build defaults: Secure Boot v2, release flash encryption,
    eFuse anti-rollback tied to `SECURITY_VERSION`, ROM download disable,
    production partition layout, reproducible unsigned builds, debug UI,
    serial console (`CONFIG_ESP_CONSOLE_NONE`/secondary none) and application
    logging (`CONFIG_LOG_DEFAULT_LEVEL_NONE`) compiled out, PM profiling off,
    stack protection enabled (`CONFIG_COMPILER_STACK_CHECK_MODE_NORM=y`);
    production CMake/config guards require these flags. Generated production
    config has ESP-IDF IRAM/DRAM memory protection and brownout detection
    enabled.
  - Embedded reliability: 5 s Task WDT with `CONFIG_ESP_TASK_WDT_PANIC=y`,
    800 ms Interrupt WDT and bootloader RTC WDT; LVGL/app, boot main and
    NimBLE host task subscribed (the host task also arms a 3 s NimBLE callout
    on its event queue) at progress boundaries; cooperative `hal_cooperate()`
    slicing for PBKDF2, OSM2/LittleFS, flash erase/verify, OTA, SD format, JSON
    and bounded BLE drain; durable-save-before-ACK, corrupt-load fail-closed
    and lock-screen recovery erase; NVS format/erase markers. Persistent boot
    guard counts abnormal resets (panic/WDT) in NVS and enters a minimal safe
    screen after 3 consecutive abnormal boots, offering Retry or confirmed
    erase; dev `CMD:TEST_HANG` verified Task WDT reset/counter/safe mode on
    hardware. Battery telemetry on GPIO8/ADC1_CH7 shows a <=15% warning, blocks
    OTA approval (`FW_ERROR:low_battery`) and normal factory erase, and aborts
    an in-progress transfer before further chunks if voltage drops (recovery
    erase stays available; missing battery does not block). See
    [`HARDENING.md`](HARDENING.md).
  - Signed BLE OTA: `.osmfw` Ed25519 + SHA-512 + app descriptor + board/
    version/secure-version policy; physical approval; A/B inactive-slot
    streaming; `esp_ota_end` validation; commit only after checks; boot
    confirmation rollback; anti-rollback; production key table separate from
    dev; owner key table override and bridge rotation implemented.
  - Locked device unreachable: locking stops the host transports (NimBLE BLE
    stack stopped/deinitialized so no advertising, connections, HOGP or BLE
    FIDO; OSM USB CDC disabled with dev debug-only mux discarding binary OSM
    frames; simulator TCP listener closed), clears host sessions/pairing
    prompts, unmounts microSD (SDMMC host deinitialized; card rail has no controllable switch), and wipes vault RAM/UI. Defense-in-
    depth `on_ca_message`/`on_ca_stream` ignore all envelopes/streams while
    locked. Unlock restarts transport and remounts a previously mounted card
    (explicit user eject preserved); legacy `data_locked_inbox.json` entries
    from older firmware are processed only on unlock; logs redact plaintext;
    microSD only holds an encrypted history mirror.
  - Validation (0.6.2 snapshot dev build `cce3857-dirty`, 1,648,592 B, no eFuses
    burned): final standard all 12 groups (tooling 25, Node 47, touch 62, storage 20), ASan/UBSan 287.8 s, extended
    120-iteration soak, GCC analyzer 66 simulator + 25 firmware sources with
    0 findings, QEMU 125/125 checks across three boots in 74.5 s (app
    934,240 B / `0xe4160`, 114,336 B / `0x1bea0` ~10.9% free in its 1 MB factory
    slot; `CONFIG_COMPILER_OPTIMIZATION_SIZE=y` in `sdkconfig.qemu.defaults`);
    physical dev-board UI erase/fresh-setup 2/2 in 53.29 s, features 3/3 in
    200.42 s, storage 1/1 in 18.56 s, web-app E2E 1/1 in 45.25 s, auth-site
    3/3 in 57.96 s, BLE HID 1/1 in 29.92 s, USB composite 5/5 in 72.29 s,
    power-fault 10/10 in 360.63 s, recovery/safe-mode erase 2/2 in 104.46 s
    and full two-way dev-signed BLE OTA 1/1 in 701.34 s passed; hub power cuts
    cover mid-transfer, verify/commit, post-commit cold boot, factory erase,
    PIN setup, pairing prompt, cooldown and TOTP saves. Current-tree locked/
    power hardening: QEMU 128/128 checks across 3 boots in 121.1 s (47+69+12)
    with locked-boot transport-stop, injected locked input ignored and legacy
    inbox processed after unlock; standard all 12 groups passed (touch 62 in
    188.0 s, storage 20, E2E 20, webui 29.3 s), ASan/UBSan 289.6 s, GCC
    analyzer 0 findings; dev
    app 1,653,616 B (`0x193b70`), QEMU
    app 934,176 B (`0xe4120`); battery-only locked screen-off 60 s measured 127
    light-sleep entries/exits, 0 aborted, ~61.0 s sleep/~61.0 s expected (~100%
    duty, max ~911 ms), battery 64%/3910 mV to 62%/3898 mV over ~68 s.
    Production fuse/Secure Boot/flash-encryption/rollback physical acceptance,
    production-key/DLE-2M OTA timings and forced-rollback HIL remain pending
    (G4/G7).
  - Known current gaps that cannot be fixed in software on this board: no
    secure element, no hardware attempt counter, no tamper/RTC/wipe, no
    isolated radio, Just Works initial-pairing MITM / physical USB trust,
    PBKDF2 still bounded by PIN entropy and the software cooldown,
    PIN/touch and display buses on the same MCU, PSRAM plaintext while
    unlocked, HMAC oracle available to running firmware, malicious signed
    firmware/root compromise.

### 3.2 Additional hardening available on the current board without new hardware

Priority: **P0** before any real data or production shipment; **P1** before
real-data use beyond a trusted-radio bench / next release; **P2**
opportunistic or next revision; **P3** future hardware.

| Hardening step (status) | What it buys | Residual risk / limit | Feasibility / priority |
|---|---|---|---|
| **Provision production fuses and verify lockdown** (provisioning step; config exists, physical validation pending): per-device HMAC_UP, Secure Boot v2, release flash encryption all partitions, anti-rollback, `CONFIG_SECURE_DISABLE_ROM_DL_MODE=y`, and explicitly burn/verify JTAG eFuse bits (`DIS_USB_JTAG`/`DIS_PAD_JTAG` per policy; not asserted by production defaults) | Flash reads yield ciphertext; unsigned/tampered boot rejected; downgrade rejected; ROM download/JTAG/debug disabled; root not readable as data; OSM2 adds defense in depth | Single-chip ceiling: HMAC oracle, RAM/PSRAM probing, invasive/fault attacks, malicious signed firmware; one-way eFuses, no recovery, 16 secure-version increments | Procedure exists; irreversible; **P0** only on dedicated production units, never dev board/CI |
| **Close production observability/debug surface** (implemented: production defaults compile out debug UI, serial console and application logging via `CONFIG_ESP_CONSOLE_NONE`/secondary none and `CONFIG_LOG_DEFAULT_LEVEL_NONE`; production CMake/config guards assert these plus hardened flags and production update table; remaining: tag/remove test points) | Removes touch-injection/PIN-state console and unauthenticated log/telemetry leak; prevents accidental dev build shipment | Does not stop firmware compromise; physical USB peripheral still present; log redaction must remain as backstop | Low effort; **P0** guard/console policy implemented; **P2** test-point removal |
| **PIN policy, KDF budget and cooldown** (current + proposal): keep persisted cooldown and consider raising the minimum from 6 to 8 digits (recommend 10–12 for high value), consider alphanumeric passphrase, use the hardware SHA-512 headroom to raise PBKDF2 iterations with stored `iter` migration while keeping unlock latency acceptable; persist documented policy | Raises online and offline guessing cost; reduces 6-digit (~20-bit) risk; better UX guidance | No hardware attempt counter/monotonic state; software cooldown can be triggered as DoS and bypassed by code exec/root extraction; offline PBKDF2 remains fast on attacker hardware; no wipe-on-attempt | Low/medium effort; **P0** minimum-length/UX decision, **P1** higher-iteration benchmark |
| **Flash-encrypted partitions and memory hygiene** (current + proposal): flash encryption + OSM2 already cover storage; audit for plaintext leaks, logs, NVS, erased-block remanence; keep lock/erase zeroization; consider SCRUB/cold-boot mitigations and minimizing PSRAM plaintext residency | Defense in depth at rest and after lock; avoids plaintext recovery from deleted blocks/logs | Flash encryption key is in eFuse; PSRAM/internal RAM plaintext while unlocked is not encrypted; physical probing/cold boot not addressed | Low/medium effort; **P1** audit |
| **Optional microSD risk control** (current + proposal): current card holds only `OSM2` encrypted history mirror under `K_vault`, no keys/identity/tokens, no auto-format, newest authenticated revision; proposal disable card in high-assurance profile/default, treat card as hostile filesystem input (fuzz FatFs paths, size/depth limits), document erase/format and metadata/size leakage | Keeps removable media from becoming a key vault; limits parser/memory-corruption exposure and offline ciphertext exposure | FatFs runs in same MCU address space as keys; card ciphertext enables offline PIN guessing if root also extracted; card metadata/size visible; card loss/retention is user responsibility | Low effort policy, medium fuzzing; **P1** high-assurance default off |
| **BLE LE Secure Connections bonding, link encryption and protocol v2** (implemented, G2/D19): NimBLE enables LE SC/NVS bonds and requires bonded/encrypted links for HOGP/FIDO; OSM GATT relies on protocol v2 (ephemeral P-256 ECDH PAIR_OK2, 10 s nonce/HMAC AUTH_REQ reconnects, encrypted TOTP grants; only protocol v2 accepted) and accepts unbonded links | Removes passive token capture/replay and clear-token reconnects; protects pairing/TOTP secrets; locked devices stop BLE so no locked-session input is accepted | BLE controller/host still on same MCU; bonded keys in flash; radio DoS/jamming; compromised host; first pairing still Just Works on hosts without passkey UI (active MITM during initial pairing); Web Bluetooth/OS pairing agent compatibility and real Windows/macOS behavior still need bench validation | Implemented; **P1** remaining host compatibility/passkey UX work |
| **Reduce exposed protocol and metadata surface** (current + proposal): locked devices stop BLE entirely (no advertising/connections) and disable OSM USB CDC; unlocked screen-off advertising slows to 1500-2000 ms and carries service UUID + up to 8-char name/full name in scan response; legacy locked inbox entries (32 max) are processed after unlock only; proposal minimize unlocked advertising name/payload, tighten frame/replay limits, add host-token rotation/revocation UX, optional advertise-off while unlocked with no paired hosts | Less fingerprinting/presence leakage, smaller attack surface and DoS impact; clearer locked-state policy | Recipient metadata and unlocked presence remain non-goal; RF activity is still observable while unlocked; legacy locked-inbox data remains at rest until unlocked | Low/medium effort; **P1/P2** |
| **Limit unused radios/peripherals** (current + proposal): current firmware leaves WiFi uninitialized, disables BLE central/observer roles, holds speaker amp off, ignores unused audio; proposal compile out unused WiFi/BT profiles and drivers where possible, power/reset unused blocks, keep peripheral set minimal | Less dead code/driver surface and fewer paths to accidentally enable | Silicon and board peripherals still present; touch/display/SD/USB remain; physical attacks unchanged | Low effort; **P2** |
| **Memory safety, stack protection and runtime hardening** (current + proposal): production config has IRAM/DRAM memory protection + lock and brownout detector on; Task WDT panic + boot/LVGL/NimBLE-host subscription + cooperative slicing implemented (Section 3.1/HARDENING); GCC stack canaries (`CONFIG_COMPILER_STACK_CHECK_MODE_NORM=y`) enabled in dev/QEMU/prod; static analysis implemented in CI (GCC analyzer over first-party simulator + firmware sources); remaining proposal: fuzz BLE/fragment/OSM2/update/FatFs/JSON parsers, allocator-failure/stack-depth tests, firmware ASan where feasible, task isolation where supported | Raises bar against RCE from hostile envelopes/cards/BLE; reduces corruption impact | Shared address space: any app RCE still reaches HMAC oracle/plaintext while unlocked; no secure world/key isolation on ESP32-S3; stack canaries cover stack-buffer overflows only, not heap/UAF or ROP | Medium effort; **P1** (stack canaries/WDT liveness/static analysis current; allocator/stack-depth tests pending) |
| **Watchdog, brownout and power-loss recovery** (current + proposal): Task WDT panic (5 s) + Interrupt WDT (800 ms) + cooperative HAL slicing, NimBLE host-task callout liveness, persistent crash counter + safe mode (Retry/confirmed erase), reset-reason diagnostics, atomic OSM2 temp+rename, durable-save-before-ACK, corrupt-load fail-closed + lock-screen recovery erase, NVS erase/format markers + boot recovery retries/restarts, OTA inactive slot/rollback, low-battery (<=15%) warning, approval/mid-transfer/erase gating, dev-board hardware suites/OTA pass under panic (including mid-transfer, verify/commit, post-commit, factory-erase, PIN-setup, cooldown, pairing-prompt and TOTP hub power cuts), hardware Task WDT hang/reset/recovery test and confirmed destructively erased safe mode reaching fresh Setup; remaining proposal: production-unit HIL/forced-rollback tests, exhaustive save/format power-cut injection, graceful low-battery shutdown | Keeps corrupted/interrupted states fail-closed and recoverable; protects integrity/availability; catches hangs without rebuild loops | No battery RTC/tamper wipe or charger status; crashes only after >30 s stable uptime reset the crash streak; voltage-only battery readings taken on USB cannot yet confirm battery-only discharge/charge characterization; lockout DoS does not erase data; bricked storage/root or failing NVS may need authorized rework; clock is untrusted | Medium effort; **P1** remaining HIL/production tests, P2 graceful shutdown |
| **Supply chain, HSM signing and reproducible builds** (current + proposal): reproducible unsigned production images implemented; dev/prod keys separated; owner custom key tables/bridge rotation; CI never burns fuses; proposal move Secure Boot/update signing to HSM or offline dual-control air-gapped signer, publish unsigned SHA-256 + signed packages/`SHA256SUMS`/manifest, record per-batch eFuse summary/provisioning manifest, add production-config CI assertions | Reduces signing-key theft/operator error; lets owners verify builds; auditable batches | Factory units still trust vendor boot/update keys; vendor-signed malicious firmware gets HMAC oracle/PIN observation; one-way eFuse root cannot be rotated; manual procedure depends on operator discipline | Medium effort; **P0** HSM/custody + publication before production batch |
| **Test, acceptance and assurance** (current + proposal): simulator/QEMU suites and dev-board UI/storage/web-app/two-way dev-signed BLE OTA pass under panic WDT; production fuse/flash ciphertext/downgrade checks, production-key/DLE-2M OTA and HIL power-cut/forced-rollback tests pending; proposal provision pilot batches per procedure and record every acceptance check, build a locked-unit HIL fixture (BLE-only, controllable power/reset), test forced rollback/power cuts/PIN cooldown/BLE sniffing/impersonation, flash ciphertext readback before lockdown, independent review and pen test, label dev boards visibly | Converts security claims into recorded evidence; catches implementation and provisioning errors before shipment | No certification or invasive/fault assurance; hardware fixture cost/effort; production-locked units cannot use dev debug console for automation | Medium effort; **P0** pilot acceptance before any real data/batch |
| **Tamper, logging and physical limits** (gap; no software fix): no tamper mesh/switch, battery-backed RTC, tamper wipe or physical event log; touch I2C and display QSPI buses are probeable; clock/time is not a trusted security boundary | Documenting the boundary prevents overclaiming; optional tamper-evident enclosure for pilot units gives evidence only | Remains a gap until independent SE/tamper hardware; do not claim hardware-wallet resistance on ESP32-S3 | **P3** now / stage e hardware |

## 4. Why the current single-chip architecture has a hard ceiling

1. **One address space, shared buses.** BLE controller, NimBLE host, LVGL UI,
   JSON/fragment/OTA/FatFs parsers, crypto and keys all run on the same
   ESP32-S3 with shared RAM, flash cache and peripherals. Any memory-safety
   bug reachable from radio, envelope, microSD or update input can become code
   execution with the application's full authority; Secure Boot and flash
   encryption protect the boot chain at rest, not a running process.
2. **The HMAC root is an oracle, not a policy-enforced key store.** The
   `HMAC_UP` key bytes are read-protected, but `esp_hmac_calculate()` is
   available to any running firmware with an application-chosen label. Code
   execution can derive the device root/`K_device`, read device-tier files
   through normal APIs (including `data_lock.json` with salt/iterations/
   wrapped `K_vault`), read plaintext while unlocked, or bypass the screen
   PIN gate and call update/erase paths. With the wrapped vault key and root,
   the 96,000-iteration PBKDF2 is offline-guessable on commodity hardware; a
   6-digit PIN is ~20 bits. The software cooldown never applies to an offline
   attacker.
3. **No hardware attempt counter or monotonic state.** Failed-attempt count
   and cooldown live in device-tier flash and can be influenced by code
   execution, glitching or rollback of data; there is no SE-enforced attempt
   limit, no key-use counter, and no hardware lockout/wipe policy. The eFuse
   anti-rollback counter covers firmware `secure_version` only, with a finite
   16-bit budget.
4. **No tamper, fault or side-channel assurance.** No mesh, sensors,
   battery-backed RTC, tamper wipe or dedicated fault/EM countermeasure exists.
   The device shares power, clocks and board-level I2C/QSPI/SD/flash/PSRAM
   buses; PIN entry arrives over the touch I2C bus and is processed by the
   same MCU that renders prompts. Brownout reset is not tamper response.
   Invasive/lab attacks are explicitly out of scope.
5. **Physical confirmation has no independent trust anchor.** Pairing,
   firmware-update and erase prompts are rendered and evaluated by the same
   firmware that holds keys and talks to BLE. A runtime compromise or
   malicious signed firmware can fake/auto-approve prompts or observe PIN
   entry. Secure Boot only guarantees that the compromised code is signed.
   Factory-provisioned units also trust vendor-signed firmware, which can
   observe the PIN or extract wrapped data by design.
6. **No radio boundary.** The BLE stack, USB TinyUSB stack and parsers have
   direct memory reach into app state and the HMAC oracle; a compromised stack
   or over-the-air/cable parser bug is a compromise of the whole device. BLE
   links require bonding/encryption and protocol v2 uses ECDH-protected
   pairing plus challenge-HMAC reconnects, so passive sniffing no longer
   exposes reusable tokens; however initial pairing still relies on Just Works
   verification on hosts without a passkey UI (active MITM during first
   pairing), and USB composite trusts physical cable access while unlocked.
7. **Development board cannot be fixed in software.** Default builds burn no
   fuses, keep the root in NVS, expose JTAG and compile in the debug console.
   Production provisioning turns the board into a one-way production unit but
   does not remove the ceiling above.

**Ceiling statement:** on current ESP32-S3 hardware the maximum realistic
posture is "resists non-invasive physical access that does not break the
eFuse/flash security boundary or achieve runtime code execution, and requires
a strong PIN to protect against offline guessing if the root is compromised."
It is not "physically possessed locked device cannot yield protected assets"
against a capable lab or a runtime exploit. Reaching that expectation requires
key isolation outside the application MCU and a reduced trusted computing
base, as proposed next.

## 5. Future reference architecture (minimal MCU class)

### 5.1 Principle

Use only as much sophistication as needed: constrained MCUs (no Linux/
application processor), a small trusted computing base, explicit trust
boundaries, point-to-point narrow interfaces and default-off peripherals. The
goal is containment: compromising the radio/stack must not expose the main
MCU's keys or plaintext, and a locked-device attacker must not be able to use
the MCU as an oracle for long-term secrets. Capabilities below are described
vendor-neutrally; no specific silicon is selected and all details are
proposals.

### 5.2 Components and trust boundaries

```mermaid
flowchart TB
    subgraph PHYS["Enclosure and optional tamper tier"]
        subgraph RADIOZONE["Untrusted radio zone"]
            BLE["BLE network coprocessor<br/>BLE controller + host + framing only<br/>no keys, tokens, plaintext or signing keys"]
            ANT["BLE antenna"]
            ANT --- BLE
        end
        subgraph APPZONE["Application MCU - trusted compute while locked"]
            APP["App and UI<br/>envelope and protocol validation<br/>OSM2 storage crypto<br/>plaintext in RAM only while unlocked"]
            BOOT["Secure boot + encrypted flash<br/>signed updates + rollback"]
            FLASH["Encrypted internal flash or<br/>protected external storage"]
        end
        subgraph SEZONE["Secure element - isolated key store"]
            SE["Secure element<br/>root + identity private key<br/>vault key/wrap + PIN verifier<br/>hardware attempt counter<br/>key agreement / signing"]
            TRNG["Hardware TRNG/DRBG<br/>optional attestation"]
            SE --- TRNG
        end
        UI["Display and touch<br/>PIN entry + pairing/firmware confirmation"]
        TAMPER["Optional tamper switch/mesh<br/>battery-backed RTC + tamper wipe"]
    end
    HOST["Untrusted Companion App and channel"]
    HOST -->|"BLE radio link"| ANT
    BLE <-->|"narrow framed protocol over SPI/UART<br/>bounded length, sequence, MAC/CRC, rate limits<br/>ciphertext envelopes and opaque requests only"| APP
    APP <-->|"OSM2 ciphertext files"| FLASH
    BOOT --- APP
    APP <-->|"key-use and PIN-gated commands<br/>no raw memory access"| SE
    UI <-->|"UI rendering and touch input"| APP
    SE <-->|"protected PIN/confirmation path<br/>tier-dependent"| UI
    APP -->|"reset and power control"| BLE
    TAMPER -.->|"tamper event in higher tiers"| SE
```

Component responsibilities (proposal):

| Component | Trust level | Holds / does | Must never |
|---|---|---|---|
| Application MCU | Trusted while locked; minimal general-purpose MCU | Secure boot, encrypted flash, MPU/stack protection, display/UI, envelope validation, protocol state, bulk `OSM2` storage crypto; processes plaintext only in RAM while unlocked and wipes on lock | Hold long-term root/identity/vault secrets in plaintext flash; expose SE/radio memory or DMA; trust BLE frames |
| Secure element (SE), or MCU with genuinely isolated key store as intermediate | Root of trust; independent die/package preferred | Device root, identity private key, vault key/wrap key, PIN verifier, hardware attempt counter/lockout, key derivation, key agreement/signing, optional attestation and operation confirmation digest; secrets never export (key-use API only) | Export root/identity/vault secrets or accept untrusted radio commands directly |
| BLE network coprocessor/module | Untrusted radio bridge; assumed compromisable | BLE controller/host, RF link, LE SC if supported, opaque bounded framing; optional radio debug lock/secure boot and signed updates where the chosen module supports them (never assumed); holds no long-term keys, host tokens, plaintext or update foreign keys | Access SE or app MCU memory/buses; write flash; self-authorize updates; see plaintext/decrypted envelopes |
| Display and touch | Shared in baseline; stronger tier SE-isolated | Renders app UI; displays SE confirmation digest/code; PIN entry path routed/encrypted to SE; stronger tier uses SE-owned trusted confirmation path/keypad/display | Expose PIN to radio or log it; let app MCU forge SE confirmation |
| Storage | Encrypted state, untrusted removable media optional | Encrypted internal flash, ciphertext files; microSD disabled by default or only device-bound `OSM2` mirror | Store identity/keys/tokens on removable card |
| Provisioning/update | Manufacturer/owner trust anchor | Signed reproducible images, HSM/offline root, per-device key generation inside SE with attestation (factory or owner), anti-rollback counters for each component, physical approval, debug locked on every device | Print/store device secrets; allow unauthenticated debug or radio-driven update of MCU/SE |

Identity/crypto note (unverified assumption): current OSM identity uses
X25519 via TweetNaCl `crypto_box`. The SE must support the required key
agreement/signing operations (or OSM must migrate to a curve the chosen SE
supports), and PIN-derived key operations must run inside the SE without
exporting the long-term secret. Whether the app MCU receives a lock-session
key after SE PIN approval (practical for bulk storage performance) or all
crypto runs inside the SE is a throughput/architecture decision; long-term
root/identity/vault material never exports either way.

### 5.3 Data and control flows

```mermaid
sequenceDiagram
    autonumber
    actor USER as User
    participant UI as Display and touch
    participant APP as Application MCU
    participant SE as Secure element
    participant BLE as BLE coprocessor
    participant HOST as Companion and channel

    Note over APP,SE: Boot phase - app MCU verifies signed firmware, SE boots independently, radio held in reset until enabled
    HOST->>BLE: ciphertext envelope or pairing request over BLE
    BLE->>APP: bounded framed message - treated as untrusted RF input
    APP->>APP: validate framing, length, sequence, replay and rate limits
    alt Device locked
        APP->>APP: transports stopped (no BLE/USB OSM input); ignore any stale frame
        APP->>APP: legacy locked-inbox entries processed only after unlock
    else Device unlocked
        USER->>UI: enter PIN on device
        UI->>SE: integrity-protected PIN entry - tier-dependent path
        SE->>SE: verify PIN, update hardware attempt counter, enforce lockout
        SE-->>APP: permit unlock session key or key-use result
        APP->>SE: request decrypt/key operation for allowed content
        SE-->>APP: session result only, secrets stay in SE
        APP->>UI: render plaintext, wipe on lock
    end
    HOST->>BLE: signed firmware package
    BLE->>APP: bounded chunks - radio cannot write flash or SE
    APP->>APP: stage inactive slot and verify hash, signature and policy
    APP->>SE: verify update metadata and generate confirmation digest
    SE-->>UI: confirmation code/digest via protected path
    USER->>UI: physical approve
    APP->>APP: commit inactive slot and reboot, update radio separately
```

Control/data constraints:

- **Ciphertext in/out:** only ciphertext envelopes and opaque protocol frames
  cross the BLE boundary; the BLE coprocessor never sees plaintext or keys.
  Host authentication and payload encryption remain application/SE-layer
  operations; even if the radio terminates LE Secure Connections, a
  compromised coprocessor is treated as a network attacker that can drop,
  delay, replay or inject frames, not as a trusted proxy. Host auth should use
  challenge-response or SE-bound secrets so a captured frame does not yield a
  reusable bearer token; the current locked policy is radio/USB OSM transport
  off, not receiving ciphertext while locked.
- **PIN entry:** PIN is verified inside the SE with an SE-owned hardware
  attempt counter and lockout/wipe policy. Baseline: app MCU transports PIN
  over a dedicated point-to-point link without logging/buffering. Stronger
  tier: touch controller/keypad or PIN entry path is isolated/routed to the
  SE (or the SE drives a small trusted keypad/display) so a compromised app
  MCU cannot observe the PIN. The SE releases only a session key or key-use
  authorization after successful verification; lock wipes session state.
- **Display confirmation:** pairing, firmware update, reset and backup export
  require an SE-generated confirmation digest/code derived from the operation
  metadata (host identity, image hash/version, action). Baseline shows it on
  the app MCU display and returns a user confirmation; a stronger tier has the
  SE own the confirmation display/button/indicator so a compromised app MCU or
  radio cannot fake approval.
- **Key storage:** long-term root, identity private key and vault key/wrap
  key stay in the SE; app MCU holds only short-lived session material and
  plaintext while unlocked; flash is encrypted on MCU and `OSM2` protects
  vault files. Backup/export is an explicit product decision (below): either
  no export or a user-passphrase-wrapped backup produced by the SE after
  physical confirmation, never a silent cloud/card copy.
- **Updates and provisioning:** the app MCU verifies its own signed image,
  stages an inactive slot and reboots; the SE verifies its own signed update
  and anti-rollback; the radio has constrained firmware updated only through
  the app MCU after physical approval, with rollback and power-loss-safe
  staging. Secure boot/debug lock on the radio is optional hardening where
  the module supports it, never assumed for containment. No component can
  update another outside the defined protocol. Provisioning uses an
  offline/HSM root and per-device key generation inside the SE with
  attestation (factory or owner mode), audited manifest and debug locked on
  every device.

### 5.4 Attack-surface reduction and threat mapping

| Threat / boundary | Design constraint | Residual risk and verification |
|---|---|---|
| Compromised BLE radio or stack | Radio module holds no keys/plaintext/signing keys; bounded framed protocol with fixed buffers, length/sequence/replay/rate checks, MAC/CRC; app MCU can reset/power-gate radio; radio updates are MCU-mediated and optional radio secure boot is never assumed; app MCU treats all radio input as hostile | Radio DoS/metadata/timing; live MITM/relay of a host session; app MCU parser bug. Verify by fuzzing framing/parsers, radio-compromise containment test, radio update/rollback tests |
| Runtime compromise on app MCU | SE gates long-term key use and PIN attempts; confirmation digest via SE; secure boot, encrypted flash, MPU/stack protection, minimal code/parsers | App MCU sees plaintext/session while unlocked by design; baseline shared touch/display path; no full isolation without stronger UI tier. Verify by interface/authorization tests and code audit |
| Locked-device physical attacker | SE never exports secrets; PIN verified in SE with hardware attempt counter/lockout; encrypted flash; debug/ROM/JTAG locked; SE↔MCU link point-to-point and physically protected; optional tamper tier | Board-link probing, fault/EM/lab attacks depend on SE assurance tier; baseline has no tamper mesh. Verify with flash-readback, debug-lock, fault-injection/pen-test stages |
| Supply chain / firmware trust | Offline/HSM signing, reproducible builds, per-component anti-rollback, owner-provisioned option, optional attestation, audited key injection | Factory-provisioned units still trust vendor roots; compromised signing key/operator; attestation privacy/centralization. Verify key ceremony, build verification, batch manifest |
| Availability and UX | Explicit backup/PIN/lockout/radio-power decisions; multi-component power-loss-safe updates; rollback | No backup by default means loss is permanent; SE lockout could brick data; multi-component update complexity; BLE throughput/battery. Resolve in open decisions and HIL tests |

### 5.5 Selected secure element: NXP SE050E2

The P63 board uses the SE050E2HQ1/Z01Z3Z, which runs NXP's IoT applet 7.2.
Statements marked † come from documents for the older applet 3.x and must be
confirmed on an SE050E2 before the firmware relies on them.

| Topic | What the chip does | What OSM has to do |
|---|---|---|
| PIN limit | A `UserID` object holds 4–16 bytes and a limit of 1–255 tries. The default is unlimited.† With a non-zero limit, the chip writes the decremented counter to flash before each check (AN13483, section 7.2.2.1), so cutting power does not save a try. At the limit the chip locks the object and does not erase the keys† | Set a non-zero limit at creation. After a lockout, order deletion of the key objects |
| PIN object identity | Keys are bound to the PIN object's identifier. If that object is deleted, a new one with a known PIN can take its identifier and open the keys† | Allow deletion only from a session opened with the correct PIN. Never list an identifier in a key policy that does not exist yet |
| PIN change | A `UserID` value cannot be updated† | Gate a random AES authentication key behind the PIN and bind the long-term keys to that AES key. To change the PIN, store the AES key under a new PIN object, then delete the old one. Make each step safe against power loss |
| Strength of the PIN gate | NXP states that `UserID` sessions are for grouping objects and are not an authentication function (AN13483, section 7.2.2) | Use one only inside mandatory Platform SCP. Derive the storage key from the PIN, a secret in the application processor and a secret in this chip, so that bypassing the PIN check alone unlocks nothing |
| Bus protection | `UserID` sessions send the PIN in the clear. The default Platform SCP03 keys are published by NXP | Set unique SCP03 keys on every unit and make Platform SCP mandatory. Limit retries: 60 failed SCP03 handshakes can block the chip permanently† |
| Messages | X25519 is supported. XSalsa20-Poly1305 is not. AES-GCM is | With the current cipher, each message's shared secret leaves the chip while OSM is unlocked. Moving to AES-GCM could keep it inside |
| Logins | P-256 signing and HMAC-SHA1/256 are supported | FIDO private keys and TOTP secrets can be used inside the chip and never released |
| Proof of origin | Each chip ships with its own attestation key, which the customer cannot erase, and a certificate for it that chains to NXP (AN12436, table 8). The certificate can be erased | Check the certificate and a fresh signature during assembly, before changing any keys. This catches a counterfeit, not a genuine chip that was altered |
| Tamper protection | The chip hardware (NXP N7121) has an active shield, light, voltage, temperature and frequency sensors, and encrypted memories ([security target](https://www.commoncriteriaportal.org/files/epfiles/1136V3b_pdf.pdf), 2022). The sensors can react only while the chip is powered | Treat this as raising the cost of an attack, not preventing it. In 2026 a [laser through the back of an opened EAL6+ chip](https://donjon.ledger.com/blog/bypassing-tangem-card-security-with-laser-attack/) from another maker bypassed a wallet card's password check |
| Applet fixes | NXP offers field updates of the applet on the SE051, not the SE050E | Treat an applet flaw as permanent |
| Certification | Common Criteria EAL6+ covers the hardware and operating system. FIPS 140-2 level 3 covered the IoT applet, which counts the PIN tries, at version 3.6.0 in the SE050F ([certificate 3840](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/3840)) and 6.0.0 in the SE051 ([certificate 4009](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4009)). Both are now on NIST's historical list | The SE050E runs applet 7.2. No public FIPS certificate was found for that version |

Sources: NXP [AN12436](https://www.nxp.com/docs/en/application-note/AN12436.pdf)
(configurations), [AN13014](https://www.nxp.com/docs/en/application-note/AN13014.pdf)
(SE050 to SE050E changes),
[AN13483](https://web.archive.org/web/20240527030123/https://www.mouser.com/pdfDocs/AN13483.pdf)
(SE050E user guidelines), [AN12413](https://www.nxp.com/docs/en/application-note/AN12413.pdf)
(applet 3.x commands), AN12514 (applet 3.x user guidelines), the
[SE050 data sheet](https://www.nxp.com/docs/en/data-sheet/SE050-DATASHEET.pdf)
and the [FIPS 140-2 security policy](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp3840.pdf).

Bench tests before the first board order:

1. Use up the PIN limit, then try the correct PIN. It must fail.
2. Cut power during a wrong try. The try must still count.
3. After a lockout, try to delete, overwrite and recreate the PIN object and to
   read or use the keys. Everything except deleting the keys must fail.

### 5.6 Protocol and UI requirements the appendix relies on

The [brief's appendix](OSM-Brief-Appendix.pdf) marks some attacks as blocked on
the planned prototype. These items must be in the firmware and hardware
for that to hold:

1. **Commit to keys before showing the safety code.** The nearby exchange derives
   its six-digit code from a hash of the two public keys. Someone relaying the
   Bluetooth traffic can generate keys until both screens show the same code. In
   five runs this took 150,000 to 1.8 million keys, about a minute or less on one
   CPU core. Each device must first send a hash of its key and a random nonce,
   reveal them only after receiving the other device's hash, and include both
   nonces in the code. An attacker then gets one guess in a million per exchange.
2. **Keep Platform SCP mandatory** with keys unique to each device, and delete the
   secure element's key objects after a lockout.
3. **Give the radio's UART no way to load code**, and disable the processor's ROM
   download mode and debug port with eFuses.
4. **Erase every key on lock** and test that none remains in internal or external
   memory.
5. **Provide three physical controls.** One momentary button wakes and locks the
   device and is otherwise multi-purpose. One switch turns the device off, leaving
   only the charger and the clock powered. One lockdown switch removes the radio's
   power and disconnects the USB data lines, and firmware cannot override it.
   Firmware must also do both on every lock (GPIO11 low, GPIO9 high). Charging and
   local use keep working in lockdown. The [circuit](../hardware/electronics/README.md#physical-controls)
   is designed and has not been tested on a built board.

Under consideration: show two secret words, derived from the first digits of the
PIN and a per-device secret, before the rest of the PIN is typed. Coldcard wallets
do this. It exposes a swapped processor unless the swapped device relays to the
original one.

### 5.7 Secure boot on the ESP32-P4X

Use the RSA-3072 scheme of Secure Boot v2. The ROM accepts some invalid ECDSA
signatures on every ESP32-P4 up to chip revision v3.2, and there is no software
fix ([Espressif AR2026-006](https://documentation.espressif.com/AR2026-006_Security_Advisory_Concerning_ECDSA_Secure_Boot_Issue_in_ESP32-H2_ESP32-C5_ESP32-C61_ESP32-P4_EN.html),
July 2026). RSA secure boot is not affected. Fault injection has bypassed secure
boot on the ESP32 and on the ESP32-C3 and C6, so the locked-device guarantee
must hold even if an attacker can run modified firmware.

### 5.8 Recovery without opening the case

This is the planned recovery design for the P63 board. It is not implemented. It
needs no hardware beyond the button (GPIO3), the power switch and the USB data
switch (GPIO9) already on the board.

```mermaid
stateDiagram-v2
    state "Bootloader" as Boot
    state "Normal firmware, USB data off when locked" as App
    state "Recovery firmware, USB data off" as Rec
    state "USB data on, signed firmware only" as Load
    [*] --> Boot: power switch on, or reset
    Boot --> App: button not held
    Boot --> Rec: button held 5 s, or no valid firmware
    App --> Boot: watchdog, or button held 10 s
    Rec --> Load: correct PIN, data kept
    Rec --> Load: no PIN, all keys and data erased first
    Load --> Boot: signature checked and installed
```

- **Entering recovery.** Turn the device on while holding the button. The
  bootloader reads GPIO3 and starts a small recovery firmware from its own flash
  partition. It also does this when no installed firmware passes its signature
  check. ESP-IDF supports the needed
  [custom bootloader code](https://docs.espressif.com/projects/esp-idf/en/v5.5.5/esp32p4/api-guides/bootloader.html#custom-bootloader).
  Its built-in factory and test partitions cannot be used, because they are
  incompatible with anti-rollback.
- **Frozen firmware.** The main loop feeds the processor's hardware watchdog only
  while the button is released, so a freeze or a 10-second hold resets the device.
  InfiniTime uses the same method on the PineTime. Faulty firmware could still
  feed the watchdog. The power switch does not depend on firmware and always
  forces a restart.
- **Who may install.** Recovery accepts only firmware signed with the device's
  keys and not older than the anti-rollback version. With the correct PIN, checked
  by the secure element, data is kept. Without it, recovery first deletes the
  secure element's keys and erases the data. A thief therefore cannot quietly
  replace the firmware and return the device. Unsigned firmware is never accepted,
  even after an erase.
- **USB data.** It stays off until the PIN is accepted or the erase has finished.
  The lockdown switch still wins, so recovery must ask the user to release it.
- **Broken bootloader.** On chip revision v3, which the ESP32-P4X uses, the ROM can
  load a [second copy of the bootloader](https://docs.espressif.com/projects/esp-idf/en/v5.5.5/esp32p4/api-guides/bootloader.html#recovery-bootloader)
  when the first fails to load. Program that copy and its eFuse address during
  assembly. Updates must never replace both copies, or the recovery firmware and
  the normal firmware, in one step.
- **What remains.** If both bootloader copies or the recovery firmware are
  damaged along with the normal firmware, the device cannot be recovered, because
  section 5.6 disables the ROM's download mode. A blank board is programmed once
  through the internal J2 pads before that mode is disabled.

Before relying on this, test every path on a built board, including power loss
during each step, and confirm that the secure element allows key deletion without
the PIN.

## 6. Staged roadmap

Stages are gated; do not advance on a proposal without exit evidence. Costs are
relative engineering/BOM estimates. Items marked **unverified** are assumptions
to test, not commitments.

| Stage | Scope (current vs proposal) | Decision gate / exit criteria | Trade-offs and unverified assumptions |
|---|---|---|---|
| **(a) Current-board maximal hardening now** (no new hardware) | Harden production build/config: production overlay guards, debug console off + console/log policy, PIN minimum/KDF benchmark, bonded LE SC BLE + protocol v2 pairing/auth/TOTP (done), USB composite CDC/HID/FIDO with one-shot recovery, reduced advertising/metadata and locked protocol surface, stack protector/memory-safety/static analysis/fuzzing, microSD high-assurance policy, WDT/brownout verification, CI production-config assertions; document remaining single-chip ceiling | All P0/P1 items either landed with tests/evidence or explicitly accepted as risks; production overlay builds reproducibly; dev board marked non-secure; no real data on dev boards | Low/medium cost; UX impact from longer PIN/unlock latency and possible BLE pairing changes. **Unverified:** Web Bluetooth/OS pairing agent compatibility for bonded HOGP/FIDO, achievable KDF latency, USB composite physical activation/OS HID/Web Serial behavior, exact locked-protocol UX |
| **(b) Production provisioning, validation and test assurance** | Provision pilot production units per [`PRODUCTION_PROVISIONING.md`](PRODUCTION_PROVISIONING.md) (never dev boards/CI); record every acceptance check and eFuse summary per unit/batch; move signing to HSM/offline dual control; publish unsigned hashes + signed packages/`SHA256SUMS`/manifest; build locked-unit HIL fixture (BLE-only, power/reset control) for flash ciphertext, downgrade refusal, forced rollback, power-cut update/erase, PIN cooldown, BLE sniff/impersonation; independent non-invasive review/pen test; offer owner-provisioned edition | Pilot batch acceptance evidence complete; key ceremony/HSM documented; reproducible builds published and owner-verifiable; HIL tests pass; P0 review findings closed; claims match evidence; production-config CI guard active | Medium cost, operational/provisioning complexity, no major UX change. **Unverified:** production fuse/Secure Boot/flash-encryption behavior, production-key/DLE-2M package installation and power-cut/forced-rollback on ES3C35P (dev-board dev-signed two-way OTA passes; G4/G7); HIL automation without debug console; HSM availability/cost |
| **(c) PCB/architecture revision with independent secure element** | Custom minimal-MCU board: app MCU with secure boot + encrypted flash + minimal peripherals, independent SE over narrow point-to-point link holding root/identity/vault key/PIN verifier/hardware attempt counter and performing key agreement/signing; SE confirmation digest for pairing/update/reset; PIN/touch isolation tier decision; provisioning fixture + per-device key injection/attestation + SE update/rollback; choose curve support (X25519 or protocol migration); fresh-device migration plan | Prototype passes locked-device tests (flash ciphertext, debug locked, SE-enforced PIN attempts/lockout, host auth/update cannot bypass SE, link protocol fuzz/fault tests); interface/protocol reviewed independently; BOM/PCB/UX approval; backup and PIN policies decided | Medium/high cost and PCB complexity; PIN latency; possible identity/protocol migration or fresh-device boundary; no vendor lock (capability-based SE selection); stronger UI tier may add cost. **Unverified:** SE support/performance for required curve/KDF, link fault tolerance, SE fault/assurance claims, provisioning fixtures |
| **(d) Separate BLE network coprocessor** | Dedicated BLE module/MCU with narrow framed protocol over SPI/UART, no memory access to SE/app MCU, no keys/plaintext/signing keys; app MCU controls reset/power (radio is already stopped while locked on the current board); radio firmware updated only through the app MCU with signed images, anti-rollback and optional secure boot/debug lock where the chosen module supports them — never assumed for containment; app MCU treats radio as untrusted network; verify throughput/DLE/2M and LE SC compatibility | Containment test proves a compromised radio cannot read/modify app/SE memory, extract keys/plaintext, bypass host auth/update signature, or persist unauthorized firmware; framing/parser fuzzing; radio update/rollback/power-loss safe; BLE compatibility and update-time UX target met | Adds BOM/PCB area and split firmware/update complexity; may require native companion if Web Bluetooth bonding is incompatible. **Unverified:** narrow protocol can stay small/robust, radio compromise cannot exploit app parser, throughput/battery targets; may share PCB revision with stage c |
| **(e) Tamper, assurance and certification tier** | Optional tamper switch/mesh, battery-backed RTC/monotonic counter, tamper wipe, certified/tamper-hardened SE, independent lab fault-injection/side-channel/pen testing, targeted certification (CC/PSA/FIPS class as required); ongoing HIL/fuzz/security review | Market/regulatory requirement justifies BOM/battery/enclosure/cert cost; independent results match declared tier; tamper response tested for reliability/false triggers; certification scope/cost approved; otherwise explicitly ship best-effort tier with no certification claim | High cost, battery/industrial design, false-trigger/maintenance risk, longer schedule. **Unverified:** tamper reliability, certification scope/cost, fault/side-channel results; only pursue if product requires it |

Sequencing notes: stage (b) is a prerequisite for putting real data on any
current-board production unit. Stages (c) and (d) are architecture changes and
may share one PCB revision if cost/complexity is acceptable; both require new
provisioning/update evidence. Stage (e) is optional and should not be implied
by earlier stages. No stage claims success until its gate evidence exists.

## 7. Open product decisions and success criteria

### 7.1 Open product decisions

| Decision | Options | Security and UX/availability impact | Suggested default / trigger |
|---|---|---|---|
| Backup / seed recovery | (1) No export (current); (2) SE-mediated passphrase-encrypted backup with explicit physical confirmation; (3) seed-phrase-style identity backup | No export preserves theft resistance but makes device loss/PIN loss permanent; backup enables recovery but adds a portable theft/coercion target and requires strong passphrase KDF, replay/attempt limits, and never silent cloud/card copies | Default (1) until availability requirement is explicit; if (2), bind to SE, require physical approval and passphrase, document threat model; microSD remains not a backup |
| PIN policy and lockout | Numeric 6–12 digits vs minimum 8/10–12 vs alphanumeric passphrase; PBKDF2 iteration budget/unlock latency; timed lockout vs wipe-on-attempt; duress PIN | Longer PIN/passphrase raises offline cost but slows touch entry/unlock; wipe-on-attempt resists guessing but enables irreversible DoS; duress currently non-goal and needs separate design | Raise minimum to 8 digits now (recommend 10–12 for high value), benchmark iterations to a documented latency budget, use SE hardware attempt counter in stage c. Production decision: the SE permanently locks its keys after a fixed number of wrong PINs (limit to be set), and the firmware then orders the SE to delete them, accepting that anyone holding the device can trigger this. See [5.5](#55-selected-secure-element-nxp-se050e2) for the rules this places on the PIN object. Development firmware uses the timed cooldown and does not wipe. No duress PIN |
| BLE bonding and companion compatibility | Bonded LE SC links + protocol v2 challenge auth (implemented); validate Chrome/Edge/Android/Windows/macOS pairing agents; native companion app fallback | Bonding/challenge auth protects tokens/metadata and prevents passive impersonation/replay; OS pairing UX/agent requirements vary across Android/desktop and Web Bluetooth; Just Works initial-pairing MITM remains | Validate bonded HOGP/FIDO/OSM GATT on target OS/browser pairs; add native companion or passkey UX if Web Bluetooth/OS pairing requirements are too restrictive |
| Radio module update model | App-MCU-mediated signed radio updates with separate key/anti-rollback and physical approval; optional radio secure boot/debug lock only as hardening, never assumed; recovery path for bricked radio | Required so a compromised radio cannot install firmware from RF; adds a signing domain, staging/rollback logic and update-time UX; recovery may require service fixture | Adopt MCU-mediated, signed, anti-rollback radio updates in stage d; containment must hold even if the radio firmware is compromised; no radio self-update, no update while locked, physical approval required |
| Secure element provisioning, attestation and ownership | Factory-provisioned with vendor root + attestation; owner-provisioned/open edition with owner keys; both; attestation to companion or offline verification only | Factory mode is convenient but trusts vendor supply chain/firmware; owner mode gives full control with setup complexity; attestation enables firmware/device verification but adds CA/privacy/centralization choices | Capability-based SE selection; offer owner-provisioned/open edition; keep factory mode explicit about vendor trust; attestation optional and verifiable offline if possible |
| Assurance target | Baseline production-provisioned MCU+SE (no tamper) vs tamper-responsive/certified tier | Determines BOM, battery, enclosure, certification cost and what security claims are legal | Choose based on market/regulatory requirement; never claim certified/tamper-resistant until stage e evidence exists |
| Trusted display/PIN path tier | App-MCU-forwarded PIN + SE confirmation code vs SE-isolated touch/keypad or trusted confirmation display/button | Baseline suffices for locked physical theft if app firmware is trusted via secure boot; stronger tier resists compromised app MCU/evil-maid but adds hardware/UX cost | Start baseline for the physical-theft bar; revisit stronger tier with the high-assurance product decision |
| Crypto/identity migration and forward secrecy | Keep X25519 static identity; migrate curves for SE support; add ratchet/forward secrecy in a future protocol version | SE may not support X25519; migration can require fresh identity/device boundary; current scheme has no forward secrecy so long-term key compromise exposes retained ciphertext | Forward secrecy is required before production: add a Double Ratchet session per contact in firmware as a separate protocol version. Erasing a used key requires more than deleting its file, because flash wear leveling leaves old copies: wrap ratchet state with a storage key held in the SE and replace that key as the ratchet advances. Decide curve migration during stage c architecture review; do not silently weaken to software-only key handling |

### 7.2 Success criteria

Current-board production unit (stage b):

- Boots locked whenever a PIN exists; lock wipes vault plaintext, keys, UI and
  sensitive state; raw flash read returns ciphertext; OSM2 covers storage and
  optional microSD mirror; debug console is absent; unsigned, tampered and
  downgraded firmware is rejected; JTAG/ROM download is inaccessible; locked
  devices stop BLE/OSM CDC transports and unmount microSD (SDMMC host
  deinitialized; card rail has no controllable switch) so pairing,
  messages, diagnostics and updates require unlock; updates require physical
  approval.
- PIN policy is documented with measured unlock latency, persistent cooldown
  re-armed after power cycle, and an explicit offline-guessing risk statement;
  no dev board holds real data.
- Post-hardening BLE test shows passive sniffing cannot recover a reusable
  host token and cannot inject accepted host/update traffic without link or
  session authorization; locked transport cutoffs, ignored locked input and
  legacy locked-inbox processing are documented and tested.
- Every production acceptance check in
  [`PRODUCTION_PROVISIONING.md`](PRODUCTION_PROVISIONING.md) §5 is recorded per
  batch; signing is HSM/offline dual-control; reproducible unsigned builds and
  signed packages/checksums are published; no unvalidated production claim is
  published as verified.

Future architecture (stages c–e):

- Long-term root/identity/vault secrets never leave the SE (verified through
  interface tests and firmware/SE audit); PIN verification and attempt
  counting are enforced inside the SE; a locked-device attacker with flash/
  debug/PIN access cannot extract keys or decrypt vault data.
- Compromised-radio test demonstrates the BLE coprocessor cannot read or
  modify app MCU/SE memory, extract keys/plaintext, bypass host
  authentication/update signatures, or persist unauthorized radio firmware;
  the app MCU can reset/power off the radio; radio updates are separately
  signed, anti-rollback and power-loss safe.
- Multi-component updates (app MCU, SE, radio) are power-loss safe with
  rollback and anti-rollback verified; provisioning is audited with
  per-device keys generated inside the SE and optional verifiable attestation.
- If stage (e) is pursued, independent fault/side-channel/pen-test results and
  tamper-response tests support the declared assurance tier and claims; if not
  pursued, documentation states plainly that invasive/tamper attacks remain
  outside the product's security claims.
