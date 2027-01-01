# Work Queue

Agreed user-facing work items. Each item is complete only with matching
simulator/hardware tests and synchronized documentation.

## Agreed

### 1. Unify clock and time-entry format

Status: done

- Use one shared 12-hour `H:MM AM/PM` formatter and matching input convention
  across every device surface: status bar, Home launcher clock tile, lock
  screen clock, Date & Time screen and time input, conversation bubble times,
  Inbox metadata, and any other displayed or edited time.
- Remove mixed 24-hour-only surfaces so display and entry always agree.
- Preserve clock/timezone persistence and authenticated host `OSM:TIME` sync.
- Add/update UI tests covering every clock surface, Date & Time entry, and
  persistence across restarts.

### 2. Change PIN from Settings

Status: done

- Add a Device & Hosts → Settings action to change the device PIN.
- Require the current PIN and a new 6–12 digit PIN with confirmation; verify
  the current PIN under existing cooldown rules. A wrong current PIN counts as
  a failed unlock under the existing cooldown rules; an internal KDF failure
  returns an error without incrementing the failed-attempt counter (same for
  unlock).
- Rewrap the existing `K_vault` with a fresh salt/nonce and PBKDF2-HMAC-SHA512
  at the current iteration count; persist atomically and roll back on failure.
- Preserve vault data, identity, contacts, messages, hosts, microSD mirror and
  failure-counter/cooldown semantics.
- Cover wrong old PIN, mismatch, failed-save rollback, and reboot persistence
  on simulator and hardware.

### 3. Capacity visibility

Status: done

- Surface used/total/remaining counts for fixed capacities: contacts (32),
  messages (256), outbox (32), legacy locked inbox (32), pending keys (8), paired
  hosts (8), Password Manager entries and Authenticator entries.
- Show the current counts in Diagnostics/Device and warn before a capacity is
  reached, with cleanup guidance rather than only a rejection after it is full.
  Error/warning strings use the shared capacity totals/max constants (including
  the Password Manager 8-field limit), the Hosts hint refreshes in place after
  pair/unpair, and Diagnostics only recolors capacity rows when changed.
- Test counts and near-full/full states on simulator and UI suites.

### 4. Screen timeout settings

Status: done

- Expose persisted display dim and screen-off timeout settings in
  Device & Hosts → Settings alongside brightness and auto-lock.
- Replace the fixed device timing behavior with the configured values while
  preserving wake behavior, touch resets, pairing/busy wake handling and the
  power-saving state machine; keep sensible defaults (current 20 s dim / 60 s
  off behavior).
- Persist the settings in `data_device.json` and test saving, restart
  persistence, dim/off transitions and wake over the off overlay.

### 5. Lock-screen clarity

Status: done

- Show a live remaining-cooldown countdown on the lock screen while a persisted
  unlock cooldown is active.
- Show clear lockout/attempt warning feedback instead of waiting for a failed
  unlock to report the state, without changing the persisted failure counter,
  cooldown doubling or power-cycle-resistant cooldown behavior.
- Test wrong PIN, cooldown start/countdown/expiry, reboot persistence and
  unlocked recovery on simulator and hardware.

### 6. Offline/PWA companion shell

Status: done

- Add a web app manifest and service worker to the static Companion App so the
  shell launches from cache after the first successful load without a server.
- Cache only versioned static shell assets; keep catalog/firmware downloads
  network-first with existing checksum validation, do not cache sensitive
  plaintext, and preserve all relative URLs for GitHub Pages project paths.
  Shell requests use network-first with a 3-second timeout before cache
  fallback; the manifest declares three icon entries (192 `any`, 512 `any`,
  512 `maskable`).
- Cover cache update/invalidation, stalled-request fallback, offline launch,
  and existing pairing/queue flows in browser tests and update the companion
  README/User Guide.

### 7. FIDO2 practical depth

Status: done

- Add CTAP2 `clientPIN` / user verification with an independent FIDO PIN
  (separate from the vault PIN), including PIN setup/change, host PIN entry,
  spec-compliant retry counters/lockout behavior and power-cycle rules.
- Add resident-credential management: an on-device Security Key list showing
  stored credentials with individual delete (confirmed) and capacity state;
  add an account picker when multiple discoverable credentials match a site.
  Include CTAP2 resident-credential management/account selection as required
  for those flows while keeping vault-locked FIDO denial.
- Reduce credential-store wear: persist signature counters separately or batch
  updates instead of rewriting the full encrypted store on every assertion,
  preserving monotonic signature counters and lock/unlock wipe semantics.
- Keep existing self-attestation behavior; explicitly out of scope here:
  vendor/enterprise attestation, AAGUID registration, FIDO 2.1/enterprise
  features, and optional extensions such as `hmac-secret`, `credBlob`,
  `largeBlobKey` or `credProtect`.
- Add protocol/UI/storage tests for PIN flows, lockout, credential list/delete,
  multi-credential selection, counter persistence and locked-device denial;
  update the FIDO exploration, user guide and validation docs.

### 8. Direct nearby BLE contact exchange

Status: done (simulator/UI, firmware build; hardware BLE responder check gated
for post-bench run)

- Let two unlocked OSM devices exchange identities and establish a mutual
  contact directly over BLE with no Companion App or USB: Contacts header
  **Nearby** button -> Nearby Devices scan/candidate list -> connect -> write
  104-byte request -> responder top-layer approval prompt with labeled
  Approve/Deny -> mutual `ESTABLISHED` contact with a six-digit safety code
  compared on both screens.
- Cover established duplicates by decoded pubkey (identity-bearing `EXISTS`
  success; pending key duplicates prompt and upgrade), contact-name collisions (` (2)`..` (99)`),
  early initiator 32-contact full refusal and responder full, status-only
  non-OK responses, storage-failure rollback/warnings, self/malformed
  requests/responses, deny, 30 s scan/prompt timeouts, success result
  persistence/failure result auto-dismiss, 36 s
  response timeout, connect/discovery/write/read/disconnect failures,
  requester disconnects/approval liveness, companion-connected state,
  Setup/unprovisioned/modal/keyboard/FIDO busy interaction, stable candidate
  rows on live RSSI/name updates, cancellation via Cancel/Back/Home swipe,
  lock and factory erase, restart persistence, screen-off prompt wake that
  does not postpone auto-lock and is rate-limited between local touches,
  pending-key/queued-key-envelope reconciliation and placeholder pending
  contact upgrade, prompt press-generation guard, publish-failure rollback and
  local-only fallback, and result modal replacement protection.
- Firmware NimBLE registers the 0xFE10/0xFE11 service with per-connection
  response slots and enables central/observer/GATT-client roles within the
  4-connection budget; scan/attempt generations, shared connect/cancel mutex,
  sticky disconnect/link-lost flags, deferred scan after connect-cancel,
  reattempt/slave-match handling, handle revalidation, outbound-link
  advertising resume and no connect-failure terminate protect races;
  `CMD:PEER_STATE` and simulator `CMD:PEER_SIM_*` hooks expose deterministic
  testing.

## Validation coverage

- Simulator touch coverage for items 1-5 lives in `tests/ui_touch_test.py`
  (unified 12-hour clock and Date & Time entry including the unsaved-edit
  guard against host sync even with the keyboard hidden, Change PIN validation/
  cooldown/rollback/reboot persistence, persisted screen timeout settings and
  transitions/wake, capacity visibility/near-full guidance, and lock-screen
  warnings/cooldown countdown/reboot/expiry/recovery).
- Gated hardware coverage for items 1-5 is in `tests/firmware_features_test.py`
  (`OSM_HARDWARE_FEATURES_TEST=1`): the original Home/PM/TOTP/Security Key test
  plus clock/Change PIN/timeouts/capacity and lock warnings/cooldown tests.
- Item 6 browser coverage is `companion-app/tests/pwa_test.py`, wired into
  `./dev test webui` as `pwa-webui`: manifest link and three icon entries with
  `any`/`maskable` purposes, stalled shell-request timeout fallback to cache,
  offline reload, cache versioning/invalidation and blocked/unavailable
  service-worker tolerance.
- Item 7 protocol, UI, storage and validation coverage is described in
  `docs/FIDO2_TOKEN_EXPLORATION.md` and `docs/HARDENING.md`; `tests/fido2_test.py`
  contains 37 tests, including mandatory missing-counter fail-closed,
  credential management `0x0A` only (`0x41` returns `INVALID_COMMAND` `0x01`),
  PIN storage-fault handling, Reset credential-first order, reserved `u2f:`
  RP-ID rejection and on-device delete by credential ID.
- Item 8 nearby-exchange coverage is `tests/ui_nearby_test.py` (12 simulator
  touch/protocol tests, included in the 92-test `touch` suite) with
  `CMD:PEER_SIM_*` hooks and `OSM_PEER_*` timeout overrides; the gated
  `tests/firmware_nearby_test.py` (`OSM_HARDWARE_NEARBY_TEST=1`) drives the
  real 0xFE10/0xFE11 BLE responder and debug console; it passed 1/1 in
  91.52 s on a second ES3C35P dev board (OSM-0638, current dev build), and
  `tests/firmware_webapp_test.py` passed 1/1 in 27.81 s (Companion BLE
  pairing/TOTP/encrypted bidirectional chat/unpair/lock cutoff).
  Architecture and decision records are in `docs/ARCHITECTURE.md` §3.2 and
  `docs/DECISIONS.md` D36.
