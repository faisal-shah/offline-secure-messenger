# Work Queue

Agreed user-facing work items awaiting implementation. Complete an item only
with matching simulator/hardware tests and synchronized documentation.

## Agreed

### 1. Unify clock and time-entry format

Status: pending

- Use one shared 12-hour `H:MM AM/PM` formatter and matching input convention
  across every device surface: status bar, Home launcher clock tile, lock
  screen clock, Date & Time screen and time input, conversation bubble times,
  Inbox metadata, and any other displayed or edited time.
- Remove mixed 24-hour-only surfaces so display and entry always agree.
- Preserve clock/timezone persistence and authenticated host `OSM:TIME` sync.
- Add/update UI tests covering every clock surface, Date & Time entry, and
  persistence across restarts.

### 2. Change PIN from Settings

Status: pending

- Add a Device & Hosts → Settings action to change the device PIN.
- Require the current PIN and a new 6–12 digit PIN with confirmation; verify
  the current PIN under existing cooldown rules.
- Rewrap the existing `K_vault` with a fresh salt/nonce and PBKDF2-HMAC-SHA512
  at the current iteration count; persist atomically and roll back on failure.
- Preserve vault data, identity, contacts, messages, hosts, microSD mirror and
  failure-counter/cooldown semantics.
- Cover wrong old PIN, mismatch, failed-save rollback, and reboot persistence
  on simulator and hardware.

### 3. Capacity visibility

Status: pending

- Surface used/total/remaining counts for fixed capacities: contacts (32),
  messages (256), outbox (32), locked inbox (32), pending keys (8), paired
  hosts (8), Password Manager entries and Authenticator entries.
- Show the current counts in Diagnostics/Device and warn before a capacity is
  reached, with cleanup guidance rather than only a rejection after it is full.
- Test counts and near-full/full states on simulator and UI suites.

### 4. Screen timeout settings

Status: pending

- Expose persisted display dim and screen-off timeout settings in
  Device & Hosts → Settings alongside brightness and auto-lock.
- Replace the fixed device timing behavior with the configured values while
  preserving wake behavior, touch resets, pairing/busy wake handling and the
  power-saving state machine; keep sensible defaults (current 20 s dim / 60 s
  off behavior).
- Persist the settings in `data_device.json` and test saving, restart
  persistence, dim/off transitions and wake over the off overlay.

### 5. Lock-screen clarity

Status: pending

- Show a live remaining-cooldown countdown on the lock screen while a persisted
  unlock cooldown is active.
- Show clear lockout/attempt warning feedback instead of waiting for a failed
  unlock to report the state, without changing the persisted failure counter,
  cooldown doubling or power-cycle-resistant cooldown behavior.
- Test wrong PIN, cooldown start/countdown/expiry, reboot persistence and
  unlocked recovery on simulator and hardware.

### 6. Offline/PWA companion shell

Status: pending

- Add a web app manifest and service worker to the static Companion App so the
  shell launches from cache after the first successful load without a server.
- Cache only versioned static shell assets; keep catalog/firmware downloads
  network-first with existing checksum validation, do not cache sensitive
  plaintext, and preserve all relative URLs for GitHub Pages project paths.
- Cover cache update/invalidation, offline launch, and existing pairing/queue
  flows in browser tests and update the companion README/User Guide.

### 7. FIDO2 practical depth

Status: pending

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
