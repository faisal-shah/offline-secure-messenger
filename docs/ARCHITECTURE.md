# OSM Architecture

This document maps the production system: the ESP32-S3 device firmware, the
shared desktop simulator application, the browser Companion App, the storage
and security boundaries, and the firmware-update and delivery flows. For
operational steps see [`USER_GUIDE.md`](USER_GUIDE.md); for self-owned builds
and key ownership see [`OWNERSHIP.md`](OWNERSHIP.md); for provisioning and
threat modeling see
[`PRODUCTION_PROVISIONING.md`](PRODUCTION_PROVISIONING.md).

## 1. System overview

```mermaid
flowchart TB
    subgraph DEVICE["OSM device or desktop simulator"]
        direction LR
        UI["Touch UI (LVGL 9)<br/>Home launcher, Setup, Contacts, Inbox,<br/>Conversation, Key Exchange, Assign Key,<br/>Nearby Devices, Date & Time (12-hour),<br/>Device & Hosts tabs (incl. Change PIN,<br/>timeouts, Capacity, Reset), Outbox,<br/>Diagnostics, microSD, Update, Lock,<br/>Password Manager, Authenticator, Security Key"]
        APP["Shared app core<br/>identity, contacts, messages, outbox,<br/>hosts, pairing, nearby exchange, lock state,<br/>capacity API, screen timeout state, fw_update"]
        HAL["Platform HALs<br/>storage, transport, display/touch,<br/>power, RTC/clock persistence, battery,<br/>SD, OTA, RNG"]
        UI --> APP
        APP --> HAL
    end

    subgraph WEB["Companion App (static browser app)"]
        direction LR
        WUI["UI + app.js<br/>sidebar, Device tabs,<br/>Queue, Send, diagnostics,<br/>update modal"]
        PROTO["protocol.js<br/>envelopes, fragments, ACKs"]
        TRANS["transports.js<br/>OsmConnection, WebBluetoothLink,<br/>WebSerialLink (USB CDC), LocalBridgeLink"]
        FWJS["firmware.js<br/>.osmfw header/hash checks,<br/>error strings"]
        TOTPJS["totp.js + vendor/jsQR.js<br/>URI/Base32/QR parse,<br/>AES-GCM provisioning"]
        LS["localStorage<br/>osm.companion.v1"]
        MAN["manifest.webmanifest + icons/<br/>relative start/scope, standalone"]
        SW["sw.js + Cache Storage<br/>versioned static shell,<br/>network-first (3 s timeout)<br/>+ cache fallback"]
        WUI --> PROTO
        WUI --> TRANS
        WUI --> FWJS
        WUI --> TOTPJS
        WUI --> LS
        WUI --> MAN
        WUI -->|"best-effort register ./sw.js"| SW
        TRANS --> PROTO
    end

    CHANNEL["External channel<br/>Signal, SMS, email, paper"]
    OTHER["Recipient OSM device + app"]
    BRIDGE["run_local.py<br/>localhost bridge + static server"]

    HAL <-->|"BLE GATT (FE00) or USB CDC-ACM (303a:8053)"| TRANS
    TRANS <-->|"HTTP 127.0.0.1:8787<br/>(local simulator)"| BRIDGE
    BRIDGE <-->|"TCP 19200-19209"| HAL
    WUI <-->|"copy and paste ciphertext"| CHANNEL
    CHANNEL <--> OTHER
```

The OSM device owns the identity private key, vault key, plaintext contacts,
message history and outbox. The Companion App only moves ciphertext envelopes
and host pairing metadata; it cannot decrypt messages or verify firmware on the
device's behalf.

## 2. Firmware runtime and task model

```mermaid
flowchart TB
    subgraph LVGLTASK["esp_lvgl_port task (single-threaded app/UI/LVGL state)"]
        APPTICK["app_tick_cb LVGL timer<br/>20 ms active; 100 ms screen off with<br/>USB/client active, else 1 s"]
        POLL["app_transport_poll()"]
        DRAIN["transport_poll()<br/>drain transport events"]
        OUTBOX["outbox_flush / ACK handling"]
        SCREEN["display dim/off state<br/>(persisted timeouts), auto-lock check"]
        FWTICK["fw_update_tick()<br/>prepare erase, ring pump,<br/>timeouts and reboot"]
        LED["update_status_led()"]
        RENDER["esp_lvgl_port loop<br/>LVGL rendering, touch input,<br/>on-screen keyboard"]
        RENDER --> APPTICK
        APPTICK --> POLL
        POLL --> DRAIN
        POLL --> OUTBOX
        POLL --> SCREEN
        POLL --> FWTICK
        APPTICK --> LED
    end

    RADIO["Transport input<br/>NimBLE BLE radio + TinyUSB CDC<br/>or TCP / BlueZ on desktop"] -->|"queued events/fragments/stream frames"| QUEUE["Transport event queue"]
    QUEUE --> DRAIN
    DRAIN -->|"TX notifications / CDC frames / ACKs"| RADIO
    POLL --> HAL["HAL calls: LittleFS, NVS, microSD,<br/>OTA, power, RTC, battery, RNG"]
    HAL --> HW["QSPI ST77922 display, I2C ST7123 touch,<br/>SDMMC, eFuse/ADC, USB-Serial/JTAG or<br/>USB-OTG composite (CDC + HID keyboard + FIDO HID)"]
    SCREEN --> PM["Power policy<br/>80-160 MHz DFS and light sleep idle;<br/>NO_LIGHT_SLEEP while display on/dim;<br/>USJ guard while USB console attached;<br/>panel SLPIN + touch Smart Wake + slow BLE adv when off"]
    LED --> HW
```

The shared `osm/src` application and LVGL run in one task on firmware, so app
state, transport events and UI access are single-threaded. NimBLE callbacks
and the TinyUSB CDC/FIDO callbacks queue events for `transport_poll()`; transport
slots 0-3 are BLE clients and slot 4 is the USB CDC client. `ble_session.c/.h`
holds the pure per-slot BLE session state: each connection allocation gets a
monotonic generation, state/RX events carry slot, handle, generation and MTU
snapshot, a client is accepted only after TX subscribe + MTU >= 203, and
unsubscribe/disconnect invalidates the epoch. `transport_send_raw()` and
`apply_state_evt()` revalidate live slot/generation/MTU against the accepted
app link; NimBLE callbacks allocate slots on first sight of a handle so cached
GATT handles can precede `BLE_GAP_EVENT_CONNECT`. Firmware-update fast-link
policy is per client: only the transfer initiator's slot requests 7.5 ms/LE 2M
through `transport_set_fast_link(t, client_idx, enable)`, with desired and
applied interval modes tracked across `BLE_GAP_EVENT_CONN_UPDATE`; other BLE
clients stay at the 80-120 ms low-power interval. The BlueZ/TCP/QEMU backends
accept the client index as a no-op. The desktop
simulator uses the same app/UI code over TCP or BlueZ with SDL2 display/touch
emulation. The native USB PHY is shared between USB-Serial/JTAG (dev default)
and the TinyUSB composite device (dev one-shot NVS flag or production default);
`usb_mode.c` handles the PHY mux, one-shot timeout recovery and the
NO_LIGHT_SLEEP lock while USB-OTG is active. The display
is fully off before light sleep is allowed; the separate USB-Serial/JTAG guard
keeps the console responsive while a dev board is attached over USB.

The display power manager uses the persisted `screen_dim_ms` /
`screen_off_ms` values from `data_device.json` (defaults 20 s / 60 s) for the
dim/off transitions; busy overlays and an active firmware update refresh
activity. When the screen turns off, `hal_power_esp.c` kills the backlight,
sends ST77922 DISPOFF then SLPIN (stopping panel DC/DC, oscillator and scan;
wake sends QSPI-encoded SLPOUT, waits 20 ms, then DISPON and redraws with the
backlight kept off until the full post-wake redraw completes), puts the ST7123 into
low-power Smart Wake mode with INT GPIO47 low-level-armed as an ESP32-S3
light-sleep GPIO wake source, pauses LVGL display-refresh and animation timers
and slows BLE advertising to 1.5-2.0 s via `transport_set_power_saving()`. A
tap gesture triggers `app_screen_wake()` through the touch read path and the
first off-touch is consumed by `ui_wake_overlay`; wake resumes rendering,
advertising cadence and normal touch reads. The app tick runs at 20 ms active,
100 ms while the screen is off if a USB composite host is attached,
USB-Serial-JTAG or a connected transport client needs responsiveness, and 1 s
idle on battery (production composite holds its USB PM lock only while host
attached). Wake wakes touch/panel with backlight still dark, redraws the full
screen, then enables backlight. Locking stops the host transports (NimBLE
stack stopped/deinitialized after parking the host task, OSM CDC disabled,
TCP listener closed on desktop), USB HID/FIDO muted/reset, and unmounts
microSD (SDMMC host deinitialized; card rail has no controllable switch);
unlock restarts the transport and remounts a previously mounted card.

The lock screen runs `scr_lock_tick()` once per second while a persisted
cooldown countdown is active (otherwise only when the minute, legacy inbox
count or failure state changes). Packaged data stays in `localStorage` only;
the service-worker Cache Storage bucket holds only the named static shell assets
and never firmware packages, catalog JSON, `/api/*` or `localStorage` data.

**Watchdog and cooperative slicing:** the 5 s Task WDT runs with
`CONFIG_ESP_TASK_WDT_PANIC=y` and idle checks on both cores. The LVGL/app task
subscribes at runtime; the main task is subscribed during firmware boot and
unsubscribed before its 300 s sleep loop. Long operations call
`hal_cooperate()` (`crypto.c` PBKDF2 per 128 iterations, `OSM2` per 4 KB chunk,
LittleFS block callbacks, 64 KB erase slices and verify scans, per-write OTA
chunks, per-write SD format, JSON parse/serialize loops, and a 24-event cap
per BLE poll). `hal_cooperate()` yields one tick at most every ~50 ms and
resets only the subscribed task doing the work; no timer/helper task feeds the
watchdog. Details and residual gaps are in [`HARDENING.md`](HARDENING.md).

## 3. Security keys, storage tiers and lock states

```mermaid
flowchart TD
    EF["Production: per-device eFuse HMAC_UP<br/>root key block"] -->|"HMAC-SHA256 label osm-device-root-v1"| ROOT["Device root secret (RAM only)"]
    DEV["Development: NVS random root<br/>or desktop device_root.bin<br/>(no eFuse protection)"] --> ROOT
    ROOT -->|"SHA-512 label osm-device-store-v1"| KDEV["K_device (device tier key)"]
    ROOT -->|"SHA-512('osm-pin-wrap-v1' + NUL + root)"| BASE["K_wrap base"]
    PIN["User PIN (6-12 digits)"] -->|"PBKDF2-HMAC-SHA512 (hardware SHA on S3)<br/>96,000 iterations, per-vault salt"| KPIN["PIN key"]
    BASE --> MIX["Wrapping key = SHA-512('osm-pin-wrap-v1' || base || PIN key)"]
    KPIN --> MIX
    MIX -->|"XSalsa20-Poly1305 unwrap"| KVAULT["K_vault (RAM while unlocked)"]
    KDEV --> DEVDATA["Device-tier OSM2 files:<br/>data_device.json, data_hosts.json,<br/>data_lock.json, data_locked_inbox.json"]
    KVAULT --> VAULTDATA["Vault-tier OSM2 files:<br/>data_identity.json, data_contacts.json,<br/>data_messages.json, data_outbox.json,<br/>data_pending_keys.json, data_passwords.json,<br/>data_totp.json, data_fido.dat,<br/>data_fido_counters.dat, data_fido_pin.dat"]
    KVAULT --> SDMIRROR["Optional microSD<br/>osm_messages.dat encrypted mirror"]
    PROD["Production provisioning also enables<br/>Secure Boot v2, flash encryption release mode,<br/>anti-rollback and download lockdown<br/>(JTAG lockdown per provisioning policy)"] -.-> EF
```

All stored files and the microSD mirror use chunked authenticated encryption
(`OSM2`: 4096-byte chunks with XSalsa20-Poly1305, per-file salt, chunk-index
nonces and authenticated total length, atomic temp+rename writes). Whole-file
helpers and large JSON stores share streaming writer/reader APIs with 4 KiB
chunk buffers and a buffered line reader, so message history, outbox, legacy
locked inbox and password save/load do not materialize the full JSON file in
RAM. A locked device stops BLE/OSM CDC transports and unmounts microSD
(SDMMC host deinitialized; card rail has no controllable switch; USB HID/FIDO
remain enumerated but FIDO HID replies are suppressed and keyboard HID output
is refused); unlock restarts transport and remounts a previously mounted
card. The device
tier stays readable for lock config, host records and recovery checks while
locked; `data_locked_inbox.json` is retained only to process legacy entries
queued by older firmware at unlock. No host transport runs while locked; vault
files load only after a successful PIN unlock.

FIDO2/U2F state is vault-tier and wiped from RAM on lock: `data_fido.dat`
holds credentials (RP/user metadata, keys, last structural signature-count
snapshot), `data_fido_counters.dat` holds the small per-credential signature
counter overlay written on assertions (merged as `max(snapshot, counter)` so
counters stay monotonic across reboots without rewriting the full credential
store), and `data_fido_pin.dat` holds the independent FIDO PIN verifier
(`LEFT(SHA-256(PIN),16)`), retry count and force-change flag. The FIDO PIN is
unrelated to the device vault PIN and never unlocks the vault; unlocking the
vault remains required for every FIDO operation. Corrupt/missing mandatory
FIDO files fail closed through the normal recovery path. The Security Key
screen lists stored credentials with capacity, confirmed per-row delete
(identified by credential ID, not list index) and a confirmed full FIDO reset;
CTAP2 clientPIN (protocols 1/2), public-key credential management (including
RP-restricted `cm` tokens; command `0x0A` only, with `0x41` returning
`INVALID_COMMAND` `0x01`) and the multi-account picker are enforced in the
shared FIDO core
before transport responses are returned. `data_fido.dat` uses the current
`OSMFIDO 2` header with a mandatory separate counter file once credentials
exist (missing or corrupt files fail closed; a missing credential file with a
populated counter overlay is partial corruption, while a header-only/absent
counter file with no credentials is the valid empty state; any other header,
including the old `OSMFIDO 1` prototype store, is rejected without migration
and requires erasing/re-provisioning internal data); the first credential save
stages a header-only counter marker before credentials so a failed first save
does not leave orphan counters; a Reset saves the cleared credential store
before clearing the PIN so a failed credential reset preserves PIN/retries
and credentials. CTAP2 RP IDs in the synthetic `u2f:` namespace are rejected
with `INVALID_PARAMETER` before prompting; malformed `pinHashEnc` and blank
on-device current PIN entries do not consume retries. Host pairing prompts
and FIDO approval prompts are mutually exclusive (pairing is denied `busy`
while a FIDO prompt/request is pending; FIDO requests are denied while a
pairing prompt is open). See `FIDO2_TOKEN_EXPLORATION.md`.

**Change PIN:** `app_change_device_pin()` (unlocked, vault ready, PIN configured)
calls `lock_change_pin()`, which validates the new 6-12 digit PIN, rejects
while a cooldown is active, and verifies the current PIN under the same
persisted failure/cooldown rules as unlock (a wrong current PIN increments
`failed`, clears the modal fields and can arm a cooldown; an internal KDF
derivation failure returns an error without incrementing `failed`, matching
`lock_unlock()`). On success it
unwraps the existing random `K_vault`, generates a fresh 16-byte salt and
24-byte nonce, derives the new wrapping key with PBKDF2-HMAC-SHA512 at
`max(96,000, stored_iterations)` (never lowering a higher stored count), seals
the same `K_vault`, and persists `data_lock.json` atomically. If saving fails,
the previous salt, nonce, wrapped key, iteration count, failure count and
cooldown state are restored before returning an error; vault files, identity,
contacts, messages, hosts and the microSD mirror are never rewritten. Success
resets the failure counter/cooldown and emits `PIN updated` in Settings.
`lock_unlock()` skips rewriting `data_lock.json` on a clean unlock (no failure
or cooldown streak); if recording a failure or clearing a streak fails to
persist, the stricter state is retained, `s_save_pending` blocks further PIN
verification with `LOCK_STORAGE_ERROR` until a retry save succeeds, and a
failed clear discards the verified vault key before returning the storage
error. Lock-config loading requires the expected fields and well-formed
salt/nonce/wrapped-key hex with `iter` in `current LOCK_KDF_ITERATIONS ..
1,000,000`; missing, corrupt or below-floor configs fail closed (and are
never rewritten) instead of accepting or migrating older iteration counts.

**Device-tier settings, clock and capacity:** `data_device.json` carries
`screen_dim_ms` and `screen_off_ms` alongside `id`, `name`, `active_host` and
`brightness`. `device_load()` parses `data_device.json` with the strict flat-object parser
(requiring exactly the six fields emitted by `device_save()`, rejecting
duplicates, missing/unknown fields, trailing data and malformed numbers) and
validates the device ID/name, brightness 5..100, and both timeouts against
100..86,400,000 ms with `off_ms >= dim_ms`; a missing or invalid field marks
storage corrupt and fails closed to recovery without backfilling or rewriting
the file. `device_set_screen_timeouts()` saves atomically and rolls back
in-memory values on failure; `device_set_name()`, `device_set_brightness()`
and `device_set_active_host()` likewise return false and restore the previous
in-memory field when `device_save()` fails (`app_set_active_host()` refreshes
status/hosts, brightness release restores slider/label/output, name modal
shows `Could not save device name`). `app_screen_set_timeout_settings()`
applies the validated values to the shared display state machine. Desktop
`OSM_SCREEN_DIM_MS`/`OSM_SCREEN_OFF_MS` test overrides are applied after the
persisted load and remain in-memory only. The clock uses the existing device
HAL: firmware persists epoch/UTC offset in NVS `osmclock` (NVS save errors
checked; failed epoch saves restore the previous RTC time and failed offset
saves restore the previous offset; host `OSM:TIME` also restores the previous
timezone if the epoch save fails); the desktop simulator persists its host-time offset and timezone override in
`device_clock.json` (atomic temp+rename, bounded offset/timezone validation;
malformed or out-of-range JSON falls back to defaults on load; save failures
log `Could not persist clock state`/timezone and failed offset saves restore
the prior override without changing the in-memory epoch) in its data directory
so manual changes and authenticated `OSM:TIME` sync survive restarts.
Settings → TIME exposes the stored offset (`utc_offset_btn` `UTC±HH:MM`) and a
compact sign + `HH:MM` modal editor persisted via `app_set_utc_offset_minutes()`
(rollback on failure; host `OSM:TIME` updates both epoch and offset).
An unsaved Date & Time edit (typed input or toggled AM/PM, even after the
keyboard is dismissed) sets `s_time_dirty`/`scr_time_is_editing()` and is not
overwritten by host sync; Save applies the edited time and leaving/reopening
the screen reloads the synced clock.
`app_capacity_get()`/`app_capacity_near_full()`/`app_capacity_warning_summary()`
compute used/total counts from RAM for the eight fixed stores (Contacts 32,
Messages 256, Outbox 32, Legacy locked inbox 32, Pending keys 8, Paired hosts 8,
Passwords 16, Authenticator 16); near-full is the last ~10% (minimum one
slot). Device `device_capacity_row:0..3` + `diag_capacity:0..7` render the
counts and cleanup hints, while contextual warnings appear in Contacts/Assign
Key modals, Conversation feedback (draft preserved at full), Outbox summary,
legacy lock-screen waiting count, Hosts hint (refreshed in place after pair/unpair),
Password/Authenticator lists/modals and the Password Manager 8-field limit;
warning strings format totals from the shared capacity API/max constants and
Diagnostics only changes label colors when the state changes.

**Lock-screen warning/countdown:** `scr_lock_refresh()` derives the warning
line `lock_attempt_warning` from `lock_failed_attempts()` and
`lock_cooldown_remaining_s()`/`lock_next_cooldown_seconds()` without mutating
the persisted state: after 1-4 failures it shows `N failed attempts - X left
before lockout`; while a cooldown is active `lock_error` shows `Too many
attempts. Wait Ns` (including immediately after boot because `lock_init()`
re-arms the cooldown), `scr_lock_tick()` refreshes once a second, and typing
does not clear the countdown. After expiry the warning shows `N failed
attempts - next wrong PIN waits 60s` (or the doubled wait); a successful
unlock clears the failure count and cooldown.

```mermaid
stateDiagram-v2
    [*] --> Setup: fresh device without PIN
    Setup --> Unlocked: PIN created and vault unlocked
    [*] --> Locked: boot with PIN configured
    Unlocked --> Locked: Lock now / auto-lock (wipe vault+UI RAM)
    Locked --> Unlocked: correct PIN (immediate, or after cooldown)
    Locked --> Locked: wrong PIN (counter, 5th starts 30 s, doubles to 5 min)
    Locked --> Setup: Erase and recover confirmed (corrupt lock/vault/storage; wipe internal storage/NVS)
    Unlocked --> Setup: Erase all data confirmed (wipe storage/NVS, reboot)
    note right of Locked
        Unreachable: BLE stack stopped (no advertising/connections),
        OSM USB CDC disabled, microSD unmounted; all envelopes ignored.
        Unlock restarts transport and remounts a previously mounted card.
        Legacy locked-inbox entries processed on unlock (upgrade only).
        Boot re-arms persisted failure cooldown; lock screen shows
        Locked - connections off, attempt warning and live countdown.
        Change PIN from Settings rewraps K_vault atomically.
    end note
```

Locking calls `fw_update_on_lock()` (aborting an active update with
`FW_ERROR:locked` before teardown), sends best-effort `OSM:LOCKED` notices to
authenticated hosts so the companion drops to Offline with unlock guidance
(including over USB CDC, which stays enumerated while locked), wipes vault
plaintext, keys, contacts,
messages, outbox, pending keys and sensitive modal/input state from RAM,
clears app sessions/outbox sent flags before `transport_stop()` (which
parks/deletes the NimBLE host task before host/controller deinit and reports
teardown failure so erase aborts), unmounts microSD, mutes/resets USB
HID/FIDO, then loads the lock screen. Unlock reloads the vault, remounts the
card if it was mounted before locking (an explicitly ejected card stays
ejected), restarts the transport and starts BLE advertising again. The failure
counter and cooldown re-arm from persisted device-tier state at boot. The
on-device Outbox screen is refreshed to empty while locked and reloads the
persisted queue after unlock.

**Factory data erase (`app_factory_erase()`):** the **Device & Hosts →
Settings** tab shows a **RESET** section only when a PIN exists and the vault
is ready. Its red **Erase all data** button opens a destructive confirmation
modal warning that identity, PIN, contacts, messages, hosts, queued envelopes
and settings on the device are erased and it restarts to Setup, that the
microSD card is not erased, and that the action cannot be undone. Confirming
refuses while locked, vault-unready, update-active or while an update modal
keeps the screen awake. `hal_storage_erase_all()` first stages an NVS
`erase_pending` marker, then erases the entire 2 MB `storage` partition and
verifies it is all `0xFF` (removing lock/device/host/vault files), then erases
NVS last (removing the dev root, clock and marker), retrying NVS erase; desktop unlinks
`osm_data.img` before unmount so a precheck/unlink failure leaves the mounted
filesystem usable (returning `UNCHANGED`). `app_factory_erase()` stops
transport/clears sessions, wipes RAM vault/outbox/hosts/legacy locked
inbox/device ID/name/lock material, wipes UI text trees/modals, zeroes storage/lock/vault
key material via `secure_storage_wipe_keys()`/`lock_wipe_sensitive()`, sets
`g_app.factory_erased` so `app_deinit()` skips saves, and restarts with
`hal_ota_reboot()` on firmware or exits the desktop simulator (`g_app.quit`).
If erase is interrupted/fails part-way, the NVS marker makes
`hal_storage_boot_recover()` on the next boot erase and verify the partial
storage partition, erase/reinitialize NVS and return to fresh Setup; if that
recovery fails `main.c` retries/restarts instead of silently continuing.
`hal_storage_erase_all()` erases in 64 KB slices with cooperative yields and
works for unmounted/corrupt storage; `nvs_init_or_recover()` erases NVS only
for `ESP_ERR_NVS_NO_FREE_PAGES`/`ESP_ERR_NVS_NEW_VERSION_FOUND` rather than
arbitrary init errors. First-boot LittleFS format stages an NVS
`osmfmt/format_pending` marker before `lfs_format()` and clears it only after
mount, so power loss mid-format is retried next boot; a corrupt non-blank
partition without the marker still fails closed.

**Corrupt vault/lock recovery:** vault loaders return failure on unreadable,
malformed or tampered files instead of silently showing empty state. A valid
microSD message mirror can repair corrupt internal history; a FATFS mirror
commit interrupted after moving the old file to `.bak` is still readable from
the backup, and the desktop emulated card format removes symlinks without
following them, fails on incomplete purges, and rejects a non-directory card
root; with no valid mirror, `app_load_vault()` fails closed and preserves the
files. When
`lock_is_corrupt()` or vault/storage load failure leaves the device locked,
the lock screen hides PIN entry and shows **Erase and recover**
(`app_recovery_erase()`) after explicit modal confirmation; it performs the
same confirmed storage/NVS wipe and restarts to Setup. A corrupt device-tier
legacy locked inbox alone refuses overwrite while locked but is discarded after
a valid PIN unlock so the vault remains accessible. Inbound messages, keys,
legacy locked envelopes, pending keys, pairing records and outbox ACK removals are
persisted before ACK/state success; on save failure they return no ACK (or
roll back/reload outbox) so the host retries rather than silently losing
ciphertext. Setup rolls back a newly written lock config when identity save
fails and fails closed to recovery if that removal fails; pairing reverts/
reloads host records when persistence or `PAIR_OK2` delivery fails;
`app_delete_contact()` returns bool, persists dependent message/outbox
removals before the contact, restores the row/reloads stores on failure and
shows a delete-failed modal in Contacts; `app_outbox_flush()` persists active
host routing for untargeted entries before sending anything. Persistence APIs
are `OSM_WARN_UNUSED_RESULT`; tests inject file/operation-scoped storage
failures through `secure_storage_test_fail_next/add()` (desktop
`CMD:TEST_FAIL_STORAGE`). eFuse HMAC_UP, Secure Boot and flash-encryption keys are one-way
and untouched; the microSD card and desktop `device_root.bin` are untouched
(desktop root mirrors the one-way eFuse root). Fresh storage comes up at Setup
with empty contacts/hosts/outbox; the hardware-derived device ID stays the
same on firmware (desktop regenerates its random ID).

## 3.1 Transport security and protocol v2

```mermaid
sequenceDiagram
    participant H as Companion host
    participant D as OSM device
    H->>D: OSM:PAIR2:host_id:name_b64:P256_pub(host)
    Note over D: touchscreen approval (requires unlocked; busy denied)
    D->>H: OSM:PAIR_OK2:device:name:ver:build:host:P256_pub(dev):nonce12:ct
    Note over H,D: key=SHA256("OSM:PAIR-KEY-V2:"||ECDH_Z||host_pub||dev_pub)<br/>AES-256-GCM AAD=OSM:PAIR2:1:host_id:device_id<br/>plaintext=token32hex:totp_key64hex
    H->>D: OSM:AUTH_REQ:host_id:name_b64
    D->>H: OSM:AUTH_CHALLENGE:device_id:host_id:nonce16 (10 s TTL)
    H->>D: OSM:AUTH_RESPONSE:host_id:nonce:base64url(HMAC-SHA256(token_bytes,"OSM:AUTH-V1:host:device:nonce"))
    D->>H: OSM:HELLO_OK2:device:name:ver:build:host:grant
    Note over H,D: grant=nonce12||AES-256-GCM(totp_key)<br/>key=SHA256("OSM:TOTP-GRANT-V1:"+token+":"+host+":"+device)
```

- **BLE:** HOGP (`0x1812`) and FIDO GATT (`0xFFFD`) require a bonded
  encrypted link; OSM GATT (`0xFE00`) accepts unbonded links and relies on
  protocol v2 ECDH/AES-GCM pairing, HMAC reconnect auth and end-to-end message
  encryption. NimBLE enables LE Secure Connections and persistent bonds
  (`MAX_BONDS=8`, CCCD storage, Just Works or passkey as the OS supports).
  HOGP/FIDO and OSM clients share a 4-connection slot budget; the USB CDC
  client is slot 4. FIDO BLE requests are bound to the originating connection
  handle/generation from first fragment through response, reject interleaved
  writes/control commands from other bonded links, and drop stale queued
  fragments across handle reuse; screen-off polling runs at 100 ms while a BLE
  service link exists and 20 ms while FIDO traffic/prompts are active.
- **USB:** the composite CDC-ACM interface carries the transport frames
  `[u32 len BE][u16 uuid BE][payload]` (control RX `0xFE03`, binary firmware
  stream `0xFE06`, TX `0xFE02`), plus HID
  keyboard (8-byte boot reports) and FIDO HID (64-byte CTAPHID reports). Dev
  builds default to USB-Serial/JTAG; one-shot composite activation consumes an
  NVS flag at early boot and auto-recovers on host inactivity timeout or reset.
  Production builds default to USB-OTG composite and keep the same signed
  `.osmfw` verification, physical approval, and unlock-required policy (locked
  devices stop transports and abort active updates with `FW_ERROR:locked`).
- **TOTP provisioning:** `OSM:TOTP:2:<host>:<nonce>:<ciphertext>` uses
  `SHA256("OSM:TOTP-KEY-V2:"||totp_key_hex64)` and AAD
  `OSM:TOTP:2:<host>:<device>`.
- **Host records:** `data_hosts.json` requires valid id, name, token and
  independent TOTP key fields; incomplete or malformed records are skipped.
- **Residual risks:** first pairing uses Just Works on hosts without a
  passkey/display UI, so an active MITM during the initial pairing ceremony is
  not prevented; BLE link bonding protects subsequent links, while USB
  composite trusts physical USB access and exposes keyboard/FIDO while the
  device is unlocked. Protocol v2 protects token/TOTP transfer and reconnect
  against passive eavesdropping/replay, not a compromised browser or host.

## 3.2 Direct nearby contact exchange (BLE device-to-device)

Two unlocked OSM devices can establish mutual contacts directly over BLE when
they are physically together, without a Companion host, USB connection or
microSD card. The feature uses shared `osm/src/peer.c/.h` (state machine,
validation, contact commit) and `osm/src/screens/scr_nearby.c` (Nearby Devices
screen plus a global top-layer request/result modal). Firmware supplies the
radio through `firmware/main/peer_ble_nimble.c`; the desktop simulator supplies
deterministic `CMD:PEER_SIM_*` hooks instead of a BLE stack.

### Wire protocol and GATT service

```mermaid
sequenceDiagram
    participant C as Initiator (BLE central)
    participant R as Responder (BLE peripheral + app task)
    C->>R: Scan for 0xFE00 OSM advertisers (30 s, active scan)
    C->>R: GATT connect + MTU exchange (>=107) + discover 0xFE10/0xFE11
    C->>R: Write 104-byte peer_wire_t REQUEST (nonce, pubkey, name, device_id)
    R-->>C: Read -> RESPONSE status PENDING (matching nonce, status-only)
    R->>R: Top-layer Nearby Contact Request prompt (Approve/Deny)
    Note over R: Approve commits ESTABLISHED contact + status OK<br/>or EXISTS for established duplicate; Deny -> DENIED,<br/>timeout -> TIMEOUT, full -> FULL, save failure -> STORAGE,<br/>malformed/self -> BAD; only OK/EXISTS carry identity
    loop every 250 ms until final status or 36 s timeout
        C->>R: Read 0xFE11
        R-->>C: RESPONSE PENDING (status-only) or final
    end
    C->>C: Validate nonce/magic/self, commit contact (OK shows ID + 6-digit code; EXISTS shows matched-contact copy)
    R->>R: Success result modal (until OK) shows saved name + same code (OK only)
    C->>R: Disconnect
```

- **GATT layout:** primary service `0xFE10-0000-1000-8000-00805F9B34FB` with
  one characteristic `0xFE11-...` (`READ | WRITE`, fixed 104-byte value). The
  characteristic is on the same unbonded-link trust tier as the host OSM
  service; it carries only the device name, device ID (`OSM-...`) and X25519
  public key — no vault data, pairing token or plaintext messages.
- **Fixed frame (`peer_wire_t`, 104 bytes packed):** magic `OP` (2 B), version
  `1` (1 B), type request/response (1 B), status (1 B), name_len (1 B),
  id_len (1 B), reserved=0 (1 B), nonce (8 B), X25519 pubkey (32 B), name
  field (32 B, NUL-padded, name_len 1..31), device_id field (24 B, NUL-padded,
  id_len 1..23). Names use the contact-name validation rules (no control
  characters/quotes/backslash, visible character required); IDs are visible
  ASCII. Requests require status 0; responses use statuses `OK=0`, `DENIED=1`,
  `BUSY=2`, `FULL=3`, `STORAGE=4`, `BAD=5`, `TIMEOUT=6`, `PENDING=7`, `EXISTS=8`
  (established-duplicate identity response without prompt/result).
- **Initiator (central):** scans actively (60 ms interval / 30 ms window,
  duplicates unfiltered) for advertisers carrying 16-bit service `0xFE00`;
  scan-response name reports are associated with previously seen OSM
  advertiser addresses because scan responses contain only the full name.
  Candidates merge by BLE address (up to 12), prefer complete names, preserve
  discovery order (stable rows), and show name/RSSI plus the last address
  bytes; rows update in place so RSSI/name changes and scan completion do not
  interrupt taps. Selecting a
  candidate stops scanning, connects, negotiates ATT MTU (requires >=107;
  OSM advertises preferred MTU 247), discovers `0xFE10`/`0xFE11`, writes the
  104-byte request, then polls reads every 250 ms. The response must match the
  request nonce and protocol fields, reject the device's own ID/pubkey, and
  pass name/id/pubkey validation. Response timeouts are 36 s; connect is
  bounded by 14 s (radio connect procedure 12 s) and discovery by 9 s.
- **Responder (peripheral):** keeps a 4-slot response table keyed by
  connection handle. The write callback initializes the readable response to
  status-only `PENDING` with the request nonce (or status-only `BAD` for a
  malformed header without queueing an app event) before queueing the request
  to the app task, so central reads arriving before UI processing get a valid
  pending response. Only one request may be pending at a time; a second
  requester gets an ATT busy error. Terminal responses stay readable per
  connection and do not block a new requester. The app task rejects
  malformed/self payloads and answers `BAD` (status-only), rejects locked,
  Setup/unprovisioned, firmware update, open pairing/FIDO/keyboard/modal/busy
  state, another pending/result prompt, or active initiator with `BUSY`, and
  answers `FULL` when 32 contacts exist. Established duplicate public keys
  (decoded bytes) return identity-bearing `EXISTS` without a prompt;
  non-established duplicates still prompt and upgrade to established. New
  peers show the top-layer **Nearby Contact Request** prompt (name + full/
  shortened ID, labeled Approve/Deny, press bound to the prompt sequence so
  replacing prompt A under a held finger cannot approve prompt B) for 30 s;
  Approve checks the requester's pending slot by nonce, commits an
  `ESTABLISHED` contact with the peer key, shows a success result modal (kept
  until explicit OK so the code cannot vanish; failure results auto-dismiss
  after 10 s) with the saved name and a six-digit code derived from both
  public keys, and
  publishes `OK` (identity-bearing). If `set_response` reports no matching
  pending slot because the link dropped during the save, the commit is
  rolled back and the result reports `Requester disconnected` (if rollback
  persistence also fails, the local contact is kept and the modal explicitly
  says the other device did not get confirmation instead of showing a code).
  Deny/`FULL`/`STORAGE`/`TIMEOUT`/`BAD`/`BUSY` are status+nonce only.
  Requester disconnect clears a pending prompt and sets a sticky flag; a
  queued request whose exact slot/nonce is no longer pending is dropped, and
  approval checks nonce-matched liveness so a disconnected requester is
  refused with `Requester disconnected`. Result modals are not replaced by a
  new request.
- **State ownership and failure handling:** all peer core code runs on the
  app/LVGL task. NimBLE host-task callbacks use a 16-entry control queue plus
  a separate 16-entry lossy scan queue (drained up to 32 control and 16 scan
  events per `peer_poll()` on every 20 ms/1 s app tick); control events and
  scan events carry attempt/scan generation IDs and stale ones are discarded;
  reports queued before `SCAN_DONE` are drained before the scan is finalized,
  and a host reset fails any active scan/initiation with `Bluetooth reset -
  try again` instead of leaving a stale search. An outgoing central
  disconnect/failure/cancel (and simultaneous-connect slave-role match) asks
  the transport to resume advertising if all connection slots had stopped it;
  both peripheral and central GAP callbacks clear peer slots by handle,
  reattempt events fail the active operation, a scan requested immediately
  after connect-cancel is deferred until NimBLE clears `M_CONN`, and central
  terminate revalidates handle role/peer address before
  `ble_gap_terminate()`. Initiator failures
  (connect/discovery/write/read timeout, disconnect, Bluetooth unavailable,
  firmware update active) return to a failed screen with an error string and
  a Scan action; leaving Nearby via Back/Home swipe, Cancel, lock, or factory
  erase cancels the scan/connection. Explicit
  scanning/exchange screens follow normal display timeouts; an incoming
  request wakes the display via `app_screen_wake_passive()` without refreshing
  the vault auto-lock timestamp, and only once between local touch
  interactions so request/disconnect spam cannot hold or flash the display.
  `peer_is_busy()` rejects host pairing during nearby activity/prompts/result;
  firmware updates abort a pending prompt and cancel an initiator exchange
  before event draining so a queued response cannot commit a contact.
  Successful commits reconcile queued pending keys/outbox key envelopes and
  upgrade a same-name placeholder `PENDING_SENT` contact in place; an
  initiator already in flight commits a valid response even if a transient
  local FIDO prompt opens, preventing one-sided saves.
- **Contact commit semantics:** existing established contact matched by decoded
  pubkey bytes returns idempotent `EXISTS` (identity-bearing, no prompt/code);
  otherwise `contacts_add` receives a
  unique name with ` (2)`..` (99)` suffix on collision and the contact is
  saved with status `ESTABLISHED`. Initiator full capacity is refused before
  sending a request (`Contacts full - delete one first`); responder full
  capacity yields `FULL`. `contacts_save()` failure deletes the newly added
  RAM row (or restores prior status) and returns `STORAGE`; initiator failure
  warns `Could not save contact - other device may have added you` and the
  responder result copy instructs comparing the code on both screens.
  Locked/factory-erase paths clear all peer state and the top-layer modal
  before transport/BLE teardown.
- **NimBLE configuration and connections:** firmware enables peripheral,
  central, observer and GATT-client roles (`CONFIG_BT_NIMBLE_ROLE_CENTRAL`,
  `ROLE_OBSERVER`, `GATT_CLIENT`) within the existing
  `CONFIG_BT_NIMBLE_MAX_CONNECTIONS=4` total (peripheral Companion clients,
  nearby central request and responder connections share it). Advertising
  remains active while unlocked; the initiator cancels its own connect
  procedure on timeout/cancel, terminates central links on disconnect, and
  uses a separate GATT service registration (`ble_gatts_count_cfg`/
  `ble_gatts_add_svcs`) alongside `0xFE00`, HOGP and FIDO. Connect ownership
  and cancellation publish/clear handles under one mutex with attempt IDs, so
  a cancelled connect cannot leave a live link behind; connect-failure events
  with an unverified handle never terminate an unrelated link. Host reset
  raises link-lost and requester-disconnect flags for clean app failure.
- **Trust model:** trust-on-first-use proximity exchange with explicit
  on-device approval on the responder, status-only non-OK frames, and a
  six-digit safety code derived from the sorted SHA-512 of both public keys
  displayed on both screens for comparison. Established duplicates return
  `EXISTS` without showing a code, so the initiator shows
  `Matched existing contact` instead of asking for an impossible comparison.
  It is equivalent to exchanging `OSM:KEY` public keys but removes the
  Companion copy-paste step; approve only a person physically present and
  verify the code matches. Passive/active BLE MITM during the exchange is
  not prevented by an authenticated link (same residual class as Just Works
  BLE pairing; see Section 3.1), and the responder's local save cannot
  guarantee the initiator saved until the code is compared on both screens.
- **Simulator hooks (desktop only):** `CMD:PEER_STATE`,
  `CMD:PEER_SIM_FOUND:<name>:<rssi>[:<complete>]`, `CMD:PEER_SIM_SCAN_DONE`,
  `CMD:PEER_SIM_PEER:<status>:<name>:<id>:<b64pub>`,
  `CMD:PEER_SIM_REQUEST:<name>:<id>:<b64pub>`, `CMD:PEER_SIM_RESPONSE`,
  `CMD:PEER_SIM_FAIL:<connect_fail>:<ready_fail>`,
  `CMD:PEER_SIM_DISCONNECT:initiator|requester`,
  `CMD:PEER_SIM_RSSI:<idx>:<rssi>`, `CMD:PEER_SIM_NAME:<idx>:<name>:<complete>`,
  `CMD:PEER_SIM_REQLINK:<0|1>`, `CMD:PEER_SIM_RESP_FAIL:<0|1>`,
  `CMD:PEER_SIM_LINK_LOST`, and `CMD:SIM_IDLE:<ms>` (auto-lock test hook);
  timeout env overrides `OSM_PEER_SCAN_MS`,
  `OSM_PEER_RESPONSE_TIMEOUT_MS`, `OSM_PEER_PROMPT_TIMEOUT_MS`
  (100..600000 ms) exercise real timers quickly.

## 4. Signed firmware update and rollback

### 4.1 Update protocol (Companion App and OSM device)

Control uses the shared text envelopes; image bytes use a dedicated binary
data plane (`0xFE06`, `[u32 LE offset][raw bytes]`) with a byte-window flow
control. Full architecture and transport limits are in
[`FIRMWARE_UPDATE.md`](FIRMWARE_UPDATE.md).

```mermaid
sequenceDiagram
    autonumber
    participant App as Companion App
    participant Dev as OSM device
    App->>Dev: OSM:FW_BEGIN (256-byte signed header, control plane)
    Note over Dev: Validate magic/version/flags/board/<br/>size/secure version (unlocked only)
    alt Header rejected, busy or locked
        Dev-->>App: OSM:FW_DENIED:<reason>
    else Header valid
        Dev-->>App: OSM:FW_STATUS:prompt
        Note over Dev: Prompt shows host, version,<br/>build, board and image size
        alt User denies or cancels
            Dev-->>App: OSM:FW_DENIED:user or cancelled
        else Prompt timeout, lock or disconnect
            Dev-->>App: OSM:FW_ERROR:timeout or locked
            Note over Dev: Disconnect clears the session locally,<br/>no message can be sent
        else User taps Install
            Dev-->>App: OSM:FW_STATUS:preparing
            Dev->>Dev: block-erase inactive image region,<br/>allocate window ring
            Note over Dev: Begin failure sends FW_ERROR:ota_failed<br/>without FW_READY
            Dev-->>App: OSM:FW_READY:2:<max_frame>:<window>:<image_size>
            loop Binary stream until image complete (windowed)
                App->>Dev: 0xFE06 [u32 LE offset][raw image bytes]
                Dev->>Dev: accept into ring (strict offset, <= window)
                Dev->>Dev: pump flash write + SHA-512 (<=16 KiB/tick), keep head
                Dev-->>App: OSM:FW_ACK:<processed> (4 KiB / 100 ms / final)
            end
            Dev-->>App: OSM:FW_STATUS:verifying
            Dev->>Dev: verify hash, Ed25519, descriptor
            alt Verification passes
                Dev-->>App: OSM:FW_STATUS:installing:100
                Dev->>Dev: hal_ota_finish(), then commit()
                Dev-->>App: OSM:FW_INSTALLED:<version>:<build>
                Note over Dev: Reboot after 1.5 s, desktop<br/>stays in installed state
            else Any bad frame, flash, hash, signature,<br/>image, finish or commit failure
                Dev-->>App: OSM:FW_ERROR:<code>
                Dev->>Dev: free ring, hal_ota_abort()
                Note over Dev: Running slot stays selected
            end
        end
    end
```

A malformed binary frame (`bad_frame`), flash-write failure, timeout,
disconnect or lock inside the transfer loop frees the ring and aborts the open
slot handle immediately (`ota_failed`/`timeout`/`locked`/`disconnected`).
Unpairing the requesting host or replacing its connection cancels a pending
prompt/transfer with `FW_ERROR:disconnected` and hides the update overlay
without leaving a blocking error modal; an installed result is hidden without
cancelling its scheduled reboot.
`OSM:FW_ABORT` during a prompt sends `FW_DENIED:cancelled`, during transfer
sends `FW_ERROR:aborted`; a binary frame sent outside a receiving session gets
`not_receiving`; `hal_ota_begin()` failure sends `ota_failed` before
`FW_READY`. `FW_DENIED:unsupported`/`busy`/`board`/`security`/`size`/`format`/
`locked` cover header and policy failures before a prompt opens.
`FW_STATUS:verifying` is sent at the start of verification, and
`FW_STATUS:installing:100` after checks pass before finish/commit. The
Companion App streams image bytes only over `0xFE06`; unrecognized firmware
text commands return `FW_ERROR:unknown`.

During an active transfer the device requests a 7.5 ms BLE connection
interval and LE 2M PHY only on the initiator's BLE slot (best-effort: BLE 4.0
centrals stay on 1M/use the faster interval; other connected BLE clients keep
the low-power interval), advertises the transport's binary max frame/window
(BLE MTU-derived up to 244 B/8 KiB, USB/TCP 1 KiB/32 KiB) and restores the
80-120 ms low-power interval on failure/cancel/lock/disconnect. The absolute transfer budget is 15
minutes with a 30 s inactivity timeout; the binary stream removes base64 and
per-chunk waits, so the same BLE 4.0 adapter completes faster while modern
Data Length Extension/2M PHY hardware completes much faster.

Packages carry a 256-byte v1 header (magic, image size, minimum security
version, flags, board/version/build ASCII, image SHA-512, reserved, Ed25519
signature over `SHA-512(header[0:192] || image)`). Development builds trust the
checked-in development key, production builds trust the production key table,
and self-owned builds can supply their own table at configure time
(`OSM_FW_UPDATE_KEYS_FILE` / `--update-keys-file`); see
[`OWNERSHIP.md`](OWNERSHIP.md). Key rotation uses a bridge release containing
both old and new public keys signed by the old key, followed by switching
release signing and a later cleanup release. Production builds also enforce
descriptor exact `secure_version` and ESP-IDF bootloader/eFuse anti-rollback.
Invalid/aborted packages can touch only the inactive slot; the running slot is
never modified.

### 4.2 Boot confirmation and rollback

```mermaid
flowchart LR
    A["FW_INSTALLED<br/>device reboots"] --> B["Bootloader starts new slot<br/>(pending verification)"]
    B --> C["app_init(): storage, device root,<br/>lock config, UI initialization"]
    C --> D{"storage_error or<br/>lock_is_corrupt()?"}
    D -- no --> E["hal_ota_boot_complete()<br/>mark app valid, cancel rollback"]
    D -- yes --> F["No confirmation:<br/>bootloader rolls back to<br/>previous working slot"]
```

In production, the ESP-IDF bootloader also enforces anti-rollback against the
app descriptor secure version; rejected downgrades never become the running
slot. Valid boot confirmation advances the IDF anti-rollback/secure-version
state as part of `esp_ota_mark_app_valid_cancel_rollback()`.

## 5. Outbox and host routing

```mermaid
flowchart TB
    subgraph DEV["OSM device"]
        SEND["Send message or add pending contact"] --> ENQ["app_outbox_enqueue()<br/>target host_id = active host if set"]
        ENQ --> SAVE["Persist encrypted data_outbox.json"]
        ENQ --> FLUSH["app_outbox_flush()"]
        HOSTS["Hosts tab<br/>active host select / unpair"] -->|"routes new and untargeted entries,<br/>triggers flush"| FLUSH
        HOSTS -->|"unpair clears host_id"| QUEUE
        FLUSH -->|"target connected:<br/>transport_send_message()"| TX["Transport send"]
        TX -->|"handed to transport, sent=true"| WAIT["Sent, waiting for ACK"]
        FLUSH -->|"target offline or no host"| QUEUE["Queued for target host,<br/>retried on connect/poll"]
        QUEUE -->|"poll, connect, unlock"| FLUSH
        WAIT -->|"matching host ACK id<br/>(on_ca_ack)"| REMOVE["Remove entry, persist,<br/>refresh badges/KEX/Outbox"]
        WAIT -.->|"disconnect resets sent,<br/>unpair reassigns"| QUEUE
        OUT["Outbox screen<br/>Device tab row or status badge"] -.->|"inspect"| QUEUE
        OUT -.->|"inspect"| WAIT
        OUT -->|"confirmed per-row drop<br/>app_outbox_remove()"| REMOVE
    end
    subgraph WEB["Companion App host"]
        HOST["Queue / Send / ACK"]
    end
    TX <-->|"BLE GATT or localhost bridge"| HOST
```

Outbox envelopes are targeted to a specific paired host. If the active host is
offline, entries stay queued for that host instead of silently routing to
another host; selecting a different active host affects new envelopes (and
entries with no target host) and triggers a flush. Assigning a host to an
unrouted entry is persisted before that flush transmits anything; a save
failure reloads the queue and withholds all sends. Deleting a contact purges
matching `OSM:MSG` and `OSM:KEY` entries and returns failure with the row
restored/reloaded on save failure. Renaming a contact transactionally rewrites
the recipient metadata/message IDs of its queued `OSM:MSG`/`OSM:KEY` envelopes
and rolls both stores back on save failure. Per-row drops and host unpair
report storage failures while keeping the entry/host and confirmation modal
retryable. Dropping a key-exchange envelope leaves the pending contact, which
re-queues its key on unlock/pairing until assigned. While locked, enqueue is
disabled, RAM outbox is wiped, and `app_outbox_remove()` refuses; unlocking
reloads persisted entries. An envelope marked sent but not ACKed on a live
connection is retransmitted after a bounded ACK timeout
(`OSM_OUTBOX_RETRY_MS` desktop override, default 8 s). Inbound ciphertext
replay digests canonicalize the base64 spelling first, so alternate base64
encodings of the same bytes still dedupe; malformed ciphertext is dropped/ACKed
instead of deferring forever behind pending keys.

## 6. Device screen map

```mermaid
flowchart LR
    SETUP["Setup"] --> HOME["Home / Apps launcher"]
    HOME --> CHATS["Chats"]
    CHATS --> INBOX["Inbox"]
    HOME --> CONTACTS["Contacts"]
    CONTACTS -->|"Bluetooth header button"| NEARBY["Nearby Devices<br/>(BLE scan / exchange)"]
    HOME --> HOSTS["Settings<br/>(Device & Hosts tabs)"]
    HOME --> TIME["Date & Time"]
    HOME --> PASSWORDS["Passwords"]
    PASSWORDS --> PM_ENTRY["Entry view/edit"]
    HOME --> TOTP["Authenticator"]
    TOTP --> TOTP_ENTRY["Entry view/edit"]
    HOME --> FIDO["Security Key"]
    HOME -->|"Lock tile"| LOCK["Lock screen"]
    CONTACTS <--> INBOX
    CONTACTS --> CONV["Conversation"]
    CONTACTS --> KEX["Key Exchange"]
    INBOX --> CONV
    HOSTS -->|"Device tab"| DIAG["Diagnostics"]
    HOSTS -->|"Device tab"| SD["microSD Card"]
    HOSTS -->|"Device tab"| OUTBOX["Outbox"]
    HOSTS -->|"Device tab shortcuts"| PASSWORDS
    HOSTS -->|"Device tab shortcuts"| TOTP
    APP["Any app screen"] -->|"bottom-edge swipe up"| HOME
```

```mermaid
flowchart LR
    BAR["Status bar"] -->|"outbox badge"| OUTBOX["Outbox"]
    BAR -->|"pending-keys badge"| ASSIGN["Assign Key"]
    BAR -->|"clock"| TIME["Date & Time"]
    BAR -->|"host pill"| HOSTS["Device & Hosts / Hosts tab"]
    INCOMING["Legacy OSM:KEY buffered by older<br/>firmware, processed after unlock"] --> ASSIGN
    TRIGGER["Lock now (Settings)<br/>auto-lock timeout from any unlocked screen"] --> LOCK["Lock screen"]
    TRIGGER -->|"Erase all data (Settings RESET)<br/>confirmed: wipe storage/NVS"| RESET["Setup after reboot<br/>(desktop: simulator exits)"]
    LOCK -->|"correct PIN: normally"| HOME["Home / Apps launcher"]
    LOCK -->|"correct PIN: queued key"| ASSIGN
    SAFE["Safe mode (3 abnormal resets)<br/>minimal pre-storage/pre-BLE screen"] -->|"Retry boot (clear counter)"| CONTACTS
    SAFE -->|"confirmed Erase all data<br/>storage/NVS + reboot recovery"| RESET
    MODAL["Pair new host?, Nearby Contact Request<br/>and firmware update modals<br/>on lv_layer_top()"] -.->|"overlay any screen"| ANY["Any screen"]
```

`Home` is the root after setup/unlock and lists app tiles for **Chats**,
**Contacts**, **Settings**, **Date & Time**, **Passwords**, **Authenticator**,
**Security Key** and **Lock**. A global bottom-edge swipe-up gesture returns to
Home from any app screen; it is suppressed while the on-screen keyboard, a
modal, the wake overlay or a busy/update/FIDO prompt is open. Every applet root
screen (Chats/Inbox, Contacts, Settings/Device & Hosts, Date & Time,
Passwords, Authenticator and Security Key) has a header Back button to Home,
while sub-screens return to their parent applet. Contacts and Inbox keep their
bottom Contacts | Inbox tabs. `Device & Hosts` opens on **Settings** from the
Home tile and on **Hosts** from the status-bar host indicator; the Contacts
header has Back, the outlined **Nearby** pill and `+` (no legacy settings
gear).
Its **Device** tab includes the device card, **CAPACITY** card (eight store
counts plus warnings/guidance), Diagnostics, Outbox and microSD rows and
shortcuts; **Diagnostics** adds the Capacity card and the configured
`screen_dim_ms`/`screen_off_ms` values are exposed in `OSM:DIAG`. Its **Settings** tab includes the PIN/security
controls (**Lock now**, **Auto-lock**, **Change PIN** modal), the brightness
slider, the **SCREEN TIMEOUT** row (`dim_timeout_btn` / `off_timeout_btn`),
the **TIME → UTC offset** row/modal (`utc_offset_btn`; `UTC+`/`UTC-` sign
toggle + `HH:MM` numeric field, live preview, `UTC-14:00`..`UTC+14:00`,
persisted with the clock and rolling back on save failure; host `OSM:TIME`
sync also updates it) and
the gated **RESET → Erase all data** confirmation flow described in Section 3
(confirmed erase wipes internal storage/NVS, resets screen timeout defaults
and restarts to Setup; microSD and eFuse keys remain). **Date & Time** shows
and edits 12-hour `H:MM` + AM/PM using the stored UTC offset and shared clock
formatter (an
unsaved edit, including one after the keyboard is hidden, is preserved
against host `OSM:TIME` until save or leaving); **Lock**
shows `Locked - connections off`, the persisted attempt warning
(`lock_attempt_warning`) and live cooldown countdown in `lock_error`, plus
legacy waiting-count guidance when old queued entries exist. **Nearby
Devices** (reached from the Contacts header **Nearby** button) scans/lists
nearby OSM devices, updates candidate rows in place, and reports initiator
exchange progress/errors, with a Done button after success. The **Nearby
Contact Request** prompt and result modal use the top layer and share it
with pairing prompts and the firmware-update modal so they appear over any
screen; the modal shows requester name/ID and labeled Approve/Deny (or OK on
result), and a success shows the saved name plus the six-digit code for
comparison on both devices. Auto-lock can fire from any unlocked screen and
cancels nearby activity. App screens are
created lazily on navigation and the previous screen is wiped/destroyed on the
next LVGL tick so only the active app screen tree occupies LVGL heap at steady
state. A persistent
boot guard (`hal_boot_guard_*`, NVS `osmcrash/count`) counts consecutive
abnormal resets and enters the minimal safe screen before storage/root/BLE
initialization after 3; Retry clears the count and restarts, while confirmed
erase runs the same internal storage/NVS wipe + boot recovery (microSD/eFuse
untouched). A healthy 30 s boot clears the reset streak. The UI is portrait
320x480 and touch-only with a shared on-screen keyboard (text/time/date
fields) and a large scrambled digit-only PIN keypad whose digit positions are
reshuffled with CSPRNG randomness on each keypad open/field switch.

## 7. Companion App structure

```mermaid
flowchart TB
    subgraph BROWSER["Browser (Chrome/Edge or Chromium for local bridge)"]
        direction LR
        IDX["index.html + styles.css"] --> APP["app.js<br/>device list, queue/send,<br/>diagnostics, update modal"]
        APP --> PROTO["protocol.js<br/>envelopes, fragments, ACKs"]
        APP --> TRANS["transports.js<br/>OsmConnection,<br/>WebBluetoothLink, LocalBridgeLink"]
        APP --> FWJS["firmware.js<br/>.osmfw header/hash checks,<br/>error strings"]
        APP --> TOTPJS["totp.js + vendor/jsQR.js<br/>URI/Base32/QR parse,<br/>AES-GCM v2 provisioning"]
        APP --> LS["localStorage<br/>osm.companion.v1"]
        APP --> MAN["manifest.webmanifest + icons/<br/>relative start/scope, standalone"]
        APP -->|"best-effort register ./sw.js"| SW["sw.js service worker<br/>versioned shell cache<br/>(network-first 3 s timeout + cache fallback)"]
        SW --> CS["Cache Storage<br/>osm-companion-shell-vN<br/>static shell assets only"]
        TRANS --> PROTO
        TRANS --> BT["Web Bluetooth GATT"]
        TRANS --> LB["LocalBridgeLink"]
        TRANS --> WS["WebSerialLink (USB CDC)"]
    end
    RUNLOCAL["run_local.py<br/>static server (14 files) + localhost bridge<br/>127.0.0.1:8787"]
    DEV["OSM device (unlocked only)<br/>BLE GATT FE00-FE05 + USB CDC-ACM"]
    LB <-->|"HTTP /api/*"| RUNLOCAL
    BT <-->|"BLE GATT"| DEV
    RUNLOCAL <-->|"TCP transport<br/>19200-19209"| SIM["OSM simulator process"]
    RUNLOCAL -.->|"serves app files"| IDX
```

The same static files (including `transports.js`, `manifest.webmanifest`,
`sw.js` and `icons/`) are served from GitHub Pages for real hardware and from
`run_local.py` for simulator sessions; `tools/ci/stage_web.py` and
`run_local.py` allowlist the same fourteen files. All web asset, manifest and
service-worker URLs are relative so GitHub Pages project subpaths work.
`OsmConnection` processes complete inbound messages strictly in arrival order,
awaiting each `onEnvelope` acceptance/localStorage save before sending its
transport ACK; false/throw/disconnect/save failure withholds the ACK and rolls
back the unsaved update so the device retains/retries the envelope. Pairing
and HELLO verification roll back only to a snapshot taken after the async
decrypt/verification completes, so concurrent inbound envelope updates during
the await survive a failed handshake. Web
Bluetooth notification routing keeps the first TX listener per device, routes
to the active link, and closing an old link never clears a newer active link.
The manifest declares three icon entries (192x192 `any`, 512x512 `any`, 512x512
`maskable`, rather than a combined `any maskable` purpose). The
service worker caches only named static shell assets in a versioned
`osm-companion-shell-<SHELL_VERSION>` bucket, requests them network-first with
a 3 s `AbortController` timeout, cache fallback and refresh from successful
responses, activates
immediately, claims clients and deletes older shell caches; firmware catalog
JSON/packages (`./firmware/...`), simulator bridge `/api/*` calls, non-GET and
cross-origin requests are left to the network and never cached. Registration
is best-effort (`updateViaCache: "none"`) and failures in insecure/blocked
contexts never break the online app. `localStorage` holds host identity,
paired device records/tokens, ciphertext queues and the last diagnostics
snapshot and is not copied into Cache Storage; clearing browser data requires
re-pairing locally but leaves the device host record until removed on-device.
The web app verifies `.osmfw` catalog SHA-256 and package structure/image hash
before upload, but the OSM device is the authoritative verifier for image
hash, Ed25519 signature, descriptor and flash/rollback state. X25519 public
keys are validated for a nonzero shared secret (rejecting low-order points)
when contacts/pending keys/wire identities are loaded and again before box
encryption/decryption; message history loads and stores require valid UTF-8,
and invalid decrypted inbound plaintext is dropped/ACKed without persistence. Browser test
`companion-app/tests/pwa_test.py` (also `pwa-webui` in `./dev test webui`)
verifies the manifest link/three icon purposes, delays a shell request to
confirm cache fallback after the timeout, reloads offline from cache,
versions/updates the cache and tolerates blocked service workers.

## 8. Build, test, and release pipeline

```mermaid
flowchart LR
    DEV["Local development<br/>./dev build / firmware build<br/>./dev test quick|ui|standard|all"] --> CI["GitHub Actions CI<br/>(push, PR, tags, manual)"]
    CI --> WEBJOB["web job<br/>stage_web.py (14 files), Node tests,<br/>bridge API tests"]
    CI --> SIMJOB["simulator job<br/>quick + firmware_update + fuzz"]
    CI --> FWJOB["firmware job<br/>ESP-IDF v5.5.5 build/sign<br/>dev always; prod when<br/>OSM_PRODUCTION_SIGNING_KEY set;<br/>prod .osmfw needs OSM_FW_SIGNING_KEY"]
    WEBJOB --> RELEASE["Release job (v* tags):<br/>firmware/package assets,<br/>SHA256SUMS, notes"]
    SIMJOB --> RELEASE
    FWJOB --> RELEASE
    RELEASE --> ASSETS["GitHub Releases<br/>(stable firmware assets)"]
    RELEASE -. "dispatch after publish" .-> CATALOG
    CATALOG["catalog.yml (master/main push + dispatch):<br/>stage static app, list stable GitHub Releases,<br/>verify SHA256SUMS, copy packages, write schema 2 manifest"] --> PAGES["GitHub Pages<br/>Companion App + stable release catalog"]
    ASSETS --> CATALOG
    SOAK["Soak workflow<br/>(every 6 h or manual,<br/>OSM_SOAK_ITERS=120, rotating seed)"] --> FUZZ["python3 dev test fuzz<br/>(tests/fuzz_soak_test.py)"]
```

Local `./dev test` wraps the simulator, touch UI (92 tests, including nearby
exchange), PWA/offline-shell browser test and other web UI flows,
firmware-update, fuzz/soak, ASan/UBSan and ESP32-S3 QEMU suites; CI runs the
deterministic web/simulator checks and
builds/signs both dev and (when keys are configured) production firmware. No
automated path burns eFuses; production and owner provisioning are manual
offline procedures in
[`PRODUCTION_PROVISIONING.md`](PRODUCTION_PROVISIONING.md) and
[`OWNERSHIP.md`](OWNERSHIP.md).
