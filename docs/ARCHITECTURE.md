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
        UI["Touch UI (LVGL 9)<br/>Home launcher, Setup, Contacts, Inbox,<br/>Conversation, Key Exchange, Assign Key,<br/>Date & Time, Device & Hosts tabs (incl. Reset),<br/>Outbox, Diagnostics, microSD, Update, Lock,<br/>Password Manager, Authenticator, Security Key"]
        APP["Shared app core<br/>identity, contacts, messages, outbox,<br/>hosts, pairing, lock state, fw_update"]
        HAL["Platform HALs<br/>storage, transport, display/touch,<br/>power, RTC, battery, SD, OTA, RNG"]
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
        WUI --> PROTO
        WUI --> TRANS
        WUI --> FWJS
        WUI --> TOTPJS
        WUI --> LS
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
        APPTICK["app_tick_cb LVGL timer<br/>20 ms active, 100 ms screen off"]
        POLL["app_transport_poll()"]
        DRAIN["transport_poll()<br/>drain transport events"]
        OUTBOX["outbox_flush / ACK handling"]
        SCREEN["display dim/off state,<br/>auto-lock check"]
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
    SCREEN --> PM["Power policy<br/>80-160 MHz DFS and light sleep idle;<br/>NO_LIGHT_SLEEP while display on/dim;<br/>USJ guard while USB console attached"]
    LED --> HW
```

The shared `osm/src` application and LVGL run in one task on firmware, so app
state, transport events and UI access are single-threaded. NimBLE callbacks
and the TinyUSB CDC/FIDO callbacks queue events for `transport_poll()`; transport
slots 0-3 are BLE clients and slot 4 is the USB CDC client. The desktop
simulator uses the same app/UI code over TCP or BlueZ with SDL2 display/touch
emulation. The native USB PHY is shared between USB-Serial/JTAG (dev default)
and the TinyUSB composite device (dev one-shot NVS flag or production default);
`usb_mode.c` handles the PHY mux, one-shot timeout recovery and the
NO_LIGHT_SLEEP lock while USB-OTG is active. The display
is fully off before light sleep is allowed; the separate USB-Serial/JTAG guard
keeps the console responsive while a dev board is attached over USB.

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
    PIN["User PIN (6-12 digits)"] -->|"PBKDF2-HMAC-SHA512<br/>12,000 iterations, per-vault salt"| KPIN["PIN key"]
    BASE --> MIX["Wrapping key = SHA-512('osm-pin-wrap-v1' || base || PIN key)"]
    KPIN --> MIX
    MIX -->|"XSalsa20-Poly1305 unwrap"| KVAULT["K_vault (RAM while unlocked)"]
    KDEV --> DEVDATA["Device-tier OSM2 files:<br/>data_device.json, data_hosts.json,<br/>data_lock.json, data_locked_inbox.json"]
    KVAULT --> VAULTDATA["Vault-tier OSM2 files:<br/>data_identity.json, data_contacts.json,<br/>data_messages.json, data_outbox.json,<br/>data_pending_keys.json, data_passwords.json,<br/>data_totp.json, data_fido.dat"]
    KVAULT --> SDMIRROR["Optional microSD<br/>osm_messages.dat encrypted mirror"]
    PROD["Production provisioning also enables<br/>Secure Boot v2, flash encryption release mode,<br/>anti-rollback and download lockdown<br/>(JTAG lockdown per provisioning policy)"] -.-> EF
```

All stored files and the microSD mirror use chunked authenticated encryption
(`OSM2`: 4096-byte chunks with XSalsa20-Poly1305, per-file salt, chunk-index
nonces and authenticated total length, atomic temp+rename writes). Whole-file
helpers and large JSON stores share streaming writer/reader APIs with 4 KiB
chunk buffers and a buffered line reader, so message history, outbox, locked
inbox and password save/load do not materialize the full JSON file in RAM.
The device tier stays readable while locked so encrypted locked-inbox
envelopes and lock config work; vault files load only after a successful PIN
unlock.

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
        Paired hosts: v2 challenge auth (legacy HELLO only for proto=1), TIME, DIAG, UNPAIR allowed.
        MSG/KEY go to encrypted locked inbox (max 32).
        Pairing and firmware updates denied.
        Boot re-arms persisted failure cooldown.
    end note
```

Locking wipes vault plaintext, keys, contacts, messages, outbox, pending keys
and sensitive modal/input state from RAM, then loads the lock screen. The
failure counter and cooldown re-arm from persisted device-tier state at boot.
The on-device Outbox screen is refreshed to empty while locked and reloads the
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
transport/clears sessions, wipes RAM vault/outbox/hosts/locked inbox/device
ID/name/lock material, wipes UI text trees/modals, zeroes storage/lock/vault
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
microSD message mirror can repair corrupt internal history; with no valid
mirror, `app_load_vault()` fails closed and preserves the files. When
`lock_is_corrupt()` or vault/storage load failure leaves the device locked,
the lock screen hides PIN entry and shows **Erase and recover**
(`app_recovery_erase()`) after explicit modal confirmation; it performs the
same confirmed storage/NVS wipe and restarts to Setup. A corrupt device-tier
locked inbox alone refuses overwrite while locked but is discarded after a
valid PIN unlock so the vault remains accessible. Inbound messages, keys,
locked envelopes, pending keys, pairing records and outbox ACK removals are
persisted before ACK/state success; on save failure they return no ACK (or
roll back/reload outbox) so the host retries rather than silently losing
ciphertext. eFuse HMAC_UP, Secure Boot and flash-encryption keys are one-way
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
    Note over D: touchscreen approval (locked/busy denied)
    D->>H: OSM:PAIR_OK2:device:name:ver:build:host:P256_pub(dev):nonce12:ct
    Note over H,D: key=SHA256("OSM:PAIR-KEY-V2:"||ECDH_Z||host_pub||dev_pub)<br/>AES-256-GCM AAD=OSM:PAIR2:1:host_id:device_id<br/>plaintext=token32hex:totp_key64hex
    H->>D: OSM:AUTH_REQ:host_id:name_b64
    D->>H: OSM:AUTH_CHALLENGE:device_id:host_id:nonce16 (10 s TTL)
    H->>D: OSM:AUTH_RESPONSE:host_id:nonce:base64url(HMAC-SHA256(token_bytes,"OSM:AUTH-V1:host:device:nonce"))
    D->>H: OSM:HELLO_OK2:device:name:ver:build:host:grant
    Note over H,D: grant=nonce12||AES-256-GCM(totp_key)<br/>key=SHA256("OSM:TOTP-GRANT-V1:"+token+":"+host+":"+device)
```

- **BLE:** OSM GATT (`0xFE00`), HOGP (`0x1812`) and FIDO GATT (`0xFFFD`)
  require a bonded encrypted link; NimBLE enables LE Secure Connections and
  persistent bonds (`MAX_BONDS=8`, CCCD storage, Just Works or passkey as the
  OS supports). HOGP/FIDO and OSM clients share a 4-connection slot budget;
  the USB CDC client is slot 4.
- **USB:** the composite CDC-ACM interface carries the transport frames
  `[u32 len BE][u16 uuid BE][payload]` (control RX `0xFE03`, binary firmware
  stream `0xFE06`, TX `0xFE02`), plus HID
  keyboard (8-byte boot reports) and FIDO HID (64-byte CTAPHID reports). Dev
  builds default to USB-Serial/JTAG; one-shot composite activation consumes an
  NVS flag at early boot and auto-recovers on host inactivity timeout or reset.
  Production builds default to USB-OTG composite and keep the same signed
  `.osmfw` verification, physical approval and locked denial.
- **TOTP provisioning:** `OSM:TOTP:2:<host>:<nonce>:<ciphertext>` uses
  `SHA256("OSM:TOTP-KEY-V2:"||totp_key_hex64)` and AAD
  `OSM:TOTP:2:<host>:<device>`; v1 token-derived envelopes are accepted only
  for legacy `proto=1` host records until upgraded.
- **Legacy migration:** `data_hosts.json` records without `proto:2`/TOTP key
  load as `proto=1`; legacy clear-token `OSM:PAIR` is denied, legacy `HELLO`
  and token `UNPAIR` remain only for those records, and the first v2 auth
  generates/persists a random TOTP key and upgrades to `proto=2`.
- **Residual risks:** first pairing uses Just Works on hosts without a
  passkey/display UI, so an active MITM during the initial pairing ceremony is
  not prevented; BLE link bonding protects subsequent links, while USB
  composite trusts physical USB access and exposes keyboard/FIDO while the
  device is unlocked. Protocol v2 protects token/TOTP transfer and reconnect
  against passive eavesdropping/replay, not a compromised browser or host.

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
`OSM:FW_ABORT` during a prompt sends `FW_DENIED:cancelled`, during transfer
sends `FW_ERROR:aborted`; a binary frame sent outside a receiving session gets
`not_receiving`; `hal_ota_begin()` failure sends `ota_failed` before
`FW_READY`. `FW_DENIED:unsupported`/`busy`/`board`/`security`/`size`/`format`/
`locked` cover header and policy failures before a prompt opens.
`FW_STATUS:verifying` is sent at the start of verification, and
`FW_STATUS:installing:100` after checks pass before finish/commit. Legacy
`OSM:FW_CHUNK` envelopes are rejected by current firmware (`unknown`); the new
Companion App retains the legacy sender only for updating older firmware.

During an active transfer the device requests a 7.5-15 ms BLE connection
interval and LE 2M PHY (best-effort: BLE 4.0 centrals stay on 1M/use the faster
interval), advertises the transport's binary max frame/window (BLE MTU-derived
up to 244 B/8 KiB, USB/TCP 1 KiB/32 KiB) and restores the 80-120 ms
low-power interval on failure/cancel. The absolute transfer budget is 15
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
        HOSTS["Hosts tab<br/>active host select / unpair"] -->|"routes new and empty-host entries,<br/>triggers flush"| FLUSH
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
entries with no target host) and triggers a flush. Deleting a contact purges
matching `OSM:MSG` and `OSM:KEY` entries. Dropping a key-exchange envelope
leaves the pending contact, which re-queues its key on unlock/pairing until
assigned. While locked, enqueue is disabled, RAM outbox is wiped, and
`app_outbox_remove()` refuses; unlocking reloads persisted entries.

## 6. Device screen map

```mermaid
flowchart LR
    SETUP["Setup"] --> HOME["Home / Apps launcher"]
    HOME --> CHATS["Chats"]
    CHATS --> INBOX["Inbox"]
    HOME --> CONTACTS["Contacts"]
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
    INCOMING["OSM:KEY received while locked,<br/>processed after unlock"] --> ASSIGN
    TRIGGER["Lock now (Settings)<br/>auto-lock timeout from any unlocked screen"] --> LOCK["Lock screen"]
    TRIGGER -->|"Erase all data (Settings RESET)<br/>confirmed: wipe storage/NVS"| RESET["Setup after reboot<br/>(desktop: simulator exits)"]
    LOCK -->|"correct PIN: normally"| HOME["Home / Apps launcher"]
    LOCK -->|"correct PIN: queued key"| ASSIGN
    SAFE["Safe mode (3 abnormal resets)<br/>minimal pre-storage/pre-BLE screen"] -->|"Retry boot (clear counter)"| CONTACTS
    SAFE -->|"confirmed Erase all data<br/>storage/NVS + reboot recovery"| RESET
    MODAL["Pair new host? and firmware update modals<br/>on lv_layer_top()"] -.->|"overlay any screen"| ANY["Any screen"]
```

`Home` is the root after setup/unlock and lists app tiles for **Chats**,
**Contacts**, **Settings**, **Date & Time**, **Passwords**, **Authenticator**,
**Security Key** and **Lock**. A global bottom-edge swipe-up gesture returns to
Home from any app screen; it is suppressed while the on-screen keyboard, a
modal, the wake overlay or a busy/update/FIDO prompt is open. Date & Time,
Passwords, Authenticator and Security Key also have Back buttons to Home.
`Device & Hosts` opens on **Settings** from the Home tile, on **Device** from
the Contacts gear icon and on **Hosts** from the status-bar host indicator.
Its **Settings** tab includes the
PIN/security controls, brightness, and the gated **RESET → Erase all data**
confirmation flow described in Section 3 (confirmed erase wipes internal
storage/NVS and restarts to Setup; microSD and eFuse keys remain). Pairing
prompts and the firmware-update modal live on `lv_layer_top()` so they appear
over any screen; auto-lock can fire from any unlocked screen. App screens are
created lazily on navigation and the previous screen is wiped/destroyed on the
next LVGL tick so only the active app screen tree occupies LVGL heap at steady
state. A persistent
boot guard (`hal_boot_guard_*`, NVS `osmcrash/count`) counts consecutive
abnormal resets and enters the minimal safe screen before storage/root/BLE
initialization after 3; Retry clears the count and restarts, while confirmed
erase runs the same internal storage/NVS wipe + boot recovery (microSD/eFuse
untouched). A healthy 30 s boot clears the reset streak. The UI is portrait
320x480 and touch-only with a shared on-screen keyboard.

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
        TRANS --> PROTO
        TRANS --> BT["Web Bluetooth GATT"]
        TRANS --> LB["LocalBridgeLink"]
    end
    RUNLOCAL["run_local.py<br/>static server + localhost bridge<br/>127.0.0.1:8787"]
    DEV["OSM device<br/>BLE GATT FE00-FE05 + USB CDC-ACM"]
    LB <-->|"HTTP /api/*"| RUNLOCAL
    BT <-->|"BLE GATT"| DEV
    RUNLOCAL <-->|"TCP transport<br/>19200-19209"| SIM["OSM simulator process"]
    RUNLOCAL -.->|"serves app files"| IDX
```

The same static files (including `transports.js`) are served from GitHub Pages
for real hardware and from `run_local.py` for simulator sessions. The web app
verifies `.osmfw` catalog SHA-256 and package structure/image hash before
upload, but the OSM device is the authoritative verifier for image hash,
Ed25519 signature, descriptor and flash/rollback state. `localStorage` holds
host identity, paired device records/tokens, ciphertext queues and the last
diagnostics snapshot; clearing browser data requires re-pairing locally but
leaves the device host record until removed on-device.

## 8. Build, test, and release pipeline

```mermaid
flowchart LR
    DEV["Local development<br/>./dev build / firmware build<br/>./dev test quick|ui|standard|all"] --> CI["GitHub Actions CI<br/>(push, PR, tags, manual)"]
    CI --> WEBJOB["web job<br/>stage_web.py, Node tests,<br/>bridge API tests"]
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

Local `./dev test` wraps the simulator, touch UI, firmware-update, fuzz/soak,
ASan/UBSan and ESP32-S3 QEMU suites; CI runs the deterministic web/simulator
checks and builds/signs both dev and (when keys are configured) production
firmware. No automated path burns eFuses; production and owner provisioning are
manual offline procedures in
[`PRODUCTION_PROVISIONING.md`](PRODUCTION_PROVISIONING.md) and
[`OWNERSHIP.md`](OWNERSHIP.md).
