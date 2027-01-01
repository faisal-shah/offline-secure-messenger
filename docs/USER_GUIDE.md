# OSM User Guide

This guide covers day-to-day use of the Offline Secure Messenger (OSM): the
touchscreen device (or desktop simulator), the browser Companion App, signed
firmware updates, locking and theft-resistance behavior, and troubleshooting.

For the visual feature tour see the [OSM Product Guide](OSM-Product-Guide.pdf).

For developer setup, protocol internals and hardware build details see
[`DEVELOPMENT.md`](DEVELOPMENT.md), [`ARCHITECTURE.md`](ARCHITECTURE.md),
[`../README.md`](../README.md) and
[`PRODUCTION_PROVISIONING.md`](PRODUCTION_PROVISIONING.md).

## 1. What OSM does

OSM is an offline encrypted messenger. The touchscreen device holds the
identity key, contacts, message history and vault key; the browser Companion
App only moves ciphertext through its queue and clipboard.

Plaintext never leaves the OSM device. To reach someone:

Plaintext never leaves the OSM device. The phone or computer running the
Companion App is assumed **fully compromised** — including malware, clipboard
monitoring, screen mirroring, screen recording and screenshots — so treat
everything shown on or pasted into that host as visible to an adversary. It only
ever receives ciphertext envelopes, recipient labels, diagnostics and any
TOTP provisioning input you paste into it.


1. Your OSM encrypts a message into an `OSM:MSG:` ciphertext envelope.
2. The Companion App queues the envelope for you to copy.
3. You send that ciphertext through any channel (Signal, SMS, email, paper,
   etc.).
4. The recipient pastes it into their Companion App, which forwards it to their
   OSM device for decryption and storage.

The device and Companion App talk over Bluetooth Low Energy (BLE), the
USB-OTG composite CDC-ACM interface (Web Serial in desktop Chrome/Edge), or a
local simulator bridge. No internet connection is required on the OSM device
itself.

## 2. First boot and setup

On first boot the device shows the **Setup** wizard:

1. Tap **Generate Keypair**. The device creates its X25519 identity keypair.
2. Tap **Continue** to open the PIN modal.
3. Enter a **6–12 digit numeric PIN** on the large scrambled numeric keypad
   and confirm it. The digits are rearranged each time the keypad opens or
   you switch fields to disperse screen smudges. Mismatches show the entered
   digit counts and clear as soon as you edit a field.
4. Tap the green save button. Creating the encrypted vault runs
   PBKDF2-HMAC-SHA512 and shows a progress overlay. On success the **Home**
   app launcher opens.

The PIN wraps the device's random vault key together with the device root.
After a PIN exists the device always boots **locked** and requires the PIN to
unlock; a successful unlock opens the **Home** app launcher.

- **Wrong PIN:** an error appears immediately. A blank or partial PIN (fewer
  than 6 digits) is rejected locally with `Enter 6-12 digits` and does not
  count as a failed attempt. Five wrong attempts start a
  30 s cooldown; each further wrong attempt doubles the cooldown up to 5
  minutes. The counter and cooldown persist across reboot. After 1-4 failures
  the lock screen shows `N failed attempt(s) - X left before lockout`; while a
  cooldown is active `lock_error` shows a live one-second `Too many attempts.
  Wait Ns` countdown immediately at boot and keeps it visible while typing.
  After expiry the warning reads `N failed attempts - next wrong PIN waits
  60s` (or the next doubled wait); a successful unlock clears the failure
  count and cooldown. If key derivation itself fails, the screen reports an
  error without incrementing the failed-attempt counter or starting a cooldown.
  If a lock-config write fails, the device shows `Storage error - try again`
  and refuses further PIN attempts until the pending write succeeds rather
  than losing the failure/cooldown state; a clean unlock with no failures
  skips rewriting the lock file.
- **Change PIN:** unlock the device, open **Device & Hosts → Settings** and
  tap **Change PIN**. Enter the current PIN and a new 6–12 digit PIN twice on
  the dedicated scrambled numeric keypads. A wrong current PIN counts as a
  failed unlock and follows the same cooldown rules; mismatches and invalid
  lengths are rejected before the KDF runs. Success rewraps the existing vault
  key with a fresh salt/nonce at `max(96,000, stored iterations)` and shows
  `PIN updated`; the old PIN stops working, while vault data, identity,
  contacts, messages, hosts and the microSD mirror are preserved. If saving
  fails, the previous PIN configuration is restored atomically and the change
  can be retried. An internal KDF error reports `Could not change PIN`
  without counting as a wrong current PIN attempt, and a storage write error
  reports `Storage error - try again` without changing the PIN.
- **Lost PIN:** there is no PIN recovery from the device UI or lock screen.
  Unlocking with the PIN, then using **Device & Hosts → Settings → RESET →
  Erase all data** removes the device's internal identity, vault, contacts,
  messages, hosts, queued envelopes and settings and restarts to Setup.
  Flashing an app image alone preserves NVS/LittleFS; a full chip erase
  (`./dev firmware erase --yes` on dev hardware) or authorized rework/erase
  removes internal data. The microSD card is an encrypted mirror, not a backup
  that can be imported into a new identity; erase or format the card
  separately if it is being transferred.
- **Corrupt lock/storage recovery:** if the lock config or vault files fail
  integrity checks (or storage cannot load), the lock screen hides PIN entry
  and shows a red **Erase and recover** button. Confirming its warning wipes
  internal storage and NVS, then restarts to Setup; microSD and one-way eFuse
  keys are untouched. This path is only offered for fail-closed corruption,
  not as a PIN bypass. If setup cannot save the new identity after creating
  the vault, it rolls the lock config back for retry or moves to this recovery
  screen if that rollback also fails; erase/re-provision the device when a
  current data format is rejected.
- **Safe mode:** if startup resets abnormally (panic or watchdog) three times
  in a row before running healthily for 30 s, the device shows a minimal
  **Safe mode** screen before opening storage or Bluetooth. **Retry boot**
  clears the reset streak and restarts without erasing data; **Erase all
  data** opens a confirmation and wipes internal storage/NVS to Setup (microSD
  and eFuse keys untouched). A healthy boot clears the streak after 30 s.
- **On-screen keyboard:** text fields and date/time inputs use the built-in
  full keyboard (letters, numbers and symbols pages). Numeric PIN fields use a
  dedicated large digit-only keypad with Backspace and Enter; there are no
  letter or mode keys. The ten PIN digits are randomly rearranged in their
  usual key locations every time the keypad opens or you switch PIN field, so
  finger smudges do not reveal which positions belong to which digits. Tap a
  field to open it; re-tapping the field already being edited keeps the current
  letters/numbers/symbols page (and PIN keypad layout).
- **Tap activation:** a button or row activates only when the finger lifts on
  that same control and has stayed within a small tap tolerance (~12 px).
  Swiping/dragging that starts on a button and releases elsewhere does not
  press it, so scrolling is safe even when the gesture begins over a control.
  Contact-row long-press and swipe-right gestures remain distinct.

## 3. Device navigation and status bar

After setup or unlock the device opens the **Home** app launcher (`Apps`): a
2x4 grid of tiles — **Chats**, **Contacts**, **Settings**, **Date & Time**
(with live 12-hour `H:MM AM/PM` clock), **Passwords**, **Authenticator**,
**Security Key** and **Lock** — plus the device name and a small unread badge
on Chats. Tapping a
tile opens that app. Settings opens **Device & Hosts** on its Settings tab;
Chats opens **Inbox**; Lock immediately locks the device.

**Return to Home:** every applet root screen (Chats/Inbox, Contacts,
Settings/Device & Hosts, Date & Time, Passwords, Authenticator and Security
Key) has a header **Back** arrow that returns directly to Home. Sub-screens
inside an applet (Conversation, Key Exchange, Nearby Devices, Diagnostics,
microSD Card, Outbox, Password/Authenticator entries) have their own Back
arrow that returns to the parent applet. A global shortcut also works from
anywhere: swipe **up starting at the bottom edge** (bottom 28 px of the
320x480 screen, at least 80 px of mostly vertical travel). Swipes that start
higher on the screen, move too little, or start on the on-screen keyboard, a
modal, the wake overlay or a busy/update/FIDO prompt do not navigate.

- **Contacts**: the header has Back, the **Nearby** pill (Wi-Fi icon, opens
  nearby device-to-device contact exchange) and green `+` (adds a contact).
  Tap a contact to open its conversation/key exchange, long-press renames, and
  swipe right shows an inline delete confirmation. If storage cannot persist
  the deletion, the contact stays (or is restored) and a `Delete failed`
  dialog explains that nothing was removed.
- **Inbox**: lists conversations with unread badges and latest message time;
  opening a conversation clears its unread count (and the Home Chats badge).
  Contacts and Inbox also keep their bottom **Contacts | Inbox** tabs for
  switching between the two communication applets.
- **Status bar** (top, 32 px):
  - Left: unread message count, queued **Outbox** envelopes (tap to open
    **Outbox**), pending key assignments (tap to open **Assign Key**), a
    pending pairing indicator, and a green microSD glyph when a card is
    mounted.
  - Right: active host name and connection glyph (or slashed glyph when the
    active host is offline/no host), a 12-hour `H:MM AM/PM` clock (tap to open
    **Date & Time**), and a compact battery fill gauge with percentage.
  - Tapping the host indicator opens **Device & Hosts** directly on the
    **Hosts** tab.
- **Screen timeout:** the display dims after 20 s of inactivity and turns off
  after 60 s by default; both values are persisted in `data_device.json` and
  selectable in **Device & Hosts → Settings → SCREEN TIMEOUT** (**Dim after**
  cycles 5/10/20/30 s and 1/2/5 min; **Screen off** cycles 10/20/30 s and
  1/2/5/10 min; raising dim past off bumps off automatically). The dim level
  scales with the brightness setting. While off, the ST77922 panel enters
  sleep (QSPI-encoded DISPOFF then SLPIN), the ST7123 touch controller enters
  low-power Smart Wake with its interrupt armed as a light-sleep wake source,
  and BLE advertising slows to a 1.5–2.0 s interval so the radio does not
  keep the CPU awake. Wake brings up touch/panel with the backlight still
  dark, redraws the full screen, then enables the backlight so stale frame
  content is never shown. A tap wakes the screen and that wake touch is consumed (a touch
  while dimmed wakes the screen and activates the control); incoming pairing
  prompts and firmware progress keep/wake the screen. Settings persist across
  reboot and are reset to defaults by factory erase.
- **Date & Time:** open from the status-bar clock or the Home **Date & Time**
  tile. The screen shows the local date and 12-hour `H:MM AM/PM` time according
  to the stored UTC offset (set automatically by host sync or manually in
  **Device & Hosts → Settings → TIME**). Time entry accepts `H:MM` (hour 1-12
  with one or two digits, two minute digits) on the numeric keyboard and has
  an **AM/PM** toggle; date entry is `YYYY-MM-DD` and validates calendar dates
  2000-2099. Manual time entry is interpreted using the stored UTC offset.
  Tap Save for `Clock updated`. Manual changes and host `OSM:TIME` sync use
  the same 12-hour display everywhere and persist in NVS `osmclock` on
  firmware and in `device_clock.json` on the desktop simulator, so they
  survive restarts. A host sync updates the clock and
  refreshes the Date & Time fields unless you have an unsaved edit in progress
  (typed input or toggled AM/PM, even after the keyboard has been closed), so
  it cannot overwrite work you are about to save. Typing also survives the
  screen turning off and waking. Save applies your edited time; leaving
  without saving and reopening the screen picks up the synced clock. An unset
  clock shows `--:--`.

## 4. Pairing with the Companion App

A device can be paired with up to **8 hosts** (browsers/computers/phones).
Each host has its own persistent ID, editable name, random 32-hex auth token
and independent 64-hex TOTP provisioning key. Pairing uses protocol v2:
ephemeral P-256 ECDH encrypts the returned secrets to the browser, reconnect
auth signs a 10-second nonce with HMAC-SHA256, and each auth returns an
encrypted TOTP key grant.

1. Start the Companion App in a supported browser and connect/pair the
   device (see Section 8). Use **Pair device** for BLE; for USB composite
   firmware use **Pair USB** (Web Serial, desktop Chrome/Edge).
2. The device shows a top-layer **Pair new host?** dialog with the host name
   and shortened host ID, regardless of which screen is open.
3. Verify the name/ID and tap the green **Approve** checkmark. Tap the **Deny**
   `X` if you did not start pairing. The warning text reminds you to approve
   only pairing you initiated.
4. After approval the device stores the host record and returns a pairing
   token. The status bar shows the active host name once connected.

Rules and edge cases:

- Pairing requires an **unlocked** device: locking stops the transports, so
  the device is undiscoverable and unreachable until you unlock it and
  reconnect. A firmware update active while unlocked rejects new pairing with
  `PAIR_DENIED:busy`.
- A ninth host is refused.
- Reconnecting uses `AUTH_REQ`/challenge/HMAC response; stale, expired
  (10 s), replayed or wrong-token responses are rejected. An expired
  challenge leaves the host record on the device and the browser keeps the
  pairing so reconnect can be retried; a `removed` or `unknown` response marks
  the host unpaired. Re-pairing from the same host prompts on the device again
  and rotates both the token and TOTP key.
- Host names can be renamed from the Companion App with an authenticated
  `HOST_NAME` update.
- Unpairing works from either side:
  - **On the device:** **Device & Hosts → Hosts**, tap the red trash icon on
    the host row, then confirm **Unpair `<name>`?**. The host is notified and
    its queued unacknowledged envelopes are reassigned to no target host. If
    the removed host was active, the first remaining paired host becomes
    active.
  - **In the Companion App:** choose Unpair. If connected, the device removes
    the host immediately (`OSM:UNPAIRED`); if offline, the device keeps its
    record until you remove it on-device or re-pair from the same browser.

## 5. Contacts, key exchange and messaging

### Add a contact and establish keys

1. On **Contacts**, tap `+`.
2. Type a unique name (1–63 printable characters) and tap the green checkmark.
   The device creates a **pending sent** contact and queues an `OSM:KEY` envelope
   for your own public key. The Key Exchange screen shows its state:
   **Key queued** / **Sending key...** / **Waiting for key reply**.
3. Use **Resend key** if you need to queue the key again (for example after
   connecting the Companion App). Pairing, reconnect and unlock also re-queue
   pending keys automatically, so a key is not stranded.
4. Have the other person add you and send back their `OSM:KEY` ciphertext via
   the Companion App queue and your chosen channel. Paste their key envelope
   into the Companion App **Send** box.
5. When the device receives an unknown peer key, **Assign Key** opens (or use
   the status-bar pending-keys badge, which shows the pending count). Keys
   that are malformed or do not yield a valid Curve25519 shared secret are
   rejected before queueing/assignment. The
   Assign Key header badge shows `N/8 keys`; assign the key to the pending
   contact, create a new contact from it, or tap **Dismiss Key** to drop it
   without assigning (freeing a queue slot). An assigned contact becomes
   **established**.
   Near-full/full capacity guidance appears in the Assign Key info line
   (`Pending key queue 7/8 (1 left) - assign or dismiss keys.` or `Pending key
   queue full (8/8) - assign or dismiss keys before new keys can arrive.`) and
   in the new-contact modal.

Contact capacity is 32. When the last ~10% of slots are in use (from 29/32)
the add-contact modal shows `Near full (3 left) - delete old contacts`; at
32/32 it shows `Contacts full (32) - delete one first` and refuses the add.

### Add a contact directly nearby (BLE, no Companion App or USB)

Two unlocked OSM devices can add each other as established contacts in person
over Bluetooth Low Energy without a Companion App, USB cable, or QR/code
copying. Both devices keep their existing contacts and identity; a paired
Companion connection may remain connected during the exchange.

1. On both devices, unlock with the PIN and stay within a few metres.
2. On one device, open **Contacts** and tap the outlined **Nearby** pill
   (Wi-Fi icon) next to `+` in the header. **Nearby Devices** starts a 30-second
   scan (`Searching for nearby OSM devices...`). Only unlocked OSM devices
   advertising the OSM service appear; a device that is locked, in a firmware
   update, or has Bluetooth occupied by four connections is not reachable.
   Locked, updating, Setup, or busy devices cannot show a prompt.
3. Tap the other device's row in the list (the row shows its advertised
   device name, signal in dBm, and the last three bytes of its BLE address for
   disambiguation; rows update in place while the signal changes). The screen
   shows `Connecting to …`, `Checking nearby services...`,
   `Sending request...`, then `Waiting for … to approve...`. Tap **Cancel** to
   abort (the action button is **Stop scan** during scanning and **Scan
   again** afterward).
4. On the other device, a top-layer **Nearby Contact Request** prompt appears
   over whatever screen is open, showing the requester's device name,
   full/shortened device ID, and labeled **Deny** / **Approve** buttons. The
   prompt wakes the display if it was off, without postponing vault
   auto-lock. Approve only if the name matches the person physically present
   with you.
5. Approve saves an **established** contact on the responder immediately and
   returns the responder's identity to the initiator, which saves the local
   established contact. The responder result modal shows **Contact Added**,
   the saved name, and a six-digit comparison code derived from both public
   keys; the initiator screen shows `Added: <name>`, the responder's `ID:` and
   the same code. Compare the code on both devices: it must match. The
   responder's success result modal stays until you tap **OK** (so the code
   cannot disappear before comparison); failure results dismiss automatically
   after 10 seconds. The initiator's **Done** button returns to Contacts.
   Both devices now have an established contact and can encrypt messages to
   it immediately; pending key-exchange
   envelopes are not needed for a nearby exchange. If the code does not match,
   or the other device did not save the contact, remove the contact and do not
   use it. A successful exchange also removes any queued pending key matching
   the peer pubkey and stale queued key envelope for that contact.

Behavior and edge cases:

- **Trust model:** the keys are exchanged trust-on-first-use over an
  unencrypted local BLE link with an on-device approval prompt on the
  responder, followed by the six-digit code comparison. Only an **approved**
  `OK` response or an established-duplicate `EXISTS` response carries the
  responder's stable device ID, name, and public key; `PENDING` and all
  rejection statuses are status/nonce only. The code proves
  both devices saw the same pair of keys, but the BLE exchange itself is not
  an authenticated encrypted channel (residual MITM class equals Just Works
  BLE pairing). Approve only when meeting the person; if the codes differ,
  delete the contact.
- **Duplicates:** if the same public key is already an **established**
  contact, the responder returns an identity-bearing `EXISTS` reply without
  prompting or showing a code; the initiator shows `Already in contacts` (or
  `Added ... (existing contact on other device)` when this device did not yet
  have it) with the responder ID, and does not add a second row. A pending
  contact with that key still asks the responder to approve the upgrade. A
  same-name pending contact created with the local placeholder key is upgraded
  in place and its queued key envelope removed. If the peer
  name collides with a different contact's name, the new contact is saved as
  `<name> (2)`, `<name> (3)`, and so on; the result shows the saved name.
- **Full capacity:** an initiator at 32/32 contacts refuses before sending a
  request (`Contacts full - delete one first`), avoiding a one-sided save on
  the responder. A responder at 32/32 rejects new keys with **Contacts full**
  (`Request Failed` on the requester). Existing-key duplicates still succeed.
  Delete a contact first and retry.
- **Storage failure:** if the responder save fails, it reports `Request
  Failed` / `Could not save contact` and no contact is left in RAM or on disk.
  If the link drops while the responder saves, the responder rolls the save
  back and reports `Requester disconnected`; if the rollback write itself
  fails, it keeps the contact and the result explicitly says the other device
  did not get confirmation (no code is shown). If the initiator save fails
  after the responder saved, it shows `Could not save contact - other device
  may have added you`; check/remove the contact on the other device. Retry
  after fixing storage.
- **Timeout/deny/disconnect:** scan stops automatically after 30 s with **No
  nearby devices found** or a selectable list; the approval prompt times out
  after 30 s and answers timeout; the initiator waits up to ~36 s for a final
  response. Deny returns `Request denied`; a requester disconnect cancels an
  unanswered prompt (or refuses approval with `Requester disconnected`);
  connect/discovery/write/disconnect failures, a second requester while a
  prompt is pending (busy), malformed payloads, and a peer responding with
  your own identity fail cleanly without adding a contact. A new request while
  a result modal is open is answered busy and does not replace the modal.
- **Busy states:** a request is answered busy when the device is locked
  (radio off), on Setup/unprovisioned, in a firmware update, while a pairing
  prompt, FIDO prompt, keyboard, busy overlay, or other modal is open, while
  another nearby prompt/result is visible, or while this device is actively
  initiating. Starting a nearby exchange while a pairing prompt is open (or
  vice versa) is rejected as busy; pairing during Nearby scanning is rejected
  as busy immediately. Incoming nearby requests do not hold the display awake
  or extend auto-lock; a remote request may wake an off/dimmed display at most
  once between local touch interactions, and the Scan/connecting/waiting
  screens follow normal display timeouts. Firmware updates abort a pending
  nearby prompt and cancel an initiator exchange.
- **Leaving/cancelling/locking:** tapping **Cancel**, **Back**, the Home
  bottom-edge swipe, or locking the device cancels the initiator exchange or
  scan. Locking also clears a pending request and hides the prompt; the device
  stops advertising and accepting BLE until unlocked. Back returns to
  Contacts.
- **Companion connections:** Nearby uses one additional BLE connection for
  the initiator (and one incoming connection for the responder) within the
  device's 4-connection BLE limit; it does not disconnect an existing
  Companion host, though an already-full connection table rejects the
  connection attempt. Responder GATT responses are tracked per connection and
  matched by nonce, so a terminal response on one link does not block a new
  requester.

### Send and receive messages

### Send and receive messages

1. Open a contact (or start from **Conversation**) and type a message in the
   reply bar. Sending encrypts it and queues an `OSM:MSG:<recipient>:<cipher>`
   envelope in the **Outbox**.
2. The active host's Companion App receives the envelope in its **Queue**
   with recipient metadata. Copy it (canonical envelope) and send it through
   any channel to the recipient.
3. The recipient pastes the envelope (or bare ciphertext) into their
   Companion App **Send** tab and sends it to their OSM device. The envelope
   waits in the Companion App queue while the device is offline or locked;
   unlock the OSM device and reconnect to deliver it.
4. Incoming messages appear in **Inbox** with unread counts; open a
   conversation to read, reply, tap a bubble to delete one message, or use the
   header trash to delete the thread.
5. Deleting a contact removes its messages and any still-queued `OSM:MSG` and
   `OSM:KEY` envelopes addressed to that contact, and updates the outbox
   badge immediately.

Message capacity is 256. While the list is near full the Conversation screen
banner shows `Messages 255/256 (1 left) - delete old messages`; at 256 the
banner reads `Messages full (256) - delete old messages` and a send attempt is
refused with `Message list full (256) - delete old messages` while preserving
the typed draft in the reply field.

### Outbox screen

Open **Outbox** by tapping the blue outbox pill in the status bar or the
**Outbox** row on **Device & Hosts → Device**. It is a read-and-drop queue
view; message plaintext and keys are never shown or decoded there.

Each row shows:

- **Title:** `Message to <contact>` or `Key exchange to <contact>` (or just
  `Message`/`Key exchange` for envelopes without recipient metadata).
- **Detail:** delivery state (`Queued`, or `Sent, waiting for ACK`), envelope
  size in bytes/KB, and target route (`via <host>`, `via active host <name>`,
  or `via no target host`).
- A red trash button that opens **Remove this queued message/key exchange?**
  confirmation. Confirming **Remove** drops only that envelope from RAM and
  persistent storage, updates KEX/status badges and refreshes the list.

Important behavior:

- Queued envelopes are bound to their target host. If that host is offline
  they wait rather than silently switching to another host. Selecting a
  different active host on the **Hosts** tab routes new envelopes (and entries
  with no assigned target); existing targeted entries keep their host until
  delivered or dropped.
- Queue changes (sends, ACKs, disconnects, host removal) refresh the Outbox
  screen live.
- Dropping a queued **key exchange** removes that envelope, but the contact is
  still pending; it may be re-queued automatically on the next unlock or
  pairing, or you can use **Resend key** on the Key Exchange screen.
- Locking the device clears the outbox from RAM and wipes the Outbox screen
  rows. Unlocking reloads the persisted queue from the encrypted vault.
- Near full (from 29/32) the summary card shows `Outbox 29/32 (3 left) -
  connect a host or drop envelopes.`; at 32/32 it warns `Outbox full (32/32) -
  connect a host or drop envelopes.`

## 6. Device & Hosts screen

Open it from the Home **Settings** tile (lands on **Settings**) or by tapping
the status bar host indicator (lands on **Hosts**). The header has Back
(returning to Home when opened from the Settings tile) and three tabs:
**Device**, **Settings**, **Hosts**.

### Device tab

- **THIS DEVICE** card: tap the name row to rename the device (1–31 printable
  characters). Shows the unique device ID (`OSM-<12 hex>`) and firmware
  version/build ID. Device renames broadcast `OSM:DEV_NAME` to connected hosts.
- **CAPACITY** card: four compact rows show Contacts, Messages, Outbox,
  Legacy locked inbox, Pending keys, Hosts, Passwords and Authenticator used/total
  counts. A warning line beneath the rows lists near-full stores (within the
  last ~10% of capacity, at least one slot) in amber or full stores in red
  with cleanup guidance (for example `Near full: Contacts 29/32 (3 left) -
  delete unused contacts`, up to two stores plus `+N more`). The Diagnostics
  Capacity card colours each near-full/full store row individually.
- **Diagnostics**: full-screen health view (firmware, build time, reset
  reason, uptime, internal heap, PSRAM, app/storage flash usage, battery
  percent and voltage or `not detected`, **Capacity** card with per-store
  counts and cleanup hints, task stack high-water marks). Battery
  telemetry is voltage-only from GPIO8; charging state is not reported. A
  reported battery at/below 15% shows `Low battery; GPIO8 ADC; charging
  unavailable` and the status-bar gauge/percent turn red; the warning does not
  appear when no plausible battery is detected. Refreshes while open; Back
  returns here.
- **Outbox**: live count (`Empty`, `1 queued`, `N queued`) and entry to the
  Outbox screen.
- **microSD Card**: mount state and free-space summary; opens the microSD
  menu (Section 7).
- **Password Manager**: also opens directly from the Home **Passwords**
  tile. Encrypted vault-tier entries (`data_passwords.json` under `K_vault`).
  The list screen shows saved entries; `+` creates an empty
  entry after naming it. Opening an entry starts in view mode, which shows its
  fields; the header check/edit icon enters edit mode to add typed fields
  (Email address, Username, Password, PIN code, Security question with
  question and answer, Other / Note), edit values, delete fields, rename or
  delete the entry. Tap **Done** to return to view mode. In view mode,
  long-press a field row (or its send icon) to type its value as HID keyboard
  input; the status line reports `Sent to keyboard (N chars)` or
  `No keyboard connected`. Only printable US-ASCII characters (plus newline,
  carriage return and tab) can be sent; a value containing other Unicode
  characters is refused with `Value has unsupported characters` before any
  keystroke is sent. HID output requires an unlocked vault and a connected
  keyboard sink: BLE HOGP over a bonded/encrypted link or the USB composite
  HID keyboard interface (both are sent when both are ready). Opening an
  entry, checking the status-bar clock or host indicator (Date & Time or
  Device & Hosts), and returning with **Back** reopens the same entry in the
  same view/edit state; the Authenticator entry behaves the same way.
  Locking wipes password data and any typed-text record from RAM; factory
  erase deletes saved entries as part of erasing internal storage. Capacity is
  16 entries: the list shows `Password Manager 15/16 (1 left) - delete unused
  entries` near full and `Password Manager full (16) - delete an entry first`
  at full, and the add modal shows `Full (16) - delete an entry first` instead
  of failing silently. An entry holds up to 8 fields; adding a ninth shows
  `Field limit reached (8)`.
  See `docs/PASSWORD_MANAGER_EXPLORATION.md` for implementation details and
  security limits (no secure element; typed plaintext leaves the encrypted
  boundary once sent to an operating-system keyboard target).
- **Authenticator**: also opens directly from the Home **Authenticator**
  tile. Encrypted vault-tier TOTP entries (`data_totp.json` under `K_vault`).
  The list shows each entry's name, issuer/account (when set), live
  TOTP code, remaining seconds and progress bar; codes update once per second
  from the device clock (if the clock is not set, the list and entry view
  show `------` and an explicit warning until the clock is set in Date & Time
  or synced by the Companion App). Tap `+` to add an entry by pasting an
  `otpauth://totp/...` URI or a Base32 secret (with an optional name); RFC 6238
  SHA1/SHA256/SHA512, 6/7/8 digits and 1–300 s periods are supported; HOTP and
  invalid Base32/URIs are rejected with clear errors. Tap an entry to view its
  live code and metadata, then the header edit icon to rename or delete it
  (similar to Password Manager). Entries can also be provisioned from the
  Companion App's **Authenticator** tab (URI, raw Base32 or QR code image).
  Locking wipes TOTP secrets from RAM and factory erase deletes the store;
  codes are shown on-screen like passwords, so guard against shoulder-surfing.
  Capacity is 16 entries; the list shows near-full (`Authenticator 15/16 (1
  left) - delete unused entries`) and full (`Authenticator full (16) - delete
  an entry first`) warnings with cleanup guidance, and the add modal reports
  `Authenticator full (16) - delete an entry first` when full. See
  `docs/TOTP_AUTHENTICATOR_EXPLORATION.md` for formats, protocol/security
  design and gaps (`OSM:TOTP:2` provisioning payloads use the independent
  per-host TOTP key).

### Security Key app

Open from the Home **Security Key** tile. The screen shows FIDO2 / U2F
credential-store status, capacity (`Stored credentials: N / 16 (M free)` and
discoverable count), host transports (BLE FIDO GATT `0xFFFD` and USB composite
FIDO HID when connected), the independent **FIDO PIN** state and the stored
credential list. The FIDO PIN is separate from the 6–12 digit device vault
PIN: use **Set PIN**/**Change PIN** here (masked fields via the on-screen
keyboard; changing requires the current FIDO PIN) or let a host configure it
through CTAP2 `clientPIN`. The FIDO PIN is at least 4 characters and at most
63 UTF-8 bytes. After 3 consecutive wrong FIDO PIN attempts host PIN
operations are blocked until the device is restarted; 8 wrong attempts in
total block the PIN until **Reset key** (or CTAP2 Reset) with confirmation.
A blank or shorter-than-4-character current PIN field is rejected locally as
an input error without consuming a retry; malformed host PIN-hash payloads are
rejected without consuming a retry, while a well-formed wrong PIN still
decrements retries normally. **Reset key** erases all stored FIDO credentials
and the FIDO PIN only; device data, contacts, Passwords, Authenticator and the
device vault PIN are untouched. If a reset cannot persist the credential
erase, the stored credentials and FIDO PIN/retry state remain intact so the
reset can be retried. Relying-party IDs in the reserved `u2f:` synthetic
namespace are refused with an invalid-parameter error.

**Store-format upgrade note:** firmware accepts only the current `OSMFIDO 2`
credential store with its mandatory counter file. Devices carrying credentials
from the old `OSMFIDO 1` prototype store are rejected without migration and
must have internal data erased and be re-provisioned after updating (for
example via the lock-screen **Erase and recover** path or a full erase). That
erases all internal OSM data, not only the FIDO credentials; microSD and eFuse
keys are untouched.

Each credential row shows the relying-party ID and name, user name/display
name (or a short user-ID fallback), and a **Resident** (discoverable) or
**Non-resident** badge. The trash button opens a confirmed per-credential
delete dialog identified by credential ID (not list position), so a host-side
credential change cannot redirect the delete. When a host sends CTAP2 MakeCredential/GetAssertion/
GetNextAssertion/Reset or U2F register/authenticate requests, an Approve/Cancel
prompt with RP ID (full value, smaller font for long IDs; bidi/format control
characters rejected), account and a 30 s countdown appears over the current
screen. Pairing and FIDO approval prompts never stack: a pairing request is
refused as busy while a FIDO prompt/request is pending, and a FIDO request is
denied while the host-pairing prompt is open. With a FIDO PIN set, if a GetAssertion matches multiple discoverable
credentials for a site, an on-device **Select account** picker lists the
matching accounts (Cancel returns operation denied; timeout returns the user
action timeout). Lock and erase cancel a pending request or picker, hide the
prompt, reset transport channels/reassembly and wipe FIDO RAM state (PIN,
tokens, credentials); locking stops BLE (removing BLE FIDO/HID and the OSM
transport); while locked, USB FIDO HID input is ignored with no response
(and FIDO state is reset) rather than answering locked CTAP commands. See
`docs/FIDO2_TOKEN_EXPLORATION.md` for protocol coverage, credential/storage
files (`data_fido.dat`, `data_fido_counters.dat`, `data_fido_pin.dat`),
counter-wear tradeoffs, security limits (software crypto, no secure
element/attestation, placeholder AAGUID) and transport notes.

### Settings tab

- **SECURITY** (shown when a PIN exists):
  - **Lock now** (red): immediately wipes vault plaintext/keys from RAM and
    shows the lock screen.
  - **Auto-lock**: cycles `5 min → 15 min → Off → 1 min → 5 min`. Auto-lock
    runs even while the display is off.
  - **Change PIN**: opens **Change Device PIN** with three masked fields on
    dedicated scrambled numeric keypads: current PIN, new 6–12 digit PIN and
    confirm new PIN. Local validation rejects invalid lengths or mismatched
    PINs; a wrong current PIN counts as a failed unlock and clears the fields
    (cooldown shows `Too many attempts. Wait Ns`). On success the modal closes
    and the Settings tab shows `PIN updated`. The existing vault key is
    rewrapped with a fresh salt/nonce at `max(96,000, stored iterations)`;
    vault data, identity, contacts, messages, hosts and the microSD mirror are
    unchanged. A failed save restores the old configuration atomically and
    shows `Could not change PIN` so it can be retried; an internal KDF error
    also shows `Could not change PIN` without counting as a wrong attempt.
- **DISPLAY**:
  - **Brightness** slider: 5–100%, default 65%. Dragging previews the change
    live; releasing persists it in `data_device.json`. The dim level scales
    with the selected active brightness.
  - **SCREEN TIMEOUT** row: two side-by-side buttons, **Dim after** and
    **Screen off**. Dim cycles 5/10/20/30 s and 1/2/5 min; Screen off cycles
    10/20/30 s and 1/2/5/10 min. Both are persisted in `data_device.json`
    (accepted range 100 ms to 24 h, off ≥ dim) and immediately drive the
    dim/off state machine and wake behavior; raising dim at or past the
    current off timeout automatically bumps off to the next valid preset. A
    save failure shows `Could not save timeout` and leaves the previous values.
    Device name and brightness saves likewise roll back with
    `Could not save device name` or restored brightness/slider values on a
    storage write failure. Factory erase resets both to 20 s / 60 s defaults.
- **TIME**:
  - **UTC offset**: the button shows the stored offset as `UTC+HH:MM` or
    `UTC-HH:MM` (for example `UTC-06:00`). Tapping opens **UTC Offset** with a
    `UTC+`/`UTC-` sign toggle, an `HH:MM` field on the numeric keyboard, a
    live preview (for example `UTC+05:45`) and the range
    `UTC-14:00` to `UTC+14:00`. Save validates the offset, persists it with the
    clock state and immediately refreshes the clock on every screen; invalid
    input shows `Invalid UTC offset` and a storage failure shows
    `Could not save UTC offset`, keeping the previous offset. Cancel discards
    edits. A paired Companion App's automatic `OSM:TIME` sync also updates the
    clock and UTC offset from the browser's timezone; factory erase resets the
    offset to `UTC+00:00`.
- **RESET** (shown when a PIN and unlocked vault exist):
  - **Erase all data** (red): opens the **Erase all device data?**
    confirmation. The warning states that erasing removes identity, PIN,
    contacts, messages, saved passwords, TOTP authenticator entries, hosts,
    queued envelopes and settings on this device
    and restarts to Setup; the microSD card is not erased and this cannot be
    undone. Cancel (`X`) closes the modal without changing anything; the red
    trash confirm button erases and restarts (on the desktop simulator the
    process exits cleanly).
  - Erasing requires the device to be unlocked with the vault ready, no
    firmware update active, and (when a battery is reported) more than 15%
    charge; otherwise the modal does not restart and shows **Could not erase
    device data.** or **Battery too low - connect power before erasing.**
    (exit an active update / connect power and retry). The lock-screen **Erase
    and recover** path is not battery-gated so a corrupt device stays
    recoverable. Erasing wipes internal flash storage/NVS (or the simulator's
    `osm_data.img`) and RAM vault data, restarts to fresh Setup with a new
    identity/PIN, and
    leaves burned eFuse keys (Secure Boot, flash encryption, HMAC_UP root) in
    place. The hardware-derived device ID stays the same on firmware; the
    desktop simulator generates a new random ID. Erase or format the microSD
    card separately from the **microSD Card** menu if it is leaving with the
    device. If storage/NVS erase is interrupted part-way, the device fails
    closed and a pending marker makes the next boot finish and verify the
    erase; if cleanup cannot complete, the device retries and restarts
    fail-closed (retry cleanup if power/erase fails again).

### Hosts tab

Lists paired hosts with status (`Active, Connected`, `Connected`,
`Offline`, or `Active, Offline`) and a capacity hint (`Paired hosts N/8. Tap
a host to make it active for sending.`). The hint refreshes in place after
pairing or unpairing, turns amber from 7/8 (`Paired hosts 7/8 (1 left) -
unpair unused hosts.`) and red at 8/8 (`Paired hosts full (8/8) - unpair
unused hosts first.`), where new pairing is refused. Tap a host row to make
it the **active host** used for new outbound
envelopes. Tap the red trash icon to unpair with a confirmation dialog. The
host you unpair is notified, and any remaining active host is selected
automatically.

## 7. microSD card (optional)

The card is optional at all times; the device runs normally without one.

- Existing FAT volumes are mounted at `/sdcard`; the device never
  auto-formats a card at boot.
- The card holds only an encrypted mirror of message history
  (`/sdcard/osm_messages.dat`, under the vault key). Internal LittleFS history
  is always kept as the source of truth. No identity private key, host token
  or plaintext is written to the card. Firmware updates do not use the card
  (streaming directly to the inactive OTA slot).
- On **Device & Hosts → Device → microSD Card**:
  - **Mount/Remount** mounts an existing FAT card and syncs current history
    to the encrypted mirror.
  - **Format card (FAT32)** is destructive: after the explicit erases-ALL
    confirmation it formats the card, shows step progress and syncs history.
    It does not touch internal contacts, keys, pairings or history.
  - **Eject safely** ensures the internal copy is current and unmounts the
    card.
- Missing, foreign, unformatted or corrupted cards fail closed to internal
  storage. A newer authenticated card mirror is copied back to internal
  storage when loaded. If internal message history is corrupt and the card
  holds a valid authenticated mirror, messages are recovered from the card and
  internal storage is repaired; with no valid mirror the vault fails closed to
  the lock-screen recovery path without overwriting files.
- The card is not a backup, import vault or transferable identity. A cloned or
  stolen card cannot be decrypted without that device's vault key.

## 8. Companion App

The Companion App is a static web app with no build step. It can run from
GitHub Pages (HTTPS) or locally through the bridge.

### Browser requirements

- **Real OSM hardware:** Chrome/Edge desktop or Android with Web Bluetooth,
  served over HTTPS or localhost.
- **Local simulator:** any Chromium browser via `./companion-app/run_local.py`.
- **USB composite:** desktop Chrome/Edge with Web Serial (`Pair USB`) on
  firmware booted into the USB-OTG composite mode (`303a:8053`); see
  `docs/USB_OTG_COMPOSITE.md` for dev one-shot activation and recovery.
- **Offline shell (PWA):** a web app manifest (`manifest.webmanifest`),
  icons and a service worker (`sw.js`) cache the versioned static shell after
  the first successful load, so the app can be installed/relaunched offline
  from HTTPS or `localhost`. Shell requests are network-first with a 3-second
  timeout before cache fallback, so a stalled connection still opens the
  cached shell. The manifest declares three icon entries (192 `any`, 512
  `any`, 512 `maskable`). Registration is best-effort: insecure contexts
  or blocked service workers simply run the app online. The cache contains
  only static shell assets; it never caches `localStorage`, pairing data,
  plaintext, simulator bridge `/api/*` calls, or firmware catalog/package
  downloads (`./firmware/...`), which still require network and verify
  SHA-256/SHA-512. A new shell version activates immediately and removes old
  shell caches; all URLs are relative for GitHub Pages project subpaths.
- Safari/iOS and Firefox lack Web Bluetooth; browsers lacking both Web
  Bluetooth and Web Serial show the compatibility banner and can still use
  simulators through the local bridge.
- No device tokens or keys are sent to any server.

### Local simulator mode

```bash
./dev up
# or:
./dev run --name Alice
./companion-app/run_local.py
```

Open `http://127.0.0.1:8787/`. The bridge lists running simulators; click
**Pair** and approve the prompt on the simulator's touch UI. The bridge binds
only `127.0.0.1`. Simulator state persists under `/tmp/osm-dev-$UID/devices/`
until reset, including `device_clock.json` (manual clock set and host
`OSM:TIME` sync offset/timezone) alongside `osm_data.img` and
`device_root.bin`.

### Queue, Send and Device tab

- **Queue:** ciphertext received from the OSM appears with recipient metadata
  and a Copy button; copy the canonical envelope. Items can be dismissed.
  Duplicate resends are deduplicated by message ID.
- **Send:** paste an `OSM:MSG:`/`OSM:KEY:` envelope or bare ciphertext (wrapped
  as `OSM:MSG:`); it queues locally while offline and clears on transport ACK.
- **Device tab:** shows firmware/build, reset reason, uptime, heap/PSRAM,
  app/storage flash, lock/display/brightness state, battery, microSD
  mounted/used/total/free, task stacks, **Refresh**, and the **Firmware
  update** card. Diagnostics are queried automatically after authentication.
- Top bar: battery chip (when battery telemetry is present) and a green
  microSD chip when the selected device has a mounted card.
- **Authenticator tab:** paste an `otpauth://totp/...` URI or a raw Base32
  secret (optional entry name, issuer, account, algorithm SHA1/SHA256/SHA512,
  digits 6/7/8, period 1–300 s; defaults SHA1/6/30), or pick/drop/paste a QR
  code image. The parsed entry previews name, issuer, account, algorithm,
  digits, period and a masked secret. **Send to OSM device** requires a paired
  connected device; the secret is AES-256-GCM encrypted with the independent
  per-host TOTP key and sent as `OSM:TOTP:2:...`. The device replies `OSM:TOTP_OK:<id>` or
  a clear error (unauthenticated, invalid entry, full, storage, or handler-level
  locked); locked devices are unreachable until unlocked and reconnected. The secret is not
  saved in browser storage.
- **Local storage:** browser `localStorage` stores the host identity, paired
  device records/tokens, queued ciphertext with recipient names, pending
  outbound envelopes and the last diagnostics snapshot. Clearing site data
  loses local host pairing state and queues; the device keeps its host record
  until removed on-device or re-paired. The PWA service-worker cache stores
  only the versioned static shell assets, so offline launch restores the UI
  and locally queued data without making pairing data or firmware packages
  available offline.

## 9. Signed firmware updates

Firmware updates are uploaded from the Companion App and always require
physical confirmation on the OSM touchscreen. No microSD card is required.

### What the package is

A `.osmfw` file is a 256-byte signed header plus the raw ESP32-S3 app image.
The header carries magic/version, image size, minimum security version,
flags, board ID, version string, build string, image SHA-512, reserved bytes
and a 64-byte Ed25519 signature over `SHA-512(header[0:192] || image)`.
Development builds trust the checked-in development public key; production
builds trust only the production public key table (multi-key bridge releases
allow key rotation without changing the package header). Use a package built
for your device type: production firmware rejects development-signed packages,
and development firmware rejects packages signed by an untrusted key.
Owner-built firmware with its own update trust table reports
`update_key: "custom"` and accepts only packages signed by its configured
keys; use **Choose file** rather than the public catalog for those builds (see
[`OWNERSHIP.md`](OWNERSHIP.md)).

### Update flow

1. In the Companion App Device tab, select a local `.osmfw` or tap **Check
   latest** to load the stable release catalog generated from GitHub Releases.
   For the device's board and update-key type, the card lists every available
   stable release (newest first, with version/build/date and size); the latest
   is selected by default and you can choose an earlier stable release from
   the dropdown before **Use latest**/**Use selected**. The package is
   downloaded same-origin and its catalog SHA-256 is verified before the
   browser checks the header and image SHA-512. Unreleased master builds,
   drafts and prereleases are not listed; local/owner-signed builds use
   **Choose file**.
2. Resolve any blockers shown in the card: device locked, board mismatch,
  OTA unsupported, or another update in progress.
3. Tap **Install firmware update**. The app sends `OSM:FW_BEGIN` with the
   header only and shows **Waiting for approval**.
4. On the OSM screen, verify the host, version, build, board and size in the
   **Firmware Update** prompt and tap **Install** (or **Cancel**). Approval
   refreshes battery telemetry; if a reported battery is at/below 15% the
   device refuses with **Battery too low (N%). Connect power before updating.**
   (`FW_ERROR:low_battery`) without opening a slot write. During a transfer the
   device re-checks battery every ~2 s and aborts the inactive-slot write with
   the same error if a reported battery drops to 15% or below; retry after
   connecting power. A missing battery does not block updates.
5. The device shows progress stages: **Preparing** the inactive slot,
   **Receiving update...** with whole-kilobyte received/total progress
   (e.g. `1126 KB of 1367 KB`) and cumulative durable ACKs for the binary
   firmware stream, **Verifying update...**, then **Installing update...** and
   **Update installed**. The Companion App shows the same whole-KB progress
   while sending.
6. The device verifies image SHA-512, Ed25519 signature (against its trusted
   key table), board, version, security version and ESP app descriptor while
   streaming bytes directly into the inactive A/B OTA slot. It validates the
   written image (`esp_ota_end`), selects the slot only after validation, and
   reboots after 1.5 s. If the new app fails to confirm a healthy
   storage/root-key/lock initialization, the bootloader rolls back to the
   previous slot.
7. On firmware, production builds also enforce eFuse anti-rollback tied to
   `SECURITY_VERSION`; packages with a lower security version are rejected.

If the user denies, connection drops, the prompt/receive timeout fires
(120 s prompt, 30 s receive-inactivity wait, 15 min total transfer limit) or
any stream/frame/flash/verification step fails, the open inactive-slot write is aborted
and the current firmware remains selected. Invalid or test packages can consume flash write cycles in the
inactive slot only; the running slot is never modified.

During an update the device requests a faster BLE connection interval
(7.5 ms) and prefers LE 2M PHY when the phone/computer supports it, then
returns to the 80-120 ms low-power interval after a failure, cancellation or
lock. Modern BLE 4.2+/5 hardware with Data Length Extension or 2M PHY
transfers a full image quickly; older BLE 4.0 adapters fall back to 1M PHY.
On the 0.6.2 release snapshot bench run, full signed transfers of the 1,648,592 B dev
image took 277.7 s and 279.9 s (~5.9 KB/s; full two-way OTA test 701.34 s
/ 11:41), still within the 15-minute limit. Progress and percentages stay
visible on both the OSM screen and the
Companion App; keep the device powered and nearby until **Update installed**
appears.

### Update errors and denials

| Message | Meaning |
|---|---|
| `FW_DENIED:locked` | Unlock the device first |
| `FW_DENIED:busy` | Another update is already active |
| `FW_DENIED:board` | Package was built for a different board |
| `FW_DENIED:security` | Package security version is lower than the device requires |
| `FW_DENIED:size` | Image is too small or larger than the OTA slot |
| `FW_DENIED:format` | Malformed header, metadata, flags or reserved bytes |
| `FW_DENIED:unsupported` | No inactive OTA slot available |
| `FW_DENIED:user` / `cancelled` | User denied or cancelled on the device |
| `FW_ERROR:hash_mismatch` | Received image does not match the signed hash |
| `FW_ERROR:bad_signature` | Signature is not valid for any trusted update key |
| `FW_ERROR:bad_image` | Not an ESP app image, descriptor mismatch, or incomplete |
| `FW_ERROR:bad_frame` | Binary stream frame length/offset/window ordering rejected |
| `FW_ERROR:ota_failed` | Flash begin/write/finish/commit failure on the device |
| `FW_ERROR:low_battery` | Reported battery at/below 15% at approval or during transfer; connect power and retry |
| `FW_ERROR:locked` | Device locked during a prompt/transfer; update aborted |
| `FW_ERROR:timeout` / `disconnected` / `aborted` | Transfer interrupted (including the 15-minute total transfer limit or 30 s receive-inactivity wait); current firmware stays bootable |
| `FW_ERROR:not_receiving` | Stream frame sent while no approved transfer is open |
| `FW_ERROR:unknown` | Unknown/unrecognized firmware command |

Production key handling, bridge-release rotation and eFuse provisioning are
in [`PRODUCTION_PROVISIONING.md`](PRODUCTION_PROVISIONING.md). Never burn
eFuses on a development board.

## 10. Locked and stolen-device behavior

### When locked

- The device boots locked whenever a PIN exists, and **Lock now**/auto-lock
  locks it immediately.
- Locking wipes vault plaintext, identity private key, contacts, messages,
  outbox and pending keys from RAM, clears input fields and hides modals, and
  stops the host transports: BLE is shut down (no advertising or connections)
  and the OSM USB CDC protocol is disabled (the dev composite keeps the debug
  console mux only and discards complete binary OSM frames; production drains
  CDC input while locked). USB HID/FIDO remain enumerated, but FIDO HID
  requests get no response and HID keyboard output is refused while locked.
  The microSD card is unmounted and its SDMMC host deinitialized (the card rail
  has no controllable power switch); unlocking remounts it if it was mounted
  before locking, while an explicitly ejected card stays unmounted. On the
  desktop simulator the TCP listener closes while locked.
- The lock screen shows clock/date, `Locked - connections off`, the numeric
  PIN field, error/cooldown line and attempt warning. Older firmware could
  buffer ciphertext in a legacy locked inbox; if such entries exist on an
  upgraded device, the lock screen still shows their count and near-full/full
  guidance (29/32, 32/32) until unlock processes them. New inbound envelopes
  are not accepted while locked.
- The Companion App disconnects when the device locks and keeps its queued
  envelopes locally. Unlock the device, then reconnect/pair again; a legacy
  locked-inbox item is processed on unlock. The lock screen hides
  host/contact/message UI.
- An in-progress firmware update is aborted on lock (`FW_ERROR:locked` when
  the connection is still up, then transport shutdown); firmware update
  messages, pairing and all other envelopes are ignored while locked. The
  clock is not synced while locked; the device clock keeps running from its
  RTC/NVS state.
- If the screen is off while locked, only touch wake, the display/touch
  low-power wake path, clock/timekeeping and housekeeping remain active; touch
  taps wake the screen (the wake touch is consumed).
- Wrong PIN attempts are rate-limited by the persisted failure counter and
  doubling cooldown. The lock screen displays the persisted attempt warning
  after 1-4 failures and a live one-second cooldown countdown from the moment
  a cooldown is active, including immediately after boot before any attempt.
  The countdown stays visible while typing and clears on expiry, after which
  the warning names the failure count and next cooldown; a successful unlock
  clears both. Power-cycling does not reset the counter or cooldown.

### At rest and device theft

- On production hardware the device root is a non-exportable ESP32-S3 eFuse
  HMAC_UP key; vault files and the device-tier files are additionally
  authenticated-encrypted (`OSM2` chunks under keys derived from that root
  and the PIN), and production enables Secure Boot v2, flash encryption and
  anti-rollback. ROM download/JTAG lockdown is a provisioning choice described
  in [`PRODUCTION_PROVISIONING.md`](PRODUCTION_PROVISIONING.md).
- **Development boards are not theft-resistant:** they burn no fuses and use
  a software NVS root key. Treat them as test hardware only.
- There is no remote wipe, secure element or battery-backed tamper mesh. If a
  device is lost or stolen, treat it as compromised: rotate contacts/keys,
  unpair it from your Companion App and change how you exchange ciphertext.
  On-device **Erase all data** requires the unlocked device and confirmation,
  so it cannot revoke a lost/stolen device remotely. Corrupt lock/storage can
  be wiped from the lock screen via **Erase and recover** only after explicit
  confirmation; this is a fail-closed recovery path, not a PIN bypass.
- Before selling, transferring, returning or retiring the device, unlock it
  and run **Device & Hosts → Settings → RESET → Erase all data** (confirm).
  It erases internal identity/PIN/vault/contacts/messages/hosts/queued
  envelopes/settings and restarts to Setup; it cannot be undone. Burned
  eFuse keys (HMAC_UP root, Secure Boot, flash encryption) are one-way and
  remain, so on a factory-provisioned production unit this is a data erase,
  not a vendor-root removal. Erase or format the microSD card separately
  from the **microSD Card** menu, or destroy the card. If the unit is
  locked or theft-compromised on a production-locked device, recovery still
  requires authorized rework/signed service firmware.
- A removed microSD card is useless on another device without that device's
  vault key, but the card is not an independent encrypted backup.

## 11. Diagnostics and troubleshooting

### Diagnostics

- **On device:** **Device & Hosts → Device → Diagnostics**. Shows firmware
  version/build ID, build time, reset reason, uptime, free/min/total internal
  heap, PSRAM, app/storage flash usage, battery percent/voltage (or `Battery:
  not detected`; note `GPIO8 ADC; charging state unavailable`, or `Low
  battery; GPIO8 ADC; charging unavailable` at <=15%), a **Capacity** card
  with all eight counts plus per-row cleanup hints/warnings, and per-task
  minimum free stack. Device diagnostics JSON (`OSM:DIAG`) also carries
  `crash_count`, `crash_limit` (3), `safe_mode` from the persistent boot
  guard, and `screen_dim_ms`/`screen_off_ms` (along with `screen`, `brightness`
  and `screen_level`).
- **In Companion App:** Device tab snapshot and **Refresh** button. Requires an
  unlocked, connected device; locked devices stop their host transports.

### Common issues

| Symptom | What to check |
|---|---|
| Screen is black/unresponsive | Tap once to wake (the display enters panel sleep and touch Smart Wake while off); verify brightness is not at minimum, check the persisted Screen timeout setting in **Settings → SCREEN TIMEOUT**, check battery, and inspect Diagnostics after unlocking the OSM device and reconnecting the Companion App |
| Pairing prompt does not appear | Device may be locked or its screen off with transports stopped (unlock first, then reconnect), a firmware update may be active, or the 8-host limit may be full |
| Browser cannot pair over Bluetooth | Use Chrome/Edge over HTTPS or localhost; Safari/Firefox lack Web Bluetooth. For simulators use `./companion-app/run_local.py` |
| Outbox count does not clear | The target host is offline or not connected. Open **Outbox** to see the target host and `Queued`/`Sent, waiting for ACK` state; reconnect that host or drop the envelope. Selecting another active host only affects new/unassigned envelopes |
| Key exchange stays pending | Resend the key on the Key Exchange screen; ensure the Companion App queue delivered your `OSM:KEY`, then paste the peer's key and assign it on **Assign Key**. Pending keys re-queue after pairing/reconnect/unlock |
| Nearby exchange shows no devices / times out / fails | Unlock both devices, keep them within a few metres, close keyboards/modals/pairing or FIDO prompts, and make sure no firmware update is active. Scanning stops after 30 s and the approval prompt after 30 s; tap **Scan again** or retry. A packed connection table (4 BLE connections) or radio unavailable reports `Could not connect`/`Bluetooth unavailable`; disconnect unused hosts. Self/malformed responses, denies, busy rejection, requester disconnect, and storage failures add no contact; clear space/retry. The responder must tap **Approve** on the **Nearby Contact Request** prompt, then both screens should show the same six-digit code; if the codes differ, delete the contact |
| Wrong PIN / cooldown message | Wait for the displayed live countdown; the warning shows failures remaining before lockout, the countdown is shown immediately at boot while a persisted cooldown is active, and keeping it visible while typing never changes the counter. Cycling power does not clear it. Five wrong attempts trigger 30 s, doubling up to 5 min; a successful unlock clears the counter. A blank or partial PIN shows `Enter 6-12 digits` without consuming an attempt |
| Message says `Could not encrypt message` | The contact has no valid public key (for example a legacy/corrupt record). Re-establish the contact key exchange and assign the peer key; the draft stays in the reply field and nothing is saved or queued |
| Near-full or full capacity warning | Check **Device & Hosts → Device → CAPACITY** or **Diagnostics → Capacity** for counts and cleanup guidance. Delete contacts/messages/entries, assign or dismiss pending keys, connect a host or drop outbox envelopes, unpair unused hosts, or unlock to process any legacy locked-inbox entries; at full, the add/send action is rejected with guidance |
| Change PIN fails | Verify the current PIN (wrong current entries count as failed unlocks and obey cooldown); use a 6–12 digit new PIN and confirm it. `Could not change PIN` means the save failed (the old configuration was restored) or an internal KDF error occurred without counting an attempt; `Storage error - try again` means the lock-config write failed and is retried before the next attempt; retry |
| Unlock shows `Storage error - try again` | The lock-config write recording/clearing failures failed. The device keeps the prior failure/cooldown state and refuses PIN verification until the pending save succeeds; retry when storage is writable. A clean unlock with no failure streak does not rewrite the lock file |
| Contact delete shows `Delete failed` | Storage could not persist message/outbox/contact deletion. The contact is kept or restored and dependent entries reload; free storage or retry |
| Outbox entry stays queued after web-app delivery | The Companion App acknowledges device→browser envelopes only after saving them to local storage. A full/unavailable browser storage or a closed tab withholds the ACK; free browser storage, reconnect, and the device re-sends on HELLO |
| Forgot PIN | No PIN recovery from the UI or lock screen: normal on-device **Erase all data** requires unlock. Flashing an app image alone preserves internal storage; a full chip erase (`./dev firmware erase --yes` on dev hardware) or authorized rework/erase removes it. The microSD card is not an identity backup |
| Lock screen shows `Storage data damaged - recovery required` | Lock/vault integrity failed. Tap **Erase and recover** and confirm to wipe internal storage/NVS and restart to Setup; microSD and one-way eFuse keys are untouched. This is not a PIN bypass; it erases the vault |
| Device shows **Safe mode** on startup | Startup reset abnormally 3 times in a row. Tap **Retry boot** (clears the crash streak, preserves data) or confirmed **Erase all data** (wipes to Setup; microSD/eFuse untouched). Repeated hangs can be diagnosed from `CMD:DIAG`/reset reason on dev builds |
| Erase all data missing or fails | The RESET section appears only when a PIN and ready vault exist; unlock the device, exit any active firmware update, and if it says **Battery too low** connect power and wait for charge, then retry **Settings → RESET → Erase all data**. Cancel leaves everything untouched; confirm restarts to Setup (desktop simulator exits). Precheck/remove failures show an error with storage usable; an interrupted flash erase reboots and finishes on next boot via the NVS marker |
| microSD format fails | A usable card must be inserted; internal history and contacts are unaffected. Check the card and retry Format card, or eject and run on internal storage |
| Firmware update fails | Verify the device is unlocked, board matches, package comes from the signed catalog/release, and the device stays nearby. See the error table in Section 9; the current firmware remains bootable |
| Device appears stuck on a black screen while updating | Wait; the device reboots after install. On desktop/simulator, restart the simulator process if needed; check `fw_update_test`/`Diagnostics` logs |

## 12. Defaults and limits

| Setting | Default / limit |
|---|---|
| PIN | 6–12 numeric digits; changeable from Settings with current-PIN verification; no recovery |
| Unlock cooldown | 30 s after 5 failures, doubling to 5 min max; persisted across reboot; attempt warning and live countdown shown on the lock screen |
| Auto-lock | 5 min default; cycle 5 → 15 → Off → 1 min; runs while display is off |
| Brightness | 5–100%, default 65%, persisted |
| Screen timeouts | Dim default 20 s (presets 5/10/20/30 s, 1/2/5 min); screen off default 60 s (presets 10/20/30 s, 1/2/5/10 min); persisted, off ≥ dim, raising dim bumps off; reset to defaults on erase |
| Paired hosts | Up to 8 |
| Contacts / messages | Up to 32 contacts / 256 messages |
| Nearby exchange | BLE 0xFE10/0xFE11 fixed 104-byte frames; 30 s scan (up to 12 listed candidates), 30 s responder approval prompt, success result stays until OK (failure auto-dismiss 10 s), ~36 s initiator response wait, 250 ms read polling; TOFU approval with a six-digit code derived from both public keys; only OK/EXISTS carry identity, all rejection statuses are status+nonce only; established duplicate keys return EXISTS (matched-existing copy) and name collisions are suffixed ` (2)`, ` (3)`, …; uses an extra BLE connection within the 4-connection limit |
| Outbox / legacy locked inbox | Up to 32 queued envelopes / 32-entry legacy unlocked-on-upgrade queue (no new entries while locked) |
| Pending keys | Up to 8 |
| Password Manager / Authenticator | Up to 16 entries each; near-full/full warnings in list and add flows |
| Capacity visibility | Device and Diagnostics count all stores, warn within the last ~10% (min 1 slot) or at full, and show cleanup guidance |
| Firmware package | 256-byte header + raw app image, <= OTA slot size of the 16 MB ES3C35P layout (two 2 MB slots for dev and production builds, `0x200000` each) |
| Update timing | 120 s prompt timeout, 30 s receive timeout, 15 min absolute transfer budget, binary stream (BLE up to 244 B/8 KiB window, USB/TCP 1 KiB/32 KiB window), 1.5 s reboot delay |
| microSD | Optional FAT32 card; internal LittleFS remains authoritative; not a backup; erased only via microSD menu/Format card |
| Erase all data | Settings RESET section action (unlocked + vault ready, no update active); erases internal storage/NVS, restarts to Setup; leaves microSD and one-way eFuse keys |
| Dev signing key | Checked-in development key only; production rejects dev-signed packages |
