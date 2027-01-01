# Password Manager Exploration (Feature Branch)

Status: implemented on the shared simulator and ESP32-S3 firmware. Firmware
HID output uses real BLE HOGP (NimBLE HID service `0x1812`, encrypted/bonded
links) and/or the USB-OTG composite HID keyboard interface; see
[`USB_OTG_COMPOSITE.md`](USB_OTG_COMPOSITE.md). The 0.6.2 release snapshot dev
firmware image (build `cce3857-dirty`) is 1,648,592 B (`0x1927d0`, `0x6d830` B =
448,560 B / ~21.4% free in each 2 MB ES3C35P OTA slot); recorded 0.6.2 validation
results are historical release snapshots and appear below.

## 1. Data model and encrypted storage

- Files: `osm/src/data/passwords.c/.h`; state in `app_state_t` (`passwords`,
  `password_count`, `next_password_id`).
- Limits: `MAX_PM_ENTRIES=16`, `MAX_PM_FIELDS=8`, `MAX_PM_TITLE_LEN=48`,
  `MAX_PM_LABEL_LEN=64`, `MAX_PM_VALUE_LEN=128`.
- Entry: `{ id, title, fields[] }`; each field is `{ type, label, value }`.
  Types (`pm_field_type_t`): `Email address`, `Username`, `Password`,
  `PIN code`, `Security question` (question stored in `label`, answer in
  `value`), `Other / Note`. New entries start with zero fields.
- Persistence: `data_passwords.json` in `SEC_TIER_VAULT` via
  `secure_storage_write()/read()` (`OSM2` chunked XSalsa20-Poly1305 under
  `K_vault`, salt per file, authenticated length, atomic temp+rename).
  Storage filename is not secret; contents and lengths are encrypted.
- Serialization: strict fixed-schema JSON (`version: 1`, `entries`, `fields`)
  with JSON escaping. The parser rejects truncated data, trailing bytes,
  unknown/missing keys, out-of-range types, duplicate IDs, oversized values
  and control characters; any failure clears RAM and returns `false`.
- Fail-closed integration: `app_load_vault()` loads `passwords_load()` as part
  of vault unlock; failure sets `storage_corrupt`/`storage_error`, locks the
  vault key and leaves the UI on the lock screen with existing **Erase and
  recover** recovery. `data_passwords.json` is included in the
  identity-missing vault-data check.
- Writes: every create/rename/delete/field edit saves immediately and returns
  success/failure; failed saves roll back RAM from the last persisted file and
  set `storage_error` (plus `storage_full` on `LFS_ERR_NOSPC`). Heap buffers
  are wiped with `secure_storage_free()`/`crypto_wipe()`.
- Lock / erase: `app_clear_vault()` wipes all PM entries and fake HID records;
  `app_lock_device()`, unlock reload, deinit and factory (`app_erase_impl`)
  already route through it. `app_clear_ui_sensitive()` refreshes/wipes both PM
  screens (`ui_wipe_text_tree`, modal close/hide, modal input wipe), and the
  existing factory erase removes LittleFS + NVS (microSD is not used for PM
  data). No titles/values are logged; debug `CMD:PM_STATE` reports counts only.

## 2. UI flow and widget names

Navigation: **Home → Passwords** tile, or
**Contacts → Device & Hosts → Device tab → Password Manager**
(`password_manager_btn`), matching the existing Device/Settings/Outbox/SD rows.
New screens `SCR_PASSWORDS` (list) and `SCR_PM_ENTRY` (detail) share the
existing status bar, header/back button, modals and 320x480 touch keyboard.
Back from the list returns to Home (or Device & Hosts when opened there).

- List (`scr_passwords.c`): header `Password Manager` + back + `+`
  (`pm_add_entry_btn`); scrollable `pm_list`; empty state `pm_empty`; entry rows
  `pm_entry_row:<id>` with `pm_entry_title:<id>`, `pm_entry_meta:<id>`.
  New-entry modal: `pm_new_title_input`, `pm_new_title_error`,
  `pm_new_cancel_btn`, `pm_new_save_btn`.
- Entry view (`scr_pm_entry.c`): header edit icon `pm_edit_btn`; status/hint
  line `pm_send_status`; title card `pm_entry_card` with `pm_entry_title`,
  `pm_entry_meta`; empty hint `pm_view_empty`; field rows
  `pm_field_row:<idx>` with `pm_field_type:<idx>`, `pm_field_value:<idx>`,
  optional `pm_field_question:<idx>` for security questions, and a send
  affordance `pm_field_send:<idx>`. **Long-press** either the row or the send
  affordance triggers HID send (view mode only). Result text appears in
  `pm_send_status`: `Sent to keyboard (N chars)`, `No keyboard connected`,
  `Field is empty`, etc.
- Entry edit mode (`pm_edit_btn` → `pm_done_btn` replaces edit in the header):
  `pm_add_field_btn`, title-card `pm_rename_entry_btn` and
  `pm_delete_entry_btn`; `pm_edit_field_row:<idx>` with
  `pm_edit_field_type:<idx>`, `pm_edit_field_value:<idx>`,
  `pm_edit_field_question:<idx>`, `pm_field_edit:<idx>`,
  `pm_field_delete:<idx>`, and empty hint `pm_edit_empty`.
  - Add field type picker: `pm_type_email_btn`, `pm_type_username_btn`,
    `pm_type_password_btn`, `pm_type_pin_btn`,
    `pm_type_security_question_btn`, `pm_type_note_btn`, `pm_type_cancel_btn`.
  - Field editor modal (fits above the 208 px keyboard; two inputs for a
    security question): `pm_field_question_input`, `pm_field_value_input`,
    `pm_field_error`, `pm_field_cancel_btn`, `pm_field_save_btn`.
    Password/PIN/security-answer inputs use LVGL password mode.
  - Rename modal: `pm_rename_input`, `pm_rename_error`,
    `pm_rename_cancel_btn`, `pm_rename_save_btn`.
  - Delete-entry confirmation: `pm_delete_prompt`, `pm_delete_cancel_btn`,
    `pm_delete_confirm_btn`.
  - All textareas use the existing `ui_textarea_create()` +
    `ui_textarea_attach()` keyboard convention; edits persist on each modal
    save/add/delete, `Done` returns to view mode, and `Back` returns to the list.
- New debug/introspection hooks (desktop `!OSM_MCU_BUILD` only):
  `CMD:HID_STATE` (`available=,sink=,count=,typed_b64=,len=`),
  `CMD:HID_CONNECT:0|1`, `CMD:HID_RESET`, `CMD:PM_STATE`
  (`entries=,fields=,locked=,vault=`), `CMD:PM_RAM_CONTAINS:<b64url>`
  (checks whether a fragment still exists in the RAM array after edit/delete
  secure wiping). Both simulator and firmware HID paths validate the full
  string before typing: printable US-ASCII plus `\n`/`\r`/`\t` is accepted,
  any other byte returns `HAL_HID_ERR_UNSUPPORTED` and the UI shows
  `Value has unsupported characters` with no partial keystrokes. Password
  entries/fields are replaced through a wipe-before-copy helper and removed
  slots are zeroed with `crypto_wipe`. `OSM_SIM_HID=0` starts the simulator
  with no fake keyboard attached.

## 3. HID keyboard HAL

- Interface: `osm/src/hal/hal_hid.h` — `hal_hid_init()`,
  `hal_hid_available()`, `hal_hid_sink_name()`,
  `hal_hid_type_text(const char *text)` returning `hal_hid_result_t`
  (`OK`, `NO_SINK`, `ERR_EMPTY`, `ERR_TOO_LONG`, `ERR_IO`, `ERR_UNSUPPORTED`),
  `hal_hid_clear_recorded()`; desktop-only simulator hooks under
  `!OSM_MCU_BUILD`.
- Simulator backend (`osm/src/hal/hal_hid_sim.c`): fake sink records the exact
  concatenated typed text (512-byte buffer), send count and availability;
  default available, `OSM_SIM_HID=0` starts disconnected, debug commands
  toggle/query/reset it. The record is wiped on lock/erase/teardown.
- Firmware backends (`firmware/main/hal_hid_esp.c`,
  `firmware/main/ble_services.c`, `firmware/main/usb_composite.c`): selects
  USB composite HID first when mounted/ready, otherwise BLE HOGP when a
  bonded/encrypted connected host has subscribed to the boot or report input
  report; returns `NO_SINK` when neither is connected. ASCII maps to US-layout
  HID usage + shift; Caps Lock state is read from the host LED output report
  per backend. `CMD:HID_STATE` reports available/sink/caps/secure BLE peers.
- UI gating: `scr_pm_entry.c:send_field_by_index()` requires unlocked vault,
  vault-ready, view mode, non-empty value and `hal_hid_available()`; it never
  logs values and requires an explicit long-press per field. `app_clear_vault()`
  calls `hal_hid_clear_recorded()`.

## 4. Firmware feasibility / plan

### Bluetooth LE HID over NimBLE (HOGP)

Feasible on the ESP32-S3; NimBLE is already the peripheral stack and supports
multiple GATT services and up to 4 connections. Proposed seam: implement
`hal_hid_esp.c` on top of a new `hid_ble.c` component behind a Kconfig flag
(default off), leaving `transport_ble_nimble.c` and the `0xFE00` OSM service
unchanged.

- GATT: add HID Service `0x1812` alongside OSM `0xFE00`: HID Information
  `0x2A4A` (read), Report Map `0x2A4B` (read, standard boot keyboard report
  descriptor: 8-byte input `[modifiers, reserved, key1..key6]`, 1-byte LED
  output), HID Control Point `0x2A4C` (write), Protocol Mode `0x2A4E`,
  Boot Keyboard Input Report `0x2A22` (read/notify), Boot Keyboard Output
  Report `0x2A32` (read/write), Report `0x2A4D` with Report Reference `0x2908`.
- Pairing/security: enabling HID usually requires an encrypted/bonded link.
  Configure NimBLE Security Manager with bonding and LE Secure Connections
  (prefer passkey/display or numeric comparison if UI can display it; Just
  Works is weaker), persist bonds in NVS (`CONFIG_BT_NIMBLE_MAX_BONDS`,
  bond/CCCD storage), and keep HID pairing **separate** from OSM host pairing:
  the device's OSM host tokens do not authenticate an OS keyboard bond.
- Availability (implemented): `hal_hid_available()` returns true when the USB
  composite HID keyboard is mounted/ready or when a BLE host is connected on
  an encrypted bonded link with the HID input report CCCD `0x2902` enabled. `hal_hid_type_text()` maps ASCII (US layout first) to HID
  usage codes/modifier reports, sends key-down/key-up notification pairs with
  short inter-key delays through the app/transport queue, and handles
  caps-lock/num-lock or LED output if desired. Long values (≤127 chars) take a
  few seconds; UI feedback already reports completion/char count.
- Risks/validation: custom HID descriptor correctness (needs real OS pairing
  on Windows/Linux/macOS/Android), advertising appearance/name coexistence
  with OSM, GATT registration failures, connection interval/update conflicts,
  bond storage size/erase behavior (factory erase wipes NVS, but host OS may
  cache the bond), and radio contention with OSM messaging/updates. Hardware
  validation is required and not done in this exploration.

### USB HID over ESP32-S3 USB-OTG

Feasible in hardware but conflicts with the current developer workflow:

- The ESP32-S3 has one USB PHY on GPIO19/GPIO20 shared by the native
  USB-Serial/JTAG controller and the USB-OTG peripheral, so they time-share
  rather than run simultaneously.
- Implemented: TinyUSB (`esp_tinyusb` 2.4.0 / tinyusb 0.21.0) composite with
  CDC-ACM OSM protocol, HID keyboard and FIDO HID (`303a:8053`), custom
  descriptors and callbacks in `firmware/main/usb_composite.c`, and one-shot
  NVS mode control in `firmware/main/usb_mode.c`. Dev builds keep
  USB-Serial/JTAG by default and enter composite mode via a one-shot flag with
  inactivity-timeout/reset recovery; production defaults to composite. The
  keyboard HAL selects USB HID when ready and falls back to BLE HOGP.
- Implemented as a TinyUSB composite (`esp_tinyusb`): CDC-ACM OSM protocol,
  HID keyboard and FIDO HID share `303a:8053`. Dev firmware keeps
  USB-Serial/JTAG as default and enters the composite via a one-shot NVS flag
  with timeout/reset recovery; production boots composite by default. Keyboard
  output uses the same ASCII→HID mapping and `hal_hid.h` result semantics.
  See [`USB_OTG_COMPOSITE.md`](USB_OTG_COMPOSITE.md) for activation and
  recovery.

## 5. Security limitations

- **No secure element / tamper hardware**: password-manager confidentiality
  rests on the existing `OSM2` encryption, `K_vault` wrapped by the PIN KDF and
  device root (dev NVS `osmdev/root`; production eFuse `HMAC_UP`). A stolen
  powered/unlocked device or extracted PIN/root can disclose entries; invasive
  attacks and firmware compromise are out of scope. The PIN is still the
  primary online attacker barrier.
- **HID output gating**: only after vault unlock + vault ready, only on an
  explicit long-press in view mode, no auto-send/clipboard/autofill, and the
  simulator record is cleared on lock. There is no per-entry re-authentication
  or secure-element HID interlock.
- **Keystrokes leave the encrypted boundary**: once sent to a paired OS
  keyboard/HID host, plaintext is subject to OS keylogging, autocomplete,
  clipboard history, shell history, screen capture and focus mistakes. OSM's
  host pairing token is unrelated to OS HID pairing; anyone who can pair the
  device as a keyboard (or has physical USB access in a USB-HID build) can
  receive typed secrets while unlocked. US-layout only unless layouts are added.
- **On-device display**: view mode displays stored values (required to view
  fields); shoulder-surfing risk is accepted. Edit modal inputs for password/
  PIN/answer are masked with LVGL password mode. LVGL label/textarea buffers
  are wiped on lock/modal close/rebuild, but RAM contents outside those buffers
  are not protected from physical memory extraction.
- **Simulator debug hooks**: `CMD:HID_STATE` intentionally returns typed text
  base64url-encoded so touch tests can verify exact output; it is desktop
  `!OSM_MCU_BUILD` test-only and absent from firmware. Do not deploy simulator
  debug commands in production tooling.

## 6. Validation performed

- `./dev test standard --no-build` (final 0.6.2): passed all 12 groups —
  tooling 25 (5.35 s), Node 47 (0.5 s), bridge 7 (2.58 s), builtin 100 + 33
  screenshots (4.8 s), touch 62 (194.81 s), storage 20 (21.97 s),
  firmware_update 14 (23.56 s), fuzz 5 (14.74 s), FIDO2 29 (31.89 s), E2E 20
  (26.39 s), webui 20.5 s (18 UI flows + 7 TOTP/QR flows + `pwa-webui`),
  authsite 3 (2.83 s).
- Touch suites (62 tests in 194.81 s) include password-manager UI/data coverage
  (6 tests: `ui_password_manager_test.py` 4, `password_manager_data_test.py`
  2): entry
  create/rename/delete, all six field types, add/edit/delete fields, modal
  validation/cancel, view/edit mode transitions, persistence across process
  reload, long-press row + send affordance HID typing with exact decoded text,
  `No keyboard connected` feedback with no record, reconnect, `OSM_SIM_HID=0`
  disconnected start, lock RAM/HID wipe plus lock-with-modal/input label wipe
  and swipe-Home inactive-label cleanup, ciphertext-at-rest scan of
  `osm_data.img` and logs, corrupted `data_passwords.json` fail-closed +
  recovery erase, and factory erase removing the store.
- `./dev test asan --no-build` (final 0.6.2) passed in 287.8 s: built-in 100,
  touch/Home 40 tests in 147.49 s, storage 20 in 29.58 s, 4 critical E2E in
  16.67 s, firmware_update 14 in 26.61 s, fuzz 5 in 15.60 s, FIDO2 29 in
  38.13 s. GCC analyzer reports 0 findings over final 66 first-party simulator
  and 25 firmware sources. Extended 120-iteration soak (5 passed each) ran
  seed `0x5eed` in 17.27 s normal / 18.08 s ASan/UBSan and `0xC0FFEE` in
  17.31 s normal.
- Firmware builds: final 0.6.2 dev `cce3857-dirty` **1,648,592 B
  (`0x1927d0`)**, `0x6d830` B = 448,560 B / ~21.4% free in each 2 MB ES3C35P OTA
  slot; final QEMU **934,240 B (`0xe4160`)** — 114,336 B (`0x1bea0`, ~10.9%)
  free in its 1 MB factory slot (`CONFIG_COMPILER_OPTIMIZATION_SIZE=y` in
  `sdkconfig.qemu.defaults`; regenerate stale `sdkconfig.qemu` with
  `--fresh-config`), suite 125/125 across 3 boots in 74.5 s (`RESULT:PASS
  pass=125 fail=0`); locally built signed production 1,380,352 B (`0x151000`;
  1,376,256 B / `0x150000` unsigned + 4 KiB signature, `-Os`; 716,800 B /
  `0xaf000` / ~34% free in each 2 MB ES3C35P OTA slot); a `.osmfw` adds the
  256-byte header (1,380,608 B total), and CI publishes production packages
  only when repository update-signing secrets are configured.
- Physical dev board (final 0.6.2 dev build `cce3857-dirty`, 1,648,592 B, no
  fuses burned, production never flashed): UI erase/fresh-setup 2/2 in
  53.29 s; feature UI 3/3 in 200.42 s (Password Manager create/edit/delete with
  username/password fields, encrypted persistence across lock/unlock, and
  `No keyboard connected` HID feedback, plus Home/TOTP/Security Key and
  work-queue coverage); storage/persistence 1/1 in 18.56 s; Companion web-app
  E2E over BLE 1/1 in 45.25 s; USB composite 5/5 in 72.29 s (HID keyboard
  evdev capture `OSMtest123`, FIDO HID, CDC protocol v2, signed USB OTA image
  1,648,592 B, max_frame=1024/window=32768, 20.50 s stream / 21.41 s full,
  75.1 KB/s); BLE HOGP HID keyboard capture 1/1 in 29.92 s; hub power-fault
  10/10 in 360.63 s (6:00, 9 tests without ERASE gate); recovery+safe-mode
  erase 2/2 in 104.46 s; signed BLE OTA 1/1 in 701.34 s (11:41); BLE
  auth-site 3/3 in 57.96 s. Final bench state after UI erase/re-provision:
  locked on `LOCK`, PIN `123456`, hosts 0, contacts 0, messages 0, identity 0
  (locked), corrupt 0, failed 0, cooldown 0, SD mounted, battery 92% /
  4.12 V, `crash_count=0`, `safe_mode=0`, default 20 s/60 s timeouts, reset
  reason USB; final board-side BLE bond removed by erase, recreate OS bond
  before next BLE test. Full matrix in `HARDENING.md`.
- Screenshots inspected for list, empty view/edit, field editor with keyboard,
  security-question editor with both inputs above the keyboard, view with all
  fields, delete confirmation, no-keyboard feedback and fail-closed lock.
- Not run: production provisioning, or physical OS-level HID layout / Web
  Serial / WebAuthn acceptance tests beyond the USB composite hardware suite.
## 7. Known gaps / next steps

- BLE HOGP and USB-OTG HID backends are implemented; real OS keyboard layout
  testing beyond US layout, Windows/macOS driver behavior and the physical
  composite activation remain bench validation items. A plugged-in USB host
  can receive keyboard output while the device is unlocked (same physical
  access caveat as BLE HOGP).
- Fixed capacities and single-line/limited visual wrapping for long values;
  no entry search, categories, field reordering, password generator, import/
  export, backup, clipboard, or biometric/PIN re-auth per entry.
- No keyboard layout selection (US assumption) and no handling for HID LED
  state; no rate limiting/delay configuration beyond simple sequential sends.
- Entry list shows plaintext values in view mode; no auto-hide timer.
- Tests do not exercise malformed-but-authenticated OSM2 plaintext JSON (only
  corrupt/unreadable store fail-closed path) or storage-full rollback on the
  simulator; those paths are covered by code inspection/strict parser design.
