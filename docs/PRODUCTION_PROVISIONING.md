# Production Provisioning Guide (Factory / Customer Boards)

This guide is for **production devices only**. Development boards (ES3C35P
bench boards, the simulator, and developer builds) intentionally burn **no
eFuse bits** and must not be provisioned with this guide; see
[Development builds vs production](#2-development-builds-vs-production). For
owner-provisioned/self-owned devices using your own update, Secure Boot and
device-root keys, see [`OWNERSHIP.md`](OWNERSHIP.md).

The factory provisioning steps below establish a unique, non-exportable
device root key in eFuse HMAC_UP, hardware root of trust (Secure Boot v2),
encrypted flash, anti-rollback secure version and debug/download lockdown.
Once a production unit boots its first production image these eFuse changes
are one-way. Production units receive firmware updates over BLE using signed
`.osmfw` packages streamed directly into the inactive A/B OTA slot (no microSD
required); the same production defaults embed only the production Ed25519
update public key table (multi-key bridge releases support key rotation).

---

## 1. Security Architecture

### 1.1 Key hierarchy

```mermaid
flowchart TD
    EFUSE["eFuse HMAC_UP key block<br/>(256-bit, per-device, read-protected)"] -->|"HMAC-SHA256('osm-device-root-v1')"| ROOT["device root secret (RAM only)"]
    ROOT -->|"SHA-512 label 'osm-device-store-v1'"| KDEV["K_device (device tier key)"]
    ROOT -->|"SHA-512 label 'osm-pin-wrap-v1'"| KW["K_wrap base"]
    PIN["User PIN (6-12 digits)<br/>entered on scrambled numeric keypad"] -->|"PBKDF2-HMAC-SHA512<br/>salt 16B, 96,000 iterations"| KPIN["PIN key"]
    KW -->|"SHA-512"| WRAP["wrapping key"]
    KPIN --> WRAP
    WRAP -->|"XSalsa20-Poly1305 unwrap"| KVAULT["K_vault (random 256-bit)<br/>RAM only while unlocked"]
    KDEV --> DEVT["Device tier files<br/>hosts, tokens, device name,<br/>lock config, legacy locked inbox"]
    KVAULT --> VAULTT["Vault tier files<br/>identity, contacts, messages,<br/>outbox, pending keys"]
    KVAULT --> SD["microSD encrypted archive<br/>osm_messages.dat"]
```

- **`K_device`** protects the device tier that remains readable for boot/lock
  recovery: device settings, paired host records/tokens, lock config, and any
  legacy `data_locked_inbox.json` from older firmware (not written while
  locked; processed only after a valid PIN unlock).
- **`K_vault`** is random per vault (generated at first PIN setup) and is
  wrapped under the PIN-derived key combined with the device root. It is
  loaded only on successful PIN unlock and zeroized on lock (`lock_lock()` /
  `secure_storage_lock()`).
- **PIN verification** succeeds only if the authenticated unwrap of `K_vault`
  succeeds. Wrong PIN attempts increment a persistent counter; five failures
  impose a 30 s cooldown that doubles per additional failure up to 5 minutes.
  The counter is persisted in the device-tier lock config and `lock_init()`
  re-arms the computed cooldown after boot, so power-cycling cannot clear the
  lockout. The 96,000-iteration hardware-accelerated PBKDF2-HMAC-SHA512 KDF
  takes about 2.3 s on the ESP32-S3 (~3.1 s end-to-end unlock with vault load
  and progress UI); see Section 8 for the offline PIN guessing threat model.
- **Storage format** (`osm/src/security/secure_storage.c`): chunked
  XSalsa20-Poly1305 (`crypto_sealedbox_seal/open`) over 4096-byte plaintext
  chunks. Each file has a random 16-byte salt, a `"OSM2"` header, and a nonce
  per chunk (`salt || chunk index`); every chunk authenticates the total
  plaintext length, so truncation/tampering fails closed. The file header does
  not contain the plaintext length, names are category names only, and writes
  are atomic (`name.tmp` + rename). Payload buffers are zeroed before free.
  LittleFS is formatted only when the storage partition is blank/erased; a
  corrupt non-blank partition fails closed rather than wiping device data.
- **Locked state** wipes vault plaintext, identity/private key, messages,
  contacts, pending keys and outbox from `g_app` RAM, clears app sessions/
  pairing prompts, wipes/clears UI text fields/lists, stops the host
  transports (BLE NimBLE stack stopped/deinitialized with no advertising or
  connections, OSM USB CDC disabled; dev composite keeps a debug-only console
  mux that discards complete length-prefixed binary OSM frames; production
  drains/discards CDC RX; simulator TCP listener closed), unmounts microSD and
  deinitializes its SDMMC host (the card rail has no controllable power
  switch), and shows only the clock/date/`Locked - connections off`
  lock screen (legacy waiting count only if older queued entries exist).
  Locked boots start with transport stopped and microSD unmounted; unlock
  restarts transport and remounts microSD if it was mounted before locking (or
  first unlock of a locked boot; an explicit eject remains unmounted).
  USB HID/FIDO remain enumerated but FIDO HID requests get no response, HID
  keyboard output is refused, and the FIDO report queue/channel state is
  cleared on lock. The dev CDC debug-only mux discards complete length-prefixed
  binary frames; production drains/discards CDC RX while locked. Defense-in-
  depth handlers ignore all envelopes/streams while locked; legacy
  `data_locked_inbox.json` entries from older firmware are processed after
  unlock. Pairing, diagnostics, clock sync and firmware updates require an
  unlocked, reconnected host.
- **Firmware update trust chain:** production builds embed the production
  Ed25519 update public key table (`OSM_FW_USE_PROD_KEY`; private seed kept
  offline / in the `OSM_FW_SIGNING_KEY` GitHub Actions secret, never in git).
  Packages are 256-byte signed `.osmfw` headers (magic, image size, minimum
  security version, flags, board, version, build, image SHA-512, signature)
  over the raw app image. The device requires physical approval on the
  touchscreen, streams bytes directly into the inactive A/B OTA slot via
  `esp_ota_*` direct writes into the pre-erased inactive slot while hashing
  (no microSD card required),
  verifies image hash + Ed25519 signature against the trusted-key table + ESP
  app descriptor (project `osm_firmware`, matching version and exact secure
  version), validates with `esp_ota_end`, selects the slot with
  `esp_ota_set_boot_partition`, and reboots. Any failure, timeout, disconnect
  or lock aborts the inactive slot write without changing boot selection.
  `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y` keeps a new image pending until
  `app_init()` finishes critical initialization and calls
  `esp_ota_mark_app_valid_cancel_rollback()`; otherwise the bootloader returns
  to the previous slot. Production builds also enable
  `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK=y` with
  `CONFIG_BOOTLOADER_APP_SECURE_VERSION` matching repo `SECURITY_VERSION`, and
  the device rejects packages with a lower header `secure_version`.
- **microSD** (`firmware/main/hal_sd_esp.c`) uses the ES3C35P 4-bit SDMMC slot
  (CLK GPIO5, CMD GPIO4, D0–D3 GPIO6/7/2/3), mounts an existing FAT32 card at
  `/sdcard` without auto-formatting, and stores an encrypted mirror of message
  history (`osm_messages.dat`) under `K_vault`. The internal LittleFS copy is
  always updated too. Each history save carries an authenticated revision; boot
  chooses the newer authenticated copy (internal on ties), so a stale valid SD
  mirror cannot override newer internal messages. A missing, foreign, or
  corrupted card fails the authentication check and falls back to the other
  copy; no identity, keys, or host tokens are ever written to the card, and no
  automatic import or backup/restore feature exists. A cloned card is useless on another
  device because `K_vault` is wrapped with that device's eFuse root.

### 1.2 Production vs development root key

`firmware/main/hal_secret_esp.c` implements `hal_device_root_key()`:

1. **Production (`CONFIG_OSM_REQUIRE_EFUSE_ROOT=y`)**: find an eFuse key block
   whose purpose is `ESP_EFUSE_KEY_PURPOSE_HMAC_UP`, then derive the root via
   `esp_hmac_calculate()` over the fixed label `osm-device-root-v1`. The key
   bytes are not readable through the HMAC peripheral. If no suitable block
   exists, or a present HMAC_UP block fails its HMAC call, provisioning fails
   closed: storage initialization reports an error and vault creation/unlock
   is impossible. No new root is generated or substituted in that state.
2. **Development (`CONFIG_OSM_REQUIRE_EFUSE_ROOT=n`, default)**: random 32-byte
   key created in NVS namespace `osmdev` key `root` on first boot. No fuses are
   burned. NVS is erased by a full flash erase, which destroys the development
   vault; that is acceptable for dev boards. A present but corrupt or
   wrong-sized NVS root fails closed instead of silently rotating the key.
3. **Desktop simulator**: `device_root.bin` (32 random bytes) in the working
   directory via `hal_secret_posix.c`; an existing wrong-sized file fails
   closed and is never overwritten.

`CONFIG_OSM_REQUIRE_EFUSE_ROOT` is defined in `firmware/main/Kconfig.projbuild`.
Production settings are provided in `firmware/sdkconfig.production.defaults`.

---

## 2. Development Builds vs Production

| | Development board | Production / customer board |
|---|---|---|
| Build defaults | `firmware/sdkconfig.defaults` | `firmware/sdkconfig.defaults` + `firmware/sdkconfig.production.defaults` |
| `CONFIG_OSM_REQUIRE_EFUSE_ROOT` | `n` | `y` |
| Device root | random key in NVS (`osmdev/root`) | per-device eFuse HMAC_UP key |
| Secure Boot v2 | off | on, signed app/bootloader |
| Flash encryption | off | on, release mode |
| ROM download / JTAG | open for bring-up | disabled / secure mode per policy |
| OTA / rollback | dual OTA slots + rollback on | dual OTA slots + rollback + eFuse anti-rollback |
| Update signing key | checked-in dev key | production pubkey embedded; seed offline/`OSM_FW_SIGNING_KEY` |
| Friction | none; never burn fuses on dev boards | factory provisioning step, one-way eFuses |

Do not flash a production build on a dev board that has no HMAC_UP eFuse unless
you intentionally want to verify the fail-closed guard: the build compiles and
boots but cannot create or unlock a vault (`Could not create vault` / storage
error). Never ship a development build (no Secure Boot / flash encryption /
eFuse root) to customers.

---

## 3. eFuse Resource Plan (ESP32-S3)

ESP32-S3 has six 256-bit key blocks (`BLOCK_KEY0` … `BLOCK_KEY5`, also shown as
`KEY0`…`KEY5`). Plan block usage before burning anything and record it per
device. A typical production unit consumes:

| Purpose | Storage | Notes |
|---|---|---|
| HMAC_UP device root | one `BLOCK_KEYn`, `KEY_PURPOSE = HMAC_UP` | Unique random 256-bit key per device; read-protected `HMAC_UP` purpose; our firmware finds it with `esp_efuse_find_purpose(ESP_EFUSE_KEY_PURPOSE_HMAC_UP, ...)` and computes key ID from the block index (`0..5`). |
| Secure Boot v2 digest | one key block / digest slot | IDF burns the public-key digest through its normal Secure Boot v2 first-boot/flash flow; use the standard `idf.py flash`/secure-boot procedure. |
| Flash encryption XTS key | one key block (AES-128 XTS uses 256 bits) | Generated on first boot in release mode unless pre-burned; standard IDF flow. |
| Anti-rollback secure version | eFuse `SECURE_VERSION` field (not a key block; 16 one-way bits) | Starts at `CONFIG_BOOTLOADER_APP_SECURE_VERSION` (currently 1); updated monotonically when an image is confirmed valid (`esp_ota_mark_app_valid_cancel_rollback`) or on initial factory boot. A pending image that fails to confirm rolls back before the counter changes; permits up to 16 increments. |
| Remaining blocks | 3 blocks | Leave unburned/reserved for future OTA/custom use (not required for updates; signing keys live in firmware/offline storage). |

Rules:

- Generate the HMAC_UP key from a hardware TRNG/HSM on the provisioning host,
  write it to a temporary `0600` file outside the repository, burn it, and
  delete the temporary file. Never reuse a key across devices and never commit
  it.
- Burn HMAC_UP **before** the first production boot creates flash-encryption
  and Secure Boot state, and verify with `espefuse.py summary` that no other
  purpose occupies that block.
- Do not pass `--no-read-protect` or `--no-write-protect` to `burn_key` for the
  root key. Defaults in ESP-IDF v5.5 mark key blocks read/write protected.
- Record eFuse state and device serial number in the factory database; do not
  copy key material into logs.

---

## 4. Factory Provisioning Procedure

Commands use ESP-IDF v5.5.5 (`export IDF_TOOLS_PATH=$HOME/opt/esp-idf-tools;
. ~/opt/esp-idf-v5.5.5/export.sh`; `./dev` performs this automatically) and the
ESP32-S3 USB-Serial/JTAG port (adjust `/dev/ttyACM0`).

### Step 1 — Offline signing key (once per product line)

Keep the Secure Boot signing private key in an HSM or offline, access-controlled
host. Only its public key/digest is embedded in devices.

```bash
# RSA-3072 example (ECDSA P-256 also works with --scheme ecdsa256):
espsecure.py generate_signing_key --version 2 --scheme rsa3072 \
    /secure/offline/osm_secure_boot_signing_key.pem
chmod 600 /secure/offline/osm_secure_boot_signing_key.pem
```

Do not store this key in the repository or on the production fixture's normal
filesystem. Add a local overlay file for the build (path outside the repo):

```bash
cat > /secure/offline/osm_prod.local <<'EOF'
CONFIG_SECURE_BOOT_SIGNING_KEY="/secure/offline/osm_secure_boot_signing_key.pem"
EOF
```

### Step 1b — Offline firmware-update signing key (once per product line)

BLE firmware updates are signed with a separate Ed25519 seed (independent of
the Secure Boot RSA/ECDSA key). The public key table is embedded in
`osm/src/fw_update_pubkey.h`. To rotate the update key, ship a bridge release
signed by the old key containing both old and new public keys in that table,
switch release signing to the new key, then remove the old key in a later
cleanup release. Devices that never receive the bridge need physical reflash
to accept a new key.

```bash
uv run --with pynacl --no-project python3 tools/osm_dev/fw_pack.py keygen \
    --output /secure/offline/osm_fw_update_signing_key.hex --public-hex
chmod 600 /secure/offline/osm_fw_update_signing_key.hex
```

`keygen` creates the seed with mode 0600 and refuses to overwrite an existing
file unless `--force` is passed. Store the seed offline with escrow; configure
the same hex value as the GitHub Actions repository secret
`OSM_FW_SIGNING_KEY` only on a trusted release environment. CI signs production `.osmfw` packages with it, but never
commits or prints the seed. The checked-in
`tools/osm_dev/dev_fw_signing_key.hex` is a development key and is rejected by
production firmware (which embeds only the production public key).

### Step 2 — Per-device HMAC_UP root key

```bash
# On the provisioning host: 32 random bytes per device
head -c 32 /dev/urandom > /tmp/osm_root_<serial>.bin
chmod 600 /tmp/osm_root_<serial>.bin

# Choose an unused key block from espefuse summary (example: BLOCK_KEY5)
espefuse.py --chip esp32s3 --port /dev/ttyACM0 summary
espefuse.py --chip esp32s3 --port /dev/ttyACM0 \
    burn_key BLOCK_KEY5 /tmp/osm_root_<serial>.bin HMAC_UP
shred -u /tmp/osm_root_<serial>.bin
```

Replace `BLOCK_KEY5` with the verified free block. `burn_key` writes the key
with its purpose and applies read/write protection by default. Confirm the
summary now shows `KEY_PURPOSE_5 = HMAC_UP` (or the block you chose) and that
the key value is not readable.

### Step 3 — Build production firmware

`sdkconfig.production.defaults` enables:

- `CONFIG_OSM_REQUIRE_EFUSE_ROOT=y` (reject NVS fallback),
- `CONFIG_SECURE_BOOT=y`, `CONFIG_SECURE_BOOT_V2_ENABLED=y`,
  `CONFIG_SECURE_BOOT_FLASH_BOOTLOADER_DEFAULT=y` (so `flash_args` / `idf.py
  flash` include the signed bootloader at `0x0`; IDF omits it for Secure Boot
  builds by default),
- `CONFIG_SECURE_FLASH_ENC_ENABLED=y`,
- `CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y`,
- `CONFIG_SECURE_DISABLE_ROM_DL_MODE=y`,
- `CONFIG_PARTITION_TABLE_OFFSET=0x10000` and
  `CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="partitions_production.csv"`,
- `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK=y` and
  `CONFIG_BOOTLOADER_APP_SECURE_VERSION=1` (must match repo
  `SECURITY_VERSION`; CMake configure aborts if `VERSION` or
  `SECURITY_VERSION` is missing/empty or not a positive integer, and a `--prod` configure/build fails if
  eFuse root, Secure Boot v2, release flash encryption, anti-rollback,
  reproducible build or matching secure version are missing, and
  `hal_ota_esp.c` also has a compile-time `#error` guard if the version
  diverges),
- `CONFIG_APP_REPRODUCIBLE_BUILD=y` with `OSM_BUILD_DATE` derived from
  `SOURCE_DATE_EPOCH` or the git commit time, giving byte-identical unsigned
  production images (Secure Boot signed files differ only in RSA-PSS
  signature salt).

`CONFIG_OSM_REQUIRE_EFUSE_ROOT=y` also enables `OSM_FW_USE_PROD_KEY` in
`firmware/main/CMakeLists.txt`, so production builds embed only the production
update public key. Dev builds embed the development key and do not enable
anti-rollback.

**Partition-table offset is mandatory for production.** Secure Boot v2 plus
flash encryption plus anti-rollback grow the bootloader beyond the default
`0x8000` (32 KiB) offset: measured **0xa890** bytes unsigned (`0xc000` /
49,152 B signed; 16 KiB free below `0x10000`). The production defaults
therefore move the partition table to `0x10000` and use
`firmware/partitions_production.csv`: `nvs` at `0x11000`, `otadata` at
`0x17000`, `phy_init` at `0x19000`, two 2 MB OTA slots `ota_0` at `0x20000`
and `ota_1` at `0x220000`, and 2 MB LittleFS `storage` at `0x420000` (dev
builds keep `partitions.csv` at offset `0x8000` with the same two 2 MB OTA
slots and 2 MB `storage` at `0x420000`).

Use a separate build directory and layer the base, production and local
signing-key defaults (absolute paths keep the list unambiguous):

```bash
cd firmware
export IDF_TOOLS_PATH=$HOME/opt/esp-idf-tools
. ~/opt/esp-idf-v5.5.5/export.sh

rm -rf build_prod /tmp/osm_sdkconfig_prod
idf.py -B build_prod \
  -DSDKCONFIG=/tmp/osm_sdkconfig_prod \
  -DSDKCONFIG_DEFAULTS="$PWD/sdkconfig.defaults;$PWD/sdkconfig.production.defaults;/secure/offline/osm_prod.local" \
  build
```

Check the generated `build_prod/config/sdkconfig.h` shows
`CONFIG_OSM_REQUIRE_EFUSE_ROOT 1`, `CONFIG_SECURE_BOOT 1`,
`CONFIG_SECURE_FLASH_ENC_ENABLED 1`,
`CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK 1`, `CONFIG_ESP_CONSOLE_NONE 1`,
`CONFIG_ESP_CONSOLE_SECONDARY_NONE 1`, `CONFIG_LOG_DEFAULT_LEVEL_NONE 1`,
`CONFIG_COMPILER_STACK_CHECK 1` (and no `CONFIG_OSM_DEBUG_UI`), and that the
build output is signed
(`Generating signed binary image`; expected signed bootloader `0xc000` /
49,152 B, signed app `0x151000` with `CONFIG_COMPILER_OPTIMIZATION_SIZE=y` and
`CONFIG_TINYUSB_DEBUG_LEVEL=0`, `flash_args` writes the partition table at
`0x10000`, OTA data at `0x17000`, app at `0x20000`). The locally built 0.6.2
signed production app is 1,380,352 B (`0x151000`; 1,376,256 B / `0x150000` unsigned
plus 4 KiB signature), fitting each 2 MB ES3C35P OTA slot with 716,800 B
(`0xaf000`, ~34%) free. The Secure Boot-signed production image was built
locally with a local signing key (not flashed, no eFuses burned); a `.osmfw`
adds the 256-byte header (1,380,608 B total), and CI publishes production
packages only when repository `OSM_PRODUCTION_SIGNING_KEY`/
`OSM_FW_SIGNING_KEY` secrets are configured. The 0.6.2 dev-board validation
passed simulator, QEMU and gated hardware suites on build `d1701f8-dirty`
(1,648,592 B; no eFuses burned; see `HARDENING.md`), while production-unit
hardware validation remains pending. Sizes/timings below are snapshots of the
validated working tree, not current-tree measurements: the validated dev image
(`d1701f8-dirty`) is 1,648,592 B (`0x1927d0`, `0x6d830` B = 448,560 B / ~21.4%
free in each 2 MB ES3C35P OTA slot); re-check size before new features. Production defaults to the USB-OTG composite (`OSM_USB_OTG=y`,
`OSM_USB_OTG_DEFAULT_ON=y`: CDC-ACM OSM + HID keyboard + FIDO HID), so wired
updates use Web Serial CDC unless ROM download mode is entered before fuses
lock it down. Keep separate build directories for dev (`build/`) and production
(`build_prod/`).

> **Field updates after download-mode lockdown.**
> `CONFIG_SECURE_DISABLE_ROM_DL_MODE=y` permanently disables UART/USB ROM
> download on first boot. Units still receive signed firmware updates over BLE
> through the Companion App (`OSM:FW_*` streaming directly into the inactive
> OTA slot, verified with the production Ed25519 key table and Secure Boot,
> with rollback). For authorized USB rework that requires ROM download, a separate
> pilot/rework image can use `CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE=y`
> (restricted Secure Download mode, no JTAG) or leave download mode enabled
> until final lockdown. Record the choice in the device manifest. If a unit is
> bricked before any update can install, recovery requires an authorized
> fixture with matching Secure Boot/flash-encryption keys or replacement.

### Step 4 — Flash and first boot (per device)

1. Connect the brand-new board via USB-C in download mode.
2. Burn the HMAC_UP key (Step 2) **before** first boot.
3. Flash the production build:
   ```bash
   idf.py -B build_prod -p /dev/ttyACM0 flash
   ```
4. Power-cycle / reset normally (physically replug USB-C after the first flash
   over other firmware — the LCD reset is tied to `CHIP_PU`). On first boot
   ESP-IDF writes the Secure Boot v2 public-key digest eFuse, generates the
   flash-encryption XTS key in a key block, encrypts the flash in place, burns
   the anti-rollback secure version (app descriptor `secure_version=1`), and
   writes the download-disabled bit if configured. Do not interrupt this boot;
   allow it to finish and reboot.
5. Verify the device with `espefuse.py --chip esp32s3 --port /dev/ttyACM0 summary`:
   - `SECURE_BOOT_EN` set (Secure Boot v2),
   - `SPI_BOOT_CRYPT_CNT`/flash encryption enabled,
   - chosen key block purpose `HMAC_UP` with read protection,
   - `DIS_DOWNLOAD_MODE` / JTAG-disabled fields per your policy,
   - anti-rollback secure version field matches the release (`1` for
     `SECURITY_VERSION=1`),
   - no unintended key blocks programmed;
   - signed bootloader sits at `0x0` (included in `flash_args-prod.txt`),
     partition table at `0x10000`, OTA data at `0x17000`, app at `0x20000`.
6. Query device diagnostics from the Companion App (production has no serial
   console or application log output) to confirm firmware version/build,
   storage usage and battery telemetry, and that storage initializes without
   fail-closed retries. Run the full acceptance tests (Section 5) on a dedicated pilot unit
   from each batch; do not ship units that have had a test PIN/vault created
   unless an authorized rework flow or an unlocked **Device & Hosts →
   Settings → RESET → Erase all data** resets the storage partition before
   final eFuse lockdown. Production customer units ship with fresh/empty
   LittleFS storage (no PIN, no vault, no test data).

### Step 5 — Factory shipment state

- Factory-ship units with a clean LittleFS storage partition and no PIN/vault
  (no user data). First customer boot shows Setup; the first user sets the
  device PIN, creating `K_vault`.
- On an unlocked unit with a configured PIN and ready vault, **Device & Hosts
  → Settings → RESET → Erase all data** (confirmed) destructively erases the
  entire internal LittleFS `storage` partition (device/host/lock/vault/
  legacy locked-inbox records) and NVS (dev root, clock and erase marker), wipes RAM/UI
  vault/device/host/outbox state and static keys, and restarts to Setup with
  a new identity/PIN (the eFuse-MAC device ID persists). If flash erase is
  interrupted or fails part-way, the device fails closed and a pending NVS
  marker makes the next boot finish and verify erasing the storage partition
  and NVS; if recovery itself fails, `main.c` retries and restarts rather than
  booting with a broken state. Corrupt lock/vault storage instead exposes a
  confirmed lock-screen **Erase and recover** path that performs the same
  internal storage/NVS wipe (microSD and one-way eFuse keys untouched).
  The microSD card is not erased (use the separate **microSD Card**
  format/menu or discard it), and burned eFuse keys (HMAC_UP root, Secure
  Boot, flash encryption) remain one-way. This is the supported way to wipe
  user data before transfer, resale, retirement or reuse while the PIN is
  known; it is not a vendor-root removal or a full ownership transfer.
- Do not leave test contacts/messages or test PINs on shipped units. With
  Secure Boot v2 + flash encryption release mode + disabled ROM download,
  there is no normal serial "erase-flash" path on a finished unit: if the
  PIN is lost or authorized rework/ownership release is needed, recovery
  requires a signed `.osmfw` update, a controlled fixture with authorized
  encrypted-flash tooling, or replacement of the unit. Plan pilot testing and
  factory reset on a separate authorized fixture or on fresh flash before
  final lockdown rather than on customer-bound units.
- Release packages: CI builds dev firmware and signs
  `osm_firmware-dev.osmfw`; when `OSM_PRODUCTION_SIGNING_KEY` is set it also
  builds production firmware, and when `OSM_FW_SIGNING_KEY` is also set it
  signs `osm_firmware-prod.osmfw` via `tools/ci/pack_firmware.py`, validating
  the app descriptor, version, `SECURITY_VERSION`, and the 2 MB ES3C35P OTA
  slot limit (`0x200000`)
  and that the signing seed matches the built-in production public key (use
  `--update-keys-file` for custom owner trust tables). The locally built
  Secure Boot-signed production image (local signing key; not flashed, no
  eFuses burned) is 1,380,352 B / `0x151000`; a `.osmfw` adds the 256-byte
  header (1,380,608 B total), and CI publishes production packages only when
  `OSM_PRODUCTION_SIGNING_KEY` and `OSM_FW_SIGNING_KEY` repository secrets
  are configured. CI attaches signed
  `.osmfw` files, firmware images and `SHA256SUMS` to the GitHub Release for
  each `vX.Y.Z` tag; the `catalog.yml` workflow rebuilds the GitHub Pages
  catalog from all stable GitHub Releases (requiring a release `SHA256SUMS`
  asset and a matching checksum entry for every package, keeping same-origin
  copies under
  `firmware/releases/<tag>/` and listing versions newest-first in
  `manifest.json`), and the tag release job dispatches it after publishing.
  The Companion App's **Check latest** flow shows all stable releases for the
  device's board/update key; production devices only accept production-key
  packages, development `.osmfw` files are for dev boards only, and
  drafts/prereleases/unreleased master builds are not listed.
- Never ship a unit whose eFuse summary shows a development-only configuration
  or missing Secure Boot/flash encryption.

---

## 5. Acceptance Tests on a Provisioned Unit

Run these checks on a sample from each production batch (and record results):

1. **Root key present and non-exportable**: boot production firmware; verify
   through Companion App Diagnostics that the firmware/build reports and
   storage initializes (production compiles out serial console and app logs).
   On a separate dev board without HMAC_UP, a production build must fail closed
   (cannot create vault).
2. **Secure boot**: attempt to flash an unsigned image (test bench only) — the
   bootloader must reject it and the device must keep booting the signed image.
3. **Flash encryption**: read the flash back with a programmer/ROM tool — it
   must be ciphertext; app-layer storage files remain `OSM2` encrypted blobs
   even if flash encryption is considered transparent.
4. **PIN lock**: first-boot Setup requires 6–12 digit PIN and confirmation;
   setup creates vault. Lock via **Lock now**; verify clock/date and
   `Locked - connections off` (no contacts/messages), BLE is no longer
   advertising/connectable, OSM USB CDC is disabled and microSD is unmounted,
   no contacts/messages appear in Companion diagnostics, wrong PIN error,
   correct PIN restores vault, five wrong PINs trigger cooldown and a
   power-cycle/boot re-applies the persisted cooldown (correct PIN still
   blocked until it expires). Power-cycle with PIN configured must start
   locked with transports stopped/SD unmounted. Unlock restarts BLE/USB and
   remounts a previously mounted microSD card. Check the brightness slider
   (Device & Hosts → Settings) adjusts backlight, dim scales with selected
   brightness, and the value persists across reboot.
5. **Locked unreachable / reconnect**: pair a host, lock device, attempt to
   send an encrypted message/pair/DIAG/TIME/update from the Companion App and
   a new host — verify the device disappears from BLE, connections are refused
   or dropped, the Companion App shows unlock/reconnect guidance, keeps the
   envelope in its local queue, and no pairing prompt or plaintext appears on
   device or Companion App. Unlock the device and reconnect: verify the
   transport restarts, the queued envelope is delivered/decrypted, and an
   upgraded device with legacy `data_locked_inbox.json` processes it on unlock
   only.
6. **At-rest data**: with messages/contacts present, image dump/flash read must
   not contain message/contact plaintext or private keys; SD card (if fitted)
   contains only `OSM2` encrypted `osm_messages.dat`; corrupting/removing SD
   falls back to internal copy.
7. **Debug lockdown**: `espefuse.py summary` and behavior confirm ROM download
   mode disabled/secure and JTAG disabled per policy; tagged serial/test
   points not exposing debug UART; `CONFIG_BOOTLOADER_APP_SECURE_VERSION`
   matches the anti-rollback eFuse field.
8. **Signed BLE update**: install a production `.osmfw` through the Companion
   App both with and without a microSD card; confirm device prompt metadata,
   preparing/receiving/verifying/installing progress, `FW_INSTALLED`, reboot
   into the other slot (`fw_slot` changes) and a subsequent boot works
   (pending-verify rollback confirmed). Verify a dev-key package is rejected
   (`bad_signature`), a tampered image fails `hash_mismatch`, a package with
   `secure_version` lower than the device is rejected (`security`), and a power
   cut/disconnect during receive or before commit leaves the previous firmware
   bootable. During the transfer the device requests a 7.5 ms BLE interval
   and LE 2M PHY when supported, falling back to 1M PHY on BLE 4.0 adapters
  within the 15-minute transfer budget; the binary stream uses MTU-sized
  frames and an 8 KiB window (USB/TCP 1 KiB frames/32 KiB window). Try downgrading via physical/flash
   tooling on a test unit: the bootloader/eFuse anti-rollback must refuse.
   Verify a bridge release accepts both old- and new-key packages, then a
   cleanup release rejects old-key packages.
9. **Battery telemetry / low-battery gate**: Diagnostics and status bar show
   a plausible percent/voltage (or `not detected`), matching the Companion
   App battery chip; there is no charger-status signal. With a reported
   battery at/below 15% on a bench-supplied unit, Diagnostics shows the low
   battery warning and firmware-update approval/erase-all refuse with
   `low_battery` / battery-too-low messaging while recovery erase remains
   available; confirm the cell voltage/charging observation is recorded in
   the batch manifest. Locked screen-off battery-only 60 s light-sleep duty
   and voltage drift were measured (127 entries, ~100% sleep duty,
   64%/3910 mV to 62%/3898 mV over ~68 s); multi-day discharge/charge
   characterization requires unplugging USB and recording readings.

---

## 6. Hardware Notes (ES3C35P)

- **ES3C35P**: 16 MB flash / 8 MB PSRAM; microSD slot wired to SDMMC 4-bit
  pins CLK 5, CMD 4, D0 6, D1 7, D2 2, D3 3 (already configured in
  `osm_board_pins.h`). Status LED is WS2812 on GPIO40. USB-Serial/JTAG is the
  native USB-C port. Keep `CONFIG_LV_USE_CLIB_MALLOC=y` and PSRAM budgets as
  documented in `firmware/README.md`; static `.ext_ram.bss` is 497,316 B
  (`g_app` 481,576 B including the 32-entry legacy locked inbox), and worst-case
  streaming `messages_save` transient is ~19 KB (~15 KB load).
- Production bootloader is 49,152 B (`0xc000`), leaving 16,384 B (`0x4000`)
  below the `0x10000` partition-table offset; the signed production image is
  1,380,352 B (`0x151000`), leaving 716,800 B (`0xaf000`, ~34%) free in each
  2 MB ES3C35P OTA slot. 0.6.2 hardware diagnostics snapshot on the ES3C35P dev
  build (`d1701f8-dirty`, 1,648,592 B / `0x1927d0`): `heap_free=82,711 B`,
  `heap_min=50,420 B`, `heap_total=337,091 B`, `psram_free=7,836,368 B` of
  `7,891,292 B`, `storage_used=73,728 B` of `2,097,152 B`,
  `app_used=1,648,592 B`. Verify build size before committing a batch.
- Production provisioning is board-agnostic at the firmware level (eFuse root
  + Secure Boot + flash encryption); eFuse burning, key injection fixtures and
  test points must be customized for the final PCB.

---

## 7. Key Custody and Recovery Policy

- **Lost PIN**: no PIN recovery. The vault key is wrapped by PIN + device root;
  losing the PIN makes vault data inaccessible. **Settings → RESET → Erase
  all data** requires unlock, so a forgotten PIN cannot be cleared from the
  lock screen; an unlocked unit can erase its internal data (storage + NVS)
  before transfer, and a locked production unit needs an authorized signed
  wipe update, authorized encrypted-flash rework or full flash erase
  (`erase-flash`, not just an app reflash) to erase it. Erase cannot decrypt
  old vault data.
- **Lost Secure Boot signing key**: cannot sign physical firmware images
  accepted by existing devices; keep offline backups in escrow.
- **Lost firmware-update signing key**: cannot sign `.osmfw` packages accepted
  by existing devices (which embed its trusted public key table); keep offline
  backups in escrow. Rotating the update key uses a bridge release signed by
  the old key containing both old and new public keys, followed by switching
  release signing to the new key and a later cleanup release removing the old
  key. Devices that miss the bridge need physical reflash. If the old key is
  compromised, devices that only trust it cannot be repaired remotely with a
  new key; bump `SECURITY_VERSION` when a rotation fixes a security weakness
  and keep bridge packages archived. The release secret `OSM_FW_SIGNING_KEY`
  and Secure Boot signing key secret `OSM_PRODUCTION_SIGNING_KEY` are separate
  and should have separate custody.
- **Lost device / stolen card**: the vault is bound to the device eFuse root
  and PIN; the microSD archive is encrypted with `K_vault` and never holds
  identity keys, so a removed card is useless on another device.
- **No backup/restore feature**: the microSD card is encrypted bulk storage
  bound to the device, not a migratable identity vault. A future explicit
  passphrase-encrypted backup/restore flow would require a new design review;
  do not treat card cloning as backup.
- **Dev-board keys**: NVS development root (`osmdev/root`) gives no hardware
  protection; treat dev boards as test hardware only and never store real
  secrets on them.

---

## 8. Stolen/Lost Device and Locked-State Threat Model

This section states what the production device does and does not protect
against when lost, stolen, locked, or analyzed by an attacker with the
physical unit.

### Protected while locked

- **Vault secrecy in RAM:** `app_lock_device()` clears vault plaintext,
  identity private key, contacts, messages, outbox, pending keys and
  `K_vault`, wipes UI text fields/lists/modals and shows only the lock screen
  (clock/date, waiting ciphertext count, numeric PIN field). An attacker who
  powers the device on finds it locked once a PIN exists.
- **At-rest encryption:** vault files and the microSD message mirror are
  chunked XSalsa20-Poly1305 `OSM2` blobs under `K_vault`; the key is wrapped
  by PBKDF2-HMAC-SHA512(PIN) combined with the device root. Device-tier files
  (device settings, paired-host tokens, lock config, legacy locked inbox from
  older firmware) are under `K_device`, derived from the device root. Flash
  encryption adds a
  hardware layer for all flash contents when provisioned.
- **Root key non-exportability:** production root is an eFuse HMAC_UP key
  read/write-protected and consumed via `esp_hmac_calculate()`; it never
  appears in RAM/flash in plaintext. Secure Boot v2 and flash encryption
  release mode protect boot integrity and flash confidentiality; ROM
  download/JTAG are disabled by policy.
- **Locked transport surface:** locking stops the host transports. BLE is
  shut down (NimBLE stack stopped/deinitialized: no advertising, connections,
  BLE HOGP or BLE FIDO), OSM USB CDC is disabled (dev composite retains only
  a debug-console mux that discards binary OSM frames; production compiles it
  out), and simulator TCP closes. Defense-in-depth `on_ca_message`/
  `on_ca_stream` ignore all locked input without ACK/response. Pairing,
  messages/keys, diagnostics, clock sync and firmware updates therefore
  require unlocking first; legacy locked-inbox entries from older firmware are
  processed only after unlock and no plaintext is decrypted or revealed while
  locked.
- **Locked microSD/radio power:** locking unmounts microSD and deinitializes
  its SDMMC host (the card rail has no controllable power switch);
  unlock remounts only if it was mounted before locking (explicit eject stays
  ejected). Screen-off light sleep with the panel/touch/radio power-down
  stages (ST77922 Sleep In with QSPI-encoded commands and backlight held off
  until the post-wake full redraw, ST7123 Smart Wake with INT light-sleep wake
  and status-Normal confirmed exit, BLE advertising slowed to 1.5-2.0 s while
  unlocked, 1 s idle app tick; production USB NO_LIGHT_SLEEP is acquired only
  while a host is attached, though a host attached while asleep needs a touch
  wake/replug because the FSLS PHY cannot resume from light sleep)
  measured 127 light-sleep entries/exits and ~100% sleep duty over 60 s
  battery-only locked operation, with battery telemetry drifting from 64% /
  3910 mV to 62% / 3898 mV over ~68 s.
- **PIN brute force:** online guessing is limited by the persisted failure
  counter + exponential cooldown (30 s after 5 failures, doubling to 5 min,
  re-armed on boot from persisted `failed`). Wrong PINs never unlock or expose
  plaintext. The PIN is 6–12 numeric digits; the KDF is 96,000-iteration
  hardware-accelerated PBKDF2-HMAC-SHA512 (~2.3 s KDF, ~3.1 s end-to-end
  unlock on the ESP32-S3 with progress UI).
- **microSD card:** optional; contains only the encrypted history mirror under
  `K_vault` (no identity, host tokens or plaintext). Firmware updates stream
  directly into the inactive OTA slot and do not use the card. A cloned or stolen card is useless on another
  device and cannot decrypt without `K_vault`.
- **Firmware update integrity:** packages require a valid Ed25519 signature
  from the embedded trusted-key table, correct board, image hash, matching app
  descriptor and `secure_version`; updates write only the inactive OTA slot
  after user approval and never select it until validation passes; rollback +
  anti-rollback prevent persistent bad/downgraded images. An attacker cannot
  push unsigned or lower-security firmware over BLE. Invalid/test packages can
  consume flash write cycles on the inactive slot only (never the active slot).

### Residual risks and operational limits

- **Battery/charger telemetry:** the ES3C35P has voltage-only battery sense on
  GPIO8/ADC1_CH7 and no charger-status or charge-control signal. A reported
  battery at/below 15% shows a warning, blocks OTA approval, re-checks during
  receive and aborts before further writes if low, and blocks normal factory
  erase (recovery erase remains available); this is a conservative
  voltage-derived gate, not a fuel gauge or graceful shutdown. The owner
  observed the device running on battery after USB unplug; voltage-only
  discharge/charge characterization still needs a bench measurement while
  running from the cell alone. Three consecutive abnormal resets enter a
  minimal safe screen (Retry or confirmed internal erase; microSD/eFuse
  untouched); a healthy 30 s boot clears the counter.
- **Offline PIN guessing if flash is extracted without flash encryption:** a
  development build (NVS root, no flash encryption) is not theft-resistant.
  Even with production flash encryption, an attacker who extracts the device
  root through a hardware vulnerability or authorized debug fixture could
  attempt offline PIN guessing. 6-digit numeric PINs have only ~20 bits of
  entropy; for high-value deployments prefer 8–12 digit PINs and treat device
  physical security + eFuse/Secure Boot/flash encryption as mandatory. The KDF
  iteration count is deliberately bounded by usable unlock latency on the
  ESP32-S3 (software SHA-512, no SHA-512 accelerator); do not lower it.
  `lock_init()` rejects stored `iter` values below the current
  `LOCK_KDF_ITERATIONS` (96,000) as corrupt, so raising the floor requires a
  planned migration or erase/re-provisioning path after measuring UX on target
  hardware.
- **Device-tier metadata while stolen:** `K_device`-protected records (host
  IDs/names/tokens, device name, active host, legacy locked inbox) remain at
  rest for lock recovery/upgrade compatibility, but a locked device stops its
  host transports so none of it is reachable. With flash encryption + Secure
  Boot + eFuse root they stay confidential at rest; an attacker who unlocks
  the device root could read/forge host tokens (and must still get past the
  PIN to read the vault). If that risk is unacceptable, the in-device **Erase
  all data** flow erases internal storage/NVS and wipes RAM vault state but
  does not remove the eFuse root; physical destruction/disposal policy should
  match the deployment threat model.
- **BLE/USB link layer and bearer tokens:** BLE HOGP/FIDO require a bonded
  encrypted link (NimBLE LE Secure Connections preferred, legacy fallback
  allowed; NVS bonds). OSM GATT accepts unbonded links and relies on protocol
  v2: pairing secrets encrypted to an ephemeral P-256 key, 10-second
  challenge-HMAC reconnects and encrypted TOTP grants. Residual risks: OSM
  GATT metadata/ciphertext sizes are visible without link bonding; first
  pairing still uses Just Works on hosts without passkey/display verification
  (active MITM during initial pairing); and the USB-OTG composite
  (CDC/HID/FIDO) trusts physical cable access while unlocked. TOTP
  provisioning uses an independent key rather than the auth token.
- **No secure element / anti-tamper:** ESP32-S3 eFuse protections resist
  software and casual flash/JTAG attacks, not invasive die/EM/fault attacks or
  a powered-on attacker with a valid unlocked session. There is no hardware
  tamper mesh, battery-backed RTC, or remote wipe. If a device is suspected
  compromised, unpair/erase it from the Companion App and rotate contacts/keys.
- **No PIN recovery:** losing the PIN makes the vault unrecoverable by design;
  on-device **Settings → RESET → Erase all data** is only available after
  unlock with a ready vault, and erases internal storage/NVS (microSD and
  eFuse roots remain). On a locked production unit, erasing data requires
  authorized signed update/rework. Recovery of the firmware-update key is not
  possible without its offline escrow backup.
- **Lockout is a denial-of-service tradeoff:** an attacker with physical access
  can intentionally trigger the persisted cooldown, delaying the legitimate
  owner (bounded at 5 minutes after each attempt); it does not destroy data.
- **Updates require user confirmation:** no microSD card is required, but
  every signed update needs physical approval on the device screen. Always
  verify the prompt metadata and use packages from the signed
  release/catalog. Updates are refused while the current boot is still pending
  rollback confirmation or the device is locked.
