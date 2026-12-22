# Production Provisioning Guide (Factory / Customer Boards)

This guide is for **production devices only**. Development boards (ES3C35P
bench boards, the simulator, and developer builds) intentionally burn **no
eFuse bits** and must not be provisioned with this guide; see
[Development builds vs production](#development-builds-vs-production).

The factory provisioning steps below establish a unique, non-exportable
device root key in eFuse HMAC_UP, hardware root of trust (Secure Boot v2),
encrypted flash, and debug/download lockdown. Once a production unit boots its
first production image these eFuse changes are one-way.

---

## 1. Security Architecture

### 1.1 Key hierarchy

```mermaid
flowchart TD
    EFUSE["eFuse HMAC_UP key block<br/>(256-bit, per-device, read-protected)"] -->|"HMAC-SHA256('osm-device-root-v1')"| ROOT["device root secret (RAM only)"]
    ROOT -->|"SHA-512 label 'osm-device-store-v1'"| KDEV["K_device (device tier key)"]
    ROOT -->|"SHA-512 label 'osm-pin-wrap-v1'"| KW["K_wrap base"]
    PIN["User PIN (6-12 digits)<br/>entered on touchscreen only"] -->|"PBKDF2-HMAC-SHA512<br/>salt 16B, 12,000 iterations"| KPIN["PIN key"]
    KW -->|"SHA-512"| WRAP["wrapping key"]
    KPIN --> WRAP
    WRAP -->|"XSalsa20-Poly1305 unwrap"| KVAULT["K_vault (random 256-bit)<br/>RAM only while unlocked"]
    KDEV --> DEVT["Device tier files<br/>hosts, tokens, device name,<br/>lock config, locked ciphertext inbox"]
    KVAULT --> VAULTT["Vault tier files<br/>identity, contacts, messages,<br/>outbox, pending keys"]
    KVAULT --> SD["microSD encrypted archive<br/>osm_messages.dat"]
```

- **`K_device`** protects the device tier that must remain readable while the
  device is locked: device settings, paired host records/tokens, lock config,
  and the queue of already-encrypted envelopes received while locked.
- **`K_vault`** is random per vault (generated at first PIN setup) and is
  wrapped under the PIN-derived key combined with the device root. It is
  loaded only on successful PIN unlock and zeroized on lock (`lock_lock()` /
  `secure_storage_lock()`).
- **PIN verification** succeeds only if the authenticated unwrap of `K_vault`
  succeeds. Wrong PIN attempts increment a persistent counter; five failures
  impose a 30 s cooldown that doubles per additional failure up to 5 minutes.
  The counter/cooldown are persisted in the device-tier lock config.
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
  contacts, pending keys and outbox from `g_app` RAM, wipes and clears UI text
  fields/lists, and shows only the clock/date/waiting-count lock screen.
  Authenticated hosts can still send `OSM:HELLO`, `OSM:TIME`, `OSM:DIAG_REQ`;
  `OSM:MSG` / `OSM:KEY` envelopes are stored encrypted in the device-tier
  locked inbox and processed only after unlock. New pairings get
  `OSM:PAIR_DENIED:locked` without a prompt.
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
| Remaining blocks | 3 blocks | Leave unburned/reserved for future OTA/rollback/custom use. |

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
- `CONFIG_SECURE_FLASH_ENC_ENABLED=y`,
- `CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y`,
- `CONFIG_SECURE_DISABLE_ROM_DL_MODE=y`,
- `CONFIG_PARTITION_TABLE_OFFSET=0x10000` and
  `CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="partitions_production.csv"`.

**Partition-table offset is mandatory for production.** Secure Boot v2 plus
flash encryption grow the bootloader beyond the default `0x8000` (32 KiB)
offset: measured **0x9f40** bytes unsigned (`0xb000` / 45,056 B signed;
0x5000 free below `0x10000`). The production defaults therefore move the
partition table to `0x10000` and use `firmware/partitions_production.csv`,
which shifts `nvs` to `0x11000`, `otadata` to `0x17000`, `phy_init` to
`0x19000`, and keeps `factory` at `0x20000` and `storage` at `0x420000` (dev
builds keep `partitions.csv` at offset `0x8000`). For ESP32-S3FH4R2, layer an
override with `CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="partitions_4mb_production.csv"`
plus the 4 MB/Quad PSRAM settings.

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
`CONFIG_SECURE_FLASH_ENC_ENABLED 1`, and that the build output is signed
(`Generating signed binary image`; expected signed bootloader `0xb000`, signed
app `0x141000`, `flash_args` writes the partition table at `0x10000`).
Keep separate build directories for dev (`build/`) and production
(`build_prod/`).

> **Field-update decision — read before enabling download-mode disable.**
> `CONFIG_SECURE_DISABLE_ROM_DL_MODE=y` permanently disables UART/USB ROM
> download on first boot. The current factory layout has **one app slot and no
> OTA implementation**, so a unit that permanently disables ROM download
> cannot receive future firmware over USB. For pilot/production units that may
> need authorized rework, replace it with
> `CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE=y` (restricted Secure Download mode,
> still requires physical access and restrictions, no JTAG) or leave download
> mode enabled until an OTA/secure-update plan exists. Treat this as a product
> lifecycle decision and record it in the device manifest.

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
   flash-encryption XTS key in a key block, encrypts the flash in place, and
   writes the download-disabled bit if configured. Do not interrupt this boot;
   allow it to finish and reboot.
5. Verify the device with `espefuse.py --chip esp32s3 --port /dev/ttyACM0 summary`:
   - `SECURE_BOOT_EN` set (Secure Boot v2),
   - `SPI_BOOT_CRYPT_CNT`/flash encryption enabled,
   - chosen key block purpose `HMAC_UP` with read protection,
   - `DIS_DOWNLOAD_MODE` / JTAG-disabled fields per your policy,
   - no unintended key blocks programmed;
   - partition table sits at `0x10000` (`flash_args` shows it embedded in
     bootloader/flash layout; `factory` remains at `0x20000`).
6. Query device diagnostics from the Companion App or serial log to confirm
   firmware version/build and that storage initializes with no fatal root-key
   error. Run the full acceptance tests (Section 5) on a dedicated pilot unit
   from each batch; do not ship units that have had a test PIN/vault created
   unless an authorized rework flow resets the storage partition before
   final eFuse lockdown. Production customer units ship with fresh/empty
   LittleFS storage (no PIN, no vault, no test data).

### Step 5 — Factory shipment state

- Factory-ship units with a clean LittleFS storage partition and no PIN/vault
  (no user data). First customer boot shows Setup; the first user sets the
  device PIN, creating `K_vault`.
- Do not leave test contacts/messages or test PINs on shipped units. With
  Secure Boot v2 + flash encryption release mode + disabled ROM download,
  there is no normal serial "erase-flash" path on a finished unit: rework
  requires a signed maintenance/OTA image, a controlled fixture with
  authorized encrypted-flash tooling, or replacement of the unit. Plan pilot
  testing and factory reset on a separate authorized fixture or on fresh
  flash before final lockdown rather than on customer-bound units.
- Never ship a unit whose eFuse summary shows a development-only configuration
  or missing Secure Boot/flash encryption.

---

## 5. Acceptance Tests on a Provisioned Unit

Run these checks on a sample from each production batch (and record results):

1. **Root key present and non-exportable**: boot production firmware; verify
   no "NVS development root key" log and storage works. On a separate dev board
   without HMAC_UP, a production build must fail closed (cannot create vault).
2. **Secure boot**: attempt to flash an unsigned image (test bench only) — the
   bootloader must reject it and the device must keep booting the signed image.
3. **Flash encryption**: read the flash back with a programmer/ROM tool — it
   must be ciphertext; app-layer storage files remain `OSM2` encrypted blobs
   even if flash encryption is considered transparent.
4. **PIN lock**: first-boot Setup requires 6–12 digit PIN and confirmation;
   setup creates vault. Lock via **Lock now**; verify clock/waiting count only,
   no contacts/messages in UI or `CMD:STATE` equivalent, wrong PIN error,
   correct PIN restores vault, five wrong PINs trigger cooldown. Power-cycle
   with PIN configured must start locked.
5. **Async ciphertext while locked**: pair a host, lock device, send
   encrypted message from host — device logs buffered encrypted item, no
   plaintext appears, pairing a new host returns `PAIR_DENIED:locked`, unlock
   processes the queued message.
6. **At-rest data**: with messages/contacts present, image dump/flash read must
   not contain message/contact plaintext or private keys; SD card (if fitted)
   contains only `OSM2` encrypted `osm_messages.dat`; corrupting/removing SD
   falls back to internal copy.
7. **Debug lockdown**: `espefuse.py summary` and behavior confirm ROM download
   mode disabled/secure and JTAG disabled per policy; tagged serial/test
   points not exposing debug UART.

---

## 6. Hardware Notes (ES3C35P and ESP32-S3FH4R2 Custom PCB)

- **ES3C35P**: 16 MB flash / 8 MB PSRAM; microSD slot wired to SDMMC 4-bit
  pins CLK 5, CMD 4, D0 6, D1 7, D2 2, D3 3 (already configured in
  `osm_board_pins.h`). Status LED is WS2812 on GPIO40. USB-Serial/JTAG is the
  native USB-C port. Do not route GPIO26–32 on FH4R2.
- **ESP32-S3FH4R2 custom PCB**: 4 MB in-package Quad flash + 2 MB Quad PSRAM
  (3.3 V VDD_SPI, –40..85 °C, larger QFN56 EPAD). Use Quad PSRAM mode and
  `firmware/partitions_4mb_production.csv` (`factory` 2 MB, `storage`
  1.875 MB; partition table at `0x10000` for the secure bootloader). The
  measured signed production image is **1,314,816 B (`0x141000`)**, leaving
  782,336 B (~764 KiB, 37%) in the 2 MB factory slot; verify the production
  build size before committing a batch. Production bootloader is 45,056 B
  (`0xb000`), leaving 20,480 B (`0x5000`) below the `0x10000` partition-table
  offset.
  GPIO26–32 are used by in-package flash/PSRAM; route microSD and other
  peripherals only to free GPIOs and adjust `OSM_SD_*` in `osm_board_pins.h`.
  Keep `CONFIG_LV_USE_CLIB_MALLOC=y` and PSRAM budgets as documented in
  `firmware/README.md`; the locked inbox (`MAX_LOCKED_INBOX=32`) adds ~75 KB
  static PSRAM, leaving ~1.08 MiB PSRAM heap (~0.5 MiB headroom at worst-case
  message save).
- Production provisioning is board-agnostic at the firmware level (eFuse root
  + Secure Boot + flash encryption); eFuse burning, key injection fixtures and
  test points must be customized for the final PCB.

---

## 7. Key Custody and Recovery Policy

- **Lost PIN**: no recovery. The vault key is wrapped by PIN + device root;
  losing the PIN makes vault data inaccessible. Factory reset erases data; it
  cannot decrypt it.
- **Lost signing key**: cannot sign OTA/firmware updates accepted by existing
  devices; keep offline backups in escrow according to your security policy.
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
