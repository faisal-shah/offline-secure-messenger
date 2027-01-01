# Device Ownership and Self-Signed Firmware

OSM is designed so a device does not have to remain permanently tied to one
vendor's signing keys. This document explains the ownership model: how to
build a fully self-owned device, how to use your own firmware-update keys, what
can and cannot be changed on an already-provisioned unit, and why changing the
trust chain does not expose old messages.

## 1. What "owning the device" means

An owner should be able to:

- build firmware from source with their own toolchain and configuration;
- sign BLE firmware updates with their own Ed25519 key(s), without trusting the
  vendor's update key;
- provision the hardware chain of trust themselves (Secure Boot v2 signing key,
  flash-encryption key, per-device eFuse HMAC_UP device root, anti-rollback
  policy);
- keep flash encryption, Secure Boot, PIN lock and at-rest vault encryption
  active under their own keys;
- erase the device's internal data before transferring, selling, retiring or
  reusing it via the unlocked, confirmed **Device & Hosts → Settings → RESET →
  Erase all data** flow (wipes internal storage/NVS and RAM vault state;
  microSD is erased separately; one-way eFuse roots remain), with the
  provisioning/recovery limits in Section 4.

OSM does not embed a vendor recovery key or a key-escrow backdoor. At rest, the
production vault is wrapped by the user's PIN plus the device's
non-exportable eFuse HMAC_UP root; there is no escrow key, and vendor signing
keys cannot decrypt stored vault or microSD data. At-rest encryption does not
protect against a boot chain controlled by someone else: on a
factory-provisioned unit the vendor controls Secure Boot and update signing
keys, so malicious vendor-signed firmware could execute on-device, observe the
PIN during unlock or extract wrapped vault data for offline PIN guessing.
Avoiding that trust requires an owner-provisioned device (or having your own
keys provisioned during manufacturing).

## 2. Two device trust models

ESP32-S3 security keys are stored in one-way eFuse blocks. Once a Secure Boot
digest, flash-encryption key, HMAC_UP root or ROM-download lockdown bit is
burned, it cannot be erased or replaced with a different key.

| Model | Who controls the chain of trust | Can the owner replace all vendor roots later? |
|---|---|---|
| **Owner-provisioned / open hardware** | The owner: builds firmware with their own update keys and burns their own Secure Boot, flash-encryption, HMAC_UP and anti-rollback eFuses on a blank device | Yes at provisioning time; afterwards the owner owns all keys (with the usual one-way eFuse limits for later rotation) |
| **Factory-provisioned device** | The vendor: Secure Boot digest, flash-encryption key, HMAC_UP root and update-key table are established during manufacturing | No, not completely. One-way vendor eFuses cannot be unburned; see Section 4 |

A vendor should offer an **unprovisioned or owner-key edition** for customers
who want no vendor trust. A customer who wants zero trust in the vendor should
start from such hardware, build from source, and burn their own keys before
entering any real data.

## 3. Self-owned device workflow (owner-provisioned)

Start with a blank ESP32-S3 board whose eFuse summary shows no Secure Boot
digest, no flash-encryption key and no device HMAC_UP key. Never run this
workflow on a device containing data or on a vendor-provisioned unit: eFuse
burning is permanent. Review
[`PRODUCTION_PROVISIONING.md`](PRODUCTION_PROVISIONING.md) for the full
hardware warning and eFuse layout.

### 3.1 Generate your own update key table

Firmware updates are verified with Ed25519 public keys embedded in the app.
The default development/production tables can be replaced at build time with a
custom table; no source edit is required.

One-command key bundle (recommended first step):

```bash
uv run --with pynacl --no-project python3 tools/osm_dev/owner_init.py \
    --out ~/osm-owner --label owner --with-device-root-key
```

This creates a mode-700 directory with `update_signing_key.hex`,
`update_keys.conf`, `README.txt` and a one-device `hmac_up_key.bin` template.
If `espsecure.py` is on `PATH` it also generates
`secure_boot_signing_key.pem`; otherwise run the `espsecure.py` command below.
The tool never opens a serial port or burns an eFuse. The manual equivalent
(`fw_pack.py keygen` creates the seed mode 0600 and refuses to overwrite an
existing file unless `--force` is passed):

```bash
mkdir -p ~/osm-owner && chmod 700 ~/osm-owner

# Private update signing seed (keep offline, never commit)
uv run --with pynacl --no-project python3 tools/osm_dev/fw_pack.py keygen \
    --output ~/osm-owner/update_signing_key.hex --public-hex \
    > ~/osm-owner/update_public_key.txt
chmod 600 ~/osm-owner/update_signing_key.hex

# Public trust table used by the firmware build
printf 'owner=%s\n' "$(cat ~/osm-owner/update_public_key.txt)" \
    > ~/osm-owner/update_keys.conf
```

The trust-table file format is one `label=<64-hex public key>` per line
(comments start with `#`; up to 8 keys are supported). Multiple keys support
rotation: build with old and new public keys, sign the bridge release with the
old private key, then switch signing to the new key and later remove the old
one. The label `owner` is cosmetic; the device reports the key type as
`custom` to the Companion App so the public dev/prod catalog is not selected
by mistake.

### 3.2 Generate your Secure Boot v2 key

```bash
espsecure.py generate_signing_key --version 2 --scheme rsa3072 \
    ~/osm-owner/secure_boot_signing_key.pem
chmod 600 ~/osm-owner/secure_boot_signing_key.pem
```

Keep the Secure Boot private key offline or in an HSM. It signs the bootloader
and application image at build/flash time.

### 3.3 Select your eFuse and download policy

The production overlay
[`firmware/sdkconfig.production.defaults`](../firmware/sdkconfig.production.defaults)
enables Secure Boot v2, flash encryption in release mode, HMAC_UP-only device
root (`CONFIG_OSM_REQUIRE_EFUSE_ROOT=y`), OTA rollback/anti-rollback with the
repository `SECURITY_VERSION`, the production partition layout
(`partitions_production.csv`) and `CONFIG_SECURE_DISABLE_ROM_DL_MODE=y`
(permanently disables USB/UART ROM download after first boot).

That download lock is one-way. Before first boot, decide whether you want:

- **Final production lockdown (recommended once tested):** keep
  `CONFIG_SECURE_DISABLE_ROM_DL_MODE=y`. Recovery/update is through your
  signed `.osmfw` updates only.
- **Owner bring-up/recovery:** maintain your own copy of the defaults or
  overlay with ROM download or Secure Download mode enabled until you have
  tested updates; then burn the lockdown bit deliberately. If you choose
  re-flashable Secure Boot/flash-encryption configurations, review ESP-IDF's
  Secure Boot reflashable mode requirements first.

### 3.4 Build firmware with your keys

The manual ESP-IDF flow is the same as in
[`PRODUCTION_PROVISIONING.md`](PRODUCTION_PROVISIONING.md), adding your custom
update table; the `./dev` shortcut accepts both keys directly:

```bash
cd firmware
export IDF_TOOLS_PATH=$HOME/opt/esp-idf-tools
. ~/opt/esp-idf-v5.5.5/export.sh

# Option A: helper CLI (uses production defaults + signing key + your update table)
cd ..
./dev firmware build --prod \
    --signing-key ~/osm-owner/secure_boot_signing_key.pem \
    --update-keys-file ~/osm-owner/update_keys.conf

# Option B: explicit IDF command for custom sdkconfig defaults/overlay
cd firmware
idf.py -B build-prod \
    -DSDKCONFIG=/tmp/osm-owner-sdkconfig \
    -DSDKCONFIG_DEFAULTS="$PWD/sdkconfig.defaults;$PWD/sdkconfig.production.defaults;/path/to/owner-overlay" \
    -DOSM_FW_UPDATE_KEYS_FILE="$HOME/osm-owner/update_keys.conf" \
    build
```

The generated trust table is written into the build directory as
`osm_fw_update_keys_generated.h`; an invalid key table fails configuration
with a clear error. Production profile configure/build also enforces Secure
Boot v2, release flash encryption, eFuse root requirement, anti-rollback and
matching secure version before compiling. Dev profile builds (`./dev firmware build
--update-keys-file ...`) accept the same override with no Secure Boot/eFuse
requirements for simulator or bench testing. There is no hidden fallback: if
`OSM_FW_UPDATE_KEYS_CUSTOM` is set, the checked-in dev/prod keys are not
compiled in.

### 3.5 Provision the blank board with your own root and boot chain

Use the eFuse procedure in
[`PRODUCTION_PROVISIONING.md`](PRODUCTION_PROVISIONING.md#4-factory-provisioning-procedure)
with the keys you generated, not vendor keys:

1. Inspect `espefuse.py --chip esp32s3 --port <PORT> summary` and confirm the
   chip is blank (no Secure Boot digest, no flash key, no HMAC_UP block).
2. Generate a fresh random 32-byte HMAC_UP key per device and burn it into a
   verified free key block (`burn_key BLOCK_KEYn ... HMAC_UP`), then delete the
   temporary copy. Never reuse it across devices.
3. Flash your `build_prod` image from a clean storage image and let the first
   boot complete without interruption. Secure Boot v2 burns your public-key
   digest, flash encryption generates and burns its XTS key and encrypts the
   partition in place, and anti-rollback programs `SECURITY_VERSION`.
4. Verify with `espefuse.py summary` that Secure Boot, flash encryption,
   HMAC_UP purpose/protection, anti-rollback and your chosen ROM-download
   policy are present and that no unexpected key blocks are used.
5. Boot the device, complete Setup and confirm `OSM:DIAG` reports
   `update_key: "custom"` and your firmware version/build.

Only after this point should the device hold real keys, contacts or messages.
If a board has already been provisioned by someone else, do not burn or flash
it; use a blank board.

### 3.6 Pack and install updates with your own key

Pack `.osmfw` packages with your 32-byte Ed25519 seed:

```bash
uv run --with pynacl --no-project python3 tools/ci/pack_firmware.py \
    --profile prod --image firmware/build-prod/osm_firmware.bin \
    --key-file ~/osm-owner/update_signing_key.hex \
    --update-keys-file ~/osm-owner/update_keys.conf \
    --out ~/osm-owner/osm_firmware-owner.osmfw
```

`--key-file` takes precedence over `OSM_FW_SIGNING_KEY` and prints `key custom`
when used. Packing checks that the seed's public key is present in the built-in
production table or in `--update-keys-file` (required for custom owner keys),
reads/validates the image once and enforces the 2 MB ES3C35P OTA slot limit
(`0x200000`). The build output is `firmware/build-prod/osm_firmware.bin` with
either build option above; the 0.6.2 validation snapshot of the locally built
Secure Boot-signed production image (local signing key; not flashed, no eFuses
burned) is 1,380,352 B / `0x151000` (unsigned 1,376,256 B / `0x150000` + 4 KiB
signature; a `.osmfw` adds the 256-byte header → 1,380,608 B total), and CI
publishes production packages only when repository update-signing secrets are
configured.

Upload the `.osmfw` through the Companion App's **Firmware update** card and
approve physically on the device. The browser checks the package structure and
SHA-512; the device verifies the image hash, Ed25519 signature against your
custom table, app descriptor and security/anti-rollback policy before
selecting the inactive slot. The Companion App's public catalog
**Check latest** flow lists stable GitHub Releases and only matches `dev`/`prod`
packages for the device's board/update-key type; custom `owner` builds use the
local file selector.

### 3.7 Reproducible production builds

Production builds require `CONFIG_APP_REPRODUCIBLE_BUILD=y` and derive
`osm_get_build_date()` from `SOURCE_DATE_EPOCH` (if set) or the current git
commit timestamp instead of compile time. With the same ESP-IDF version,
compiler/toolchain and source commit, rebuilding with
`./dev firmware build --prod --clean --fresh-config --signing-key ... \
--update-keys-file ...` produces byte-identical unsigned images:
`firmware/build-prod/osm_firmware-unsigned.bin` and
`firmware/build-prod/bootloader/bootloader-unsigned.bin`. The Secure Boot
signed `osm_firmware.bin` / `bootloader.bin` append an RSA-PSS signature
sector whose random salt makes the signed file hash differ between builds;
its payload prefix matches the reproducible unsigned image exactly (`cmp -n
$(stat -c%s osm_firmware-unsigned.bin) osm_firmware.bin
osm_firmware-unsigned.bin`). Because `.osmfw` packages contain the signed app
image, package hashes also differ by that signature salt even when the
unsigned payload is identical. Dirty tracked sources add `-dirty` to the build
id (both simulator and firmware builds regenerate `osm_build_id.h` on every
build via `tools/ci/write_build_id.cmake`, rewriting it only when the
identity changes), and different toolchain/IDF versions can change code
generation.
Owners can compare a rebuilt unsigned image (or signed-image payload prefix)
against the vendor's published build; current release tooling publishes signed
images/packages and `SHA256SUMS`, so a vendor should also publish the unsigned
SHA-256 (or owners can compare the signed payload prefix to a local rebuild)
before trusting a factory-provisioned device.

### 3.8 Rotating your own keys

- **Update key:** build a bridge release containing both old and new public
  keys in `update_keys.conf` and sign it with the old update key; install it,
  switch signing to the new key, then ship a later release with only the new
  public key.
- **Secure Boot key:** ESP32-S3 Secure Boot v2 supports multiple key digests
  and revocation bits for controlled migration; plan eFuse block usage and
  test the migration on a spare device before relying on it. Keep offline
  backups of every key needed to recover a bricked unit.
- **HMAC_UP root and flash-encryption key:** a burned HMAC_UP key or flash
  encryption key cannot be replaced in place. Changing either requires a
  device re-provisioning and destroys access to old data, or new hardware.

## 4. Factory-provisioned devices and ownership limits

A unit manufactured and provisioned with vendor keys works out of the box and
accepts vendor-signed `.osmfw` updates. It **cannot** be fully converted into
a device that trusts only owner keys, because:

- ESP32-S3 Secure Boot eFuse digests, the flash-encryption key and the
  HMAC_UP device root are one-way. Vendor-provisioned units have them burned
  before shipment.
- The immutable ROM/second-stage bootloader verifies the boot image against
  burned Secure Boot digests. Unsigned or owner-signed firmware does not boot.
- The app update engine only accepts updates signed by keys embedded in the
  running firmware; a vendor-signed app can be built with more public keys or
  a custom key table, but signing and flashing it still requires the vendor's
  Secure Boot/update keys. That would still leave vendor key control in the
  boot chain and is not equivalent to ownership.
- Replacing flash encryption or the HMAC_UP root after data exists would make
  old data unrecoverable anyway (the vault wrapping key derives from the device
  root and PIN), and hardware eFuses cannot be unburned.

These limits also mean a factory-provisioned device still trusts the vendor's
signed firmware chain. The data-safety guarantees below assume an attacker does
not hold a trusted Secure Boot/update signing key; a malicious vendor-signed
firmware could execute on-device with access to the HMAC oracle and observe the
PIN or wrapped vault data.

Practical options for a customer who does not want to trust vendor keys:

1. **Buy/use an owner-provisioned edition** (blank eFuses) and follow Section
   3 on your own hardware and keys.
2. **Supply your keys at manufacturing**: a vendor can provision a unit with
   your Secure Boot digest, flash-encryption/HMAC material, update key table
   and signed build, but you must trust the factory process and verify the
   resulting `espefuse.py summary`, firmware build and diagnostics yourself.
   The manufacturer must not retain your private keys.
3. **Use factory-provisioned hardware for vendor-trusted operation** and
   accept that removing vendor trust requires replacing the module/SoC or
   buying owner-edition hardware.

### Data safety when someone tries to reflash or "own" a provisioned unit

Trying to install custom firmware, replace keys or access flash does not
provide a path to old encrypted messages:

- Secure Boot v2 rejects unsigned/incorrectly signed bootloaders and apps;
  the update engine separately verifies `.osmfw` hashes, Ed25519 signatures and
  the app descriptor before selecting an OTA slot.
- With flash encryption enabled, raw flash reads and UART download dumps yield
  ciphertext; the flash-encryption key stays read-protected in eFuse.
- Vault files are `OSM2` authenticated ciphertext under a random `K_vault`
  wrapped by PBKDF2(PIN) plus the device root; modifying firmware cannot unwrap
  it without the PIN. A failed or valid ownership re-provision starts from an
  erased storage partition, destroying the wrapped key and old data rather than
  exposing it.
- If a provisioned device is transferred, retired or serviced, **erase
  internal data and erase/format or discard any microSD card separately**.
  On an unlocked device with a configured PIN and ready vault, **Device &
  Hosts → Settings → RESET → Erase all data** (confirmed) destructively
  erases the internal LittleFS storage partition (lock/device/host/vault
  files) and NVS (dev root fallback, clock and marker) on firmware or
  deletes `osm_data.img` on desktop (keeping `device_root.bin` as the
  simulator analog of the one-way hardware root), wipes RAM/UI vault/device/
  host/outbox/legacy locked-inbox state, zeroizes static storage/lock keys and
  restarts to fresh Setup (desktop simulator exits cleanly; the firmware
  eFuse-MAC device ID persists). A failed/interrupted firmware erase fails
  closed and is completed by an NVS pending marker on the next boot. It refuses while locked, while the
  vault is not ready or while a firmware update is active. This is a data
  erase, not a full ownership transfer: burned Secure Boot, flash-encryption
  and HMAC_UP roots remain one-way, the microSD card is not touched, and a
  factory-provisioned unit still trusts the vendor-signed boot chain. On a
  production-locked unit with `CONFIG_SECURE_DISABLE_ROM_DL_MODE=y` and flash
  encryption release mode, if the PIN/control is lost or authorized
  rework/ownership release is required there is still no normal serial
  erase path: use a signed wipe/owner firmware update installed with a
  trusted key, an authorized fixture holding matching keys, or authorized
  rework. On owner-built hardware where you hold the keys, build a signed
  wipe image or use the provisioning/reflash procedure before handing it
  over. The microSD card is an encrypted history mirror, not a transferable
  identity vault, but erasing it prevents old ciphertext from leaving with
  the device. A new owner who requires no trust in the previous owner's
  vendor trust chain must start from blank hardware or have the module/SoC
  replaced; erasing storage does not remove burned vendor eFuse roots.
- A stolen **owner-provisioned** device is only as strong as the owner's
  provisioning: enabling ROM download mode, leaving `CONFIG_OSM_REQUIRE_EFUSE_ROOT`
  off, or disabling Secure Boot/flash encryption makes physical attacks easier.
  Keep the same hardened defaults as production when using real data.

## 5. Current implementation and follow-on roadmap

Already implemented:

- Custom update trust-table generation (`tools/ci/gen_update_keys.py`) and
  build-time override `OSM_FW_UPDATE_KEYS_FILE` for firmware and simulator
  builds, including `./dev firmware build --update-keys-file PATH`.
- Offline owner key-bundle generator `tools/osm_dev/owner_init.py` (update
  signing key + trust table, optional Secure Boot PEM and HMAC_UP template,
  checklist).
- Owner-provisioned production builds using `./dev firmware build --prod
  --signing-key PATH --update-keys-file PATH` with the existing Secure Boot v2,
  flash encryption, HMAC_UP root, anti-rollback and partition layout.
- `update_key: "custom"` in diagnostics so owner builds are distinguishable
  from `dev`/`prod` catalog packages.
- Unlocked-device, confirmed in-device **Erase all data** flow in **Device &
  Hosts → Settings → RESET**: refuses locked, vault-not-ready or
  update-active states; erases internal LittleFS storage and NVS (desktop
  deletes `osm_data.img`; the desktop `device_root.bin` remains as the
  simulator analog of the one-way eFuse root), wipes RAM/UI vault, device,
  host, outbox and legacy locked-inbox state, zeroizes static storage/lock/vault key
  material, and restarts to Setup (desktop simulator exits cleanly); a
  pending-erase marker in NVS lets boot recovery finish and verify an
  interrupted erase (boot recovery failure retries/restarts fail-closed).
  Corrupt lock/vault files expose a confirmed lock-screen **Erase and recover**
  path performing the same internal storage/NVS wipe. Leaves eFuse roots and
  microSD card untouched; the hardware-derived device ID persists across erase
  on firmware.
- Reproducible production builds (`CONFIG_APP_REPRODUCIBLE_BUILD=y` plus
  deterministic `OSM_BUILD_DATE` from `SOURCE_DATE_EPOCH`/git commit time)
  producing byte-identical unsigned app/bootloader images for vendor-commit
  verification (signed Secure Boot images differ only in the randomized
  RSA-PSS signature sector).
- Data-safe ownership model documented above: self-owned provisioning,
  rotation guidance and one-way eFuse limits.

Planned/optional follow-on work (not yet required for self-owned builds):

- Extend `owner_init.py` with an optional local sdkconfig overlay/automated
  provisioning commands (currently it prints the checklist and never touches
  serial/eFuse).
- A first-class "open edition" manufacturing/shipment configuration and
  owner-key enrollment option for customers who do not want to run eFuse
  provisioning themselves.
- Deeper release-ownership flow beyond the confirmed data erase: guided
  microSD retirement and a factory/provisioning rework checklist, plus
  transfer-of-control guidance for factory-provisioned hardware. Hardware
  eFuse root / Secure Boot / flash-encryption key replacement remains
  one-way: a transfer requiring no vendor trust still needs owner-provisioned
  blank hardware or module/SoC replacement.
- Optional Secure Boot v2 multi-digest ownership migration on blank/provisioned
  designs where the key-slot budget and revocation strategy are designed in
  advance.
