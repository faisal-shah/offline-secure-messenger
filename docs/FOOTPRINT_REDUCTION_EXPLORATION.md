# Footprint Reduction Exploration

Branch: `feature/footprint-reduction` (based on v0.3.0 `ce2b453`).
All measurements are from building this tree with ESP-IDF v5.5.5 and from
tests run without physical hardware. No eFuses were burned and no board or
serial device was touched.

## Headline results

| Artifact | v0.3.0 baseline | Current | Delta |
|---|---:|---:|---:|
| Dev app (`firmware/build/osm_firmware.bin`) | 1,520,800 B (`0x1734a0`) | 1,023,440 B (`0xf9dd0`) | -497,360 B (-32.7%) |
| Signed production app (`build-prod/osm_firmware.bin`) | 1,445,888 B (`0x161000`) | 921,600 B (`0xe1000`) | -524,288 B (-36.3%) |
| Unsigned production app | 1,441,792 B (`0x160000`) | 917,504 B (`0xe0000`) | -524,288 B (-36.4%) |
| QEMU test app (`build-qemu/osm_firmware.bin`) | 997,680 B | 603,776 B (`0x93680`) | -393,904 B (-39.5%) |
| Dev bootloader | 22,368 B (`0x5760`) | 21,264 B (`0x5310`) | -1,104 B |
| Production signed bootloader | 49,152 B (`0xc000`) | 45,056 B (`0xb000`) | -4,096 B |
| Static internal SRAM, dev (DIRAM summary) | 150,691 B | 132,071 B | -18,620 B |
| Static internal SRAM, production | 135,703 B | 117,311 B | -18,392 B |
| Static PSRAM `.ext_ram.bss` | 1,012,184 B | 491,972 B | -520,212 B |
| Worst-case message save heap buffer | 557,312 B | ~19 KB (two 4 KiB streaming writers + line) | ~-538 KB |
| Worst-case message load heap buffer | ~557 KB | ~11 KB (reader + line buffer) | ~-546 KB |

Flash impact:
- The full-featured production image now occupies 0.88 MiB signed
  (`0xe1000`), not 1.38 MiB. It fits the existing optional 4 MB
  `partitions_4mb_production.csv` `0x170000` OTA slots with 585,728 B raw
  headroom (baseline production used the 0x161000 maximum aligned image and
  had zero aligned growth room). The dev image now fits the QEMU 1 MB
  factory slot with 25,136 B free and the 4 MB dev `0x170000` slot with
  483,888 B free.
- Production flash segments: `.text` 661,104 B + `.rodata` 123,548 B
  (baseline 967,296 B + 293,500 B); unsigned binary 917,504 B, signed adds
  the 4 KiB signature sector.
- Static PSRAM is down 520,212 B because `message_t` no longer stores a
  2 KiB ciphertext copy per message; a 16-byte SHA-512 digest is stored
  instead. Message save/load no longer materialize the complete JSON file in
  RAM, so peak transient PSRAM use is no longer proportional to the message
  count.

## Method and profiles measured

- Dev: `./dev firmware build --fresh-config` (`sdkconfig.defaults`,
  16 MB flash, 8 MB octal PSRAM, debug UI and logs on).
- Production: `./dev firmware build --prod --signing-key
  /tmp/fp-meas/ephemeral_signing_key.pem --fresh-config` using
  `sdkconfig.production.defaults` (Secure Boot v2, flash encryption,
  anti-rollback, eFuse root required, serial/logs/debug UI off). The
  signing key is an ephemeral RSA-3072 key generated only for measurement;
  it is not committed.
- QEMU: `./dev firmware qemu-test --fresh-config` (`sdkconfig.qemu.defaults`).
- Size/RAM data: `esp_idf_size --format text/json`,
  `esp_idf_size --archives`, link map/ELF regex attribution, `readelf`
  sections and symbols, and QEMU boot heap measurements.
- Simulator LVGL heap: temporary `lv_mem_monitor()` instrumentation in the
  simulator built-in LVGL allocator, and temporary `heap_caps_get_free_size()`
  prints around `app_init()` in the QEMU profile (removed after measuring).
- Baseline tree numbers match the documented v0.3.0 baseline (dev
  1,520,800 B; production signed 1,445,888 B; QEMU 997,696 B documented,
  997,680 B measured here because the tree was two bytes different at build
  time).

## Baseline component breakdown (v0.3.0, dev archive table)

`esp_idf_size --archives` includes linked archive code/rodata and IRAM code.
The large `libesp_app_format` row is the linker-merged string/constant pool
attributed to the first contributor (IDF log/assert/error strings plus app
strings); attribution of that merged section moves between archives when
logging changes, so compare totals and logical groups.

| Archive/component | Flash bytes | Notes |
|---|---:|---|
| `liblvgl__lvgl.a` (LVGL 9.4) | 452,050 | 276,736 text + 175,234 rodata; 171,091 B was 7 Montserrat fonts alone |
| `libmain.a` (shared app + board) | 214,733 | App/UI/data/crypto/transport + LittleFS; `.ext_ram.bss` 996,448 B in `g_app` |
| `libesp_app_format.a` (merged strings) | 132,958 | Mostly log/assert/file-path strings in baseline dev |
| `libbt.a` (NimBLE host) | 100,964 | Peripheral+broadcaster, default services and SM compiled |
| `libbtdm_app.a` (BLE controller) | 91,634 | Precompiled controller |
| `libc.a` (newlib normal) | 71,316 | printf/scanf families; vfprintf/svfprintf/svfscanf/svfiscanf alone ~42 KB |
| `libmbedcrypto.a` | 50,011 | All default curves, GCM/CCM/CMAC, ECP/ECDSA/bignum/P-256, TLS-side modules |
| `libesp_hw_support.a` | 48,220 | |
| `libphy.a` | 35,605 | |
| `libhal.a` | 28,896 | |
| `libfatfs.a` | 24,920 | microSD FAT32 with LFN heap |
| `libfreertos.a` | 24,338 | trace facility enabled for task diagnostics |
| Other IDF/system/drivers/storage | remainder of 1,510,445 archive total | ~28% of image |
| LVGL screens + fonts | included above | Fonts 10/12/14/16/20/24/40 = 171,091 B rodata |

Baseline RAM:
- Dev DIRAM summary 150,691 B (`.data` 22,084, `.bss` 27,232,
  IRAM/DIRAM code 101,375); IRAM 16,384 B (vectors + IRAM code).
- Production DIRAM 135,703 B; production `.bss` 19,336 B, `.data` 19,528 B.
- `.ext_ram.bss` 1,012,184 B = `g_app` 996,448 B + FIDO BSS 15,558 B +
  NimBLE tiny statics. `message_t` was 3,096 B (1,024 plaintext + 2,048
  ciphertext + metadata) × 256 = 792,576 B of `g_app`.
- LVGL task frame buffers: 2 × 320 × 40 × 2 B = 51,200 B internal DMA RAM.
- Task stacks: main 8 KiB, LVGL/app 16 KiB, NimBLE host 6 KiB; NimBLE
  MSYS1 48 × 256 B = 12,288 B, MSYS2 24 × 320 B = 7,680 B; transport RX
  event queue 48 × ~208 B ≈ 10 KiB (dynamic internal heap), 4 transport
  RX reassembly buffers inside `g_app` = 4 × 4,096 B = 16,384 B.
- LVGL heap at `app_init` after creating all 20 screens: 371,456 B in the
  simulator's built-in LVGL allocator (see screen trace below). Production
  and QEMU use `LV_USE_CLIB_MALLOC`; actual QEMU PSRAM heap consumption for
  the same screens with production-style names disabled was 242,696 B.

### Baseline LVGL per-screen heap trace (simulator builtin allocator)

All screens are created eagerly in `app_init()`. Deltas are incremental
allocations; total after all screens was 371,456 B (vs 12,552 B before UI
screens).

| Screen | Incremental bytes |
|---|---:|
| `ui_common` + keyboard + wake overlay | 2,664 |
| Home | 19,336 |
| FIDO | 12,560 |
| Setup | 17,760 |
| Contacts | 22,312 |
| Key exchange | 12,512 |
| Inbox | 11,448 |
| Conversation | 19,784 |
| Assign key | 15,888 |
| Time | 15,032 |
| Hosts (tabs/panels/modals) | 45,608 |
| Diagnostics | 20,560 |
| microSD | 18,112 |
| Outbox | 14,488 |
| Passwords | 15,696 |
| Password entry | 33,552 |
| Authenticator | 17,488 |
| TOTP entry | 25,824 |
| Lock | 8,872 |
| Update | 6,880 |
| FIDO prompt | 5,192 |

## Prototype changes and measured impact

Commits on this branch:
- `1365e88` Cut firmware flash and RAM footprint.
- `62e5bf8` Stream message history save/load in 4 KiB chunks.
- `80f0592` Trim BLE/mbedTLS and production UI metadata.

### Flash reductions (measured stepwise on dev unless noted)

| Change | Measurement | Delta |
|---|---:|---:|
| Baseline dev app | 1,520,800 B | |
| `CONFIG_COMPILER_OPTIMIZATION_SIZE` (-Os) + `CONFIG_LIBC_NEWLIB_NANO_FORMAT` | 1,331,824 B | -188,976 B |
| LVGL Kconfig trim (widgets/draw formats/default font/examples) | 1,238,240 B | -93,584 B |
| NimBLE unused GATT services, coded PHY, NimBLE log level NONE | 1,216,608 B | -21,632 B |
| `CONFIG_COMPILER_OPTIMIZATION_ASSERTIONS_SILENT` (assert still aborts, strings dropped) | 1,173,280 B | -43,328 B |
| Firmware-only subset Montserrat fonts + remove 24 px font, popup/24 px labels → 20 px | 1,063,104 B | -110,176 B |
| Reject message ciphertext copy + new `fmt_util` integer formatters | 1,064,224 B | +1,120 B |
| Streaming OSM2 reader/writer for messages | 1,068,384 B | +4,160 B |
| NimBLE SM/LE encryption off (−24,406 B) + mbedTLS P-256-only/trim modules (−19,140 B) | 1,023,632 B | -44,752 B |
| Production-only object names off, error-name lookup off, silent panic reboot, production build | 921,600 B signed | total -524,288 B vs baseline |
| QEMU test binary after all trims | 603,776 B | -393,904 B vs baseline |

Optional measurements (not enabled in the committed defaults):
- `CONFIG_COMPILER_STACK_CHECK_MODE_NONE`: -16,336 B flash, but removes stack
  canaries; production CMake deliberately requires `CONFIG_COMPILER_STACK_CHECK`,
  so keep enabled.
- `CONFIG_COMPILER_OPTIMIZATION_ASSERTIONS_DISABLE` instead of silent:
  additional -7,920 B, but compiles out null/bounds checks; keep silent.
- `CONFIG_LV_DRAW_SW_COMPLEX=n` + `CONFIG_LV_USE_FONT_PLACEHOLDER=n`:
  -14,784 B flash, removes shadows/transform rendering (flat UI) and
  missing-glyph placeholder boxes. Deferred as a visual-compromise option.

Notes on the build-level trims:
- `-Os` shrinks code across LVGL, NimBLE, mbedTLS, app and IRAM code.
  The QEMU test profile's main task stack had to be raised from 8 KiB to
  16 KiB because the test harness's large locals sit on the main task when
  built with `-Os`; production/dev keep 8 KiB and app init uses heap for
  streaming buffers. Real-hardware stack high-water marks were not measured
  (no hardware access).
- Newlib nano does not implement `%lld`/`%llu` or float conversions. All
  occurrences were replaced with `osm_i64_to_dec`/`osm_u64_to_dec` and
  integer size formatting in `osm/src/fmt_util.c/.h`; QEMU tests confirm
  64-bit time handling and the TOTP RFC vector. New firmware code must not
  introduce `%ll` or `%f` printf/scanf formats.
- LVGL trim disabled all widget classes not referenced by the shared UI
  (arc, chart, calendar, checkbox, dropdown, image, keyboard widget, list,
  menu, msgbox, roller, scale, span, spinbox, spinner, switch, table,
  tabview, tileview, win, observer, grid, simple theme) and color formats
  other than RGB565/A8. The custom on-screen keyboard is buttonmatrix-based,
  not `lv_keyboard`.
- Subset fonts were generated from LVGL's bundled Montserrat-Medium.ttf and
  FontAwesome5 woff with `lv_font_conv` 1.5.2 (4 bpp, no compression,
  `--force-fast-kern-format`): sizes 10/12/14/16/20 include ASCII 0x20-0x7F,
  0xB0, 0x2022 and the 26 `LV_SYMBOL_*` glyphs used by the UI; size 40
  contains only space, `-`, `0-9`, `:`, `A`, `M`, `P` for the lock clock and
  TOTP code (keyboard popup now uses 20 px). Exact regeneration options are
  recorded in the generated file headers; generated files live in
  `firmware/fonts/` and are compiled by `firmware/main/CMakeLists.txt`.
  `lv_font_montserrat_24` is removed from the UI.
- NimBLE trims disabled the 12 unused default GATT service profiles, LE
  coded PHY (2M PHY stays for fast OTA), NimBLE logging, and the host
  Security Manager / LE encryption code. The GATT characteristics never set
  ENC/AUTH permissions and the app protocol is the security boundary
  (application tokens + X25519/NaCl envelopes); this does not change current
  runtime security, but any future OS-level BLE bonding needs SM re-enabled.
- mbedTLS keeps only SECP256R1 ECP/ECDSA/bignum/ASN.1 write (FIDO2 ES256),
  SHA-1/256/512 + MD/HMAC (TOTP, lock PBKDF2), AES-GCM (TOTP provisioning)
  and AES hardware acceleration. Disabled other curves, ECDH, CCM, CMAC,
  PKCS7, PEM and X.509 CRL/CSR parsing options. QEMU now checks P-256 ECDSA
  keygen/pubkey/sign, AES-256-GCM roundtrip, and TOTP RFC 6238 vector in
  addition to existing checks (125 checks total, up from 122).

### RAM reductions

1. Message ciphertext removal (`1365e88`):
   - `message_t` now stores 1,024 B plaintext + 8 B timestamp + 16 B
     SHA-512/128 ciphertext digest instead of a 2,048 B ciphertext copy
     (3,096 B → 1,064 B on the 64-bit host layout).
   - `g_app` 996,448 B → 476,256 B; `.ext_ram.bss` 1,012,184 B →
     491,972 B (−520,212 B) with FIDO/NimBLE BSS unchanged.
   - Outgoing messages encrypt in the send path (`messages_make_ciphertext`)
     instead of inside `messages_add`; incoming messages decode and store a
     digest. The digest is saved as an optional `"ch"` hex field in the
     message JSON so duplicate replay rejection survives reloads (previously
     ciphertext was not persisted, so replay detection only worked within a
     session). Old JSON without `"ch"` loads with a zero digest.
   - Internal static `.bss` and `.data` also fell through `-Os`/trims:
     production `.bss` 19,336 → 15,392 B, `.data` 19,528 → 15,112 B;
     live static SRAM summary 135,703 → 117,311 B.

2. Streaming message save/load (`62e5bf8`):
   - `secure_storage.c/.h` gained incremental OSM2 writer/reader APIs in
     addition to whole-file read/write. Writers accept the exact total
     length first (two-pass count then emit), write 4,096 B plaintext /
     4,112 B sealed chunks, and atomically rename/commit the temp file.
     Readers authenticate chunks on demand and `finish` drains/authenticates
     any unread chunks.
   - `messages_save()` emits JSON through a 256 B buffered sink directly to
     internal and (if mounted) SD writers; `messages_load()` parses one JSON
     record line at a time (heap line buffer ~2.5 KiB + 256 B input buffer +
     8.2 KiB reader/writer chunk buffers). Worst-case save/load buffer drops
     from 557,312 B / ~557 KB to ~19 KB / ~11 KB.
   - On-disk OSM2/JSON format, fail-closed checks, SD mirror repair, and SD
     archive fallback semantics are preserved; QEMU persistence and
     simulator tests pass.

3. `fw_update.c` protocol parsing (`80f0592`):
   - Removed the 4,097 B internal `s_env_buf` copy by parsing the transport
     receive slice directly with length-aware prefix matching and a new
     `crypto_b64url_decode_n()` cursor decoder. Saves 4,096 B `.bss`.

4. Production UI metadata off (`80f0592`):
   - `ui_set_name`/`ui_set_name_fmt` become compile-time no-ops in
     production/QEMU builds (`UI_OBJ_NAMES` in `ui_common.h`), dropping name
     string literals and LVGL name storage/spec allocation. Dev/simulator
     keep names for the touch test harness.
   - Modal hiding/counting, keyboard wipe and swipe blocking no longer walk
     the tree looking up `"modal"` / `"keyboard"` object names: modals are
     registered in `ui_common.c` (`ui_modal_hide_all`,
     `ui_modal_visible_count`), and wiping masks all textareas. This keeps
     lock/erase modal hiding and Home-swipe blocking behavior without names.
   - QEMU PSRAM heap for `app_init` screens measured 242,696 B with names
     off vs 246,312 B with names forced on (−3.6 KB heap; flash savings
     are mostly the name literals/calls).
   - Production also disables `CONFIG_ESP_ERR_TO_NAME_LOOKUP` and uses
     `CONFIG_ESP_SYSTEM_PANIC_SILENT_REBOOT`; dev retains error names and
     panic output.

### Remaining RAM and product-compromise analysis

Measured final static PSRAM and runtime pieces:

| Item | Bytes | Notes |
|---|---:|---|
| `.ext_ram.bss` | 491,972 | `g_app` 476,256 + FIDO 15,558 + NimBLE ~158 |
| `g_app` messages (256 × 1,064) | 272,384 | 57% of `g_app` |
| `g_app` locked inbox (32 × 2,352) | 75,264 | 16% |
| `g_app` outbox (32 × 2,100) | 67,200 | 14% |
| `g_app` passwords (16 × 1,600) | 25,600 | 5.4% |
| `g_app` transport clients (rx_buf 4 × 4,096) | 16,712 | 3.5% |
| `g_app` contacts (32 × 344) | 11,008 | 2.3% |
| `g_app` TOTP entries (16 × 252) | 4,032 | 0.8% |
| `g_app` pending keys + hosts + sessions + misc | 4,056 | ~1% |
| LVGL UI heap at boot (QEMU clib malloc measurement) | 242,696 | all 20 screens, names off |
| Transient message save/load buffers | ~11–19 KB | independent of message count |
| LVGL frame buffers (internal DMA) | 51,200 | 2 × 320 × 40 × 2 B |
| Internal static SRAM (production) | 117,311 | 15,112 data + 15,392 bss + 86,807 IRAM/DIRAM text |
| `s_chunk_buf` + `s_fw` (OTA, internal bss) | 4,456 | keep chunk buffer internal for flash writes |
| `app.c` static diagnostics envelope buffer (internal bss) | 2,048 | candidate to stream/free |
| `hal_diag` task snapshot (internal bss) | 864 | diagnostics only |
| NimBLE MSYS1 + MSYS2 (dynamic internal heap) | 19,968 | 48×256 + 24×320 |
| Transport RX/state queues (dynamic internal heap) | ~10,200 | 48 events × ~208 B + 16 state events |
| Task stacks (main/LVGL/NimBLE, configured) | 30,720 | plus idle/timer/other IDF tasks |

Lean-capacity measurement (temporary build, not committed): changing
`MAX_CONTACTS=16`, `MAX_MESSAGES=64`, `MAX_OUTBOX=16`,
`MAX_LOCKED_INBOX=16`, `MAX_PM_ENTRIES=8`, `MAX_TOTP_ENTRIES=8` reduced
`.ext_ram.bss` from 491,972 B to **196,132 B** with no flash increase
(1,023,408 B dev). `g_app` falls to ~180 KB. Capacities remain compile-time
constants in `osm/src/app.h` / `passwords.h` / `totp_store.h`; product
compromises are listed in the tiers below.

If the UI is kept as-is:
- 2 MB PSRAM (ESP32-S3FH4R2) is comfortable: ~492 KB static + ~243 KB UI
  heap + ~19 KB stream buffers + bounded dynamic list rows leaves roughly
  1 MB free for growth/fragmentation.
- 1 MB PSRAM is tight at default capacities (only ~500 KB heap above static
  with 243 KB UI + stream + rows), comfortable with the lean capacities
  above (~196 KB static) or with lazy screen creation.
- 512 KB PSRAM is not enough for default capacities/UI; possible with lean
  caps + lazy screens/no-shadow UI and careful dynamic list behavior, but not
  demonstrated.
- No PSRAM (ESP32-S3 internal 512 KB SRAM only) is not possible with the
  current UI/data model: `g_app` alone is 476 KB (or 196 KB lean) and LVGL's
  eager screen heap is ~243 KB, in addition to ~117 KB static internal SRAM,
  ~30 KB configured task stacks, ~30 KB NimBLE/transport internal heap, and
  51 KB DMA frame buffers. Eliminating PSRAM requires both a data-model
  change (windowed on-disk message history, flash-backed outbox/locked
  inbox, smaller contact/PM/TOTP caps) and a UI change (lazy screen creation
  and/or a lightweight renderer, reduced frame buffers, reduced BLE buffers
  and stacks). A 512 KB-internal-SRAM ESP32-S3 is too tight even then;
  consider a 1 MB+ internal SRAM MCU or accept PSRAM.

## Feature cost table (production map object attribution)

Sizes are linked flash bytes for the production profile (not counting shared
infrastructure twice). "Static RAM" is in `g_app` or feature BSS.

| Feature | Flash cost | Static RAM cost | Runtime cost / stripping compromise |
|---|---:|---:|---|
| FIDO2/U2F (fido/*.c, scr_fido*, P-256 ECDSA/bignum/ASN.1 mbedTLS portion) | ~12,001 B app + ~13,700 B mbedTLS ≈ **25.7 KB** | **15,558 B** ext BSS (8,896 creds + 2×2,048 rx + 1,026 tx + 1,024 msg + 516 pending) | ECP working buffers/stack during operations; disabling removes feature and lets mbedTLS drop ECP/ECDSA/bignum (~13.7 KB) and FIDO code/screens; keeps TOTP/storage crypto |
| Password Manager (`passwords.c`, `scr_passwords.c`, `scr_pm_entry.c`) | **11,583 B** | **25,600 B** (16 × 1,600 B entries) | Uses shared vault storage crypto; caps 64-byte labels/128-byte values, 8 fields; cap 8 entries saves 12.8 KB; stripping removes encrypted PM UI/store and host HID send flow |
| TOTP (`totp.c`, `totp_store.c`, `scr_totp*.c`) | **16,950 B** | **4,032 B** (16 × 252 B) | Uses shared SHA1/256/512, HMAC, AES-GCM; cap 8 saves ~2 KB; stripping removes Authenticator UI/companion provisioning |
| Signed OTA update (`fw_update.c`, `scr_update.c`, `hal_ota_esp.c`) | **7,285 B** + `app_update` ~2.5 KB + 4 KiB signature sector + bootloader Secure Boot/rollback growth | `s_chunk_buf` 3,016 + `s_fw` 1,440 B internal | Needs dual OTA slots (2 × app slot ≈ 1.84 MB at current size) and signed bootloader 45,056 B prod vs 21,264 B dev; disabling loses signed BLE field updates/rollback (security objective, not recommended) |
| microSD mirror (`hal_sd_esp.c`, `scr_sd.c`, FATFS/SDMMC/driver/VFS) | **~40 KB**: FatFs 19,618 + SDMMC 9,055 + SD driver 6,877 + app 3,649 + VFS/FAT glue/diskio ~4 KB | 2,048 B internal DMA bounce buffer + heap/stack during format/IO | Mirror is optional at runtime when no card is inserted, but code/buffer always linked; stripping saves ~40 KB flash + 2 KB internal RAM and loses microSD mirror/format UI/companion SD status |
| Diagnostics screen (`hal_diag_esp.c`, `scr_diag.c`, FreeRTOS task trace) | **~2.5 KB app** + FreeRTOS `USE_TRACE_FACILITY`/`uxTaskGetSystemState` | 864 B task snapshot BSS | Disabling loses task-stack list on Diagnostics screen and some heap/diag detail; small footprint win |
| Debug console / dev logging (`debug_ui.c`, `low_power.c`, PM profiling, logs, USB-Serial/JTAG) | **~106 KB** production-vs-dev difference (dev 1,023,440 vs prod signed 921,600; includes strings/console driver/diagnostic code/error names/names) | dev-only BSS/tasks | Production already compiles out; dev builds retain for hardware test harness |
| NimBLE + BLE controller | **~145 KB** (host 48.3 KB + controller 87.8 KB + coexist ~5 KB + btbb ~3.4 KB) | ~30 KB dynamic internal heap (MSYS/queues) + stacks | Security Manager was ~24.4 KB of host code before trim; custom HCI-only/minimal GATT stack could save more at high effort/risk |
| LVGL 9.4 + subset fonts + screens | **~182 KB** LVGL (122.6 KB) + fonts (59.6 KB) + screens/ui_common (~42 KB) = **~224 KB** | ~243 KB PSRAM heap at boot; 51.2 KB internal DMA buffers | Trimmed widgets/draw formats; disabling complex draw saves 14.8 KB flash (flat UI); lazy screen creation could cut most of the 243 KB heap; replacing LVGL with custom renderer could save ~150–200 KB flash and heap but rewrites 22 screens |
| Core app/security/data/storage | **~62 KB** (app.c 17.5 + tweetnacl 9.0 + secure_storage 5.7 + crypto 5.3 + lfs 13.9 + data/transport/lock etc) | ~? (`g_app` data above + keys 128 B static) | Security core (PIN PBKDF2, XSalsa20-Poly1305 storage, Curve25519/Ed25519) preserved; lfs 14 KB is separate |

## Ranked recommendations

Impact vs effort/risk, highest first:

1. **Adopt the trims already on this branch (done).** −0.50 MB dev app,
   −0.52 MB production signed app, −520 KB static PSRAM, streaming message
   peak heap, −18 KB static internal SRAM. All are low-risk for current
   behavior; tests cover QEMU crypto/storage/lock/OTA and simulator UI/e2e.

2. **Target 4 MB flash + 2 MB PSRAM (ESP32-S3FH4R2) for the next PCB.**
   Zero source changes; same ESP-IDF, security root, Secure Boot v2, flash
   encryption, anti-rollback, display/touch/SD pinout. Signed production app
   is 0.92 MB; 4 MB dual-OTA layout (`partitions_4mb_production.csv`) already
   works with 0.56 MB raw headroom. This eliminates 16 MB flash and 8 MB
   PSRAM. If more LittleFS space is desired, repartition within 4 MB (e.g.,
   two 1.125–1.25 MiB OTA slots + ~1.3–1.5 MiB LittleFS) after confirming
   future growth headroom.

3. **Ship a lean-capacity build option for 1 MB PSRAM / low-RAM variants.**
   The temporary build with 16 contacts, 64 messages, 16 outbox, 16 locked
   inbox, 8 PM entries, 8 TOTP entries cut static PSRAM to 196 KB with no
   flash cost. Add Kconfig/CMake overrides for those constants and a
   `sdkconfig.lowram.defaults` overlay; track product limits in the UI
   (“message list full”, etc. currently hard-code 256). This is the cheapest
   way to support 1 MB PSRAM class hardware; compromises are history/queue
   caps only.

4. **Stream remaining large stores with the new writer API.** Outbox save
   (~32×(2048+128) ≈ 69.8 KB heap) and locked inbox save (~32×(2300+40+64) ≈
   77 KB) are now the largest transient PSRAM allocations; converting them
   to `secure_storage_writer` reduces peak to ~19 KB. Low risk, ~small code;
   same for password/TOTP saves if needed.

5. **Lazy screen creation/destruction.** Eager creation owns ~243 KB of
   PSRAM heap for screens that are usually hidden; per-screen trace shows
   largest screens 45.6 KB (Hosts), 33.6 KB (PM entry), 25.8 KB (TOTP entry),
   22.3 KB (Contacts). Creating on first navigation and deleting inactive
   screens would cut idle peak to roughly 60–100 KB plus dynamic rows,
   enabling 512 KB PSRAM or larger app working sets on 1 MB PSRAM. Medium
   effort: static widget pointers must be reset in each `create`, refresh
   callbacks must tolerate missing screens, and hardware tests that inspect
   hidden screens must be adapted.

6. **Optional flat/minimal UI profile.** Disabling LVGL complex rendering and
   font placeholder saves ~14.8 KB flash; a custom minimal theme could
   remove part of the 4.6 KB default theme; avoiding LVGL's unconditional
   image decoder/draw image/binary decoder (~8 KB) would require a small
   local LVGL patch/config fork; replacing LVGL entirely is the largest
   optional step (~100–180 KB flash + ~150–220 KB heap) but high effort and
   UI regression risk.

7. **Trim internal SRAM for constrained-PSRAM/no-PSRAM experiments.**
   Reduce LVGL flush buffer lines from 40 to 20 (−25.6 KB internal DMA) or
   single-buffer; lower NimBLE MSYS1 blocks if flow control is tightened
   (e.g., 48→24 saves ~6 KB) and reduce transport event queue depth; move
   `app.c` diagnostics envelope buffer to a heap/stream; measure real task
   stack high-water marks before reducing 8/16/6 KiB stacks. These do not
   shrink flash but are the path to fitting 512 KB SRAM/no-PSRAM once the
   data model and UI heap are cut.

8. **Feature-optional builds for a security-key-stripped or minimal SKU.**
   Removing FIDO2/U2F saves ~25.7 KB flash + 15.6 KB static RAM; removing
   TOTP saves ~17 KB flash + 4 KB RAM; removing PM saves ~11.6 KB flash +
   25.6 KB RAM; removing microSD saves ~40 KB flash + 2 KB internal RAM.
   These are not recommended for the full product because they remove user
   features, but they quantify a “messenger + vault only” SKU (~0.8 MB signed
   app, ~110 KB static PSRAM with current UI). QEMU checks for P-256/GCM/TOTP
   would need to be gated accordingly.

## Target hardware tiers

| Tier | Flash | PSRAM / RAM | Code changes | Compromises / risks |
|---|---:|---:|---|---|
| v0.3.0 baseline | 16 MB fitted, app 1.45 MB signed (+dual 2 MB slots) | 8 MB fitted; ~1.8 MB peak + UI | none | Overprovisioned memory; 4 MB dev layout did not fit (13 KB over) |
| **Full product on this branch** | **4 MB** (two ~1.125–1.44 MiB OTA slots + storage; existing 0x170000 layout has 585,728 B raw headroom) | **2 MB PSRAM** comfortable; 1 MB tight at default caps | none beyond branch | Recommended near-term BOM target (ESP32-S3FH4R2); same board/security; no feature loss |
| Lean capacities | 4 MB | **1 MB PSRAM** comfortable (measured static 196 KB) | capacity constants/overlay | 64 messages total, 16 outbox, 16 locked inbox, 8 PM, 8 TOTP, 16 contacts (measured static 196 KB); UI/security/protocol preserved |
| Flat/lazy UI + lean | 4 MB | **512 KB PSRAM** plausible; **no PSRAM** still requires data-model + UI refactor | lazy/destroy screens, flat theme/LVGL trim, data windowing, frame/queue trims | Loses shadows/some visual polish and history depth; no-PSRAM is a major refactor with tight internal-SRAM margin (512 KB S3 internal SRAM has 117 KB static + tasks/NimBLE/transport ~60–100 KB + buffers) |
| Non-ESP32 MCU | ≥4 MB flash (or external QSPI) | ≥1 MB SRAM without PSRAM; 512 KB tight | full HAL/BLE/crypto/boot port | See below |

## If moving off ESP32-S3

Concrete port scope for a different MCU with 512 KB–1 MB SRAM and 4 MB flash:

- **Portable layers with minimal change:** shared C app/data/UI (LVGL 9.4
  + LittleFS + TweetNaCl) and protocol/JSON/transport framing; `fmt_util`,
  `secure_storage` OSM2 format, lock/PIN/PBKDF2, FIDO CTAP2/U2F logic (needs
  a P-256 + SHA-256 backend), TOTP (needs HMAC-SHA1/256/512 + AES-GCM).
- **Must be reimplemented per MCU:** HAL for display (ST77922 QSPI), touch
  (ST7123 I2C), microSD (SDMMC or SPI + FAT), battery ADC, RTC/clock,
  hardware RNG, unique ID, flash storage/LittleFS block device, NVS/clock
  storage, secret root (eFuse/HMAC/key slot), OTA dual-slot/rollback and
  secure boot/flash-encryption provisioning, plus power management and
  watchdog/tickless behavior.
- **BLE is the largest port item:** ESP32-S3 uses ESP-IDF NimBLE + precompiled
  BLE controller (~145 KB flash, ~30 KB runtime buffers/stacks). On a
  non-Espressif MCU the vendor BLE stack’s GATT server/ATT/L2CAP/PHY must
  expose the same 128-bit OSM service (TX notify/RX write/STATUS/INFO),
  MTU ≥203, peripheral advertising, connection-interval/PHY requests for
  fast OTA, and the same security posture. NimBLE itself can be ported as a
  host over a vendor HCI but needs a controller/HCI transport and vendor
  SDK integration; host code size/requirements are similar. Budget real
  effort for BLE bring-up and certification/antenna RF work.
- **Crypto/security root:** ESP32-S3 provides eFuse HMAC_UP root key, Secure
  Boot v2 RSA-3072, flash encryption, anti-rollback eFuse, hardware SHA/AES
  acceleration. Non-ESP MCUs have equivalents (e.g., STM32 TrustZone/OBK,
  nRF5340 CryptoCell/secure boot, Ambiq secure boot) but need a new
  provisioning/ownership flow and bootloader/OTA implementation; FIDO P-256
  can use hardware ECC where available or software ECC. TweetNaCl/X25519 and
  XSalsa20-Poly1305 are portable C and need no hardware acceleration, but
  stack/heap use must be checked on the target.
- **Candidate classes (not drop-in):**
  - ESP32-S3FH4R2 (4 MB/2 MB PSRAM): recommended, same architecture/security.
  - ESP32-C6 (4 MB in-package flash, 512 KB SRAM, BLE 5, Wi-Fi 6, RISC-V
    single-core 160 MHz, no PSRAM): cheaper and smaller, but 512 KB SRAM is
    below this firmware’s no-PSRAM need without the Tier-3 UI/data refactor;
    also single-core 160 MHz limits UI/crypto concurrency and needs new board
    BSP/partition/security verification, and QSPI display speed/performance
    should be validated.
  - nRF5340 (1 MB flash, 512 KB RAM, BLE 5.2, dual core): flash too small
    unless external QSPI and code trimmed; RAM tight; BLE/security strong;
    needs BLE stack port and UI RAM discipline.
  - STM32WB/H5/U5 or Ambiq Apollo4 Blue (BLE integrated, 0.5–2.75 MB SRAM,
    external flash often): more SRAM possible but requires new BLE stack,
    display/touch/storage HALs, secure boot/flash-encryption/rollback flow,
    and crypto backend work; likely 3–6+ months engineering and a new
    provisioning/security review, versus a same-day BSP variant on S3.
  - Keep a 2 MB PSRAM part if staying on ESP32-S3: it is the lowest-risk way
    to get 4 MB flash and ~4× less RAM without a new software architecture.

## Verification performed (no hardware)

- QEMU ESP32-S3 headless suite (`./dev firmware qemu-test --fresh-config`):
  **125/125 passed** across 3 boots (49 phase-1 + 64 phase-2 + 12 phase-3),
  including existing NVS/LittleFS/A-B OTA/lock/inbox/storage-corruption/factory
  erase checks plus new trimmed-mbedTLS P-256 ECDSA, AES-256-GCM, and TOTP
  RFC 6238 checks.
- Simulator built-in suite (`SDL_VIDEODRIVER=dummy
  ./secure_communicator --test`): **99 passed**.
- Simulator standard suite (`./dev test`, 10 groups): **all passed**:
  tooling, node, bridge, builtin (99), touch (43), firmware_update (10),
  fuzz (4), fido2 (13), e2e (59), webui (including TOTP provisioning).
- ASan suite (`./dev test asan`): **passed** (builtin 99, touch/home 30,
  critical E2E 4, firmware_update 10, fuzz 4, fido2 13).
- No hardware tests, flashing, serial console, BLE adapter, or fuse
  operations were performed. Real-device stack high-water marks, LVGL/LV
  heap fragmentation on the LCD/touch board, and actual microSD writes
  remain to be checked on hardware before a production decision.

## Reproduction notes

- Dev build: `./dev firmware build --fresh-config`.
- Production dry build: generate an ephemeral RSA-3072 key with
  `espsecure.py generate_signing_key --version 2 --scheme rsa3072 /tmp/key.pem`
  and run `./dev firmware build --prod --signing-key /tmp/key.pem --fresh-config`.
  Remove `/tmp/key.pem` after measuring; never commit keys.
- QEMU: `./dev firmware qemu-test --fresh-config`.
- Subset fonts: use LVGL's `lv_font_conv` 1.5.2 with LVGL's bundled
  `scripts/built_in_font/Montserrat-Medium.ttf` and
  `FontAwesome5-Solid+Brands+Regular.woff`; for sizes 10/12/14/16/20 use
  `-r 0x20-0x7F,0xB0,0x2022 -r <26 used symbol codepoints>` and for 40 use
  `-r 0x20,0x2D,0x30-0x3A,0x41,0x4D,0x50` with 4 bpp, `--no-compress
  --no-prefilter --force-fast-kern-format`. Generated files are checked in;
  no build-time Node dependency.
- Measure RAM with `idf.py -B build size` and the map/ELF:
  `readelf -SW build/osm_firmware.elf` (`.dram0.data`, `.dram0.bss`,
  `.ext_ram.bss`, `.flash.text`, `.flash.rodata`) or
  `esp_idf_size --format text build/osm_firmware.map`.
- Optional trim measurements were taken temporarily and reverted; the
  committed defaults keep stack protector, assertions-before-abort, full UI
  shadows, and default capacities.
