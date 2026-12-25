# Footprint Optimization (Structural / Algorithmic)

Scope: pure structural and algorithmic memory reductions on the v0.4.0
firmware/desktop shared code. No compiler or runtime configuration switches,
no security trims, no feature or capacity reductions, and no protocol format
break were taken.

## Results (dev build, local `/tmp` worktree)

Baseline: v0.4.0 (`32ee194`). Current: this branch. Measurements from the
ESP-IDF dev build (`firmware/build/osm_firmware.elf`/`.bin`) and map/ELF
symbols; runtime heap figures are worst-case working sets derived from the
transient allocations removed.

| Metric | v0.4.0 baseline | Current | Delta |
|---|---:|---:|---:|
| Dev app binary | 1,589,696 B (`0x1841c0`) | 1,594,432 B (`0x185440`) | +4,736 B |
| `.flash.text` | 1,069,544 B | 1,074,244 B | +4,700 B |
| `.flash.rodata` | 377,472 B | 377,504 B | +32 B |
| `.dram0.data` | 24,428 B | 24,428 B | 0 |
| Signed production app | 1,314,816 B (`0x141000`) | 1,314,816 B (`0x141000`) | 0 (same 4 MB slot) |
| `.dram0.bss` | 31,984 B (`0x7cf0`) | 24,976 B (`0x6190`) | -7,008 B |
| `.ext_ram.bss` | 1,017,448 B (`0xf8668`) | 497,256 B (`0x79668`) | -520,192 B |
| `g_app` | 1,001,712 B (`0xf48f0`) | 481,520 B (`0x758f0`) | -520,192 B |
| `message_t` | 3,096 B | 1,064 B | -2,032 B per message |
| Message save/load transient heap | ~557 KB | ~19 KB save (internal+SD), ~15 KB load (worst escaped line) | ~-538 KB |
| Outbox save/load transient heap | ~70 KB | ~10 KB save, ~11 KB load | ~-60 KB |
| Locked inbox save/load transient heap | ~77 KB | ~10 KB save, ~11 KB load | ~-67 KB |
| Password store save/load transient heap | ~27–65 KB | ~10 KB save, ~9 KB load | ~-17–55 KB |
| Firmware update parse buffer (internal BSS) | 4,097 B `s_env_buf` | 0 (parse receive slice) | -4,097 B |
| Diagnostics envelope buffer (internal BSS) | 2,048 B `static env` | heap during request | -2,048 B |
| Diagnostics task snapshot (internal BSS) | 864 B `static tasks[24]` | heap during request | -864 B |

The dev binary grows only slightly because the streaming writer/reader and
JSON helpers add code while the duplicate whole-file OSM2 implementation and
unused SD whole-file APIs were removed. Static internal SRAM and PSRAM drop
substantially, and peak heap during message/store save and load is now bounded
by chunk/line buffers instead of the number of stored messages or entries.

## Changes

- **Per-message ciphertext copy removed** (`app.h`, `messages.c/.h`, `app.c`,
  `scr_conversation.c`, `debug_ui.c`): `message_t` keeps plaintext plus a
  16-byte SHA-512/128 digest of the wire ciphertext instead of a 2 KiB
  ciphertext copy. Sending encrypts through `messages_make_ciphertext()`
  before `messages_add()`; receive/update paths store the digest. The digest
  is persisted as optional `"ch":"<32 hex>"` in `data_messages.json`, so
  replay/outbox-resend dedupe survives reloads (v0.4.0 only deduped in RAM).
  `(unencrypted)` fallback and error responses are preserved.
- **Streaming OSM2 writer/reader** (`secure_storage.c/.h`): incremental
  writers (exact total length, 4 KiB plaintext + 4112 B sealed buffers,
  atomic temp rename) and readers (on-demand chunk authentication, buffered
  line reader, `reader_finish()` drains/validates remaining chunks). Whole-file
  `secure_storage_write/read` wrappers now share this implementation; removed
  the duplicated whole-file OSM2 code and unused SD whole-file APIs.
- **Streaming JSON stores** (`json_stream.c/.h`, `messages.c`, `app.c`,
  `locked_inbox.c`, `passwords.c`): message history, outbox, locked inbox and
  password stores emit JSON through a 256-byte buffered sink directly to the
  internal/SD writers and parse with record-line or streaming JSON readers.
  Buffers containing plaintext are wiped before free; existing JSON schemas,
  fail-closed checks, SD mirror adoption/repair and rollback semantics are
  preserved (message records gain the optional digest field).
- **Direct firmware-update slice parsing** (`fw_update.c`, `crypto.c/.h`):
  removed the 4,097 B internal receive-envelope copy; firmware update
  BEGIN/CHUNK/ABORT parsing reads the transport receive slice with
  length-aware prefix matching and new `crypto_b64url_decode_n()`.
- **Diagnostics buffers on heap** (`app.c`, `hal_diag_esp.c`): the 2,048 B static
  diag envelope and the 864 B task-snapshot array are allocated only while
  building a diagnostic reply; request paths are unchanged.

## Deliberately not changed

- No `CONFIG_COMPILER_OPTIMIZATION_*`, LVGL widget/font/draw trims, NimBLE
  Security Manager/encryption disable, mbedTLS module removal, UI metadata
  stripping, panic-string silencing, or production capacity reductions.
- No lowering of `MAX_MESSAGES`, `MAX_CONTACTS`, outbox/locked-inbox/PM/TOTP
  caps or message/cipher/plaintext lengths; no protocol or UI behavior
  changes.
- Remaining larger PSRAM savings require data-model/UI work (for example lazy
  LVGL screen creation/destruction saves ~180–240 KB of PSRAM at idle; lean
  capacity Kconfig overlays trade history/queue depth for 1 MB PSRAM targets).

## Verification

- `./dev test standard` passed (tooling, Node, bridge, built-in 99 checks +
  33 screenshots, touch 50, firmware update 10, fuzz 4, FIDO2 13, E2E 59,
  webui 16 + 7 TOTP/QR flows, authsite 3); built-in/screenshot smoke and
  quick suites reran on the final build.
- `./dev test asan` passed (ASan/UBSan: built-in 99, touch/Home 30, critical
  E2E 4, firmware update 10, fuzz 4, FIDO2 13) in 251.1 s.
- `./dev test quick` passed on the final build (tooling 12, Node 36, bridge 5,
  built-in 99 + 33 screenshots, FIDO2 13).
- `./dev firmware qemu-test` passed **122/122** across three boots, including
  persisted replay-digest checks (`earlier messages and replay digests restored
  after reboot`) and the live diagnostics task snapshot.
- Manual multi-chunk check: 12×900-character queued messages produced a
  3-chunk SD mirror (12,368 B) and 12 persisted outbox entries; restart kept
  all messages/outbox entries, including under the ASan/UBSan simulator build.
- `tools/ci/static_analysis.py`: 64 first-party simulator C sources and 25
  firmware C sources, 0 analyzer findings.
- Dev build: 1,594,432 B (`0x185440`); production Secure Boot signed build
  with an ephemeral local key: 1,314,816 B (`0x141000`), still fitting both
  `0x170000` 4 MB production OTA slots. No board flashing or eFuse operations
  were performed.
