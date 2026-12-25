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
| Dev app binary | 1,589,696 B (`0x1841c0`) | 1,597,120 B (`0x185ec0`) | +7,424 B |
| `.flash.text` | 1,069,544 B | 1,076,904 B | +7,360 B |
| `.flash.rodata` | 377,472 B | 377,536 B | +64 B |
| `.dram0.data` | 24,428 B | 24,428 B | 0 |
| Signed production app | 1,314,816 B (`0x141000`) | 1,314,816 B (`0x141000`) | 0 (same 4 MB slot) |
| `.dram0.bss` | 31,984 B (`0x7cf0`) | 25,072 B (`0x61f0`) | -6,912 B |
| `.ext_ram.bss` | 1,017,448 B (`0xf8668`) | 497,256 B (`0x79668`) | -520,192 B |
| `g_app` | 1,001,712 B (`0xf48f0`) | 481,520 B (`0x758f0`) | -520,192 B |
| `message_t` | 3,096 B | 1,064 B | -2,032 B per message |
| Message save/load transient heap | ~557 KB | ~19 KB save (internal+SD), ~15 KB load (worst escaped line) | ~-538 KB |
| Outbox save/load transient heap | ~70 KB | ~10 KB save, ~11 KB load | ~-60 KB |
| Locked inbox save/load transient heap | ~77 KB | ~10 KB save, ~11 KB load | ~-67 KB |
| Password store save/load transient heap | ~27–65 KB | ~10 KB save, ~9 KB load | ~-17–55 KB |
| LVGL heap at idle (simulator allocator, fresh Setup) | 368,184 B (all 18 screens eager) | 42,592 B (active screen only) | -325,592 B (-88.4%) |
| Peak LVGL heap during 18-screen tour | 368,184 B | 87,864 B | -280,320 B |
| Screen create/load/destroy (native simulator `-O2`) | n/a | 0.17–1.15 ms / 1–3 µs / 10–41 µs | first-screen build bounded |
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
- **Lazy LVGL screen lifecycle** (`app.c`, `ui_common.c`, `scr_*.c/.h`): the
  18 app screens are no longer built in `app_init()`; `app_navigate_to()`
  creates the target screen on demand, loads it, and schedules destruction of
  the previous screen on the next LVGL timer tick (`lv_async_call`), so
  callbacks that navigate and then touch their old widgets remain safe. Every
  screen has a `scr_*_destroy()` that wipes textareas, deletes its root,
  unregisters its status bar (delete callback), and resets static widget
  pointers/state. Start-from-scratch hooks refresh/leave/guard paths tolerate
  absent screens; the top-layer pairing prompt is split from the Hosts screen
  and created lazily; hardware keyboard focus no longer opens the on-screen
  keyboard during automatic screen construction.

## Screen rebuild timing

Native simulator (`-O2`, x86) measured per-screen first construction with
`clock_gettime(CLOCK_MONOTONIC)` around `app_navigate_to()` and teardown of the
same destroy path (microseconds; teardown now runs from the next-tick async
callback):

| Screen | Create | Destroy | Screen | Create | Destroy |
|---|---:|---:|---|---:|---:|
| CONTACTS | 626 | 23 | OUTBOX | 238 | 16 |
| KEY_EXCHANGE | 194 | 13 | PASSWORDS | 398 | 17 |
| INBOX | 166 | 13 | PM_ENTRY | 881 | 33 |
| CONVERSATION | 482 | 21 | TOTP | 501 | 18 |
| ASSIGN_KEY | 423 | 17 | TOTP_ENTRY | 642 | 26 |
| TIME | 422 | 18 | LOCK | 246 | 10 |
| HOSTS | 1,152 | 41 | HOME | 367 | 21 |
| DIAG | 300 | 21 | FIDO | 199 | 13 |
| SD | 333 | 18 | SETUP | 578–601 | ~20 |

`lv_screen_load()` itself measured 1–3 µs. In ESP32-S3 QEMU emulation the same
tour measured 29–130 ms for create+refresh and 12–53 ms for the following
`lv_timer_handler()` full render (emulated instruction speed is not hardware
timing; physical-board timing was not collected to keep the bench board
untouched). If hardware measurements show first-open latency is noticeable,
a small LRU screen cache or keeping the active/previous screen alive is the
next tuning knob without giving back the idle PSRAM win.

## Deliberately not changed

- No `CONFIG_COMPILER_OPTIMIZATION_*`, LVGL widget/font/draw trims, NimBLE
  Security Manager/encryption disable, mbedTLS module removal, UI metadata
  stripping, panic-string silencing, or production capacity reductions.
- No lowering of `MAX_MESSAGES`, `MAX_CONTACTS`, outbox/locked-inbox/PM/TOTP
  caps or message/cipher/plaintext lengths; no protocol or UI behavior
  changes.
- Lean capacity build options (e.g. 64 messages / 16 contacts / 16 outbox for
  1 MB PSRAM targets) were explicitly deferred by product decision.
- Remaining easy PSRAM savings: lazy-create the always-present OTA/FIDO prompt
  top-layer overlays (~12 KB simulator), and share one status bar instead of
  per-screen copies; larger savings require data-model windowing for
  no-PSRAM targets.

## Verification

- `./dev test standard` passed (tooling, Node, bridge, built-in 99 checks +
  33 screenshots, touch 50, firmware update 10, fuzz 4, FIDO2 13, E2E 59,
  webui 16 + 7 TOTP/QR flows, authsite 3); built-in/screenshot smoke and
  quick suites reran on the final build.
- `./dev test asan` passed (ASan/UBSan: built-in 99, touch/Home 30, critical
  E2E 4, firmware update 10, fuzz 4, FIDO2 13) in 233.4 s.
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
- Dev build: 1,597,120 B (`0x185ec0`); production Secure Boot signed build
  with an ephemeral local key: 1,314,816 B (`0x141000`), still fitting both
  `0x170000` 4 MB production OTA slots. No board flashing or eFuse operations
  were performed.

## Lazy screen verification

- Final committed code passed the full standard suite (tooling 12, Node 36,
  bridge 5, built-in 99 + 33 screenshots, touch 50, firmware_update 10,
  fuzz 4, FIDO2 13, E2E 59, webui 16 + 7 scenarios, authsite 3),
  ASan/UBSan (233.4 s), QEMU firmware tests 122/122, and static analysis
  (64 simulator + 25 firmware first-party C files, 0 findings).
- Simulator LVGL allocator idle heap dropped from 368,184 B eager to 42,592 B
  lazy; host screen creation measured 0.17–1.15 ms and destruction 10–41 µs.
  Physical-board timing was not measured to keep the bench board untouched;
  QEMU emulator timings are listed above as a firmware-scale indication.
