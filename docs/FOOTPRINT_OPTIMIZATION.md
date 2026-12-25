# Footprint Optimization (Structural / Algorithmic)

Scope: structural and algorithmic memory reductions on the v0.4.0
firmware/desktop shared code, followed on the same branch by the dedicated
binary firmware-transfer data plane (a deliberate firmware-update protocol
replacement; see [`FIRMWARE_UPDATE.md`](FIRMWARE_UPDATE.md)). No compiler
optimization flags, security trims, feature removals or capacity reductions
were taken; the one runtime config change is raising the TinyUSB CDC RX FIFO
from 512 B to 8 KiB for USB bulk streaming (`sdkconfig.defaults`).

## Results (dev build, local `/tmp` worktree)

Baseline: v0.4.0 (`32ee194`). Current: this branch. Measurements from the
ESP-IDF dev build (`firmware/build/osm_firmware.elf`/`.bin`) and map/ELF
symbols; runtime heap figures are worst-case working sets derived from the
transient allocations removed.

| Metric | v0.4.0 baseline | Current | Delta |
|---|---:|---:|---:|
| Dev app binary | 1,589,696 B (`0x1841c0`) | 1,601,040 B (`0x186e10`) | +11,344 B |
| `.flash.text` | 1,069,544 B | 1,080,128 B | +10,584 B |
| `.flash.rodata` | 377,472 B | 378,176 B | +704 B |
| `.dram0.data` | 24,428 B | 24,476 B | +48 B |
| Signed production app | 1,314,816 B (`0x141000`) | 1,314,816 B (`0x141000`) | 0 (same 4 MB slot) |
| `.dram0.bss` | 31,984 B (`0x7cf0`) | 30,640 B (`0x77b0`) | -1,344 B |
| `.ext_ram.bss` | 1,017,448 B (`0xf8668`) | 497,304 B (`0x79698`) | -520,144 B |
| `g_app` | 1,001,712 B (`0xf48f0`) | 481,568 B (`0x75920`) | -520,144 B |
| `message_t` | 3,096 B | 1,064 B | -2,032 B per message |
| Message save/load transient heap | ~557 KB | ~19 KB save (internal+SD), ~15 KB load (worst escaped line) | ~-538 KB |
| Outbox save/load transient heap | ~70 KB | ~10 KB save, ~11 KB load | ~-60 KB |
| Locked inbox save/load transient heap | ~77 KB | ~10 KB save, ~11 KB load | ~-67 KB |
| Password store save/load transient heap | ~27–65 KB | ~10 KB save, ~9 KB load | ~-17–55 KB |
| LVGL heap at idle (simulator allocator, fresh Setup) | 368,184 B (all 18 screens eager) | 42,592 B before lazy top-layer overlays (active screen only; lower now) | <= -88.4% |
| Peak LVGL heap during 18-screen tour | 368,184 B | 87,864 B | -280,320 B |
| Screen create/load/destroy (native simulator `-O2`) | n/a | 0.17–1.15 ms / 1–3 µs / 10–41 µs | first-screen build bounded |
| Firmware update parse buffer (internal BSS) | 4,097 B `s_env_buf` | 0 (parse receive slice) | -4,097 B |
| Firmware binary stream ring (static / transfer) | 3,016 B `s_chunk_buf` static | 0 static; 4–32 KiB heap only while receiving, freed on abort/finish | -3,016 B static |
| Diagnostics envelope buffer (internal BSS) | 2,048 B `static env` | heap during request | -2,048 B |
| Diagnostics task snapshot (internal BSS) | 864 B `static tasks[24]` | heap during request | -864 B |

The dev binary grows only slightly because the streaming writer/reader,
binary firmware-stream/pre-erase path and JSON helpers add code while the
duplicate whole-file OSM2 implementation and unused SD whole-file APIs were
removed. The 8 KiB TinyUSB CDC RX FIFO adds 7,680 B of `.bss` for USB bulk
streaming, so the net internal static reduction is ~2.1 KiB, while PSRAM
`.ext_ram.bss` drops ~508 KiB and peak heap during message/store save and load
is bounded by chunk/line buffers instead of stored messages or entries.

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
  BEGIN/ABORT control parsing reads the transport receive slice with
  length-aware prefix matching and `crypto_b64url_decode_n()` decodes the
  one-time header.
- **Dedicated binary firmware stream** (`fw_update.c/.h`, `transport*.c`,
  `usb_composite.c`, `hal_ota_esp.c`, companion app): image bytes no longer
  travel through base64 text envelopes or the 3,016 B `s_chunk_buf`; they
  arrive as raw `[u32 LE offset][image bytes]` frames on a new `0xFE06`
  characteristic/logical UUID, enter a window-sized ring allocated only for
  the transfer (32 KiB USB/TCP, 8 KiB BLE at MTU 247), and are pumped into
  the inactive slot in 4 KiB writes (up to 16 KiB per tick) with cumulative
  durable ACKs. The inactive image region is block-erased up front; USB CDC
  drains up to 16 KiB per poll with an 8 KiB RX FIFO; BLE uses negotiated
  MTU-sized writes. Closing/error paths free the ring and abort the inactive
  slot.
- **Diagnostics buffers on heap** (`app.c`, `hal_diag_esp.c`): the 2,048 B static
  diag envelope and the 864 B task-snapshot array are allocated only while
  building a diagnostic reply; request paths are unchanged.
- **Hardware-accelerated PIN PBKDF2** (`crypto.c`): pad-state precomputation
  still reduces each iteration to two SHA-512 compression blocks, but the
  ESP32-S3 build now drives the SHA accelerator directly through the mbedTLS
  port state-resume API with one hardware lock per 128-iteration batch
  (~0.29 s for 12,000 iterations, ~1.5 s full unlock with vault load/UI),
  while desktop and QEMU builds share the HMAC logic through mbedTLS
  contexts. This also adds a dev-only `CMD:PBKDF2_KAT` known-answer/bench
  command and a QEMU PBKDF2 vector check.
- **Lazy LVGL screen lifecycle** (`app.c`, `ui_common.c`, `scr_*.c/.h`): the
  18 app screens are no longer built in `app_init()`; `app_navigate_to()`
  creates the target screen on demand, loads it, and schedules destruction of
  the previous screen on the next LVGL timer tick (`lv_async_call`), so
  callbacks that navigate and then touch their old widgets remain safe. Every
  screen has a `scr_*_destroy()` that wipes textareas, deletes its root,
  unregisters its status bar (delete callback), and resets static widget
  pointers/state. Start-from-scratch hooks refresh/leave/guard paths tolerate
  absent screens; the top-layer pairing prompt is split from the Hosts screen
  and created lazily; the top-layer firmware-update and FIDO user-presence
  overlays are created on first use rather than at boot; hardware keyboard
  focus no longer opens the on-screen keyboard during automatic screen
  construction.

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
- Remaining easy PSRAM savings: share one status bar instead of per-screen
  copies; larger savings require data-model windowing for no-PSRAM targets.

## Verification

- `./dev test standard` passed on the final build: tooling 21 (5.0 s), Node
  43 (0.2 s), bridge 7 (2.8 s), built-in 100 + 33 screenshots (4.6 s), touch
  52 (142.1 s), storage 12 (85.5 s), firmware_update 14 (26.2 s), fuzz/soak 5
  (20.5 s), FIDO2 18 (19.6 s), E2E 20 (24.6 s), webui 17 flows + 7 TOTP/QR
  flows (13.6 s), authsite 3 (3.1 s).
- `./dev test asan` passed (ASan/UBSan: built-in 100, touch/Home 30, storage
  12, 4 critical E2E tests, firmware_update 14, fuzz 5, FIDO2 18) in 247.8 s;
  the ASan run used `OSM_SOAK_ITERS=120` and `OSM_FUZZ_SEED=0x5eed` (fuzz 5 in
  23.1 s).
- `./dev test qemu` passed **123/123** across three boots in 58.2 s, including
  the PBKDF2-HMAC-SHA512 known-answer check, persisted replay-digest checks
  and the live diagnostics task snapshot; QEMU app 1,022,640 B (`0xf9ab0`,
  25,936 B / ~2.5% free in its 1 MB factory slot).
- `tools/ci/static_analysis.py`: 64 first-party simulator C sources and 25
  firmware C sources, 0 analyzer findings.
- Dev build: 1,601,040 B (`0x186e10`, 24% free in each 2 MB ES3C35P OTA slot);
  production Secure Boot signed build with an ephemeral local key: 1,314,816 B
  (`0x141000`, 1,310,720 B unsigned + 4 KiB signature) with the 8 KiB CDC RX
  FIFO, leaving 192,512 B (~188 KiB) raw headroom in each `0x170000` 4 MB
  production OTA slot. No eFuse provisioning was performed.
- Manual multi-chunk check: 12×900-character queued messages produced a
  3-chunk SD mirror (12,368 B) and 12 persisted outbox entries; restart kept
  all messages/outbox entries under the ASan/UBSan simulator build.
- Dev-board hardware validation on the final build (no eFuses burned):
  USB composite suite 4/4 in 58.27 s (1,601,040 B USB OTA stream 20.08 s,
  stream+verify/install 20.99 s, 74.5 KB/s); hub power-fault suite 10/10 in
  338.69 s (mid-transfer, verify/commit, post-commit cold boot, in-app
  factory-erase recovery, PIN setup, cooldown, pairing prompt and TOTP cuts);
  BLE browser OTA suite 1/1 in 405.38 s
  (6:45), transfers 143.6 s and 151.5 s (~10.3-10.9 KB/s on BLE 4.0), including boot
  confirmation, reconnect and unpair. Hardware UI erase/fresh-setup 2/2 in
  43.51 s, storage 1/1 in 14.61 s, features 1/1 in 19.19 s, web-app E2E 1/1
  in 13.92 s, non-destructive recovery 1/1 in 69.57 s and destructive
  safe-mode erase 1/1 in 33.64 s.

## Lazy screen verification

- Final code passed the full standard suite, ASan/UBSan (247.8 s with
  120-iteration fuzz soak), QEMU 123/123 (58.2 s) and static analysis (64
  simulator + 25 firmware first-party C files, 0 findings).
- Simulator LVGL allocator idle heap dropped from 368,184 B eager to 42,592 B
  lazy; host screen creation measured 0.17–1.15 ms and destruction 10–41 µs.
  QEMU emulator timings are listed above as a firmware-scale indication.
