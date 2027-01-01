#ifndef SECURE_STORAGE_H
#define SECURE_STORAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../attributes.h"

/* Tiers:
 *  - DEVICE: readable while locked (hosts/tokens, device name, lock config,
 *    locked inbox). Key derived from the device root secret.
 *  - VAULT: readable only while unlocked (identity, contacts, messages,
 *    outbox, pending keys). Key is random, wrapped by the PIN-derived unlock
 *    key and the device root.
 * Files use chunked XSalsa20-Poly1305 with a random per-file salt (nonce =
 * salt || chunk index). Internal files live in LittleFS; SD files use the
 * same format and key but are stored on the microSD card. */
typedef enum {
    SEC_TIER_DEVICE = 0,
    SEC_TIER_VAULT = 1,
} sec_tier_t;

bool secure_storage_init(void);
bool secure_storage_available(void);
bool secure_storage_vault_ready(void);
bool secure_storage_set_vault_key(const uint8_t key[32]);
void secure_storage_lock(void);
/* Volatile-zero both vault and device-tier keys (factory erase / exit). */
void secure_storage_wipe_keys(void);

/* Derive a 32-byte key from the device root using a label. */
bool secure_storage_derive_device_key(const char *label, uint8_t out[32]);

/* Internal LittleFS encrypted files. */
bool secure_storage_write(sec_tier_t tier, const char *name,
                          const void *data, size_t len) OSM_WARN_UNUSED_RESULT;
char *secure_storage_read(sec_tier_t tier, const char *name, size_t *out_len);
bool secure_storage_remove(sec_tier_t tier, const char *name) OSM_WARN_UNUSED_RESULT;
bool secure_storage_exists(sec_tier_t tier, const char *name);
/* Presence check that does not require an unlocked tier key (fail-closed
 * boot checks for leftover vault data when a device-tier file is missing). */
bool secure_storage_raw_exists(const char *name);

/* microSD encrypted files (always VAULT tier / requires unlocked vault).
 * Whole-file reads/writes use the streaming APIs below; sd_exists checks
 * whether a mirror archive is present on a mounted card. */
bool secure_storage_sd_exists(const char *name);

/* Number of sealed chunks for a plaintext size (exposed for tests/format). */
uint32_t secure_storage_chunk_count(size_t len);

/* Last write error (LFS error code where available). */
int secure_storage_last_error(void);

/* Test-only, file- and operation-scoped failure injection at the storage
 * write/remove boundary. Armed rules fail matching operations with lfs_err
 * (for example LFS_ERR_IO or LFS_ERR_NOSPC). `skip` lets a test target a
 * later operation (for example a rollback write) and `count` limits failures.
 * Up to four rules may be active; rules are matched in arm order. */
typedef enum {
    SEC_TEST_OP_ANY = 0,
    SEC_TEST_OP_WRITE = 1,
    SEC_TEST_OP_REMOVE = 2,
    SEC_TEST_OP_READ = 3,
} sec_test_op_t;

void secure_storage_test_fail_next(const char *name, sec_test_op_t op,
                                   int lfs_err, unsigned count);
bool secure_storage_test_fail_add(const char *name, sec_test_op_t op,
                                  int lfs_err, unsigned skip, unsigned count);
void secure_storage_test_clear_failures(void);

/* Zero a heap buffer before freeing it. */
void secure_storage_free(void *p, size_t len);

/* Incremental encrypted writers/readers (same OSM2 format). Used for large
 * JSON stores so save/load peak heap stays bounded by the 4 KiB chunk size
 * instead of the full plaintext file. Writers need the exact total length up
 * front (every chunk authenticates it); callers can run their emitter once
 * with a counting sink first. */
typedef struct secure_storage_writer secure_storage_writer_t;
typedef struct secure_storage_reader secure_storage_reader_t;

secure_storage_writer_t *secure_storage_writer_open(sec_tier_t tier,
                                                    const char *name,
                                                    size_t total_len);
secure_storage_writer_t *secure_storage_writer_open_sd(const char *name,
                                                       size_t total_len);
bool secure_storage_writer_write(secure_storage_writer_t *w,
                                 const void *data, size_t len) OSM_WARN_UNUSED_RESULT;
/* Finalizes and frees the writer. Returns false (and removes the temp file)
 * if any chunk/write failed. */
bool secure_storage_writer_finish(secure_storage_writer_t *w) OSM_WARN_UNUSED_RESULT;
void secure_storage_writer_abort(secure_storage_writer_t *w);

secure_storage_reader_t *secure_storage_reader_open(sec_tier_t tier,
                                                    const char *name,
                                                    size_t *out_len);
secure_storage_reader_t *secure_storage_reader_open_sd(const char *name,
                                                       size_t *out_len);
/* Returns up to cap plaintext bytes; *out_len==0 at clean EOF. Returns false
 * on I/O or authentication failure. */
bool secure_storage_reader_read(secure_storage_reader_t *r, void *buf,
                                size_t cap, size_t *out_len);
/* Authenticates any unread chunks and checks the complete stream length.
 * Does not free the reader; call secure_storage_reader_close() afterwards. */
bool secure_storage_reader_finish(secure_storage_reader_t *r);
void secure_storage_reader_close(secure_storage_reader_t *r);

/* Line reader over an OSM2 reader. next() returns 1 for a line (newline
 * stripped, optional trailing CR stripped), 0 at clean EOF, -1 on I/O/auth
 * error, or -2 when the line exceeds the caller's buffer. The caller owns
 * the line buffer; wipe the reader state with ..._wipe() when done. */
typedef struct {
    secure_storage_reader_t *r;
    uint8_t buf[256];
    size_t pos;
    size_t len;
} secure_storage_line_reader_t;

void secure_storage_line_reader_init(secure_storage_line_reader_t *lr,
                                     secure_storage_reader_t *r);
int  secure_storage_line_reader_next(secure_storage_line_reader_t *lr,
                                     char *line, size_t cap, size_t *out_len);
void secure_storage_line_reader_wipe(secure_storage_line_reader_t *lr);

#endif /* SECURE_STORAGE_H */
