#ifndef SECURE_STORAGE_H
#define SECURE_STORAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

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
                          const void *data, size_t len);
char *secure_storage_read(sec_tier_t tier, const char *name, size_t *out_len);
bool secure_storage_remove(sec_tier_t tier, const char *name);
bool secure_storage_exists(sec_tier_t tier, const char *name);

/* microSD encrypted files (always VAULT tier / requires unlocked vault). */
bool secure_storage_write_sd(const char *name, const void *data, size_t len);
char *secure_storage_read_sd(const char *name, size_t *out_len);
bool secure_storage_sd_exists(const char *name);
bool secure_storage_remove_sd(const char *name);

/* Number of sealed chunks for a plaintext size (exposed for tests/format). */
uint32_t secure_storage_chunk_count(size_t len);

/* Last write error (LFS error code where available). */
int secure_storage_last_error(void);

/* Zero a heap buffer before freeing it. */
void secure_storage_free(void *p, size_t len);

#endif /* SECURE_STORAGE_H */
