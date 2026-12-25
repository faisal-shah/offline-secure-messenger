#ifndef OSM_LOCK_H
#define OSM_LOCK_H

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    LOCK_OK = 0,
    LOCK_WRONG_PIN,
    LOCK_COOLDOWN,
    LOCK_ERROR,
} lock_result_t;

#define LOCK_PIN_MIN_LEN 6
#define LOCK_PIN_MAX_LEN 12
#define LOCK_KDF_ITERATIONS 96000
/* Wrong PINs before the first persisted cooldown is armed. */
#define LOCK_COOLDOWN_THRESHOLD 5

bool lock_init(void);
bool lock_has_pin(void);
bool lock_is_corrupt(void);
uint32_t lock_failed_attempts(void);
/* Seconds the next wrong PIN would trigger in cooldown (0 before threshold). */
uint32_t lock_next_cooldown_seconds(void);

/* First-time PIN setup: generates the random vault key, wraps it with the
 * PIN + device root, stores the lock config and activates the vault key. */
bool lock_create_vault(const char *pin);

/* Unlock: derives the PIN key, unwraps the vault key and activates it. */
lock_result_t lock_unlock(const char *pin);

/* Optional cooperative progress callback used while PBKDF2 derives the
 * wrapping key (called from the same thread, including chunk boundaries). */
typedef void (*lock_progress_cb_t)(uint32_t done, uint32_t total, void *ctx);
void lock_set_progress_callback(lock_progress_cb_t cb, void *ctx);

/* Zeroize the in-RAM vault key. */
void lock_lock(void);

/* Volatile-zero lock config material and reset lock state (factory erase). */
void lock_wipe_sensitive(void);

/* Remove a just-created lock config when setup could not persist the
 * identity, restoring a clean Setup state and wiping the vault key. */
bool lock_discard_config(void);

/* Change PIN while unlocked (old PIN verified first under cooldown rules).
 * Rewraps the existing random vault key with a fresh salt/nonce and the
 * current KDF iteration count; restores all config material if saving fails. */
lock_result_t lock_change_pin(const char *current_pin, const char *new_pin);

int  lock_auto_lock_minutes(void);
bool lock_set_auto_lock_minutes(int minutes);
uint32_t lock_cooldown_remaining_s(void);
bool lock_pin_valid_format(const char *pin);

#ifndef OSM_MCU_BUILD
/* Desktop test hook: make the next lock-config save fail once. */
void lock_test_fail_next_save(void);
#endif

#endif /* OSM_LOCK_H */
