/* PIN-based lock config and vault-key wrapping.
 * Vault key is random 256-bit; wrapped with secretbox under
 * SHA512("osm-pin-wrap-v1" || device_root_key || PBKDF2(PIN, salt)). */
#include "lock.h"
#include "secure_storage.h"
#include "../crypto.h"
#include "../tweetnacl.h"
#include "../hal/hal_rng.h"
#include "../hal/hal_time.h"
#include "../hal/hal_log.h"
#include "../json_flat.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOCK_FILE "data_lock.json"
#define LOCK_MAX_FAILED 1000000u

static bool s_has_pin;
static bool s_corrupt;
static uint32_t s_failed;
static int s_auto_lock_min = 5;
static uint8_t s_salt[16];
static uint32_t s_iterations = LOCK_KDF_ITERATIONS;
static uint8_t s_nonce[24];
static uint8_t s_wrapped[64]; /* 48 bytes used */
static uint32_t s_cooldown_until_ms;
static bool s_cooldown_active;
static lock_progress_cb_t s_progress_cb;
static void *s_progress_ctx;
/* A security-relevant config write failed; further PIN verification must
 * retry that write successfully before it can continue. */
static bool s_save_pending;

static void pbkdf2_progress_trampoline(uint32_t done, uint32_t total,
                                       void *ctx)
{
    (void)ctx;
    if (s_progress_cb) s_progress_cb(done, total, s_progress_ctx);
}

void lock_set_progress_callback(lock_progress_cb_t cb, void *ctx)
{
    s_progress_cb = cb;
    s_progress_ctx = ctx;
}

static void hex_encode(const uint8_t *in, size_t len, char *out)
{
    static const char *h = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = h[in[i] >> 4];
        out[i * 2 + 1] = h[in[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

typedef struct {
    bool have_version, have_iter, have_salt, have_nonce;
    bool have_wrapped, have_auto, have_failed;
    uint32_t version, iter, auto_min, failed;
    uint8_t salt[16];
    uint8_t nonce[24];
    uint8_t wrapped[48];
} lock_parse_t;

static bool lock_hex_field(const json_flat_field_t *f, uint8_t *out,
                           size_t bytes)
{
    if (!f || !out || f->type != JSON_FLAT_STRING ||
        f->value_len != bytes * 2)
        return false;
    for (size_t i = 0; i < bytes; i++) {
        int hi = hex_val(f->value[i * 2]);
        int lo = hex_val(f->value[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static bool lock_parse_cb(void *ctx, const json_flat_field_t *fields,
                          size_t field_count)
{
    lock_parse_t *p = (lock_parse_t *)ctx;
    if (!p || field_count != 7) return false;
    for (size_t i = 0; i < field_count; i++) {
        const json_flat_field_t *f = &fields[i];
        if (f->key_len == 7 && memcmp(f->key, "version", 7) == 0) {
            if (p->have_version || !json_flat_to_u32(f, &p->version) ||
                p->version != 1u)
                return false;
            p->have_version = true;
        } else if (f->key_len == 4 && memcmp(f->key, "iter", 4) == 0) {
            if (p->have_iter || !json_flat_to_u32(f, &p->iter) ||
                p->iter < LOCK_KDF_ITERATIONS || p->iter > 1000000u)
                return false;
            p->have_iter = true;
        } else if (f->key_len == 4 && memcmp(f->key, "salt", 4) == 0) {
            if (p->have_salt || !lock_hex_field(f, p->salt, 16)) return false;
            p->have_salt = true;
        } else if (f->key_len == 5 && memcmp(f->key, "nonce", 5) == 0) {
            if (p->have_nonce || !lock_hex_field(f, p->nonce, 24))
                return false;
            p->have_nonce = true;
        } else if (f->key_len == 7 && memcmp(f->key, "wrapped", 7) == 0) {
            if (p->have_wrapped || !lock_hex_field(f, p->wrapped, 48))
                return false;
            p->have_wrapped = true;
        } else if (f->key_len == 13 &&
                   memcmp(f->key, "auto_lock_min", 13) == 0) {
            if (p->have_auto || !json_flat_to_u32(f, &p->auto_min) ||
                p->auto_min > 60u)
                return false;
            p->have_auto = true;
        } else if (f->key_len == 6 && memcmp(f->key, "failed", 6) == 0) {
            if (p->have_failed || !json_flat_to_u32(f, &p->failed) ||
                p->failed > LOCK_MAX_FAILED)
                return false;
            p->have_failed = true;
        } else {
            return false;
        }
    }
    return p->have_version && p->have_iter && p->have_salt &&
           p->have_nonce && p->have_wrapped && p->have_auto &&
           p->have_failed;
}

static uint32_t cooldown_delay_ms_for(uint32_t failed)
{
    if (failed < LOCK_COOLDOWN_THRESHOLD) return 0;
    uint32_t shift = failed - LOCK_COOLDOWN_THRESHOLD;
    if (shift > 4) shift = 4;
    uint32_t delay_ms = 30000u << shift;
    if (delay_ms > 300000u) delay_ms = 300000u;
    return delay_ms;
}

static bool save_config(void)
{
    if (!s_has_pin) return false;
    char salt_hex[33], nonce_hex[49], wrap_hex[97];
    hex_encode(s_salt, sizeof(s_salt), salt_hex);
    hex_encode(s_nonce, sizeof(s_nonce), nonce_hex);
    hex_encode(s_wrapped, 48, wrap_hex);
    char buf[512];
    int len = snprintf(buf, sizeof(buf),
        "{\"version\":1,\"iter\":%u,\"salt\":\"%s\",\"nonce\":\"%s\","
        "\"wrapped\":\"%s\",\"auto_lock_min\":%d,\"failed\":%u}\n",
        (unsigned)s_iterations, salt_hex, nonce_hex, wrap_hex,
        s_auto_lock_min, (unsigned)s_failed);
    bool ok = secure_storage_write(SEC_TIER_DEVICE, LOCK_FILE, buf,
                                   (size_t)len);
    if (ok)
        s_save_pending = false;
    else
        hal_log("Lock", "Failed to save lock config");
    return ok;
}

static bool derive_wrap_key(const char *pin, const uint8_t salt[16],
                            uint32_t iterations, uint8_t out[32])
{
    if (!pin || !salt || !out) return false;
    uint8_t pin_key[32];
    if (!crypto_pbkdf2_sha512_ex(pin, salt, 16, iterations, pin_key,
                                 s_progress_cb ? pbkdf2_progress_trampoline
                                               : NULL,
                                 NULL)) {
        crypto_wipe(pin_key, sizeof(pin_key));
        return false;
    }
    uint8_t base[32];
    bool ok = secure_storage_derive_device_key("osm-pin-wrap-v1", base);
    if (!ok) {
        crypto_wipe(pin_key, sizeof(pin_key));
        crypto_wipe(base, sizeof(base));
        return false;
    }
    uint8_t buf[15 + 32 + 32];
    memcpy(buf, "osm-pin-wrap-v1", 15);
    memcpy(buf + 15, base, 32);
    memcpy(buf + 47, pin_key, 32);
    uint8_t hash[64];
    crypto_hash_sha512(hash, buf, sizeof(buf));
    memcpy(out, hash, 32);
    crypto_wipe(pin_key, sizeof(pin_key));
    crypto_wipe(base, sizeof(base));
    crypto_wipe(buf, sizeof(buf));
    crypto_wipe(hash, sizeof(hash));
    return true;
}

bool lock_pin_valid_format(const char *pin)
{
    if (!pin) return false;
    size_t len = strlen(pin);
    if (len < LOCK_PIN_MIN_LEN || len > LOCK_PIN_MAX_LEN) return false;
    for (size_t i = 0; i < len; i++) {
        if (pin[i] < '0' || pin[i] > '9') return false;
    }
    return true;
}

bool lock_init(void)
{
    s_has_pin = false;
    s_corrupt = false;
    s_failed = 0;
    s_auto_lock_min = 5;
    s_iterations = LOCK_KDF_ITERATIONS;
    s_cooldown_active = false;
    s_save_pending = false;

    if (!secure_storage_available()) {
        /* Never mistake an unmounted/corrupt filesystem or missing root key
         * for a fresh device: fail closed and require recovery. */
        s_has_pin = true;
        s_corrupt = true;
        hal_log("Lock", "Storage unavailable - locking device");
        return false;
    }
    if (!secure_storage_exists(SEC_TIER_DEVICE, LOCK_FILE)) {
        /* A missing lock config is only a fresh device when no vault data
         * exists. Otherwise fail closed and offer recovery erase instead of
         * letting Setup create a new vault next to orphaned data. */
        static const char *const vault_files[] = {
            "data_identity.json", "data_contacts.json", "data_messages.json",
            "data_outbox.json", "data_pending_keys.json",
            "data_passwords.json", "data_totp.json", "data_fido.dat",
            "data_fido_counters.dat", "data_fido_pin.dat",
        };
        for (size_t i = 0; i < sizeof(vault_files) / sizeof(vault_files[0]); i++) {
            if (secure_storage_raw_exists(vault_files[i])) {
                s_has_pin = true;
                s_corrupt = true;
                hal_log("Lock", "Lock config missing but vault data exists — failing closed");
                return false;
            }
        }
        return true;
    }
    s_has_pin = true; /* file presence fails closed even if corrupt */

    size_t len = 0;
    char *buf = secure_storage_read(SEC_TIER_DEVICE, LOCK_FILE, &len);
    if (!buf) {
        s_corrupt = true;
        hal_log("Lock", "Lock config unreadable — failing closed");
        return false;
    }
    lock_parse_t parsed;
    memset(&parsed, 0, sizeof(parsed));
    bool ok = json_flat_parse_object(buf, len, lock_parse_cb, &parsed);
    secure_storage_free(buf, len);
    if (!ok) {
        crypto_wipe(&parsed, sizeof(parsed));
        s_corrupt = true;
        hal_log("Lock", "Corrupt lock config — failing closed");
        return false;
    }
    memcpy(s_salt, parsed.salt, sizeof(s_salt));
    memcpy(s_nonce, parsed.nonce, sizeof(s_nonce));
    memset(s_wrapped, 0, sizeof(s_wrapped));
    memcpy(s_wrapped, parsed.wrapped, sizeof(parsed.wrapped));
    s_iterations = parsed.iter;
    s_failed = parsed.failed;
    s_auto_lock_min = (int)parsed.auto_min;
    uint32_t delay_ms = cooldown_delay_ms_for(parsed.failed);
    crypto_wipe(&parsed, sizeof(parsed));
    if (delay_ms > 0) {
        s_cooldown_active = true;
        s_cooldown_until_ms = hal_get_ms() + delay_ms;
    }
    return true;
}

bool lock_has_pin(void) { return s_has_pin; }
bool lock_is_corrupt(void) { return s_corrupt; }
uint32_t lock_failed_attempts(void) { return s_failed; }
int lock_auto_lock_minutes(void) { return s_auto_lock_min; }

bool lock_set_auto_lock_minutes(int minutes)
{
    if (!s_has_pin || minutes < 0 || minutes > 60) return false;
    int prev = s_auto_lock_min;
    s_auto_lock_min = minutes;
    if (!save_config()) {
        s_auto_lock_min = prev;
        return false;
    }
    return true;
}

uint32_t lock_cooldown_remaining_s(void)
{
    if (!s_cooldown_active) return 0;
    uint32_t now = hal_get_ms();
    if ((int32_t)(s_cooldown_until_ms - now) <= 0) {
        s_cooldown_active = false;
        return 0;
    }
    return (s_cooldown_until_ms - now + 999) / 1000;
}

uint32_t lock_next_cooldown_seconds(void)
{
    uint32_t next = (s_failed < LOCK_MAX_FAILED) ? s_failed + 1 : s_failed;
    return cooldown_delay_ms_for(next) / 1000u;
}

static bool retry_pending_save(void)
{
    if (!s_save_pending) return true;
    if (save_config()) return true;
    hal_log("Lock", "Pending lock config save still failing");
    return false;
}

static bool register_failure(void)
{
    if (s_failed < LOCK_MAX_FAILED) s_failed++;
    uint32_t delay_ms = cooldown_delay_ms_for(s_failed);
    if (delay_ms > 0) {
        s_cooldown_active = true;
        s_cooldown_until_ms = hal_get_ms() + delay_ms;
    }
    if (!save_config()) {
        s_save_pending = true;
        hal_log("Lock", "Could not persist failed unlock count");
        return false;
    }
    return true;
}

bool lock_create_vault(const char *pin)
{
    if (!lock_pin_valid_format(pin)) return false;
    /* Never overwrite an existing lock config or corrupt one; a new vault
     * key would orphan all previously encrypted data. */
    if (s_has_pin || s_corrupt || secure_storage_vault_ready()) return false;
    uint8_t vault_key[32];
    hal_random_bytes(vault_key, sizeof(vault_key));
    hal_random_bytes(s_salt, sizeof(s_salt));
    hal_random_bytes(s_nonce, sizeof(s_nonce));
    s_iterations = LOCK_KDF_ITERATIONS;
    s_failed = 0;
    s_auto_lock_min = 5;
    uint8_t wrap[32];
    bool ok = derive_wrap_key(pin, s_salt, s_iterations, wrap);
    if (ok) ok = crypto_sealedbox_seal(vault_key, 32, wrap, s_nonce, s_wrapped);
    crypto_wipe(wrap, sizeof(wrap));
    if (ok) ok = secure_storage_set_vault_key(vault_key);
    crypto_wipe(vault_key, sizeof(vault_key));
    if (!ok) return false;
    s_has_pin = true;
    s_corrupt = false;
    if (!save_config()) {
        s_has_pin = false;
        crypto_wipe(s_wrapped, sizeof(s_wrapped));
        secure_storage_lock();
        return false;
    }
    return true;
}

lock_result_t lock_unlock(const char *pin)
{
    if (!s_has_pin) return LOCK_ERROR;
    if (s_corrupt) return LOCK_ERROR;
    if (!retry_pending_save()) return LOCK_STORAGE_ERROR;
    uint32_t wait = lock_cooldown_remaining_s();
    if (wait > 0) return LOCK_COOLDOWN;
    if (!lock_pin_valid_format(pin)) {
        return register_failure() ? LOCK_WRONG_PIN : LOCK_STORAGE_ERROR;
    }
    uint8_t wrap[32];
    if (!derive_wrap_key(pin, s_salt, s_iterations, wrap)) {
        crypto_wipe(wrap, sizeof(wrap));
        return LOCK_ERROR;
    }
    uint8_t vault_key[32];
    bool ok = crypto_sealedbox_open(s_wrapped, 48, wrap, s_nonce, vault_key);
    crypto_wipe(wrap, sizeof(wrap));
    if (!ok) {
        crypto_wipe(vault_key, sizeof(vault_key));
        return register_failure() ? LOCK_WRONG_PIN : LOCK_STORAGE_ERROR;
    }
    if (!secure_storage_set_vault_key(vault_key)) {
        crypto_wipe(vault_key, sizeof(vault_key));
        return LOCK_ERROR;
    }
    crypto_wipe(vault_key, sizeof(vault_key));
    /* A clean unlock does not need to rewrite the lock config. Only persist
     * when clearing an existing failure/cooldown streak; if that stricter
     * state cannot be cleared, keep it and fail closed until retry works. */
    if (s_failed != 0 || s_cooldown_active) {
        uint32_t old_failed = s_failed;
        bool old_cooldown_active = s_cooldown_active;
        uint32_t old_cooldown_until = s_cooldown_until_ms;
        s_failed = 0;
        s_cooldown_active = false;
        s_cooldown_until_ms = 0;
        if (!save_config()) {
            s_failed = old_failed;
            s_cooldown_active = old_cooldown_active;
            s_cooldown_until_ms = old_cooldown_until;
            s_save_pending = true;
            secure_storage_lock();
            hal_log("Lock", "Could not persist cleared unlock failures");
            return LOCK_STORAGE_ERROR;
        }
    }
    return LOCK_OK;
}

lock_result_t lock_change_pin(const char *current_pin, const char *new_pin)
{
    if (!s_has_pin || s_corrupt || !secure_storage_vault_ready())
        return LOCK_ERROR;
    if (!lock_pin_valid_format(new_pin)) return LOCK_ERROR;
    if (!retry_pending_save()) return LOCK_STORAGE_ERROR;
    if (lock_cooldown_remaining_s() > 0) return LOCK_COOLDOWN;
    if (!lock_pin_valid_format(current_pin)) {
        return register_failure() ? LOCK_WRONG_PIN : LOCK_STORAGE_ERROR;
    }

    /* Verify the current PIN and unwrap the existing random vault key. */
    uint8_t wrap[32];
    if (!derive_wrap_key(current_pin, s_salt, s_iterations, wrap)) {
        crypto_wipe(wrap, sizeof(wrap));
        return LOCK_ERROR;
    }
    uint8_t vault_key[32];
    bool ok = crypto_sealedbox_open(s_wrapped, 48, wrap, s_nonce, vault_key);
    crypto_wipe(wrap, sizeof(wrap));
    if (!ok) {
        crypto_wipe(vault_key, sizeof(vault_key));
        return register_failure() ? LOCK_WRONG_PIN : LOCK_STORAGE_ERROR;
    }

    /* Prepare the replacement wrap at the current iteration count (never
     * lowering a config that already stores a higher count). */
    uint8_t new_salt[16], new_nonce[24], new_wrapped[64], new_wrap[32];
    memset(new_wrapped, 0, sizeof(new_wrapped));
    hal_random_bytes(new_salt, sizeof(new_salt));
    hal_random_bytes(new_nonce, sizeof(new_nonce));
    uint32_t new_iterations = LOCK_KDF_ITERATIONS;
    if (s_iterations > new_iterations) new_iterations = s_iterations;
    ok = derive_wrap_key(new_pin, new_salt, new_iterations, new_wrap);
    if (ok)
        ok = crypto_sealedbox_seal(vault_key, 32, new_wrap, new_nonce,
                                   new_wrapped);
    crypto_wipe(vault_key, sizeof(vault_key));
    crypto_wipe(new_wrap, sizeof(new_wrap));
    if (!ok) {
        crypto_wipe(new_salt, sizeof(new_salt));
        crypto_wipe(new_nonce, sizeof(new_nonce));
        crypto_wipe(new_wrapped, sizeof(new_wrapped));
        return LOCK_ERROR;
    }

    /* Stage atomically and restore every prior field if persistence fails. */
    uint8_t old_salt[16], old_nonce[24], old_wrapped[64];
    memcpy(old_salt, s_salt, sizeof(old_salt));
    memcpy(old_nonce, s_nonce, sizeof(old_nonce));
    memcpy(old_wrapped, s_wrapped, sizeof(old_wrapped));
    uint32_t old_iterations = s_iterations;
    uint32_t old_failed = s_failed;
    bool old_cooldown_active = s_cooldown_active;
    uint32_t old_cooldown_until = s_cooldown_until_ms;

    memcpy(s_salt, new_salt, sizeof(s_salt));
    memcpy(s_nonce, new_nonce, sizeof(s_nonce));
    memcpy(s_wrapped, new_wrapped, sizeof(s_wrapped));
    s_iterations = new_iterations;
    s_failed = 0;
    s_cooldown_active = false;
    s_cooldown_until_ms = 0;
    bool saved = save_config();
    if (!saved) {
        memcpy(s_salt, old_salt, sizeof(s_salt));
        memcpy(s_nonce, old_nonce, sizeof(s_nonce));
        memcpy(s_wrapped, old_wrapped, sizeof(s_wrapped));
        s_iterations = old_iterations;
        s_failed = old_failed;
        s_cooldown_active = old_cooldown_active;
        s_cooldown_until_ms = old_cooldown_until;
    }
    crypto_wipe(new_salt, sizeof(new_salt));
    crypto_wipe(new_nonce, sizeof(new_nonce));
    crypto_wipe(new_wrapped, sizeof(new_wrapped));
    crypto_wipe(old_salt, sizeof(old_salt));
    crypto_wipe(old_nonce, sizeof(old_nonce));
    crypto_wipe(old_wrapped, sizeof(old_wrapped));
    return saved ? LOCK_OK : LOCK_ERROR;
}

void lock_lock(void)
{
    secure_storage_lock();
}

bool lock_discard_config(void)
{
    if (!secure_storage_remove(SEC_TIER_DEVICE, LOCK_FILE))
        return false;
    lock_wipe_sensitive();
    return true;
}

void lock_wipe_sensitive(void)
{
    volatile uint8_t *p;
    p = (volatile uint8_t *)s_salt;
    for (size_t i = 0; i < sizeof(s_salt); i++) p[i] = 0;
    p = (volatile uint8_t *)s_nonce;
    for (size_t i = 0; i < sizeof(s_nonce); i++) p[i] = 0;
    p = (volatile uint8_t *)s_wrapped;
    for (size_t i = 0; i < sizeof(s_wrapped); i++) p[i] = 0;
    secure_storage_lock();
    s_has_pin = false;
    s_corrupt = false;
    s_failed = 0;
    s_iterations = LOCK_KDF_ITERATIONS;
    s_cooldown_active = false;
    s_cooldown_until_ms = 0;
    s_progress_cb = NULL;
    s_progress_ctx = NULL;
    s_save_pending = false;
}
