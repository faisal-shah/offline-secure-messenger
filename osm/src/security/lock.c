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

static bool hex_decode(const char *hex, uint8_t *out, size_t len)
{
    if (!hex || strlen(hex) != len * 2) return false;
    for (size_t i = 0; i < len; i++) {
        int hi = hex_val(hex[i * 2]);
        int lo = hex_val(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static bool json_get_str(const char *json, const char *key,
                         char *out, size_t out_len)
{
    if (!json || !key || !out || out_len == 0) return false;
    char pat[48];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    const char *end = strchr(p, '"');
    if (!end) return false;
    size_t len = (size_t)(end - p);
    if (len >= out_len) return false;
    memcpy(out, p, len);
    out[len] = '\0';
    return true;
}

static bool json_get_u32(const char *json, const char *key, uint32_t *out)
{
    if (!json || !key || !out) return false;
    char pat[48];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    if (*p < '0' || *p > '9') return false;
    uint64_t v = 0;
    while (*p >= '0' && *p <= '9') {
        uint32_t digit = (uint32_t)(*p - '0');
        if (v > (uint64_t)((UINT32_MAX - digit) / 10)) return false;
        v = v * 10 + digit;
        p++;
    }
    *out = (uint32_t)v;
    return true;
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
    if (!ok) hal_log("Lock", "Failed to save lock config");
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

    if (!secure_storage_available()) {
        /* Never mistake an unmounted/corrupt filesystem or missing root key
         * for a fresh device: fail closed and require recovery. */
        s_has_pin = true;
        s_corrupt = true;
        hal_log("Lock", "Storage unavailable - locking device");
        return false;
    }
    if (!secure_storage_exists(SEC_TIER_DEVICE, LOCK_FILE)) return true;
    s_has_pin = true; /* file presence fails closed even if corrupt */

    size_t len = 0;
    char *buf = secure_storage_read(SEC_TIER_DEVICE, LOCK_FILE, &len);
    if (!buf) {
        s_corrupt = true;
        hal_log("Lock", "Lock config unreadable — failing closed");
        return false;
    }
    char salt_hex[40] = "", nonce_hex[60] = "", wrap_hex[120] = "";
    uint32_t iter = 0, failed = 0, auto_min = 5;
    bool ok = json_get_str(buf, "salt", salt_hex, sizeof(salt_hex)) &&
              json_get_str(buf, "nonce", nonce_hex, sizeof(nonce_hex)) &&
              json_get_str(buf, "wrapped", wrap_hex, sizeof(wrap_hex)) &&
              json_get_u32(buf, "iter", &iter) &&
              json_get_u32(buf, "failed", &failed);
    if (json_get_u32(buf, "auto_lock_min", &auto_min)) {
        if (auto_min > 60) auto_min = 60;
        s_auto_lock_min = (int)auto_min;
    }
    secure_storage_free(buf, len);
    if (!ok || iter < 1000 || iter > 1000000 ||
        !hex_decode(salt_hex, s_salt, sizeof(s_salt)) ||
        !hex_decode(nonce_hex, s_nonce, sizeof(s_nonce)) ||
        !hex_decode(wrap_hex, s_wrapped, 48)) {
        s_corrupt = true;
        hal_log("Lock", "Corrupt lock config — failing closed");
        return false;
    }
    s_iterations = iter;
    s_failed = failed;
    if (failed >= 5) {
        uint32_t shift = failed - 5;
        if (shift > 4) shift = 4;
        uint32_t delay_ms = 30000u << shift;
        if (delay_ms > 300000u) delay_ms = 300000u;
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

static void register_failure(void)
{
    if (s_failed < LOCK_MAX_FAILED) s_failed++;
    if (s_failed >= 5) {
        uint32_t shift = s_failed - 5;
        if (shift > 4) shift = 4;
        uint32_t delay_ms = 30000u << shift;
        if (delay_ms > 300000u) delay_ms = 300000u;
        s_cooldown_active = true;
        s_cooldown_until_ms = hal_get_ms() + delay_ms;
    }
    if (!save_config())
        hal_log("Lock", "Could not persist failed unlock count");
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
    uint32_t wait = lock_cooldown_remaining_s();
    if (wait > 0) return LOCK_COOLDOWN;
    if (!lock_pin_valid_format(pin)) {
        register_failure();
        return LOCK_WRONG_PIN;
    }
    uint8_t wrap[32];
    if (!derive_wrap_key(pin, s_salt, s_iterations, wrap)) {
        register_failure();
        return LOCK_ERROR;
    }
    uint8_t vault_key[32];
    bool ok = crypto_sealedbox_open(s_wrapped, 48, wrap, s_nonce, vault_key);
    crypto_wipe(wrap, sizeof(wrap));
    if (!ok) {
        crypto_wipe(vault_key, sizeof(vault_key));
        register_failure();
        return LOCK_WRONG_PIN;
    }
    if (!secure_storage_set_vault_key(vault_key)) {
        crypto_wipe(vault_key, sizeof(vault_key));
        return LOCK_ERROR;
    }
    crypto_wipe(vault_key, sizeof(vault_key));
    s_failed = 0;
    s_cooldown_active = false;
    if (!save_config())
        hal_log("Lock", "Could not persist cleared unlock failures");
    return LOCK_OK;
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
}

lock_result_t lock_change_pin(const char *old_pin, const char *new_pin)
{
    if (!lock_pin_valid_format(new_pin) || !lock_pin_valid_format(old_pin))
        return LOCK_ERROR;
    if (!secure_storage_vault_ready()) return LOCK_ERROR;
    /* Verify old PIN by unwrapping, then rewrap the existing vault key. */
    if (!s_has_pin || s_corrupt) return LOCK_ERROR;
    if (lock_cooldown_remaining_s() > 0) return LOCK_COOLDOWN;
    uint8_t wrap[32];
    if (!derive_wrap_key(old_pin, s_salt, s_iterations, wrap)) {
        register_failure();
        return LOCK_ERROR;
    }
    uint8_t vault_key[32];
    if (!crypto_sealedbox_open(s_wrapped, 48, wrap, s_nonce, vault_key)) {
        crypto_wipe(wrap, sizeof(wrap));
        crypto_wipe(vault_key, sizeof(vault_key));
        register_failure();
        return LOCK_WRONG_PIN;
    }
    crypto_wipe(wrap, sizeof(wrap));
    uint8_t salt[16], nonce[24], wrapped[64];
    hal_random_bytes(salt, sizeof(salt));
    hal_random_bytes(nonce, sizeof(nonce));
    bool ok = derive_wrap_key(new_pin, salt, LOCK_KDF_ITERATIONS, wrap);
    if (ok) ok = crypto_sealedbox_seal(vault_key, 32, wrap, nonce, wrapped);
    crypto_wipe(wrap, sizeof(wrap));
    crypto_wipe(vault_key, sizeof(vault_key));
    if (!ok) {
        crypto_wipe(salt, sizeof(salt));
        crypto_wipe(nonce, sizeof(nonce));
        crypto_wipe(wrapped, sizeof(wrapped));
        return LOCK_ERROR;
    }
    /* Persist before mutating live state so a failed write leaves the old PIN
     * and old wrapped key intact on disk and in RAM. */
    uint8_t old_salt[16], old_nonce[24], old_wrapped[64];
    uint32_t old_iterations = s_iterations;
    uint32_t old_failed = s_failed;
    memcpy(old_salt, s_salt, sizeof(old_salt));
    memcpy(old_nonce, s_nonce, sizeof(old_nonce));
    memcpy(old_wrapped, s_wrapped, sizeof(old_wrapped));
    memcpy(s_salt, salt, 16);
    memcpy(s_nonce, nonce, 24);
    memcpy(s_wrapped, wrapped, 48);
    s_iterations = LOCK_KDF_ITERATIONS;
    s_failed = 0;
    bool saved = save_config();
    if (!saved) {
        memcpy(s_salt, old_salt, sizeof(s_salt));
        memcpy(s_nonce, old_nonce, sizeof(s_nonce));
        memcpy(s_wrapped, old_wrapped, sizeof(s_wrapped));
        s_iterations = old_iterations;
        s_failed = old_failed;
    }
    crypto_wipe(old_salt, sizeof(old_salt));
    crypto_wipe(old_nonce, sizeof(old_nonce));
    crypto_wipe(old_wrapped, sizeof(old_wrapped));
    crypto_wipe(salt, sizeof(salt));
    crypto_wipe(nonce, sizeof(nonce));
    crypto_wipe(wrapped, sizeof(wrapped));
    if (!saved) return LOCK_ERROR;
    s_cooldown_active = false;
    return LOCK_OK;
}
