#ifndef FIDO_PIN_H
#define FIDO_PIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* CTAP2 clientPIN (PIN/UV auth protocol one and two) with an independent
 * FIDO PIN, stored in a vault-tier file separate from the OSM vault PIN. */

#define FIDO_PIN_FILE            "data_fido_pin.dat"
#define FIDO_PIN_MAX_RETRIES     8
#define FIDO_PIN_MIN_CODE_POINTS 4
#define FIDO_PIN_MAX_BYTES       63
#define FIDO_PIN_TOKEN_INITIAL_MS 30000u
#define FIDO_PIN_TOKEN_MAX_AGE_MS 600000u

#define FIDO_PIN_PERM_MC   0x01u
#define FIDO_PIN_PERM_GA   0x02u
#define FIDO_PIN_PERM_CM   0x04u
#define FIDO_PIN_PERM_BE   0x08u
#define FIDO_PIN_PERM_LBW  0x10u
#define FIDO_PIN_PERM_ACFG 0x20u

typedef enum {
    FIDO_PIN_LOAD_OK = 0,
    FIDO_PIN_LOAD_MISSING,
    FIDO_PIN_LOAD_CORRUPT,
} fido_pin_load_result_t;

typedef enum {
    FIDO_PIN_RESULT_OK = 0,
    FIDO_PIN_RESULT_LOCKED,
    FIDO_PIN_RESULT_NOT_SET,
    FIDO_PIN_RESULT_ALREADY_SET,
    FIDO_PIN_RESULT_WRONG,
    FIDO_PIN_RESULT_POLICY,
    FIDO_PIN_RESULT_BLOCKED,
    FIDO_PIN_RESULT_AUTH_BLOCKED,
    FIDO_PIN_RESULT_STORAGE,
} fido_pin_result_t;

/* Power-on initialization (fresh session, clears auth-blocked state). */
void fido_pin_init(void);
/* Lock/erase: wipe everything except the session auth-blocked/mismatch state
 * (a power cycle, not a lock, clears PIN_AUTH_BLOCKED). */
void fido_pin_wipe_vault_state(void);
fido_pin_load_result_t fido_pin_load(void);
bool fido_pin_save(void);
bool fido_pin_is_set(void);
uint8_t fido_pin_retries_remaining(void);
bool fido_pin_blocked(void);
bool fido_pin_power_cycle_required(void);
bool fido_pin_force_change(void);
bool fido_pin_storage_fault(void);
bool fido_pin_validate(const uint8_t *pin, size_t len);

/* Handle one authenticatorClientPIN request body (CBOR map after 0x06).
 * On status OK writes the CBOR response map (if any) to out/out_len. */
uint8_t fido_pin_handle_clientpin(const uint8_t *body, size_t body_len,
                                  uint8_t *out, size_t out_cap,
                                  size_t *out_len);

/* Verify pinUvAuthParam for makeCredential (mc), getAssertion (ga) or
 * credentialManagement (cm). protocol is 1 or 2, param is pinUvAuthParam,
 * msg is the command-specific signed message, required_perm is one of
 * FIDO_PIN_PERM_*. require_no_rp rejects a token restricted to an RP;
 * rp_hash (optional) is the request RP hash; associate_rp lets a default
 * getPinToken token bind to the first RP it is used with; preview skips the
 * permission check for the FIDO_2_1_PRE credentialManagement command.
 * Returns CTAP2 status (OK or errors). */
uint8_t fido_pin_verify_param(uint8_t protocol,
                              const uint8_t *param, size_t param_len,
                              const uint8_t *msg, size_t msg_len,
                              uint8_t required_perm, bool require_no_rp,
                              const uint8_t *rp_hash, bool associate_rp,
                              bool preview);
/* Check that the current token's permissions RP ID (if any) matches rp_hash
 * for credential-management operations. Returns OK or PIN_AUTH_INVALID. */
uint8_t fido_pin_check_token_rp(uint8_t protocol, const uint8_t *rp_hash);
/* Clear pinUvAuthToken permissions after a user-presence operation. */
void fido_pin_consume_token(void);
uint32_t fido_pin_token_generation(void);
bool fido_pin_token_active(void);
bool fido_pin_protocol_supported(uint8_t protocol);

/* On-device Security Key UI helpers (the vault is required to be unlocked by
 * the fido.c wrappers). */
fido_pin_result_t fido_pin_local_set(const char *pin);
fido_pin_result_t fido_pin_local_change(const char *current,
                                        const char *new_pin);
/* Authenticator reset: clear PIN state, retries, session block and tokens and
 * persist an unset PIN file. */
bool fido_pin_reset_and_save(void);

#ifndef OSM_MCU_BUILD
/* Desktop test hook: fail the next PIN-state save once. */
void fido_pin_test_fail_next_save(void);
#endif

#endif /* FIDO_PIN_H */
