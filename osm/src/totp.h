#ifndef TOTP_H
#define TOTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* RFC 6238 / RFC 4226 TOTP + RFC 4648 Base32 + otpauth Key URI support.
 * Pure shared C used by the device UI, encrypted store and provisioning
 * handler; tested against RFC vectors through the simulator test command. */
#define TOTP_MAX_SECRET_BYTES   64
#define TOTP_MIN_SECRET_BYTES   10
#define TOTP_MAX_TITLE_LEN      48
#define TOTP_MAX_ISSUER_LEN     64
#define TOTP_MAX_ACCOUNT_LEN    64
#define TOTP_MAX_URI_LEN        1024
#define TOTP_PERIOD_MIN         1
#define TOTP_PERIOD_MAX         300
#define TOTP_DEFAULT_PERIOD     30
#define TOTP_DEFAULT_DIGITS     6

typedef enum {
    TOTP_ALG_SHA1 = 0,
    TOTP_ALG_SHA256 = 1,
    TOTP_ALG_SHA512 = 2,
} totp_alg_t;

typedef enum {
    TOTP_OK = 0,
    TOTP_ERR_EMPTY,
    TOTP_ERR_SCHEME,
    TOTP_ERR_HOTP,
    TOTP_ERR_TYPE,
    TOTP_ERR_LABEL,
    TOTP_ERR_ACCOUNT,
    TOTP_ERR_ISSUER,
    TOTP_ERR_ISSUER_MISMATCH,
    TOTP_ERR_SECRET_MISSING,
    TOTP_ERR_SECRET_INVALID,
    TOTP_ERR_SECRET_LENGTH,
    TOTP_ERR_ALGORITHM,
    TOTP_ERR_DIGITS,
    TOTP_ERR_PERIOD,
    TOTP_ERR_PARAM,
    TOTP_ERR_PERCENT,
    TOTP_ERR_TITLE,
    TOTP_ERR_LENGTH,
    TOTP_ERR_CRYPTO,
    TOTP_ERR_STORAGE,
    TOTP_ERR_FULL,
    TOTP_ERR_DUPLICATE,
    TOTP_ERR_CLOCK,
} totp_err_t;

typedef struct {
    uint8_t  algorithm;                 /* totp_alg_t */
    uint8_t  digits;                    /* 6, 7 or 8 */
    uint16_t period;                    /* 1..300 seconds */
    uint8_t  secret[TOTP_MAX_SECRET_BYTES];
    uint8_t  secret_len;
    char     issuer[TOTP_MAX_ISSUER_LEN];
    char     account[TOTP_MAX_ACCOUNT_LEN];
} totp_parsed_t;

const char *totp_err_str(totp_err_t err);
const char *totp_algorithm_name(uint8_t algorithm);
bool totp_algorithm_parse(const char *name, uint8_t *out);

void totp_parsed_wipe(totp_parsed_t *p);

/* RFC 4648 Base32 (case-insensitive; ignores spaces/hyphens; optional
 * trailing padding). Output is raw bytes; TOTP secrets must decode to
 * TOTP_MIN_SECRET_BYTES..TOTP_MAX_SECRET_BYTES. */
totp_err_t totp_decode_secret(const char *text, uint8_t *out, size_t cap,
                              size_t *out_len);
bool totp_base32_encode(const uint8_t *data, size_t len, char *out,
                        size_t out_cap);

/* Parse an otpauth://totp/... Key URI (rejects HOTP/unsupported types,
 * unknown/duplicate params, invalid Base32/labels/issuer mismatch). */
totp_err_t totp_parse_uri(const char *uri, totp_parsed_t *out);

/* Text field validation/limits matching the encrypted store and UI. */
bool totp_valid_title(const char *title);
bool totp_valid_issuer(const char *issuer);
bool totp_valid_account(const char *account);
void totp_default_title(const char *issuer, const char *account, char *out,
                        size_t out_cap);

/* RFC 6238 TOTP code generation (HMAC-SHA1/256/512, 6/7/8 digits). */
bool totp_generate_code(uint8_t algorithm, const uint8_t *secret,
                        size_t secret_len, uint8_t digits, uint16_t period,
                        uint64_t timestamp, uint32_t *out_code);
void totp_code_format(uint32_t code, uint8_t digits, char *out,
                      size_t out_cap);
uint32_t totp_remaining_seconds(uint64_t timestamp, uint16_t period);

/* Authenticated provisioning payload crypto (AES-256-GCM, WebCrypto
 * compatible ciphertext||tag layout).
 * v1 (legacy hosts): key = SHA-256("OSM:TOTP-KEY-V1:" || pairing token),
 *    AAD = "OSM:TOTP:1:" || host_id || ":" || device_id.
 * v2 (current hosts): key = SHA-256("OSM:TOTP-KEY-V2:" || totp_key hex),
 *    AAD = "OSM:TOTP:2:" || host_id || ":" || device_id; totp_key is a random
 *    32-byte hex secret distributed separately from the auth token. */
bool totp_provision_key(const char *token, uint8_t key[32]);
bool totp_provision_key_v2(const char *totp_key, uint8_t key[32]);
bool totp_provision_decrypt(const char *token, const char *host_id,
                            const char *device_id, const char *nonce_b64url,
                            const char *ciphertext_b64url, char *plaintext,
                            size_t plaintext_cap, size_t *out_len);
bool totp_provision_decrypt_v2(const char *totp_key, const char *host_id,
                               const char *device_id, const char *nonce_b64url,
                               const char *ciphertext_b64url, char *plaintext,
                               size_t plaintext_cap, size_t *out_len);

/* Parse the decrypted canonical provisioning JSON object. */
totp_err_t totp_parse_provision_json(const char *buf, size_t len,
                                     char *title_out, size_t title_cap,
                                     totp_parsed_t *out);

#endif /* TOTP_H */
