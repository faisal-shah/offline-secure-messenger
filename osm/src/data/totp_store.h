#ifndef TOTP_STORE_H
#define TOTP_STORE_H

#include "../totp.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../attributes.h"

/* TOTP authenticator entries stored in the encrypted vault tier
 * (data_totp.json via secure_storage under K_vault). */
#define MAX_TOTP_ENTRIES 16

typedef struct {
    uint32_t id;
    char     title[TOTP_MAX_TITLE_LEN];
    char     issuer[TOTP_MAX_ISSUER_LEN];
    char     account[TOTP_MAX_ACCOUNT_LEN];
    uint8_t  secret[TOTP_MAX_SECRET_BYTES];
    uint8_t  secret_len;
    uint8_t  algorithm;  /* totp_alg_t */
    uint8_t  digits;     /* 6, 7 or 8 */
    uint16_t period;     /* seconds, 1..300 */
} totp_entry_t;

void totp_clear(void);
bool totp_load(void);
bool totp_save(void) OSM_WARN_UNUSED_RESULT;
totp_entry_t *totp_find(uint32_t id);
totp_entry_t *totp_find_duplicate(const char *issuer, const char *account,
                                  const uint8_t *secret, size_t secret_len,
                                  uint8_t algorithm, uint8_t digits,
                                  uint16_t period);
totp_entry_t *totp_add(const char *title, const char *issuer,
                       const char *account, const uint8_t *secret,
                       size_t secret_len, uint8_t algorithm, uint8_t digits,
                       uint16_t period);
bool totp_rename(uint32_t id, const char *title);
bool totp_delete(uint32_t id);
bool totp_generate_entry(const totp_entry_t *entry, uint64_t timestamp,
                         uint32_t *out_code);

#endif /* TOTP_STORE_H */
