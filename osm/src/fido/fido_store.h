#ifndef FIDO_STORE_H
#define FIDO_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../attributes.h"

#define FIDO_MAX_CREDENTIALS    16
#define FIDO_RP_ID_MAX          128
#define FIDO_RP_NAME_MAX        64
#define FIDO_USER_ID_MAX        64
#define FIDO_USER_NAME_MAX      64
#define FIDO_USER_DISPLAY_MAX   64
#define FIDO_CRED_ID_LEN        32
#define FIDO_P256_PRIV_LEN      32
#define FIDO_P256_COORD_LEN     32
#define FIDO_RP_HASH_LEN        32

#define FIDO_STORE_FILE         "data_fido.dat"
/* Signature counters are persisted in a separate small vault-tier file so an
 * assertion does not rewrite the full credential store. The credential file
 * keeps its last structural snapshot; load merges max(snapshot, counter). */
#define FIDO_COUNTERS_FILE      "data_fido_counters.dat"

typedef struct {
    bool     used;
    bool     resident;                  /* discoverable credential */
    uint8_t  cred_id[FIDO_CRED_ID_LEN]; /* CTAP2 credential ID / U2F key handle */
    uint8_t  priv[FIDO_P256_PRIV_LEN];
    uint8_t  pub_x[FIDO_P256_COORD_LEN];
    uint8_t  pub_y[FIDO_P256_COORD_LEN];
    uint8_t  rp_id_hash[FIDO_RP_HASH_LEN]; /* SHA-256(rp_id), or U2F app param */
    char     rp_id[FIDO_RP_ID_MAX];        /* RP ID; synthetic for U2F creds */
    char     rp_name[FIDO_RP_NAME_MAX];
    uint8_t  user_id[FIDO_USER_ID_MAX];
    uint8_t  user_id_len;
    char     user_name[FIDO_USER_NAME_MAX];
    char     user_display[FIDO_USER_DISPLAY_MAX];
    uint32_t sign_count;                   /* per-credential signature counter */
    uint32_t created_at;
} fido_credential_t;

typedef enum {
    FIDO_STORE_LOAD_OK = 0,
    FIDO_STORE_LOAD_MISSING,
    FIDO_STORE_LOAD_CORRUPT,
} fido_store_load_result_t;

/* Vault-tier storage helpers. Caller must have an unlocked vault for load/save. */
fido_store_load_result_t fido_store_load(void);
/* Structural save: writes the counter file first, then the credential file
 * (the counter file is mandatory once credentials exist). */
bool fido_store_save(void) OSM_WARN_UNUSED_RESULT;
/* Counter-only save used after an assertion increments a signature counter. */
bool fido_store_save_counters(void) OSM_WARN_UNUSED_RESULT;
void fido_store_clear_ram(void);
void fido_store_get_write_stats(uint32_t *cred_writes, uint32_t *counter_writes);

uint32_t fido_store_count(void);
uint32_t fido_store_resident_count(void);
fido_credential_t *fido_store_get(uint32_t index);
fido_credential_t *fido_store_alloc(void);
int fido_store_index_of(const fido_credential_t *cred);
fido_credential_t *fido_store_find_by_id(const uint8_t *id, size_t len);
fido_credential_t *fido_store_find_by_id_rp(const uint8_t *id, size_t len,
                                            const uint8_t rp_hash[32]);

/* Build a synthetic rp_id for U2F credentials ("u2f:<b64url(app_param)>"). */
void fido_store_u2f_rp_id(const uint8_t app_param[32],
                          char out[FIDO_RP_ID_MAX]);

#endif /* FIDO_STORE_H */
