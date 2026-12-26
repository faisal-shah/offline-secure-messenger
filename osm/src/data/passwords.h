#ifndef PASSWORDS_H
#define PASSWORDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../attributes.h"

/* Encrypted password-manager vault entries (stored under SEC_TIER_VAULT in
 * data_passwords.json with OSM2 chunked authenticated encryption). */
#define MAX_PM_ENTRIES   16
#define MAX_PM_FIELDS    8
#define MAX_PM_TITLE_LEN 48
#define MAX_PM_LABEL_LEN 64
#define MAX_PM_VALUE_LEN 128

typedef enum {
    PM_FIELD_EMAIL = 0,
    PM_FIELD_USERNAME,
    PM_FIELD_PASSWORD,
    PM_FIELD_PIN,
    PM_FIELD_SECURITY_QUESTION,
    PM_FIELD_NOTE,
    PM_FIELD_COUNT
} pm_field_type_t;

typedef struct {
    uint8_t type;                     /* pm_field_type_t */
    char    label[MAX_PM_LABEL_LEN];  /* question text for security question */
    char    value[MAX_PM_VALUE_LEN];  /* answer / password / value */
} pm_field_t;

typedef struct {
    uint32_t   id;
    char       title[MAX_PM_TITLE_LEN];
    pm_field_t fields[MAX_PM_FIELDS];
    uint8_t    field_count;
} pm_entry_t;

const char *pm_field_type_name(pm_field_type_t type);
bool pm_valid_title(const char *title);
void passwords_clear(void);
bool passwords_load(void);
bool passwords_save(void) OSM_WARN_UNUSED_RESULT;
pm_entry_t *passwords_add(const char *title);
bool passwords_rename(uint32_t id, const char *title);
bool passwords_delete(uint32_t id);
pm_entry_t *passwords_find(uint32_t id);
bool passwords_add_field(uint32_t id, pm_field_type_t type,
                         const char *label, const char *value);
bool passwords_update_field(uint32_t id, uint32_t idx,
                            const char *label, const char *value);
bool passwords_delete_field(uint32_t id, uint32_t idx);
uint32_t passwords_field_count(void);

#endif /* PASSWORDS_H */
