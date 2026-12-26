#ifndef CONTACTS_H
#define CONTACTS_H

#include "../app.h"

bool       contacts_load(void);
bool       contacts_save(void) OSM_WARN_UNUSED_RESULT;
bool       contact_valid_name(const char *name);
contact_t *contacts_add(const char *name);
bool       contacts_rename(uint32_t id, const char *name);
bool       contacts_delete(uint32_t id);
contact_t *contacts_find_by_id(uint32_t id);
contact_t *contacts_find_by_name(const char *name);
uint32_t   contacts_count_by_status(contact_status_t status);

#endif
