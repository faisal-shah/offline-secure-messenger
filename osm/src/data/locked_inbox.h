#ifndef LOCKED_INBOX_H
#define LOCKED_INBOX_H

#include "../app.h"

bool locked_inbox_load(void);
bool locked_inbox_save(void) OSM_WARN_UNUSED_RESULT;
bool locked_inbox_add(const char *host_id, const char *envelope);
void locked_inbox_clear(void);

#endif /* LOCKED_INBOX_H */
