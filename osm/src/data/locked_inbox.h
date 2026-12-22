#ifndef LOCKED_INBOX_H
#define LOCKED_INBOX_H

#include "../app.h"

void locked_inbox_load(void);
void locked_inbox_save(void);
bool locked_inbox_add(const char *host_id, const char *envelope);
void locked_inbox_clear(void);

#endif /* LOCKED_INBOX_H */
