#ifndef SCR_FIDO_PROMPT_H
#define SCR_FIDO_PROMPT_H

#include <stdbool.h>

void scr_fido_prompt_create(void);
void scr_fido_prompt_show(const char *action, const char *rp,
                          const char *account);
void scr_fido_prompt_hide(void);
void scr_fido_prompt_tick(void);
bool scr_fido_prompt_visible(void);

#endif /* SCR_FIDO_PROMPT_H */
