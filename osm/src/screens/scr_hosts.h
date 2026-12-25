#ifndef SCR_HOSTS_H
#define SCR_HOSTS_H

#include "../app.h"

void scr_hosts_create(void);
void scr_hosts_destroy(void);
void scr_hosts_refresh(void);
void scr_hosts_open(screen_id_t back_screen);
void scr_hosts_open_settings(screen_id_t back_screen);
void scr_hosts_open_hosts(screen_id_t back_screen);
void scr_hosts_show_pair_prompt(void);
void scr_hosts_hide_pair_prompt(void);
bool scr_hosts_pair_prompt_visible(void);
void scr_hosts_refresh_if_active(void);

#endif /* SCR_HOSTS_H */
