#ifndef SCR_ENTRY_RESUME_H
#define SCR_ENTRY_RESUME_H

/* Restore a Password Manager / Authenticator entry when returning from a
 * temporary screen opened from its status bar (Date & Time, Hosts, Outbox).
 * Those screens destroy the entry screen while away; capturing the entry
 * selection/edit context before navigation lets Back reopen the same entry. */
#include "../app.h"
#include "scr_pm_entry.h"
#include "scr_totp_entry.h"
#include "scr_passwords.h"
#include "scr_totp.h"

typedef struct {
    uint32_t entry_id;
    bool editing;
} scr_entry_resume_t;

static inline void scr_entry_resume_capture(scr_entry_resume_t *r,
                                            screen_id_t back)
{
    if (!r) return;
    r->entry_id = 0;
    r->editing = false;
    if (back == SCR_PM_ENTRY) {
        r->entry_id = scr_pm_entry_current_id(&r->editing);
    } else if (back == SCR_TOTP_ENTRY) {
        r->entry_id = scr_totp_entry_current_id(&r->editing);
    }
}

/* Reopen the captured entry. Returns false when target is not an entry
 * screen (caller performs normal navigation); returns true after navigating,
 * including the fallback to the parent list when the entry no longer exists. */
static inline bool scr_entry_resume_go(scr_entry_resume_t *r,
                                       screen_id_t target)
{
    if (target == SCR_PM_ENTRY) {
        uint32_t id = r ? r->entry_id : 0;
        bool editing = r ? r->editing : false;
        if (r) { r->entry_id = 0; r->editing = false; }
        if (id && scr_pm_entry_open(id, editing)) return true;
        app_navigate_to(SCR_PASSWORDS);
        app_refresh_screen(SCR_PASSWORDS);
        return true;
    }
    if (target == SCR_TOTP_ENTRY) {
        uint32_t id = r ? r->entry_id : 0;
        bool editing = r ? r->editing : false;
        if (r) { r->entry_id = 0; r->editing = false; }
        if (id && scr_totp_entry_open_ex(id, editing)) return true;
        app_navigate_to(SCR_TOTP);
        app_refresh_screen(SCR_TOTP);
        return true;
    }
    return false;
}

#endif /* SCR_ENTRY_RESUME_H */
