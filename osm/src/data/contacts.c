#include "contacts.h"
#include "../security/secure_storage.h"
#include "../hal/hal_storage.h"
#include "../hal/hal_time.h"
#include "../hal/hal_log.h"
#include "../hal/hal_coop.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define CONTACTS_FILE "data_contacts.json"

bool contact_valid_name(const char *name)
{
    if (!name) return false;
    size_t len = strlen(name);
    if (len == 0 || len >= MAX_NAME_LEN) return false;
    bool visible = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c < 0x20 || c == 0x7F || c == '"' || c == '\\') return false;
        if (c != ' ') visible = true;
    }
    return visible;
}

static bool contacts_doc_valid(const char *buf, size_t len)
{
    if (!buf || len < 2) return false;
    size_t i = 0;
    while (i < len && (unsigned char)buf[i] <= ' ') i++;
    size_t j = len;
    while (j > i && (unsigned char)buf[j - 1] <= ' ') j--;
    return i < j && buf[i] == '[' && buf[j - 1] == ']';
}

bool contacts_load(void)
{
    g_app.contact_count = 0;
    g_app.next_contact_id = 1;
    if (!secure_storage_exists(SEC_TIER_VAULT, CONTACTS_FILE))
        return true;
    size_t len = 0;
    char *buf = secure_storage_read(SEC_TIER_VAULT, CONTACTS_FILE, &len);
    if (!buf) {
        hal_log("Contacts", "Contact file unreadable/corrupt; failing closed");
        return false;
    }
    if (!contacts_doc_valid(buf, len)) {
        secure_storage_free(buf, len);
        hal_log("Contacts", "Contact file malformed; failing closed");
        return false;
    }

    /* Simple JSON-ish parser — one contact per line block */

    const char *p = buf;
    while (g_app.contact_count < MAX_CONTACTS) {
        hal_cooperate();
        const char *id_str = strstr(p, "\"id\":");
        if (!id_str) break;

        contact_t *c = &g_app.contacts[g_app.contact_count];
        memset(c, 0, sizeof(*c));

        sscanf(id_str, "\"id\":%u", &c->id);

        const char *name_str = strstr(id_str, "\"name\":\"");
        if (name_str) {
            name_str += 8;
            const char *end = strchr(name_str, '"');
            if (end) {
                size_t nlen = end - name_str;
                if (nlen >= MAX_NAME_LEN) nlen = MAX_NAME_LEN - 1;
                memcpy(c->name, name_str, nlen);
            }
        }

        const char *status_str = strstr(id_str, "\"status\":");
        if (status_str) {
            int st = 0;
            if (sscanf(status_str, "\"status\":%d", &st) == 1 &&
                st >= CONTACT_PENDING_SENT && st <= CONTACT_ESTABLISHED)
                c->status = (contact_status_t)st;
        }

        const char *unread_str = strstr(id_str, "\"unread\":");
        if (unread_str) sscanf(unread_str, "\"unread\":%u", &c->unread_count);

        const char *pk_str = strstr(id_str, "\"pubkey\":\"");
        if (pk_str) {
            pk_str += 10;
            const char *end = strchr(pk_str, '"');
            if (end) {
                size_t klen = end - pk_str;
                if (klen >= MAX_KEY_LEN) klen = MAX_KEY_LEN - 1;
                memcpy(c->public_key, pk_str, klen);
            }
        }

        if (!contact_valid_name(c->name)) {
            p = id_str + 5;
            continue;
        }

        if (c->id >= g_app.next_contact_id)
            g_app.next_contact_id = c->id + 1;

        g_app.contact_count++;

        p = id_str + 5;
    }

    bool bad_entries = (g_app.contact_count == 0 && strstr(buf, "\"id\":") != NULL);
    secure_storage_free(buf, len);

    if (bad_entries) {
        g_app.contact_count = 0;
        g_app.next_contact_id = 1;
        hal_log("Contacts", "Contact file contained no valid entries; failing closed");
        return false;
    }
    return true;
}

bool contacts_save(void)
{
    /* Worst case per entry: id/status/unread fields (~64) + escaped name
     * (<=2*(MAX_NAME_LEN-1)) + public_key (MAX_KEY_LEN-1) + syntax. */
    size_t per_entry = (size_t)MAX_NAME_LEN * 2 + MAX_KEY_LEN + 64;
    size_t buf_size = 64 + (size_t)g_app.contact_count * per_entry;
    char *buf = malloc(buf_size);
    if (!buf) {
        g_app.storage_error = true;
        return false;
    }
    size_t cap = buf_size;
    size_t pos = 0;
#define APPEND(...) do { \
        if (pos < cap) { \
            int _n = snprintf(buf + pos, cap - pos, __VA_ARGS__); \
            if (_n < 0) { pos = cap; break; } \
            if ((size_t)_n >= cap - pos) pos = cap; \
            else pos += (size_t)_n; \
        } \
    } while (0)
    APPEND("[\n");
    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        hal_cooperate();
        contact_t *c = &g_app.contacts[i];
        if (pos >= cap) break;
        APPEND(
                "  {\"id\":%u, \"name\":\"%s\", \"status\":%d, \"unread\":%u, "
                "\"pubkey\":\"%s\"}%s\n",
                c->id, c->name, c->status, c->unread_count,
                c->public_key,
                (i < g_app.contact_count - 1) ? "," : "");
    }
    APPEND("]\n");
#undef APPEND
    if (pos >= cap) {
        g_app.storage_error = true;
        g_app.storage_full = true;
        secure_storage_free(buf, buf_size);
        return false;
    }
    bool ok = secure_storage_write(SEC_TIER_VAULT, CONTACTS_FILE, buf, pos);
    if (!ok) {
        g_app.storage_error = true;
        if (secure_storage_last_error() == LFS_ERR_NOSPC) g_app.storage_full = true;
    }
    secure_storage_free(buf, buf_size);
    return ok;
}

static bool contact_name_in_use(const char *name, uint32_t exclude_id)
{
    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        if (g_app.contacts[i].id != exclude_id &&
            strcmp(g_app.contacts[i].name, name) == 0)
            return true;
    }
    return false;
}

contact_t *contacts_add(const char *name)
{
    if (!contact_valid_name(name)) return NULL;
    if (g_app.contact_count >= MAX_CONTACTS) return NULL;
    if (contact_name_in_use(name, 0)) return NULL;

    contact_t *c = &g_app.contacts[g_app.contact_count];
    memset(c, 0, sizeof(*c));
    c->id = g_app.next_contact_id++;
    snprintf(c->name, sizeof(c->name), "%s", name);
    c->status = CONTACT_PENDING_SENT;
    c->created_at = hal_time_now();
    g_app.contact_count++;
    return c;
}

bool contacts_rename(uint32_t id, const char *name)
{
    if (!contact_valid_name(name)) return false;
    contact_t *c = contacts_find_by_id(id);
    if (!c) return false;
    if (contact_name_in_use(name, id)) return false;
    snprintf(c->name, sizeof(c->name), "%s", name);
    return true;
}

bool contacts_delete(uint32_t id)
{
    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        if (g_app.contacts[i].id == id) {
            /* Shift remaining contacts down */
            for (uint32_t j = i; j < g_app.contact_count - 1; j++) {
                g_app.contacts[j] = g_app.contacts[j + 1];
            }
            g_app.contact_count--;
            memset(&g_app.contacts[g_app.contact_count], 0, sizeof(contact_t));
            return true;
        }
    }
    return false;
}

contact_t *contacts_find_by_id(uint32_t id)
{
    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        if (g_app.contacts[i].id == id) return &g_app.contacts[i];
    }
    return NULL;
}

contact_t *contacts_find_by_name(const char *name)
{
    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        if (strcmp(g_app.contacts[i].name, name) == 0) return &g_app.contacts[i];
    }
    return NULL;
}

uint32_t contacts_count_by_status(contact_status_t status)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        if (g_app.contacts[i].status == status) count++;
    }
    return count;
}
