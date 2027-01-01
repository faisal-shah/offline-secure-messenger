#include "../text_util.h"
#include "contacts.h"
#include "../security/secure_storage.h"
#include "../hal/hal_storage.h"
#include "../hal/hal_time.h"
#include "../hal/hal_log.h"
#include "../hal/hal_coop.h"
#include "../json_flat.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define CONTACTS_FILE "data_contacts.json"

bool contact_valid_name(const char *name)
{
    if (!name) return false;
    size_t len = strlen(name);
    if (len == 0 || len >= MAX_NAME_LEN) return false;
    if (!osm_utf8_valid(name, len)) return false;
    bool visible = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c < 0x20 || c == 0x7F || c == '"' || c == '\\') return false;
        if (c != ' ') visible = true;
    }
    return visible;
}

static bool contacts_copy_string(const json_flat_field_t *f, char *out,
                                 size_t cap)
{
    if (!f || !out || cap == 0 || f->type != JSON_FLAT_STRING ||
        f->value_len >= cap)
        return false;
    memcpy(out, f->value, f->value_len);
    out[f->value_len] = '\0';
    return true;
}

static bool contacts_parse_record_cb(void *ctx,
                                     const json_flat_field_t *fields,
                                     size_t field_count)
{
    (void)ctx;
    if (field_count != 5) return false;
    contact_t rec;
    memset(&rec, 0, sizeof(rec));
    bool have_id = false, have_name = false, have_status = false;
    bool have_unread = false, have_pubkey = false;
    for (size_t i = 0; i < field_count; i++) {
        const json_flat_field_t *f = &fields[i];
        if (f->key_len == 2 && memcmp(f->key, "id", 2) == 0) {
            if (have_id || !json_flat_to_u32(f, &rec.id) ||
                rec.id == 0 || rec.id == UINT32_MAX)
                return false;
            have_id = true;
        } else if (f->key_len == 4 && memcmp(f->key, "name", 4) == 0) {
            if (have_name ||
                !contacts_copy_string(f, rec.name, sizeof(rec.name)) ||
                !contact_valid_name(rec.name))
                return false;
            have_name = true;
        } else if (f->key_len == 6 && memcmp(f->key, "status", 6) == 0) {
            uint32_t st = 0;
            if (have_status || !json_flat_to_u32(f, &st) ||
                st > CONTACT_ESTABLISHED)
                return false;
            rec.status = (contact_status_t)st;
            have_status = true;
        } else if (f->key_len == 6 && memcmp(f->key, "unread", 6) == 0) {
            if (have_unread || !json_flat_to_u32(f, &rec.unread_count))
                return false;
            have_unread = true;
        } else if (f->key_len == 6 && memcmp(f->key, "pubkey", 6) == 0) {
            if (have_pubkey ||
                !contacts_copy_string(f, rec.public_key,
                                      sizeof(rec.public_key)))
                return false;
            if (rec.public_key[0]) {
                uint8_t raw[CRYPTO_PUBKEY_BYTES];
                if (!crypto_b64_to_pubkey(rec.public_key, raw)) return false;
            }
            have_pubkey = true;
        } else {
            return false;
        }
    }
    if (!have_id || !have_name || !have_status || !have_unread ||
        !have_pubkey)
        return false;
    if (g_app.contact_count >= MAX_CONTACTS) return false;
    for (uint32_t i = 0; i < g_app.contact_count; i++) {
        if (g_app.contacts[i].id == rec.id) return false;
        if (strcmp(g_app.contacts[i].name, rec.name) == 0) return false;
    }
    if (rec.id >= g_app.next_contact_id)
        g_app.next_contact_id = rec.id + 1;
    g_app.contacts[g_app.contact_count++] = rec;
    return true;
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
    bool ok = json_flat_parse_array(buf, len, contacts_parse_record_cb, NULL);
    secure_storage_free(buf, len);
    if (!ok) {
        memset(g_app.contacts, 0, sizeof(g_app.contacts));
        g_app.contact_count = 0;
        g_app.next_contact_id = 1;
        hal_log("Contacts", "Contact file malformed; failing closed");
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

    uint32_t id = g_app.next_contact_id;
    if (id == 0 || id == UINT32_MAX) id = 1;
    for (uint32_t tried = 0; tried <= MAX_CONTACTS; tried++) {
        bool used = false;
        for (uint32_t i = 0; i < g_app.contact_count; i++) {
            if (g_app.contacts[i].id == id) { used = true; break; }
        }
        if (!used) break;
        id++;
        if (id == 0 || id == UINT32_MAX) id = 1;
        if (tried == MAX_CONTACTS) return NULL;
    }
    contact_t *c = &g_app.contacts[g_app.contact_count];
    memset(c, 0, sizeof(*c));
    c->id = id;
    g_app.next_contact_id = id + 1;
    if (g_app.next_contact_id == 0 ||
        g_app.next_contact_id == UINT32_MAX)
        g_app.next_contact_id = 1;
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
