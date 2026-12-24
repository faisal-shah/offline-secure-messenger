/* Password-manager entries stored encrypted at rest in the OSM2 vault tier.
 * Loading is fail-closed: unreadable/tampered/malformed JSON clears all RAM
 * state and returns false so app_load_vault() refuses unlock. Serialization
 * uses strict JSON escaping and the plaintext buffer is wiped before free. */
#include "passwords.h"
#include "../app.h"
#include "../crypto.h"
#include "../security/secure_storage.h"
#include "../hal/hal_log.h"
#include "../hal/hal_storage.h"
#include "../hal/hal_coop.h"
#include "../text_util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PASSWORDS_FILE "data_passwords.json"
#define PASSWORDS_VERSION 1u

static const char *const TYPE_NAMES[PM_FIELD_COUNT] = {
    "Email address",
    "Username",
    "Password",
    "PIN code",
    "Security question",
    "Other / Note",
};

const char *pm_field_type_name(pm_field_type_t type)
{
    if ((unsigned)type >= PM_FIELD_COUNT) return "Other / Note";
    return TYPE_NAMES[type];
}

static bool text_valid(const char *s, size_t max_len, bool require_visible)
{
    if (!s) return false;
    size_t len = strlen(s);
    if (len == 0 || len >= max_len) return false;
    if (!osm_utf8_valid(s, len)) return false;
    bool visible = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7F) return false;
        if (c != ' ') visible = true;
    }
    return !require_visible || visible;
}

bool pm_valid_title(const char *title)
{
    return text_valid(title, MAX_PM_TITLE_LEN, true);
}

static bool field_label_valid(pm_field_type_t type, const char *label)
{
    if (!text_valid(label, MAX_PM_LABEL_LEN, true)) return false;
    (void)type;
    return true;
}

static bool field_value_valid(const char *value)
{
    return text_valid(value, MAX_PM_VALUE_LEN, true);
}

void passwords_clear(void)
{
    crypto_wipe(g_app.passwords, sizeof(g_app.passwords));
    g_app.password_count = 0;
    g_app.next_password_id = 1;
}

/* ---- JSON serialization ---- */

static size_t escaped_len(const char *s)
{
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\' || *p == '\n' || *p == '\r' || *p == '\t')
            n += 2;
        else if (*p < 0x20)
            n += 6;
        else
            n++;
    }
    return n;
}

static char *write_escaped(char *out, const char *s)
{
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
        case '"':  *out++ = '\\'; *out++ = '"'; break;
        case '\\': *out++ = '\\'; *out++ = '\\'; break;
        case '\n': *out++ = '\\'; *out++ = 'n'; break;
        case '\r': *out++ = '\\'; *out++ = 'r'; break;
        case '\t': *out++ = '\\'; *out++ = 't'; break;
        default:
            if (*p < 0x20) {
                static const char hex[] = "0123456789abcdef";
                memcpy(out, "\\u00", 4);
                out += 4;
                *out++ = hex[(*p >> 4) & 0xF];
                *out++ = hex[*p & 0xF];
            } else {
                *out++ = (char)*p;
            }
            break;
        }
    }
    return out;
}

static size_t serialized_capacity(void)
{
    size_t cap = 96;
    for (uint32_t i = 0; i < g_app.password_count; i++) {
        pm_entry_t *e = &g_app.passwords[i];
        cap += 128 + escaped_len(e->title);
        for (uint32_t j = 0; j < e->field_count; j++) {
            pm_field_t *f = &e->fields[j];
            cap += 128 + escaped_len(f->label) + escaped_len(f->value);
        }
    }
    return cap;
}

bool passwords_save(void)
{
    if (!secure_storage_vault_ready()) return false;
    size_t cap = serialized_capacity();
    char *buf = malloc(cap);
    if (!buf) {
        g_app.storage_error = true;
        return false;
    }

    char *p = buf;
    p += sprintf(p, "{\n  \"version\": %u,\n  \"entries\": [", PASSWORDS_VERSION);
    for (uint32_t i = 0; i < g_app.password_count; i++) {
        hal_cooperate();
        pm_entry_t *e = &g_app.passwords[i];
        p += sprintf(p, "%s\n    {\n      \"id\": %u,\n      \"title\": \"",
                     i ? "," : "", (unsigned)e->id);
        p = write_escaped(p, e->title);
        p += sprintf(p, "\",\n      \"fields\": [");
        for (uint32_t j = 0; j < e->field_count; j++) {
            pm_field_t *f = &e->fields[j];
            p += sprintf(p, "%s\n        {\"type\": %u, \"label\": \"",
                         j ? "," : "", (unsigned)f->type);
            p = write_escaped(p, f->label);
            memcpy(p, "\", \"value\": \"", sizeof("\", \"value\": \"") - 1);
            p += sizeof("\", \"value\": \"") - 1;
            p = write_escaped(p, f->value);
            memcpy(p, "\"}", 2);
            p += 2;
        }
        p += sprintf(p, "\n      ]\n    }");
    }
    p += sprintf(p, "\n  ]\n}\n");
    size_t len = (size_t)(p - buf);
    bool ok = secure_storage_write(SEC_TIER_VAULT, PASSWORDS_FILE, buf, len);
    if (!ok) {
        g_app.storage_error = true;
        if (secure_storage_last_error() == LFS_ERR_NOSPC)
            g_app.storage_full = true;
        hal_log("Passwords", "Password store write failed");
    }
    secure_storage_free(buf, cap);
    return ok;
}

/* ---- Fail-closed JSON parser (exact schema, no trailing data) ---- */

typedef struct {
    const char *p;
    const char *end;
} jp_t;

static bool jp_skip_ws(jp_t *j)
{
    while (j->p < j->end) {
        char c = *j->p;
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') break;
        j->p++;
    }
    return true;
}

static bool jp_consume(jp_t *j, char c)
{
    jp_skip_ws(j);
    if (j->p >= j->end || *j->p != c) return false;
    j->p++;
    return true;
}

static bool jp_key(jp_t *j, const char *key)
{
    if (!jp_consume(j, '"')) return false;
    size_t klen = strlen(key);
    if ((size_t)(j->end - j->p) < klen + 1) return false;
    if (memcmp(j->p, key, klen) != 0 || j->p[klen] != '"') return false;
    j->p += klen + 1;
    return jp_consume(j, ':');
}

static bool jp_u32(jp_t *j, uint32_t *out)
{
    jp_skip_ws(j);
    if (j->p >= j->end || *j->p < '0' || *j->p > '9') return false;
    uint64_t v = 0;
    int digits = 0;
    while (j->p < j->end && *j->p >= '0' && *j->p <= '9') {
        if (++digits > 10) return false;
        v = v * 10u + (uint64_t)(*j->p - '0');
        if (v > UINT32_MAX) return false;
        j->p++;
    }
    *out = (uint32_t)v;
    return true;
}

static bool jp_string(jp_t *j, char *out, size_t cap)
{
    if (!jp_consume(j, '"')) return false;
    size_t n = 0;
    while (j->p < j->end) {
        unsigned char c = (unsigned char)*j->p++;
        if (c == '"') {
            if (n >= cap) return false;
            out[n] = '\0';
            return osm_utf8_valid(out, n);
        }
        if (c < 0x20) return false;
        if (c == '\\') {
            if (j->p >= j->end) return false;
            char esc = *j->p++;
            switch (esc) {
            case '"':  c = '"'; break;
            case '\\': c = '\\'; break;
            case '/':  c = '/'; break;
            case 'b':  c = '\b'; break;
            case 'f':  c = '\f'; break;
            case 'n':  c = '\n'; break;
            case 'r':  c = '\r'; break;
            case 't':  c = '\t'; break;
            default: return false;
            }
        }
        if (n + 1 >= cap) return false;
        out[n++] = (char)c;
    }
    return false;
}

static bool parse_field(jp_t *j, pm_field_t *f)
{
    memset(f, 0, sizeof(*f));
    if (!jp_consume(j, '{')) return false;
    if (!jp_key(j, "type")) return false;
    uint32_t type = 0;
    if (!jp_u32(j, &type) || type >= PM_FIELD_COUNT) return false;
    f->type = (uint8_t)type;
    if (!jp_consume(j, ',')) return false;
    if (!jp_key(j, "label")) return false;
    if (!jp_string(j, f->label, sizeof(f->label))) return false;
    if (!jp_consume(j, ',')) return false;
    if (!jp_key(j, "value")) return false;
    if (!jp_string(j, f->value, sizeof(f->value))) return false;
    if (!jp_consume(j, '}')) return false;
    if (!field_label_valid((pm_field_type_t)f->type, f->label) ||
        !field_value_valid(f->value))
        return false;
    return true;
}

static bool parse_entry(jp_t *j, pm_entry_t *e)
{
    memset(e, 0, sizeof(*e));
    if (!jp_consume(j, '{')) return false;
    if (!jp_key(j, "id")) return false;
    uint32_t id = 0;
    if (!jp_u32(j, &id) || id == 0 || id == UINT32_MAX) return false;
    if (!jp_consume(j, ',')) return false;
    if (!jp_key(j, "title")) return false;
    if (!jp_string(j, e->title, sizeof(e->title))) return false;
    if (!pm_valid_title(e->title)) return false;
    if (!jp_consume(j, ',')) return false;
    if (!jp_key(j, "fields")) return false;
    if (!jp_consume(j, '[')) return false;
    jp_skip_ws(j);
    if (j->p < j->end && *j->p == ']') {
        j->p++;
    } else {
        for (;;) {
            if (e->field_count >= MAX_PM_FIELDS) return false;
            if (!parse_field(j, &e->fields[e->field_count])) return false;
            e->field_count++;
            jp_skip_ws(j);
            if (j->p < j->end && *j->p == ',') {
                j->p++;
                continue;
            }
            break;
        }
        if (!jp_consume(j, ']')) return false;
    }
    if (!jp_consume(j, '}')) return false;
    e->id = id;
    return true;
}

static bool parse_doc(const char *buf, size_t len)
{
    jp_t j = { buf, buf + len };
    if (!jp_consume(&j, '{')) return false;
    if (!jp_key(&j, "version")) return false;
    uint32_t version = 0;
    if (!jp_u32(&j, &version) || version != PASSWORDS_VERSION) return false;
    if (!jp_consume(&j, ',')) return false;
    if (!jp_key(&j, "entries")) return false;
    if (!jp_consume(&j, '[')) return false;
    jp_skip_ws(&j);
    if (j.p < j.end && *j.p == ']') {
        j.p++;
    } else {
        for (;;) {
            if (g_app.password_count >= MAX_PM_ENTRIES) return false;
            pm_entry_t *e = &g_app.passwords[g_app.password_count];
            if (!parse_entry(&j, e)) return false;
            for (uint32_t i = 0; i < g_app.password_count; i++) {
                if (g_app.passwords[i].id == e->id) return false;
            }
            g_app.password_count++;
            if (e->id >= g_app.next_password_id)
                g_app.next_password_id = e->id + 1;
            jp_skip_ws(&j);
            if (j.p < j.end && *j.p == ',') {
                j.p++;
                continue;
            }
            break;
        }
        if (!jp_consume(&j, ']')) return false;
    }
    if (!jp_consume(&j, '}')) return false;
    jp_skip_ws(&j);
    return j.p == j.end;
}

bool passwords_load(void)
{
    passwords_clear();
    if (!secure_storage_vault_ready()) return false;
    if (!secure_storage_exists(SEC_TIER_VAULT, PASSWORDS_FILE))
        return true;
    size_t len = 0;
    char *buf = secure_storage_read(SEC_TIER_VAULT, PASSWORDS_FILE, &len);
    if (!buf) {
        hal_log("Passwords", "Password store unreadable/corrupt; failing closed");
        return false;
    }
    bool ok = parse_doc(buf, len);
    if (!ok) {
        passwords_clear();
        hal_log("Passwords", "Password store malformed; failing closed");
    }
    secure_storage_free(buf, len);
    return ok;
}

/* ---- Mutations (apply, persist, roll back from disk on write failure) ---- */

static void rollback_after_save_failure(void)
{
    if (!passwords_load()) {
        passwords_clear();
        app_vault_fail_closed(
            "Password store rollback failed; locking fail-closed");
    }
}

pm_entry_t *passwords_find(uint32_t id)
{
    if (id == 0 || id == UINT32_MAX) return NULL;
    for (uint32_t i = 0; i < g_app.password_count; i++) {
        if (g_app.passwords[i].id == id) return &g_app.passwords[i];
    }
    return NULL;
}

static uint32_t alloc_entry_id(void)
{
    uint32_t id = g_app.next_password_id ? g_app.next_password_id : 1;
    if (id == UINT32_MAX) id = 1;
    for (uint32_t i = 0; i <= MAX_PM_ENTRIES; i++) {
        if (!passwords_find(id)) {
            g_app.next_password_id =
                (id == UINT32_MAX - 1u) ? UINT32_MAX : id + 1u;
            return id;
        }
        id = (id == UINT32_MAX - 1u) ? 1u : id + 1u;
    }
    return 0;
}

pm_entry_t *passwords_add(const char *title)
{
    if (!pm_valid_title(title)) return NULL;
    if (g_app.password_count >= MAX_PM_ENTRIES) return NULL;
    if (!secure_storage_vault_ready()) return NULL;
    if (g_app.password_count >= MAX_PM_ENTRIES) return NULL;
    uint32_t id = alloc_entry_id();
    if (id == 0) return NULL;
    pm_entry_t *e = &g_app.passwords[g_app.password_count];
    memset(e, 0, sizeof(*e));
    e->id = id;
    snprintf(e->title, sizeof(e->title), "%s", title);
    g_app.password_count++;
    if (!passwords_save()) {
        rollback_after_save_failure();
        return NULL;
    }
    return passwords_find(id);
}

bool passwords_rename(uint32_t id, const char *title)
{
    if (!pm_valid_title(title)) return false;
    pm_entry_t *e = passwords_find(id);
    if (!e) return false;
    if (strcmp(e->title, title) == 0) return true;
    snprintf(e->title, sizeof(e->title), "%s", title);
    if (!passwords_save()) {
        rollback_after_save_failure();
        return false;
    }
    return true;
}

bool passwords_delete(uint32_t id)
{
    for (uint32_t i = 0; i < g_app.password_count; i++) {
        if (g_app.passwords[i].id != id) continue;
        for (uint32_t k = i; k + 1 < g_app.password_count; k++)
            g_app.passwords[k] = g_app.passwords[k + 1];
        g_app.password_count--;
        memset(&g_app.passwords[g_app.password_count], 0,
               sizeof(pm_entry_t));
        if (!passwords_save()) {
            rollback_after_save_failure();
            return false;
        }
        return true;
    }
    return false;
}

bool passwords_add_field(uint32_t id, pm_field_type_t type,
                         const char *label, const char *value)
{
    if ((unsigned)type >= PM_FIELD_COUNT) return false;
    pm_entry_t *e = passwords_find(id);
    if (!e) return false;
    if (e->field_count >= MAX_PM_FIELDS) return false;
    char resolved[MAX_PM_LABEL_LEN];
    const char *src_label =
        (label && label[0]) ? label : pm_field_type_name(type);
    if (!field_label_valid(type, src_label) || !field_value_valid(value))
        return false;
    snprintf(resolved, sizeof(resolved), "%s", src_label);
    pm_field_t *f = &e->fields[e->field_count];
    memset(f, 0, sizeof(*f));
    f->type = (uint8_t)type;
    snprintf(f->label, sizeof(f->label), "%s", resolved);
    snprintf(f->value, sizeof(f->value), "%s", value);
    e->field_count++;
    if (!passwords_save()) {
        rollback_after_save_failure();
        return false;
    }
    return true;
}

bool passwords_update_field(uint32_t id, uint32_t idx,
                            const char *label, const char *value)
{
    pm_entry_t *e = passwords_find(id);
    if (!e || idx >= e->field_count) return false;
    pm_field_t *f = &e->fields[idx];
    char resolved[MAX_PM_LABEL_LEN];
    const char *src_label = (label && label[0])
        ? label
        : pm_field_type_name((pm_field_type_t)f->type);
    if (!field_label_valid((pm_field_type_t)f->type, src_label) ||
        !field_value_valid(value))
        return false;
    snprintf(resolved, sizeof(resolved), "%s", src_label);
    snprintf(f->label, sizeof(f->label), "%s", resolved);
    snprintf(f->value, sizeof(f->value), "%s", value);
    if (!passwords_save()) {
        rollback_after_save_failure();
        return false;
    }
    return true;
}

bool passwords_delete_field(uint32_t id, uint32_t idx)
{
    pm_entry_t *e = passwords_find(id);
    if (!e || idx >= e->field_count) return false;
    for (uint32_t k = idx; k + 1 < e->field_count; k++)
        e->fields[k] = e->fields[k + 1];
    e->field_count--;
    memset(&e->fields[e->field_count], 0, sizeof(pm_field_t));
    if (!passwords_save()) {
        rollback_after_save_failure();
        return false;
    }
    return true;
}

uint32_t passwords_field_count(void)
{
    uint32_t total = 0;
    for (uint32_t i = 0; i < g_app.password_count; i++)
        total += g_app.passwords[i].field_count;
    return total;
}
