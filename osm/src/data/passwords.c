/* Password-manager entries stored encrypted at rest in the OSM2 vault tier.
 * Loading is fail-closed: unreadable/tampered/malformed JSON clears all RAM
 * state and returns false so app_load_vault() refuses unlock. Serialization
 * uses strict JSON escaping and the plaintext buffer is wiped before free. */
#include "passwords.h"
#include "../app.h"
#include "../crypto.h"
#include "../json_stream.h"
#include "../security/secure_storage.h"
#include "../hal/hal_log.h"
#include "../hal/hal_storage.h"
#include "../hal/hal_coop.h"
#include "../text_util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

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

#define PASSWORDS_JSON_MAX_BYTES (2u * 1024u * 1024u)
typedef struct { size_t total; } pw_count_sink_t;

static bool pw_count_write(void *ctx, const char *data, size_t len)
{
    (void)data;
    pw_count_sink_t *c = (pw_count_sink_t *)ctx;
    if (len > (size_t)PASSWORDS_JSON_MAX_BYTES - c->total) return false;
    c->total += len;
    return true;
}

static bool pw_file_write(void *ctx, const char *data, size_t len)
{
    return secure_storage_writer_write((secure_storage_writer_t *)ctx,
                                       data, len);
}

static bool passwords_emit(json_stream_write_fn write, void *ctx)
{
    json_stream_t o;
    json_stream_init(&o, write, ctx);
    json_stream_puts(&o, "{\n  \"version\": ");
    json_stream_u64(&o, PASSWORDS_VERSION);
    json_stream_puts(&o, ",\n  \"entries\": [");
    for (uint32_t i = 0; i < g_app.password_count && o.ok; i++) {
        hal_cooperate();
        pm_entry_t *e = &g_app.passwords[i];
        if (i) json_stream_putc(&o, ',');
        json_stream_puts(&o, "\n    {\n      \"id\": ");
        json_stream_u64(&o, e->id);
        json_stream_puts(&o, ",\n      \"title\": ");
        json_stream_string(&o, e->title);
        json_stream_puts(&o, ",\n      \"fields\": [");
        for (uint32_t j = 0; j < e->field_count; j++) {
            pm_field_t *f = &e->fields[j];
            if (j) json_stream_putc(&o, ',');
            json_stream_puts(&o, "\n        {\"type\": ");
            json_stream_u64(&o, f->type);
            json_stream_puts(&o, ", \"label\": ");
            json_stream_string(&o, f->label);
            json_stream_puts(&o, ", \"value\": ");
            json_stream_string(&o, f->value);
            json_stream_putc(&o, '}');
        }
        json_stream_puts(&o, "\n      ]\n    }");
    }
    json_stream_puts(&o, "\n  ]\n}\n");
    json_stream_finish(&o);
    return o.ok;
}

bool passwords_save(void)
{
    if (!secure_storage_vault_ready()) return false;
    pw_count_sink_t count = {0};
    bool ok = passwords_emit(pw_count_write, &count) &&
              count.total > 0 &&
              count.total <= PASSWORDS_JSON_MAX_BYTES;
    bool opened = false;
    if (ok) {
        secure_storage_writer_t *w = secure_storage_writer_open(
            SEC_TIER_VAULT, PASSWORDS_FILE, count.total);
        opened = true;
        if (!w) {
            ok = false;
        } else {
            bool emitted = passwords_emit(pw_file_write, w);
            bool finished = secure_storage_writer_finish(w);
            ok = emitted && finished;
        }
    }
    if (!ok) {
        g_app.storage_error = true;
        if (opened && secure_storage_last_error() == LFS_ERR_NOSPC)
            g_app.storage_full = true;
        hal_log("Passwords", "Password store write failed");
    }
    return ok;
}

/* ---- Fail-closed streaming JSON parser (exact schema, no trailing data) ---- */

#define JP_NONE (-3)
#define JP_EOF  (-1)
#define JP_ERR  (-2)

typedef struct {
    secure_storage_reader_t *r;
    uint8_t buf[256];
    size_t pos;
    size_t len;
    int look;
    bool failed;
} jp_t;

static int jp_raw_get(jp_t *j)
{
    if (j->pos >= j->len) {
        size_t got = 0;
        if (!secure_storage_reader_read(j->r, j->buf, sizeof(j->buf), &got)) {
            j->failed = true;
            return JP_ERR;
        }
        if (got == 0) return JP_EOF;
        j->len = got;
        j->pos = 0;
    }
    return (int)j->buf[j->pos++];
}

static int jp_peek(jp_t *j)
{
    if (j->look == JP_NONE) j->look = jp_raw_get(j);
    return j->look;
}

static int jp_next(jp_t *j)
{
    if (j->look != JP_NONE) {
        int c = j->look;
        j->look = JP_NONE;
        return c;
    }
    return jp_raw_get(j);
}

static bool jp_skip_ws(jp_t *j)
{
    for (;;) {
        int c = jp_peek(j);
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') break;
        (void)jp_next(j);
    }
    return !j->failed;
}

static bool jp_consume(jp_t *j, char c)
{
    if (!jp_skip_ws(j)) return false;
    if (jp_peek(j) != (unsigned char)c) return false;
    (void)jp_next(j);
    return true;
}

static bool jp_key(jp_t *j, const char *key)
{
    if (!jp_consume(j, '"')) return false;
    for (const char *p = key; *p; p++) {
        if (jp_next(j) != (unsigned char)*p) return false;
    }
    if (jp_next(j) != '"') return false;
    return jp_consume(j, ':');
}

static bool jp_u32(jp_t *j, uint32_t *out)
{
    if (!jp_skip_ws(j)) return false;
    int c = jp_peek(j);
    if (c < '0' || c > '9') return false;
    uint64_t v = 0;
    int digits = 0;
    while ((c = jp_peek(j)) >= '0' && c <= '9') {
        if (++digits > 10) return false;
        v = v * 10u + (uint64_t)(c - '0');
        if (v > UINT32_MAX) return false;
        (void)jp_next(j);
    }
    *out = (uint32_t)v;
    return true;
}

static bool jp_string(jp_t *j, char *out, size_t cap)
{
    if (!jp_consume(j, '"')) return false;
    size_t n = 0;
    for (;;) {
        int ci = jp_next(j);
        if (ci < 0) return false;
        unsigned char c = (unsigned char)ci;
        if (c == '"') {
            if (n >= cap) return false;
            out[n] = '\0';
            return osm_utf8_valid(out, n);
        }
        if (c < 0x20) return false;
        if (c == '\\') {
            int ei = jp_next(j);
            if (ei < 0) return false;
            switch (ei) {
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
    if (!jp_skip_ws(j)) return false;
    if (jp_peek(j) == ']') {
        (void)jp_next(j);
    } else {
        for (;;) {
            if (e->field_count >= MAX_PM_FIELDS) return false;
            if (!parse_field(j, &e->fields[e->field_count])) return false;
            e->field_count++;
            if (!jp_skip_ws(j)) return false;
            if (jp_peek(j) == ',') {
                (void)jp_next(j);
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

static bool parse_doc(jp_t *j)
{
    if (!jp_consume(j, '{')) return false;
    if (!jp_key(j, "version")) return false;
    uint32_t version = 0;
    if (!jp_u32(j, &version) || version != PASSWORDS_VERSION) return false;
    if (!jp_consume(j, ',')) return false;
    if (!jp_key(j, "entries")) return false;
    if (!jp_consume(j, '[')) return false;
    if (!jp_skip_ws(j)) return false;
    if (jp_peek(j) == ']') {
        (void)jp_next(j);
    } else {
        for (;;) {
            if (g_app.password_count >= MAX_PM_ENTRIES) return false;
            pm_entry_t *e = &g_app.passwords[g_app.password_count];
            if (!parse_entry(j, e)) return false;
            for (uint32_t i = 0; i < g_app.password_count; i++) {
                if (g_app.passwords[i].id == e->id) return false;
            }
            g_app.password_count++;
            if (e->id >= g_app.next_password_id)
                g_app.next_password_id = e->id + 1;
            if (!jp_skip_ws(j)) return false;
            if (jp_peek(j) == ',') {
                (void)jp_next(j);
                continue;
            }
            break;
        }
        if (!jp_consume(j, ']')) return false;
    }
    if (!jp_consume(j, '}')) return false;
    if (!jp_skip_ws(j)) return false;
    return !j->failed && jp_peek(j) == JP_EOF;
}

bool passwords_load(void)
{
    passwords_clear();
    if (!secure_storage_vault_ready()) return false;
    if (!secure_storage_exists(SEC_TIER_VAULT, PASSWORDS_FILE))
        return true;
    secure_storage_reader_t *r =
        secure_storage_reader_open(SEC_TIER_VAULT, PASSWORDS_FILE, NULL);
    if (!r) {
        hal_log("Passwords", "Password store unreadable/corrupt; failing closed");
        return false;
    }
    jp_t j;
    memset(&j, 0, sizeof(j));
    j.r = r;
    j.look = JP_NONE;
    bool ok = parse_doc(&j);
    bool read_failed = j.failed;
    crypto_wipe(j.buf, sizeof(j.buf));
    secure_storage_reader_close(r);
    if (!ok) {
        passwords_clear();
        hal_log("Passwords", read_failed
                ? "Password store unreadable/corrupt; failing closed"
                : "Password store malformed; failing closed");
    }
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

/* Wipe the whole destination buffer before replacing a text field so a
 * shorter replacement never leaves the previous suffix in RAM. */
static void wipe_copy(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) return;
    if (src && (uintptr_t)src >= (uintptr_t)dst &&
        (uintptr_t)src < (uintptr_t)dst + cap)
        return;
    crypto_wipe(dst, cap);
    snprintf(dst, cap, "%s", src ? src : "");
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
    crypto_wipe(e, sizeof(*e));
    e->id = id;
    wipe_copy(e->title, sizeof(e->title), title);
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
    wipe_copy(e->title, sizeof(e->title), title);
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
        crypto_wipe(&g_app.passwords[g_app.password_count],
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
    crypto_wipe(f, sizeof(*f));
    f->type = (uint8_t)type;
    wipe_copy(f->label, sizeof(f->label), resolved);
    wipe_copy(f->value, sizeof(f->value), value);
    crypto_wipe(resolved, sizeof(resolved));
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
    wipe_copy(f->label, sizeof(f->label), resolved);
    wipe_copy(f->value, sizeof(f->value), value);
    crypto_wipe(resolved, sizeof(resolved));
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
    crypto_wipe(&e->fields[e->field_count], sizeof(pm_field_t));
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
