#include "messages.h"
#include "../crypto.h"
#include "../json_stream.h"
#include "../json_flat.h"
#include "../data/contacts.h"
#include "../security/secure_storage.h"
#include "../hal/hal_storage.h"
#include "../hal/hal_sd.h"
#include "../hal/hal_time.h"
#include "../hal/hal_log.h"
#include "../hal/hal_coop.h"
#include "../text_util.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define MESSAGES_FILE "data_messages.json"
#define MESSAGES_SD_FILE "osm_messages.dat"
#define MESSAGES_JSON_MAX_BYTES (2u * 1024u * 1024u)
static bool s_last_mirror_ok;
/* Worst-case JSON line: every plaintext byte escaped as \u00XX. */
#define MESSAGES_LINE_MAX ((size_t)MAX_TEXT_LEN * 6u + 512u)

void messages_ciphertext_digest(const char *ciphertext, uint8_t out[16])
{
    uint8_t digest[64];
    uint8_t raw[CRYPTO_MAX_CIPHER_RAW_SIZE];
    char canonical[((CRYPTO_MAX_CIPHER_RAW_SIZE + 2) / 3) * 4 + 1];
    const char *hash_input = ciphertext ? ciphertext : "";
    size_t raw_len = 0;
    if (ciphertext && ciphertext[0] &&
        crypto_b64_decode(ciphertext, raw, sizeof(raw), &raw_len) &&
        raw_len > 0 &&
        crypto_b64_encode(raw, raw_len, canonical, sizeof(canonical)) > 0) {
        hash_input = canonical;
    }
    crypto_sha512_ctx_t ctx;
    crypto_sha512_init(&ctx);
    crypto_sha512_update(&ctx, hash_input, strlen(hash_input));
    crypto_sha512_final(&ctx, digest);
    memcpy(out, digest, 16);
    crypto_wipe(digest, sizeof(digest));
    crypto_wipe(raw, sizeof(raw));
    crypto_wipe(canonical, sizeof(canonical));
}

void messages_set_ciphertext_hash(message_t *m, const char *ciphertext)
{
    if (!m) return;
    if (!ciphertext || !ciphertext[0]) {
        crypto_wipe(m->ct_hash, sizeof(m->ct_hash));
        return;
    }
    messages_ciphertext_digest(ciphertext, m->ct_hash);
}

void messages_set_ciphertext_digest(message_t *m, const uint8_t digest[16])
{
    if (!m) return;
    if (!digest) {
        crypto_wipe(m->ct_hash, sizeof(m->ct_hash));
        return;
    }
    memcpy(m->ct_hash, digest, sizeof(m->ct_hash));
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool msg_skip_ws(const char **p, const char *end)
{
    while (*p < end && (**p == ' ' || **p == '\t' || **p == '\r' ||
                        **p == '\n'))
        (*p)++;
    return true;
}

static bool msg_expect_char(const char **p, const char *end, char c)
{
    msg_skip_ws(p, end);
    if (*p >= end || **p != c) return false;
    (*p)++;
    return true;
}

static bool msg_expect_key(const char **p, const char *end, const char *key)
{
    msg_skip_ws(p, end);
    size_t n = strlen(key);
    if ((size_t)(end - *p) < n + 2) return false;
    if (**p != '"' || (*p)[n + 1] != '"' ||
        memcmp(*p + 1, key, n) != 0)
        return false;
    *p += n + 2;
    return msg_expect_char(p, end, ':');
}

static bool messages_parse_header(const char *line, size_t len,
                                  uint32_t *rev_out)
{
    if (!line || len == 0) return false;
    const char *p = line;
    const char *end = line + len;
    if (!msg_expect_char(&p, end, '{')) return false;
    if (!msg_expect_key(&p, end, "rev")) return false;
    msg_skip_ws(&p, end);
    if (p >= end || *p < '0' || *p > '9') return false;
    uint64_t rev = 0;
    while (p < end && *p >= '0' && *p <= '9') {
        rev = rev * 10u + (uint64_t)(*p - '0');
        if (rev >= UINT32_MAX) return false;
        p++;
    }
    if (!msg_expect_char(&p, end, ',')) return false;
    if (!msg_expect_key(&p, end, "messages")) return false;
    if (!msg_expect_char(&p, end, '[')) return false;
    msg_skip_ws(&p, end);
    if (p != end) return false;
    if (rev_out) *rev_out = (uint32_t)rev;
    return true;
}

typedef struct {
    message_t *out;
} msg_record_ctx_t;

static bool messages_parse_record_cb(void *ctx,
                                     const json_flat_field_t *fields,
                                     size_t field_count)
{
    msg_record_ctx_t *rctx = (msg_record_ctx_t *)ctx;
    if (!rctx || !rctx->out) return false;
    message_t rec;
    crypto_wipe(&rec, sizeof(rec));
    bool ok = false;
    bool have_id = false, have_cid = false, have_dir = false;
    bool have_ts = false, have_text = false, have_ch = false;
    for (size_t i = 0; i < field_count; i++) {
        const json_flat_field_t *f = &fields[i];
        if (f->key_len == 2 && memcmp(f->key, "id", 2) == 0) {
            if (have_id || !json_flat_to_u32(f, &rec.id) ||
                rec.id == 0 || rec.id == UINT32_MAX)
                goto done;
            have_id = true;
        } else if (f->key_len == 3 && memcmp(f->key, "cid", 3) == 0) {
            if (have_cid || !json_flat_to_u32(f, &rec.contact_id))
                goto done;
            have_cid = true;
        } else if (f->key_len == 3 && memcmp(f->key, "dir", 3) == 0) {
            uint32_t dir = 0;
            if (have_dir || !json_flat_to_u32(f, &dir) ||
                (dir != MSG_SENT && dir != MSG_RECEIVED))
                goto done;
            rec.direction = (msg_direction_t)dir;
            have_dir = true;
        } else if (f->key_len == 2 && memcmp(f->key, "ts", 2) == 0) {
            int64_t ts = 0;
            if (have_ts || !json_flat_to_i64(f, &ts)) goto done;
            rec.timestamp = (time_t)ts;
            have_ts = true;
        } else if (f->key_len == 2 && memcmp(f->key, "ch", 2) == 0) {
            if (have_ch || f->type != JSON_FLAT_STRING ||
                f->value_len != 32)
                goto done;
            for (size_t k = 0; k < 16; k++) {
                int hi = hex_nibble(f->value[k * 2]);
                int lo = hex_nibble(f->value[k * 2 + 1]);
                if (hi < 0 || lo < 0) goto done;
                rec.ct_hash[k] = (uint8_t)((hi << 4) | lo);
            }
            have_ch = true;
        } else if (f->key_len == 4 && memcmp(f->key, "text", 4) == 0) {
            size_t text_len = 0;
            if (have_text ||
                !json_flat_decode_string(f, rec.plaintext,
                                         sizeof(rec.plaintext), &text_len) ||
                !osm_utf8_valid(rec.plaintext, text_len))
                goto done;
            have_text = true;
        } else {
            goto done;
        }
    }
    if (!have_id || !have_cid || !have_dir || !have_ts || !have_text)
        goto done;
    *rctx->out = rec;
    ok = true;
done:
    crypto_wipe(&rec, sizeof(rec));
    return ok;
}

static const char *messages_trim_line(const char *line, size_t len,
                                      size_t *out_len, bool *trailing_comma)
{
    const char *s = line;
    const char *e = line + len;
    while (s < e && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n'))
        s++;
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' ||
                     e[-1] == '\n'))
        e--;
    bool comma = false;
    if (e > s && e[-1] == ',') {
        comma = true;
        e--;
        while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' ||
                         e[-1] == '\n'))
            e--;
    }
    *out_len = (size_t)(e - s);
    *trailing_comma = comma;
    return s;
}

/* Parse already-open stream. Resets g_app message state on entry. */
static bool messages_parse_stream(secure_storage_line_reader_t *s,
                                  uint32_t *rev_out)
{
    const size_t cap = MESSAGES_LINE_MAX;
    char *line = malloc(cap);
    if (!line) { g_app.storage_error = true; return false; }
    bool started = false, closed = false, after_record = false;
    bool prev_comma = false;
    uint32_t rev = 0;
    bool ok = true;
    for (;;) {
        size_t len = 0;
        int rr = secure_storage_line_reader_next(s, line, cap, &len);
        if (rr == 0) break;
        if (rr < 0) { ok = false; break; }
        bool had_comma = false;
        size_t tlen = 0;
        const char *p = messages_trim_line(line, len, &tlen, &had_comma);
        if (tlen == 0) {
            if (had_comma) { ok = false; break; }
            continue;
        }
        if (!started) {
            if (had_comma || !messages_parse_header(p, tlen, &rev)) {
                ok = false;
                break;
            }
            started = true;
            continue;
        }
        if (closed) { ok = false; break; }
        if (p[0] == ']') {
            if (tlen != 2 || p[1] != '}' || had_comma ||
                (after_record && prev_comma)) {
                ok = false;
                break;
            }
            closed = true;
            continue;
        }
        if (after_record && !prev_comma) { ok = false; break; }
        if (g_app.message_count >= MAX_MESSAGES) { ok = false; break; }
        message_t rec;
        msg_record_ctx_t ctx = { .out = &rec };
        if (!json_flat_parse_object(p, tlen, messages_parse_record_cb, &ctx)) {
            crypto_wipe(&rec, sizeof(rec));
            ok = false;
            break;
        }
        for (uint32_t i = 0; i < g_app.message_count; i++) {
            if (g_app.messages[i].id == rec.id) { ok = false; break; }
        }
        if (!ok) {
            crypto_wipe(&rec, sizeof(rec));
            break;
        }
        if (rec.id >= g_app.next_message_id)
            g_app.next_message_id = rec.id + 1;
        g_app.messages[g_app.message_count++] = rec;
        crypto_wipe(&rec, sizeof(rec));
        after_record = true;
        prev_comma = had_comma;
    }
    if (ok && (!started || !closed || (after_record && prev_comma)))
        ok = false;
    if (ok) ok = secure_storage_reader_finish(s->r);
    crypto_wipe(line, cap);
    free(line);
    if (!ok) {
        g_app.storage_error = false;
        return false;
    }
    if (rev_out) *rev_out = rev;
    return true;
}

static void messages_reset_state(void)
{
    crypto_wipe(g_app.messages, sizeof(g_app.messages));
    g_app.message_count = 0;
    g_app.message_revision = 0;
    g_app.next_message_id = 1;
}

static bool messages_stream_open_parse(bool on_sd, const char *name,
                                       uint32_t *rev_out)
{
    secure_storage_reader_t *r = on_sd
        ? secure_storage_reader_open_sd(name, NULL)
        : secure_storage_reader_open(SEC_TIER_VAULT, name, NULL);
    if (!r) return false;
    secure_storage_line_reader_t st;
    secure_storage_line_reader_init(&st, r);
    messages_reset_state();
    bool ok = messages_parse_stream(&st, rev_out);
    secure_storage_line_reader_wipe(&st);
    secure_storage_reader_close(r);
    if (!ok) messages_reset_state();
    return ok;
}

/* Peek only the SD archive's first decrypted chunk/header line for its
 * revision; the full archive is authenticated/parsed only when adopted. */
static bool messages_sd_read_header(uint32_t *rev_out)
{
    secure_storage_reader_t *r = secure_storage_reader_open_sd(MESSAGES_SD_FILE, NULL);
    if (!r) return false;
    char line[128];
    secure_storage_line_reader_t lr;
    secure_storage_line_reader_init(&lr, r);
    size_t len = 0;
    int rr = secure_storage_line_reader_next(&lr, line, sizeof(line), &len);
    bool ok = false;
    if (rr == 1) {
        ok = messages_parse_header(line, len, rev_out);
    }
    crypto_wipe(line, sizeof(line));
    secure_storage_line_reader_wipe(&lr);
    secure_storage_reader_close(r);
    return ok;
}

static bool messages_save_impl(bool write_sd);

bool messages_load(void)
{
    messages_reset_state();
    bool internal_present =
        secure_storage_exists(SEC_TIER_VAULT, MESSAGES_FILE);
    bool internal_valid = false;
    uint32_t internal_rev = 0;

    /* Keep only one decrypted history stream in RAM at a time; the chunked
     * reader buffers at most two 4 KiB blocks. */
    if (internal_present) {
        uint32_t rev = 0;
        if (messages_stream_open_parse(false, MESSAGES_FILE, &rev)) {
            internal_rev = rev;
            g_app.message_revision = rev;
            internal_valid = true;
        } else {
            hal_log("Messages", "WARNING: internal history corrupt or unreadable");
            messages_reset_state();
        }
    }

    bool sd_file = hal_sd_is_mounted() &&
                   secure_storage_sd_exists(MESSAGES_SD_FILE);
    bool adopted_sd = false;
    if (!sd_file) {
        if (!internal_valid && internal_present)
            return false;
        return true;
    }

    bool sd_invalid = false;
    uint32_t sd_rev = 0;
    if (!messages_sd_read_header(&sd_rev)) {
        sd_invalid = true;
        hal_log("SD", internal_valid
                ? "Messages archive failed integrity check; using internal mirror"
                : "Messages archive failed integrity check; internal copy unavailable");
    } else if (!internal_valid || sd_rev > internal_rev) {
        if (!internal_valid)
            hal_log("Messages", internal_present
                    ? "Internal copy corrupt; recovering from SD mirror"
                    : "Internal copy unavailable; using SD mirror");
        uint32_t parsed_rev = 0;
        if (messages_stream_open_parse(true, MESSAGES_SD_FILE, &parsed_rev)) {
            g_app.message_revision = parsed_rev;
            adopted_sd = true;
        } else {
            hal_log("SD", "Messages archive contained no valid entries; ignoring");
            sd_invalid = true;
            messages_reset_state();
            if (internal_valid) {
                uint32_t rev = 0;
                if (!messages_stream_open_parse(false, MESSAGES_FILE, &rev)) {
                    internal_valid = false;
                } else {
                    internal_rev = rev;
                    g_app.message_revision = rev;
                }
            }
        }
    }
    if (sd_invalid && !internal_valid && !adopted_sd) {
        /* keep failure paths below */
    }

    if (!internal_valid && !adopted_sd) {
        if (internal_present) {
            hal_log("Messages", "Internal history corrupt and no valid SD mirror; failing closed");
            return false;
        }
        return true;
    }
    if (adopted_sd) {
        if (!messages_save_impl(false))
            hal_log("Messages", "Could not repair internal copy from SD mirror");
        else
            hal_log("Messages", "Synced SD history to internal storage");
    }
    return true;
}

/* ---- Streaming JSON emitter ---- */
typedef struct { size_t total; } msg_count_sink_t;
typedef struct { secure_storage_writer_t *wi; secure_storage_writer_t *ws;
                 bool ok_i; bool ok_s; } msg_write_sink_t;

static bool msg_count_write(void *ctx, const char *data, size_t len)
{
    (void)data;
    msg_count_sink_t *c = (msg_count_sink_t *)ctx;
    if (len > (size_t)MESSAGES_JSON_MAX_BYTES - c->total) return false;
    c->total += len;
    return true;
}

static bool msg_file_write(void *ctx, const char *data, size_t len)
{
    msg_write_sink_t *w = (msg_write_sink_t *)ctx;
    if (w->ok_i && w->wi &&
        !secure_storage_writer_write(w->wi, data, len)) w->ok_i = false;
    if (w->ok_s && w->ws &&
        !secure_storage_writer_write(w->ws, data, len)) w->ok_s = false;
    return w->ok_i || w->ok_s;
}

static bool messages_emit_json(uint32_t rev, json_stream_write_fn write,
                               void *ctx)
{
    json_stream_t o;
    json_stream_init(&o, write, ctx);
    json_stream_puts(&o, "{\"rev\":");
    json_stream_u64(&o, rev);
    json_stream_puts(&o, ",\"messages\":[\n");
    for (uint32_t i = 0; i < g_app.message_count && o.ok; i++) {
        hal_cooperate();
        message_t *m = &g_app.messages[i];
        json_stream_puts(&o, "  {\"id\":");
        json_stream_u64(&o, m->id);
        json_stream_puts(&o, ", \"cid\":");
        json_stream_u64(&o, m->contact_id);
        json_stream_puts(&o, ", \"dir\":");
        json_stream_i64(&o, (int64_t)m->direction);
        json_stream_puts(&o, ", \"ts\":");
        json_stream_i64(&o, (int64_t)m->timestamp);
        bool have_hash = false;
        for (size_t k = 0; k < sizeof(m->ct_hash); k++)
            if (m->ct_hash[k]) { have_hash = true; break; }
        if (have_hash) {
            static const char hex[] = "0123456789abcdef";
            char chhex[33];
            for (size_t k = 0; k < sizeof(m->ct_hash); k++) {
                chhex[k * 2] = hex[m->ct_hash[k] >> 4];
                chhex[k * 2 + 1] = hex[m->ct_hash[k] & 0x0f];
            }
            chhex[32] = '\0';
            json_stream_puts(&o, ", \"ch\":\"");
            json_stream_puts(&o, chhex);
            json_stream_putc(&o, '"');
        }
        json_stream_puts(&o, ", \"text\":");
        json_stream_string(&o, m->plaintext);
        json_stream_putc(&o, '}');
        if (i + 1 < g_app.message_count) json_stream_putc(&o, ',');
        json_stream_putc(&o, '\n');
    }
    json_stream_puts(&o, "]}\n");
    json_stream_finish(&o);
    return o.ok;
}

bool messages_save(void)
{
    return messages_save_impl(true);
}

static bool messages_save_impl(bool write_sd)
{
    if (!secure_storage_vault_ready()) return false;
    uint32_t rev = g_app.message_revision + 1;
    if (rev == 0 || rev == UINT32_MAX) {
        /* Never wrap the revision: a lower revision could lose to an older SD
         * mirror on the next boot. */
        g_app.storage_error = true;
        return false;
    }

    msg_count_sink_t count = { .total = 0 };
    if (!messages_emit_json(rev, msg_count_write, &count) ||
        count.total == 0 || count.total > MESSAGES_JSON_MAX_BYTES) {
        g_app.storage_error = true;
        return false;
    }
    size_t total = count.total;
    secure_storage_writer_t *wi =
        secure_storage_writer_open(SEC_TIER_VAULT, MESSAGES_FILE, total);
    if (!wi) {
        int internal_err = secure_storage_last_error();
        g_app.storage_error = true;
        if (internal_err == LFS_ERR_NOSPC) g_app.storage_full = true;
        return false;
    }
    bool sd = write_sd && hal_sd_is_mounted();
    secure_storage_writer_t *ws = sd
        ? secure_storage_writer_open_sd(MESSAGES_SD_FILE, total) : NULL;
    if (sd && !ws)
        hal_log("SD", "Message archive write failed to open");
    msg_write_sink_t sink = {
        .wi = wi, .ws = ws, .ok_i = true, .ok_s = ws != NULL,
    };
    if (!messages_emit_json(rev, msg_file_write, &sink)) {
        sink.ok_i = false;
        sink.ok_s = false;
    }
    bool wrote_internal = secure_storage_writer_finish(wi);
    int internal_err = wrote_internal ? 0 : secure_storage_last_error();
    if (!wrote_internal) {
        /* Never let the SD mirror commit a newer revision than internal
         * storage: callers treat this save as failed and may roll RAM back,
         * and a newer SD copy would resurrect that rolled-back state. */
        if (ws) secure_storage_writer_abort(ws);
        s_last_mirror_ok = false;
        g_app.storage_error = true;
        if (internal_err == LFS_ERR_NOSPC) g_app.storage_full = true;
        hal_log("SD", "Skipped message archive update after internal save failure");
        return false;
    }
    bool wrote_sd = ws ? secure_storage_writer_finish(ws) : false;
    s_last_mirror_ok = sd && wrote_sd;
    if (sd && !wrote_sd)
        hal_log("SD", "Message archive write failed");
    g_app.message_revision = rev;
    return true;
}

bool messages_mirror_ok(void)
{
    return s_last_mirror_ok;
}

bool messages_make_ciphertext(uint32_t contact_id, const char *plaintext,
                              char *out_b64, size_t out_b64_len)
{
    if (!plaintext || !out_b64 || out_b64_len == 0 ||
        strlen(plaintext) >= MAX_TEXT_LEN)
        return false;
    uint8_t peer_pk[CRYPTO_PUBKEY_BYTES];
    contact_t *c = contacts_find_by_id(contact_id);
    if (!g_app.identity.valid || !c || c->public_key[0] == '\0' ||
        !crypto_b64_to_pubkey(c->public_key, peer_pk))
        return false;
    return crypto_encrypt(plaintext, peer_pk, g_app.identity.privkey,
                          out_b64, out_b64_len);
}

message_t *messages_add(uint32_t contact_id, msg_direction_t dir, const char *plaintext)
{
    if (!plaintext) return NULL;
    size_t text_len = strlen(plaintext);
    if (text_len >= MAX_TEXT_LEN ||
        !osm_utf8_valid(plaintext, text_len))
        return NULL;
    if (g_app.message_count >= MAX_MESSAGES) return NULL;

    uint32_t id = g_app.next_message_id;
    if (id == 0 || id == UINT32_MAX) id = 1;
    for (uint32_t tried = 0; tried <= MAX_MESSAGES; tried++) {
        bool used = false;
        for (uint32_t i = 0; i < g_app.message_count; i++) {
            if (g_app.messages[i].id == id) { used = true; break; }
        }
        if (!used) break;
        id++;
        if (id == 0 || id == UINT32_MAX) id = 1;
        if (tried == MAX_MESSAGES) return NULL;
    }
    message_t *m = &g_app.messages[g_app.message_count];
    crypto_wipe(m, sizeof(*m));
    m->id = id;
    m->contact_id = contact_id;
    m->direction = dir;
    memcpy(m->plaintext, plaintext, text_len + 1);
    g_app.next_message_id = id + 1;
    if (g_app.next_message_id == 0 || g_app.next_message_id == UINT32_MAX)
        g_app.next_message_id = 1;
    m->timestamp = hal_time_now();
    g_app.message_count++;
    return m;
}

uint32_t messages_count_for_contact(uint32_t contact_id)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < g_app.message_count; i++) {
        if (g_app.messages[i].contact_id == contact_id) count++;
    }
    return count;
}

message_t *messages_get_latest_for_contact(uint32_t contact_id)
{
    message_t *latest = NULL;
    for (uint32_t i = 0; i < g_app.message_count; i++) {
        if (g_app.messages[i].contact_id == contact_id) latest = &g_app.messages[i];
    }
    return latest;
}

bool messages_delete_by_id(uint32_t id)
{
    for (uint32_t i = 0; i < g_app.message_count; i++) {
        if (g_app.messages[i].id == id) {
            for (uint32_t j = i; j < g_app.message_count - 1; j++) {
                g_app.messages[j] = g_app.messages[j + 1];
            }
            g_app.message_count--;
            crypto_wipe(&g_app.messages[g_app.message_count],
                        sizeof(message_t));
            return true;
        }
    }
    return false;
}

void messages_delete_for_contact(uint32_t contact_id)
{
    uint32_t dst = 0;
    for (uint32_t src = 0; src < g_app.message_count; src++) {
        if (g_app.messages[src].contact_id != contact_id) {
            if (dst != src) g_app.messages[dst] = g_app.messages[src];
            dst++;
        }
    }
    /* Clear vacated slots */
    for (uint32_t i = dst; i < g_app.message_count; i++) {
        crypto_wipe(&g_app.messages[i], sizeof(message_t));
    }
    g_app.message_count = dst;
}
