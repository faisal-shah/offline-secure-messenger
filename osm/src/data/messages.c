#include "messages.h"
#include "../fmt_util.h"
#include "../crypto.h"
#include "../data/contacts.h"
#include "../security/secure_storage.h"
#include "../hal/hal_storage.h"
#include "../hal/hal_sd.h"
#include "../hal/hal_time.h"
#include "../hal/hal_log.h"
#include "../hal/hal_coop.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define MESSAGES_FILE "data_messages.json"
#define MESSAGES_SD_FILE "osm_messages.dat"
#define MESSAGES_JSON_MAX_BYTES (2u * 1024u * 1024u)

static void messages_hash_ciphertext(const char *ciphertext, uint8_t out[16])
{
    uint8_t digest[64];
    crypto_sha512_ctx_t ctx;
    crypto_sha512_init(&ctx);
    if (ciphertext) crypto_sha512_update(&ctx, ciphertext, strlen(ciphertext));
    crypto_sha512_final(&ctx, digest);
    memcpy(out, digest, 16);
    crypto_wipe(digest, sizeof(digest));
}

void messages_set_ciphertext_hash(message_t *m, const char *ciphertext)
{
    if (!m) return;
    if (!ciphertext || !ciphertext[0]) {
        memset(m->ct_hash, 0, sizeof(m->ct_hash));
        return;
    }
    messages_hash_ciphertext(ciphertext, m->ct_hash);
}

bool messages_ciphertext_hash_matches(const message_t *m, const char *ciphertext)
{
    if (!m || !ciphertext || !ciphertext[0]) return false;
    uint8_t h[16];
    messages_hash_ciphertext(ciphertext, h);
    bool eq = memcmp(m->ct_hash, h, sizeof(h)) == 0;
    crypto_wipe(h, sizeof(h));
    return eq;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void messages_parse_hash(const char *base, uint8_t out[16])
{
    const char *p = strstr(base, "\"ch\":\"");
    if (!p) return;
    p += 6;
    for (size_t i = 0; i < 16; i++) {
        int hi = hex_nibble(p[i * 2]);
        int lo = hex_nibble(p[i * 2 + 1]);
        if (hi < 0 || lo < 0) { memset(out, 0, 16); return; }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
}

static uint32_t messages_revision_of(const char *buf)
{
    if (!buf) return 0;
    const char *p = strstr(buf, "\"rev\":");
    if (!p) return 0;
    p += 6;
    while (*p == ' ' || *p == '\t') p++;
    if (*p < '0' || *p > '9') return 0;
    uint64_t v = 0;
    while (*p >= '0' && *p <= '9') {
        uint32_t d = (uint32_t)(*p - '0');
        if (v > (uint64_t)((UINT32_MAX - d) / 10)) return 0;
        v = v * 10 + d;
        p++;
    }
    return (uint32_t)v;
}

/* ---- Streaming JSON save/load --------------------------------------------
 * The OSM2 chunk writer/reader streams 4 KiB plaintext chunks, so neither
 * save nor load needs a full-file heap copy (256 messages could be >550 KiB).
 * The on-disk JSON layout is unchanged; record lines are parsed one at a
 * time and the reader still authenticates every chunk before load succeeds. */

typedef struct {
    secure_storage_reader_t *r;
    uint8_t buf[256];
    size_t pos;
    size_t len;
    bool io_ok;
    bool too_long;
} msg_stream_t;

static int msg_stream_getc(msg_stream_t *s)
{
    if (s->pos >= s->len) {
        size_t got = 0;
        if (!secure_storage_reader_read(s->r, s->buf, sizeof(s->buf), &got)) {
            s->io_ok = false;
            return -2;
        }
        if (got == 0) return -1;
        s->len = got;
        s->pos = 0;
    }
    return (int)s->buf[s->pos++];
}

/* Returns 1 line, 0 EOF, -1 I/O/auth error, -2 line overflow. */
static int msg_stream_read_line(msg_stream_t *s, char *line, size_t cap,
                                size_t *out_len)
{
    s->too_long = false;
    size_t n = 0;
    for (;;) {
        int c = msg_stream_getc(s);
        if (c == -2) return -1;
        if (c == -1) {
            if (n == 0) { *out_len = 0; return 0; }
            break;
        }
        if (c == '\n') break;
        if (n + 1 < cap) line[n++] = (char)c;
        else s->too_long = true;
    }
    if (s->too_long) return -2;
    if (n > 0 && line[n - 1] == '\r') n--;
    line[n] = '\0';
    *out_len = n;
    return 1;
}

static bool messages_parse_record(const char *line, message_t *m)
{
    memset(m, 0, sizeof(*m));
    const char *id_str = strstr(line, "\"id\":");
    if (!id_str) return false;
    unsigned id = 0;
    if (sscanf(id_str, "\"id\":%u", &id) != 1) return false;
    m->id = id;

    const char *cid_str = strstr(id_str, "\"cid\":");
    if (cid_str) {
        unsigned cid = 0;
        if (sscanf(cid_str, "\"cid\":%u", &cid) == 1) m->contact_id = cid;
    }
    const char *dir_str = strstr(id_str, "\"dir\":");
    if (dir_str) {
        int d = 0;
        if (sscanf(dir_str, "\"dir\":%d", &d) == 1 &&
            (d == MSG_SENT || d == MSG_RECEIVED))
            m->direction = (msg_direction_t)d;
    }
    const char *ts_str = strstr(id_str, "\"ts\":");
    if (ts_str) {
        int64_t ts_ll = 0;
        if (osm_parse_i64(ts_str + 5, &ts_ll, NULL))
            m->timestamp = (time_t)ts_ll;
    }
    const char *txt_str = strstr(id_str, "\"text\":\"");
    if (txt_str) {
        const char *p = txt_str + 8;
        size_t j = 0;
        while (*p && j + 1 < MAX_TEXT_LEN) {
            if (*p == '\\' && p[1]) {
                p++;
                if (*p == 'n') m->plaintext[j++] = '\n';
                else m->plaintext[j++] = *p;
                p++;
            } else if (*p == '"') {
                break;
            } else {
                m->plaintext[j++] = *p++;
            }
        }
        m->plaintext[j] = '\0';
    }
    messages_parse_hash(line, m->ct_hash);
    return true;
}

/* Parse already-open stream (optionally after the header line has been
 * consumed by the caller). Resets g_app message state on entry. */
static bool messages_parse_stream(msg_stream_t *s, bool header_done,
                                  uint32_t *rev_out)
{
    char *line = malloc(MAX_TEXT_LEN * 2 + 512);
    if (!line) { g_app.storage_error = true; return false; }
    const size_t cap = MAX_TEXT_LEN * 2 + 512;
    bool saw_header = header_done;
    bool saw_close = false;
    bool saw_id_line = false;
    uint32_t rev = 0;
    bool ok = true;
    for (;;) {
        size_t len = 0;
        int rr = msg_stream_read_line(s, line, cap, &len);
        if (rr == 0) break;
        if (rr < 0) { ok = false; break; }
        const char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0') continue;
        if (!saw_header) {
            if (*p != '{' || !strstr(line, "\"messages\":")) { ok = false; break; }
            rev = messages_revision_of(line);
            saw_header = true;
            continue;
        }
        if (strstr(line, "\"id\":")) {
            saw_id_line = true;
            if (g_app.message_count < MAX_MESSAGES) {
                message_t *m = &g_app.messages[g_app.message_count];
                if (!messages_parse_record(line, m)) { ok = false; break; }
                if (m->id >= g_app.next_message_id)
                    g_app.next_message_id = m->id + 1;
                g_app.message_count++;
            }
        } else if (strstr(line, "]}")) {
            saw_close = true;
        }
    }
    if (ok && (!saw_header || !saw_close)) ok = false;
    if (ok && g_app.message_count == 0 && saw_id_line) ok = false;
    if (ok) ok = secure_storage_reader_finish(s->r);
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
    memset(g_app.messages, 0, sizeof(g_app.messages));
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
    msg_stream_t st;
    memset(&st, 0, sizeof(st));
    st.r = r;
    st.io_ok = true;
    messages_reset_state();
    bool ok = messages_parse_stream(&st, false, rev_out);
    secure_storage_reader_close(r);
    if (!ok) messages_reset_state();
    return ok;
}

/* Peek the SD archive header/rev and authenticate all remaining chunks
 * without materializing the file. Returns false on malformed/unsafe data. */
static bool messages_sd_probe(uint32_t *rev_out)
{
    secure_storage_reader_t *r = secure_storage_reader_open_sd(MESSAGES_SD_FILE, NULL);
    if (!r) return false;
    char *line = malloc(512);
    if (!line) { secure_storage_reader_close(r); return false; }
    msg_stream_t st;
    memset(&st, 0, sizeof(st));
    st.r = r;
    st.io_ok = true;
    size_t len = 0;
    int rr = msg_stream_read_line(&st, line, 512, &len);
    bool ok = false;
    if (rr == 1) {
        const char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '{' && strstr(line, "\"messages\":")) {
            *rev_out = messages_revision_of(line);
            ok = secure_storage_reader_finish(r);
        }
    }
    free(line);
    secure_storage_reader_close(r);
    return ok;
}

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
    if (!messages_sd_probe(&sd_rev)) {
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
        if (!messages_save())
            hal_log("Messages", "Could not repair internal copy from SD mirror");
        else
            hal_log("Messages", "Synced SD history to internal storage");
    }
    return true;
}

/* ---- Streaming JSON emitter ---- */
typedef bool (*msg_sink_fn)(void *ctx, const char *data, size_t len);

typedef struct {
    char buf[256];
    size_t len;
    msg_sink_fn write;
    void *ctx;
    bool ok;
} msg_jout_t;

static void jo_flush(msg_jout_t *o)
{
    if (o->len && o->ok) {
        if (!o->write(o->ctx, o->buf, o->len)) o->ok = false;
    }
    o->len = 0;
}

static void jo_putn(msg_jout_t *o, const char *s, size_t n)
{
    while (o->ok && n > 0) {
        size_t space = sizeof(o->buf) - o->len;
        size_t take = n < space ? n : space;
        memcpy(o->buf + o->len, s, take);
        o->len += take;
        s += take;
        n -= take;
        if (o->len == sizeof(o->buf)) jo_flush(o);
    }
}

static void jo_puts(msg_jout_t *o, const char *s)
{
    jo_putn(o, s, strlen(s));
}

static void jo_putc(msg_jout_t *o, char c) { jo_putn(o, &c, 1); }

static void jo_u64(msg_jout_t *o, uint64_t v)
{
    char b[24];
    osm_u64_to_dec(v, b, sizeof(b));
    jo_puts(o, b);
}

static void jo_i64(msg_jout_t *o, int64_t v)
{
    char b[24];
    osm_i64_to_dec(v, b, sizeof(b));
    jo_puts(o, b);
}

static void jo_escape(msg_jout_t *o, const char *src)
{
    jo_putc(o, '"');
    for (const char *p = src; *p && o->ok; p++) {
        if (*p == '"' || *p == '\\') { jo_putc(o, '\\'); jo_putc(o, *p); }
        else if (*p == '\n') { jo_puts(o, "\\n"); }
        else jo_putc(o, *p);
    }
    jo_putc(o, '"');
}

typedef struct { size_t total; } msg_count_sink_t;
typedef struct { secure_storage_writer_t *wi; secure_storage_writer_t *ws;
                 bool ok_i; bool ok_s; } msg_write_sink_t;

static bool msg_count_write(void *ctx, const char *data, size_t len)
{
    (void)data;
    msg_count_sink_t *c = (msg_count_sink_t *)ctx;
    if (c->total > (size_t)MESSAGES_JSON_MAX_BYTES - len) return false;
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

static bool messages_emit_json(uint32_t rev, msg_sink_fn write, void *ctx)
{
    msg_jout_t o;
    memset(&o, 0, sizeof(o));
    o.write = write;
    o.ctx = ctx;
    o.ok = true;
    jo_puts(&o, "{\"rev\":");
    jo_u64(&o, rev);
    jo_puts(&o, ",\"messages\":[\n");
    for (uint32_t i = 0; i < g_app.message_count && o.ok; i++) {
        hal_cooperate();
        message_t *m = &g_app.messages[i];
        jo_puts(&o, "  {\"id\":");
        jo_u64(&o, m->id);
        jo_puts(&o, ", \"cid\":");
        jo_u64(&o, m->contact_id);
        jo_puts(&o, ", \"dir\":");
        jo_i64(&o, (int64_t)m->direction);
        jo_puts(&o, ", \"ts\":");
        jo_i64(&o, (int64_t)m->timestamp);
        jo_puts(&o, ", \"text\":");
        jo_escape(&o, m->plaintext);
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
            jo_puts(&o, ", \"ch\":\"");
            jo_puts(&o, chhex);
            jo_putc(&o, '"');
        }
        jo_putc(&o, '}');
        if (i + 1 < g_app.message_count) jo_putc(&o, ',');
        jo_putc(&o, '\n');
    }
    jo_puts(&o, "]}\n");
    jo_flush(&o);
    return o.ok;
}

bool messages_save(void)
{
    if (!secure_storage_vault_ready()) return false;
    uint32_t rev = g_app.message_revision + 1;
    if (rev == 0) rev = 1;

    msg_count_sink_t count = { .total = 0 };
    if (!messages_emit_json(rev, msg_count_write, &count) ||
        count.total == 0 || count.total > MESSAGES_JSON_MAX_BYTES) {
        g_app.storage_error = true;
        return false;
    }
    size_t total = count.total;
    secure_storage_writer_t *wi =
        secure_storage_writer_open(SEC_TIER_VAULT, MESSAGES_FILE, total);
    bool sd = hal_sd_is_mounted();
    secure_storage_writer_t *ws = sd
        ? secure_storage_writer_open_sd(MESSAGES_SD_FILE, total) : NULL;
    if (!wi) g_app.storage_error = true;
    if (!wi && !ws) {
        if (ws) secure_storage_writer_abort(ws);
        return false;
    }
    msg_write_sink_t sink = {
        .wi = wi, .ws = ws, .ok_i = wi != NULL, .ok_s = ws != NULL,
    };
    if (!messages_emit_json(rev, msg_file_write, &sink)) {
        sink.ok_i = false;
        sink.ok_s = false;
    }
    bool wrote_internal = wi ? secure_storage_writer_finish(wi) : false;
    bool wrote_sd = ws ? secure_storage_writer_finish(ws) : false;
    if (!wrote_internal) {
        g_app.storage_error = true;
        if (secure_storage_last_error() == LFS_ERR_NOSPC) g_app.storage_full = true;
    }
    if (sd && !wrote_sd)
        hal_log("SD", "Message archive write failed");
    if (wrote_internal || wrote_sd) g_app.message_revision = rev;
    return wrote_internal;
}

bool messages_make_ciphertext(uint32_t contact_id, const char *plaintext,
                              char *out_b64, size_t out_b64_len)
{
    if (!plaintext || !out_b64 || out_b64_len == 0) return false;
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
    if (!plaintext || strlen(plaintext) >= MAX_TEXT_LEN) return NULL;
    if (g_app.message_count >= MAX_MESSAGES) return NULL;

    message_t *m = &g_app.messages[g_app.message_count];
    memset(m, 0, sizeof(*m));
    m->id = g_app.next_message_id;
    m->contact_id = contact_id;
    m->direction = dir;
    strncpy(m->plaintext, plaintext, MAX_TEXT_LEN - 1);
    g_app.next_message_id++;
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
            memset(&g_app.messages[g_app.message_count], 0, sizeof(message_t));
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
        memset(&g_app.messages[i], 0, sizeof(message_t));
    }
    g_app.message_count = dst;
}
