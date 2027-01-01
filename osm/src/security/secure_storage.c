/* Chunked authenticated encryption over LittleFS and the microSD card.
 *
 * File format (all integers little-endian):
 *   header 32 bytes: "OSM2" | version u32 (1) | salt[16] | random[8]
 *   chunks: sealed blocks of exactly SEC_CHUNK_SIZE plaintext bytes
 *           (ciphertext SEC_CHUNK_SIZE + 16 bytes), nonce = salt || chunk idx
 * Each chunk plaintext: total_len u32 | payload (<= SEC_CHUNK_SIZE - 4) | zeros.
 * Every chunk carries total_len so truncation or reordering fails closed; the
 * plaintext length is not stored in the clear in the file header. */
#include "secure_storage.h"
#include "../hal/hal_secret.h"
#include "../hal/hal_storage.h"
#include "../hal/hal_sd.h"
#include "../hal/hal_rng.h"
#include "../hal/hal_log.h"
#include "../hal/hal_coop.h"
#include "../tweetnacl.h"
#include "../crypto.h"
#include "lfs.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SEC_MAGIC       "OSM2"
#define SEC_VERSION     1u
#define SEC_HEADER_SIZE 32
#define SEC_CHUNK_SIZE  4096
#define SEC_CHUNK_DATA  (SEC_CHUNK_SIZE - 4)
#define SEC_SEALED_SIZE (SEC_CHUNK_SIZE + 16)
#define SEC_MAX_FILE    (2u * 1024u * 1024u)
#define SEC_MAX_CHUNKS  ((SEC_MAX_FILE + SEC_CHUNK_DATA - 1) / SEC_CHUNK_DATA)
#define SEC_TMP_SUFFIX  ".tmp"

static uint8_t s_device_key[32];
static uint8_t s_vault_key[32];
static bool s_inited;
static bool s_vault_ready;
static int s_last_error;

int secure_storage_last_error(void) { return s_last_error; }

/* Test-only fault injection state. This is deliberately a tiny fixed table
 * rather than a general hook framework; production never arms it. */
#define SEC_TEST_FAIL_RULES 4
#define SEC_TEST_FAIL_NAME_MAX 64
typedef struct {
    bool active;
    char name[SEC_TEST_FAIL_NAME_MAX];
    sec_test_op_t op;
    int lfs_err;
    unsigned skip;
    unsigned remaining;
} sec_test_fail_rule_t;
static sec_test_fail_rule_t s_test_fail[SEC_TEST_FAIL_RULES];

bool secure_storage_test_fail_add(const char *name, sec_test_op_t op,
                                  int lfs_err, unsigned skip, unsigned count)
{
    if (!name || !name[0] || count == 0 ||
        strlen(name) >= SEC_TEST_FAIL_NAME_MAX)
        return false;
    if (op != SEC_TEST_OP_ANY && op != SEC_TEST_OP_WRITE &&
        op != SEC_TEST_OP_REMOVE && op != SEC_TEST_OP_READ)
        return false;
    for (int i = 0; i < SEC_TEST_FAIL_RULES; i++) {
        sec_test_fail_rule_t *rule = &s_test_fail[i];
        if (rule->active) continue;
        memset(rule, 0, sizeof(*rule));
        snprintf(rule->name, sizeof(rule->name), "%s", name);
        rule->op = op;
        rule->lfs_err = lfs_err;
        rule->skip = skip;
        rule->remaining = count;
        rule->active = true;
        return true;
    }
    return false;
}

void secure_storage_test_fail_next(const char *name, sec_test_op_t op,
                                   int lfs_err, unsigned count)
{
    secure_storage_test_clear_failures();
    (void)secure_storage_test_fail_add(name, op, lfs_err, 0, count);
}

void secure_storage_test_clear_failures(void)
{
    memset(s_test_fail, 0, sizeof(s_test_fail));
}

static bool test_consume_failure(const char *name, sec_test_op_t op)
{
    if (!name) return false;
    for (int i = 0; i < SEC_TEST_FAIL_RULES; i++) {
        sec_test_fail_rule_t *rule = &s_test_fail[i];
        if (!rule->active) continue;
        if (rule->op != SEC_TEST_OP_ANY && rule->op != op) continue;
        if (strcmp(rule->name, name) != 0) continue;
        if (rule->skip > 0) {
            rule->skip--;
            continue;
        }
        int err = rule->lfs_err;
        if (--rule->remaining == 0)
            memset(rule, 0, sizeof(*rule));
        s_last_error = err;
        return true;
    }
    return false;
}

static void derive_from_root(const char *label, const uint8_t root[32],
                             uint8_t out[32])
{
    uint8_t buf[64 + 1 + 32];
    if (!label) label = "";
    size_t llen = strlen(label);
    if (llen > 64) llen = 64;
    memcpy(buf, label, llen);
    buf[llen] = 0;
    memcpy(buf + llen + 1, root, 32);
    uint8_t hash[64];
    crypto_hash_sha512(hash, buf, (unsigned long long)(llen + 1 + 32));
    memcpy(out, hash, 32);
    crypto_wipe(buf, sizeof(buf));
    crypto_wipe(hash, sizeof(hash));
}

bool secure_storage_derive_device_key(const char *label, uint8_t out[32])
{
    if (!label || !out) return false;
    uint8_t root[32];
    if (!hal_device_root_key(root)) return false;
    derive_from_root(label, root, out);
    crypto_wipe(root, sizeof(root));
    return true;
}

bool secure_storage_init(void)
{
    if (s_inited) return true;
    crypto_wipe(s_device_key, sizeof(s_device_key));
    s_vault_ready = false;
    crypto_wipe(s_vault_key, sizeof(s_vault_key));
    if (!secure_storage_derive_device_key("osm-device-store-v1", s_device_key))
        return false;
    s_inited = true;
    return true;
}

bool secure_storage_available(void)
{
    return s_inited && hal_storage_get() != NULL;
}

bool secure_storage_vault_ready(void)
{
    return s_vault_ready;
}

bool secure_storage_set_vault_key(const uint8_t key[32])
{
    if (!key || !s_inited) return false;
    memcpy(s_vault_key, key, 32);
    s_vault_ready = true;
    return true;
}

static void sec_wipe(void *p, size_t n)
{
    crypto_wipe(p, n);
}

void secure_storage_lock(void)
{
    sec_wipe(s_vault_key, sizeof(s_vault_key));
    s_vault_ready = false;
}

void secure_storage_wipe_keys(void)
{
    sec_wipe(s_vault_key, sizeof(s_vault_key));
    sec_wipe(s_device_key, sizeof(s_device_key));
    s_vault_ready = false;
    s_inited = false;
}

void secure_storage_free(void *p, size_t len)
{
    if (p) {
        if (len) crypto_wipe(p, len);
        free(p);
    }
}

static const uint8_t *tier_key(sec_tier_t tier)
{
    if (!s_inited) return NULL;
    if (tier == SEC_TIER_DEVICE) return s_device_key;
    if (tier == SEC_TIER_VAULT && s_vault_ready) return s_vault_key;
    return NULL;
}

static void make_nonce(const uint8_t salt[16], uint32_t chunk_idx,
                       uint8_t nonce[24])
{
    memcpy(nonce, salt, 16);
    uint64_t idx = chunk_idx;
    for (int i = 0; i < 8; i++) nonce[16 + i] = (uint8_t)(idx >> (i * 8));
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static uint32_t get_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

uint32_t secure_storage_chunk_count(size_t len)
{
    if (len == 0) return 1;
    return (uint32_t)((len + SEC_CHUNK_DATA - 1) / SEC_CHUNK_DATA);
}

/* ---- Backend helpers ---- */
static struct lfs *lfs(void) { return hal_storage_get(); }

static bool sd_backup_path(const char *full, char *out, size_t out_len)
{
    int n = snprintf(out, out_len, "%s.bak", full);
    return n > 0 && (size_t)n < out_len;
}

static void sd_remove_backup(const char *full)
{
    char bak[272];
    if (sd_backup_path(full, bak, sizeof(bak))) remove(bak);
}

static bool sd_commit_file(const char *full_tmp, const char *full)
{
    /* POSIX rename atomically replaces; FATFS returns FR_EXIST for an
     * existing destination. Move the old file to .bak first and restore it
     * if installing the new mirror fails, so the last good copy is never
     * unlinked before the replacement is in place. */
    if (rename(full_tmp, full) == 0) {
        sd_remove_backup(full);
        return true;
    }
    char bak[272];
    if (!sd_backup_path(full, bak, sizeof(bak))) {
        remove(full_tmp);
        return false;
    }
    remove(bak);
    bool ok = false;
    if (rename(full, bak) == 0) {
        if (rename(full_tmp, full) == 0) {
            remove(bak);
            ok = true;
        } else {
            if (rename(bak, full) != 0)
                hal_log("SD", "Could not restore mirror backup");
        }
    }
    if (!ok) remove(full_tmp);
    return ok;
}

static bool sd_path(const char *name, char *out, size_t out_len)
{
    if (!hal_sd_is_mounted()) return false;
    char tmp[160];
    if (snprintf(tmp, sizeof(tmp), "%s/%s", hal_sd_root(), name) >= (int)sizeof(tmp))
        return false;
    if (snprintf(out, out_len, "%s", tmp) >= (int)out_len) return false;
    return true;
}

static void make_header(uint8_t header[SEC_HEADER_SIZE], const uint8_t salt[16])
{
    memcpy(header, SEC_MAGIC, 4);
    put_u32(header + 4, SEC_VERSION);
    memcpy(header + 8, salt, 16);
    hal_random_bytes(header + 24, 8);
}

/* Whole-file convenience wrappers over the streaming OSM2 implementation. */
bool secure_storage_write(sec_tier_t tier, const char *name,
                          const void *data, size_t len)
{
    secure_storage_writer_t *w = secure_storage_writer_open(tier, name, len);
    if (!w) return false;
    if (!secure_storage_writer_write(w, data, len)) {
        secure_storage_writer_abort(w);
        return false;
    }
    return secure_storage_writer_finish(w);
}

char *secure_storage_read(sec_tier_t tier, const char *name, size_t *out_len)
{
    if (out_len) *out_len = 0;
    size_t total = 0;
    secure_storage_reader_t *r =
        secure_storage_reader_open(tier, name, &total);
    if (!r) return NULL;
    char *out = malloc(total + 1);
    if (!out) {
        secure_storage_reader_close(r);
        return NULL;
    }
    size_t copied = 0;
    bool ok = true;
    while (copied < total) {
        size_t got = 0;
        if (!secure_storage_reader_read(r, out + copied, total - copied,
                                        &got) || got == 0) {
            ok = false;
            break;
        }
        copied += got;
    }
    if (ok) ok = secure_storage_reader_finish(r);
    secure_storage_reader_close(r);
    if (!ok) {
        crypto_wipe(out, total + 1);
        free(out);
        return NULL;
    }
    out[total] = '\0';
    if (out_len) *out_len = total;
    return out;
}

bool secure_storage_remove(sec_tier_t tier, const char *name)
{
    if (!tier_key(tier) || !name) return false;
    struct lfs *fs = lfs();
    if (!fs) return false;
    if (test_consume_failure(name, SEC_TEST_OP_REMOVE))
        return false;
    lfs_ssize_t rc = lfs_remove(fs, name);
    if (rc < 0) {
        s_last_error = (int)rc;
        return false;
    }
    return true;
}

bool secure_storage_exists(sec_tier_t tier, const char *name)
{
    if (!tier_key(tier) || !name) return false;
    return secure_storage_raw_exists(name);
}

bool secure_storage_raw_exists(const char *name)
{
    struct lfs *fs = lfs();
    if (!fs || !name) return false;
    struct lfs_info info;
    return lfs_stat(fs, name, &info) >= 0;
}

bool secure_storage_sd_exists(const char *name)
{
    if (!s_vault_ready || !hal_sd_is_mounted() || !name) return false;
    char full[256];
    if (!sd_path(name, full, sizeof(full))) return false;
    FILE *f = fopen(full, "rb");
    if (!f) {
        char bak[272];
        if (!sd_backup_path(full, bak, sizeof(bak))) return false;
        f = fopen(bak, "rb");
    }
    if (!f) return false;
    fclose(f);
    return true;
}

/* ---- Streaming OSM2 writer / reader -------------------------------------
 * On-flash format: 32-byte header, then sealed 4096-byte plaintext chunks
 * (total_len u32 prefix + data + zero padding). Whole-file helpers and large
 * JSON stores share this path; peak buffers are one plaintext chunk + one
 * sealed chunk (~8.2 KiB), not the full plaintext file. */

struct secure_storage_writer {
    bool on_sd;
    bool failed;
    bool finished;
    bool lf_open;
    lfs_file_t lf;
    FILE *fp;
    uint8_t key[32];
    uint8_t salt[16];
    uint32_t total;
    uint32_t chunks;
    uint32_t chunk_idx;
    uint32_t written;
    size_t fill;
    uint8_t *plain;
    uint8_t *cipher;
    char name[128];
    char tmp_name[140];
    char full[256];
    char full_tmp[256];
};

static void writer_free(secure_storage_writer_t *w)
{
    if (!w) return;
    if (w->fp) { fclose(w->fp); w->fp = NULL; }
    if (w->lf_open) { lfs_file_close(lfs(), &w->lf); w->lf_open = false; }
    if (w->plain) { crypto_wipe(w->plain, SEC_CHUNK_SIZE); free(w->plain); }
    if (w->cipher) { crypto_wipe(w->cipher, SEC_SEALED_SIZE); free(w->cipher); }
    crypto_wipe(w, sizeof(*w));
    free(w);
}

static void writer_cleanup_temp(secure_storage_writer_t *w)
{
    if (w->on_sd) {
        if (w->full_tmp[0]) remove(w->full_tmp);
    } else if (w->tmp_name[0] && lfs()) {
        lfs_remove(lfs(), w->tmp_name);
    }
}

static bool writer_flush_chunk(secure_storage_writer_t *w)
{
    if (!w || w->failed) return false;
    if (w->chunk_idx >= w->chunks) { w->failed = true; return false; }
    /* Zero the padding tail (and any unwritten bytes) before sealing; the
     * whole 4 KiB plaintext chunk is authenticated. */
    memset(w->plain + 4 + w->fill, 0, SEC_CHUNK_DATA - w->fill);
    put_u32(w->plain, w->total);
    uint8_t nonce[24];
    make_nonce(w->salt, w->chunk_idx, nonce);
    if (!crypto_sealedbox_seal(w->plain, SEC_CHUNK_SIZE, w->key, nonce,
                               w->cipher)) {
        w->failed = true;
        return false;
    }
    if (test_consume_failure(w->name, SEC_TEST_OP_WRITE)) {
        w->failed = true;
        return false;
    }
    if (w->on_sd) {
        if (!w->fp || fwrite(w->cipher, 1, SEC_SEALED_SIZE, w->fp) != SEC_SEALED_SIZE) {
            w->failed = true;
            return false;
        }
    } else {
        if (!w->lf_open) { w->failed = true; return false; }
        lfs_ssize_t wr = lfs_file_write(lfs(), &w->lf, w->cipher,
                                        SEC_SEALED_SIZE);
        if (wr != (lfs_ssize_t)SEC_SEALED_SIZE) {
            s_last_error = wr < 0 ? (int)wr : LFS_ERR_IO;
            w->failed = true;
            return false;
        }
    }
    w->chunk_idx++;
    w->fill = 0;
    return true;
}

static secure_storage_writer_t *writer_open_common(bool on_sd, sec_tier_t tier,
                                                   const char *name,
                                                   size_t total_len)
{
    const uint8_t *key = tier_key(tier);
    s_last_error = 0;
    if (!key || !name || name[0] == '\0' || total_len > SEC_MAX_FILE)
        return NULL;
    if (on_sd && !s_vault_ready) return NULL;
    if (strlen(name) >= sizeof(((secure_storage_writer_t *)0)->name)) return NULL;
    secure_storage_writer_t *w = calloc(1, sizeof(*w));
    if (!w) return NULL;
    w->on_sd = on_sd;
    w->total = (uint32_t)total_len;
    w->chunks = secure_storage_chunk_count(total_len);
    memcpy(w->key, key, sizeof(w->key));
    snprintf(w->name, sizeof(w->name), "%s", name);
    w->plain = malloc(SEC_CHUNK_SIZE);
    w->cipher = malloc(SEC_SEALED_SIZE);
    if (!w->plain || !w->cipher) { writer_free(w); return NULL; }
    uint8_t header[SEC_HEADER_SIZE];
    hal_random_bytes(w->salt, sizeof(w->salt));
    make_header(header, w->salt);
    if (snprintf(w->tmp_name, sizeof(w->tmp_name), "%s%s", name, SEC_TMP_SUFFIX)
            >= (int)sizeof(w->tmp_name)) {
        writer_free(w);
        return NULL;
    }
    if (on_sd) {
        if (!sd_path(w->name, w->full, sizeof(w->full)) ||
            !sd_path(w->tmp_name, w->full_tmp, sizeof(w->full_tmp))) {
            writer_free(w);
            return NULL;
        }
        w->fp = fopen(w->full_tmp, "wb");
        if (!w->fp || fwrite(header, 1, sizeof(header), w->fp) != sizeof(header)) {
            w->failed = true;
            writer_cleanup_temp(w);
            writer_free(w);
            return NULL;
        }
    } else {
        struct lfs *fs = lfs();
        if (!fs) { writer_free(w); return NULL; }
        lfs_ssize_t err = lfs_file_open(fs, &w->lf, w->tmp_name,
                                        LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC);
        if (err < 0) {
            s_last_error = (int)err;
            writer_free(w);
            return NULL;
        }
        w->lf_open = true;
        if (lfs_file_write(fs, &w->lf, header, sizeof(header)) !=
            (lfs_ssize_t)sizeof(header)) {
            s_last_error = lfs_file_close(fs, &w->lf);
            w->lf_open = false;
            writer_cleanup_temp(w);
            writer_free(w);
            return NULL;
        }
    }
    return w;
}

secure_storage_writer_t *secure_storage_writer_open(sec_tier_t tier,
                                                    const char *name,
                                                    size_t total_len)
{
    return writer_open_common(false, tier, name, total_len);
}

secure_storage_writer_t *secure_storage_writer_open_sd(const char *name,
                                                       size_t total_len)
{
    return writer_open_common(true, SEC_TIER_VAULT, name, total_len);
}

bool secure_storage_writer_write(secure_storage_writer_t *w,
                                 const void *data, size_t len)
{
    if (!w || w->failed || w->finished || (!data && len > 0)) return false;
    if (w->written > w->total || len > (size_t)(w->total - w->written)) {
        w->failed = true;
        return false;
    }
    const uint8_t *p = (const uint8_t *)data;
    while (!w->failed && len > 0) {
        if (w->fill == 0)
            put_u32(w->plain, w->total);
        size_t space = SEC_CHUNK_DATA - w->fill;
        size_t take = len < space ? len : space;
        memcpy(w->plain + 4 + w->fill, p, take);
        w->fill += take;
        w->written += (uint32_t)take;
        p += take;
        len -= take;
        if (w->fill == SEC_CHUNK_DATA) {
            hal_cooperate();
            if (!writer_flush_chunk(w)) break;
        }
    }
    return !w->failed;
}

bool secure_storage_writer_finish(secure_storage_writer_t *w)
{
    if (!w) return false;
    if (w->finished) { writer_free(w); return false; }
    w->finished = true;
    bool ok = !w->failed && w->written == w->total;
    if (ok) {
        if (w->chunks == 0) w->chunks = 1;
        while (ok && w->chunk_idx < w->chunks)
            ok = writer_flush_chunk(w);
        ok = ok && w->chunk_idx == w->chunks && w->fill == 0 &&
             w->written == w->total;
    }
    if (ok && w->on_sd) {
        if (!w->fp || fclose(w->fp) != 0) {
            w->fp = NULL;
            ok = false;
        } else {
            w->fp = NULL;
        }
        if (ok) ok = sd_commit_file(w->full_tmp, w->full);
    } else if (ok) {
        lfs_ssize_t ce = w->lf_open ? lfs_file_close(lfs(), &w->lf) : LFS_ERR_IO;
        w->lf_open = false;
        if (ce < 0) {
            s_last_error = (int)ce;
            ok = false;
        } else {
            int re = lfs_rename(lfs(), w->tmp_name, w->name);
            if (re < 0) { s_last_error = re; ok = false; }
        }
    }
    if (!ok) {
        if (w->fp) { fclose(w->fp); w->fp = NULL; }
        if (w->lf_open) { lfs_file_close(lfs(), &w->lf); w->lf_open = false; }
        writer_cleanup_temp(w);
    }
    writer_free(w);
    return ok;
}

void secure_storage_writer_abort(secure_storage_writer_t *w)
{
    if (!w) return;
    if (w->fp) { fclose(w->fp); w->fp = NULL; }
    if (w->lf_open) { lfs_file_close(lfs(), &w->lf); w->lf_open = false; }
    writer_cleanup_temp(w);
    writer_free(w);
}

struct secure_storage_reader {
    bool on_sd;
    bool failed;
    bool eof;
    bool lf_open;
    lfs_file_t lf;
    FILE *fp;
    uint8_t key[32];
    uint8_t salt[16];
    uint32_t total;
    uint32_t chunks;
    uint32_t chunk_idx;
    uint32_t delivered;
    size_t buf_pos;
    size_t buf_len;
    uint8_t *cipher;
    uint8_t *block;
};

static void reader_free(secure_storage_reader_t *r)
{
    if (!r) return;
    if (r->fp) { fclose(r->fp); r->fp = NULL; }
    if (r->lf_open) { lfs_file_close(lfs(), &r->lf); r->lf_open = false; }
    if (r->block) { crypto_wipe(r->block, SEC_CHUNK_SIZE); free(r->block); }
    if (r->cipher) { crypto_wipe(r->cipher, SEC_SEALED_SIZE); free(r->cipher); }
    crypto_wipe(r, sizeof(*r));
    free(r);
}

static secure_storage_reader_t *reader_open_common(bool on_sd, sec_tier_t tier,
                                                   const char *name,
                                                   size_t *out_len)
{
    const uint8_t *key = tier_key(tier);
    if (!key || !name || (on_sd && !s_vault_ready)) return NULL;
    if (test_consume_failure(name, SEC_TEST_OP_READ)) return NULL;
    secure_storage_reader_t *r = calloc(1, sizeof(*r));
    if (!r) return NULL;
    r->on_sd = on_sd;
    memcpy(r->key, key, sizeof(r->key));
    uint8_t header[SEC_HEADER_SIZE];
    uint32_t chunks = 0;
    if (on_sd) {
        char full[256];
        if (!sd_path(name, full, sizeof(full))) { reader_free(r); return NULL; }
        r->fp = fopen(full, "rb");
        if (!r->fp) {
            char bak[272];
            if (sd_backup_path(full, bak, sizeof(bak)))
                r->fp = fopen(bak, "rb");
        }
        if (!r->fp) { reader_free(r); return NULL; }
        if (fread(header, 1, sizeof(header), r->fp) != sizeof(header) ||
            fseek(r->fp, 0, SEEK_END) != 0) { reader_free(r); return NULL; }
        long fsize = ftell(r->fp);
        if (fsize < SEC_HEADER_SIZE ||
            fseek(r->fp, SEC_HEADER_SIZE, SEEK_SET) != 0) {
            reader_free(r);
            return NULL;
        }
        size_t body = (size_t)fsize - SEC_HEADER_SIZE;
        if (body == 0 || body % SEC_SEALED_SIZE != 0 ||
            body / SEC_SEALED_SIZE > SEC_MAX_CHUNKS) {
            reader_free(r);
            return NULL;
        }
        chunks = (uint32_t)(body / SEC_SEALED_SIZE);
    } else {
        struct lfs *fs = lfs();
        if (!fs) { reader_free(r); return NULL; }
        if (lfs_file_open(fs, &r->lf, name, LFS_O_RDONLY) < 0) {
            reader_free(r);
            return NULL;
        }
        r->lf_open = true;
        if (lfs_file_read(fs, &r->lf, header, sizeof(header)) !=
            (lfs_ssize_t)sizeof(header)) {
            reader_free(r);
            return NULL;
        }
        lfs_soff_t fsize = lfs_file_size(fs, &r->lf);
        if (fsize < SEC_HEADER_SIZE) { reader_free(r); return NULL; }
        size_t body = (size_t)fsize - SEC_HEADER_SIZE;
        if (body == 0 || body % SEC_SEALED_SIZE != 0 ||
            body / SEC_SEALED_SIZE > SEC_MAX_CHUNKS) {
            reader_free(r);
            return NULL;
        }
        chunks = (uint32_t)(body / SEC_SEALED_SIZE);
    }
    if (memcmp(header, SEC_MAGIC, 4) != 0 ||
        get_u32(header + 4) != SEC_VERSION || chunks == 0 ||
        chunks > SEC_MAX_CHUNKS) {
        reader_free(r);
        return NULL;
    }
    memcpy(r->salt, header + 8, sizeof(r->salt));
    r->chunks = chunks;
    r->cipher = malloc(SEC_SEALED_SIZE);
    r->block = malloc(SEC_CHUNK_SIZE);
    if (!r->cipher || !r->block) { reader_free(r); return NULL; }
    size_t got = on_sd ? fread(r->cipher, 1, SEC_SEALED_SIZE, r->fp)
                       : (size_t)lfs_file_read(lfs(), &r->lf, r->cipher,
                                               SEC_SEALED_SIZE);
    if (got != SEC_SEALED_SIZE) { reader_free(r); return NULL; }
    uint8_t nonce[24];
    make_nonce(r->salt, 0, nonce);
    if (!crypto_sealedbox_open(r->cipher, SEC_SEALED_SIZE, r->key, nonce,
                               r->block)) {
        reader_free(r);
        return NULL;
    }
    uint32_t total = get_u32(r->block);
    if (total > SEC_MAX_FILE || secure_storage_chunk_count(total) != chunks) {
        reader_free(r);
        return NULL;
    }
    r->total = total;
    r->chunk_idx = 0;
    r->buf_pos = 0;
    r->buf_len = total < SEC_CHUNK_DATA ? total : SEC_CHUNK_DATA;
    if (out_len) *out_len = total;
    return r;
}

secure_storage_reader_t *secure_storage_reader_open(sec_tier_t tier,
                                                    const char *name,
                                                    size_t *out_len)
{
    return reader_open_common(false, tier, name, out_len);
}

secure_storage_reader_t *secure_storage_reader_open_sd(const char *name,
                                                       size_t *out_len)
{
    return reader_open_common(true, SEC_TIER_VAULT, name, out_len);
}

static bool reader_load_chunk(secure_storage_reader_t *r)
{
    if (!r || r->failed) return false;
    if (r->chunk_idx + 1 >= r->chunks) return true; /* nothing left */
    size_t got = r->on_sd ? fread(r->cipher, 1, SEC_SEALED_SIZE, r->fp)
                          : (size_t)lfs_file_read(lfs(), &r->lf, r->cipher,
                                                  SEC_SEALED_SIZE);
    if (got != SEC_SEALED_SIZE) { r->failed = true; return false; }
    r->chunk_idx++;
    uint8_t nonce[24];
    make_nonce(r->salt, r->chunk_idx, nonce);
    if (!crypto_sealedbox_open(r->cipher, SEC_SEALED_SIZE, r->key, nonce,
                               r->block)) {
        r->failed = true;
        return false;
    }
    if (get_u32(r->block) != r->total) { r->failed = true; return false; }
    uint32_t remain = r->total - r->chunk_idx * SEC_CHUNK_DATA;
    size_t take = remain < SEC_CHUNK_DATA ? remain : SEC_CHUNK_DATA;
    r->buf_pos = 0;
    r->buf_len = take;
    return true;
}

bool secure_storage_reader_read(secure_storage_reader_t *r, void *buf,
                                size_t cap, size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (!r || !buf || !out_len) return false;
    if (r->failed) return false;
    uint8_t *dst = (uint8_t *)buf;
    size_t copied = 0;
    while (cap > 0) {
        if (r->buf_pos < r->buf_len) {
            size_t take = r->buf_len - r->buf_pos;
            if (take > cap) take = cap;
            memcpy(dst, r->block + 4 + r->buf_pos, take);
            r->buf_pos += take;
            r->delivered += (uint32_t)take;
            dst += take;
            copied += take;
            cap -= take;
        } else if (r->chunk_idx + 1 < r->chunks) {
            hal_cooperate();
            if (!reader_load_chunk(r)) return false;
        } else {
            r->eof = true;
            break;
        }
    }
    *out_len = copied;
    return true;
}

bool secure_storage_reader_finish(secure_storage_reader_t *r)
{
    if (!r || r->failed) return false;
    while (r->chunk_idx + 1 < r->chunks) {
        hal_cooperate();
        if (!reader_load_chunk(r)) return false;
        r->buf_pos = r->buf_len; /* discard all remaining bytes */
    }
    if (r->delivered > r->total) return false;
    r->eof = true;
    return true;
}

void secure_storage_reader_close(secure_storage_reader_t *r)
{
    reader_free(r);
}

static int line_reader_getc(secure_storage_line_reader_t *lr)
{
    if (lr->pos >= lr->len) {
        size_t got = 0;
        if (!secure_storage_reader_read(lr->r, lr->buf, sizeof(lr->buf),
                                        &got))
            return -2;
        if (got == 0) return -1;
        lr->len = got;
        lr->pos = 0;
    }
    return (int)lr->buf[lr->pos++];
}

void secure_storage_line_reader_init(secure_storage_line_reader_t *lr,
                                     secure_storage_reader_t *r)
{
    if (!lr) return;
    memset(lr, 0, sizeof(*lr));
    lr->r = r;
}

int secure_storage_line_reader_next(secure_storage_line_reader_t *lr,
                                    char *line, size_t cap, size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (!lr || !line || cap == 0) return -1;
    size_t n = 0;
    bool too_long = false;
    for (;;) {
        int c = line_reader_getc(lr);
        if (c == -2) return -1;
        if (c == -1) {
            if (n == 0) return 0;
            break;
        }
        if (c == '\n') break;
        if (n + 1 < cap) line[n++] = (char)c;
        else too_long = true;
    }
    if (too_long) return -2;
    if (n > 0 && line[n - 1] == '\r') n--;
    line[n] = '\0';
    if (out_len) *out_len = n;
    return 1;
}

void secure_storage_line_reader_wipe(secure_storage_line_reader_t *lr)
{
    if (!lr) return;
    crypto_wipe(lr, sizeof(*lr));
}
