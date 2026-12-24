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

static bool sd_commit_file(const char *full_tmp, const char *full)
{
    /* POSIX rename atomically replaces; FATFS returns FR_EXIST for an
     * existing destination. Move the old file to .bak first and restore it
     * if installing the new mirror fails, so the last good copy is never
     * unlinked before the replacement is in place. */
    if (rename(full_tmp, full) == 0) return true;
    size_t n = strlen(full) + 5;
    char *bak = malloc(n);
    if (!bak) {
        remove(full_tmp);
        return false;
    }
    snprintf(bak, n, "%s.bak", full);
    remove(bak);
    bool ok = false;
    if (rename(full, bak) == 0) {
        if (rename(full_tmp, full) == 0) {
            remove(bak);
            ok = true;
        } else {
            (void)rename(bak, full);
        }
    }
    if (!ok) remove(full_tmp);
    free(bak);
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
    memset(header, 0, SEC_HEADER_SIZE);
    memcpy(header, SEC_MAGIC, 4);
    put_u32(header + 4, SEC_VERSION);
    memcpy(header + 8, salt, 16);
    hal_random_bytes(header + 24, 8);
}

static bool seal_chunk(const uint8_t *plain_chunk, const uint8_t key[32],
                       const uint8_t salt[16], uint32_t idx, uint8_t *out)
{
    uint8_t nonce[24];
    make_nonce(salt, idx, nonce);
    return crypto_sealedbox_seal(plain_chunk, SEC_CHUNK_SIZE, key, nonce, out);
}

static bool write_impl(bool on_sd, sec_tier_t tier, const char *name,
                       const void *data, size_t len)
{
    const uint8_t *key = tier_key(tier);
    s_last_error = 0;
    if (!key || !name || (!data && len > 0) || len > SEC_MAX_FILE) return false;
    uint32_t total = (uint32_t)len;
    uint32_t chunks = secure_storage_chunk_count(len);

    uint8_t header[SEC_HEADER_SIZE];
    uint8_t salt[16];
    hal_random_bytes(salt, sizeof(salt));
    make_header(header, salt);

    uint8_t *plain = malloc(SEC_CHUNK_SIZE);
    uint8_t *cipher = malloc(SEC_SEALED_SIZE);
    if (!plain || !cipher) {
        free(plain);
        free(cipher);
        return false;
    }

    bool ok = false;
    char tmp_name[200];

    if (on_sd) {
        char full[256], full_tmp[256];
        if (!sd_path(name, full, sizeof(full))) goto done;
        if (snprintf(tmp_name, sizeof(tmp_name), "%s%s", name, SEC_TMP_SUFFIX) >=
            (int)sizeof(tmp_name)) goto done;
        if (!sd_path(tmp_name, full_tmp, sizeof(full_tmp))) goto done;
        FILE *f = fopen(full_tmp, "wb");
        if (!f) goto done;
        if (fwrite(header, 1, sizeof(header), f) != sizeof(header)) {
            fclose(f); remove(full_tmp); goto done;
        }
        for (uint32_t idx = 0; idx < chunks; idx++) {
            hal_cooperate();
            size_t off = (size_t)idx * SEC_CHUNK_DATA;
            size_t avail = off < len ? len - off : 0;
            size_t take = avail > SEC_CHUNK_DATA ? SEC_CHUNK_DATA : avail;
            memset(plain, 0, SEC_CHUNK_SIZE);
            put_u32(plain, total);
            if (take) memcpy(plain + 4, (const uint8_t *)data + off, take);
            if (!seal_chunk(plain, key, salt, idx, cipher)) {
                fclose(f); remove(full_tmp); goto done;
            }
            if (fwrite(cipher, 1, SEC_SEALED_SIZE, f) != SEC_SEALED_SIZE) {
                fclose(f); remove(full_tmp); goto done;
            }
        }
        if (fclose(f) != 0) { remove(full_tmp); goto done; }
        if (!sd_commit_file(full_tmp, full)) goto done;
        ok = true;
    } else {
        struct lfs *fs = lfs();
        if (!fs) goto done;
        if (snprintf(tmp_name, sizeof(tmp_name), "%s%s", name, SEC_TMP_SUFFIX) >=
            (int)sizeof(tmp_name)) goto done;
        lfs_file_t f;
        lfs_ssize_t werr = lfs_file_open(fs, &f, tmp_name,
                          LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC);
        if (werr < 0) { s_last_error = (int)werr; goto done; }
        if (lfs_file_write(fs, &f, header, sizeof(header)) !=
            (lfs_ssize_t)sizeof(header)) {
            s_last_error = lfs_file_close(fs, &f);
            lfs_remove(fs, tmp_name); goto done;
        }
        for (uint32_t idx = 0; idx < chunks; idx++) {
            hal_cooperate();
            size_t off = (size_t)idx * SEC_CHUNK_DATA;
            size_t avail = off < len ? len - off : 0;
            size_t take = avail > SEC_CHUNK_DATA ? SEC_CHUNK_DATA : avail;
            memset(plain, 0, SEC_CHUNK_SIZE);
            put_u32(plain, total);
            if (take) memcpy(plain + 4, (const uint8_t *)data + off, take);
            if (!seal_chunk(plain, key, salt, idx, cipher)) {
                lfs_file_close(fs, &f); lfs_remove(fs, tmp_name); goto done;
            }
            lfs_ssize_t wr = lfs_file_write(fs, &f, cipher, SEC_SEALED_SIZE);
            if (wr != (lfs_ssize_t)SEC_SEALED_SIZE) {
                s_last_error = wr < 0 ? (int)wr : LFS_ERR_IO;
                lfs_file_close(fs, &f); lfs_remove(fs, tmp_name); goto done;
            }
        }
        {
            lfs_ssize_t ce = lfs_file_close(fs, &f);
            if (ce < 0) { s_last_error = (int)ce; lfs_remove(fs, tmp_name); goto done; }
        }
        {
            int re = lfs_rename(fs, tmp_name, name);
            if (re < 0) { s_last_error = re; lfs_remove(fs, tmp_name); goto done; }
        }
        ok = true;
    }

done:
    crypto_wipe(plain, SEC_CHUNK_SIZE);
    crypto_wipe(cipher, SEC_SEALED_SIZE);
    free(plain);
    free(cipher);
    return ok;
}

static char *read_impl(bool on_sd, sec_tier_t tier, const char *name,
                       size_t *out_len)
{
    const uint8_t *key = tier_key(tier);
    if (!key || !name) return NULL;
    uint8_t header[SEC_HEADER_SIZE];
    uint8_t *plain = NULL;
    uint32_t total = 0;
    uint32_t chunks = 0;
    bool ok = false;
    uint8_t *cipher = NULL;
    uint8_t *block = NULL;
    FILE *fp = NULL;
    lfs_file_t lf;
    bool lf_open = false;
    char full[256];

    if (on_sd) {
        if (!sd_path(name, full, sizeof(full))) return NULL;
        fp = fopen(full, "rb");
        if (!fp) return NULL;
        if (fread(header, 1, sizeof(header), fp) != sizeof(header)) goto done;
        if (fseek(fp, 0, SEEK_END) != 0) goto done;
        long fsize = ftell(fp);
        if (fsize < SEC_HEADER_SIZE) goto done;
        if (fseek(fp, SEC_HEADER_SIZE, SEEK_SET) != 0) goto done;
        size_t body = (size_t)fsize - SEC_HEADER_SIZE;
        if (body == 0 || body % SEC_SEALED_SIZE != 0) goto done;
        if (body / SEC_SEALED_SIZE > SEC_MAX_CHUNKS) goto done;
        chunks = (uint32_t)(body / SEC_SEALED_SIZE);
    } else {
        struct lfs *fs = lfs();
        if (!fs) return NULL;
        if (lfs_file_open(fs, &lf, name, LFS_O_RDONLY) < 0) return NULL;
        lf_open = true;
        if (lfs_file_read(fs, &lf, header, sizeof(header)) !=
            (lfs_ssize_t)sizeof(header)) goto done;
        lfs_soff_t fsize = lfs_file_size(fs, &lf);
        if (fsize < SEC_HEADER_SIZE) goto done;
        size_t body = (size_t)fsize - SEC_HEADER_SIZE;
        if (body == 0 || body % SEC_SEALED_SIZE != 0) goto done;
        if (body / SEC_SEALED_SIZE > SEC_MAX_CHUNKS) goto done;
        chunks = (uint32_t)(body / SEC_SEALED_SIZE);
    }

    if (memcmp(header, SEC_MAGIC, 4) != 0 ||
        get_u32(header + 4) != SEC_VERSION) goto done;
    if (chunks == 0 || chunks > SEC_MAX_CHUNKS) goto done;
    const uint8_t *salt = header + 8;

    cipher = malloc(SEC_SEALED_SIZE);
    block = malloc(SEC_CHUNK_SIZE);
    if (!cipher || !block) goto done;

    /* First chunk carries the authenticated plaintext length. */
    size_t got = on_sd ? fread(cipher, 1, SEC_SEALED_SIZE, fp)
                       : (size_t)lfs_file_read(lfs(), &lf, cipher, SEC_SEALED_SIZE);
    if (got != SEC_SEALED_SIZE) goto done;
    {
        uint8_t nonce[24];
        make_nonce(salt, 0, nonce);
        if (!crypto_sealedbox_open(cipher, SEC_SEALED_SIZE, key, nonce, block))
            goto done;
    }
    total = get_u32(block);
    if (total > SEC_MAX_FILE) goto done;
    if (secure_storage_chunk_count(total) != chunks) goto done;
    plain = malloc((size_t)total + 1);
    if (!plain) goto done;

    size_t copied = 0;
    {
        size_t take = total < SEC_CHUNK_DATA ? total : SEC_CHUNK_DATA;
        if (take) memcpy(plain, block + 4, take);
        copied = take;
    }
    for (uint32_t idx = 1; idx < chunks; idx++) {
        hal_cooperate();
        size_t r = on_sd ? fread(cipher, 1, SEC_SEALED_SIZE, fp)
                         : (size_t)lfs_file_read(lfs(), &lf, cipher, SEC_SEALED_SIZE);
        if (r != SEC_SEALED_SIZE) goto done;
        uint8_t nonce[24];
        make_nonce(salt, idx, nonce);
        if (!crypto_sealedbox_open(cipher, SEC_SEALED_SIZE, key, nonce, block))
            goto done;
        if (get_u32(block) != total) goto done;
        size_t remain = total - copied;
        size_t take = remain > SEC_CHUNK_DATA ? SEC_CHUNK_DATA : remain;
        if (take) memcpy(plain + copied, block + 4, take);
        copied += take;
    }
    if (copied != total) goto done;
    plain[total] = '\0';
    if (out_len) *out_len = total;
    ok = true;

done:
    if (fp) fclose(fp);
    if (lf_open) lfs_file_close(lfs(), &lf);
    if (block) {
        crypto_wipe(block, SEC_CHUNK_SIZE);
        free(block);
    }
    if (cipher) {
        crypto_wipe(cipher, SEC_SEALED_SIZE);
        free(cipher);
    }
    if (!ok) {
        if (plain) {
            crypto_wipe(plain, (size_t)total + 1);
            free(plain);
        }
        plain = NULL;
    }
    return (char *)plain;
}

bool secure_storage_write(sec_tier_t tier, const char *name,
                          const void *data, size_t len)
{
    return write_impl(false, tier, name, data, len);
}

char *secure_storage_read(sec_tier_t tier, const char *name, size_t *out_len)
{
    return read_impl(false, tier, name, out_len);
}

bool secure_storage_remove(sec_tier_t tier, const char *name)
{
    if (!tier_key(tier) || !name) return false;
    struct lfs *fs = lfs();
    if (!fs) return false;
    return lfs_remove(fs, name) >= 0;
}

bool secure_storage_exists(sec_tier_t tier, const char *name)
{
    if (!tier_key(tier) || !name) return false;
    struct lfs *fs = lfs();
    if (!fs) return false;
    struct lfs_info info;
    return lfs_stat(fs, name, &info) >= 0;
}

bool secure_storage_write_sd(const char *name, const void *data, size_t len)
{
    if (!s_vault_ready) return false;
    return write_impl(true, SEC_TIER_VAULT, name, data, len);
}

char *secure_storage_read_sd(const char *name, size_t *out_len)
{
    if (!s_vault_ready) return NULL;
    return read_impl(true, SEC_TIER_VAULT, name, out_len);
}

bool secure_storage_sd_exists(const char *name)
{
    if (!s_vault_ready || !hal_sd_is_mounted() || !name) return false;
    char full[256];
    if (!sd_path(name, full, sizeof(full))) return false;
    FILE *f = fopen(full, "rb");
    if (!f) return false;
    fclose(f);
    return true;
}

bool secure_storage_remove_sd(const char *name)
{
    if (!s_vault_ready) return false;
    char full[256];
    if (!sd_path(name, full, sizeof(full))) return false;
    return remove(full) == 0;
}

/* ---- Streaming OSM2 writer / reader -------------------------------------
 * Same on-flash format as write_impl/read_impl: 32-byte header, then sealed
 * 4096-byte plaintext chunks (total_len u32 prefix + data + zero padding).
 * Peak buffers are one plaintext chunk + one sealed chunk (~8.2 KiB), so a
 * 256-message JSON save/load no longer needs a 550+ KiB heap copy. */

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
    memset(w->plain + 4 + w->fill, 0, SEC_CHUNK_DATA - w->fill);
    put_u32(w->plain, w->total);
    uint8_t nonce[24];
    make_nonce(w->salt, w->chunk_idx, nonce);
    if (!crypto_sealedbox_seal(w->plain, SEC_CHUNK_SIZE, w->key, nonce,
                               w->cipher)) {
        w->failed = true;
        return false;
    }
    if (w->on_sd) {
        if (!w->fp || fwrite(w->cipher, 1, SEC_SEALED_SIZE, w->fp) != SEC_SEALED_SIZE) {
            w->failed = true;
            return false;
        }
    } else {
        if (!w->lf_open ||
            lfs_file_write(lfs(), &w->lf, w->cipher, SEC_SEALED_SIZE) !=
                (lfs_ssize_t)SEC_SEALED_SIZE) {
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
    if (!key || !name || name[0] == '\0' || total_len > SEC_MAX_FILE) {
        s_last_error = 0;
        return NULL;
    }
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
    if (len > (size_t)(SEC_MAX_FILE - w->written)) w->failed = true;
    const uint8_t *p = (const uint8_t *)data;
    while (!w->failed && len > 0) {
        if (w->fill == 0) {
            memset(w->plain, 0, SEC_CHUNK_SIZE);
            put_u32(w->plain, w->total);
        }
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
