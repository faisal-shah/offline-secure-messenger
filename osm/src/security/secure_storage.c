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
