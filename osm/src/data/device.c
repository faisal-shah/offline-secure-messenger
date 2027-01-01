/* Device identity (globally unique ID + user name) and paired-host storage. */
#include "../text_util.h"
#include "../app.h"
#include "../hal/hal_id.h"
#include "../hal/hal_rng.h"
#include "../security/secure_storage.h"
#include "../hal/hal_time.h"
#include "../hal/hal_log.h"
#include "../json_flat.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEVICE_FILE "data_device.json"
#define HOSTS_FILE  "data_hosts.json"

/* Never overwrite a corrupt device-tier file: mark corruption so the app
 * fails closed to recovery instead of silently regenerating IDs/names or
 * dropping paired hosts. */
static bool s_device_file_corrupt;
static bool s_hosts_file_corrupt;

typedef struct {
    bool have_id, have_name, have_active;
    bool have_brightness, have_dim, have_off;
    char id[DEVICE_ID_LEN];
    char name[32];
    char active[HOST_ID_LEN];
    uint32_t brightness, dim_ms, off_ms;
} device_parse_t;

static bool device_copy_string(const json_flat_field_t *f, char *out,
                               size_t cap)
{
    if (!f || !out || cap == 0 || f->type != JSON_FLAT_STRING ||
        f->value_len >= cap)
        return false;
    memcpy(out, f->value, f->value_len);
    out[f->value_len] = '\0';
    return true;
}

static bool device_parse_cb(void *ctx, const json_flat_field_t *fields,
                            size_t field_count)
{
    device_parse_t *p = (device_parse_t *)ctx;
    if (!p || field_count != 6) return false;
    for (size_t i = 0; i < field_count; i++) {
        const json_flat_field_t *f = &fields[i];
        if (f->key_len == 2 && memcmp(f->key, "id", 2) == 0) {
            if (p->have_id ||
                !device_copy_string(f, p->id, sizeof(p->id)))
                return false;
            p->have_id = true;
        } else if (f->key_len == 4 && memcmp(f->key, "name", 4) == 0) {
            if (p->have_name ||
                !device_copy_string(f, p->name, sizeof(p->name)))
                return false;
            p->have_name = true;
        } else if (f->key_len == 11 && memcmp(f->key, "active_host", 11) == 0) {
            if (p->have_active ||
                !device_copy_string(f, p->active, sizeof(p->active)))
                return false;
            p->have_active = true;
        } else if (f->key_len == 10 && memcmp(f->key, "brightness", 10) == 0) {
            if (p->have_brightness ||
                !json_flat_to_u32(f, &p->brightness))
                return false;
            p->have_brightness = true;
        } else if (f->key_len == 13 &&
                   memcmp(f->key, "screen_dim_ms", 13) == 0) {
            if (p->have_dim || !json_flat_to_u32(f, &p->dim_ms))
                return false;
            p->have_dim = true;
        } else if (f->key_len == 13 &&
                   memcmp(f->key, "screen_off_ms", 13) == 0) {
            if (p->have_off || !json_flat_to_u32(f, &p->off_ms))
                return false;
            p->have_off = true;
        } else {
            return false;
        }
    }
    return p->have_id && p->have_name && p->have_active &&
           p->have_brightness && p->have_dim && p->have_off;
}

bool device_valid_name(const char *name, size_t max_len)
{
    if (!name) return false;
    size_t len = strlen(name);
    if (len == 0 || len > max_len) return false;
    if (!osm_utf8_valid(name, len)) return false;
    bool visible = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c < 0x20 || c == 0x7F || c == '"' || c == '\\') return false;
        if (c != ' ') visible = true;
    }
    return visible;
}

static bool valid_device_id(const char *id)
{
    if (!id || strlen(id) != 16) return false;
    if (strncmp(id, "OSM-", 4) != 0) return false;
    for (int i = 4; i < 16; i++) {
        if (!isxdigit((unsigned char)id[i])) return false;
    }
    return true;
}

static bool valid_host_id(const char *id)
{
    if (!id) return false;
    size_t len = strlen(id);
    if (len < 8 || len >= HOST_ID_LEN) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        if (!(isalnum(c) || c == '-' || c == '_')) return false;
    }
    return true;
}

static bool valid_token(const char *token)
{
    if (!token || strlen(token) != HOST_TOKEN_LEN - 1) return false;
    for (size_t i = 0; token[i]; i++) {
        if (!isxdigit((unsigned char)token[i])) return false;
    }
    return true;
}

static bool valid_totp_key(const char *key)
{
    if (!key || strlen(key) != HOST_TOTP_KEY_LEN - 1) return false;
    for (size_t i = 0; key[i]; i++) {
        if (!isxdigit((unsigned char)key[i])) return false;
    }
    return true;
}

static void generate_device_id(char *out, size_t out_len)
{
    uint8_t uid[6];
    hal_device_uid_bytes(uid);
    snprintf(out, out_len, "OSM-%02X%02X%02X%02X%02X%02X",
             uid[0], uid[1], uid[2], uid[3], uid[4], uid[5]);
}

static void default_device_name(const char *device_id, char *out, size_t out_len)
{
    const char *suffix = (strlen(device_id) >= 4) ? device_id + strlen(device_id) - 4 : "OSM";
    snprintf(out, out_len, "OSM-%s", suffix);
}

bool device_save(void)
{
    if (s_device_file_corrupt) return false;
    uint32_t dim_ms = g_app.screen_dim_ms ? g_app.screen_dim_ms
                                          : APP_SCREEN_DIM_DEFAULT_MS;
    uint32_t off_ms = g_app.screen_off_ms ? g_app.screen_off_ms
                                          : APP_SCREEN_OFF_DEFAULT_MS;
    if (off_ms < dim_ms) off_ms = dim_ms;
    char buf[640];
    int len = snprintf(buf, sizeof(buf),
            "{\n  \"id\": \"%s\",\n  \"name\": \"%s\",\n  \"active_host\": \"%s\",\n"
            "  \"brightness\": %u,\n  \"screen_dim_ms\": %u,\n"
            "  \"screen_off_ms\": %u\n}\n",
            g_app.device_id, g_app.device_name, g_app.active_host_id,
            (unsigned)(g_app.screen_brightness ? g_app.screen_brightness
                                               : HAL_POWER_BRIGHTNESS_DEFAULT),
            (unsigned)dim_ms, (unsigned)off_ms);
    bool ok = secure_storage_write(SEC_TIER_DEVICE, DEVICE_FILE, buf,
                                   (size_t)len);
    if (!ok) g_app.storage_error = true;
    return ok;
}

static bool device_any_state_files_exist(void)
{
    static const char *device_files[] = {
        "data_lock.json", "data_hosts.json", "data_locked_inbox.json",
    };
    static const char *vault_files[] = {
        "data_identity.json", "data_contacts.json", "data_messages.json",
        "data_outbox.json", "data_pending_keys.json", "data_passwords.json",
        "data_totp.json", "data_fido.dat", "data_fido_counters.dat",
        "data_fido_pin.dat",
    };
    for (size_t i = 0; i < sizeof(device_files) / sizeof(device_files[0]); i++)
        if (secure_storage_exists(SEC_TIER_DEVICE, device_files[i]))
            return true;
    for (size_t i = 0; i < sizeof(vault_files) / sizeof(vault_files[0]); i++)
        if (secure_storage_exists(SEC_TIER_VAULT, vault_files[i]))
            return true;
    return false;
}

void device_load(const char *override_name)
{
    g_app.device_id[0] = '\0';
    g_app.device_name[0] = '\0';
    g_app.active_host_id[0] = '\0';
    g_app.screen_brightness = HAL_POWER_BRIGHTNESS_DEFAULT;
    g_app.screen_dim_ms = APP_SCREEN_DIM_DEFAULT_MS;
    g_app.screen_off_ms = APP_SCREEN_OFF_DEFAULT_MS;

    char saved_id[DEVICE_ID_LEN] = "";
    char saved_name[32] = "";
    char saved_active[HOST_ID_LEN] = "";
    uint32_t saved_brightness = 0, saved_dim_ms = 0, saved_off_ms = 0;
    bool have_file = false;
    bool fields_ok = false;

    size_t len = 0;
    bool exists = secure_storage_exists(SEC_TIER_DEVICE, DEVICE_FILE);
    if (!exists && device_any_state_files_exist()) {
        /* A provisioned device whose device record disappeared must fail
         * closed instead of silently minting a new ID/settings that breaks
         * existing host bindings (device ID is part of auth/TOTP AAD). */
        s_device_file_corrupt = true;
        g_app.storage_corrupt = true;
        g_app.storage_error = true;
        hal_log("Device", "data_device.json missing on provisioned device; failing closed");
    }
    char *buf = secure_storage_read(SEC_TIER_DEVICE, DEVICE_FILE, &len);
    if (buf) {
        have_file = true;
        device_parse_t parsed;
        memset(&parsed, 0, sizeof(parsed));
        bool parsed_ok = json_flat_parse_object(buf, len,
                                                device_parse_cb, &parsed);
        fields_ok = parsed_ok && valid_device_id(parsed.id) &&
                    device_valid_name(parsed.name,
                                      sizeof(g_app.device_name) - 1) &&
                    (parsed.active[0] == '\0' ||
                     valid_host_id(parsed.active)) &&
                    parsed.brightness >= HAL_POWER_BRIGHTNESS_MIN &&
                    parsed.brightness <= HAL_POWER_BRIGHTNESS_MAX &&
                    parsed.dim_ms >= APP_SCREEN_TIMEOUT_MIN_MS &&
                    parsed.dim_ms <= APP_SCREEN_TIMEOUT_MAX_MS &&
                    parsed.off_ms >= APP_SCREEN_TIMEOUT_MIN_MS &&
                    parsed.off_ms <= APP_SCREEN_TIMEOUT_MAX_MS &&
                    parsed.off_ms >= parsed.dim_ms;
        if (fields_ok) {
            snprintf(saved_id, sizeof(saved_id), "%s", parsed.id);
            snprintf(saved_name, sizeof(saved_name), "%s", parsed.name);
            snprintf(saved_active, sizeof(saved_active), "%s", parsed.active);
            saved_brightness = parsed.brightness;
            saved_dim_ms = parsed.dim_ms;
            saved_off_ms = parsed.off_ms;
        }
        secure_storage_free(buf, len);
    }
    if ((exists && !buf) || (have_file && !fields_ok)) {
        s_device_file_corrupt = true;
        g_app.storage_corrupt = true;
        g_app.storage_error = true;
    }

    if (valid_device_id(saved_id)) {
        snprintf(g_app.device_id, sizeof(g_app.device_id), "%s", saved_id);
    } else {
        generate_device_id(g_app.device_id, sizeof(g_app.device_id));
    }
    if ((saved_active[0] == '\0' || valid_host_id(saved_active)) &&
        saved_active[0] != '\0') {
        snprintf(g_app.active_host_id, sizeof(g_app.active_host_id), "%s",
                 saved_active);
    }
    if (saved_brightness >= HAL_POWER_BRIGHTNESS_MIN &&
        saved_brightness <= HAL_POWER_BRIGHTNESS_MAX) {
        g_app.screen_brightness = (uint8_t)saved_brightness;
    }
    if (saved_dim_ms >= APP_SCREEN_TIMEOUT_MIN_MS &&
        saved_dim_ms <= APP_SCREEN_TIMEOUT_MAX_MS &&
        saved_off_ms >= APP_SCREEN_TIMEOUT_MIN_MS &&
        saved_off_ms <= APP_SCREEN_TIMEOUT_MAX_MS &&
        saved_off_ms >= saved_dim_ms) {
        g_app.screen_dim_ms = saved_dim_ms;
        g_app.screen_off_ms = saved_off_ms;
    }

    bool changed = !exists;
    if (override_name && override_name[0]) {
        char trimmed[32];
        snprintf(trimmed, sizeof(trimmed), "%.31s", override_name);
        if (device_valid_name(trimmed, sizeof(trimmed) - 1)) {
            snprintf(g_app.device_name, sizeof(g_app.device_name), "%s", trimmed);
            if (strcmp(saved_name, g_app.device_name) != 0) changed = true;
        }
    }
    if (!g_app.device_name[0]) {
        if (device_valid_name(saved_name, sizeof(g_app.device_name) - 1)) {
            snprintf(g_app.device_name, sizeof(g_app.device_name), "%s", saved_name);
        } else {
            default_device_name(g_app.device_id, g_app.device_name,
                                sizeof(g_app.device_name));
            changed = true;
        }
    }
    if (changed && !s_device_file_corrupt) {
        if (!device_save())
            g_app.storage_error = true;
    }
}

bool device_set_name(const char *name)
{
    if (!device_valid_name(name, sizeof(g_app.device_name) - 1)) return false;
    if (strcmp(g_app.device_name, name) == 0) return true;
    char prev[sizeof(g_app.device_name)];
    snprintf(prev, sizeof(prev), "%s", g_app.device_name);
    snprintf(g_app.device_name, sizeof(g_app.device_name), "%s", name);
    if (!device_save()) {
        snprintf(g_app.device_name, sizeof(g_app.device_name), "%s", prev);
        return false;
    }
    return true;
}

bool device_set_brightness(int percent)
{
    if (percent < HAL_POWER_BRIGHTNESS_MIN) percent = HAL_POWER_BRIGHTNESS_MIN;
    if (percent > HAL_POWER_BRIGHTNESS_MAX) percent = HAL_POWER_BRIGHTNESS_MAX;
    if (g_app.screen_brightness == (uint8_t)percent) return true;
    uint8_t prev = g_app.screen_brightness;
    g_app.screen_brightness = (uint8_t)percent;
    if (!device_save()) {
        g_app.screen_brightness = prev;
        return false;
    }
    return true;
}

bool device_set_screen_timeouts(uint32_t dim_ms, uint32_t off_ms)
{
    if (dim_ms < APP_SCREEN_TIMEOUT_MIN_MS ||
        dim_ms > APP_SCREEN_TIMEOUT_MAX_MS ||
        off_ms < APP_SCREEN_TIMEOUT_MIN_MS ||
        off_ms > APP_SCREEN_TIMEOUT_MAX_MS ||
        off_ms < dim_ms)
        return false;
    uint32_t prev_dim = g_app.screen_dim_ms;
    uint32_t prev_off = g_app.screen_off_ms;
    g_app.screen_dim_ms = dim_ms;
    g_app.screen_off_ms = off_ms;
    if (!device_save()) {
        g_app.screen_dim_ms = prev_dim;
        g_app.screen_off_ms = prev_off;
        return false;
    }
    return true;
}

bool device_set_active_host(const char *host_id)
{
    if (!host_id) host_id = "";
    if (host_id[0]) {
        if (!hosts_find_by_id(host_id)) return false;
        if (strlen(host_id) >= sizeof(g_app.active_host_id)) return false;
    }
    if (strcmp(g_app.active_host_id, host_id) == 0) return true;
    char prev[sizeof(g_app.active_host_id)];
    snprintf(prev, sizeof(prev), "%s", g_app.active_host_id);
    snprintf(g_app.active_host_id, sizeof(g_app.active_host_id), "%s", host_id);
    if (!device_save()) {
        snprintf(g_app.active_host_id, sizeof(g_app.active_host_id), "%s", prev);
        return false;
    }
    return true;
}

/* ---- Paired hosts ---- */

void hosts_generate_token(char out[HOST_TOKEN_LEN])
{
    uint8_t raw[16];
    hal_random_bytes(raw, sizeof(raw));
    for (int i = 0; i < 16; i++) {
        snprintf(out + i * 2, 3, "%02x", raw[i]);
    }
    out[32] = '\0';
}

void hosts_generate_totp_key(char out[HOST_TOTP_KEY_LEN])
{
    uint8_t raw[32];
    hal_random_bytes(raw, sizeof(raw));
    for (int i = 0; i < 32; i++) {
        snprintf(out + i * 2, 3, "%02x", raw[i]);
    }
    out[64] = '\0';
}

paired_host_t *hosts_find_by_id(const char *host_id)
{
    if (!host_id) return NULL;
    for (uint32_t i = 0; i < g_app.host_count; i++) {
        if (strcmp(g_app.hosts[i].host_id, host_id) == 0)
            return &g_app.hosts[i];
    }
    return NULL;
}

paired_host_t *hosts_add(const char *host_id, const char *host_name,
                         char out_token[HOST_TOKEN_LEN])
{
    if (!valid_host_id(host_id)) return NULL;
    if (!device_valid_name(host_name, MAX_NAME_LEN - 1)) return NULL;

    paired_host_t *h = hosts_find_by_id(host_id);
    if (!h) {
        if (g_app.host_count >= MAX_PAIRED_HOSTS) return NULL;
        h = &g_app.hosts[g_app.host_count++];
        memset(h, 0, sizeof(*h));
        snprintf(h->host_id, sizeof(h->host_id), "%s", host_id);
    }
    snprintf(h->host_name, sizeof(h->host_name), "%s", host_name);
    hosts_generate_token(h->token);
    hosts_generate_totp_key(h->totp_key);
    h->paired_at = hal_time_now();
    if (out_token) snprintf(out_token, HOST_TOKEN_LEN, "%s", h->token);
    return h;
}

bool hosts_remove(const char *host_id)
{
    for (uint32_t i = 0; i < g_app.host_count; i++) {
        if (strcmp(g_app.hosts[i].host_id, host_id) == 0) {
            for (uint32_t j = i; j + 1 < g_app.host_count; j++)
                g_app.hosts[j] = g_app.hosts[j + 1];
            g_app.host_count--;
            memset(&g_app.hosts[g_app.host_count], 0, sizeof(paired_host_t));
            return true;
        }
    }
    return false;
}

bool hosts_save(void)
{
    if (s_hosts_file_corrupt) return false;
    size_t cap = 512;
    for (uint32_t i = 0; i < g_app.host_count; i++)
        cap += strlen(g_app.hosts[i].host_id) +
               strlen(g_app.hosts[i].host_name) +
               strlen(g_app.hosts[i].token) +
               strlen(g_app.hosts[i].totp_key) + 160;
    char *buf = malloc(cap);
    if (!buf) {
        g_app.storage_error = true;
        return false;
    }
    size_t pos = 0;
    pos += (size_t)snprintf(buf + pos, cap - pos, "[\n");
    for (uint32_t i = 0; i < g_app.host_count; i++) {
        paired_host_t *h = &g_app.hosts[i];
        pos += (size_t)snprintf(buf + pos, cap - pos,
                "  {\"id\":\"%s\",\"name\":\"%s\",\"token\":\"%s\","
                "\"totp_key\":\"%s\",\"paired\":%lld}%s\n",
                h->host_id, h->host_name, h->token, h->totp_key,
                (long long)h->paired_at,
                (i + 1 < g_app.host_count) ? "," : "");
        if (pos + 1 >= cap) break;
    }
    pos += (size_t)snprintf(buf + pos, cap - pos, "]\n");
    bool ok = secure_storage_write(SEC_TIER_DEVICE, HOSTS_FILE, buf, pos);
    secure_storage_free(buf, cap);
    if (!ok) g_app.storage_error = true;
    return ok;
}

typedef struct {
    bool have_id;
    bool have_name;
    bool have_token;
    bool have_totp;
    bool have_paired;
    char id[HOST_ID_LEN];
    char name[MAX_NAME_LEN];
    char token[HOST_TOKEN_LEN];
    char totp_key[HOST_TOTP_KEY_LEN];
    int64_t paired;
} host_record_t;

static bool copy_field_string(const json_flat_field_t *f, char *out,
                              size_t cap, size_t max_len)
{
    if (!f || !out || cap == 0 || f->type != JSON_FLAT_STRING ||
        f->value_len == 0 || f->value_len > max_len || f->value_len >= cap)
        return false;
    memcpy(out, f->value, f->value_len);
    out[f->value_len] = '\0';
    return true;
}

static bool hosts_parse_record_cb(void *ctx, const json_flat_field_t *fields,
                                  size_t field_count)
{
    (void)ctx;
    if (field_count != 5) return false;
    host_record_t rec;
    memset(&rec, 0, sizeof(rec));
    for (size_t i = 0; i < field_count; i++) {
        const json_flat_field_t *f = &fields[i];
        if (f->key_len == 2 && memcmp(f->key, "id", 2) == 0) {
            if (rec.have_id ||
                !copy_field_string(f, rec.id, sizeof(rec.id),
                                   sizeof(rec.id) - 1) ||
                !valid_host_id(rec.id))
                return false;
            rec.have_id = true;
        } else if (f->key_len == 4 && memcmp(f->key, "name", 4) == 0) {
            if (rec.have_name ||
                !copy_field_string(f, rec.name, sizeof(rec.name),
                                   MAX_NAME_LEN - 1) ||
                !device_valid_name(rec.name, MAX_NAME_LEN - 1))
                return false;
            rec.have_name = true;
        } else if (f->key_len == 5 && memcmp(f->key, "token", 5) == 0) {
            if (rec.have_token ||
                !copy_field_string(f, rec.token, sizeof(rec.token),
                                   sizeof(rec.token) - 1) ||
                !valid_token(rec.token))
                return false;
            rec.have_token = true;
        } else if (f->key_len == 8 && memcmp(f->key, "totp_key", 8) == 0) {
            if (rec.have_totp ||
                !copy_field_string(f, rec.totp_key, sizeof(rec.totp_key),
                                   sizeof(rec.totp_key) - 1) ||
                !valid_totp_key(rec.totp_key))
                return false;
            rec.have_totp = true;
        } else if (f->key_len == 6 && memcmp(f->key, "paired", 6) == 0) {
            if (rec.have_paired || !json_flat_to_i64(f, &rec.paired) ||
                rec.paired < 0)
                return false;
            rec.have_paired = true;
        } else {
            return false;
        }
    }
    if (!rec.have_id || !rec.have_name || !rec.have_token ||
        !rec.have_totp || !rec.have_paired)
        return false;
    if (g_app.host_count >= MAX_PAIRED_HOSTS) return false;
    for (uint32_t i = 0; i < g_app.host_count; i++) {
        if (strcmp(g_app.hosts[i].host_id, rec.id) == 0) return false;
    }
    paired_host_t *h = &g_app.hosts[g_app.host_count++];
    memset(h, 0, sizeof(*h));
    snprintf(h->host_id, sizeof(h->host_id), "%s", rec.id);
    snprintf(h->host_name, sizeof(h->host_name), "%s", rec.name);
    snprintf(h->token, sizeof(h->token), "%s", rec.token);
    snprintf(h->totp_key, sizeof(h->totp_key), "%s", rec.totp_key);
    h->paired_at = (time_t)rec.paired;
    return true;
}

void hosts_load(void)
{
    g_app.host_count = 0;
    size_t len = 0;
    bool exists = secure_storage_exists(SEC_TIER_DEVICE, HOSTS_FILE);
    char *buf = secure_storage_read(SEC_TIER_DEVICE, HOSTS_FILE, &len);
    if (!buf) {
        if (exists || g_app.active_host_id[0]) {
            s_hosts_file_corrupt = true;
            g_app.storage_corrupt = true;
            g_app.storage_error = true;
            if (exists)
                app_log("Hosts", "Hosts file unreadable — failing closed");
            else
                app_log("Hosts", "Hosts file missing while active host set — failing closed");
        }
        return;
    }

    bool ok = json_flat_parse_array(buf, len, hosts_parse_record_cb, NULL);
    secure_storage_free(buf, len);
    if (!ok) {
        g_app.host_count = 0;
        s_hosts_file_corrupt = true;
        g_app.storage_corrupt = true;
        g_app.storage_error = true;
        app_log("Hosts", "Hosts file malformed — failing closed");
    }
}
