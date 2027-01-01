/* Desktop simulator fake HID keyboard sink.
 *
 * Records the exact concatenated text passed to hal_hid_type_text() so
 * touch/protocol tests can verify password-manager typing and the
 * no-keyboard path. It does not inject OS keystrokes. The record is wiped by
 * hal_hid_clear_recorded() on vault lock/erase/teardown. */
#include "hal_hid.h"
#include "../crypto.h"
#include <stdlib.h>
#include <string.h>

static bool s_inited;
static bool s_connected = true;
static char s_recorded[HAL_HID_MAX_TYPE_LEN];
static size_t s_recorded_len;
static uint32_t s_send_count;

void hal_hid_init(void)
{
    if (!s_inited) {
        s_inited = true;
        const char *env = getenv("OSM_SIM_HID");
        s_connected = !(env && env[0] == '0');
    }
    hal_hid_clear_recorded();
}

void hal_hid_clear_recorded(void)
{
    crypto_wipe(s_recorded, sizeof(s_recorded));
    s_recorded_len = 0;
    s_send_count = 0;
}

void hal_hid_sim_set_connected(bool connected)
{
    if (!s_inited) hal_hid_init();
    s_connected = connected;
    if (!connected) hal_hid_clear_recorded();
}

bool hal_hid_sim_is_connected(void)
{
    return s_connected;
}

bool hal_hid_available(void)
{
    if (!s_inited) hal_hid_init();
    return s_connected;
}

const char *hal_hid_sink_name(void)
{
    if (!hal_hid_available()) return "none";
    return "simulator";
}

static bool hid_char_supported(unsigned char c)
{
    return (c >= 0x20 && c <= 0x7E) || c == '\n' || c == '\r' || c == '\t';
}

hal_hid_result_t hal_hid_type_text(const char *text)
{
    if (!hal_hid_available()) return HAL_HID_NO_SINK;
    if (!text || !text[0]) return HAL_HID_ERR_EMPTY;
    size_t len = strlen(text);
    if (len > HAL_HID_MAX_TYPE_LEN || s_recorded_len + len >= sizeof(s_recorded))
        return HAL_HID_ERR_TOO_LONG;
    /* Match the firmware US-ASCII keyboard contract: validate the whole
     * string before appending anything so unsupported characters never
     * produce partial output. */
    for (size_t i = 0; i < len; i++) {
        if (!hid_char_supported((unsigned char)text[i]))
            return HAL_HID_ERR_UNSUPPORTED;
    }
    memcpy(s_recorded + s_recorded_len, text, len);
    s_recorded_len += len;
    s_recorded[s_recorded_len] = '\0';
    s_send_count++;
    return HAL_HID_OK;
}

uint32_t hal_hid_sim_send_count(void)
{
    return s_send_count;
}

const char *hal_hid_sim_recorded_text(size_t *out_len)
{
    if (out_len) *out_len = s_recorded_len;
    return s_recorded;
}
