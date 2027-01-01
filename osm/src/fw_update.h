#ifndef FW_UPDATE_H
#define FW_UPDATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FW_UPDATE_HEADER_SIZE 256u
#define FW_UPDATE_PREFIX_SIZE 192u

void fw_update_init(void);
void fw_update_handle_message(int client_idx, const uint8_t *data, size_t len);
void fw_update_handle_stream(int client_idx, const uint8_t *data, size_t len);
void fw_update_on_disconnect(int client_idx);
void fw_update_on_host_removed(const char *host_id);
void fw_update_on_lock(void);
void fw_update_tick(uint32_t now);
bool fw_update_keeps_screen_awake(void);
bool fw_update_is_active(void);
void fw_update_user_approve(void);
void fw_update_user_deny(void);
void fw_update_user_dismiss(void);
/* UI press-binding sequences: a click captured on a prompt/result button is
 * valid only for the request/result that was displayed when it was pressed. */
uint32_t fw_update_prompt_seq(void);
uint32_t fw_update_result_seq(void);
bool fw_update_user_approve_seq(uint32_t seq);
bool fw_update_user_deny_seq(uint32_t seq);
bool fw_update_user_dismiss_seq(uint32_t seq);
bool fw_update_debug_state(char *out, size_t out_len);
const char *fw_update_key_type(void);

#endif /* FW_UPDATE_H */
