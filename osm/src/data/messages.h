#ifndef MESSAGES_H
#define MESSAGES_H

#include "../app.h"

bool       messages_load(void);
bool       messages_save(void);
message_t *messages_add(uint32_t contact_id, msg_direction_t dir, const char *plaintext);
bool       messages_make_ciphertext(uint32_t contact_id, const char *plaintext,
                                    char *out_b64, size_t out_b64_len);
void       messages_set_ciphertext_hash(message_t *m, const char *ciphertext);
bool       messages_ciphertext_hash_matches(const message_t *m, const char *ciphertext);
bool       messages_delete_by_id(uint32_t id);
void       messages_delete_for_contact(uint32_t contact_id);
uint32_t   messages_count_for_contact(uint32_t contact_id);
message_t *messages_get_latest_for_contact(uint32_t contact_id);

#endif
