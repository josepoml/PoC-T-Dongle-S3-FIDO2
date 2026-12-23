#ifndef CREDENTIAL_H
#define CREDENTIAL_H
// Credential storage: one NVS blob per slot, plus the signature counter.
#include "esp_err.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MAX_CREDS 32
#define CRED_ID_LEN 16
#define CRED_USER_ID_MAX 64
#define CRED_NAME_LEN 33 // 32 bytes of text plus the terminator

#define CRED_FLAG_SERVER_SIDE 0x01 // not discoverable: the site keeps the id
#define CRED_FLAG_HMAC_SECRET 0x02 // hmac_secret_* below hold random values

typedef struct {
  // First firmware version stored only these fields. Never reorder them.
  uint8_t id[CRED_ID_LEN];
  uint8_t rp_id_hash[32];
  uint8_t priv[32];
  uint8_t user_id_len;
  uint8_t user_id[CRED_USER_ID_MAX];
  // Added later. Read as zero from old records, so zero must be a safe value.
  uint8_t flags;
  uint8_t protection; // credProtect level 1..3 (0 = old record, same as 1)
  uint8_t reserved;
  uint32_t created; // creation order, higher is newer
  char rp_id[CRED_NAME_LEN]; // display only, may be truncated
  char user_name[CRED_NAME_LEN];
  char display_name[CRED_NAME_LEN];
  uint8_t hmac_secret_with_uv[32];
  uint8_t hmac_secret_without_uv[32];
} cred_t;

esp_err_t cred_store_init(void);
// Last resort when the storage is unreadable: erases all of NVS
esp_err_t cred_store_erase(void);
bool cred_store_ready(void);

// Fills id, keys and hmac secrets. The caller sets the descriptive fields.
bool cred_new(cred_t *c, uint8_t pub[65]);
// A discoverable credential replaces the previous one for the same site + user
esp_err_t cred_save(cred_t *c);
bool cred_read(int slot, cred_t *c);
bool cred_update(int slot, const cred_t *c);
bool cred_delete(int slot);
int cred_find_by_id(const uint8_t id[CRED_ID_LEN], cred_t *out); // slot or -1
// Discoverable credentials, newest first. rp_id_hash NULL lists every site.
int cred_list(const uint8_t *rp_id_hash, uint8_t slots[MAX_CREDS]);
int cred_count(void);
bool cred_wipe(void);
void cred_set_rp_id(cred_t *c, const char *rp_id);
bool counter_next(uint32_t *value);
#endif
