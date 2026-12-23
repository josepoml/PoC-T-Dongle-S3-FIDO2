#include "credential.h"
#include "esp_log.h"
#include "fcrypto.h"
#include "nvs.h"
#include "nvs_flash.h"
#include <stdio.h>
#include <string.h>

static const char *TAG = "credential";

#define FIRST_VERSION_SIZE offsetof(cred_t, flags)
_Static_assert(FIRST_VERSION_SIZE == 145, "stored credential layout changed");

static nvs_handle_t nvs;
static bool ready;

static void slot_key(int slot, char key[8]) {
  snprintf(key, 8, "c%02d", slot % 100);
}

static esp_err_t open_store(void) {
  esp_err_t err = nvs_flash_init();
  if (err == ESP_OK)
    err = nvs_open("fido", NVS_READWRITE, &nvs);
  ready = err == ESP_OK;
  return err;
}

esp_err_t cred_store_init(void) { return open_store(); }

esp_err_t cred_store_erase(void) {
  ready = false;
  nvs_flash_deinit();
  esp_err_t err = nvs_flash_erase();
  return err == ESP_OK ? open_store() : err;
}

bool cred_store_ready(void) { return ready; }

bool cred_read(int slot, cred_t *c) {
  char key[8];
  slot_key(slot, key);
  memset(c, 0, sizeof *c);
  size_t len = sizeof *c;
  return ready && nvs_get_blob(nvs, key, c, &len) == ESP_OK &&
         (len == sizeof *c || len == FIRST_VERSION_SIZE);
}

static esp_err_t slot_write(int slot, const cred_t *c) {
  char key[8];
  slot_key(slot, key);
  esp_err_t err = nvs_set_blob(nvs, key, c, sizeof *c);
  return err == ESP_OK ? nvs_commit(nvs) : err;
}

bool cred_update(int slot, const cred_t *c) {
  return slot_write(slot, c) == ESP_OK;
}

bool cred_delete(int slot) {
  char key[8];
  slot_key(slot, key);
  return nvs_erase_key(nvs, key) == ESP_OK && nvs_commit(nvs) == ESP_OK;
}

bool cred_new(cred_t *c, uint8_t pub[65]) {
  memset(c, 0, sizeof *c);
  c->flags = CRED_FLAG_HMAC_SECRET;
  c->protection = 1;
  return random_bytes(c->id, sizeof c->id) &&
         random_bytes(c->hmac_secret_with_uv, 32) &&
         random_bytes(c->hmac_secret_without_uv, 32) &&
         generate_key_pair(c->priv, pub);
}

esp_err_t cred_save(cred_t *c) {
  int free_slot = -1, same_account = -1;
  uint32_t newest = 0;
  cred_t stored;

  for (int i = 0; i < MAX_CREDS; i++) {
    if (!cred_read(i, &stored)) {
      if (free_slot < 0)
        free_slot = i;
      continue;
    }
    if (stored.created > newest)
      newest = stored.created;
    if (!((stored.flags | c->flags) & CRED_FLAG_SERVER_SIDE) &&
        !memcmp(stored.rp_id_hash, c->rp_id_hash, 32) &&
        stored.user_id_len == c->user_id_len &&
        !memcmp(stored.user_id, c->user_id, c->user_id_len))
      same_account = i;
  }
  secure_zero(&stored, sizeof stored);

  int slot = same_account >= 0 ? same_account : free_slot;
  if (slot < 0)
    return ESP_ERR_NO_MEM; // storage full
  c->created = newest + 1;
  return slot_write(slot, c);
}

int cred_find_by_id(const uint8_t id[CRED_ID_LEN], cred_t *out) {
  for (int i = 0; i < MAX_CREDS; i++)
    if (cred_read(i, out) && !memcmp(out->id, id, CRED_ID_LEN))
      return i;
  return -1;
}

int cred_list(const uint8_t *rp_id_hash, uint8_t slots[MAX_CREDS]) {
  uint32_t created[MAX_CREDS];
  int count = 0;
  cred_t c;

  for (int i = 0; i < MAX_CREDS; i++) {
    if (!cred_read(i, &c) || (c.flags & CRED_FLAG_SERVER_SIDE) ||
        (rp_id_hash && memcmp(c.rp_id_hash, rp_id_hash, 32)))
      continue;
    int at = count++; // insertion sort, newest first
    for (; at > 0 && created[at - 1] < c.created; at--) {
      created[at] = created[at - 1];
      slots[at] = slots[at - 1];
    }
    created[at] = c.created;
    slots[at] = (uint8_t)i;
  }
  secure_zero(&c, sizeof c);
  return count;
}

int cred_count(void) {
  int count = 0;
  cred_t c;
  for (int i = 0; i < MAX_CREDS; i++)
    count += cred_read(i, &c);
  secure_zero(&c, sizeof c);
  return count;
}

bool cred_wipe(void) {
  return nvs_erase_all(nvs) == ESP_OK && nvs_commit(nvs) == ESP_OK;
}

// Truncation defined by spec section 6.8.7: keep the protocol, if any, and the
// end of the name, joined by an ellipsis.
void cred_set_rp_id(cred_t *c, const char *rp_id) {
  const size_t max = CRED_NAME_LEN - 1;
  size_t len = strlen(rp_id);
  memset(c->rp_id, 0, sizeof c->rp_id);
  if (len <= max) {
    memcpy(c->rp_id, rp_id, len);
    return;
  }
  size_t used = 0;
  const char *colon = strchr(rp_id, ':');
  if (colon) {
    size_t protocol_len = colon - rp_id + 1;
    used = protocol_len < max ? protocol_len : max;
    memcpy(c->rp_id, rp_id, used);
  }
  if (max - used < 3)
    return;
  memcpy(c->rp_id + used, "\xE2\x80\xA6", 3);
  used += 3;
  memcpy(c->rp_id + used, rp_id + len - (max - used), max - used);
}

bool counter_next(uint32_t *value) {
  uint32_t v = 0;
  esp_err_t err = nvs_get_u32(nvs, "ctr", &v);
  if (err != ESP_OK && err != ESP_ERR_NVS_NOT_FOUND)
    return false;
  v++;
  if (nvs_set_u32(nvs, "ctr", v) != ESP_OK || nvs_commit(nvs) != ESP_OK) {
    ESP_LOGE(TAG, "could not store the signature counter");
    return false;
  }
  *value = v;
  return true;
}
