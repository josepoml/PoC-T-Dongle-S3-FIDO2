#include "client_pin.h"
#include "cbor_util.h"
#include "ctap_status.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "fcrypto.h"
#include "nvs.h"
#include "uv.h"
#include <string.h>

static const char *TAG = "client_pin";

#define PADDED_PIN_LEN 64
#define PIN_HASH_LEN 16
#define TOKEN_LEN 32
#define MAX_MISMATCHES 3 // in a row, then a power cycle is required

#define TOKEN_FIRST_USE_US (30 * 1000000LL)
#define TOKEN_USER_PRESENT_US (30 * 1000000LL)
#define TOKEN_LIFETIME_US (600 * 1000000LL)

enum {
  SUB_GET_PIN_RETRIES = 0x01,
  SUB_GET_KEY_AGREEMENT = 0x02,
  SUB_SET_PIN = 0x03,
  SUB_CHANGE_PIN = 0x04,
  SUB_GET_PIN_TOKEN = 0x05,
  SUB_GET_TOKEN_USING_UV = 0x06,
  SUB_GET_UV_RETRIES = 0x07,
  SUB_GET_TOKEN_USING_PIN = 0x09,
};

// Stored in NVS. The PIN itself is never kept.
typedef struct {
  uint8_t hash[PIN_HASH_LEN]; // LEFT(SHA-256(PIN), 16)
  uint8_t retries;
} pin_record_t;

static struct {
  uint8_t priv[32], pub[65];
} agreement;

static struct {
  uint8_t value[TOKEN_LEN];
  bool in_use, used_once, user_present, has_rp;
  uint8_t protocol, permissions;
  uint8_t rp_hash[32];
  int64_t issued_at;
} token;

static uint8_t mismatches; // RAM only: cleared by a power cycle

// ---- Storage -------------------------------------------------------------

static bool load(pin_record_t *record) {
  nvs_handle_t handle;
  size_t len = sizeof *record;
  if (nvs_open("clientpin", NVS_READONLY, &handle) != ESP_OK)
    return false;
  esp_err_t err = nvs_get_blob(handle, "pin", record, &len);
  nvs_close(handle);
  return err == ESP_OK && len == sizeof *record;
}

static bool save(const pin_record_t *record) {
  nvs_handle_t handle;
  if (nvs_open("clientpin", NVS_READWRITE, &handle) != ESP_OK)
    return false;
  bool ok = nvs_set_blob(handle, "pin", record, sizeof *record) == ESP_OK &&
            nvs_commit(handle) == ESP_OK;
  nvs_close(handle);
  return ok;
}

bool client_pin_is_set(void) {
  pin_record_t record;
  return load(&record);
}

int client_pin_retries(void) {
  pin_record_t record;
  return load(&record) ? record.retries : CLIENT_PIN_MAX_RETRIES;
}

// ---- Token ---------------------------------------------------------------

static bool token_reset(void) {
  secure_zero(&token, sizeof token);
  return random_bytes(token.value, sizeof token.value);
}

static void token_begin(int protocol, uint8_t permissions,
                        const uint8_t *rp_hash, bool user_present) {
  token.in_use = true;
  token.protocol = (uint8_t)protocol;
  token.permissions = permissions;
  token.user_present = user_present;
  token.issued_at = esp_timer_get_time();
  if (rp_hash) {
    token.has_rp = true;
    memcpy(token.rp_hash, rp_hash, 32);
  }
}

bool pin_token_active(void) {
  if (!token.in_use)
    return false;
  int64_t age = esp_timer_get_time() - token.issued_at;
  if (age > TOKEN_USER_PRESENT_US)
    token.user_present = false;
  if (age > TOKEN_LIFETIME_US ||
      (!token.used_once && age > TOKEN_FIRST_USE_US)) {
    ESP_LOGI(TAG, "token expired");
    token_reset();
    return false;
  }
  return true;
}

bool pin_token_user_present(void) {
  return pin_token_active() && token.user_present;
}

void pin_token_consume(void) {
  token.user_present = false;
  token.permissions = 0;
}

uint8_t pin_token_verify(uint64_t protocol, uint8_t permission,
                         const uint8_t *rp_hash, const uint8_t *a, size_t a_len,
                         const uint8_t *b, size_t b_len,
                         const uint8_t *signature, size_t signature_len) {
  if (!pin_token_active() || protocol != token.protocol ||
      !(token.permissions & permission))
    return CTAP_ERR_PIN_AUTH_INVALID;
  if (token.has_rp && (!rp_hash || memcmp(token.rp_hash, rp_hash, 32)))
    return CTAP_ERR_PIN_AUTH_INVALID;
  if (!pin_protocol_verify(token.protocol, token.value, a, a_len, b, b_len,
                           signature, signature_len))
    return CTAP_ERR_PIN_AUTH_INVALID;

  token.used_once = true;
  if (!token.has_rp && rp_hash && permission != PERMISSION_CRED_MGMT) {
    token.has_rp = true;
    memcpy(token.rp_hash, rp_hash, 32);
  }
  return CTAP_OK;
}

// ---- PIN/UV auth protocols -----------------------------------------------

bool pin_protocol_supported(uint64_t protocol) {
  return protocol == 1 || protocol == 2;
}

// HKDF-SHA-256 with a zero salt and 32 bytes of output (one expand round)
static bool hkdf32(const uint8_t z[32], const char *info, uint8_t out[32]) {
  static const uint8_t zero_salt[32];
  static const uint8_t round = 1;
  uint8_t prk[32];
  bool ok = hmac_sha256(zero_salt, 32, z, 32, NULL, 0, prk) &&
            hmac_sha256(prk, 32, (const uint8_t *)info, strlen(info), &round, 1,
                        out);
  secure_zero(prk, sizeof prk);
  return ok;
}

bool pin_protocol_decapsulate(int protocol, const uint8_t peer_pub[65],
                              uint8_t shared[SHARED_SECRET_LEN]) {
  uint8_t z[32];
  memset(shared, 0, SHARED_SECRET_LEN);
  bool ok = ecdh_shared_x(agreement.priv, peer_pub, z);
  if (ok && protocol == 1)
    ok = sha256(z, sizeof z, shared);
  else if (ok) // HMAC key || AES key
    ok = hkdf32(z, "CTAP2 HMAC key", shared) &&
         hkdf32(z, "CTAP2 AES key", shared + 32);
  secure_zero(z, sizeof z);
  return ok;
}

bool pin_protocol_verify(int protocol, const uint8_t *key, const uint8_t *a,
                         size_t a_len, const uint8_t *b, size_t b_len,
                         const uint8_t *signature, size_t signature_len) {
  uint8_t mac[32];
  size_t expected = protocol == 1 ? 16 : 32;
  return signature_len == expected &&
         hmac_sha256(key, 32, a, a_len, b, b_len, mac) &&
         secure_equal(mac, signature, expected);
}

bool pin_protocol_encrypt(int protocol, const uint8_t *shared,
                          const uint8_t *plain, size_t len, uint8_t *out,
                          size_t *out_len) {
  static const uint8_t zero_iv[16];
  if (protocol == 1) {
    *out_len = len;
    return aes256_cbc(true, shared, zero_iv, plain, len, out);
  }
  *out_len = len + 16;
  return random_bytes(out, 16) &&
         aes256_cbc(true, shared + 32, out, plain, len, out + 16);
}

bool pin_protocol_decrypt(int protocol, const uint8_t *shared,
                          const uint8_t *cipher, size_t len, uint8_t *out,
                          size_t *out_len) {
  static const uint8_t zero_iv[16];
  if (protocol == 1) {
    *out_len = len;
    return aes256_cbc(false, shared, zero_iv, cipher, len, out);
  }
  if (len <= 16)
    return false;
  *out_len = len - 16;
  return aes256_cbc(false, shared + 32, cipher, cipher + 16, len - 16, out);
}

// ---- Command -------------------------------------------------------------

typedef struct {
  uint64_t protocol, subcommand, permissions;
  uint8_t peer_pub[65];
  uint8_t auth[32];
  uint8_t new_pin[PADDED_PIN_LEN + 16]; // encrypted, with IV in protocol two
  uint8_t pin_hash[PIN_HASH_LEN + 16];  // encrypted, same
  size_t auth_len, new_pin_len, pin_hash_len;
  uint8_t rp_hash[32];
  bool has_protocol, has_subcommand, has_key, has_auth, has_new_pin,
      has_pin_hash, has_permissions, has_rp;
} client_pin_req_t;

static uint8_t on_field(uint64_t key, const CborValue *v, void *arg) {
  client_pin_req_t *r = arg;
  char rp_id[128];
  bool ok = true;

  switch (key) {
  case 0x01:
    ok = r->has_protocol = read_uint(v, &r->protocol);
    break;
  case 0x02:
    ok = r->has_subcommand = read_uint(v, &r->subcommand);
    break;
  case 0x03:
    ok = r->has_key = read_cose_point(v, r->peer_pub);
    break;
  case 0x04:
    ok = r->has_auth = read_bytes(v, r->auth, &r->auth_len, sizeof r->auth);
    break;
  case 0x05:
    ok = r->has_new_pin =
        read_bytes(v, r->new_pin, &r->new_pin_len, sizeof r->new_pin);
    break;
  case 0x06:
    ok = r->has_pin_hash =
        read_bytes(v, r->pin_hash, &r->pin_hash_len, sizeof r->pin_hash);
    break;
  case 0x09:
    ok = r->has_permissions = read_uint(v, &r->permissions);
    break;
  case 0x0A:
    ok = r->has_rp = read_text(v, rp_id, sizeof rp_id) &&
                     sha256(rp_id, strlen(rp_id), r->rp_hash);
    break;
  default:
    break;
  }
  return ok ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
}

// Decrypts and stores the new PIN
static uint8_t store_new_pin(const client_pin_req_t *r, const uint8_t *shared) {
  uint8_t padded[PADDED_PIN_LEN + 16];
  size_t len = 0;
  uint8_t status = CTAP_OK;

  if (!pin_protocol_decrypt(r->protocol, shared, r->new_pin, r->new_pin_len,
                            padded, &len)) {
    status = CTAP_ERR_PIN_AUTH_INVALID;
  } else if (len != PADDED_PIN_LEN) {
    status = CTAP_ERR_INVALID_PARAMETER;
  } else {
    while (len > 0 && padded[len - 1] == 0)
      len--;
    int code_points = 0; // count every byte that starts a UTF-8 character
    for (size_t i = 0; i < len; i++)
      code_points += (padded[i] & 0xC0) != 0x80;

    if (code_points < CLIENT_PIN_MIN_LENGTH || len == PADDED_PIN_LEN) {
      status = CTAP_ERR_PIN_POLICY_VIOLATION;
    } else {
      uint8_t hash[32];
      pin_record_t record = {.retries = CLIENT_PIN_MAX_RETRIES};
      if (!sha256(padded, len, hash)) {
        status = CTAP_ERR_OTHER;
      } else {
        memcpy(record.hash, hash, sizeof record.hash);
        status = save(&record) ? CTAP_OK : CTAP_ERR_OTHER;
      }
      secure_zero(hash, sizeof hash);
    }
  }
  secure_zero(padded, sizeof padded);
  return status;
}

// Errors that must be reported before any PIN is looked at
static uint8_t check_pin_usable(void) {
  if (!client_pin_is_set())
    return CTAP_ERR_PIN_NOT_SET;
  if (client_pin_retries() == 0)
    return CTAP_ERR_PIN_BLOCKED;
  if (mismatches >= MAX_MISMATCHES)
    return CTAP_ERR_PIN_AUTH_BLOCKED;
  return CTAP_OK;
}

static uint8_t check_pin(const client_pin_req_t *r, const uint8_t *shared) {
  pin_record_t record;
  uint8_t hash[sizeof r->pin_hash];
  size_t len = 0;

  if (!load(&record))
    return CTAP_ERR_OTHER;
  record.retries--; // save BEFORE checking, so unplugging doesn't help
  if (!save(&record))
    return CTAP_ERR_OTHER;

  bool match = pin_protocol_decrypt(r->protocol, shared, r->pin_hash,
                                    r->pin_hash_len, hash, &len) &&
               len == PIN_HASH_LEN &&
               secure_equal(hash, record.hash, PIN_HASH_LEN);
  secure_zero(hash, sizeof hash);

  if (!match) {
    mismatches++;
    ESP_LOGW(TAG, "wrong client PIN, %d retries left", record.retries);
    if (!generate_key_pair(agreement.priv, agreement.pub))
      return CTAP_ERR_OTHER;
    if (record.retries == 0)
      return CTAP_ERR_PIN_BLOCKED;
    return mismatches >= MAX_MISMATCHES ? CTAP_ERR_PIN_AUTH_BLOCKED
                                        : CTAP_ERR_PIN_INVALID;
  }

  mismatches = 0;
  record.retries = CLIENT_PIN_MAX_RETRIES;
  // A correct client PIN also unblocks the button PIN
  return save(&record) && uv_retries_reset() ? CTAP_OK : CTAP_ERR_OTHER;
}

static uint8_t set_pin(const client_pin_req_t *r) {
  uint8_t shared[SHARED_SECRET_LEN];
  uint8_t status;

  if (!r->has_key || !r->has_auth || !r->has_new_pin)
    return CTAP_ERR_MISSING_PARAMETER;
  if (client_pin_is_set())
    return CTAP_ERR_PIN_AUTH_INVALID;

  if (!pin_protocol_decapsulate(r->protocol, r->peer_pub, shared))
    status = CTAP_ERR_INVALID_PARAMETER;
  else if (!pin_protocol_verify(r->protocol, shared, r->new_pin, r->new_pin_len,
                                NULL, 0, r->auth, r->auth_len))
    status = CTAP_ERR_PIN_AUTH_INVALID;
  else
    status = store_new_pin(r, shared);
  secure_zero(shared, sizeof shared);
  return status;
}

static uint8_t change_pin(const client_pin_req_t *r) {
  uint8_t shared[SHARED_SECRET_LEN];

  if (!r->has_key || !r->has_auth || !r->has_new_pin || !r->has_pin_hash)
    return CTAP_ERR_MISSING_PARAMETER;
  uint8_t status = check_pin_usable();
  if (status != CTAP_OK)
    return status;

  if (!pin_protocol_decapsulate(r->protocol, r->peer_pub, shared))
    status = CTAP_ERR_INVALID_PARAMETER;
  else if (!pin_protocol_verify(r->protocol, shared, r->new_pin, r->new_pin_len,
                                r->pin_hash, r->pin_hash_len, r->auth,
                                r->auth_len))
    status = CTAP_ERR_PIN_AUTH_INVALID;
  else
    status = check_pin(r, shared);

  if (status == CTAP_OK)
    status = store_new_pin(r, shared);
  if (status == CTAP_OK && !token_reset()) // old tokens die with the old PIN
    status = CTAP_ERR_OTHER;
  secure_zero(shared, sizeof shared);
  return status;
}

// Subcommands 0x05, 0x06 and 0x09: verify the user, then issue a token
static uint8_t issue_token(uint32_t channel,
                           const client_pin_req_t *r, uint8_t *encrypted,
                           size_t *encrypted_len) {
  const bool using_uv = r->subcommand == SUB_GET_TOKEN_USING_UV;
  uint8_t permissions = PERMISSION_MAKE_CREDENTIAL | PERMISSION_GET_ASSERTION;
  uint8_t shared[SHARED_SECRET_LEN];

  if (!r->has_key || (!using_uv && !r->has_pin_hash))
    return CTAP_ERR_MISSING_PARAMETER;
  if (r->subcommand == SUB_GET_PIN_TOKEN) {
    if (r->has_permissions || r->has_rp)
      return CTAP_ERR_INVALID_PARAMETER;
  } else {
    const uint8_t supported = PERMISSION_MAKE_CREDENTIAL |
                              PERMISSION_GET_ASSERTION | PERMISSION_CRED_MGMT;
    const uint8_t defined = 0x3F; // the rest are ignored by the spec
    if (!r->has_permissions)
      return CTAP_ERR_MISSING_PARAMETER;
    if (r->permissions == 0)
      return CTAP_ERR_INVALID_PARAMETER;
    if (r->permissions & defined & ~supported)
      return CTAP_ERR_UNAUTHORIZED_PERMISSION;
    permissions = r->permissions & supported;
    // The spec requires a site for make-credential and get-assertion
    if ((permissions & ~PERMISSION_CRED_MGMT) && !r->has_rp)
      return CTAP_ERR_MISSING_PARAMETER;
  }

  uint8_t status = using_uv
                       ? (uv_pin_is_set() ? CTAP_OK : CTAP_ERR_NOT_ALLOWED)
                       : check_pin_usable();
  if (status != CTAP_OK)
    return status;
  if (!pin_protocol_decapsulate(r->protocol, r->peer_pub, shared))
    return CTAP_ERR_INVALID_PARAMETER;

  status = using_uv ? uv_verify(channel) : check_pin(r, shared);
  if (status == CTAP_ERR_USER_ACTION_TIMEOUT)
    status = CTAP_ERR_OPERATION_DENIED;
  if (status == CTAP_OK) {
    if (token_reset() &&
        pin_protocol_encrypt(r->protocol, shared, token.value, TOKEN_LEN,
                             encrypted, encrypted_len))
      // Entering the PIN on the button also proves the user is present
      token_begin(r->protocol, permissions, r->has_rp ? r->rp_hash : NULL,
                  using_uv);
    else
      status = CTAP_ERR_OTHER;
  }
  secure_zero(shared, sizeof shared);
  return status;
}

uint8_t client_pin_handle(uint32_t channel, const uint8_t *req,
                          size_t req_len, uint8_t *out, size_t cap,
                          size_t *out_len) {
  static client_pin_req_t r;
  uint8_t encrypted_token[TOKEN_LEN + 16];
  size_t encrypted_len = 0;

  memset(&r, 0, sizeof r);
  uint8_t status = parse_map(req, req_len, on_field, &r);
  if (status != CTAP_OK)
    return status;
  if (!r.has_subcommand)
    return CTAP_ERR_MISSING_PARAMETER;

  const bool only_counters = r.subcommand == SUB_GET_PIN_RETRIES ||
                             r.subcommand == SUB_GET_UV_RETRIES;
  if (!only_counters) {
    if (!r.has_protocol)
      return CTAP_ERR_MISSING_PARAMETER;
    if (!pin_protocol_supported(r.protocol))
      return CTAP_ERR_INVALID_PARAMETER;
  }

  CborEncoder enc, map;
  cbor_encoder_init(&enc, out, cap, 0);
  CborError e = CborNoError;

  switch (r.subcommand) {
  case SUB_GET_PIN_RETRIES:
    e |= cbor_encoder_create_map(&enc, &map, 2);
    e |= kv_int(&map, 0x03, client_pin_retries());
    e |= cbor_encode_uint(&map, 0x04); // powerCycleState
    e |= cbor_encode_boolean(&map, mismatches >= MAX_MISMATCHES);
    break;
  case SUB_GET_UV_RETRIES:
    e |= cbor_encoder_create_map(&enc, &map, 1);
    e |= kv_int(&map, 0x05, uv_retries());
    break;
  case SUB_GET_KEY_AGREEMENT:
    e |= cbor_encoder_create_map(&enc, &map, 1);
    e |= cbor_encode_uint(&map, 0x01);
    e |= encode_cose_key(&map, agreement.pub, COSE_ECDH_ES_HKDF_256);
    break;
  case SUB_SET_PIN:
    return set_pin(&r); // success has no body
  case SUB_CHANGE_PIN:
    return change_pin(&r);
  case SUB_GET_PIN_TOKEN:
  case SUB_GET_TOKEN_USING_PIN:
  case SUB_GET_TOKEN_USING_UV:
    status = issue_token(channel, &r, encrypted_token, &encrypted_len);
    if (status != CTAP_OK)
      return status;
    e |= cbor_encoder_create_map(&enc, &map, 1);
    e |= kv_bytes(&map, 0x02, encrypted_token, encrypted_len);
    break;
  default:
    return CTAP_ERR_INVALID_SUBCOMMAND;
  }
  e |= cbor_encoder_close_container(&enc, &map);
  if (e != CborNoError)
    return CTAP_ERR_OTHER;
  *out_len = cbor_encoder_get_buffer_size(&enc, out);
  return CTAP_OK;
}

bool client_pin_init(void) {
  mismatches = 0;
  return generate_key_pair(agreement.priv, agreement.pub) && token_reset();
}

bool client_pin_wipe(void) {
  nvs_handle_t handle;
  if (nvs_open("clientpin", NVS_READWRITE, &handle) != ESP_OK)
    return false;
  bool ok = nvs_erase_all(handle) == ESP_OK && nvs_commit(handle) == ESP_OK;
  nvs_close(handle);
  return ok && client_pin_init();
}
