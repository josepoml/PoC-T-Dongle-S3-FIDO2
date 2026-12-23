/*
 * CTAP2 commands.
 *
 * Request : | command (1) | CBOR map with small-integer keys |
 * Response: | status  (1) | CBOR map (only when status == 0) |
 */
#include "ctap2.h"
#include "button.h"
#include "cbor_util.h"
#include "client_pin.h"
#include "cred_mgmt.h"
#include "credential.h"
#include "ctap_status.h"
#include "ctaphid.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "fcrypto.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lcd.h"
#include "uv.h"
#include <string.h>

static const char *TAG = "ctap2";

#define UP_TIMEOUT_MS 30000
#define RESET_WINDOW_US (10 * 1000000LL)          // after power-up
#define NEXT_ASSERTION_TIMEOUT_US (30 * 1000000LL)
#define FIRMWARE_VERSION 2
#define ADVERTISED_LIST_LENGTH 20 // what fits in one CTAP_MAX_MESSAGE

static const uint8_t AAGUID[16] = {
    0x7a, 0x31, 0x9c, 0x02, 0x55, 0xe8, 0x4b, 0x10,
    0x9d, 0x6e, 0x21, 0xf4, 0x83, 0xa7, 0x0c, 0x5d, // replace with your own
};

enum {
  CMD_MAKE_CREDENTIAL = 0x01,
  CMD_GET_ASSERTION = 0x02,
  CMD_GET_INFO = 0x04,
  CMD_CLIENT_PIN = 0x06,
  CMD_RESET = 0x07,
  CMD_GET_NEXT_ASSERTION = 0x08,
  CMD_CREDENTIAL_MANAGEMENT = 0x0A,
  CMD_SELECTION = 0x0B,
};

// Authenticator data flags
#define FLAG_UP 0x01 // user present
#define FLAG_UV 0x04 // user verified
#define FLAG_AT 0x40 // attested credential data included
#define FLAG_ED 0x80 // extension data included

static SemaphoreHandle_t lock;

bool ctap2_init(void) {
  lock = xSemaphoreCreateMutex();
  return lock && client_pin_init();
}

bool ctap2_try_lock(void) { return xSemaphoreTake(lock, 0) == pdTRUE; }
void ctap2_unlock(void) { xSemaphoreGive(lock); }

bool ctap2_factory_reset(void) {
  cred_mgmt_abort();
  bool ok = cred_wipe();
  ok = uv_wipe() && ok;
  ok = client_pin_wipe() && ok;
  ESP_LOGW(TAG, "factory reset %s", ok ? "done" : "FAILED");
  return ok;
}

// ---- Request pieces shared by MakeCredential and GetAssertion -------------

typedef struct {
  uint8_t ids[MAX_CREDS][CRED_ID_LEN];
  int count;
  int total; // entries sent, ours or not
} id_list_t;

typedef struct {
  uint8_t auth[32];
  size_t auth_len;
  uint64_t protocol;
  bool has_auth, has_protocol;
} pin_auth_t;

// Reads [{"id": bstr, ...}, ...]. Only ids of CRED_ID_LEN bytes can be ours;
// the others belong to other authenticators.
static bool read_id_list(const CborValue *list, id_list_t *out) {
  CborValue item;
  if (!cbor_value_is_array(list) ||
      cbor_value_enter_container(list, &item) != CborNoError)
    return false;

  while (!cbor_value_at_end(&item)) {
    size_t len = 0;
    out->total++;
    if (out->count < MAX_CREDS &&
        map_bytes(&item, "id", out->ids[out->count], &len, CRED_ID_LEN) &&
        len == CRED_ID_LEN)
      out->count++;
    if (cbor_value_advance(&item) != CborNoError)
      return false;
  }
  return true;
}

static uint8_t read_pin_auth(const CborValue *v, pin_auth_t *out) {
  out->has_auth = read_bytes(v, out->auth, &out->auth_len, sizeof out->auth);
  return out->has_auth ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
}

static uint8_t read_pin_protocol(const CborValue *v, pin_auth_t *out) {
  out->has_protocol = read_uint(v, &out->protocol);
  return out->has_protocol ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
}

static uint8_t touch(uint32_t channel) {
  lcd_set_waiting(true);
  uint8_t status = button_wait_for_touch(channel, UP_TIMEOUT_MS);
  lcd_set_waiting(false);
  return status;
}

// Same, with the status MakeCredential and GetAssertion must report
static uint8_t touch_for_consent(uint32_t channel) {
  uint8_t status = touch(channel);
  return status == CTAP_ERR_USER_ACTION_TIMEOUT ? CTAP_ERR_OPERATION_DENIED
                                                : status;
}

// Checks shared by both commands before anything else happens.
static uint8_t check_pin_auth(uint32_t channel,
                              const pin_auth_t *pin) {
  if (!pin->has_auth)
    return CTAP_OK;
  if (pin->auth_len == 0) { // old platforms asking "is this the key you want?"
    uint8_t status = touch_for_consent(channel);
    if (status != CTAP_OK)
      return status;
    return client_pin_is_set() ? CTAP_ERR_PIN_INVALID : CTAP_ERR_PIN_NOT_SET;
  }
  return pin->has_protocol && pin_protocol_supported(pin->protocol)
             ? CTAP_OK
             : CTAP_ERR_PIN_AUTH_INVALID;
}

// Verifies the user with the token or, if requested, the button PIN. Sets the
// flags that were proven.
static uint8_t verify_user(uint32_t channel, const pin_auth_t *pin,
                           bool uv_requested, uint8_t permission,
                           const uint8_t rp_hash[32],
                           const uint8_t client_hash[32], uint8_t *flags) {
  if (pin->has_auth) {
    uint8_t status =
        pin_token_verify(pin->protocol, permission, rp_hash, client_hash, 32,
                         NULL, 0, pin->auth, pin->auth_len);
    if (status == CTAP_OK) {
      *flags |= FLAG_UV;
      if (pin_token_user_present())
        *flags |= FLAG_UP;
    }
    return status;
  }
  if (!uv_requested)
    return CTAP_OK;

  uint8_t status = uv_verify(channel);
  switch (status) {
  case CTAP_OK:
    *flags |= FLAG_UV | FLAG_UP; // typing the PIN on the button is a gesture
    return CTAP_OK;
  case CTAP_ERR_UV_INVALID:
  case CTAP_ERR_UV_BLOCKED:
    if (client_pin_is_set())
      return CTAP_ERR_PUAT_REQUIRED; // the platform can fall back to that PIN
    return status == CTAP_ERR_UV_BLOCKED ? CTAP_ERR_PIN_BLOCKED
                                         : CTAP_ERR_OPERATION_DENIED;
  case CTAP_ERR_USER_ACTION_TIMEOUT:
    return CTAP_ERR_OPERATION_DENIED;
  default:
    return status;
  }
}

// ---- GetInfo --------------------------------------------------------------

static CborError kv_option(CborEncoder *map, const char *name, bool value) {
  return cbor_encode_text_stringz(map, name) | cbor_encode_boolean(map, value);
}

static uint8_t get_info(uint8_t *out, size_t cap, size_t *out_len) {
  CborEncoder enc, map, sub, alg;
  const bool has_client_pin = client_pin_is_set();
  const bool has_uv = uv_pin_is_set();
  cbor_encoder_init(&enc, out, cap, 0);

  CborError e = cbor_encoder_create_map(&enc, &map, 13);

  e |= cbor_encode_uint(&map, 0x01); // versions
  e |= cbor_encoder_create_array(&map, &sub, 2);
  e |= cbor_encode_text_stringz(&sub, "FIDO_2_0");
  e |= cbor_encode_text_stringz(&sub, "FIDO_2_1");
  e |= cbor_encoder_close_container(&map, &sub);

  e |= cbor_encode_uint(&map, 0x02); // extensions
  e |= cbor_encoder_create_array(&map, &sub, 2);
  e |= cbor_encode_text_stringz(&sub, "credProtect");
  e |= cbor_encode_text_stringz(&sub, "hmac-secret");
  e |= cbor_encoder_close_container(&map, &sub);

  e |= kv_bytes(&map, 0x03, AAGUID, sizeof AAGUID);

  e |= cbor_encode_uint(&map, 0x04); // options, in canonical CBOR order
  e |= cbor_encoder_create_map(&map, &sub, 7);
  e |= kv_option(&sub, "rk", true);
  e |= kv_option(&sub, "up", true);
  e |= kv_option(&sub, "uv", has_uv);
  e |= kv_option(&sub, "credMgmt", true);
  e |= kv_option(&sub, "clientPin", has_client_pin);
  e |= kv_option(&sub, "pinUvAuthToken", true);
  e |= kv_option(&sub, "makeCredUvNotRqd", true);
  e |= cbor_encoder_close_container(&map, &sub);

  e |= kv_int(&map, 0x05, CTAP_MAX_MESSAGE);

  e |= cbor_encode_uint(&map, 0x06); // PIN/UV auth protocols, preferred first
  e |= cbor_encoder_create_array(&map, &sub, 2);
  e |= cbor_encode_uint(&sub, 2);
  e |= cbor_encode_uint(&sub, 1);
  e |= cbor_encoder_close_container(&map, &sub);

  e |= kv_int(&map, 0x07, ADVERTISED_LIST_LENGTH);
  e |= kv_int(&map, 0x08, CRED_ID_LEN);

  e |= cbor_encode_uint(&map, 0x09); // transports
  e |= cbor_encoder_create_array(&map, &sub, 1);
  e |= cbor_encode_text_stringz(&sub, "usb");
  e |= cbor_encoder_close_container(&map, &sub);

  e |= cbor_encode_uint(&map, 0x0A); // algorithms
  e |= cbor_encoder_create_array(&map, &sub, 1);
  e |= cbor_encoder_create_map(&sub, &alg, 2);
  e |= cbor_encode_text_stringz(&alg, "alg");
  e |= cbor_encode_int(&alg, COSE_ES256);
  e |= cbor_encode_text_stringz(&alg, "type");
  e |= cbor_encode_text_stringz(&alg, "public-key");
  e |= cbor_encoder_close_container(&sub, &alg);
  e |= cbor_encoder_close_container(&map, &sub);

  e |= kv_int(&map, 0x0D, CLIENT_PIN_MIN_LENGTH);
  e |= kv_int(&map, 0x0E, FIRMWARE_VERSION);
  e |= kv_int(&map, 0x14, MAX_CREDS - cred_count());

  e |= cbor_encoder_close_container(&enc, &map);
  if (e != CborNoError)
    return CTAP_ERR_OTHER;
  *out_len = cbor_encoder_get_buffer_size(&enc, out);
  return CTAP_OK;
}

// ---- MakeCredential -------------------------------------------------------

typedef struct {
  uint8_t client_hash[32];
  char rp_id[128];
  uint8_t user_id[CRED_USER_ID_MAX];
  size_t user_id_len;
  char user_name[CRED_NAME_LEN], display_name[CRED_NAME_LEN];
  id_list_t exclude;
  pin_auth_t pin;
  uint64_t protection; // credProtect extension, 0 when absent
  bool has_hash, has_rp, has_user, has_algs, es256, has_enterprise;
  bool rk, up, uv, hmac_secret;
} make_cred_req_t;

static bool algs_include_es256(const CborValue *list) {
  CborValue item, alg;
  char type[16];
  int64_t id;

  if (cbor_value_enter_container(list, &item) != CborNoError)
    return false;
  while (!cbor_value_at_end(&item)) {
    if (cbor_value_is_map(&item) &&
        cbor_value_map_find_value(&item, "alg", &alg) == CborNoError &&
        cbor_value_is_integer(&alg) &&
        cbor_value_get_int64(&alg, &id) == CborNoError && id == COSE_ES256 &&
        map_text(&item, "type", type, sizeof type) &&
        !strcmp(type, "public-key"))
      return true;
    if (cbor_value_advance(&item) != CborNoError)
      return false;
  }
  return false;
}

static uint8_t read_user(const CborValue *v, make_cred_req_t *r) {
  CborValue name;
  r->has_user =
      map_bytes(v, "id", r->user_id, &r->user_id_len, sizeof r->user_id);
  if (!r->has_user)
    return CTAP_ERR_INVALID_CBOR;
  if (cbor_value_map_find_value(v, "name", &name) == CborNoError)
    read_text_truncated(&name, r->user_name, sizeof r->user_name);
  if (cbor_value_map_find_value(v, "displayName", &name) == CborNoError)
    read_text_truncated(&name, r->display_name, sizeof r->display_name);
  return CTAP_OK;
}

static uint8_t read_make_cred_extensions(const CborValue *v,
                                         make_cred_req_t *r) {
  CborValue level;
  if (!cbor_value_is_map(v))
    return CTAP_ERR_INVALID_CBOR;
  map_bool(v, "hmac-secret", &r->hmac_secret);
  if (cbor_value_map_find_value(v, "credProtect", &level) == CborNoError &&
      cbor_value_is_valid(&level) &&
      (!read_uint(&level, &r->protection) || r->protection < 1 ||
       r->protection > 3))
    return CTAP_ERR_INVALID_OPTION;
  return CTAP_OK;
}

static uint8_t make_cred_field(uint64_t key, const CborValue *v, void *arg) {
  make_cred_req_t *r = arg;

  switch (key) {
  case 0x01: // clientDataHash
    r->has_hash = read_hash32(v, r->client_hash);
    return r->has_hash ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
  case 0x02: // rp {"id": ...}
    r->has_rp = map_text(v, "id", r->rp_id, sizeof r->rp_id);
    return r->has_rp ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
  case 0x03: // user {"id", "name", "displayName"}
    return read_user(v, r);
  case 0x04: // pubKeyCredParams
    if (!cbor_value_is_array(v))
      return CTAP_ERR_INVALID_CBOR;
    r->has_algs = true;
    r->es256 = algs_include_es256(v);
    return CTAP_OK;
  case 0x05: // excludeList
    return read_id_list(v, &r->exclude) ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
  case 0x06:
    return read_make_cred_extensions(v, r);
  case 0x07: // options
    map_bool(v, "rk", &r->rk);
    map_bool(v, "up", &r->up);
    map_bool(v, "uv", &r->uv);
    return CTAP_OK;
  case 0x08:
    return read_pin_auth(v, &r->pin);
  case 0x09:
    return read_pin_protocol(v, &r->pin);
  case 0x0A: // enterpriseAttestation
    r->has_enterprise = true;
    return CTAP_OK;
  default: // clients send optional fields we ignore
    return CTAP_OK;
  }
}

static bool is_excluded(const make_cred_req_t *r, const uint8_t rp_hash[32],
                        bool verified) {
  bool excluded = false;
  cred_t known;
  for (int i = 0; i < r->exclude.count && !excluded; i++)
    // A level 3 credential must stay hidden until the user is verified
    excluded = cred_find_by_id(r->exclude.ids[i], &known) >= 0 &&
               !memcmp(known.rp_id_hash, rp_hash, 32) &&
               (known.protection < 3 || verified);
  secure_zero(&known, sizeof known);
  return excluded;
}

// rpIdHash(32) | flags(1) | counter(4), returns the length
static size_t put_auth_data_header(uint8_t *out, const uint8_t rp_hash[32],
                                   uint8_t flags, uint32_t counter) {
  memcpy(out, rp_hash, 32);
  out[32] = flags;
  out[33] = counter >> 24;
  out[34] = counter >> 16;
  out[35] = counter >> 8;
  out[36] = counter;
  return 37;
}

// Header | AAGUID(16) | idLen(2) | id | COSE key | [extensions]
static size_t make_cred_auth_data(uint8_t *out, size_t cap,
                                  const make_cred_req_t *r, const cred_t *cred,
                                  const uint8_t pub[65], uint8_t flags,
                                  uint32_t counter) {
  const int extensions = (r->protection != 0) + r->hmac_secret;
  flags |= FLAG_AT | (extensions ? FLAG_ED : 0);
  size_t n = put_auth_data_header(out, cred->rp_id_hash, flags, counter);
  memcpy(out + n, AAGUID, sizeof AAGUID);
  n += sizeof AAGUID;
  out[n++] = 0;
  out[n++] = CRED_ID_LEN;
  memcpy(out + n, cred->id, CRED_ID_LEN);
  n += CRED_ID_LEN;

  CborEncoder enc, map;
  cbor_encoder_init(&enc, out + n, cap - n, 0);
  CborError e = encode_cose_key(&enc, pub, COSE_ES256);
  if (extensions) {
    e |= cbor_encoder_create_map(&enc, &map, extensions);
    if (r->protection) {
      e |= cbor_encode_text_stringz(&map, "credProtect");
      e |= cbor_encode_uint(&map, r->protection);
    }
    if (r->hmac_secret)
      e |= kv_option(&map, "hmac-secret", true);
    e |= cbor_encoder_close_container(&enc, &map);
  }
  return e == CborNoError ? n + cbor_encoder_get_buffer_size(&enc, out + n) : 0;
}

// {1: "packed", 2: authData, 3: {"alg": -7, "sig": <DER>}}  (self attestation)
static uint8_t encode_attestation(uint8_t *out, size_t cap, size_t *out_len,
                                  const uint8_t *auth_data, size_t ad_len,
                                  const uint8_t *sig, size_t sig_len) {
  CborEncoder enc, map, stmt;
  cbor_encoder_init(&enc, out, cap, 0);

  CborError e = cbor_encoder_create_map(&enc, &map, 3);
  e |= cbor_encode_uint(&map, 1);
  e |= cbor_encode_text_stringz(&map, "packed");
  e |= kv_bytes(&map, 2, auth_data, ad_len);
  e |= cbor_encode_uint(&map, 3);
  e |= cbor_encoder_create_map(&map, &stmt, 2);
  e |= cbor_encode_text_stringz(&stmt, "alg");
  e |= cbor_encode_int(&stmt, COSE_ES256);
  e |= cbor_encode_text_stringz(&stmt, "sig");
  e |= cbor_encode_byte_string(&stmt, sig, sig_len);
  e |= cbor_encoder_close_container(&map, &stmt);
  e |= cbor_encoder_close_container(&enc, &map);
  if (e != CborNoError)
    return CTAP_ERR_OTHER;
  *out_len = cbor_encoder_get_buffer_size(&enc, out);
  return CTAP_OK;
}

static uint8_t create_credential(const make_cred_req_t *r,
                                 const uint8_t rp_hash[32], uint8_t flags,
                                 uint8_t *out, size_t cap, size_t *out_len) {
  static uint8_t signed_data[288]; // authData || clientDataHash
  uint8_t pub[65], sig[MAX_DER_SIGNATURE];
  size_t sig_len = 0;
  uint32_t counter;
  cred_t cred;
  uint8_t status = CTAP_ERR_OTHER;

  if (cred_new(&cred, pub)) {
    memcpy(cred.rp_id_hash, rp_hash, 32);
    cred_set_rp_id(&cred, r->rp_id);
    cred.user_id_len = (uint8_t)r->user_id_len;
    memcpy(cred.user_id, r->user_id, r->user_id_len);
    memcpy(cred.user_name, r->user_name, sizeof cred.user_name);
    memcpy(cred.display_name, r->display_name, sizeof cred.display_name);
    if (r->protection)
      cred.protection = (uint8_t)r->protection;
    if (!r->rk)
      cred.flags |= CRED_FLAG_SERVER_SIDE;

    // Sign first and store last, so a failure leaves no orphan behind
    size_t n = 0;
    if (counter_next(&counter))
      n = make_cred_auth_data(signed_data, sizeof signed_data - 32, r, &cred,
                              pub, flags, counter);
    if (n) {
      memcpy(signed_data + n, r->client_hash, 32);
      if (sign_bytes(signed_data, n + 32, cred.priv, sig, &sig_len))
        status = encode_attestation(out, cap, out_len, signed_data, n, sig,
                                    sig_len);
    }
    if (status == CTAP_OK && cred_save(&cred) != ESP_OK)
      status = CTAP_ERR_KEY_STORE_FULL;
  }
  secure_zero(&cred, sizeof cred);
  return status;
}

static uint8_t make_credential(uint32_t channel, const uint8_t *req,
                               size_t req_len, uint8_t *out, size_t cap,
                               size_t *out_len) {
  static make_cred_req_t r;
  uint8_t rp_hash[32], flags = 0;

  memset(&r, 0, sizeof r);
  r.up = true; // default when options.up is absent
  uint8_t status = parse_map(req, req_len, make_cred_field, &r);
  if (status != CTAP_OK)
    return status;
  if (r.has_rp)
    lcd_show_site(r.rp_id);

  status = check_pin_auth(channel, &r.pin);
  if (status != CTAP_OK)
    return status;
  if (!r.has_hash || !r.has_rp || !r.has_user || !r.has_algs)
    return CTAP_ERR_MISSING_PARAMETER;
  if (!r.es256)
    return CTAP_ERR_UNSUPPORTED_ALGORITHM;
  if (r.pin.has_auth)
    r.uv = false; // the token takes precedence
  if (!r.up || (r.uv && !uv_pin_is_set()))
    return CTAP_ERR_INVALID_OPTION;
  if (r.has_enterprise)
    return CTAP_ERR_INVALID_PARAMETER;
  // A discoverable credential needs the user verified, once any PIN exists
  if (r.rk && !r.uv && !r.pin.has_auth &&
      (client_pin_is_set() || uv_pin_is_set()))
    return client_pin_is_set() ? CTAP_ERR_PUAT_REQUIRED
                               : CTAP_ERR_OPERATION_DENIED;
  if (!sha256(r.rp_id, strlen(r.rp_id), rp_hash))
    return CTAP_ERR_OTHER;

  status = verify_user(channel, &r.pin, r.uv, PERMISSION_MAKE_CREDENTIAL,
                       rp_hash, r.client_hash, &flags);
  if (status != CTAP_OK)
    return status;

  const bool excluded = is_excluded(&r, rp_hash, flags & FLAG_UV);
  // One gesture is enough: skip the touch if the button PIN already proved it
  if (!(flags & FLAG_UP)) {
    status = touch_for_consent(channel);
    // "Already registered" is only revealed after the user reacted
    if (excluded && status != CTAP_ERR_KEEPALIVE_CANCEL)
      return CTAP_ERR_CREDENTIAL_EXCLUDED;
    if (status != CTAP_OK)
      return status;
    flags |= FLAG_UP;
  }
  if (excluded)
    return CTAP_ERR_CREDENTIAL_EXCLUDED;
  pin_token_consume();

  return create_credential(&r, rp_hash, flags, out, cap, out_len);
}

// ---- GetAssertion ---------------------------------------------------------

typedef struct {
  uint8_t peer_pub[65];
  uint8_t salt_enc[64 + 16]; // one or two salts, with IV in protocol two
  uint8_t salt_auth[32];
  size_t salt_enc_len, salt_auth_len;
  uint64_t protocol;
  bool present, has_key, has_salt, has_auth;
} hmac_secret_req_t;

typedef struct {
  char rp_id[128];
  uint8_t client_hash[32];
  id_list_t allow;
  pin_auth_t pin;
  hmac_secret_req_t hmac;
  bool has_rp, has_hash, has_rk;
  bool up, uv;
} get_assert_req_t;

static uint8_t hmac_secret_field(uint64_t key, const CborValue *v, void *arg) {
  hmac_secret_req_t *h = arg;
  bool ok = true;
  switch (key) {
  case 0x01:
    ok = h->has_key = read_cose_point(v, h->peer_pub);
    break;
  case 0x02:
    ok = h->has_salt =
        read_bytes(v, h->salt_enc, &h->salt_enc_len, sizeof h->salt_enc);
    break;
  case 0x03:
    ok = h->has_auth =
        read_bytes(v, h->salt_auth, &h->salt_auth_len, sizeof h->salt_auth);
    break;
  case 0x04:
    ok = read_uint(v, &h->protocol);
    break;
  default:
    break;
  }
  return ok ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
}

static uint8_t get_assert_field(uint64_t key, const CborValue *v, void *arg) {
  get_assert_req_t *r = arg;
  CborValue sub;

  switch (key) {
  case 0x01: // rpId
    r->has_rp = read_text(v, r->rp_id, sizeof r->rp_id);
    return r->has_rp ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
  case 0x02: // clientDataHash
    r->has_hash = read_hash32(v, r->client_hash);
    return r->has_hash ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
  case 0x03: // allowList
    return read_id_list(v, &r->allow) ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
  case 0x04: // extensions
    if (!cbor_value_is_map(v))
      return CTAP_ERR_INVALID_CBOR;
    if (cbor_value_map_find_value(v, "hmac-secret", &sub) == CborNoError &&
        cbor_value_is_valid(&sub)) {
      r->hmac.present = true;
      r->hmac.protocol = 1; // default when omitted
      return parse_map_value(&sub, hmac_secret_field, &r->hmac);
    }
    return CTAP_OK;
  case 0x05: // options
    if (cbor_value_is_map(v) &&
        cbor_value_map_find_value(v, "rk", &sub) == CborNoError)
      r->has_rk = cbor_value_is_valid(&sub);
    map_bool(v, "up", &r->up);
    map_bool(v, "uv", &r->uv);
    return CTAP_OK;
  case 0x06:
    return read_pin_auth(v, &r->pin);
  case 0x07:
    return read_pin_protocol(v, &r->pin);
  default:
    return CTAP_OK;
  }
}

// Credentials matched by the last GetAssertion, for GetNextAssertion.
static struct {
  uint8_t slots[MAX_CREDS];
  int count, next; // next = index GetNextAssertion returns
  uint32_t channel; // only this client may continue
  int64_t last_used;
  uint8_t rp_hash[32];
  uint8_t client_hash[32];
  uint8_t flags;
  // hmac-secret extension: decrypted salts and the key to encrypt the outputs
  uint8_t salts[64 + 16];
  size_t salts_len; // 0 when the extension was not requested
  int hmac_protocol;
  uint8_t shared[SHARED_SECRET_LEN];
} pending;

static void pending_clear(void) { secure_zero(&pending, sizeof pending); }

static uint8_t prepare_hmac_secret(const hmac_secret_req_t *h) {
  if (!h->has_key || !h->has_salt || !h->has_auth)
    return CTAP_ERR_MISSING_PARAMETER;
  if (!pin_protocol_supported(h->protocol) ||
      !pin_protocol_decapsulate(h->protocol, h->peer_pub, pending.shared))
    return CTAP_ERR_INVALID_PARAMETER;
  if (!pin_protocol_verify(h->protocol, pending.shared, h->salt_enc,
                           h->salt_enc_len, NULL, 0, h->salt_auth,
                           h->salt_auth_len))
    return CTAP_ERR_PIN_AUTH_INVALID;
  pending.hmac_protocol = h->protocol;
  if (!pin_protocol_decrypt(h->protocol, pending.shared, h->salt_enc,
                            h->salt_enc_len, pending.salts,
                            &pending.salts_len) ||
      (pending.salts_len != 32 && pending.salts_len != 64))
    return CTAP_ERR_INVALID_PARAMETER;
  return CTAP_OK;
}

// {"hmac-secret": encrypted HMAC(credential secret, salt) for each salt}
static bool encode_hmac_secret(const cred_t *c, uint8_t *out, size_t cap,
                               size_t *len) {
  const uint8_t *secret = (pending.flags & FLAG_UV) ? c->hmac_secret_with_uv
                                                    : c->hmac_secret_without_uv;
  uint8_t plain[64], encrypted[sizeof plain + 16];
  size_t encrypted_len = 0;
  bool ok = true;
  for (size_t i = 0; i < pending.salts_len; i += 32)
    ok = ok && hmac_sha256(secret, 32, pending.salts + i, 32, NULL, 0,
                           plain + i);
  ok = ok && pin_protocol_encrypt(pending.hmac_protocol, pending.shared, plain,
                                  pending.salts_len, encrypted, &encrypted_len);
  secure_zero(plain, sizeof plain);
  if (!ok)
    return false;

  CborEncoder enc, map;
  cbor_encoder_init(&enc, out, cap, 0);
  CborError e = cbor_encoder_create_map(&enc, &map, 1);
  e |= cbor_encode_text_stringz(&map, "hmac-secret");
  e |= cbor_encode_byte_string(&map, encrypted, encrypted_len);
  e |= cbor_encoder_close_container(&enc, &map);
  *len = cbor_encoder_get_buffer_size(&enc, out);
  return e == CborNoError;
}

// {"id", ["name"], ["displayName"]}. Names identify the person, so they are
// only sent after user verification.
static CborError encode_user(CborEncoder *parent, const cred_t *c,
                             bool verified) {
  CborEncoder user;
  const bool name = verified && c->user_name[0];
  const bool display_name = verified && c->display_name[0];
  CborError e = cbor_encoder_create_map(parent, &user, 1 + name + display_name);
  e |= cbor_encode_text_stringz(&user, "id");
  e |= cbor_encode_byte_string(&user, c->user_id, c->user_id_len);
  if (name) {
    e |= cbor_encode_text_stringz(&user, "name");
    e |= cbor_encode_text_stringz(&user, c->user_name);
  }
  if (display_name) {
    e |= cbor_encode_text_stringz(&user, "displayName");
    e |= cbor_encode_text_stringz(&user, c->display_name);
  }
  return e | cbor_encoder_close_container(parent, &user);
}

// {1: descriptor, 2: authData, 3: signature, [4: user], [5: total]}
static uint8_t encode_assertion(const cred_t *c, int total, uint8_t *out,
                                size_t cap, size_t *out_len) {
  uint8_t signed_data[37 + 112 + 32]; // header | extensions | clientDataHash
  uint8_t sig[MAX_DER_SIGNATURE];
  size_t sig_len = 0, ext_len = 0;
  uint32_t counter;
  const bool hmac = pending.salts_len && (c->flags & CRED_FLAG_HMAC_SECRET);

  if (!counter_next(&counter))
    return CTAP_ERR_OTHER;
  size_t n =
      put_auth_data_header(signed_data, pending.rp_hash,
                           pending.flags | (hmac ? FLAG_ED : 0), counter);
  if (hmac && !encode_hmac_secret(c, signed_data + n, 112, &ext_len))
    return CTAP_ERR_OTHER;
  n += ext_len;
  memcpy(signed_data + n, pending.client_hash, 32);
  if (!sign_bytes(signed_data, n + 32, c->priv, sig, &sig_len))
    return CTAP_ERR_OTHER;

  const bool user = !(c->flags & CRED_FLAG_SERVER_SIDE);
  CborEncoder enc, map;
  cbor_encoder_init(&enc, out, cap, 0);
  CborError e = cbor_encoder_create_map(&enc, &map, 3 + user + (total > 1));
  e |= cbor_encode_uint(&map, 1);
  e |= encode_descriptor(&map, c->id, CRED_ID_LEN);
  e |= kv_bytes(&map, 2, signed_data, n);
  e |= kv_bytes(&map, 3, sig, sig_len);
  if (user) {
    e |= cbor_encode_uint(&map, 4);
    e |= encode_user(&map, c, pending.flags & FLAG_UV);
  }
  if (total > 1) // first response only: how many accounts matched
    e |= kv_int(&map, 5, total);
  e |= cbor_encoder_close_container(&enc, &map);
  if (e != CborNoError)
    return CTAP_ERR_OTHER;
  *out_len = cbor_encoder_get_buffer_size(&enc, out);
  return CTAP_OK;
}

static uint8_t next_pending_assertion(int total, uint8_t *out, size_t cap,
                                      size_t *out_len) {
  cred_t c;
  if (!cred_read(pending.slots[pending.next++], &c))
    return CTAP_ERR_OTHER;
  uint8_t status = encode_assertion(&c, total, out, cap, out_len);
  secure_zero(&c, sizeof c);
  pending.last_used = esp_timer_get_time();
  return status;
}

// Fills pending.slots with the credentials this request may use
static void find_credentials(const get_assert_req_t *r,
                             const uint8_t rp_hash[32], bool verified) {
  const bool named = r->allow.total > 0; // an empty list counts as absent
  uint8_t slots[MAX_CREDS];
  int found = 0;
  cred_t c;

  if (named) {
    for (int i = 0; i < r->allow.count; i++) {
      int slot = cred_find_by_id(r->allow.ids[i], &c);
      if (slot >= 0 && !memcmp(c.rp_id_hash, rp_hash, 32))
        slots[found++] = (uint8_t)slot;
    }
  } else {
    found = cred_list(rp_hash, slots);
  }

  pending.count = 0;
  for (int i = 0; i < found; i++) {
    if (!cred_read(slots[i], &c))
      continue;
    // credProtect: 2 = hidden unless named or verified, 3 = always verified
    if (!verified && (c.protection == 3 || (c.protection == 2 && !named)))
      continue;
    pending.slots[pending.count++] = slots[i];
    if (named)
      break; // the site named them, any one will do
  }
  secure_zero(&c, sizeof c);
}

static uint8_t get_assertion(uint32_t channel, const uint8_t *req,
                             size_t req_len, uint8_t *out, size_t cap,
                             size_t *out_len) {
  static get_assert_req_t r;
  uint8_t rp_hash[32], flags = 0;

  memset(&r, 0, sizeof r);
  r.up = true; // default when options.up is absent
  uint8_t status = parse_map(req, req_len, get_assert_field, &r);
  if (status != CTAP_OK)
    return status;
  if (r.has_rp)
    lcd_show_site(r.rp_id);

  status = check_pin_auth(channel, &r.pin);
  if (status != CTAP_OK)
    return status;
  if (!r.has_rp || !r.has_hash)
    return CTAP_ERR_MISSING_PARAMETER;
  if (r.pin.has_auth)
    r.uv = false; // the token takes precedence
  if (r.uv && !uv_pin_is_set())
    return CTAP_ERR_INVALID_OPTION;
  if (r.has_rk || (r.hmac.present && !r.up))
    return CTAP_ERR_UNSUPPORTED_OPTION;
  if (!sha256(r.rp_id, strlen(r.rp_id), rp_hash))
    return CTAP_ERR_OTHER;

  status = verify_user(channel, &r.pin, r.uv, PERMISSION_GET_ASSERTION, rp_hash,
                       r.client_hash, &flags);
  if (status != CTAP_OK)
    return status;

  // Look before asking for a touch: browsers probe silently with up=false
  find_credentials(&r, rp_hash, flags & FLAG_UV);
  if (pending.count == 0)
    return CTAP_ERR_NO_CREDENTIALS;

  if (r.up) {
    if (!(flags & FLAG_UP)) {
      status = touch_for_consent(channel);
      if (status != CTAP_OK)
        return status;
      flags |= FLAG_UP;
    }
    pin_token_consume();
  } else if (r.pin.has_auth) {
    flags &= ~FLAG_UP; // presence was not requested, so do not report it
  }

  pending.channel = channel;
  pending.flags = flags;
  pending.next = 0;
  memcpy(pending.rp_hash, rp_hash, 32);
  memcpy(pending.client_hash, r.client_hash, 32);
  if (r.hmac.present) {
    status = prepare_hmac_secret(&r.hmac);
    if (status != CTAP_OK)
      return status;
  }
  return next_pending_assertion(pending.count, out, cap, out_len);
}

static uint8_t get_next_assertion(uint32_t channel, uint8_t *out,
                                  size_t cap, size_t *out_len) {
  if (pending.next == 0 || pending.next >= pending.count ||
      pending.channel != channel ||
      esp_timer_get_time() - pending.last_used > NEXT_ASSERTION_TIMEOUT_US)
    return CTAP_ERR_NOT_ALLOWED;
  return next_pending_assertion(0, out, cap, out_len);
}

// ---- Reset ----------------------------------------------------------------

static uint8_t reset(uint32_t channel) {
  if (esp_timer_get_time() > RESET_WINDOW_US)
    return CTAP_ERR_NOT_ALLOWED; // replug the key and try again
  lcd_show_message("ERASE ALL?", "Press = yes");
  uint8_t status = button_wait_for_touch(channel, UP_TIMEOUT_MS);
  lcd_show_home();
  if (status != CTAP_OK)
    return status;
  return ctap2_factory_reset() ? CTAP_OK : CTAP_ERR_OTHER;
}

// ---- Dispatch -------------------------------------------------------------

static const char *command_name(uint8_t cmd) {
  switch (cmd) {
  case CMD_MAKE_CREDENTIAL:
    return "MakeCredential";
  case CMD_GET_ASSERTION:
    return "GetAssertion";
  case CMD_GET_INFO:
    return "GetInfo";
  case CMD_CLIENT_PIN:
    return "ClientPIN";
  case CMD_RESET:
    return "Reset";
  case CMD_GET_NEXT_ASSERTION:
    return "GetNextAssertion";
  case CMD_CREDENTIAL_MANAGEMENT:
    return "CredentialMgmt";
  case CMD_SELECTION:
    return "Selection";
  default:
    return "Unknown command";
  }
}

// Short enough for the corner of the LCD
static const char *status_name(uint8_t status) {
  switch (status) {
  case CTAP_OK:
    return "OK";
  case CTAP_ERR_KEEPALIVE_CANCEL:
    return "Cancelled";
  case CTAP_ERR_USER_ACTION_TIMEOUT:
    return "Timeout";
  case CTAP_ERR_OPERATION_DENIED:
    return "Denied";
  case CTAP_ERR_NO_CREDENTIALS:
    return "No key";
  case CTAP_ERR_CREDENTIAL_EXCLUDED:
    return "Exists";
  case CTAP_ERR_KEY_STORE_FULL:
    return "Full";
  case CTAP_ERR_PIN_INVALID:
  case CTAP_ERR_UV_INVALID:
    return "Wrong PIN";
  case CTAP_ERR_PIN_BLOCKED:
  case CTAP_ERR_UV_BLOCKED:
    return "PIN blocked";
  case CTAP_ERR_PIN_AUTH_BLOCKED:
    return "Replug key";
  case CTAP_ERR_PIN_NOT_SET:
    return "No PIN";
  case CTAP_ERR_PUAT_REQUIRED:
    return "Needs PIN";
  case CTAP_ERR_NOT_ALLOWED:
    return "Not allowed";
  default:
    return "Error";
  }
}

static uint8_t run_command(uint32_t channel, uint8_t cmd,
                           const uint8_t *req, size_t req_len, uint8_t *out,
                           size_t cap, size_t *out_len) {
  // Any other command ends a sequence of "next" commands
  if (cmd != CMD_GET_NEXT_ASSERTION)
    pending_clear();
  if (cmd != CMD_CREDENTIAL_MANAGEMENT)
    cred_mgmt_abort();
  if (!cred_store_ready() && cmd != CMD_GET_INFO)
    return CTAP_ERR_OTHER; // see the console: storage needs a wipe

  uint8_t status;
  switch (cmd) {
  case CMD_GET_INFO:
    return get_info(out, cap, out_len);
  case CMD_MAKE_CREDENTIAL:
    return make_credential(channel, req, req_len, out, cap, out_len);
  case CMD_GET_ASSERTION:
    status = get_assertion(channel, req, req_len, out, cap, out_len);
    if (status != CTAP_OK)
      pending_clear();
    return status;
  case CMD_GET_NEXT_ASSERTION:
    status = get_next_assertion(channel, out, cap, out_len);
    if (status != CTAP_OK)
      pending_clear();
    return status;
  case CMD_CLIENT_PIN:
    return client_pin_handle(channel, req, req_len, out, cap, out_len);
  case CMD_CREDENTIAL_MANAGEMENT:
    return cred_mgmt_handle(req, req_len, out, cap, out_len);
  case CMD_RESET:
    return reset(channel);
  case CMD_SELECTION:
    return touch(channel);
  default:
    return CTAP_ERR_INVALID_COMMAND;
  }
}

bool ctap2_handle(uint32_t channel, const uint8_t *msg, uint16_t len) {
  static uint8_t resp[CTAP_MAX_MESSAGE]; // status byte + CBOR body
  size_t body = 0;

  if (!ctap2_try_lock())
    return false;

  if (len < 1) {
    resp[0] = CTAP_ERR_INVALID_LENGTH;
  } else {
    const char *name = command_name(msg[0]);
    int64_t start = esp_timer_get_time();
    lcd_show_command(name);
    resp[0] = run_command(channel, msg[0], msg + 1, len - 1, resp + 1,
                          sizeof resp - 1, &body);
    lcd_show_result(status_name(resp[0]), resp[0] == CTAP_OK);
    ESP_LOGI(TAG, "%s -> 0x%02x %s, %u bytes, %lld ms", name, resp[0], status_name(resp[0]), (unsigned)body,
             (esp_timer_get_time() - start) / 1000);
  }
  ctaphid_respond(channel, resp, resp[0] == CTAP_OK ? 1 + body : 1);
  ctap2_unlock();
  return true;
}
