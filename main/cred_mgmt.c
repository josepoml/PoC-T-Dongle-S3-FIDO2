#include "cred_mgmt.h"
#include "cbor_util.h"
#include "client_pin.h"
#include "credential.h"
#include "ctap_status.h"
#include "esp_timer.h"
#include "fcrypto.h"
#include <string.h>

#define ENUMERATION_TIMEOUT_US (30 * 1000000LL)

enum {
  SUB_GET_METADATA = 0x01,
  SUB_RPS_BEGIN = 0x02,
  SUB_RPS_NEXT = 0x03,
  SUB_CREDS_BEGIN = 0x04,
  SUB_CREDS_NEXT = 0x05,
  SUB_DELETE = 0x06,
  SUB_UPDATE_USER = 0x07,
};

typedef struct {
  uint64_t subcommand, protocol;
  const uint8_t *params; // raw CBOR: the signature covers these exact bytes
  size_t params_len;
  uint8_t auth[32];
  size_t auth_len;
  uint8_t rp_hash[32];
  uint8_t cred_id[CRED_ID_LEN];
  char user_name[CRED_NAME_LEN], display_name[CRED_NAME_LEN];
  bool has_subcommand, has_protocol, has_auth, has_rp_hash, has_cred, ours,
      has_user;
} cred_mgmt_req_t;

// The enumeration in progress. `next_subcommand` says which one it is.
static struct {
  uint8_t slots[MAX_CREDS];
  int count, next;
  uint8_t next_subcommand;
  int64_t last_used;
} enumeration;

void cred_mgmt_abort(void) { enumeration.next_subcommand = 0; }

static uint8_t on_param(uint64_t key, const CborValue *v, void *arg) {
  cred_mgmt_req_t *r = arg;
  CborValue field;
  size_t len = 0;

  switch (key) {
  case 0x01:
    r->has_rp_hash = read_hash32(v, r->rp_hash);
    return r->has_rp_hash ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
  case 0x02:
    // An id with another length is valid CBOR, it just cannot be ours
    r->has_cred = cbor_value_is_map(v);
    r->ours = map_bytes(v, "id", r->cred_id, &len, CRED_ID_LEN) &&
              len == CRED_ID_LEN;
    return r->has_cred ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
  case 0x03:
    if (!cbor_value_is_map(v))
      return CTAP_ERR_INVALID_CBOR;
    r->has_user = true;
    if (cbor_value_map_find_value(v, "name", &field) == CborNoError)
      read_text_truncated(&field, r->user_name, sizeof r->user_name);
    if (cbor_value_map_find_value(v, "displayName", &field) == CborNoError)
      read_text_truncated(&field, r->display_name, sizeof r->display_name);
    return CTAP_OK;
  default:
    return CTAP_OK;
  }
}

static uint8_t on_field(uint64_t key, const CborValue *v, void *arg) {
  cred_mgmt_req_t *r = arg;
  CborValue end = *v;

  switch (key) {
  case 0x01:
    r->has_subcommand = read_uint(v, &r->subcommand);
    return r->has_subcommand ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
  case 0x02:
    if (cbor_value_advance(&end) != CborNoError)
      return CTAP_ERR_INVALID_CBOR;
    r->params = cbor_value_get_next_byte(v);
    r->params_len = cbor_value_get_next_byte(&end) - r->params;
    return parse_map_value(v, on_param, r);
  case 0x03:
    r->has_protocol = read_uint(v, &r->protocol);
    return r->has_protocol ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
  case 0x04:
    r->has_auth = read_bytes(v, r->auth, &r->auth_len, sizeof r->auth);
    return r->has_auth ? CTAP_OK : CTAP_ERR_INVALID_CBOR;
  default:
    return CTAP_OK;
  }
}

static CborError encode_rp(CborEncoder *map, const cred_t *c) {
  CborEncoder rp;
  CborError e = cbor_encode_uint(map, 0x03);
  e |= cbor_encoder_create_map(map, &rp, 1);
  e |= cbor_encode_text_stringz(&rp, "id");
  // Records from the first firmware version only kept the hash
  e |= cbor_encode_text_stringz(&rp, c->rp_id[0] ? c->rp_id : "unknown");
  e |= cbor_encoder_close_container(map, &rp);
  return e | kv_bytes(map, 0x04, c->rp_id_hash, 32);
}

static CborError encode_credential(CborEncoder *map, const cred_t *c, int total,
                                   const uint8_t pub[65]) {
  CborEncoder user;
  CborError e = cbor_encode_uint(map, 0x06);
  e |= cbor_encoder_create_map(
      map, &user, 1 + (c->user_name[0] != 0) + (c->display_name[0] != 0));
  e |= cbor_encode_text_stringz(&user, "id");
  e |= cbor_encode_byte_string(&user, c->user_id, c->user_id_len);
  if (c->user_name[0]) {
    e |= cbor_encode_text_stringz(&user, "name");
    e |= cbor_encode_text_stringz(&user, c->user_name);
  }
  if (c->display_name[0]) {
    e |= cbor_encode_text_stringz(&user, "displayName");
    e |= cbor_encode_text_stringz(&user, c->display_name);
  }
  e |= cbor_encoder_close_container(map, &user);
  e |= cbor_encode_uint(map, 0x07);
  e |= encode_descriptor(map, c->id, CRED_ID_LEN);
  e |= cbor_encode_uint(map, 0x08);
  e |= encode_cose_key(map, pub, COSE_ES256);
  if (total)
    e |= kv_int(map, 0x09, total);
  return e | kv_int(map, 0x0A, c->protection ? c->protection : 1);
}

// Encodes the current item of the enumeration and moves on. `total` is only
// sent in the first response.
static uint8_t enumeration_next(int total, uint8_t *out, size_t cap,
                                size_t *out_len) {
  CborEncoder enc, map;
  cred_t c;
  uint8_t pub[65];
  CborError e;

  if (!cred_read(enumeration.slots[enumeration.next++], &c))
    return CTAP_ERR_OTHER;
  enumeration.last_used = esp_timer_get_time();

  cbor_encoder_init(&enc, out, cap, 0);
  if (enumeration.next_subcommand == SUB_RPS_NEXT) {
    e = cbor_encoder_create_map(&enc, &map, total ? 3 : 2);
    e |= encode_rp(&map, &c);
    if (total)
      e |= kv_int(&map, 0x05, total);
  } else {
    bool ok = public_key_from_private(c.priv, pub);
    e = ok ? CborNoError : CborErrorInternalError;
    e |= cbor_encoder_create_map(&enc, &map, total ? 5 : 4);
    e |= encode_credential(&map, &c, total, pub);
  }
  secure_zero(&c, sizeof c);
  e |= cbor_encoder_close_container(&enc, &map);
  if (e != CborNoError)
    return CTAP_ERR_OTHER;
  *out_len = cbor_encoder_get_buffer_size(&enc, out);
  return CTAP_OK;
}

// Reduces a list of credentials to one per site
static int keep_one_per_site(uint8_t slots[MAX_CREDS], int count) {
  static uint8_t seen[MAX_CREDS][32];
  int sites = 0;
  cred_t c;
  for (int i = 0; i < count; i++) {
    if (!cred_read(slots[i], &c))
      continue;
    int j = 0;
    while (j < sites && memcmp(seen[j], c.rp_id_hash, 32))
      j++;
    if (j == sites) {
      memcpy(seen[sites], c.rp_id_hash, 32);
      slots[sites++] = slots[i];
    }
  }
  secure_zero(&c, sizeof c);
  return sites;
}

static uint8_t metadata(uint8_t *out, size_t cap, size_t *out_len) {
  CborEncoder enc, map;
  uint8_t slots[MAX_CREDS];
  cbor_encoder_init(&enc, out, cap, 0);
  CborError e = cbor_encoder_create_map(&enc, &map, 2);
  e |= kv_int(&map, 0x01, cred_list(NULL, slots));
  e |= kv_int(&map, 0x02, MAX_CREDS - cred_count());
  e |= cbor_encoder_close_container(&enc, &map);
  if (e != CborNoError)
    return CTAP_ERR_OTHER;
  *out_len = cbor_encoder_get_buffer_size(&enc, out);
  return CTAP_OK;
}

static uint8_t change_credential(const cred_mgmt_req_t *r, int slot,
                                 cred_t *c) {
  if (r->subcommand == SUB_DELETE)
    return cred_delete(slot) ? CTAP_OK : CTAP_ERR_OTHER;
  memcpy(c->user_name, r->user_name, sizeof c->user_name);
  memcpy(c->display_name, r->display_name, sizeof c->display_name);
  return cred_update(slot, c) ? CTAP_OK : CTAP_ERR_KEY_STORE_FULL;
}

uint8_t cred_mgmt_handle(const uint8_t *req, size_t req_len, uint8_t *out,
                         size_t cap, size_t *out_len) {
  static cred_mgmt_req_t r;
  memset(&r, 0, sizeof r);
  uint8_t status = parse_map(req, req_len, on_field, &r);
  if (status != CTAP_OK)
    return status;
  if (!r.has_subcommand)
    return CTAP_ERR_MISSING_PARAMETER;

  // "Next" carries no signature: it relies on the token that started it
  if (r.subcommand == SUB_RPS_NEXT || r.subcommand == SUB_CREDS_NEXT) {
    if (enumeration.next_subcommand != r.subcommand ||
        enumeration.next >= enumeration.count || !pin_token_active() ||
        esp_timer_get_time() - enumeration.last_used > ENUMERATION_TIMEOUT_US) {
      cred_mgmt_abort();
      return CTAP_ERR_NOT_ALLOWED;
    }
    return enumeration_next(0, out, cap, out_len);
  }

  cred_mgmt_abort();
  if (r.subcommand < SUB_GET_METADATA || r.subcommand > SUB_UPDATE_USER)
    return CTAP_ERR_INVALID_SUBCOMMAND;
  if (!r.has_auth || !r.has_protocol)
    return CTAP_ERR_PUAT_REQUIRED;
  if (!pin_protocol_supported(r.protocol))
    return CTAP_ERR_PIN_AUTH_INVALID;

  const bool on_credential =
      r.subcommand == SUB_DELETE || r.subcommand == SUB_UPDATE_USER;
  const uint8_t *site = NULL; // NULL: needs a token valid for every site
  cred_t c;
  int slot = -1;

  if ((r.subcommand == SUB_CREDS_BEGIN && !r.has_rp_hash) ||
      (on_credential && !r.has_cred) ||
      (r.subcommand == SUB_UPDATE_USER && !r.has_user))
    return CTAP_ERR_MISSING_PARAMETER;
  if (r.subcommand == SUB_CREDS_BEGIN)
    site = r.rp_hash;
  if (on_credential && r.ours) {
    slot = cred_find_by_id(r.cred_id, &c);
    if (slot >= 0 && (c.flags & CRED_FLAG_SERVER_SIDE))
      slot = -1; // this command only manages discoverable credentials
    if (slot >= 0)
      site = c.rp_id_hash;
  }

  // Signed message: subcommand || raw parameters
  const bool with_params = r.subcommand == SUB_CREDS_BEGIN || on_credential;
  const uint8_t subcommand = (uint8_t)r.subcommand;
  status = pin_token_verify(r.protocol, PERMISSION_CRED_MGMT, site, &subcommand,
                            1, r.params, with_params ? r.params_len : 0, r.auth,
                            r.auth_len);
  if (status == CTAP_OK && on_credential)
    status =
        slot < 0 ? CTAP_ERR_NO_CREDENTIALS : change_credential(&r, slot, &c);
  secure_zero(&c, sizeof c);
  if (status != CTAP_OK || on_credential)
    return status;

  if (r.subcommand == SUB_GET_METADATA)
    return metadata(out, cap, out_len);

  enumeration.count = cred_list(site, enumeration.slots);
  if (r.subcommand == SUB_RPS_BEGIN)
    enumeration.count = keep_one_per_site(enumeration.slots, enumeration.count);
  if (enumeration.count == 0)
    return CTAP_ERR_NO_CREDENTIALS;
  enumeration.next = 0;
  enumeration.next_subcommand =
      r.subcommand == SUB_RPS_BEGIN ? SUB_RPS_NEXT : SUB_CREDS_NEXT;
  return enumeration_next(enumeration.count, out, cap, out_len);
}
