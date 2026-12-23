#include "cbor_util.h"
#include "ctap_status.h"
#include <string.h>

uint8_t parse_map_value(const CborValue *map, field_fn on_field, void *req) {
  CborValue field;
  if (!cbor_value_is_map(map) ||
      cbor_value_enter_container(map, &field) != CborNoError)
    return CTAP_ERR_INVALID_CBOR;

  while (!cbor_value_at_end(&field)) {
    uint64_t key;
    if (!read_uint(&field, &key) ||
        cbor_value_advance_fixed(&field) != CborNoError ||
        cbor_value_at_end(&field))
      return CTAP_ERR_INVALID_CBOR;

    uint8_t status = on_field(key, &field, req);
    if (status != CTAP_OK)
      return status;
    if (cbor_value_advance(&field) != CborNoError) // skip the value
      return CTAP_ERR_INVALID_CBOR;
  }
  return CTAP_OK;
}

uint8_t parse_map(const uint8_t *buf, size_t len, field_fn on_field,
                  void *req) {
  CborParser parser;
  CborValue it;
  if (len == 0)
    return CTAP_ERR_MISSING_PARAMETER;
  if (cbor_parser_init(buf, len, 0, &parser, &it) != CborNoError)
    return CTAP_ERR_INVALID_CBOR;
  return parse_map_value(&it, on_field, req);
}

bool read_text(const CborValue *v, char *out, size_t cap) {
  size_t n = cap - 1;
  if (!cbor_value_is_text_string(v) ||
      cbor_value_copy_text_string(v, out, &n, NULL) != CborNoError)
    return false;
  out[n] = '\0';
  return true;
}

bool read_text_truncated(const CborValue *v, char *out, size_t cap) {
  const char *text = NULL;
  size_t len = 0;
  if (!cbor_value_is_text_string(v) || !cbor_value_is_length_known(v) ||
      cbor_value_get_text_string_chunk(v, &text, &len, NULL) != CborNoError)
    return false;
  if (len > cap - 1) {
    len = cap - 1;
    while (len > 0 && ((uint8_t)text[len] & 0xC0) == 0x80)
      len--; // never cut inside a multi-byte character
  }
  if (len > 0)
    memcpy(out, text, len);
  out[len] = '\0';
  return true;
}

bool read_bytes(const CborValue *v, uint8_t *out, size_t *len, size_t cap) {
  size_t n = 0;
  if (!cbor_value_is_byte_string(v) ||
      cbor_value_calculate_string_length(v, &n) != CborNoError || n > cap)
    return false;
  *len = n;
  return n == 0 || cbor_value_copy_byte_string(v, out, &n, NULL) == CborNoError;
}

bool read_hash32(const CborValue *v, uint8_t out[32]) {
  size_t n = 0;
  return read_bytes(v, out, &n, 32) && n == 32;
}

bool read_uint(const CborValue *v, uint64_t *out) {
  return cbor_value_is_unsigned_integer(v) &&
         cbor_value_get_uint64(v, out) == CborNoError;
}

bool read_cose_point(const CborValue *v, uint8_t pub[65]) {
  CborValue field;
  bool has_x = false, has_y = false;
  if (!cbor_value_is_map(v) ||
      cbor_value_enter_container(v, &field) != CborNoError)
    return false;

  pub[0] = 0x04; // uncompressed point
  while (!cbor_value_at_end(&field)) {
    int64_t key;
    if (!cbor_value_is_integer(&field) ||
        cbor_value_get_int64(&field, &key) != CborNoError ||
        cbor_value_advance_fixed(&field) != CborNoError ||
        cbor_value_at_end(&field))
      return false;
    if (key == -2)
      has_x = read_hash32(&field, pub + 1);
    else if (key == -3)
      has_y = read_hash32(&field, pub + 33);
    if (cbor_value_advance(&field) != CborNoError)
      return false;
  }
  return has_x && has_y;
}

static bool map_find(const CborValue *map, const char *key, CborValue *v) {
  return cbor_value_is_map(map) &&
         cbor_value_map_find_value(map, key, v) == CborNoError &&
         cbor_value_is_valid(v);
}

bool map_text(const CborValue *map, const char *key, char *out, size_t cap) {
  CborValue v;
  return map_find(map, key, &v) && read_text(&v, out, cap);
}

bool map_bytes(const CborValue *map, const char *key, uint8_t *out, size_t *len,
               size_t cap) {
  CborValue v;
  return map_find(map, key, &v) && read_bytes(&v, out, len, cap);
}

void map_bool(const CborValue *map, const char *key, bool *out) {
  CborValue v;
  if (map_find(map, key, &v) && cbor_value_is_boolean(&v))
    cbor_value_get_boolean(&v, out);
}

CborError kv_int(CborEncoder *map, int64_t key, int64_t val) {
  return cbor_encode_int(map, key) | cbor_encode_int(map, val);
}

CborError kv_bytes(CborEncoder *map, int64_t key, const uint8_t *p, size_t n) {
  return cbor_encode_int(map, key) | cbor_encode_byte_string(map, p, n);
}

// {1: 2 (EC2), 3: algorithm, -1: 1 (P-256), -2: x, -3: y}
// Canonical order: positive keys first, then negative keys.
CborError encode_cose_key(CborEncoder *parent, const uint8_t pub[65],
                          int algorithm) {
  CborEncoder map;
  CborError e = cbor_encoder_create_map(parent, &map, 5);
  e |= kv_int(&map, 1, 2);
  e |= kv_int(&map, 3, algorithm);
  e |= kv_int(&map, -1, 1);
  e |= kv_bytes(&map, -2, pub + 1, 32); // pub[0] is the 0x04 marker
  e |= kv_bytes(&map, -3, pub + 33, 32);
  return e | cbor_encoder_close_container(parent, &map);
}

CborError encode_descriptor(CborEncoder *parent, const uint8_t *id,
                            size_t len) {
  CborEncoder map;
  CborError e = cbor_encoder_create_map(parent, &map, 2);
  e |= cbor_encode_text_stringz(&map, "id");
  e |= cbor_encode_byte_string(&map, id, len);
  e |= cbor_encode_text_stringz(&map, "type");
  e |= cbor_encode_text_stringz(&map, "public-key");
  return e | cbor_encoder_close_container(parent, &map);
}
