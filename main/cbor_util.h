#pragma once
// CBOR helpers shared by the CTAP2 command modules.
#include "cbor.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define COSE_ES256 (-7)
#define COSE_ECDH_ES_HKDF_256 (-25) // label CTAP requires on key-agreement keys

// Calls on_field(key, value, req) for every entry of a map with unsigned keys.
// Stops at the first status that is not CTAP_OK and returns it.
typedef uint8_t (*field_fn)(uint64_t key, const CborValue *value, void *req);
uint8_t parse_map_value(const CborValue *map, field_fn on_field, void *req);
uint8_t parse_map(const uint8_t *buf, size_t len, field_fn on_field, void *req);

bool read_text(const CborValue *v, char *out, size_t cap);
// Like read_text, but cuts long text at a UTF-8 character boundary
bool read_text_truncated(const CborValue *v, char *out, size_t cap);
bool read_bytes(const CborValue *v, uint8_t *out, size_t *len, size_t cap);
bool read_hash32(const CborValue *v, uint8_t out[32]);
bool read_uint(const CborValue *v, uint64_t *out);
// COSE_Key map -> 0x04 || x || y
bool read_cose_point(const CborValue *v, uint8_t pub[65]);

// Same, for the value stored under a text key of a map
bool map_text(const CborValue *map, const char *key, char *out, size_t cap);
bool map_bytes(const CborValue *map, const char *key, uint8_t *out, size_t *len,
               size_t cap);
// Leaves *out alone when the key is missing
void map_bool(const CborValue *map, const char *key, bool *out);

CborError kv_int(CborEncoder *map, int64_t key, int64_t val);
CborError kv_bytes(CborEncoder *map, int64_t key, const uint8_t *p, size_t n);
CborError encode_cose_key(CborEncoder *parent, const uint8_t pub[65],
                          int algorithm);
// {"id": id, "type": "public-key"}
CborError encode_descriptor(CborEncoder *parent, const uint8_t *id, size_t len);
