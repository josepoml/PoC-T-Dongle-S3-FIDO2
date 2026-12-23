#include "fcrypto.h"
#include "esp_log.h"
#include "psa/crypto.h"
#include <string.h>

static const char *TAG = "crypto";

#define ALG_ES256 PSA_ALG_ECDSA(PSA_ALG_SHA_256)
#define ALG_HMAC PSA_ALG_HMAC(PSA_ALG_SHA_256)

static bool import_key(psa_key_type_t type, size_t bits, psa_key_usage_t usage,
                       psa_algorithm_t alg, const uint8_t *data, size_t len,
                       psa_key_id_t *key) {
  psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attrs, type);
  psa_set_key_bits(&attrs, bits);
  psa_set_key_usage_flags(&attrs, usage);
  psa_set_key_algorithm(&attrs, alg);
  psa_status_t status = psa_import_key(&attrs, data, len, key);
  if (status != PSA_SUCCESS)
    ESP_LOGE(TAG, "key import failed (%d)", (int)status);
  return status == PSA_SUCCESS;
}

static bool import_ec_key(psa_key_usage_t usage, psa_algorithm_t alg,
                          const uint8_t priv[32], psa_key_id_t *key) {
  return import_key(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256,
                    usage, alg, priv, 32, key);
}

bool sha256(const void *data, size_t len, uint8_t out[32]) {
  size_t n = 0;
  return psa_hash_compute(PSA_ALG_SHA_256, data, len, out, 32, &n) ==
         PSA_SUCCESS;
}

bool random_bytes(uint8_t *out, size_t len) {
  return psa_generate_random(out, len) == PSA_SUCCESS;
}

bool hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *part_a,
                 size_t part_a_len, const uint8_t *part_b, size_t part_b_len,
                 uint8_t out[32]) {
  psa_key_id_t id;
  if (!import_key(PSA_KEY_TYPE_HMAC, key_len * 8, PSA_KEY_USAGE_SIGN_MESSAGE,
                  ALG_HMAC, key, key_len, &id))
    return false;

  psa_mac_operation_t op = PSA_MAC_OPERATION_INIT;
  size_t n = 0;
  bool ok = psa_mac_sign_setup(&op, id, ALG_HMAC) == PSA_SUCCESS &&
            (part_a_len == 0 ||
             psa_mac_update(&op, part_a, part_a_len) == PSA_SUCCESS) &&
            (part_b_len == 0 ||
             psa_mac_update(&op, part_b, part_b_len) == PSA_SUCCESS) &&
            psa_mac_sign_finish(&op, out, 32, &n) == PSA_SUCCESS && n == 32;
  psa_mac_abort(&op); // no-op after a successful finish
  psa_destroy_key(id);
  return ok;
}

bool aes256_cbc(bool encrypt, const uint8_t key[32], const uint8_t iv[16],
                const uint8_t *in, size_t len, uint8_t *out) {
  if (len == 0 || len % 16 != 0)
    return false;

  psa_key_id_t id;
  if (!import_key(PSA_KEY_TYPE_AES, 256,
                  encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT,
                  PSA_ALG_CBC_NO_PADDING, key, 32, &id))
    return false;

  psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
  size_t written = 0, tail = 0;
  psa_status_t status =
      encrypt ? psa_cipher_encrypt_setup(&op, id, PSA_ALG_CBC_NO_PADDING)
              : psa_cipher_decrypt_setup(&op, id, PSA_ALG_CBC_NO_PADDING);
  bool ok = status == PSA_SUCCESS &&
            psa_cipher_set_iv(&op, iv, 16) == PSA_SUCCESS &&
            psa_cipher_update(&op, in, len, out, len, &written) ==
                PSA_SUCCESS &&
            psa_cipher_finish(&op, out + written, len - written, &tail) ==
                PSA_SUCCESS &&
            written + tail == len;
  psa_cipher_abort(&op);
  psa_destroy_key(id);
  return ok;
}

bool generate_key_pair(uint8_t priv[32], uint8_t pub[65]) {
  psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&attrs, 256);
  psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_EXPORT);
  psa_set_key_algorithm(&attrs, ALG_ES256);

  psa_key_id_t key;
  if (psa_generate_key(&attrs, &key) != PSA_SUCCESS) {
    ESP_LOGE(TAG, "key generation failed");
    return false;
  }
  size_t n = 0;
  bool ok = psa_export_key(key, priv, 32, &n) == PSA_SUCCESS && n == 32 &&
            psa_export_public_key(key, pub, 65, &n) == PSA_SUCCESS && n == 65;
  psa_destroy_key(key);
  return ok;
}

bool public_key_from_private(const uint8_t priv[32], uint8_t pub[65]) {
  psa_key_id_t key;
  if (!import_ec_key(PSA_KEY_USAGE_SIGN_HASH, ALG_ES256, priv, &key))
    return false;
  size_t n = 0;
  bool ok = psa_export_public_key(key, pub, 65, &n) == PSA_SUCCESS && n == 65;
  psa_destroy_key(key);
  return ok;
}

bool ecdh_shared_x(const uint8_t priv[32], const uint8_t peer_pub[65],
                   uint8_t shared_x[32]) {
  psa_key_id_t key;
  if (!import_ec_key(PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH, priv, &key))
    return false;
  size_t n = 0;
  // PSA rejects peer points that are not on the curve
  bool ok = psa_raw_key_agreement(PSA_ALG_ECDH, key, peer_pub, 65, shared_x, 32,
                                  &n) == PSA_SUCCESS &&
            n == 32;
  psa_destroy_key(key);
  return ok;
}

// One DER INTEGER from a 32-byte big-endian value: strip leading zeros,
// and prepend 0x00 if the top bit is set (otherwise it would read as negative)
static size_t der_int(uint8_t *out, const uint8_t *in32) {
  size_t skip = 0;
  while (skip < 31 && in32[skip] == 0)
    skip++;
  size_t n = 32 - skip;
  size_t pad = (in32[skip] & 0x80) ? 1 : 0;
  size_t o = 0;
  out[o++] = 0x02;
  out[o++] = (uint8_t)(n + pad);
  if (pad)
    out[o++] = 0x00;
  memcpy(out + o, in32 + skip, n);
  return o + n;
}

// raw r||s (64 bytes) -> DER SEQUENCE { r, s }; output is at most 72 bytes
static size_t ecdsa_raw_to_der(const uint8_t raw[64], uint8_t *out) {
  size_t l = 0;
  l += der_int(out + 2 + l, raw);
  l += der_int(out + 2 + l, raw + 32);
  out[0] = 0x30;
  out[1] = (uint8_t)l; // always < 128, so a one-byte length is enough
  return l + 2;
}

bool sign_bytes(const uint8_t *bytes, size_t len, const uint8_t priv[32],
                uint8_t der_sig[MAX_DER_SIGNATURE], size_t *der_len) {
  uint8_t hash[32], raw[64];
  size_t n = 0;
  psa_key_id_t key;
  if (!sha256(bytes, len, hash) ||
      !import_ec_key(PSA_KEY_USAGE_SIGN_HASH, ALG_ES256, priv, &key))
    return false;
  bool ok = psa_sign_hash(key, ALG_ES256, hash, sizeof hash, raw, sizeof raw,
                          &n) == PSA_SUCCESS;
  psa_destroy_key(key);
  if (!ok) {
    ESP_LOGE(TAG, "signing failed");
    return false;
  }
  *der_len = ecdsa_raw_to_der(raw, der_sig);
  return true;
}

bool secure_equal(const uint8_t *a, const uint8_t *b, size_t len) {
  volatile uint8_t diff = 0;
  for (size_t i = 0; i < len; i++)
    diff |= a[i] ^ b[i];
  return diff == 0;
}

void secure_zero(void *data, size_t len) {
  volatile uint8_t *p = data;
  while (len--)
    *p++ = 0;
}
