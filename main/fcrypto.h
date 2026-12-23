#ifndef FCRYPTO_H
#define FCRYPTO_H
// Thin wrappers over PSA crypto. Functions return true on success.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// ECDSA signature in DER form is never longer than this (P-256)
#define MAX_DER_SIGNATURE 72

bool sha256(const void *data, size_t len, uint8_t out[32]);
bool random_bytes(uint8_t *out, size_t len);

// HMAC-SHA-256 over part_a || part_b (either part may be empty)
bool hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *part_a,
                 size_t part_a_len, const uint8_t *part_b, size_t part_b_len,
                 uint8_t out[32]);

// AES-256-CBC without padding; len must be a multiple of 16
bool aes256_cbc(bool encrypt, const uint8_t key[32], const uint8_t iv[16],
                const uint8_t *in, size_t len, uint8_t *out);

// P-256 keys: priv is 32 bytes, pub is 0x04 || x || y (65 bytes)
bool generate_key_pair(uint8_t priv[32], uint8_t pub[65]);
bool public_key_from_private(const uint8_t priv[32], uint8_t pub[65]);
bool ecdh_shared_x(const uint8_t priv[32], const uint8_t peer_pub[65],
                   uint8_t shared_x[32]);
bool sign_bytes(const uint8_t *bytes, size_t len, const uint8_t priv[32],
                uint8_t der_sig[MAX_DER_SIGNATURE], size_t *der_len);

// Constant-time comparison, and a wipe the compiler cannot optimize away
bool secure_equal(const uint8_t *a, const uint8_t *b, size_t len);
void secure_zero(void *data, size_t len);
#endif
