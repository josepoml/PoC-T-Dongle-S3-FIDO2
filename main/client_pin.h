#pragma once
// authenticatorClientPIN (0x06): the PIN typed in the browser, the PIN/UV auth
// protocols, and the temporary token that proves the user was verified.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CLIENT_PIN_MIN_LENGTH 4
#define CLIENT_PIN_MAX_RETRIES 8

// Token permissions
#define PERMISSION_MAKE_CREDENTIAL 0x01
#define PERMISSION_GET_ASSERTION 0x02
#define PERMISSION_CRED_MGMT 0x04

#define SHARED_SECRET_LEN 64 // protocol one uses only the first 32 bytes

bool client_pin_init(void); // new key-agreement key and token on each power-up
bool client_pin_is_set(void);
int client_pin_retries(void);
bool client_pin_wipe(void);
uint8_t client_pin_handle(uint32_t channel, const uint8_t *req,
                          size_t req_len, uint8_t *out, size_t cap,
                          size_t *out_len);

// ---- PIN/UV auth protocols one and two ----
bool pin_protocol_supported(uint64_t protocol);
bool pin_protocol_decapsulate(int protocol, const uint8_t peer_pub[65],
                              uint8_t shared[SHARED_SECRET_LEN]);
bool pin_protocol_verify(int protocol, const uint8_t *key, const uint8_t *a,
                         size_t a_len, const uint8_t *b, size_t b_len,
                         const uint8_t *signature, size_t signature_len);
// Protocol two carries a 16-byte IV in front of the ciphertext
bool pin_protocol_encrypt(int protocol, const uint8_t *shared,
                          const uint8_t *plain, size_t len, uint8_t *out,
                          size_t *out_len);
bool pin_protocol_decrypt(int protocol, const uint8_t *shared,
                          const uint8_t *cipher, size_t len, uint8_t *out,
                          size_t *out_len);

// ---- pinUvAuthToken ----
// Checks pinUvAuthParam over a || b, the permission, and the site. For
// make-credential and get-assertion an unbound token becomes bound to rp_hash.
// rp_hash NULL means "every site", which a bound token is not allowed to do.
uint8_t pin_token_verify(uint64_t protocol, uint8_t permission,
                         const uint8_t *rp_hash, const uint8_t *a, size_t a_len,
                         const uint8_t *b, size_t b_len,
                         const uint8_t *signature, size_t signature_len);
bool pin_token_active(void);
bool pin_token_user_present(void);
void pin_token_consume(void); // after a user-presence test
