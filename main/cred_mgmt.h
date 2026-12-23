#pragma once
// authenticatorCredentialManagement (0x0A): lets the browser list, rename and
// delete the discoverable credentials stored here.
#include <stddef.h>
#include <stdint.h>

uint8_t cred_mgmt_handle(const uint8_t *req, size_t req_len, uint8_t *out,
                         size_t cap, size_t *out_len);
// Any other command ends a running enumeration
void cred_mgmt_abort(void);
