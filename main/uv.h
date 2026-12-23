#pragma once
// Built-in user verification: a 4-digit PIN entered with the button. It is
// independent from the client PIN typed in the browser.
#include <stdbool.h>
#include <stdint.h>

#define UV_MAX_RETRIES 8

bool uv_pin_is_set(void);
int uv_retries(void);
bool uv_retries_reset(void);
bool uv_enroll(void); // asks twice; false on timeout, mismatch or storage error
uint8_t uv_verify(uint32_t channel); // returns a CTAP status
bool uv_wipe(void);
