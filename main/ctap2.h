#pragma once
// CTAP2 layer: handles one message (command byte + CBOR parameters) and replies
// on the USB channel it came from.
#include <stdbool.h>
#include <stdint.h>

#define CTAP_MAX_MESSAGE 1024 // largest request or response

bool ctap2_init(void);

// Returns false without replying when the authenticator is busy with another
// client, the button PIN setup or the console.
bool ctap2_handle(uint32_t channel, const uint8_t *msg, uint16_t len);

// One lock for everything that uses the button, the PINs or the credentials.
// Release it from the task that took it.
bool ctap2_try_lock(void);
void ctap2_unlock(void);

// Erases credentials and both PINs. Call with the lock held.
bool ctap2_factory_reset(void);
