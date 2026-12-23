#pragma once
// The single user button (GPIO0, active low).
#include <stdbool.h>
#include <stdint.h>

void button_init(void);
bool button_is_down(void);

// Waits for a fresh press: a button that is already held does not count.
// Keeps the client on `channel` informed. Returns a CTAP status.
uint8_t button_wait_for_touch(uint32_t channel, uint32_t timeout_ms);
