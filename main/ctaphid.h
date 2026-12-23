#pragma once
/*
 * CTAPHID transport: turns 64-byte USB HID packets into whole messages
 * and back. Knows nothing about CBOR or credentials.
 */

#include <stdbool.h>
#include <stdint.h>

/* Channel 0 is never given to a client, so it marks actions started on the
 * device itself (startup or console). */
#define CHANNEL_LOCAL 0

/* FreeRTOS task: create it once, after rx_queue exists. */
void ctaphid_task(void *arg);

/* Sends the answer to the CTAP2 command being processed. */
void ctaphid_respond(uint32_t channel, const uint8_t *data, uint16_t len);

/* Call it often while waiting for the user: tells the client we are still
 * waiting. Returns false once the client has cancelled. */
bool ctaphid_keep_waiting(uint32_t channel, uint32_t waited_ms);
