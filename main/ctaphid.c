/*
 * CTAPHID transport.
 *
 * USB gives us 64-byte packets. A CTAPHID message is one "init" packet
 * (57 data bytes) followed by "continuation" packets (59 data bytes each):
 *
 *   init: | CID (4) | CMD|0x80 (1) | LEN hi | LEN lo | data (57) |
 *   cont: | CID (4) | SEQ (1)      | data (59)                   |
 *
 * This file reassembles messages, answers INIT and PING itself, and hands
 * CBOR messages to the CTAP2 layer.
 */
#include "ctaphid.h"
#include "class/hid/hid_device.h"
#include "ctap2.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "lcd.h"
#include "queues.h" /* extern QueueHandle_t rx_queue (64-byte items) */
#include "trace.h"
#include <string.h>

static const char *TAG = "ctaphid";

/* ---- Protocol constants ---------------------------------------------- */

#define PACKET_SIZE 64
#define INIT_DATA 57 /* data bytes in an init packet */
#define CONT_DATA 59 /* data bytes in a continuation packet */
#define TYPE_INIT 0x80
#define BROADCAST_CID 0xFFFFFFFFu

#define CMD_PING 0x01
#define CMD_INIT 0x06
#define CMD_WINK 0x08
#define CMD_CBOR 0x10 /* carries a CTAP2 command */
#define CMD_CANCEL 0x11
#define CMD_KEEPALIVE 0x3B
#define CMD_ERROR 0x3F

#define ERR_INVALID_CMD 0x01
#define ERR_INVALID_LEN 0x03
#define ERR_INVALID_SEQ 0x04
#define ERR_MSG_TIMEOUT 0x05
#define ERR_CHANNEL_BUSY 0x06
#define ERR_INVALID_CID 0x0B

#define PROTOCOL_VERSION 2
#define CAP_WINK 0x01 /* we implement CTAPHID_WINK */
#define CAP_CBOR 0x04 /* we implement CTAPHID_CBOR */
#define CAP_NMSG 0x08 /* we do not implement CTAPHID_MSG (U2F) */

#define KEEPALIVE_UP_NEEDED 2 /* status: waiting for the user */
#define KEEPALIVE_MS 100

#define MSG_TIMEOUT_MS 500

static uint32_t be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | p[3];
}

static void put_be32(uint8_t *p, uint32_t v) {
  p[0] = v >> 24;
  p[1] = v >> 16;
  p[2] = v >> 8;
  p[3] = v;
}

/* ---- Sending --------------------------------------------------------- */

static void send_packet(const uint8_t *pkt) {
  for (int i = 0; i < 500; i++) {
    if (tud_hid_n_ready(0) && tud_hid_n_report(0, 0, pkt, PACKET_SIZE))
      return;
    vTaskDelay(1); /* endpoint busy: wait one tick and retry */
  }
  ESP_LOGE(TAG, "send_packet: gave up");
}

static void send_message(uint32_t cid, uint8_t cmd, const uint8_t *data,
                         uint16_t len) {
  if (cmd != CMD_KEEPALIVE) /* ten per second would hide everything else */
    TRACE_PACKET(TAG, "USB out", data, len);
  uint8_t pkt[PACKET_SIZE] = {0};

  put_be32(pkt, cid);
  pkt[4] = cmd | TYPE_INIT;
  pkt[5] = len >> 8;
  pkt[6] = len & 0xFF;
  uint16_t n = len < INIT_DATA ? len : INIT_DATA;
  if (n)
    memcpy(&pkt[7], data, n);
  send_packet(pkt);

  uint8_t seq = 0;
  for (uint16_t off = n; off < len; off += n) {
    memset(pkt, 0, sizeof pkt); /* padding after the last byte must be zero */
    put_be32(pkt, cid);
    pkt[4] = seq++;
    n = (len - off < CONT_DATA) ? (len - off) : CONT_DATA;
    memcpy(&pkt[5], data + off, n);
    send_packet(pkt);
  }
}

static void send_error(uint32_t cid, uint8_t code) {
  send_message(cid, CMD_ERROR, &code, 1);
}

/* ---- Used by the CTAP2 layer ----------------------------------------- */

/* Set when the client sent INIT while its own request was running: that
 * request must end without an answer, and the INIT is handled afterwards. */
static bool resync_requested;
static uint8_t resync_packet[PACKET_SIZE];

static bool is_command(const uint8_t *pkt, uint8_t cmd) {
  return pkt[4] == (cmd | TYPE_INIT);
}

void ctaphid_respond(uint32_t channel, const uint8_t *data, uint16_t len) {
  if (!resync_requested)
    send_message(channel, CMD_CBOR, data, len);
}

static void handle_init(uint32_t cid, const uint8_t *nonce, uint16_t len);

/* Runs while a request waits for the user, so it also drains the queue. */
static bool cancel_requested(uint32_t cid) {
  uint8_t pkt[PACKET_SIZE];

  while (xQueueReceive(rx_queue, pkt, 0) == pdTRUE) {
    uint32_t from = be32(pkt);

    if (from == cid) {
      if (is_command(pkt, CMD_CANCEL))
        return true;
      if (is_command(pkt, CMD_INIT)) {
        memcpy(resync_packet, pkt, sizeof pkt);
        resync_requested = true;
        return true;
      }
    } else if (from == BROADCAST_CID && is_command(pkt, CMD_INIT)) {
      /* new clients may still connect */
      handle_init(from, &pkt[7], ((uint16_t)pkt[5] << 8) | pkt[6]);
    } else if ((pkt[4] & TYPE_INIT) && !is_command(pkt, CMD_CANCEL)) {
      send_error(from, ERR_CHANNEL_BUSY);
    }
  }
  return false;
}

bool ctaphid_keep_waiting(uint32_t channel, uint32_t waited_ms) {
  static const uint8_t status = KEEPALIVE_UP_NEEDED;

  if (channel == CHANNEL_LOCAL)
    return true;
  if (waited_ms % KEEPALIVE_MS == 0)
    send_message(channel, CMD_KEEPALIVE, &status, 1);
  return !cancel_requested(channel);
}

/* ---- Receiving ------------------------------------------------------- */

static uint32_t next_cid = 1;

static void handle_init(uint32_t cid, const uint8_t *nonce, uint16_t len) {
  if (len != 8) {
    send_error(cid, ERR_INVALID_LEN);
    return;
  }

  /* On an existing channel INIT only resynchronizes: the id stays the same */
  uint32_t new_cid = cid;
  if (cid == BROADCAST_CID) {
    new_cid = next_cid++;
    if (next_cid == BROADCAST_CID)
      next_cid = 1; // never hand out 0 or 0xFFFFFFFF
  }

  uint8_t resp[17];
  memcpy(resp, nonce, 8);      // echo so the client knows it is the answer
  put_be32(&resp[8], new_cid); // channel to use from now on
  resp[12] = PROTOCOL_VERSION;
  resp[13] = 1; // device version: major, minor, build
  resp[14] = 0;
  resp[15] = 0;
  resp[16] = CAP_WINK | CAP_CBOR | CAP_NMSG;
  send_message(cid, CMD_INIT, resp, sizeof resp);
}

static struct {
  bool busy; /* true while waiting for continuation packets */
  uint32_t cid;
  uint8_t cmd;
  uint16_t len, got;
  uint8_t next_seq;
  TickType_t last_packet;
  uint8_t buf[CTAP_MAX_MESSAGE];
} rx;

static void dispatch(void) {
  rx.busy = false;

  switch (rx.cmd) {
  case CMD_PING:
    send_message(rx.cid, CMD_PING, rx.buf, rx.len);
    break;
  case CMD_INIT:
    handle_init(rx.cid, rx.buf, rx.len);
    break;
  case CMD_WINK:
    lcd_wink();
    send_message(rx.cid, CMD_WINK, NULL, 0);
    break;
  case CMD_CBOR:
    if (!ctap2_handle(rx.cid, rx.buf, rx.len))
      send_error(rx.cid, ERR_CHANNEL_BUSY);
    break;
  default:
    ESP_LOGW(TAG, "unknown cmd=0x%02x", rx.cmd);
    send_error(rx.cid, ERR_INVALID_CMD);
    break;
  }
}

static void on_initialization_packet(uint32_t cid, const uint8_t *pkt) {
  uint8_t cmd = pkt[4] & 0x7F;
  uint16_t len = ((uint16_t)pkt[5] << 8) | pkt[6];

  TRACE_PACKET(TAG, "USB in", &pkt[7], len < INIT_DATA ? len : INIT_DATA);

  if (cid == BROADCAST_CID) { // only INIT may use the broadcast channel
    if (cmd == CMD_INIT)
      handle_init(cid, &pkt[7], len);
    else
      send_error(cid, ERR_INVALID_CID);
    return;
  }
  if (cmd == CMD_CANCEL)
    return; /* nothing is running, and CANCEL never gets an answer */
  if (rx.busy && cid != rx.cid) {
    send_error(cid, ERR_CHANNEL_BUSY);
    return;
  }
  if (len > CTAP_MAX_MESSAGE) {
    send_error(cid, ERR_INVALID_LEN);
    return;
  }

  // A new message on the same channel replaces an unfinished one.
  rx.cid = cid;
  rx.cmd = cmd;
  rx.len = len;
  rx.next_seq = 0;
  rx.last_packet = xTaskGetTickCount();
  rx.got = len < INIT_DATA ? len : INIT_DATA;
  memcpy(rx.buf, &pkt[7], rx.got);

  rx.busy = rx.got < rx.len;
  if (!rx.busy)
    dispatch();
}

static void on_continuation_packet(uint32_t cid, const uint8_t *pkt) {

  if (!rx.busy)
    return; /* stray packet */
  if (cid != rx.cid) {
    send_error(cid, ERR_CHANNEL_BUSY);
    return;
  }
  if (pkt[4] != rx.next_seq) {
    rx.busy = false;
    send_error(cid, ERR_INVALID_SEQ);
    return;
  }

  uint16_t n = rx.len - rx.got;
  if (n > CONT_DATA)
    n = CONT_DATA;

  TRACE_PACKET(TAG, "USB in (continued)", &pkt[5], n);

  memcpy(&rx.buf[rx.got], &pkt[5], n);
  rx.got += n;
  rx.next_seq++;
  rx.last_packet = xTaskGetTickCount();

  if (rx.got == rx.len)
    dispatch();
}

static void on_packet(const uint8_t *pkt) {
  uint32_t cid = be32(pkt);

  if (cid == 0) {
    send_error(cid, ERR_INVALID_CID);
    return;
  }
  if (pkt[4] & TYPE_INIT) // CMD is not continuation
    on_initialization_packet(cid, pkt);
  else
    on_continuation_packet(cid, pkt);
}

void ctaphid_task(void *arg) {
  (void)arg;
  const TickType_t timeout = pdMS_TO_TICKS(MSG_TIMEOUT_MS);
  uint8_t pkt[PACKET_SIZE];

  for (;;) {
    TickType_t wait = portMAX_DELAY;
    if (rx.busy) {
      TickType_t elapsed = xTaskGetTickCount() - rx.last_packet;
      wait = elapsed < timeout ? timeout - elapsed : 0;
    }

    if (xQueueReceive(rx_queue, pkt, wait) == pdTRUE) {
      on_packet(pkt);
    } else if (rx.busy) {
      rx.busy = false;
      send_error(rx.cid, ERR_MSG_TIMEOUT);
    }

    if (resync_requested) {
      resync_requested = false;
      on_packet(resync_packet);
    }
  }
}
