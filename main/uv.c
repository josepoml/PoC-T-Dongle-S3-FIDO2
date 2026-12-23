#include "uv.h"
#include "button.h"
#include "client_pin.h"
#include "ctap_status.h"
#include "ctaphid.h"
#include "esp_log.h"
#include "fcrypto.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lcd.h"
#include "nvs.h"
#include <string.h>

static const char *TAG = "uv";

#define PIN_LEN 4
#define POLL_MS 10
#define ENTRY_TIMEOUT_MS 60000
#define SHORT_PRESS_MS 30 // anything shorter is contact bounce
#define LONG_PRESS_MS 700
#define ATTEMPTS_PER_REQUEST 3

// Stored in NVS: do not change the layout
typedef struct {
  uint8_t salt[16], hash[32], tries;
} pin_record_t;

static bool load(pin_record_t *record) {
  nvs_handle_t handle;
  size_t len = sizeof *record;
  if (nvs_open("uv", NVS_READONLY, &handle) != ESP_OK)
    return false;
  esp_err_t err = nvs_get_blob(handle, "pin", record, &len);
  nvs_close(handle);
  return err == ESP_OK && len == sizeof *record;
}

static bool save(const pin_record_t *record) {
  nvs_handle_t handle;
  if (nvs_open("uv", NVS_READWRITE, &handle) != ESP_OK)
    return false;
  bool ok = nvs_set_blob(handle, "pin", record, sizeof *record) == ESP_OK &&
            nvs_commit(handle) == ESP_OK;
  nvs_close(handle);
  return ok;
}

static bool hash_pin(const uint8_t salt[16], const uint8_t pin[PIN_LEN],
                     uint8_t out[32]) {
  uint8_t input[16 + PIN_LEN];
  memcpy(input, salt, 16);
  memcpy(input + 16, pin, PIN_LEN);
  bool ok = sha256(input, sizeof input, out);
  secure_zero(input, sizeof input);
  return ok;
}

// Short press: next digit. Long press: accept the digit.
static uint8_t enter_digits(uint32_t channel, pin_screen_t screen,
                            uint8_t pin[PIN_LEN]) {
  int position = 0, held_ms = 0;
  uint8_t digit = 0;
  bool armed = false; // a button held since before the prompt does not count

  lcd_show_pin(screen, digit, position, false);
  for (int elapsed = 0; elapsed < ENTRY_TIMEOUT_MS; elapsed += POLL_MS) {
    if (!ctaphid_keep_waiting(channel, elapsed))
      return CTAP_ERR_KEEPALIVE_CANCEL;

    if (button_is_down()) {
      if (armed) {
        held_ms += POLL_MS;
        if (held_ms == LONG_PRESS_MS) // green border: release to accept
          lcd_show_pin(screen, digit, position, true);
      }
    } else {
      armed = true;
      if (held_ms >= LONG_PRESS_MS) {
        pin[position++] = digit;
        digit = 0;
        if (position == PIN_LEN)
          return CTAP_OK;
      } else if (held_ms >= SHORT_PRESS_MS) {
        digit = (digit + 1) % 10;
      }
      if (held_ms)
        lcd_show_pin(screen, digit, position, false);
      held_ms = 0;
    }
    vTaskDelay(pdMS_TO_TICKS(POLL_MS));
  }
  return CTAP_ERR_USER_ACTION_TIMEOUT;
}

static uint8_t read_pin(uint32_t channel, pin_screen_t screen,
                        uint8_t pin[PIN_LEN]) {
  uint8_t status = enter_digits(channel, screen, pin);
  lcd_show_home(); // on every exit, cancel and timeout included
  return status;
}

bool uv_pin_is_set(void) {
  pin_record_t record;
  return load(&record);
}

int uv_retries(void) {
  pin_record_t record;
  return load(&record) ? record.tries : 0;
}

bool uv_retries_reset(void) {
  pin_record_t record;
  if (!load(&record) || record.tries == UV_MAX_RETRIES)
    return true;
  record.tries = UV_MAX_RETRIES;
  return save(&record);
}

bool uv_enroll(void) {
  uint8_t first[PIN_LEN], second[PIN_LEN];
  pin_record_t record = {.tries = UV_MAX_RETRIES};
  bool ok = false;

  ESP_LOGI(TAG, "setting the button PIN");
  if (read_pin(CHANNEL_LOCAL, PIN_SCREEN_NEW, first) == CTAP_OK &&
      read_pin(CHANNEL_LOCAL, PIN_SCREEN_REPEAT, second) == CTAP_OK) {
    if (!secure_equal(first, second, PIN_LEN))
      lcd_show_result("PINs differ", false);
    else if (random_bytes(record.salt, sizeof record.salt) &&
             hash_pin(record.salt, first, record.hash) && save(&record))
      ok = true;
    else
      ESP_LOGE(TAG, "could not store the button PIN");
  }
  if (ok)
    lcd_show_result("PIN saved", true);
  ESP_LOGI(TAG, "button PIN %s", ok ? "saved" : "not saved");
  secure_zero(first, sizeof first);
  secure_zero(second, sizeof second);
  return ok;
}

uint8_t uv_verify(uint32_t channel) {
  pin_record_t record;
  uint8_t pin[PIN_LEN], hash[32];

  if (!load(&record))
    return CTAP_ERR_NOT_ALLOWED; // no button PIN configured
  // The spec disables both kinds of PIN once the client PIN is exhausted
  if (client_pin_is_set() && client_pin_retries() == 0)
    return CTAP_ERR_UV_BLOCKED;

  for (int attempt = 0; attempt < ATTEMPTS_PER_REQUEST; attempt++) {
    if (record.tries == 0)
      return CTAP_ERR_UV_BLOCKED;

    uint8_t status = read_pin(
        channel, attempt ? PIN_SCREEN_RETRY : PIN_SCREEN_VERIFY, pin);
    if (status != CTAP_OK) {
      secure_zero(pin, sizeof pin);
      return status;
    }

    record.tries--; // save BEFORE checking, so unplugging doesn't help
    bool ok = save(&record) && hash_pin(record.salt, pin, hash);
    secure_zero(pin, sizeof pin);
    if (!ok)
      return CTAP_ERR_OTHER;

    if (secure_equal(hash, record.hash, sizeof hash)) {
      record.tries = UV_MAX_RETRIES;
      return save(&record) ? CTAP_OK : CTAP_ERR_OTHER;
    }
    ESP_LOGW(TAG, "wrong button PIN, %d tries left", record.tries);
  }
  return record.tries ? CTAP_ERR_UV_INVALID : CTAP_ERR_UV_BLOCKED;
}

bool uv_wipe(void) {
  nvs_handle_t handle;
  if (nvs_open("uv", NVS_READWRITE, &handle) != ESP_OK)
    return false;
  bool ok = nvs_erase_all(handle) == ESP_OK && nvs_commit(handle) == ESP_OK;
  nvs_close(handle);
  return ok;
}
