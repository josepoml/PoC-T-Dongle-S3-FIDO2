#include "button.h"
#include "ctap_status.h"
#include "ctaphid.h"
#include "driver/gpio.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define BUTTON_GPIO GPIO_NUM_0
#define POLL_MS 10

void button_init(void) {
  const gpio_config_t config = {
      .pin_bit_mask = 1ULL << BUTTON_GPIO,
      .mode = GPIO_MODE_INPUT,
      .pull_up_en = GPIO_PULLUP_ENABLE,
  };
  ESP_ERROR_CHECK(gpio_config(&config));
}

bool button_is_down(void) { return gpio_get_level(BUTTON_GPIO) == 0; }

uint8_t button_wait_for_touch(uint32_t channel, uint32_t timeout_ms) {
  bool released = false;

  for (uint32_t waited = 0; waited < timeout_ms; waited += POLL_MS) {
    if (!ctaphid_keep_waiting(channel, waited))
      return CTAP_ERR_KEEPALIVE_CANCEL;
    if (!button_is_down())
      released = true;
    else if (released)
      return CTAP_OK;
    vTaskDelay(pdMS_TO_TICKS(POLL_MS));
  }
  return CTAP_ERR_USER_ACTION_TIMEOUT;
}
