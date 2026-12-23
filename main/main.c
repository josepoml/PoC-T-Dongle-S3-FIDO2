#include "bootloader_random.h"
#include "button.h"
#include "console.h"
#include "credential.h"
#include "ctap2.h"
#include "ctaphid.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "lcd.h"
#include "psa/crypto.h"
#include "queues.h"
#include "usb.h"
#include "uv.h"
#include <assert.h>
#include <stdlib.h>

static const char *TAG = "fido";

QueueHandle_t rx_queue = NULL;

void app_main(void) {
  // Without a radio the hardware random generator needs this entropy source.
  // It stays on: keys are created at any time. It would conflict with ADC use.
  bootloader_random_enable();

  if (psa_crypto_init() != PSA_SUCCESS || !ctap2_init()) {
    ESP_LOGE(TAG, "crypto initialization failed");
    abort();
  }

  button_init();
  lcd_init();
  xTaskCreate(lcd_task, "lcd", 8192, NULL, 4, NULL);

  // Never erase credentials on our own: the user decides with "wipe"
  esp_err_t storage = cred_store_init();

  rx_queue = xQueueCreate(32, 64); // a full message takes 18 packets
  assert(rx_queue);
  xTaskCreate(ctaphid_task, "ctaphid", 12288, NULL, 5, NULL);
  init_usb();
  xTaskCreate(console_task, "console", 6144, NULL, 4, NULL);

  if (storage != ESP_OK) {
    ESP_LOGE(TAG, "credential storage unreadable: %s. Run \"wipe\" to erase it",
             esp_err_to_name(storage));
    lcd_show_message("Console: wipe", "Storage!");
    return;
  }

  // Holding the lock keeps a press meant for the PIN from approving a request
  if (!uv_pin_is_set() && ctap2_try_lock()) {
    if (!uv_enroll())
      ESP_LOGW(TAG, "no button PIN yet, set it with the console command pin");
    ctap2_unlock();
  }
}
