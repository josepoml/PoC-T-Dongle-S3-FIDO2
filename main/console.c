#include "console.h"
#include "button.h"
#include "client_pin.h"
#include "credential.h"
#include "ctap2.h"
#include "ctap_status.h"
#include "ctaphid.h"
#include "esp_system.h"
#include "fcrypto.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lcd.h"
#include "trace.h"
#include "uv.h"
#include <stdio.h>
#include <string.h>

#define CONFIRM_TIMEOUT_MS 15000

volatile bool trace_enabled;

static void cmd_help(const char *arg);

static void cmd_status(const char *arg) {
  (void)arg;
  printf("Credentials : %d of %d%s\n", cred_count(), MAX_CREDS,
         cred_store_ready() ? "" : " (STORAGE ERROR, run wipe)");
  if (uv_pin_is_set())
    printf("Button PIN  : set, %d retries left\n", uv_retries());
  else
    printf("Button PIN  : not set\n");
  if (client_pin_is_set())
    printf("Browser PIN : set, %d retries left\n", client_pin_retries());
  else
    printf("Browser PIN : not set\n");
  printf("Trace       : %s\n", trace_enabled ? "on" : "off");
  printf("Free memory : %u bytes\n", (unsigned)esp_get_free_heap_size());
}

static void cmd_creds(const char *arg) {
  (void)arg;
  cred_t c;
  int shown = 0;
  for (int i = 0; i < MAX_CREDS; i++) {
    if (!cred_read(i, &c))
      continue;
    printf("%2d. %s | %s | %s | protection %d\n", ++shown,
           c.rp_id[0] ? c.rp_id : "(unknown site)",
           c.user_name[0] ? c.user_name : "(no name)",
           (c.flags & CRED_FLAG_SERVER_SIDE) ? "second factor" : "passkey",
           c.protection ? c.protection : 1);
  }
  secure_zero(&c, sizeof c);
  if (!shown)
    printf("No credentials\n");
}

static void cmd_trace(const char *arg) {
  if (!strcmp(arg, "on") || !strcmp(arg, "off"))
    trace_enabled = !strcmp(arg, "on");
  printf("Packet trace is %s\n", trace_enabled ? "on" : "off");
}

// The console can be driven by any program on the computer, so everything that
// changes security settings also needs the button.
static bool confirm_with_button(const char *question) {
  printf("Press the button on the key to confirm...\n");
  lcd_show_message(question, "Press = yes");
  bool confirmed = button_wait_for_touch(CHANNEL_LOCAL, CONFIRM_TIMEOUT_MS) == CTAP_OK;
  lcd_show_home();
  if (!confirmed)
    printf("Not confirmed, nothing changed\n");
  return confirmed;
}

static bool take_lock(void) {
  if (ctap2_try_lock())
    return true;
  printf("The key is busy, try again\n");
  return false;
}

static void cmd_pin(const char *arg) {
  (void)arg;
  if (!take_lock())
    return;
  printf("Continue on the key\n");
  if (uv_pin_is_set() && uv_verify(CHANNEL_LOCAL) != CTAP_OK)
    printf("Current PIN not verified, nothing changed\n");
  else
    printf("%s\n", uv_enroll() ? "Button PIN saved" : "Button PIN not saved");
  ctap2_unlock();
}

static void cmd_wipe(const char *arg) {
  (void)arg;
  if (!take_lock())
    return;
  if (confirm_with_button("ERASE ALL?")) {
    if (!cred_store_ready()) { // unreadable storage: start from scratch
      bool ok = cred_store_erase() == ESP_OK;
      printf("Storage %s, restarting\n", ok ? "erased" : "could NOT be erased");
      fflush(stdout);
      vTaskDelay(pdMS_TO_TICKS(500));
      esp_restart();
    }
    printf("%s\n", ctap2_factory_reset()
                       ? "Credentials and PINs erased"
                       : "FAILED: some data was not erased");
  }
  ctap2_unlock();
}

static const struct {
  const char *name, *help;
  void (*run)(const char *arg);
} commands[] = {
    {"help", "this list", cmd_help},
    {"status", "PINs, storage and memory", cmd_status},
    {"creds", "stored credentials", cmd_creds},
    {"trace", "on | off: show every packet", cmd_trace},
    {"pin", "set or change the button PIN", cmd_pin},
    {"wipe", "erase everything", cmd_wipe},
};
#define COMMAND_COUNT (sizeof commands / sizeof commands[0])

static void cmd_help(const char *arg) {
  (void)arg;
  for (size_t i = 0; i < COMMAND_COUNT; i++)
    printf("  %-7s %s\n", commands[i].name, commands[i].help);
}

static void run_line(char *line) {
  char *name = strtok(line, " ");
  char *arg = strtok(NULL, " ");
  if (!name)
    return;
  for (size_t i = 0; i < COMMAND_COUNT; i++) {
    if (!strcmp(name, commands[i].name)) {
      commands[i].run(arg ? arg : "");
      return;
    }
  }
  printf("Unknown command \"%s\", try help\n", name);
}

void console_task(void *args) {
  (void)args;
  char line[128];
  size_t len = 0;

  while (1) {
    int c = fgetc(stdin);
    if (c == EOF) { // no data yet
      clearerr(stdin);
      vTaskDelay(pdMS_TO_TICKS(20));
    } else if (c == '\r' || c == '\n') { // Enter pressed
      line[len] = '\0';
      len = 0;
      printf("\n");
      run_line(line);
      printf("> ");
    } else if (c == '\b' || c == 0x7F) { // backspace
      if (len > 0) {
        len--;
        printf("\b \b");
      }
    } else if (c >= ' ' && len < sizeof line - 1) { // still typing
      line[len++] = c;
      putchar(c); // echo
    }
    fflush(stdout);
  }
}
