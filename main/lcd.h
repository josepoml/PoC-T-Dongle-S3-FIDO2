#pragma once
// Everything the user sees. All functions may be called from any task.
#include <stdbool.h>
#include <stdint.h>

typedef enum {
  PIN_SCREEN_NEW,
  PIN_SCREEN_REPEAT,
  PIN_SCREEN_VERIFY,
  PIN_SCREEN_RETRY, // the previous attempt was wrong
} pin_screen_t;

void lcd_init(void);
void lcd_task(void *arg);

// Home screen: last command, site, result
void lcd_show_home(void);
void lcd_show_command(const char *command);
void lcd_show_site(const char *rp_id);
void lcd_show_result(const char *text, bool ok);
void lcd_set_waiting(bool waiting); // blinks the border: "touch me"
void lcd_wink(void);                // blinks for a moment

// `entered` digits are masked, only the one being chosen is visible
void lcd_show_pin(pin_screen_t screen, uint8_t digit, uint8_t entered,
                  bool accepting);
// Full-screen warning with large text. lcd_show_home() dismisses it.
void lcd_show_message(const char *title, const char *text);
