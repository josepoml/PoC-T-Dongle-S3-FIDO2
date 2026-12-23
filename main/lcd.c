#include "lcd.h"
#include "driver/ledc.h"
#include "esp_heap_caps.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_st7735.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lvgl.h"
#include <assert.h>
#include <string.h>

#define LEDC_BACKLIGHT_FREQ 5000
#define LEDC_BACKLIGHT_RES LEDC_TIMER_8_BIT // 0..255
#define LEDC_BACKLIGHT_TIMER LEDC_TIMER_0
#define LEDC_BACKLIGHT_MODE LEDC_LOW_SPEED_MODE
#define LEDC_BACKLIGHT_CHANNEL LEDC_CHANNEL_0
#define LCD_HOST SPI2_HOST
#define PIN_NUM_MOSI 3
#define PIN_NUM_CLK 5
#define PIN_NUM_CS 4
#define PIN_NUM_DC 2
#define PIN_NUM_RST 1
#define PIN_NUM_BCKL 38
#define LCD_WIDTH 160
#define LCD_HEIGHT 80
#define DRAW_BUFFER_LINES 20 // a quarter of the screen at a time

#define LARGE_TEXT_MAX 10 // characters that fit across in the large font

#define BLINK_MS 500
#define WINK_MS 2000

#define COLOR_BACKGROUND 0x000000
#define COLOR_TEXT 0xFFFFFF
#define COLOR_DIM 0x606060
#define COLOR_OK 0x00FF00
#define COLOR_ERROR 0xFF4040

static esp_lcd_panel_handle_t panel;
static SemaphoreHandle_t lvgl_mutex; // LVGL is not thread safe
static lv_timer_t *blink_timer;

static struct {
  lv_obj_t *screen, *usb, *result, *command, *site;
} home;

static struct {
  lv_obj_t *screen, *title, *digit, *entered;
} pin;

static struct {
  lv_obj_t *screen, *title, *text;
} message;

static void lock(void) { xSemaphoreTake(lvgl_mutex, portMAX_DELAY); }
static void unlock(void) { xSemaphoreGive(lvgl_mutex); }

// ---- Hardware -------------------------------------------------------------

static void flush(lv_display_t *display, const lv_area_t *area,
                  uint8_t *pixels) {
  (void)display;
  lv_draw_sw_rgb565_swap(pixels, lv_area_get_size(area));
  esp_lcd_panel_draw_bitmap(panel, area->x1, area->y1, area->x2 + 1,
                            area->y2 + 1, pixels);
}

// The transfer runs in the background: only now may LVGL reuse the buffer
static bool on_transfer_done(esp_lcd_panel_io_handle_t io,
                             esp_lcd_panel_io_event_data_t *data, void *ctx) {
  (void)io, (void)data;
  lv_display_flush_ready(ctx);
  return false;
}

static uint32_t tick_ms(void) {
  return (uint32_t)(esp_timer_get_time() / 1000);
}

static void backlight_init(void) {
  const ledc_timer_config_t timer = {
      .speed_mode = LEDC_BACKLIGHT_MODE,
      .duty_resolution = LEDC_BACKLIGHT_RES,
      .timer_num = LEDC_BACKLIGHT_TIMER,
      .freq_hz = LEDC_BACKLIGHT_FREQ,
      .clk_cfg = LEDC_AUTO_CLK,
  };
  ESP_ERROR_CHECK(ledc_timer_config(&timer));

  const ledc_channel_config_t channel = {
      .gpio_num = PIN_NUM_BCKL,
      .speed_mode = LEDC_BACKLIGHT_MODE,
      .channel = LEDC_BACKLIGHT_CHANNEL,
      .timer_sel = LEDC_BACKLIGHT_TIMER,
      .duty = 0, // active low: 0 is full brightness
      .hpoint = 0,
  };
  ESP_ERROR_CHECK(ledc_channel_config(&channel));
}

static esp_lcd_panel_io_handle_t panel_init(void) {
  const spi_bus_config_t bus = ST7735_PANEL_BUS_SPI_CONFIG(
      PIN_NUM_CLK, PIN_NUM_MOSI, LCD_WIDTH *LCD_HEIGHT * sizeof(uint16_t));
  const esp_lcd_panel_io_spi_config_t io_config =
      ST7735_PANEL_IO_SPI_CONFIG(PIN_NUM_CS, PIN_NUM_DC, NULL, NULL);
  const esp_lcd_panel_dev_config_t panel_config = {
      .reset_gpio_num = PIN_NUM_RST,
      .rgb_ele_order = LCD_RGB_ELEMENT_ORDER_RGB,
      .data_endian = LCD_RGB_DATA_ENDIAN_LITTLE,
      .bits_per_pixel = 16,
  };
  esp_lcd_panel_io_handle_t io;

  ESP_ERROR_CHECK(spi_bus_initialize(LCD_HOST, &bus, SPI_DMA_CH_AUTO));
  ESP_ERROR_CHECK(esp_lcd_new_panel_io_spi((esp_lcd_spi_bus_handle_t)LCD_HOST,
                                           &io_config, &io));
  ESP_ERROR_CHECK(esp_lcd_new_panel_st7735(io, &panel_config, &panel));
  ESP_ERROR_CHECK(esp_lcd_panel_reset(panel));
  ESP_ERROR_CHECK(esp_lcd_panel_init(panel));
  ESP_ERROR_CHECK(esp_lcd_panel_invert_color(panel, true));
  ESP_ERROR_CHECK(esp_lcd_panel_set_gap(panel, 1, 26));
  ESP_ERROR_CHECK(esp_lcd_panel_swap_xy(panel, true));
  ESP_ERROR_CHECK(esp_lcd_panel_mirror(panel, false, true));
  ESP_ERROR_CHECK(esp_lcd_panel_disp_on_off(panel, true));
  return io;
}

// ---- Screens --------------------------------------------------------------

static lv_obj_t *create_screen(void) {
  lv_obj_t *screen = lv_obj_create(NULL);
  lv_obj_set_style_bg_color(screen, lv_color_hex(COLOR_BACKGROUND), 0);
  lv_obj_set_style_border_width(screen, 2, 0);
  lv_obj_set_style_border_color(screen, lv_color_hex(COLOR_DIM), 0);
  lv_obj_set_style_pad_all(screen, 3, 0);
  lv_obj_set_scrollable(screen, false);
  return screen;
}

static lv_obj_t *create_label(lv_obj_t *screen, const lv_font_t *font,
                              lv_align_t align, int32_t x, int32_t y) {
  lv_obj_t *label = lv_label_create(screen);
  lv_obj_set_style_text_font(label, font, 0);
  lv_obj_set_style_text_color(label, lv_color_hex(COLOR_TEXT), 0);
  lv_label_set_text(label, "");
  lv_obj_align(label, align, x, y);
  return label;
}

// Full-width line that scrolls when the text does not fit
static lv_obj_t *create_line(lv_obj_t *screen, const lv_font_t *font,
                             int32_t y) {
  lv_obj_t *label = create_label(screen, font, LV_ALIGN_TOP_LEFT, 0, y);
  lv_obj_set_width(label, LV_PCT(100));
  lv_label_set_long_mode(label, LV_LABEL_LONG_MODE_SCROLL_CIRCULAR);
  return label;
}

static void set_text_color(lv_obj_t *label, uint32_t color) {
  lv_obj_set_style_text_color(label, lv_color_hex(color), 0);
}

static void set_border(lv_obj_t *screen, uint32_t color) {
  lv_obj_set_style_border_color(screen, lv_color_hex(color), 0);
}

static void create_screens(void) {
  const lv_font_t *small = &lv_font_montserrat_14;
  const lv_font_t *large = &lv_font_montserrat_28;

  home.screen = create_screen();
  home.usb = create_label(home.screen, small, LV_ALIGN_TOP_LEFT, 0, 0);
  home.result = create_label(home.screen, small, LV_ALIGN_TOP_RIGHT, 0, 0);
  home.command = create_line(home.screen, small, 25);
  home.site = create_line(home.screen, small, 49);
  lv_label_set_text(home.usb, LV_SYMBOL_USB);
  lv_label_set_text(home.command, "Ready");

  pin.screen = create_screen();
  pin.title = create_line(pin.screen, small, 0);
  pin.digit = create_label(pin.screen, large, LV_ALIGN_LEFT_MID, 12, 6);
  pin.entered = create_label(pin.screen, large, LV_ALIGN_RIGHT_MID, -8, 6);

  message.screen = create_screen();
  message.title = create_label(message.screen, small, LV_ALIGN_TOP_MID, 0, 4);
  message.text = create_label(message.screen, large, LV_ALIGN_CENTER, 0, 10);
}

static void on_blink(lv_timer_t *timer) {
  static bool on;
  (void)timer;
  on = !on;
  set_border(home.screen, on ? COLOR_ERROR : COLOR_TEXT);
}

static void on_wink_end(lv_timer_t *timer) {
  (void)timer; // one-shot: LVGL deletes it
  lv_timer_pause(blink_timer);
  set_border(home.screen, COLOR_DIM);
}

static void show(lv_obj_t *screen) {
  if (lv_screen_active() != screen)
    lv_screen_load(screen);
}

// ---- Public functions -----------------------------------------------------

void lcd_init(void) {
  esp_lcd_panel_io_handle_t io = panel_init();
  backlight_init();

  lvgl_mutex = xSemaphoreCreateMutex();
  assert(lvgl_mutex);
  lv_init();
  lv_tick_set_cb(tick_ms);

  const size_t buffer_size = LCD_WIDTH * DRAW_BUFFER_LINES * sizeof(uint16_t);
  void *buffer = heap_caps_malloc(buffer_size, MALLOC_CAP_DMA);
  assert(buffer);
  lv_display_t *display = lv_display_create(LCD_WIDTH, LCD_HEIGHT);
  lv_display_set_color_format(display, LV_COLOR_FORMAT_RGB565);
  lv_display_set_buffers(display, buffer, NULL, buffer_size,
                         LV_DISPLAY_RENDER_MODE_PARTIAL);
  lv_display_set_flush_cb(display, flush);
  const esp_lcd_panel_io_callbacks_t callbacks = {.on_color_trans_done =
                                                      on_transfer_done};
  ESP_ERROR_CHECK(
      esp_lcd_panel_io_register_event_callbacks(io, &callbacks, display));

  blink_timer = lv_timer_create(on_blink, BLINK_MS, NULL);
  lv_timer_pause(blink_timer);
  create_screens();
  lv_screen_load(home.screen);
}

void lcd_task(void *arg) {
  (void)arg;
  for (;;) {
    lock();
    lv_timer_handler();
    unlock();
    vTaskDelay(1);
  }
}

void lcd_show_home(void) {
  lock();
  show(home.screen);
  unlock();
}

void lcd_show_command(const char *command) {
  lock();
  lv_label_set_text(home.command, command);
  lv_label_set_text(home.site, "");
  lv_label_set_text(home.result, "...");
  set_text_color(home.result, COLOR_TEXT);
  unlock();
}

void lcd_show_site(const char *rp_id) {
  lock();
  lv_label_set_text(home.site, rp_id);
  unlock();
}

void lcd_show_result(const char *text, bool ok) {
  lock();
  lv_label_set_text(home.result, text);
  set_text_color(home.result, ok ? COLOR_OK : COLOR_ERROR);
  unlock();
}

void lcd_set_waiting(bool waiting) {
  lock();
  if (waiting) {
    show(home.screen);
    lv_timer_reset(blink_timer);
    lv_timer_resume(blink_timer);
  } else {
    lv_timer_pause(blink_timer);
    set_border(home.screen, COLOR_DIM);
  }
  unlock();
}

void lcd_wink(void) {
  lock();
  show(home.screen);
  lv_timer_resume(blink_timer);
  lv_timer_set_repeat_count(lv_timer_create(on_wink_end, WINK_MS, NULL), 1);
  unlock();
}

void lcd_show_pin(pin_screen_t screen, uint8_t digit, uint8_t entered,
                  bool accepting) {
  static const char *const titles[] = {
      [PIN_SCREEN_NEW] = "New PIN: press = next, hold = accept",
      [PIN_SCREEN_REPEAT] = "Repeat PIN: press = next, hold = accept",
      [PIN_SCREEN_VERIFY] = "Enter PIN: press = next, hold = accept",
      [PIN_SCREEN_RETRY] = "Wrong PIN, try again",
  };
  char masked[5] = "----";
  for (int i = 0; i < entered && i < 4; i++)
    masked[i] = '*';

  lock();
  show(pin.screen);
  // Setting the same text again would restart the scrolling
  if (strcmp(lv_label_get_text(pin.title), titles[screen]))
    lv_label_set_text(pin.title, titles[screen]);
  set_text_color(pin.title,
                 screen == PIN_SCREEN_RETRY ? COLOR_ERROR : COLOR_TEXT);
  lv_label_set_text_fmt(pin.digit, "%u", digit);
  lv_label_set_text(pin.entered, masked);
  set_border(pin.screen, accepting ? COLOR_OK : COLOR_DIM);
  unlock();
}

void lcd_show_message(const char *title, const char *text) {
  lock();
  lv_label_set_text(message.title, title);
  lv_label_set_text(message.text, text);
  lv_obj_set_style_text_font(message.text,
                             strlen(text) > LARGE_TEXT_MAX
                                 ? &lv_font_montserrat_20
                                 : &lv_font_montserrat_28,
                             0);
  set_text_color(message.title, COLOR_ERROR);
  set_border(message.screen, COLOR_ERROR);
  show(message.screen);
  unlock();
}
