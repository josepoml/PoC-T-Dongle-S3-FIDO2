#include "class/hid/hid.h"
#include "common/tusb_types.h"
#include "esp_err.h"
#include "tinyusb.h"
#include "tinyusb_cdc_acm.h"
#include "tinyusb_console.h"
#include "tinyusb_default_config.h"
#include "usb.h"

#define EPNUM_FIDO_OUT 0x01
#define EPNUM_FIDO_IN 0x81
#define EPNUM_CDC_NOTIF 0x82
#define EPNUM_CDC_OUT 0x03
#define EPNUM_CDC_IN 0x83

#define ITF_NUM_HID 0
#define ITF_NUM_CDC 1 // CDC uses interfaces 1 and 2

#define FIDO_CFG_TOTAL_LEN                                                     \
  (TUD_CONFIG_DESC_LEN + TUD_HID_INOUT_DESC_LEN + TUD_CDC_DESC_LEN)

static const uint8_t fido_report_descriptor[] = {
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance 0xF1D0)
    0x09, 0x01,       // Usage (CTAPHID)
    0xA1, 0x01,       // Collection (Application)
    0x09, 0x20,       //   Usage (Input report data)
    0x15, 0x00,       //   Logical Min 0
    0x26, 0xFF, 0x00, //   Logical Max 255
    0x75, 0x08,       //   Report Size 8 bits
    0x95, 0x40,       //   Report Count 64
    0x81, 0x02,       //   Input (Data,Var,Abs)
    0x09, 0x21,       //   Usage (Output report data)
    0x15, 0x00, 0x26, 0xFF, 0x00, 0x75,
    0x08, 0x95, 0x40, 0x91, 0x02, //   Output (Data,Var,Abs)
    0xC0                          // End Collection
};

uint8_t const *tud_hid_descriptor_report_cb(uint8_t instance) {
  (void)instance;
  return fido_report_descriptor;
}

static const tusb_desc_device_t device_descriptor = {
    .bLength = sizeof(tusb_desc_device_t),
    .bDescriptorType = TUSB_DESC_DEVICE,
    .bcdUSB = 0x0200,
    .bDeviceClass = TUSB_CLASS_MISC,
    .bDeviceSubClass = MISC_SUBCLASS_COMMON,
    .bDeviceProtocol = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE,
    .idVendor = 0xFF11,
    .idProduct = 0x4001,
    .bcdDevice = 0x0100,
    .iManufacturer = 0x01,
    .iProduct = 0x02,
    .iSerialNumber = 0x03,
    .bNumConfigurations = 0x01,
};

static const uint8_t fido_configuration_descriptor[] = {
    TUD_CONFIG_DESCRIPTOR(1, 3, 0, FIDO_CFG_TOTAL_LEN, 0x00,
                          100), // Basic device config

    TUD_HID_INOUT_DESCRIPTOR(ITF_NUM_HID, 0, HID_ITF_PROTOCOL_NONE,
                             sizeof(fido_report_descriptor), EPNUM_FIDO_OUT,
                             EPNUM_FIDO_IN, 64, 5), // HID config

    TUD_CDC_DESCRIPTOR(ITF_NUM_CDC, 0, EPNUM_CDC_NOTIF, 8, EPNUM_CDC_OUT,
                       EPNUM_CDC_IN, 64), // Serial CDC config
};

static const char *device_string_descriptor[] = {
    (char[]){0x09, 0x04}, // 0: language = English (0x0409)
    "Rhino",              // 1: manufacturer  (iManufacturer)
    "S1",                 // 2: product       (iProduct)
    "000001",             // 3: serial        (iSerialNumber)
};

static void device_event_handler(tinyusb_event_t *event, void *arg) {
  (void)arg;
  // switch (event->id) {
  // case TINYUSB_EVENT_SUSPENDED:
  //     ESP_LOGI(TAG, "USB suspended");
  //     break;
  // case TINYUSB_EVENT_RESUMED:
  //     ESP_LOGI(TAG, "USB resumed");
  //     break;
  // default:
  //     break;
  // }
}

void init_usb(void) {
  tinyusb_config_t tusb_cfg = TINYUSB_DEFAULT_CONFIG(
      device_event_handler); // Init tusb driver with a callback for events

  tusb_cfg.descriptor.device = &device_descriptor;
  tusb_cfg.descriptor.full_speed_config = fido_configuration_descriptor;
#if (TUD_OPT_HIGH_SPEED)
  tusb_cfg.descriptor.high_speed_config = fido_configuration_descriptor;
#endif

  tusb_cfg.descriptor.string = device_string_descriptor;

  tusb_cfg.descriptor.string_count =
      sizeof(device_string_descriptor) / sizeof(device_string_descriptor[0]);

  ESP_ERROR_CHECK(tinyusb_driver_install(&tusb_cfg));

  tinyusb_config_cdcacm_t acm_cfg = {0};
  ESP_ERROR_CHECK(tinyusb_cdcacm_init(&acm_cfg));
  ESP_ERROR_CHECK(tinyusb_console_init(
      TINYUSB_CDC_ACM_0)); // Redirect stout to serial via cdcacm
}
