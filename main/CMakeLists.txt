idf_component_register(SRCS "main.c" "usb.c" "fhid.c" "ctaphid.c" "ctap2.c" "client_pin.c" "cred_mgmt.c" "credential.c" "uv.c" "button.c" "cbor_util.c" "fcrypto.c" "lcd.c" "esp_lcd_st7735.c" "console.c"
                       PRIV_REQUIRES bootloader_support spi_flash nvs_flash mbedtls esp_lcd esp_timer esp_driver_ledc esp_driver_gpio
                       INCLUDE_DIRS "")

target_link_libraries(${COMPONENT_LIB} INTERFACE "-u tud_hid_get_report_cb")
target_link_libraries(${COMPONENT_LIB} INTERFACE "-u tud_hid_set_report_cb")
