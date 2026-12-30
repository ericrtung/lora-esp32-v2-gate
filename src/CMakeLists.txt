idf_component_register(
    SRCS "main.c" "identity.c" "status_oled.c"
    PRIV_REQUIRES bootloader_support esp_driver_gpio esp_driver_i2c
                  esp_driver_uart esp_event esp_lcd esp_netif esp_timer
                  esp_wifi mbedtls nvs_flash
)
