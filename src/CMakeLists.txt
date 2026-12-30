idf_component_register(
    SRCS "main.c" "auth.c" "cryptoutil.c" "identity.c" "jsonutil.c" "mesh.c" "radio.c"
         "status_oled.c" "tls_cert.c" "web.c"
    PRIV_REQUIRES bootloader_support esp_adc esp_driver_gpio esp_driver_i2c esp_driver_spi
                  esp_driver_uart esp_event esp_http_server esp_https_server esp_lcd
                  esp_netif esp_timer esp_wifi mbedtls nvs_flash
    EMBED_TXTFILES "../web/index.html" "../web/app.js" "../web/app.css" "../web/api.html"
                   "../web/openapi.json"
)
