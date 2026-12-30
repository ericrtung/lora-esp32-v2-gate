#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

esp_err_t status_oled_init(void);
esp_err_t status_oled_set_awake(bool awake);
esp_err_t status_oled_show(const char *ssid, const char *ipv4, const char *radio,
                          const char *short_key, const char *name, uint32_t heard);
