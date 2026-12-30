#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "driver/uart.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "identity.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "status_oled.h"

typedef struct {
    char ssid[33];
    char password[64];
    char name[33];
} provisioning_t;

typedef struct {
    bool connected;
    esp_ip4_addr_t ip;
} network_status_t;

static const char *TAG = "lora_gate";
static QueueHandle_t network_events;
static bool skip_line_feed;

static bool provision_read_line(char *out, size_t capacity)
{
    size_t used = 0;
    bool invalid = false;
    for (;;) {
        unsigned char byte;
        int received = uart_read_bytes(UART_NUM_0, &byte, 1, portMAX_DELAY);
        if (received != 1) {
            ESP_LOGE(TAG, "Reading provisioning input failed");
            return false;
        }
        bool ignore = skip_line_feed && byte == '\n';
        skip_line_feed = byte == '\r';
        if (ignore) {
            continue;
        }
        if (byte == '\n' || byte == '\r') {
            out[used] = '\0';
            return !invalid;
        }
        if (byte == 8 || byte == 127) {
            if (used > 0) {
                --used;
            }
        } else if (byte < 32 || used == capacity - 1) {
            invalid = true;
        } else {
            out[used++] = (char)byte;
        }
    }
}

static void provision_task(void *arg)
{
    (void)arg;
    char command[16];
    ESP_LOGI(TAG, "Enter provision over USB serial to set Wi-Fi and device name (input is not echoed)");
    for (;;) {
        if (!provision_read_line(command, sizeof(command)) || strcmp(command, "provision") != 0) {
            ESP_LOGW(TAG, "Expected 'provision'");
            continue;
        }
        provisioning_t config = {0};
        puts("Wi-Fi SSID (1-32 bytes):");
        bool valid = provision_read_line(config.ssid, sizeof(config.ssid)) && config.ssid[0];
        if (valid) {
            puts("Wi-Fi passphrase (8-63 bytes):");
            valid = provision_read_line(config.password, sizeof(config.password)) &&
                    strlen(config.password) >= 8;
        }
        if (valid) {
            puts("Device name (1-32 bytes):");
            valid = provision_read_line(config.name, sizeof(config.name)) && config.name[0];
        }
        if (!valid) {
            ESP_LOGW(TAG, "Invalid provisioning input; enter 'provision' to retry");
            mbedtls_platform_zeroize(&config, sizeof(config));
            continue;
        }

        nvs_handle_t nvs;
        esp_err_t err = nvs_open("lora_gate", NVS_READWRITE, &nvs);
        if (err == ESP_OK) {
            err = nvs_set_blob(nvs, "provision", &config, sizeof(config));
            if (err == ESP_OK) {
                err = nvs_commit(nvs);
            }
            nvs_close(nvs);
        }
        mbedtls_platform_zeroize(&config, sizeof(config));
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Saving provisioning data failed: %s", esp_err_to_name(err));
            continue;
        }
        ESP_LOGI(TAG, "Provisioning saved, restarting");
        vTaskDelay(pdMS_TO_TICKS(250));
        esp_restart();
    }
}

static void network_event(void *arg, esp_event_base_t base, int32_t event, void *data)
{
    (void)arg;
    network_status_t status = {0};
    if (base == IP_EVENT && event == IP_EVENT_STA_GOT_IP) {
        status.connected = true;
        status.ip = ((ip_event_got_ip_t *)data)->ip_info.ip;
    }
    xQueueOverwrite(network_events, &status);
}

static void start_wifi(provisioning_t *config)
{
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(esp_netif_create_default_wifi_sta() ? ESP_OK : ESP_ERR_NO_MEM);
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, network_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, network_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_LOST_IP, network_event, NULL));

    wifi_config_t wifi = {0};
    memcpy(wifi.sta.ssid, config->ssid, sizeof(wifi.sta.ssid));
    memcpy(wifi.sta.password, config->password, sizeof(config->password));
    wifi.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    esp_err_t err = esp_wifi_set_config(WIFI_IF_STA, &wifi);
    mbedtls_platform_zeroize(&wifi, sizeof(wifi));
    mbedtls_platform_zeroize(config->password, sizeof(config->password));
    ESP_ERROR_CHECK(err);
    ESP_ERROR_CHECK(esp_wifi_start());
}

static void show_status(bool oled_ready, const char *ssid, const char *ip, const char *key)
{
    if (oled_ready) {
        esp_err_t err = status_oled_show(ssid, ip, key, 0);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "OLED update failed: %s", esp_err_to_name(err));
        }
    }
}

void app_main(void)
{
    ESP_ERROR_CHECK(nvs_flash_init());
    device_identity_t identity;
    ESP_ERROR_CHECK(identity_load(&identity));
    const char *short_key = identity.fingerprint + sizeof(identity.fingerprint) - 5;

    esp_err_t oled_err = status_oled_init();
    const bool oled_ready = oled_err == ESP_OK;
    if (!oled_ready) {
        ESP_LOGE(TAG, "OLED unavailable: %s", esp_err_to_name(oled_err));
    }

    provisioning_t config = {0};
    nvs_handle_t nvs;
    ESP_ERROR_CHECK(nvs_open("lora_gate", NVS_READONLY, &nvs));
    size_t size = sizeof(config);
    esp_err_t err = nvs_get_blob(nvs, "provision", &config, &size);
    nvs_close(nvs);
    bool configured = err == ESP_OK && size == sizeof(config) &&
                      config.ssid[sizeof(config.ssid) - 1] == '\0' &&
                      config.name[sizeof(config.name) - 1] == '\0' &&
                      config.password[sizeof(config.password) - 1] == '\0' &&
                      config.ssid[0] && config.name[0] && strlen(config.password) >= 8;
    if (!configured && err != ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGE(TAG, "Cannot use stored provisioning data: %s", esp_err_to_name(
                     err == ESP_OK ? ESP_ERR_INVALID_STATE : err));
    }
    ESP_ERROR_CHECK(uart_driver_install(UART_NUM_0, 256, 0, 0, NULL, 0));
    ESP_ERROR_CHECK(xTaskCreate(provision_task, "provision", 4096, NULL, 4, NULL) == pdPASS ?
                    ESP_OK : ESP_ERR_NO_MEM);

    if (!configured) {
        mbedtls_platform_zeroize(&config, sizeof(config));
        show_status(oled_ready, "Not provisioned", "-", short_key);
        return;
    }

    network_events = xQueueCreate(1, sizeof(network_status_t));
    ESP_ERROR_CHECK(network_events ? ESP_OK : ESP_ERR_NO_MEM);
    show_status(oled_ready, "Connecting", "-", short_key);
    start_wifi(&config);
    for (unsigned backoff = 1;;) {
        err = esp_wifi_connect();
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "Wi-Fi connection request failed: %s", esp_err_to_name(err));
        }
        network_status_t status;
        TickType_t wait = pdMS_TO_TICKS(30000);
        while (xQueueReceive(network_events, &status, wait) == pdTRUE && status.connected) {
            char address[16];
            snprintf(address, sizeof(address), IPSTR, IP2STR(&status.ip));
            ESP_LOGI(TAG, "Wi-Fi connected; IP %s; key ID %s", address, short_key);
            show_status(oled_ready, config.ssid, address, short_key);
            backoff = 1;
            // Once connected, wait indefinitely for a disconnect or a new address.
            wait = portMAX_DELAY;
        }
        err = esp_wifi_disconnect();
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "Wi-Fi disconnect failed: %s", esp_err_to_name(err));
        }
        show_status(oled_ready, "Reconnecting", "-", short_key);
        vTaskDelay(pdMS_TO_TICKS(backoff * 1000));
        xQueueReset(network_events);
        if (backoff < 16) {
            backoff *= 2;
        }
    }
}
