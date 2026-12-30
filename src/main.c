#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "driver/gpio.h"
#include "driver/uart.h"
#include "esp_timer.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "auth.h"
#include "freertos/semphr.h"
#include "identity.h"
#include "mbedtls/platform_util.h"
#include "mesh.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "status_oled.h"
#include "tls_cert.h"
#include "web.h"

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
static device_identity_t identity;
static tls_identity_t tls;
static bool tls_ready;
static SemaphoreHandle_t net_lock;
static net_status_t net_status = {.ssid = "Not provisioned", .ip = "-"};
static TaskHandle_t oled_task_handle;
static esp_timer_handle_t message_led_timer;

enum { PIN_PRG = 0, PIN_LED = 25, OLED_AWAKE_MS = 15000, MESSAGE_LED_MS = 200 };

static void set_net_status(bool connected, const char *ssid, const char *ip)
{
    xSemaphoreTake(net_lock, portMAX_DELAY);
    net_status.connected = connected;
    snprintf(net_status.ssid, sizeof(net_status.ssid), "%s", ssid);
    snprintf(net_status.ip, sizeof(net_status.ip), "%s", ip);
    xSemaphoreGive(net_lock);
}

static void get_net_status(net_status_t *out)
{
    xSemaphoreTake(net_lock, portMAX_DELAY);
    *out = net_status;
    xSemaphoreGive(net_lock);
}

static void led_off(void *arg)
{
    (void)arg;
    gpio_set_level(PIN_LED, 0);
}

static void heard_changed(void)
{
    gpio_set_level(PIN_LED, 1);
    esp_timer_stop(message_led_timer);
    esp_err_t err = esp_timer_start_once(message_led_timer, MESSAGE_LED_MS * 1000);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Starting message LED timer failed: %s", esp_err_to_name(err));
        gpio_set_level(PIN_LED, 0);
    }
}

static void IRAM_ATTR prg_pressed(void *arg)
{
    (void)arg;
    BaseType_t higher_priority_task_woken = pdFALSE;
    if (oled_task_handle) {
        vTaskNotifyGiveFromISR(oled_task_handle, &higher_priority_task_woken);
        portYIELD_FROM_ISR(higher_priority_task_woken);
    }
}

static void oled_task(void *arg)
{
    const char *short_key = identity.fingerprint + sizeof(identity.fingerprint) - 5;
    for (;;) {
        TickType_t awake_until = xTaskGetTickCount() + pdMS_TO_TICKS(OLED_AWAKE_MS);
        net_status_t net;
        char name[MESH_NAME_MAX + 1], radio[24];
        for (;;) {
            get_net_status(&net);
            mesh_get_name(name);
            if (mesh_radio_ready()) {
                unsigned peers = mesh_active_peers();
                snprintf(radio, sizeof(radio), "LoRa: %u peer%s", peers,
                         peers == 1 ? "" : "s");
            } else {
                snprintf(radio, sizeof(radio), "LoRa: no radio");
            }
            esp_err_t err = status_oled_show(net.ssid, net.ip, radio, short_key, name,
                                             mesh_heard());
            if (err != ESP_OK) {
                ESP_LOGE(TAG, "OLED update failed: %s", esp_err_to_name(err));
            }
            TickType_t now = xTaskGetTickCount();
            if ((int32_t)(now - awake_until) >= 0) {
                break;
            }
            TickType_t refresh_wait = awake_until - now;
            if (refresh_wait > pdMS_TO_TICKS(5000)) {
                refresh_wait = pdMS_TO_TICKS(5000);
            }
            if (ulTaskNotifyTake(pdTRUE, refresh_wait)) {
                awake_until = xTaskGetTickCount() + pdMS_TO_TICKS(OLED_AWAKE_MS);
            }
        }
        esp_err_t err = status_oled_set_awake(false);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Putting OLED to sleep failed: %s", esp_err_to_name(err));
        }
        while (!ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(5000))) {
            esp_err_t blank_err = status_oled_set_awake(false);
            if (blank_err != ESP_OK) {
                ESP_LOGE(TAG, "Keeping OLED blank failed: %s", esp_err_to_name(blank_err));
            }
        }
        err = status_oled_set_awake(true);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Waking OLED failed: %s", esp_err_to_name(err));
        }
    }
}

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

static esp_err_t save_provisioning(const provisioning_t *config)
{
    nvs_handle_t nvs;
    esp_err_t err = nvs_open("lora_gate", NVS_READWRITE, &nvs);
    if (err == ESP_OK) {
        err = nvs_set_blob(nvs, "provision", config, sizeof(*config));
        if (err == ESP_OK) {
            // The provisioned name replaces any name set later from the dashboard.
            esp_err_t erase = nvs_erase_key(nvs, "name");
            err = erase == ESP_ERR_NVS_NOT_FOUND ? ESP_OK : erase;
        }
        if (err == ESP_OK) {
            err = nvs_commit(nvs);
        }
        nvs_close(nvs);
    }
    return err;
}

static void command_provision(void)
{
    provisioning_t config = {0};
    puts("Wi-Fi SSID (1-32 bytes):");
    bool valid = provision_read_line(config.ssid, sizeof(config.ssid)) && config.ssid[0];
    if (valid) {
        puts("Wi-Fi passphrase (8-63 bytes):");
        valid = provision_read_line(config.password, sizeof(config.password)) &&
                strlen(config.password) >= 8;
    }
    if (valid) {
        puts("Device name (1-32 printable ASCII characters):");
        valid = provision_read_line(config.name, sizeof(config.name)) && config.name[0];
    }
    if (!valid) {
        ESP_LOGW(TAG, "Invalid provisioning input; enter 'provision' to retry");
        mbedtls_platform_zeroize(&config, sizeof(config));
        return;
    }
    esp_err_t err = save_provisioning(&config);
    mbedtls_platform_zeroize(&config, sizeof(config));
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Saving provisioning data failed: %s", esp_err_to_name(err));
        return;
    }
    if (!auth_has_password()) {
        puts("Tip: run 'password' after restart to enable the web dashboard.");
    }
    ESP_LOGI(TAG, "Provisioning saved, restarting");
    vTaskDelay(pdMS_TO_TICKS(250));
    esp_restart();
}

static void command_password(void)
{
    char first[AUTH_PASSWORD_MAX + 2], second[AUTH_PASSWORD_MAX + 2];
    printf("New dashboard password (%d-%d characters, not echoed):\n", AUTH_PASSWORD_MIN,
           AUTH_PASSWORD_MAX);
    fflush(stdout);
    bool valid = provision_read_line(first, sizeof(first));
    if (valid) {
        puts("Repeat the password:");
        valid = provision_read_line(second, sizeof(second)) && strcmp(first, second) == 0;
    }
    esp_err_t err = valid ? auth_set_password(first) : ESP_ERR_INVALID_ARG;
    mbedtls_platform_zeroize(first, sizeof(first));
    mbedtls_platform_zeroize(second, sizeof(second));
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "Dashboard password saved; existing sessions were signed out");
    } else {
        ESP_LOGW(TAG, "Password not changed (passwords must match and be %d-%d characters)",
                 AUTH_PASSWORD_MIN, AUTH_PASSWORD_MAX);
    }
}

static void command_token(void)
{
    char token[AUTH_TOKEN_CHARS + 1];
    if (auth_new_token(token) != ESP_OK) {
        ESP_LOGE(TAG, "Creating API token failed");
        return;
    }
    // The token is shown exactly once; only its hash is stored on the device.
    printf("\nNew API token (any previous token is now revoked):\n%s\n\n", token);
    fflush(stdout);
    mbedtls_platform_zeroize(token, sizeof(token));
}

static void command_status(void)
{
    net_status_t net;
    get_net_status(&net);
    char name[MESH_NAME_MAX + 1];
    mesh_get_name(name);
    printf("\nName:          %s\n", name);
    printf("Fingerprint:   %s\n", identity.fingerprint);
    printf("Wi-Fi:         %s (%s)\n", net.ssid, net.connected ? net.ip : "not connected");
    if (net.connected) {
        printf("Dashboard:     https://%s/\n", net.ip);
        printf("API docs:      https://%s/api\n", net.ip);
    }
    if (tls_ready) {
        printf("TLS SHA-256:   %s\n", tls.cert_sha256);
        printf("curl pin:      --pinnedpubkey 'sha256//%s'\n", tls.spki_pin);
    }
    printf("Password set:  %s\n", auth_has_password() ? "yes" : "no (run 'password')");
    printf("API token set: %s\n", auth_has_token() ? "yes" : "no (run 'token')");
    printf("LoRa:          %s, %u active peer(s), %lu message(s) heard\n\n",
           mesh_radio_ready() ? "ready" : "unavailable", mesh_active_peers(),
           (unsigned long)mesh_heard());
    fflush(stdout);
}

static void console_task(void *arg)
{
    (void)arg;
    char command[16];
    ESP_LOGI(TAG, "Serial commands: provision, password, token, status, help (input is not echoed)");
    for (;;) {
        if (!provision_read_line(command, sizeof(command)) || !command[0]) {
            continue;
        }
        if (strcmp(command, "provision") == 0) {
            command_provision();
        } else if (strcmp(command, "password") == 0) {
            command_password();
        } else if (strcmp(command, "token") == 0) {
            command_token();
        } else if (strcmp(command, "status") == 0) {
            command_status();
        } else {
            puts("Commands:\n"
                 "  provision  set Wi-Fi SSID, passphrase and device name (restarts)\n"
                 "  password   set the web dashboard password\n"
                 "  token      create a new API bearer token (shown once)\n"
                 "  status     show addresses, fingerprints and TLS pin");
            fflush(stdout);
        }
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

static bool load_provisioning(provisioning_t *config)
{
    nvs_handle_t nvs;
    ESP_ERROR_CHECK(nvs_open("lora_gate", NVS_READONLY, &nvs));
    size_t size = sizeof(*config);
    esp_err_t err = nvs_get_blob(nvs, "provision", config, &size);
    nvs_close(nvs);
    bool configured = err == ESP_OK && size == sizeof(*config) &&
                      config->ssid[sizeof(config->ssid) - 1] == '\0' &&
                      config->name[sizeof(config->name) - 1] == '\0' &&
                      config->password[sizeof(config->password) - 1] == '\0' &&
                      config->ssid[0] && config->name[0] && strlen(config->password) >= 8;
    if (!configured && err != ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGE(TAG, "Cannot use stored provisioning data: %s", esp_err_to_name(
                     err == ESP_OK ? ESP_ERR_INVALID_STATE : err));
    }
    return configured;
}

static void load_name(const provisioning_t *config, bool configured, char name[MESH_NAME_MAX + 1])
{
    nvs_handle_t nvs;
    size_t size = MESH_NAME_MAX + 1;
    if (nvs_open("lora_gate", NVS_READONLY, &nvs) == ESP_OK) {
        esp_err_t err = nvs_get_str(nvs, "name", name, &size);
        nvs_close(nvs);
        if (err == ESP_OK) {
            return;
        }
    }
    if (configured) {
        snprintf(name, MESH_NAME_MAX + 1, "%s", config->name);
    } else {
        snprintf(name, MESH_NAME_MAX + 1, "lora-%s",
                 identity.fingerprint + sizeof(identity.fingerprint) - 5);
    }
    // Names travel in beacons as printable ASCII only.
    for (char *p = name; *p; ++p) {
        if (*p < 0x20 || *p > 0x7e) {
            *p = '?';
        }
    }
}

void app_main(void)
{
    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(identity_load(&identity));
    const char *short_key = identity.fingerprint + sizeof(identity.fingerprint) - 5;
    net_lock = xSemaphoreCreateMutex();
    ESP_ERROR_CHECK(net_lock ? ESP_OK : ESP_ERR_NO_MEM);
    esp_err_t gpio_err = gpio_install_isr_service(0);
    ESP_ERROR_CHECK(gpio_err == ESP_OK || gpio_err == ESP_ERR_INVALID_STATE ? ESP_OK : gpio_err);
    const gpio_config_t led_config = {
        .pin_bit_mask = 1ULL << PIN_LED,
        .mode = GPIO_MODE_OUTPUT,
    };
    ESP_ERROR_CHECK(gpio_config(&led_config));
    ESP_ERROR_CHECK(gpio_set_level(PIN_LED, 0));
    const esp_timer_create_args_t led_timer_config = {
        .callback = led_off,
        .name = "message-led",
    };
    ESP_ERROR_CHECK(esp_timer_create(&led_timer_config, &message_led_timer));

    esp_err_t oled_err = status_oled_init();
    if (oled_err != ESP_OK) {
        ESP_LOGE(TAG, "OLED unavailable: %s", esp_err_to_name(oled_err));
    }

    provisioning_t config = {0};
    bool configured = load_provisioning(&config);
    char name[MESH_NAME_MAX + 1];
    load_name(&config, configured, name);

    ESP_ERROR_CHECK(auth_init());
    ESP_ERROR_CHECK(mesh_init(&identity, name, heard_changed));
    if (oled_err == ESP_OK) {
        ESP_ERROR_CHECK(xTaskCreate(oled_task, "oled", 3072, NULL, 3, &oled_task_handle) ==
                        pdPASS ? ESP_OK : ESP_ERR_NO_MEM);
        const gpio_config_t prg_config = {
            .pin_bit_mask = 1ULL << PIN_PRG,
            .mode = GPIO_MODE_INPUT,
            .pull_up_en = GPIO_PULLUP_ENABLE,
            .intr_type = GPIO_INTR_ANYEDGE,
        };
        ESP_ERROR_CHECK(gpio_config(&prg_config));
        esp_err_t err = gpio_isr_handler_add(PIN_PRG, prg_pressed, NULL);
        ESP_ERROR_CHECK(err);
    }
    ESP_ERROR_CHECK(uart_driver_install(UART_NUM_0, 256, 0, 0, NULL, 0));
    ESP_ERROR_CHECK(xTaskCreate(console_task, "console", 6144, NULL, 4, NULL) == pdPASS ?
                    ESP_OK : ESP_ERR_NO_MEM);

    if (!configured) {
        mbedtls_platform_zeroize(&config, sizeof(config));
        set_net_status(false, "Offline", "-");
        return;
    }

    char common_name[32];
    snprintf(common_name, sizeof(common_name), "lora-gate-%s", short_key);
    esp_err_t err = tls_cert_load(common_name, &tls);
    tls_ready = err == ESP_OK;
    if (!tls_ready) {
        ESP_LOGE(TAG, "HTTPS certificate unavailable: %s", esp_err_to_name(err));
    }

    network_events = xQueueCreate(1, sizeof(network_status_t));
    ESP_ERROR_CHECK(network_events ? ESP_OK : ESP_ERR_NO_MEM);
    set_net_status(false, "Connecting", "-");
    start_wifi(&config);
    if (tls_ready) {
        web_start(&tls, get_net_status);
    }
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
            ESP_LOGI(TAG, "Wi-Fi connected; dashboard https://%s/ ; key ID %s", address,
                     short_key);
            set_net_status(true, config.ssid, address);
            backoff = 1;
            // Once connected, wait indefinitely for a disconnect or a new address.
            wait = portMAX_DELAY;
        }
        err = esp_wifi_disconnect();
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "Wi-Fi disconnect failed: %s", esp_err_to_name(err));
        }
        set_net_status(false, "Reconnecting", "-");
        vTaskDelay(pdMS_TO_TICKS(backoff * 1000));
        xQueueReset(network_events);
        if (backoff < 16) {
            backoff *= 2;
        }
    }
}
