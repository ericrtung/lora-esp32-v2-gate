#include "radio.h"

#include <string.h>

#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

// Heltec WiFi LoRa 32 V2 SX1276 wiring.
enum {
    PIN_SCK = 5, PIN_MISO = 19, PIN_MOSI = 27, PIN_NSS = 18, PIN_RST = 14, PIN_DIO0 = 26,
};

enum {
    REG_FIFO = 0x00, REG_OP_MODE = 0x01, REG_FRF_MSB = 0x06, REG_PA_CONFIG = 0x09,
    REG_OCP = 0x0b, REG_LNA = 0x0c, REG_FIFO_ADDR_PTR = 0x0d, REG_FIFO_TX_BASE = 0x0e,
    REG_FIFO_RX_BASE = 0x0f, REG_FIFO_RX_CURRENT = 0x10, REG_IRQ_FLAGS = 0x12,
    REG_RX_NB_BYTES = 0x13, REG_MODEM_STAT = 0x18, REG_PKT_SNR = 0x19, REG_PKT_RSSI = 0x1a,
    REG_MODEM_CONFIG1 = 0x1d, REG_MODEM_CONFIG2 = 0x1e, REG_PREAMBLE_MSB = 0x20,
    REG_PREAMBLE_LSB = 0x21, REG_PAYLOAD_LENGTH = 0x22, REG_MAX_PAYLOAD = 0x23,
    REG_MODEM_CONFIG3 = 0x26, REG_SYNC_WORD = 0x39, REG_DIO_MAPPING1 = 0x40,
    REG_VERSION = 0x42, REG_PA_DAC = 0x4d,
};

enum {
    MODE_LORA = 0x80, MODE_SLEEP = 0x00, MODE_STANDBY = 0x01, MODE_TX = 0x03,
    MODE_RX_SINGLE = 0x06, MODE_CAD = 0x07,
    IRQ_CAD_DETECTED = 0x01, IRQ_CAD_DONE = 0x04, IRQ_TX_DONE = 0x08,
    IRQ_CRC_ERROR = 0x20, IRQ_RX_DONE = 0x40, IRQ_RX_TIMEOUT = 0x80,
};

// Airtime budget: at most 10% duty over time, with bursts up to 6 seconds.
#define AIRTIME_BUCKET_MS 6000
#define TX_GAP_MS 50
#define CAD_PERIOD_MS 20
#define RX_TIMEOUT_MS 1000
#define PREAMBLE_SYMBOLS 32

typedef struct {
    uint8_t len;
    uint32_t cookie;
    uint8_t data[RADIO_MAX_PACKET];
} tx_item_t;

static const char *TAG = "radio";
static spi_device_handle_t spi;
static TaskHandle_t task;
static QueueHandle_t tx_queue;
static SemaphoreHandle_t stats_lock;
static radio_stats_t stats;
static radio_rx_cb_t on_rx;
static radio_tx_cb_t on_tx;

static esp_err_t write_reg(uint8_t reg, uint8_t value)
{
    spi_transaction_t t = {
        .flags = SPI_TRANS_USE_TXDATA, .length = 16,
        .tx_data = {reg | 0x80, value},
    };
    return spi_device_polling_transmit(spi, &t);
}

static uint8_t read_reg(uint8_t reg)
{
    spi_transaction_t t = {
        .flags = SPI_TRANS_USE_TXDATA | SPI_TRANS_USE_RXDATA, .length = 16,
        .tx_data = {reg & 0x7f, 0},
    };
    return spi_device_polling_transmit(spi, &t) == ESP_OK ? t.rx_data[1] : 0;
}

static esp_err_t burst(uint8_t reg, const uint8_t *tx, uint8_t *rx, size_t len)
{
    static DMA_ATTR uint8_t out[RADIO_MAX_PACKET + 1], in[RADIO_MAX_PACKET + 1];
    out[0] = reg;
    if (tx) {
        memcpy(out + 1, tx, len);
    } else {
        memset(out + 1, 0, len);
    }
    spi_transaction_t t = {.length = 8 * (len + 1), .tx_buffer = out, .rx_buffer = in};
    esp_err_t err = spi_device_polling_transmit(spi, &t);
    if (rx && err == ESP_OK) {
        memcpy(rx, in + 1, len);
    }
    return err;
}

uint32_t radio_airtime_ms(size_t len)
{
    const int sf = RADIO_SPREADING_FACTOR, cr = RADIO_CODING_RATE - 4;
    const double symbol_ms = (double)(1u << sf) * 1000.0 / RADIO_BANDWIDTH_HZ;
    int numerator = 8 * (int)len - 4 * sf + 28 + 16;
    int payload_symbols = 8;
    if (numerator > 0) {
        payload_symbols += ((numerator + 4 * sf - 1) / (4 * sf)) * (cr + 4);
    }
    return (uint32_t)((PREAMBLE_SYMBOLS + 4.25 + payload_symbols) * symbol_ms + 1);
}

static void IRAM_ATTR dio0_isr(void *arg)
{
    BaseType_t woken = pdFALSE;
    vTaskNotifyGiveFromISR(task, &woken);
    portYIELD_FROM_ISR(woken);
}

static void start_rx_single(void)
{
    write_reg(REG_DIO_MAPPING1, 0x00);
    write_reg(REG_IRQ_FLAGS, 0xff);
    write_reg(REG_OP_MODE, MODE_LORA | MODE_RX_SINGLE);
}

static void start_cad(void)
{
    write_reg(REG_OP_MODE, MODE_LORA | MODE_STANDBY);
    write_reg(REG_DIO_MAPPING1, 0x80);
    write_reg(REG_IRQ_FLAGS, 0xff);
    ulTaskNotifyTake(pdTRUE, 0);
    write_reg(REG_OP_MODE, MODE_LORA | MODE_CAD);
}

static void sleep_radio(void)
{
    write_reg(REG_OP_MODE, MODE_LORA | MODE_SLEEP);
}

static void wait_for_next_cad(int64_t cycle_start)
{
    int elapsed_ms = (esp_timer_get_time() - cycle_start) / 1000;
    int remaining_ms = CAD_PERIOD_MS - elapsed_ms;
    if (remaining_ms > 0) {
        TickType_t ticks = pdMS_TO_TICKS(remaining_ms + portTICK_PERIOD_MS - 1);
        ulTaskNotifyTake(pdTRUE, ticks);
    }
}

static void receive_packet(void)
{
    uint8_t flags = read_reg(REG_IRQ_FLAGS);
    write_reg(REG_IRQ_FLAGS, 0xff);
    if (!(flags & IRQ_RX_DONE)) {
        return;
    }
    if (flags & IRQ_CRC_ERROR) {
        xSemaphoreTake(stats_lock, portMAX_DELAY);
        ++stats.rx_crc_errors;
        xSemaphoreGive(stats_lock);
        return;
    }
    uint8_t len = read_reg(REG_RX_NB_BYTES);
    write_reg(REG_FIFO_ADDR_PTR, read_reg(REG_FIFO_RX_CURRENT));
    static uint8_t packet[RADIO_MAX_PACKET];
    if (len == 0 || burst(REG_FIFO, NULL, packet, len) != ESP_OK) {
        return;
    }
    float snr = (int8_t)read_reg(REG_PKT_SNR) / 4.0f;
    int rssi = -157 + read_reg(REG_PKT_RSSI);
    if (snr < 0) {
        rssi += (int)snr;
    }
    xSemaphoreTake(stats_lock, portMAX_DELAY);
    ++stats.rx_packets;
    stats.last_rssi = rssi;
    stats.last_snr = snr;
    xSemaphoreGive(stats_lock);
    on_rx(packet, len, rssi, snr);
}

static bool transmit(const tx_item_t *item)
{
    write_reg(REG_OP_MODE, MODE_LORA | MODE_STANDBY);
    write_reg(REG_FIFO_ADDR_PTR, 0);
    if (burst(REG_FIFO | 0x80, item->data, NULL, item->len) != ESP_OK) {
        sleep_radio();
        return false;
    }
    write_reg(REG_PAYLOAD_LENGTH, item->len);
    write_reg(REG_DIO_MAPPING1, 0x40);
    write_reg(REG_IRQ_FLAGS, 0xff);
    ulTaskNotifyTake(pdTRUE, 0);
    write_reg(REG_OP_MODE, MODE_LORA | MODE_TX);
    uint32_t airtime = radio_airtime_ms(item->len);
    bool done = false;
    TickType_t deadline = xTaskGetTickCount() + pdMS_TO_TICKS(airtime * 2 + 100);
    while (!done && xTaskGetTickCount() < deadline) {
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(20));
        done = read_reg(REG_IRQ_FLAGS) & IRQ_TX_DONE;
    }
    sleep_radio();
    return done;
}

static void radio_task(void *arg)
{
    double bucket = AIRTIME_BUCKET_MS;
    int64_t last = esp_timer_get_time();
    int64_t next_tx = 0;
    tx_item_t item;
    bool have_item = false;
    for (;;) {
        int64_t cycle_start = esp_timer_get_time();
        start_cad();
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(10));
        uint8_t flags = read_reg(REG_IRQ_FLAGS);
        if (flags & IRQ_CAD_DONE) {
            write_reg(REG_IRQ_FLAGS, IRQ_CAD_DONE | IRQ_CAD_DETECTED);
            if (flags & IRQ_CAD_DETECTED) {
                start_rx_single();
                TickType_t deadline = xTaskGetTickCount() + pdMS_TO_TICKS(RX_TIMEOUT_MS);
                while (xTaskGetTickCount() < deadline) {
                    ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(20));
                    flags = read_reg(REG_IRQ_FLAGS);
                    if (flags & IRQ_RX_DONE) {
                        receive_packet();
                        break;
                    }
                    if (flags & IRQ_RX_TIMEOUT) {
                        write_reg(REG_IRQ_FLAGS, IRQ_RX_TIMEOUT);
                        break;
                    }
                }
                sleep_radio();
                wait_for_next_cad(cycle_start);
                continue;
            }
        }
        sleep_radio();
        int64_t now = esp_timer_get_time();
        bucket += (now - last) / 1000.0 * 0.1;
        if (bucket > AIRTIME_BUCKET_MS) {
            bucket = AIRTIME_BUCKET_MS;
        }
        last = now;
        if (!have_item) {
            have_item = xQueueReceive(tx_queue, &item, 0) == pdTRUE;
        }
        if (!have_item || now < next_tx) {
            wait_for_next_cad(cycle_start);
            continue;
        }
        uint32_t airtime = radio_airtime_ms(item.len);
        if (bucket < airtime) {
            wait_for_next_cad(cycle_start);
            continue;
        }
        bool sent = transmit(&item);
        bucket -= airtime;
        have_item = false;
        next_tx = esp_timer_get_time() + (TX_GAP_MS + esp_random() % 50) * 1000LL;
        xSemaphoreTake(stats_lock, portMAX_DELAY);
        if (sent) {
            ++stats.tx_packets;
            stats.airtime_ms += airtime;
        } else {
            ++stats.tx_dropped;
        }
        xSemaphoreGive(stats_lock);
        if (!sent) {
            ESP_LOGW(TAG, "TX timeout");
        }
        on_tx(item.cookie, sent);
        wait_for_next_cad(cycle_start);
    }
}

static esp_err_t configure(void)
{
    gpio_config_t rst = {.pin_bit_mask = 1ULL << PIN_RST, .mode = GPIO_MODE_OUTPUT};
    ESP_RETURN_ON_ERROR(gpio_config(&rst), TAG, "reset pin");
    gpio_set_level(PIN_RST, 0);
    vTaskDelay(pdMS_TO_TICKS(2));
    gpio_set_level(PIN_RST, 1);
    vTaskDelay(pdMS_TO_TICKS(10));

    uint8_t version = read_reg(REG_VERSION);
    if (version != 0x12) {
        ESP_LOGE(TAG, "Unexpected SX127x version 0x%02x", version);
        return ESP_ERR_NOT_FOUND;
    }
    write_reg(REG_OP_MODE, MODE_SLEEP);
    write_reg(REG_OP_MODE, MODE_LORA | MODE_SLEEP);
    uint64_t frf = ((uint64_t)RADIO_FREQUENCY_HZ << 19) / 32000000;
    write_reg(REG_FRF_MSB, frf >> 16);
    write_reg(REG_FRF_MSB + 1, frf >> 8);
    write_reg(REG_FRF_MSB + 2, frf);
    write_reg(REG_FIFO_TX_BASE, 0);
    write_reg(REG_FIFO_RX_BASE, 0);
    write_reg(REG_LNA, 0x23);
    // BW 500 kHz (0x9 << 4), CR 4/5 (1 << 1), explicit header.
    write_reg(REG_MODEM_CONFIG1, 0x92);
    // SF9, CRC on.
    write_reg(REG_MODEM_CONFIG2, RADIO_SPREADING_FACTOR << 4 | 0x04);
    // AGC on; low data rate optimisation not needed at 1 ms symbols.
    write_reg(REG_MODEM_CONFIG3, 0x04);
    write_reg(REG_PREAMBLE_MSB, 0);
    write_reg(REG_PREAMBLE_LSB, PREAMBLE_SYMBOLS);
    write_reg(REG_SYNC_WORD, 0x12);
    write_reg(REG_MAX_PAYLOAD, 0xff);
    // PA_BOOST output: Pout = 2 + OutputPower dBm (up to 17 dBm without PA_DAC boost).
    write_reg(REG_PA_DAC, 0x84);
    write_reg(REG_OCP, 0x20 | 11);
    write_reg(REG_PA_CONFIG, 0x80 | 0x70 | (RADIO_TX_POWER_DBM - 2));
    sleep_radio();
    return ESP_OK;
}

esp_err_t radio_init(radio_rx_cb_t rx, radio_tx_cb_t tx)
{
    on_rx = rx;
    on_tx = tx;
    stats_lock = xSemaphoreCreateMutex();
    tx_queue = xQueueCreate(8, sizeof(tx_item_t));
    ESP_RETURN_ON_FALSE(stats_lock && tx_queue, ESP_ERR_NO_MEM, TAG, "queues");

    const spi_bus_config_t bus = {
        .mosi_io_num = PIN_MOSI, .miso_io_num = PIN_MISO, .sclk_io_num = PIN_SCK,
        .quadwp_io_num = -1, .quadhd_io_num = -1, .max_transfer_sz = RADIO_MAX_PACKET + 1,
    };
    ESP_RETURN_ON_ERROR(spi_bus_initialize(SPI3_HOST, &bus, SPI_DMA_CH_AUTO), TAG, "SPI bus");
    const spi_device_interface_config_t dev = {
        .clock_speed_hz = 8000000, .mode = 0, .spics_io_num = PIN_NSS, .queue_size = 1,
    };
    ESP_RETURN_ON_ERROR(spi_bus_add_device(SPI3_HOST, &dev, &spi), TAG, "SPI device");
    ESP_RETURN_ON_ERROR(configure(), TAG, "SX1276 setup");

    BaseType_t ok = xTaskCreate(radio_task, "radio", 6144, NULL, 6, &task);
    ESP_RETURN_ON_FALSE(ok == pdPASS, ESP_ERR_NO_MEM, TAG, "task");
    const gpio_config_t dio0 = {
        .pin_bit_mask = 1ULL << PIN_DIO0, .mode = GPIO_MODE_INPUT,
        .intr_type = GPIO_INTR_POSEDGE,
    };
    ESP_RETURN_ON_ERROR(gpio_config(&dio0), TAG, "DIO0");
    ESP_RETURN_ON_ERROR(gpio_isr_handler_add(PIN_DIO0, dio0_isr, NULL), TAG, "DIO0 ISR");
    stats.ready = true;
    ESP_LOGI(TAG, "SX1276 ready: %lu Hz, BW %lu Hz, SF%d, CR 4/%d, %d dBm",
             RADIO_FREQUENCY_HZ, RADIO_BANDWIDTH_HZ, RADIO_SPREADING_FACTOR, RADIO_CODING_RATE,
             RADIO_TX_POWER_DBM);
    return ESP_OK;
}

bool radio_send(const uint8_t *data, size_t len, uint32_t cookie)
{
    if (!stats.ready || len == 0 || len > RADIO_MAX_PACKET) {
        return false;
    }
    tx_item_t item = {.len = len, .cookie = cookie};
    memcpy(item.data, data, len);
    return xQueueSend(tx_queue, &item, 0) == pdTRUE;
}

void radio_get_stats(radio_stats_t *out)
{
    if (!stats_lock) {
        memset(out, 0, sizeof(*out));
        return;
    }
    xSemaphoreTake(stats_lock, portMAX_DELAY);
    *out = stats;
    out->queued = uxQueueMessagesWaiting(tx_queue);
    xSemaphoreGive(stats_lock);
}
