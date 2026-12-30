#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

enum { RADIO_MAX_PACKET = 255 };

#define RADIO_FREQUENCY_HZ 915000000UL
#define RADIO_BANDWIDTH_HZ 500000UL
#define RADIO_SPREADING_FACTOR 9
#define RADIO_CODING_RATE 5
#define RADIO_TX_POWER_DBM 14

typedef void (*radio_rx_cb_t)(const uint8_t *data, size_t len, int rssi, float snr);
// Called from the radio task after a queued packet was transmitted (or dropped).
typedef void (*radio_tx_cb_t)(uint32_t cookie, bool sent);

typedef struct {
    bool ready;
    uint32_t rx_packets;
    uint32_t rx_crc_errors;
    uint32_t tx_packets;
    uint32_t tx_dropped;
    uint32_t airtime_ms;
    int last_rssi;
    float last_snr;
    unsigned queued;
} radio_stats_t;

esp_err_t radio_init(radio_rx_cb_t rx, radio_tx_cb_t tx);
// Queues a copy of the packet for transmission; returns false if the queue is full.
bool radio_send(const uint8_t *data, size_t len, uint32_t cookie);
void radio_get_stats(radio_stats_t *stats);
uint32_t radio_airtime_ms(size_t len);
