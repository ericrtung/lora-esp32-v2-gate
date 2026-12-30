#pragma once

#include <stdbool.h>

#include "esp_err.h"
#include "tls_cert.h"

typedef struct {
    bool connected;
    char ssid[33];
    char ip[16];
} net_status_t;

typedef void (*net_status_fn_t)(net_status_t *out);

esp_err_t web_start(const tls_identity_t *tls, net_status_fn_t net_status);
