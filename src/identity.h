#pragma once

#include "esp_err.h"
#include "psa/crypto.h"

typedef struct {
    mbedtls_svc_key_id_t signing_key;
    char fingerprint[65];
} device_identity_t;

esp_err_t identity_load(device_identity_t *identity);
