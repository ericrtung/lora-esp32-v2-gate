#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "psa/crypto.h"

enum { IDENTITY_ID_LEN = 8, IDENTITY_PUB_LEN = 65, IDENTITY_SIG_LEN = 64 };

typedef struct {
    mbedtls_svc_key_id_t signing_key;
    mbedtls_svc_key_id_t encryption_key;
    uint8_t signing_public[IDENTITY_PUB_LEN];
    uint8_t encryption_public[IDENTITY_PUB_LEN];
    // First bytes of the signing-key fingerprint; used as the device address on air.
    uint8_t id[IDENTITY_ID_LEN];
    char fingerprint[65];
} device_identity_t;

esp_err_t identity_load(device_identity_t *identity);
esp_err_t identity_sign(const device_identity_t *identity, const void *data, size_t len,
                        uint8_t signature[IDENTITY_SIG_LEN]);
bool identity_verify(const uint8_t public_key[IDENTITY_PUB_LEN], const void *data, size_t len,
                     const uint8_t signature[IDENTITY_SIG_LEN]);
esp_err_t identity_agree(const device_identity_t *identity,
                         const uint8_t peer_public[IDENTITY_PUB_LEN], uint8_t secret[32]);
