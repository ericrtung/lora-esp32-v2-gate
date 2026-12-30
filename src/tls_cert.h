#pragma once

#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

typedef struct {
    uint8_t *cert;
    size_t cert_len;
    uint8_t *key;
    size_t key_len;
    // SHA-256 of the DER certificate as colon-separated hex (browser certificate viewers).
    char cert_sha256[96];
    // Base64 SHA-256 of the SubjectPublicKeyInfo (curl --pinnedpubkey 'sha256//...').
    char spki_pin[45];
} tls_identity_t;

// Loads the device's self-signed HTTPS certificate from NVS, creating it on first boot.
esp_err_t tls_cert_load(const char *common_name, tls_identity_t *out);
