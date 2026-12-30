#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "psa/crypto.h"

psa_status_t crypto_sha256(const void *data, size_t len, uint8_t out[32]);
psa_status_t crypto_hmac_sha256(const uint8_t *key, size_t key_len, const void *data, size_t len,
                                uint8_t out[32]);
psa_status_t crypto_hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm,
                                size_t ikm_len, const void *info, size_t info_len, uint8_t *out,
                                size_t out_len);
psa_status_t crypto_pbkdf2_sha256(const void *password, size_t password_len, const uint8_t *salt,
                                  size_t salt_len, uint32_t iterations, uint8_t out[32]);
bool crypto_equal(const void *a, const void *b, size_t len);
void crypto_hex(const uint8_t *data, size_t len, char *out);
bool crypto_unhex(const char *hex, uint8_t *out, size_t len);
