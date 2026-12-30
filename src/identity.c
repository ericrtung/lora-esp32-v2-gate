#include "identity.h"

#include <stdio.h>

#include "bootloader_random.h"
#include "esp_log.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"

esp_err_t identity_load(device_identity_t *identity)
{
    nvs_handle_t nvs;
    esp_err_t err = nvs_open("lora_gate", NVS_READWRITE, &nvs);
    if (err != ESP_OK) {
        return err;
    }

    uint8_t private_key[32];
    size_t size = sizeof(private_key);
    err = nvs_get_blob(nvs, "signing_key", private_key, &size);
    if ((err == ESP_OK && size != sizeof(private_key)) ||
        (err != ESP_OK && err != ESP_ERR_NVS_NOT_FOUND)) {
        mbedtls_platform_zeroize(private_key, sizeof(private_key));
        nvs_close(nvs);
        return err == ESP_OK ? ESP_ERR_INVALID_SIZE : err;
    }

    const bool create = err == ESP_ERR_NVS_NOT_FOUND;
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attrs, 256);
    psa_set_key_algorithm(&attrs, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_HASH |
                            (create ? PSA_KEY_USAGE_EXPORT : 0));

    // At this point Wi-Fi is not running, so explicitly enable the hardware entropy source.
    bootloader_random_enable();
    psa_status_t status = psa_crypto_init();
    if (status == PSA_SUCCESS) {
        status = create ? psa_generate_key(&attrs, &identity->signing_key) :
                          psa_import_key(&attrs, private_key, size, &identity->signing_key);
    }
    bootloader_random_disable();
    if (status == PSA_SUCCESS && create) {
        status = psa_export_key(identity->signing_key, private_key, sizeof(private_key), &size);
        if (status == PSA_SUCCESS) {
            err = nvs_set_blob(nvs, "signing_key", private_key, size);
            if (err == ESP_OK) {
                err = nvs_commit(nvs);
            }
        }
        psa_destroy_key(identity->signing_key);
        if (status == PSA_SUCCESS && err == ESP_OK) {
            psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_HASH);
            status = psa_import_key(&attrs, private_key, size, &identity->signing_key);
        }
    }
    mbedtls_platform_zeroize(private_key, sizeof(private_key));
    psa_reset_key_attributes(&attrs);
    nvs_close(nvs);

    uint8_t public_key[65], digest[32];
    if (status == PSA_SUCCESS && err == ESP_OK) {
        status = psa_export_public_key(identity->signing_key, public_key, sizeof(public_key), &size);
    }
    if (status == PSA_SUCCESS && err == ESP_OK) {
        status = psa_hash_compute(PSA_ALG_SHA_256, public_key, size, digest, sizeof(digest), &size);
    }
    if (status != PSA_SUCCESS) {
        ESP_LOGE("identity", "Signing identity operation failed: %ld", (long)status);
        return ESP_FAIL;
    }
    if (err != ESP_OK) {
        return err;
    }
    for (size_t i = 0; i < sizeof(digest); ++i) {
        snprintf(&identity->fingerprint[2 * i], 3, "%02x", digest[i]);
    }
    return ESP_OK;
}
