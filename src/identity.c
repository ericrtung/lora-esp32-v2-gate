#include "identity.h"

#include <string.h>

#include "bootloader_random.h"
#include "cryptoutil.h"
#include "esp_log.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"

static const char *TAG = "identity";

// Loads a P-256 private key from NVS, generating and persisting it on first use.
static esp_err_t load_key(nvs_handle_t nvs, const char *name, psa_algorithm_t alg,
                          psa_key_usage_t usage, mbedtls_svc_key_id_t *key,
                          uint8_t public_key[IDENTITY_PUB_LEN])
{
    uint8_t private_key[32];
    size_t size = sizeof(private_key);
    esp_err_t err = nvs_get_blob(nvs, name, private_key, &size);
    if ((err == ESP_OK && size != sizeof(private_key)) ||
        (err != ESP_OK && err != ESP_ERR_NVS_NOT_FOUND)) {
        mbedtls_platform_zeroize(private_key, sizeof(private_key));
        return err == ESP_OK ? ESP_ERR_INVALID_SIZE : err;
    }

    const bool create = err == ESP_ERR_NVS_NOT_FOUND;
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attrs, 256);
    psa_set_key_algorithm(&attrs, alg);
    psa_set_key_usage_flags(&attrs, usage | (create ? PSA_KEY_USAGE_EXPORT : 0));

    psa_status_t status = create ? psa_generate_key(&attrs, key) :
                                   psa_import_key(&attrs, private_key, size, key);
    err = ESP_OK;
    if (status == PSA_SUCCESS && create) {
        status = psa_export_key(*key, private_key, sizeof(private_key), &size);
        if (status == PSA_SUCCESS) {
            err = nvs_set_blob(nvs, name, private_key, size);
            if (err == ESP_OK) {
                err = nvs_commit(nvs);
            }
        }
        psa_destroy_key(*key);
        if (status == PSA_SUCCESS && err == ESP_OK) {
            psa_set_key_usage_flags(&attrs, usage);
            status = psa_import_key(&attrs, private_key, size, key);
        }
    }
    mbedtls_platform_zeroize(private_key, sizeof(private_key));
    psa_reset_key_attributes(&attrs);
    if (status == PSA_SUCCESS && err == ESP_OK) {
        status = psa_export_public_key(*key, public_key, IDENTITY_PUB_LEN, &size);
    }
    if (status != PSA_SUCCESS) {
        ESP_LOGE(TAG, "Key %s operation failed: %ld", name, (long)status);
        return ESP_FAIL;
    }
    return err;
}

esp_err_t identity_load(device_identity_t *identity)
{
    nvs_handle_t nvs;
    esp_err_t err = nvs_open("lora_gate", NVS_READWRITE, &nvs);
    if (err != ESP_OK) {
        return err;
    }
    // Wi-Fi is not running yet, so explicitly enable the hardware entropy source.
    bootloader_random_enable();
    err = psa_crypto_init() == PSA_SUCCESS ? ESP_OK : ESP_FAIL;
    if (err == ESP_OK) {
        err = load_key(nvs, "signing_key", PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                       PSA_KEY_USAGE_SIGN_HASH, &identity->signing_key,
                       identity->signing_public);
    }
    if (err == ESP_OK) {
        err = load_key(nvs, "enc_key", PSA_ALG_ECDH, PSA_KEY_USAGE_DERIVE,
                       &identity->encryption_key, identity->encryption_public);
    }
    bootloader_random_disable();
    nvs_close(nvs);
    if (err != ESP_OK) {
        return err;
    }
    uint8_t digest[32];
    if (crypto_sha256(identity->signing_public, IDENTITY_PUB_LEN, digest) != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    memcpy(identity->id, digest, IDENTITY_ID_LEN);
    crypto_hex(digest, sizeof(digest), identity->fingerprint);
    return ESP_OK;
}

esp_err_t identity_sign(const device_identity_t *identity, const void *data, size_t len,
                        uint8_t signature[IDENTITY_SIG_LEN])
{
    uint8_t digest[32];
    size_t sig_len;
    psa_status_t status = crypto_sha256(data, len, digest);
    if (status == PSA_SUCCESS) {
        status = psa_sign_hash(identity->signing_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest,
                               sizeof(digest), signature, IDENTITY_SIG_LEN, &sig_len);
    }
    return status == PSA_SUCCESS && sig_len == IDENTITY_SIG_LEN ? ESP_OK : ESP_FAIL;
}

bool identity_verify(const uint8_t public_key[IDENTITY_PUB_LEN], const void *data, size_t len,
                     const uint8_t signature[IDENTITY_SIG_LEN])
{
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attrs, 256);
    psa_set_key_algorithm(&attrs, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_VERIFY_HASH);
    mbedtls_svc_key_id_t key;
    uint8_t digest[32];
    psa_status_t status = crypto_sha256(data, len, digest);
    if (status == PSA_SUCCESS) {
        status = psa_import_key(&attrs, public_key, IDENTITY_PUB_LEN, &key);
    }
    psa_reset_key_attributes(&attrs);
    if (status != PSA_SUCCESS) {
        return false;
    }
    status = psa_verify_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest, sizeof(digest),
                             signature, IDENTITY_SIG_LEN);
    psa_destroy_key(key);
    return status == PSA_SUCCESS;
}

esp_err_t identity_agree(const device_identity_t *identity,
                         const uint8_t peer_public[IDENTITY_PUB_LEN], uint8_t secret[32])
{
    size_t len;
    psa_status_t status = psa_raw_key_agreement(PSA_ALG_ECDH, identity->encryption_key,
                                                peer_public, IDENTITY_PUB_LEN, secret, 32, &len);
    return status == PSA_SUCCESS && len == 32 ? ESP_OK : ESP_FAIL;
}
