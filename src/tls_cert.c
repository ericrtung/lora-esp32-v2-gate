#include "tls_cert.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cryptoutil.h"
#include "esp_log.h"
#include "esp_random.h"
#include "mbedtls/base64.h"
#include "mbedtls/pk.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/x509_crt.h"
#include "nvs.h"

static const char *TAG = "tls_cert";

static esp_err_t generate(const char *common_name, uint8_t *key_der, size_t *key_len,
                          uint8_t *cert_der, size_t *cert_len)
{
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attrs, 256);
    psa_set_key_algorithm(&attrs, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_EXPORT);
    mbedtls_svc_key_id_t key;
    psa_status_t status = psa_generate_key(&attrs, &key);
    psa_reset_key_attributes(&attrs);
    if (status != PSA_SUCCESS) {
        ESP_LOGE(TAG, "Generating TLS key failed: %ld", (long)status);
        return ESP_FAIL;
    }
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    int ret = mbedtls_pk_copy_from_psa(key, &pk);
    psa_destroy_key(key);

    uint8_t buf[1024];
    if (ret == 0) {
        ret = mbedtls_pk_write_key_der(&pk, buf, sizeof(buf));
        if (ret > 0) {
            memcpy(key_der, buf + sizeof(buf) - ret, ret);
            *key_len = ret;
            ret = 0;
        }
    }

    mbedtls_x509write_cert crt;
    mbedtls_x509write_crt_init(&crt);
    char subject[96];
    snprintf(subject, sizeof(subject), "CN=%s,O=LoRa Gate", common_name);
    uint8_t serial[16];
    esp_fill_random(serial, sizeof(serial));
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    char dns[64];
    snprintf(dns, sizeof(dns), "%s.local", common_name);
    mbedtls_x509_san_list san = {
        .node = {.type = MBEDTLS_X509_SAN_DNS_NAME,
                 .san.unstructured_name = {.p = (unsigned char *)dns, .len = strlen(dns)}},
    };
    if (ret == 0) {
        mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
        mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
        mbedtls_x509write_crt_set_subject_key(&crt, &pk);
        mbedtls_x509write_crt_set_issuer_key(&crt, &pk);
        ret = mbedtls_x509write_crt_set_subject_name(&crt, subject);
    }
    if (ret == 0) {
        ret = mbedtls_x509write_crt_set_issuer_name(&crt, subject);
    }
    if (ret == 0) {
        ret = mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof(serial));
    }
    if (ret == 0) {
        ret = mbedtls_x509write_crt_set_validity(&crt, "20250101000000", "20491231235959");
    }
    if (ret == 0) {
        ret = mbedtls_x509write_crt_set_basic_constraints(&crt, 0, -1);
    }
    if (ret == 0) {
        ret = mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE);
    }
    if (ret == 0) {
        ret = mbedtls_x509write_crt_set_subject_alternative_name(&crt, &san);
    }
    if (ret == 0) {
        ret = mbedtls_x509write_crt_der(&crt, buf, sizeof(buf));
        if (ret > 0) {
            memcpy(cert_der, buf + sizeof(buf) - ret, ret);
            *cert_len = ret;
            ret = 0;
        }
    }
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&pk);
    mbedtls_platform_zeroize(buf, sizeof(buf));
    if (ret != 0) {
        ESP_LOGE(TAG, "Creating certificate failed: -0x%04x", (unsigned)-ret);
        return ESP_FAIL;
    }
    return ESP_OK;
}

static esp_err_t spki_pin(const uint8_t *key_der, size_t key_len, char out[45])
{
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    uint8_t buf[200], digest[32];
    int ret = mbedtls_pk_parse_key(&pk, key_der, key_len, NULL, 0);
    if (ret == 0) {
        ret = mbedtls_pk_write_pubkey_der(&pk, buf, sizeof(buf));
    }
    mbedtls_pk_free(&pk);
    size_t olen = 0;
    if (ret > 0 && crypto_sha256(buf + sizeof(buf) - ret, ret, digest) == PSA_SUCCESS &&
        mbedtls_base64_encode((unsigned char *)out, 45, &olen, digest, sizeof(digest)) == 0) {
        out[olen] = '\0';
        return ESP_OK;
    }
    return ESP_FAIL;
}

esp_err_t tls_cert_load(const char *common_name, tls_identity_t *out)
{
    memset(out, 0, sizeof(*out));
    out->cert = malloc(1024);
    out->key = malloc(200);
    if (!out->cert || !out->key) {
        free(out->cert);
        free(out->key);
        return ESP_ERR_NO_MEM;
    }
    nvs_handle_t nvs;
    esp_err_t err = nvs_open("lora_gate", NVS_READWRITE, &nvs);
    if (err != ESP_OK) {
        return err;
    }
    out->cert_len = 1024;
    out->key_len = 200;
    err = nvs_get_blob(nvs, "tls_cert", out->cert, &out->cert_len);
    if (err == ESP_OK) {
        err = nvs_get_blob(nvs, "tls_key", out->key, &out->key_len);
    }
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGI(TAG, "Creating self-signed HTTPS certificate");
        err = generate(common_name, out->key, &out->key_len, out->cert, &out->cert_len);
        if (err == ESP_OK) {
            err = nvs_set_blob(nvs, "tls_key", out->key, out->key_len);
        }
        if (err == ESP_OK) {
            err = nvs_set_blob(nvs, "tls_cert", out->cert, out->cert_len);
        }
        if (err == ESP_OK) {
            err = nvs_commit(nvs);
        }
    }
    nvs_close(nvs);
    if (err == ESP_OK) {
        err = spki_pin(out->key, out->key_len, out->spki_pin);
    }
    uint8_t digest[32];
    if (err == ESP_OK && crypto_sha256(out->cert, out->cert_len, digest) == PSA_SUCCESS) {
        for (size_t i = 0; i < sizeof(digest); ++i) {
            snprintf(out->cert_sha256 + 3 * i, 4, i + 1 < sizeof(digest) ? "%02X:" : "%02X",
                     digest[i]);
        }
    }
    return err;
}
