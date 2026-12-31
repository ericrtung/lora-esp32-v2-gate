#include "auth.h"

#include <string.h>

#include "cryptoutil.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"

#define PBKDF2_ITERATIONS 10000
#define MAX_SESSIONS 4
#define SESSION_KEY "sessions_v1"

typedef struct {
    uint8_t salt[16];
    uint32_t iterations;
    uint8_t hash[32];
} password_record_t;

typedef struct {
    uint8_t password_salt[16];
    uint8_t count;
    uint8_t hashes[MAX_SESSIONS][32];
} session_store_t;

static const char *TAG = "auth";
static SemaphoreHandle_t lock;
static password_record_t password;
static bool have_password;
static uint8_t token_hash[32];
static bool have_token;
static session_store_t sessions;
static unsigned failures;
static int64_t locked_until_ms;

static int64_t now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

static esp_err_t save(const char *key, const void *data, size_t len)
{
    nvs_handle_t nvs;
    esp_err_t err = nvs_open("lora_gate", NVS_READWRITE, &nvs);
    if (err == ESP_OK) {
        err = nvs_set_blob(nvs, key, data, len);
        if (err == ESP_OK) {
            err = nvs_commit(nvs);
        }
        nvs_close(nvs);
    }
    return err;
}

static esp_err_t save_sessions(const session_store_t *next)
{
    esp_err_t err = save(SESSION_KEY, next, sizeof(*next));
    if (err == ESP_OK) {
        sessions = *next;
    } else {
        ESP_LOGE(TAG, "Storing dashboard sessions failed: %s", esp_err_to_name(err));
    }
    return err;
}

esp_err_t auth_init(void)
{
    lock = xSemaphoreCreateMutex();
    if (!lock) {
        return ESP_ERR_NO_MEM;
    }
    nvs_handle_t nvs;
    esp_err_t err = nvs_open("lora_gate", NVS_READONLY, &nvs);
    if (err != ESP_OK) {
        return err;
    }
    size_t size = sizeof(password);
    have_password = nvs_get_blob(nvs, "pw_hash", &password, &size) == ESP_OK &&
                    size == sizeof(password) && password.iterations > 0;
    size = sizeof(token_hash);
    have_token = nvs_get_blob(nvs, "tok_hash", token_hash, &size) == ESP_OK &&
                 size == sizeof(token_hash);
    if (have_password) {
        session_store_t saved;
        size = sizeof(saved);
        err = nvs_get_blob(nvs, SESSION_KEY, &saved, &size);
        if (err == ESP_OK && size == sizeof(saved) && saved.count <= MAX_SESSIONS) {
            if (memcmp(saved.password_salt, password.salt, sizeof(password.salt)) == 0) {
                sessions = saved;
            }
        } else if (err != ESP_ERR_NVS_NOT_FOUND) {
            ESP_LOGE(TAG, "Loading dashboard sessions failed: %s",
                     esp_err_to_name(err == ESP_OK ? ESP_ERR_INVALID_SIZE : err));
        }
    }
    nvs_close(nvs);
    return ESP_OK;
}

bool auth_has_password(void)
{
    return have_password;
}

bool auth_has_token(void)
{
    return have_token;
}

esp_err_t auth_set_password(const char *text)
{
    size_t len = strlen(text);
    if (len < AUTH_PASSWORD_MIN || len > AUTH_PASSWORD_MAX) {
        return ESP_ERR_INVALID_ARG;
    }
    password_record_t rec = {.iterations = PBKDF2_ITERATIONS};
    esp_fill_random(rec.salt, sizeof(rec.salt));
    if (crypto_pbkdf2_sha256(text, len, rec.salt, sizeof(rec.salt), rec.iterations,
                             rec.hash) != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    xSemaphoreTake(lock, portMAX_DELAY);
    esp_err_t err = save("pw_hash", &rec, sizeof(rec));
    if (err == ESP_OK) {
        password = rec;
        have_password = true;
        // The new salt also invalidates the previously stored sessions after a reboot.
        memset(&sessions, 0, sizeof(sessions));
        failures = 0;
        locked_until_ms = 0;
    }
    xSemaphoreGive(lock);
    mbedtls_platform_zeroize(&rec, sizeof(rec));
    return err;
}

esp_err_t auth_new_token(char out[AUTH_TOKEN_CHARS + 1])
{
    uint8_t raw[32], hash[32];
    esp_fill_random(raw, sizeof(raw));
    memcpy(out, "lg_", 3);
    crypto_hex(raw, sizeof(raw), out + 3);
    mbedtls_platform_zeroize(raw, sizeof(raw));
    esp_err_t err = crypto_sha256(out, AUTH_TOKEN_CHARS, hash) == PSA_SUCCESS ?
                    save("tok_hash", hash, sizeof(hash)) : ESP_FAIL;
    if (err == ESP_OK) {
        xSemaphoreTake(lock, portMAX_DELAY);
        memcpy(token_hash, hash, sizeof(hash));
        have_token = true;
        xSemaphoreGive(lock);
    } else {
        mbedtls_platform_zeroize(out, AUTH_TOKEN_CHARS + 1);
    }
    return err;
}

auth_result_t auth_login(const char *text, char session[AUTH_SESSION_HEX + 1],
                         uint32_t *retry_after)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    if (!have_password) {
        xSemaphoreGive(lock);
        return AUTH_NO_PASSWORD;
    }
    int64_t now = now_ms();
    if (now < locked_until_ms) {
        *retry_after = (locked_until_ms - now + 999) / 1000;
        xSemaphoreGive(lock);
        return AUTH_LOCKED;
    }
    password_record_t rec = password;
    xSemaphoreGive(lock);

    uint8_t hash[32];
    size_t len = strnlen(text, AUTH_PASSWORD_MAX + 1);
    bool ok = len <= AUTH_PASSWORD_MAX &&
              crypto_pbkdf2_sha256(text, len, rec.salt, sizeof(rec.salt), rec.iterations,
                                   hash) == PSA_SUCCESS &&
              crypto_equal(hash, rec.hash, sizeof(hash));
    mbedtls_platform_zeroize(hash, sizeof(hash));

    xSemaphoreTake(lock, portMAX_DELAY);
    if (memcmp(rec.salt, password.salt, sizeof(rec.salt)) != 0) {
        xSemaphoreGive(lock);
        return AUTH_DENIED;
    }
    if (!ok) {
        ++failures;
        // Exponential lockout after repeated failures: 2 s, 4 s, ... capped at 5 minutes.
        if (failures >= 3) {
            unsigned shift = failures - 2 > 8 ? 8 : failures - 2;
            int64_t delay = 1000LL << shift;
            locked_until_ms = now_ms() + (delay > 300000 ? 300000 : delay);
        }
        xSemaphoreGive(lock);
        return AUTH_DENIED;
    }
    session_store_t next = sessions;
    memcpy(next.password_salt, password.salt, sizeof(next.password_salt));
    if (next.count == MAX_SESSIONS) {
        memmove(next.hashes, next.hashes + 1, (MAX_SESSIONS - 1) * sizeof(next.hashes[0]));
        --next.count;
    }
    uint8_t raw[32];
    esp_fill_random(raw, sizeof(raw));
    crypto_hex(raw, sizeof(raw), session);
    mbedtls_platform_zeroize(raw, sizeof(raw));
    esp_err_t err = ESP_FAIL;
    if (crypto_sha256(session, AUTH_SESSION_HEX, next.hashes[next.count]) == PSA_SUCCESS) {
        ++next.count;
        err = save_sessions(&next);
    } else {
        ESP_LOGE(TAG, "Hashing dashboard session failed");
    }
    if (err != ESP_OK) {
        mbedtls_platform_zeroize(session, AUTH_SESSION_HEX + 1);
    } else {
        failures = 0;
        locked_until_ms = 0;
    }
    xSemaphoreGive(lock);
    return err == ESP_OK ? AUTH_OK : AUTH_ERROR;
}

static esp_err_t find_session(const char *session, int *index)
{
    *index = -1;
    if (!session || strlen(session) != AUTH_SESSION_HEX) {
        return ESP_OK;
    }
    uint8_t hash[32];
    if (crypto_sha256(session, AUTH_SESSION_HEX, hash) != PSA_SUCCESS) {
        ESP_LOGE(TAG, "Hashing dashboard session failed");
        return ESP_FAIL;
    }
    for (int i = 0; i < sessions.count; ++i) {
        if (crypto_equal(sessions.hashes[i], hash, sizeof(hash))) {
            *index = i;
            break;
        }
    }
    return ESP_OK;
}

bool auth_check_session(const char *session)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    int index;
    bool ok = find_session(session, &index) == ESP_OK && index >= 0;
    if (ok && index < sessions.count - 1) {
        // Keep recency in RAM; ordinary polling must not write to flash.
        uint8_t hash[sizeof(sessions.hashes[0])];
        memcpy(hash, sessions.hashes[index], sizeof(hash));
        memmove(sessions.hashes[index], sessions.hashes[index + 1],
                (sessions.count - index - 1) * sizeof(hash));
        memcpy(sessions.hashes[sessions.count - 1], hash, sizeof(hash));
    }
    xSemaphoreGive(lock);
    return ok;
}

esp_err_t auth_end_session(const char *session)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    int index;
    esp_err_t err = find_session(session, &index);
    if (err == ESP_OK && index >= 0) {
        session_store_t next = sessions;
        --next.count;
        if (index < next.count) {
            memmove(next.hashes[index], next.hashes[index + 1],
                    (next.count - index) * sizeof(next.hashes[0]));
        }
        memset(next.hashes[next.count], 0, sizeof(next.hashes[0]));
        err = save_sessions(&next);
    }
    xSemaphoreGive(lock);
    return err;
}

bool auth_check_token(const char *token)
{
    uint8_t hash[32];
    if (!token || strlen(token) != AUTH_TOKEN_CHARS ||
        crypto_sha256(token, AUTH_TOKEN_CHARS, hash) != PSA_SUCCESS) {
        return false;
    }
    xSemaphoreTake(lock, portMAX_DELAY);
    bool ok = have_token && crypto_equal(hash, token_hash, sizeof(hash));
    xSemaphoreGive(lock);
    return ok;
}
