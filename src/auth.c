#include "auth.h"

#include <string.h>

#include "cryptoutil.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"

#define PBKDF2_ITERATIONS 10000
#define SESSION_IDLE_MS (12LL * 3600 * 1000)
#define SESSION_MAX_MS (7LL * 24 * 3600 * 1000)
#define MAX_SESSIONS 4

typedef struct {
    uint8_t salt[16];
    uint32_t iterations;
    uint8_t hash[32];
} password_record_t;

typedef struct {
    bool used;
    uint8_t hash[32];
    int64_t created_ms;
    int64_t last_ms;
} session_t;

static SemaphoreHandle_t lock;
static password_record_t password;
static bool have_password;
static uint8_t token_hash[32];
static bool have_token;
static session_t sessions[MAX_SESSIONS];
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
    esp_err_t err = save("pw_hash", &rec, sizeof(rec));
    if (err == ESP_OK) {
        xSemaphoreTake(lock, portMAX_DELAY);
        password = rec;
        have_password = true;
        // A new password signs out every existing dashboard session.
        memset(sessions, 0, sizeof(sessions));
        failures = 0;
        locked_until_ms = 0;
        xSemaphoreGive(lock);
    }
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
    failures = 0;
    session_t *slot = &sessions[0];
    for (size_t i = 0; i < MAX_SESSIONS; ++i) {
        if (!sessions[i].used) {
            slot = &sessions[i];
            break;
        }
        if (sessions[i].last_ms < slot->last_ms) {
            slot = &sessions[i];
        }
    }
    uint8_t raw[32];
    esp_fill_random(raw, sizeof(raw));
    crypto_hex(raw, sizeof(raw), session);
    crypto_sha256(session, AUTH_SESSION_HEX, slot->hash);
    slot->used = true;
    slot->created_ms = slot->last_ms = now_ms();
    mbedtls_platform_zeroize(raw, sizeof(raw));
    xSemaphoreGive(lock);
    return AUTH_OK;
}

static session_t *find_session(const char *session)
{
    uint8_t hash[32];
    if (!session || strlen(session) != AUTH_SESSION_HEX ||
        crypto_sha256(session, AUTH_SESSION_HEX, hash) != PSA_SUCCESS) {
        return NULL;
    }
    int64_t now = now_ms();
    for (size_t i = 0; i < MAX_SESSIONS; ++i) {
        session_t *s = &sessions[i];
        if (s->used && crypto_equal(s->hash, hash, sizeof(hash))) {
            if (now - s->last_ms > SESSION_IDLE_MS || now - s->created_ms > SESSION_MAX_MS) {
                s->used = false;
                return NULL;
            }
            return s;
        }
    }
    return NULL;
}

bool auth_check_session(const char *session)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    session_t *s = find_session(session);
    if (s) {
        s->last_ms = now_ms();
    }
    xSemaphoreGive(lock);
    return s != NULL;
}

void auth_end_session(const char *session)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    session_t *s = find_session(session);
    if (s) {
        s->used = false;
    }
    xSemaphoreGive(lock);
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
