#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

enum { AUTH_SESSION_HEX = 64, AUTH_TOKEN_CHARS = 3 + 64, AUTH_PASSWORD_MIN = 10,
       AUTH_PASSWORD_MAX = 64 };

typedef enum { AUTH_OK, AUTH_DENIED, AUTH_LOCKED, AUTH_NO_PASSWORD, AUTH_ERROR } auth_result_t;

esp_err_t auth_init(void);
bool auth_has_password(void);
bool auth_has_token(void);
esp_err_t auth_set_password(const char *password);
// Generates a new API token (replacing the previous one) and writes it to out.
esp_err_t auth_new_token(char out[AUTH_TOKEN_CHARS + 1]);
// On AUTH_LOCKED, retry_after receives the remaining lockout in seconds.
auth_result_t auth_login(const char *password, char session[AUTH_SESSION_HEX + 1],
                         uint32_t *retry_after);
bool auth_check_session(const char *session);
esp_err_t auth_end_session(const char *session);
bool auth_check_token(const char *token);
