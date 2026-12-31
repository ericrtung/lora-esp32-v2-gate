#include "web.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include "auth.h"
#include "cryptoutil.h"
#include "esp_heap_caps.h"
#include "esp_https_server.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "jsonutil.h"
#include "mbedtls/platform_util.h"
#include "mesh.h"

#define MAX_BODY 2048
#define SESSION_COOKIE "lg_session"
#define SESSION_COOKIE_ATTRS "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age="
#define SESSION_COOKIE_MAX_AGE "34560000"
#define SESSION_COOKIE_CAP 160

extern const char index_html_start[] asm("_binary_index_html_start");
extern const char index_html_end[] asm("_binary_index_html_end");
extern const char app_js_start[] asm("_binary_app_js_start");
extern const char app_js_end[] asm("_binary_app_js_end");
extern const char app_css_start[] asm("_binary_app_css_start");
extern const char app_css_end[] asm("_binary_app_css_end");
extern const char api_html_start[] asm("_binary_api_html_start");
extern const char api_html_end[] asm("_binary_api_html_end");
extern const char openapi_json_start[] asm("_binary_openapi_json_start");
extern const char openapi_json_end[] asm("_binary_openapi_json_end");

static const char *TAG = "web";
static char boot_id[17];
static const tls_identity_t *tls;
static net_status_fn_t get_net_status;

static const char CSP[] = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
                          "base-uri 'none'; form-action 'self'";

static void common_headers(httpd_req_t *req)
{
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    httpd_resp_set_hdr(req, "Referrer-Policy", "no-referrer");
}

// Embedded text files have a trailing NUL that must not be sent.
static esp_err_t send_static(httpd_req_t *req, const char *type, const char *start,
                             const char *end, bool html)
{
    common_headers(req);
    httpd_resp_set_type(req, type);
    httpd_resp_set_hdr(req, "Cache-Control", "no-cache");
    if (html) {
        httpd_resp_set_hdr(req, "Content-Security-Policy", CSP);
        httpd_resp_set_hdr(req, "X-Frame-Options", "DENY");
    }
    return httpd_resp_send(req, start, end - start - 1);
}

static esp_err_t index_get(httpd_req_t *req)
{
    return send_static(req, "text/html; charset=utf-8", index_html_start, index_html_end, true);
}

static esp_err_t app_js_get(httpd_req_t *req)
{
    return send_static(req, "text/javascript; charset=utf-8", app_js_start, app_js_end, false);
}

static esp_err_t app_css_get(httpd_req_t *req)
{
    return send_static(req, "text/css; charset=utf-8", app_css_start, app_css_end, false);
}

static esp_err_t api_get(httpd_req_t *req)
{
    return send_static(req, "text/html; charset=utf-8", api_html_start, api_html_end, true);
}

static esp_err_t openapi_get(httpd_req_t *req)
{
    httpd_resp_set_hdr(req, "Access-Control-Allow-Origin", "*");
    return send_static(req, "application/json", openapi_json_start, openapi_json_end, false);
}

static esp_err_t send_json(httpd_req_t *req, const char *status, const char *body, size_t len)
{
    common_headers(req);
    httpd_resp_set_status(req, status);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, body, len);
}

static esp_err_t send_error(httpd_req_t *req, const char *status, const char *code,
                            const char *message)
{
    strbuf_t sb;
    sb_init(&sb, 160);
    sb_printf(&sb, "{\"error\":{\"code\":\"%s\",\"message\":", code);
    sb_json_string(&sb, message);
    sb_puts(&sb, "}}");
    esp_err_t err = sb.failed ? httpd_resp_send_500(req) : send_json(req, status, sb.data, sb.len);
    sb_free(&sb);
    return err;
}

static esp_err_t send_sb(httpd_req_t *req, const char *status, strbuf_t *sb)
{
    esp_err_t err = sb->failed ? send_error(req, "503 Service Unavailable", "out_of_memory",
                                            "Not enough memory to build the response") :
                                 send_json(req, status, sb->data, sb->len);
    sb_free(sb);
    return err;
}

typedef enum { CALLER_NONE, CALLER_SESSION, CALLER_TOKEN } caller_t;

static void format_session_cookie(char cookie[SESSION_COOKIE_CAP], const char *session)
{
    snprintf(cookie, SESSION_COOKIE_CAP,
             SESSION_COOKIE "=%s" SESSION_COOKIE_ATTRS SESSION_COOKIE_MAX_AGE, session);
}

static caller_t authenticate(httpd_req_t *req, char renewed_cookie[SESSION_COOKIE_CAP])
{
    char header[96];
    if (httpd_req_get_hdr_value_str(req, "Authorization", header, sizeof(header)) == ESP_OK) {
        bool ok = strncmp(header, "Bearer ", 7) == 0 && auth_check_token(header + 7);
        mbedtls_platform_zeroize(header, sizeof(header));
        return ok ? CALLER_TOKEN : CALLER_NONE;
    }
    char session[AUTH_SESSION_HEX + 2];
    size_t len = sizeof(session);
    bool ok = httpd_req_get_cookie_val(req, SESSION_COOKIE, session, &len) == ESP_OK &&
              auth_check_session(session);
    if (ok && renewed_cookie) {
        format_session_cookie(renewed_cookie, session);
    }
    mbedtls_platform_zeroize(session, sizeof(session));
    return ok ? CALLER_SESSION : CALLER_NONE;
}

// Browser requests that change state must come from this origin (CSRF defence in depth on
// top of SameSite=Strict cookies and the JSON content type requirement).
static bool same_origin(httpd_req_t *req)
{
    char origin[96], host[80], expected[96];
    if (httpd_req_get_hdr_value_str(req, "Origin", origin, sizeof(origin)) != ESP_OK ||
        httpd_req_get_hdr_value_str(req, "Host", host, sizeof(host)) != ESP_OK) {
        return false;
    }
    snprintf(expected, sizeof(expected), "https://%s", host);
    return strcmp(origin, expected) == 0;
}

static bool require_auth(httpd_req_t *req, bool mutating)
{
    caller_t caller = authenticate(req, NULL);
    if (caller == CALLER_NONE) {
        send_error(req, "401 Unauthorized", "unauthorized",
                   "Sign in on the dashboard or send 'Authorization: Bearer <token>'");
        return false;
    }
    if (mutating && caller == CALLER_SESSION && !same_origin(req)) {
        send_error(req, "403 Forbidden", "forbidden", "Cross-origin request rejected");
        return false;
    }
    return true;
}

// Reads a JSON request body and returns it minified in a heap buffer.
static char *read_json_body(httpd_req_t *req, size_t *out_len)
{
    char type[48];
    if (httpd_req_get_hdr_value_str(req, "Content-Type", type, sizeof(type)) != ESP_OK ||
        strncmp(type, "application/json", 16) != 0) {
        send_error(req, "415 Unsupported Media Type", "invalid_request",
                   "Content-Type must be application/json");
        return NULL;
    }
    if (req->content_len > MAX_BODY) {
        send_error(req, "413 Content Too Large", "oversize", "Request body is too large");
        return NULL;
    }
    char *raw = malloc(req->content_len + 1);
    char *json = malloc(req->content_len + 1);
    size_t got = 0;
    while (raw && json && got < req->content_len) {
        int n = httpd_req_recv(req, raw + got, req->content_len - got);
        if (n == HTTPD_SOCK_ERR_TIMEOUT) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        got += n;
    }
    bool ok = raw && json && got == req->content_len &&
              json_minify(raw, got, json, req->content_len, out_len) && json[0] == '{';
    if (raw) {
        mbedtls_platform_zeroize(raw, req->content_len + 1);
    }
    free(raw);
    if (!ok) {
        free(json);
        send_error(req, "400 Bad Request", "invalid_json", "Body must be a JSON object");
        return NULL;
    }
    json[*out_len] = '\0';
    return json;
}

static bool member_string(const char *json, size_t len, const char *key, char *out, size_t cap)
{
    const char *value;
    size_t value_len;
    return json_member(json, len, key, &value, &value_len) &&
           json_string(value, value_len, out, cap);
}

static void append_system(strbuf_t *sb)
{
    net_status_t net;
    get_net_status(&net);
    sb_printf(sb, ",\"wifi\":{\"connected\":%s,\"ssid\":", net.connected ? "true" : "false");
    sb_json_string(sb, net.ssid);
    sb_printf(sb, ",\"ip\":\"%s\"},\"tls\":{\"cert_sha256\":\"%s\",\"spki_pin\":\"%s\"},",
              net.ip, tls->cert_sha256, tls->spki_pin);
    sb_printf(sb, "\"system\":{\"uptime_ms\":%" PRId64 ",\"free_heap\":%u,"
              "\"min_free_heap\":%u,\"api_token_set\":%s}",
              esp_timer_get_time() / 1000, (unsigned)esp_get_free_heap_size(),
              (unsigned)esp_get_minimum_free_heap_size(), auth_has_token() ? "true" : "false");
}

static esp_err_t get_state(httpd_req_t *req, const char *query)
{
    char since[12] = "";
    char client_boot[sizeof(boot_id)];
    bool same_boot = true;
    if (query) {
        httpd_query_key_value(query, "since", since, sizeof(since));
        esp_err_t err = httpd_query_key_value(query, "boot_id", client_boot, sizeof(client_boot));
        same_boot = err == ESP_ERR_NOT_FOUND ||
                    (err == ESP_OK && strcmp(boot_id, client_boot) == 0);
    }
    strbuf_t sb;
    uint32_t version = mesh_version();
    if (same_boot && since[0] && strtoul(since, NULL, 10) == version) {
        sb_init(&sb, 128);
        sb_printf(&sb, "{\"version\":%" PRIu32 ",\"boot_id\":\"%s\",\"changed\":false,\"now_ms\":%" PRId64 "}",
                  version, boot_id, esp_timer_get_time() / 1000);
        return send_sb(req, "200 OK", &sb);
    }
    sb_init(&sb, 16384);
    sb_printf(&sb, "{\"changed\":true,\"boot_id\":\"%s\",", boot_id);
    mesh_export(&sb);
    append_system(&sb);
    sb_puts(&sb, "}");
    return send_sb(req, "200 OK", &sb);
}

static esp_err_t get_self(httpd_req_t *req)
{
    strbuf_t sb;
    sb_init(&sb, 1024);
    sb_puts(&sb, "{\"self\":");
    mesh_export_self(&sb);
    sb_printf(&sb, ",\"active_peers\":%u", mesh_active_peers());
    append_system(&sb);
    sb_puts(&sb, "}");
    return send_sb(req, "200 OK", &sb);
}

static esp_err_t api_v1_get(httpd_req_t *req)
{
    char path[64];
    const char *q = strchr(req->uri, '?');
    size_t path_len = q ? (size_t)(q - req->uri) : strlen(req->uri);
    if (path_len >= sizeof(path)) {
        return send_error(req, "404 Not Found", "not_found", "Unknown endpoint");
    }
    memcpy(path, req->uri, path_len);
    path[path_len] = '\0';
    const char *query = q ? q + 1 : NULL;

    if (strcmp(path, "/api/v1/session") == 0) {
        char cookie[SESSION_COOKIE_CAP];
        caller_t caller = authenticate(req, cookie);
        strbuf_t sb;
        sb_init(&sb, 96);
        sb_printf(&sb, "{\"authenticated\":%s,\"password_set\":%s}",
                  caller != CALLER_NONE ? "true" : "false",
                  auth_has_password() ? "true" : "false");
        if (caller == CALLER_SESSION && !sb.failed) {
            httpd_resp_set_hdr(req, "Set-Cookie", cookie);
        }
        esp_err_t err = send_sb(req, "200 OK", &sb);
        mbedtls_platform_zeroize(cookie, sizeof(cookie));
        return err;
    }
    if (!require_auth(req, false)) {
        return ESP_OK;
    }
    if (strcmp(path, "/api/v1/state") == 0) {
        return get_state(req, query);
    }
    if (strcmp(path, "/api/v1/self") == 0) {
        return get_self(req);
    }
    if (strcmp(path, "/api/v1/peers") == 0) {
        strbuf_t sb;
        sb_init(&sb, 4096);
        sb_puts(&sb, "{\"peers\":");
        mesh_export_peers(&sb);
        sb_puts(&sb, "}");
        return send_sb(req, "200 OK", &sb);
    }
    if (strcmp(path, "/api/v1/messages") == 0) {
        char after[12] = "0";
        if (query) {
            httpd_query_key_value(query, "after", after, sizeof(after));
        }
        strbuf_t sb;
        sb_init(&sb, 8192);
        sb_puts(&sb, "{\"messages\":");
        mesh_export_messages(&sb, strtoul(after, NULL, 10));
        sb_puts(&sb, "}");
        return send_sb(req, "200 OK", &sb);
    }
    return send_error(req, "404 Not Found", "not_found", "Unknown endpoint");
}

static esp_err_t send_result(httpd_req_t *req, esp_err_t err)
{
    switch (err) {
    case ESP_OK:
        return send_json(req, "200 OK", "{\"ok\":true}", 11);
    case ESP_ERR_NOT_FOUND:
        return send_error(req, "404 Not Found", "unknown_peer", "No pinned peer with that id");
    case ESP_ERR_INVALID_ARG:
        return send_error(req, "400 Bad Request", "invalid_request", "Invalid value");
    default:
        return send_error(req, "500 Internal Server Error", "internal", esp_err_to_name(err));
    }
}

static esp_err_t post_login(httpd_req_t *req)
{
    if (!same_origin(req)) {
        return send_error(req, "403 Forbidden", "forbidden", "Cross-origin request rejected");
    }
    size_t len;
    char *body = read_json_body(req, &len);
    if (!body) {
        return ESP_OK;
    }
    char password[AUTH_PASSWORD_MAX + 2];
    bool have = member_string(body, len, "password", password, sizeof(password));
    mbedtls_platform_zeroize(body, len);
    free(body);
    if (!have) {
        return send_error(req, "400 Bad Request", "invalid_request", "Missing password");
    }
    char session[AUTH_SESSION_HEX + 1];
    uint32_t retry = 0;
    auth_result_t result = auth_login(password, session, &retry);
    mbedtls_platform_zeroize(password, sizeof(password));
    if (result == AUTH_NO_PASSWORD) {
        return send_error(req, "409 Conflict", "password_not_set",
                          "Set a dashboard password over USB serial first (make password)");
    }
    if (result == AUTH_LOCKED) {
        char seconds[12];
        snprintf(seconds, sizeof(seconds), "%" PRIu32, retry);
        httpd_resp_set_hdr(req, "Retry-After", seconds);
        return send_error(req, "429 Too Many Requests", "rate_limited",
                          "Too many failed attempts; try again later");
    }
    if (result == AUTH_ERROR) {
        return send_error(req, "500 Internal Server Error", "internal",
                          "Could not save dashboard session");
    }
    if (result != AUTH_OK) {
        return send_error(req, "401 Unauthorized", "unauthorized", "Wrong password");
    }
    char cookie[SESSION_COOKIE_CAP];
    format_session_cookie(cookie, session);
    httpd_resp_set_hdr(req, "Set-Cookie", cookie);
    esp_err_t err = send_json(req, "200 OK", "{\"ok\":true}", 11);
    mbedtls_platform_zeroize(cookie, sizeof(cookie));
    mbedtls_platform_zeroize(session, sizeof(session));
    return err;
}

static esp_err_t post_logout(httpd_req_t *req)
{
    if (!same_origin(req)) {
        return send_error(req, "403 Forbidden", "forbidden", "Cross-origin request rejected");
    }
    char session[AUTH_SESSION_HEX + 2];
    size_t len = sizeof(session);
    if (httpd_req_get_cookie_val(req, SESSION_COOKIE, session, &len) == ESP_OK) {
        esp_err_t err = auth_end_session(session);
        mbedtls_platform_zeroize(session, sizeof(session));
        if (err != ESP_OK) {
            return send_error(req, "500 Internal Server Error", "internal",
                              "Could not end dashboard session");
        }
    }
    httpd_resp_set_hdr(req, "Set-Cookie", SESSION_COOKIE "=" SESSION_COOKIE_ATTRS "0");
    return send_json(req, "200 OK", "{\"ok\":true}", 11);
}

static esp_err_t post_message(httpd_req_t *req, const char *body, size_t len)
{
    char to[24];
    const char *payload;
    size_t payload_len;
    if (!member_string(body, len, "to", to, sizeof(to)) ||
        !json_member(body, len, "payload", &payload, &payload_len)) {
        return send_error(req, "400 Bad Request", "invalid_request",
                          "Expected {\"to\": \"public\" | \"<peer id>\", \"payload\": <JSON>}");
    }
    bool is_public = strcmp(to, "public") == 0;
    uint32_t id = 0;
    esp_err_t err = mesh_send(is_public ? NULL : to, payload, payload_len, &id);
    switch (err) {
    case ESP_OK: {
        strbuf_t sb;
        sb_init(&sb, 64);
        sb_printf(&sb, "{\"id\":%" PRIu32 ",\"state\":\"queued\"}", id);
        return send_sb(req, "202 Accepted", &sb);
    }
    case ESP_ERR_INVALID_SIZE: {
        char message[96];
        snprintf(message, sizeof(message), "Minified payload exceeds %d bytes",
                 is_public ? MESH_PUBLIC_MAX : MESH_DIRECT_MAX);
        return send_error(req, "413 Content Too Large", "oversize", message);
    }
    case ESP_ERR_INVALID_ARG:
        return send_error(req, "400 Bad Request", "invalid_json", "payload is not valid JSON");
    case ESP_ERR_NOT_FOUND:
        return send_error(req, "404 Not Found", "unknown_peer",
                          "No pinned peer with that id; wait for its beacon");
    case ESP_ERR_NO_MEM:
        return send_error(req, "503 Service Unavailable", "queue_full",
                          "Transmit queue is full; retry shortly");
    case ESP_ERR_INVALID_STATE:
        return send_error(req, "503 Service Unavailable", "radio_unavailable",
                          "The LoRa radio is not available");
    default:
        return send_error(req, "500 Internal Server Error", "internal", esp_err_to_name(err));
    }
}

// Matches /api/v1/peers/<16 hex>/<suffix>; copies the id when it matches.
static bool match_peer(const char *path, const char *suffix, char id[17])
{
    static const char prefix[] = "/api/v1/peers/";
    if (strncmp(path, prefix, sizeof(prefix) - 1) != 0) {
        return false;
    }
    const char *p = path + sizeof(prefix) - 1;
    size_t n = strcspn(p, "/");
    if (n != 16 || strcmp(p + n, suffix) != 0) {
        return false;
    }
    memcpy(id, p, 16);
    id[16] = '\0';
    return true;
}

static esp_err_t api_v1_post(httpd_req_t *req)
{
    const char *path = req->uri;
    if (strchr(path, '?')) {
        return send_error(req, "400 Bad Request", "invalid_request", "Unexpected query string");
    }
    if (strcmp(path, "/api/v1/login") == 0) {
        return post_login(req);
    }
    if (strcmp(path, "/api/v1/logout") == 0) {
        return post_logout(req);
    }
    if (!require_auth(req, true)) {
        return ESP_OK;
    }
    if (strcmp(path, "/api/v1/discover") == 0) {
        mesh_discover();
        return send_result(req, ESP_OK);
    }
    size_t len;
    char *body = read_json_body(req, &len);
    if (!body) {
        return ESP_OK;
    }
    char id[17], text[40];
    esp_err_t err;
    if (strcmp(path, "/api/v1/messages") == 0) {
        err = post_message(req, body, len);
    } else if (strcmp(path, "/api/v1/self") == 0) {
        err = member_string(body, len, "name", text, sizeof(text)) ?
              send_result(req, mesh_set_name(text)) :
              send_error(req, "400 Bad Request", "invalid_request", "Expected {\"name\": \"...\"}");
    } else if (strcmp(path, "/api/v1/read") == 0) {
        bool ok = member_string(body, len, "channel", text, sizeof(text));
        err = !ok ? send_error(req, "400 Bad Request", "invalid_request",
                               "Expected {\"channel\": \"public\" | \"<peer id>\"}") :
              send_result(req, mesh_mark_read(strcmp(text, "public") == 0 ? NULL : text));
    } else if (match_peer(path, "/verify", id)) {
        const char *value;
        size_t value_len;
        bool ok = json_member(body, len, "verified", &value, &value_len);
        bool verified = ok && value_len == 4 && memcmp(value, "true", 4) == 0;
        ok = ok && (verified || (value_len == 5 && memcmp(value, "false", 5) == 0));
        err = ok ? send_result(req, mesh_peer_set_verified(id, verified)) :
              send_error(req, "400 Bad Request", "invalid_request",
                         "Expected {\"verified\": true | false}");
    } else {
        err = send_error(req, "404 Not Found", "not_found", "Unknown endpoint");
    }
    free(body);
    return err;
}

static esp_err_t api_v1_delete(httpd_req_t *req)
{
    if (!require_auth(req, true)) {
        return ESP_OK;
    }
    char id[17];
    if (match_peer(req->uri, "", id)) {
        return send_result(req, mesh_peer_forget(id));
    }
    return send_error(req, "404 Not Found", "not_found", "Unknown endpoint");
}

static esp_err_t not_found(httpd_req_t *req, httpd_err_code_t code)
{
    send_error(req, "404 Not Found", "not_found", "Unknown path; see /api for documentation");
    return ESP_OK;
}

static esp_err_t redirect_get(httpd_req_t *req)
{
    net_status_t net;
    get_net_status(&net);
    char location[48];
    snprintf(location, sizeof(location), "https://%s/", net.connected ? net.ip : "");
    httpd_resp_set_status(req, "301 Moved Permanently");
    httpd_resp_set_hdr(req, "Location", location);
    return httpd_resp_send(req, NULL, 0);
}

esp_err_t web_start(const tls_identity_t *identity, net_status_fn_t net_status)
{
    uint8_t boot_random[8];
    esp_fill_random(boot_random, sizeof(boot_random));
    crypto_hex(boot_random, sizeof(boot_random), boot_id);
    tls = identity;
    get_net_status = net_status;

    httpd_ssl_config_t conf = HTTPD_SSL_CONFIG_DEFAULT();
    conf.servercert = tls->cert;
    conf.servercert_len = tls->cert_len;
    conf.prvtkey_pem = tls->key;
    conf.prvtkey_len = tls->key_len;
    conf.httpd.max_uri_handlers = 12;
    conf.httpd.max_resp_headers = 12;
    conf.httpd.max_open_sockets = 3;
    conf.httpd.stack_size = 12288;
    conf.httpd.uri_match_fn = httpd_uri_match_wildcard;
    httpd_handle_t server;
    esp_err_t err = httpd_ssl_start(&server, &conf);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "HTTPS server failed: %s", esp_err_to_name(err));
        return err;
    }
    const httpd_uri_t routes[] = {
        {.uri = "/", .method = HTTP_GET, .handler = index_get},
        {.uri = "/app.js", .method = HTTP_GET, .handler = app_js_get},
        {.uri = "/app.css", .method = HTTP_GET, .handler = app_css_get},
        {.uri = "/api", .method = HTTP_GET, .handler = api_get},
        {.uri = "/api/", .method = HTTP_GET, .handler = api_get},
        {.uri = "/api/openapi.json", .method = HTTP_GET, .handler = openapi_get},
        {.uri = "/api/v1/*", .method = HTTP_GET, .handler = api_v1_get},
        {.uri = "/api/v1/*", .method = HTTP_POST, .handler = api_v1_post},
        {.uri = "/api/v1/*", .method = HTTP_DELETE, .handler = api_v1_delete},
    };
    for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); ++i) {
        httpd_register_uri_handler(server, &routes[i]);
    }
    httpd_register_err_handler(server, HTTPD_404_NOT_FOUND, not_found);

    httpd_config_t plain = HTTPD_DEFAULT_CONFIG();
    plain.ctrl_port = ESP_HTTPD_DEF_CTRL_PORT + 2;
    plain.max_open_sockets = 2;
    plain.max_uri_handlers = 1;
    plain.uri_match_fn = httpd_uri_match_wildcard;
    httpd_handle_t redirect;
    if (httpd_start(&redirect, &plain) == ESP_OK) {
        const httpd_uri_t any = {.uri = "/*", .method = HTTP_GET, .handler = redirect_get};
        httpd_register_uri_handler(redirect, &any);
    } else {
        ESP_LOGW(TAG, "HTTP redirect server unavailable");
    }
    ESP_LOGI(TAG, "HTTPS server started");
    return ESP_OK;
}
