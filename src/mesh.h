#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "identity.h"
#include "jsonutil.h"

enum {
    MESH_NAME_MAX = 32,
    // Largest minified JSON payloads that fit one 255-byte LoRa packet with security overhead.
    MESH_PUBLIC_MAX = 255 - 10 - 4 - IDENTITY_SIG_LEN,
    MESH_DIRECT_MAX = 255 - 10 - 8 - 4 - 12 - 16,
};

typedef void (*mesh_changed_cb_t)(void);

esp_err_t mesh_init(const device_identity_t *identity, const char *name,
                    mesh_changed_cb_t on_heard_changed);
// Sends minified-or-not JSON to the public channel (peer_hex NULL) or one peer.
esp_err_t mesh_send(const char *peer_hex, const char *json, size_t len, uint32_t *message_id);
esp_err_t mesh_set_name(const char *name);
void mesh_get_name(char out[MESH_NAME_MAX + 1]);
esp_err_t mesh_peer_set_verified(const char *peer_hex, bool verified);
esp_err_t mesh_peer_forget(const char *peer_hex);
// Clears unread counters for the public channel (peer_hex NULL) or one peer.
esp_err_t mesh_mark_read(const char *peer_hex);
void mesh_discover(void);
uint32_t mesh_heard(void);
uint32_t mesh_version(void);
unsigned mesh_active_peers(void);
bool mesh_radio_ready(void);
// Appends JSON members (without surrounding braces): self, radio, peers, messages, log.
void mesh_export(strbuf_t *sb);
// Appends this device's identity and counters as a JSON object.
void mesh_export_self(strbuf_t *sb);
// Appends a JSON array of peers or messages for the REST API.
void mesh_export_peers(strbuf_t *sb);
void mesh_export_messages(strbuf_t *sb, uint32_t after_id);
