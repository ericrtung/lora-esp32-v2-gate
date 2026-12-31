#include "mesh.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cryptoutil.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"
#include "radio.h"

enum {
    VERSION = 1,
    TYPE_BEACON = 1, TYPE_PUBLIC = 2, TYPE_DIRECT = 3, TYPE_ACK = 4,
    HDR = 2 + IDENTITY_ID_LEN,
    NONCE_LEN = 12, TAG_LEN = 16,
    BEACON_REQUEST = 1,
    MAX_PEERS = 16, MAX_MESSAGES = 32, MAX_LOG = 24, MAX_PENDING = 4, MAX_ATTEMPTS = 4,
    PEER_ACTIVE_MS = 15 * 60 * 1000,
    BEACON_PERIOD_MS = 120 * 1000,
};

typedef enum { MSG_RECEIVED, MSG_QUEUED, MSG_SENT, MSG_ACKED, MSG_FAILED } msg_state_t;
typedef enum { REPLAY_FRESH, REPLAY_DUPLICATE, REPLAY_REJECT } replay_t;

typedef struct {
    uint8_t id[IDENTITY_ID_LEN];
    uint8_t sign_pub[IDENTITY_PUB_LEN];
    uint8_t enc_pub[IDENTITY_PUB_LEN];
    char name[MESH_NAME_MAX + 1];
    uint8_t verified;
    uint16_t epoch;
} peer_record_t;

typedef struct {
    bool used;
    peer_record_t rec;
    char fingerprint[65];
    bool keys_ready;
    uint8_t aead_key[32];
    uint8_t ack_key[32];
    int64_t last_seen_ms;
    int rssi;
    float snr;
    bool have_seq;
    uint32_t max_seq;
    uint32_t window;
    uint32_t heard;
    unsigned unread;
} peer_t;

typedef struct {
    uint32_t id;
    bool direct;
    bool outgoing;
    uint8_t peer[IDENTITY_ID_LEN];
    char peer_name[MESH_NAME_MAX + 1];
    uint32_t seq;
    int64_t at_ms;
    msg_state_t state;
    uint8_t attempts;
    int16_t rssi;
    float snr;
    uint16_t len;
    char payload[MESH_DIRECT_MAX + 1];
} message_t;

typedef struct {
    int64_t at_ms;
    uint32_t message_id;
    bool tx;
    uint8_t type;
    uint8_t peer[IDENTITY_ID_LEN];
    bool has_peer;
    uint8_t len;
    int16_t rssi;
    float snr;
    char note[24];
} log_entry_t;

typedef struct {
    bool used;
    bool in_radio;
    uint32_t message_id;
    uint8_t peer[IDENTITY_ID_LEN];
    uint32_t seq;
    uint8_t attempts;
    int64_t next_ms;
    uint8_t len;
    uint8_t frame[RADIO_MAX_PACKET];
} pending_t;

typedef struct {
    uint8_t len;
    int16_t rssi;
    float snr;
    uint8_t data[RADIO_MAX_PACKET];
} rx_item_t;

static const char *TAG = "mesh";
static const device_identity_t *self;
static char self_name[MESH_NAME_MAX + 1];
static SemaphoreHandle_t lock;
static QueueHandle_t rx_queue;
static mesh_changed_cb_t heard_changed;

static peer_t peers[MAX_PEERS];
static message_t messages[MAX_MESSAGES];
static size_t message_head, message_count;
static log_entry_t radio_log[MAX_LOG];
static size_t log_head, log_count;
static pending_t pending[MAX_PENDING];

static uint32_t next_message_id = 1;
static uint32_t version = 1;
static uint32_t heard;
static unsigned public_unread;
static uint16_t epoch;
static uint16_t counter;
static int64_t beacon_due_ms;
static bool beacon_request;
static int64_t last_reply_ms = -100000, last_request_ms = -100000;
static bool radio_ok;

static int64_t now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = v >> 24;
    p[1] = v >> 16;
    p[2] = v >> 8;
    p[3] = v;
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void id_hex(const uint8_t id[IDENTITY_ID_LEN], char out[2 * IDENTITY_ID_LEN + 1])
{
    crypto_hex(id, IDENTITY_ID_LEN, out);
}

static bool parse_id(const char *hex, uint8_t id[IDENTITY_ID_LEN])
{
    return hex && crypto_unhex(hex, id, IDENTITY_ID_LEN);
}

static void changed(void)
{
    ++version;
}

static void add_log_entry(bool tx, uint8_t type, const uint8_t *peer, size_t len, int rssi,
                          float snr, const char *note, uint32_t message_id)
{
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    log_entry_t *e = &radio_log[log_head];
    *e = (log_entry_t){.at_ms = now_ms(), .message_id = message_id, .tx = tx, .type = type,
                       .len = len, .rssi = rssi, .snr = snr, .has_peer = peer != NULL};
    if (peer) {
        memcpy(e->peer, peer, IDENTITY_ID_LEN);
    }
    snprintf(e->note, sizeof(e->note), "%s", note);
    log_head = (log_head + 1) % MAX_LOG;
    if (log_count < MAX_LOG) {
        ++log_count;
    }
    changed();
    xSemaphoreGiveRecursive(lock);
}

static void add_log(bool tx, uint8_t type, const uint8_t *peer, size_t len, int rssi, float snr,
                    const char *note)
{
    add_log_entry(tx, type, peer, len, rssi, snr, note, 0);
}

static uint32_t next_seq(void)
{
    if (++counter == 0) {
        // Out of sequence numbers for this boot epoch; persist a new epoch first.
        nvs_handle_t nvs;
        ++epoch;
        if (nvs_open("lora_gate", NVS_READWRITE, &nvs) == ESP_OK) {
            nvs_set_u16(nvs, "epoch", epoch);
            nvs_commit(nvs);
            nvs_close(nvs);
        }
        counter = 1;
    }
    return (uint32_t)epoch << 16 | counter;
}

static peer_t *find_peer(const uint8_t id[IDENTITY_ID_LEN])
{
    for (size_t i = 0; i < MAX_PEERS; ++i) {
        if (peers[i].used && memcmp(peers[i].rec.id, id, IDENTITY_ID_LEN) == 0) {
            return &peers[i];
        }
    }
    return NULL;
}

static void save_peer(const peer_t *peer)
{
    char key[8];
    snprintf(key, sizeof(key), "peer%u", (unsigned)(peer - peers));
    nvs_handle_t nvs;
    esp_err_t err = nvs_open("lora_gate", NVS_READWRITE, &nvs);
    if (err == ESP_OK) {
        err = nvs_set_blob(nvs, key, &peer->rec, sizeof(peer->rec));
        if (err == ESP_OK) {
            err = nvs_commit(nvs);
        }
        nvs_close(nvs);
    }
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Saving %s failed: %s", key, esp_err_to_name(err));
    }
}

static void erase_peer(peer_t *peer)
{
    char key[8];
    snprintf(key, sizeof(key), "peer%u", (unsigned)(peer - peers));
    nvs_handle_t nvs;
    if (nvs_open("lora_gate", NVS_READWRITE, &nvs) == ESP_OK) {
        nvs_erase_key(nvs, key);
        nvs_commit(nvs);
        nvs_close(nvs);
    }
    mbedtls_platform_zeroize(peer, sizeof(*peer));
}

static bool valid_name(const char *name, size_t len)
{
    if (len == 0 || len > MESH_NAME_MAX) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        if (name[i] < 0x20 || name[i] > 0x7e) {
            return false;
        }
    }
    return true;
}

static esp_err_t derive_keys(peer_t *peer)
{
    if (peer->keys_ready) {
        return ESP_OK;
    }
    uint8_t secret[32], okm[64], info[4 + 2 * IDENTITY_ID_LEN];
    memcpy(info, "keys", 4);
    bool self_first = memcmp(self->id, peer->rec.id, IDENTITY_ID_LEN) < 0;
    memcpy(info + 4, self_first ? self->id : peer->rec.id, IDENTITY_ID_LEN);
    memcpy(info + 4 + IDENTITY_ID_LEN, self_first ? peer->rec.id : self->id, IDENTITY_ID_LEN);
    esp_err_t err = identity_agree(self, peer->rec.enc_pub, secret);
    if (err == ESP_OK) {
        static const uint8_t salt[] = "lora-gate v1";
        err = crypto_hkdf_sha256(salt, sizeof(salt) - 1, secret, sizeof(secret), info,
                                 sizeof(info), okm, sizeof(okm)) == PSA_SUCCESS ? ESP_OK : ESP_FAIL;
    }
    if (err == ESP_OK) {
        memcpy(peer->aead_key, okm, 32);
        memcpy(peer->ack_key, okm + 32, 32);
        peer->keys_ready = true;
    }
    mbedtls_platform_zeroize(secret, sizeof(secret));
    mbedtls_platform_zeroize(okm, sizeof(okm));
    return err;
}

static replay_t replay_check(const peer_t *peer, uint32_t seq)
{
    if (!peer->have_seq) {
        return (seq >> 16) >= peer->rec.epoch ? REPLAY_FRESH : REPLAY_REJECT;
    }
    if (seq > peer->max_seq) {
        return REPLAY_FRESH;
    }
    uint32_t diff = peer->max_seq - seq;
    if (diff >= 32) {
        return REPLAY_REJECT;
    }
    return peer->window & (1u << diff) ? REPLAY_DUPLICATE : REPLAY_FRESH;
}

static void replay_commit(peer_t *peer, uint32_t seq)
{
    if (!peer->have_seq) {
        peer->have_seq = true;
        peer->max_seq = seq;
        peer->window = 1;
    } else if (seq > peer->max_seq) {
        uint32_t shift = seq - peer->max_seq;
        peer->window = shift >= 32 ? 1 : peer->window << shift | 1;
        peer->max_seq = seq;
    } else {
        peer->window |= 1u << (peer->max_seq - seq);
    }
    if ((seq >> 16) > peer->rec.epoch) {
        peer->rec.epoch = seq >> 16;
        save_peer(peer);
    }
}

static message_t *add_message(bool direct, bool outgoing, const uint8_t *peer, uint32_t seq,
                              const char *payload, size_t len)
{
    message_t *m = &messages[message_head];
    *m = (message_t){.id = next_message_id++, .direct = direct, .outgoing = outgoing,
                     .seq = seq, .at_ms = now_ms(), .len = len};
    memcpy(m->peer, peer, IDENTITY_ID_LEN);
    const peer_t *p = find_peer(peer);
    snprintf(m->peer_name, sizeof(m->peer_name), "%s",
             p ? p->rec.name : memcmp(peer, self->id, IDENTITY_ID_LEN) == 0 ? self_name : "");
    memcpy(m->payload, payload, len);
    m->payload[len] = '\0';
    message_head = (message_head + 1) % MAX_MESSAGES;
    if (message_count < MAX_MESSAGES) {
        ++message_count;
    }
    changed();
    return m;
}

static message_t *find_message(uint32_t id)
{
    for (size_t i = 0; i < message_count; ++i) {
        if (messages[i].id == id) {
            return &messages[i];
        }
    }
    return NULL;
}

static void schedule_beacon(int64_t delay_ms, bool request)
{
    int64_t due = now_ms() + delay_ms;
    if (due < beacon_due_ms) {
        beacon_due_ms = due;
    }
    beacon_request |= request;
}

static void request_unknown(void)
{
    if (now_ms() - last_request_ms > 15000) {
        last_request_ms = now_ms();
        schedule_beacon(200 + esp_random() % 1000, true);
    }
}

static void send_beacon(bool request)
{
    uint8_t frame[RADIO_MAX_PACKET];
    size_t name_len = strlen(self_name);
    frame[0] = VERSION;
    frame[1] = TYPE_BEACON;
    memcpy(frame + 2, self->id, IDENTITY_ID_LEN);
    size_t n = HDR;
    frame[n++] = request ? BEACON_REQUEST : 0;
    put32(frame + n, next_seq());
    n += 4;
    memcpy(frame + n, self->signing_public, IDENTITY_PUB_LEN);
    n += IDENTITY_PUB_LEN;
    memcpy(frame + n, self->encryption_public, IDENTITY_PUB_LEN);
    n += IDENTITY_PUB_LEN;
    frame[n++] = name_len;
    memcpy(frame + n, self_name, name_len);
    n += name_len;
    if (identity_sign(self, frame, n, frame + n) != ESP_OK) {
        ESP_LOGE(TAG, "Signing beacon failed");
        return;
    }
    n += IDENTITY_SIG_LEN;
    bool queued = radio_send(frame, n, 0);
    add_log(true, TYPE_BEACON, NULL, n, 0, 0, !queued ? "queue full" :
            request ? "discovery request" : "beacon");
}

static void send_ack(peer_t *peer, uint32_t seq)
{
    uint8_t frame[HDR + IDENTITY_ID_LEN + 4 + TAG_LEN], mac[32];
    frame[0] = VERSION;
    frame[1] = TYPE_ACK;
    memcpy(frame + 2, self->id, IDENTITY_ID_LEN);
    memcpy(frame + HDR, peer->rec.id, IDENTITY_ID_LEN);
    put32(frame + HDR + IDENTITY_ID_LEN, seq);
    size_t n = HDR + IDENTITY_ID_LEN + 4;
    if (crypto_hmac_sha256(peer->ack_key, 32, frame, n, mac) != PSA_SUCCESS) {
        return;
    }
    memcpy(frame + n, mac, TAG_LEN);
    bool queued = radio_send(frame, sizeof(frame), 0);
    add_log(true, TYPE_ACK, peer->rec.id, sizeof(frame), 0, 0, queued ? "ack" : "queue full");
}

static peer_t *pin_peer(const uint8_t *id, const uint8_t *sign_pub, const uint8_t *enc_pub,
                        const char *name, size_t name_len)
{
    peer_t *slot = NULL;
    for (size_t i = 0; i < MAX_PEERS && !slot; ++i) {
        if (!peers[i].used) {
            slot = &peers[i];
        }
    }
    if (!slot) {
        // Replace the least recently seen unverified peer.
        for (size_t i = 0; i < MAX_PEERS; ++i) {
            if (!peers[i].rec.verified &&
                (!slot || peers[i].last_seen_ms < slot->last_seen_ms)) {
                slot = &peers[i];
            }
        }
        if (!slot) {
            return NULL;
        }
        erase_peer(slot);
    }
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    memcpy(slot->rec.id, id, IDENTITY_ID_LEN);
    memcpy(slot->rec.sign_pub, sign_pub, IDENTITY_PUB_LEN);
    memcpy(slot->rec.enc_pub, enc_pub, IDENTITY_PUB_LEN);
    memcpy(slot->rec.name, name, name_len);
    slot->last_seen_ms = -1;
    uint8_t digest[32];
    crypto_sha256(sign_pub, IDENTITY_PUB_LEN, digest);
    crypto_hex(digest, sizeof(digest), slot->fingerprint);
    save_peer(slot);
    return slot;
}

static void touch_peer(peer_t *peer, int rssi, float snr)
{
    peer->last_seen_ms = now_ms();
    peer->rssi = rssi;
    peer->snr = snr;
}

static void handle_beacon(const uint8_t *f, size_t len, int rssi, float snr)
{
    const size_t fixed = HDR + 1 + 4 + 2 * IDENTITY_PUB_LEN + 1;
    if (len < fixed + 1 + IDENTITY_SIG_LEN) {
        add_log(false, TYPE_BEACON, NULL, len, rssi, snr, "malformed");
        return;
    }
    const uint8_t *src = f + 2;
    uint8_t flags = f[HDR];
    uint32_t seq = get32(f + HDR + 1);
    const uint8_t *sign_pub = f + HDR + 5;
    const uint8_t *enc_pub = sign_pub + IDENTITY_PUB_LEN;
    size_t name_len = f[fixed - 1];
    const char *name = (const char *)f + fixed;
    if (fixed + name_len + IDENTITY_SIG_LEN != len || !valid_name(name, name_len)) {
        add_log(false, TYPE_BEACON, src, len, rssi, snr, "malformed");
        return;
    }
    uint8_t digest[32];
    crypto_sha256(sign_pub, IDENTITY_PUB_LEN, digest);
    if (memcmp(digest, src, IDENTITY_ID_LEN) != 0) {
        add_log(false, TYPE_BEACON, src, len, rssi, snr, "id mismatch");
        return;
    }
    if (!identity_verify(sign_pub, f, len - IDENTITY_SIG_LEN, f + len - IDENTITY_SIG_LEN)) {
        add_log(false, TYPE_BEACON, src, len, rssi, snr, "bad signature");
        return;
    }

    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    peer_t *peer = find_peer(src);
    bool is_new = peer == NULL;
    if (is_new) {
        peer = pin_peer(src, sign_pub, enc_pub, name, name_len);
        if (!peer) {
            add_log(false, TYPE_BEACON, src, len, rssi, snr, "peer table full");
            xSemaphoreGiveRecursive(lock);
            return;
        }
    } else if (replay_check(peer, seq) != REPLAY_FRESH) {
        add_log(false, TYPE_BEACON, src, len, rssi, snr, "replay");
        xSemaphoreGiveRecursive(lock);
        return;
    }
    bool was_active = peer->last_seen_ms >= 0 && now_ms() - peer->last_seen_ms < PEER_ACTIVE_MS;
    bool dirty = false;
    if (memcmp(peer->rec.enc_pub, enc_pub, IDENTITY_PUB_LEN) != 0) {
        memcpy(peer->rec.enc_pub, enc_pub, IDENTITY_PUB_LEN);
        mbedtls_platform_zeroize(peer->aead_key, sizeof(peer->aead_key));
        mbedtls_platform_zeroize(peer->ack_key, sizeof(peer->ack_key));
        peer->keys_ready = false;
        dirty = true;
    }
    if (strlen(peer->rec.name) != name_len || memcmp(peer->rec.name, name, name_len) != 0) {
        memset(peer->rec.name, 0, sizeof(peer->rec.name));
        memcpy(peer->rec.name, name, name_len);
        dirty = true;
    }
    replay_commit(peer, seq);
    if (dirty && !is_new) {
        save_peer(peer);
    }
    touch_peer(peer, rssi, snr);
    add_log(false, TYPE_BEACON, src, len, rssi, snr,
            is_new ? "new peer" : flags & BEACON_REQUEST ? "discovery request" : "beacon");
    if ((flags & BEACON_REQUEST || is_new || !was_active) && now_ms() - last_reply_ms > 5000) {
        last_reply_ms = now_ms();
        schedule_beacon(300 + esp_random() % 2000, false);
    }
    xSemaphoreGiveRecursive(lock);
}

static bool accept_payload(const uint8_t *data, size_t len, char *out, size_t cap,
                           size_t *out_len)
{
    return json_minify((const char *)data, len, out, cap, out_len) && *out_len == len;
}

static void count_heard(void)
{
    ++heard;
}

static bool handle_public(const uint8_t *f, size_t len, int rssi, float snr)
{
    const uint8_t *src = f + 2;
    if (len < HDR + 4 + 1 + IDENTITY_SIG_LEN) {
        add_log(false, TYPE_PUBLIC, src, len, rssi, snr, "malformed");
        return false;
    }
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    peer_t *peer = find_peer(src);
    uint8_t sign_pub[IDENTITY_PUB_LEN];
    if (peer) {
        memcpy(sign_pub, peer->rec.sign_pub, sizeof(sign_pub));
    } else {
        add_log(false, TYPE_PUBLIC, src, len, rssi, snr, "unknown sender");
        request_unknown();
    }
    xSemaphoreGiveRecursive(lock);
    if (!peer) {
        return false;
    }
    if (!identity_verify(sign_pub, f, len - IDENTITY_SIG_LEN, f + len - IDENTITY_SIG_LEN)) {
        xSemaphoreTakeRecursive(lock, portMAX_DELAY);
        add_log(false, TYPE_PUBLIC, src, len, rssi, snr, "bad signature");
        xSemaphoreGiveRecursive(lock);
        return false;
    }
    uint32_t seq = get32(f + HDR);
    const uint8_t *payload = f + HDR + 4;
    size_t payload_len = len - HDR - 4 - IDENTITY_SIG_LEN;
    char json[MESH_DIRECT_MAX + 1];
    size_t json_len;
    bool counted = false;
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    peer = find_peer(src);
    if (!peer) {
        add_log(false, TYPE_PUBLIC, src, len, rssi, snr, "unknown sender");
    } else if (replay_check(peer, seq) != REPLAY_FRESH) {
        add_log(false, TYPE_PUBLIC, src, len, rssi, snr, "replay");
    } else if (!accept_payload(payload, payload_len, json, sizeof(json), &json_len)) {
        add_log(false, TYPE_PUBLIC, src, len, rssi, snr, "invalid json");
    } else {
        replay_commit(peer, seq);
        touch_peer(peer, rssi, snr);
        message_t *m = add_message(false, false, src, seq, json, json_len);
        m->rssi = rssi;
        m->snr = snr;
        ++peer->heard;
        ++public_unread;
        count_heard();
        counted = true;
        add_log_entry(false, TYPE_PUBLIC, src, len, rssi, snr, "accepted", m->id);
    }
    xSemaphoreGiveRecursive(lock);
    return counted;
}

static psa_status_t aead(bool encrypt, const uint8_t key[32], const uint8_t *nonce,
                         const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t in_len,
                         uint8_t *out, size_t out_cap, size_t *out_len)
{
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attrs, 256);
    psa_set_key_algorithm(&attrs, PSA_ALG_GCM);
    psa_set_key_usage_flags(&attrs, encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT);
    psa_key_id_t id;
    psa_status_t status = psa_import_key(&attrs, key, 32, &id);
    psa_reset_key_attributes(&attrs);
    if (status != PSA_SUCCESS) {
        return status;
    }
    status = encrypt ?
             psa_aead_encrypt(id, PSA_ALG_GCM, nonce, NONCE_LEN, aad, aad_len, in, in_len, out,
                              out_cap, out_len) :
             psa_aead_decrypt(id, PSA_ALG_GCM, nonce, NONCE_LEN, aad, aad_len, in, in_len, out,
                              out_cap, out_len);
    psa_destroy_key(id);
    return status;
}

static bool handle_direct(const uint8_t *f, size_t len, int rssi, float snr)
{
    const uint8_t *src = f + 2;
    const size_t aad_len = HDR + IDENTITY_ID_LEN + 4;
    if (len < aad_len + NONCE_LEN + 1 + TAG_LEN) {
        add_log(false, TYPE_DIRECT, src, len, rssi, snr, "malformed");
        return false;
    }
    if (memcmp(f + HDR, self->id, IDENTITY_ID_LEN) != 0) {
        xSemaphoreTakeRecursive(lock, portMAX_DELAY);
        add_log(false, TYPE_DIRECT, src, len, rssi, snr, "for another device");
        xSemaphoreGiveRecursive(lock);
        return false;
    }
    uint32_t seq = get32(f + HDR + IDENTITY_ID_LEN);
    uint8_t plain[MESH_DIRECT_MAX];
    size_t plain_len = 0;
    bool counted = false;

    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    peer_t *peer = find_peer(src);
    const char *note = NULL;
    if (!peer) {
        note = "unknown sender";
        request_unknown();
    } else if (derive_keys(peer) != ESP_OK) {
        note = "key agreement failed";
    } else if (replay_check(peer, seq) == REPLAY_REJECT) {
        note = "replay";
    } else if (aead(false, peer->aead_key, f + aad_len, f, aad_len, f + aad_len + NONCE_LEN,
                    len - aad_len - NONCE_LEN, plain, sizeof(plain), &plain_len) != PSA_SUCCESS) {
        note = "bad tag";
    } else if (replay_check(peer, seq) == REPLAY_DUPLICATE) {
        touch_peer(peer, rssi, snr);
        note = "duplicate";
        send_ack(peer, seq);
    } else {
        char json[MESH_DIRECT_MAX + 1];
        size_t json_len;
        if (!accept_payload(plain, plain_len, json, sizeof(json), &json_len)) {
            note = "invalid json";
        } else {
            replay_commit(peer, seq);
            touch_peer(peer, rssi, snr);
            message_t *m = add_message(true, false, src, seq, json, json_len);
            m->rssi = rssi;
            m->snr = snr;
            ++peer->heard;
            ++peer->unread;
            count_heard();
            counted = true;
            note = "accepted";
            send_ack(peer, seq);
        }
    }
    add_log(false, TYPE_DIRECT, src, len, rssi, snr, note);
    xSemaphoreGiveRecursive(lock);
    mbedtls_platform_zeroize(plain, sizeof(plain));
    return counted;
}

static void handle_ack(const uint8_t *f, size_t len, int rssi, float snr)
{
    const uint8_t *src = f + 2;
    const size_t n = HDR + IDENTITY_ID_LEN + 4;
    if (len != n + TAG_LEN) {
        add_log(false, TYPE_ACK, src, len, rssi, snr, "malformed");
        return;
    }
    if (memcmp(f + HDR, self->id, IDENTITY_ID_LEN) != 0) {
        xSemaphoreTakeRecursive(lock, portMAX_DELAY);
        add_log(false, TYPE_ACK, src, len, rssi, snr, "for another device");
        xSemaphoreGiveRecursive(lock);
        return;
    }
    uint32_t seq = get32(f + HDR + IDENTITY_ID_LEN);
    uint8_t mac[32];
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    peer_t *peer = find_peer(src);
    const char *note = "no matching message";
    if (!peer || derive_keys(peer) != ESP_OK) {
        note = "unknown sender";
    } else if (crypto_hmac_sha256(peer->ack_key, 32, f, n, mac) != PSA_SUCCESS ||
               !crypto_equal(mac, f + n, TAG_LEN)) {
        note = "bad tag";
    } else {
        touch_peer(peer, rssi, snr);
        for (size_t i = 0; i < MAX_PENDING; ++i) {
            pending_t *p = &pending[i];
            if (p->used && p->seq == seq && memcmp(p->peer, src, IDENTITY_ID_LEN) == 0) {
                message_t *m = find_message(p->message_id);
                if (m) {
                    m->state = MSG_ACKED;
                }
                p->used = false;
                note = "delivered";
                changed();
            }
        }
    }
    add_log(false, TYPE_ACK, src, len, rssi, snr, note);
    xSemaphoreGiveRecursive(lock);
}

static void handle_packet(const rx_item_t *item)
{
    const uint8_t *f = item->data;
    if (item->len < HDR || f[0] != VERSION) {
        xSemaphoreTakeRecursive(lock, portMAX_DELAY);
        add_log(false, item->len > 1 ? f[1] : 0, NULL, item->len, item->rssi, item->snr,
                "unknown format");
        xSemaphoreGiveRecursive(lock);
        return;
    }
    if (memcmp(f + 2, self->id, IDENTITY_ID_LEN) == 0) {
        xSemaphoreTakeRecursive(lock, portMAX_DELAY);
        add_log(false, f[1], f + 2, item->len, item->rssi, item->snr, "own id (reflected)");
        xSemaphoreGiveRecursive(lock);
        return;
    }
    bool counted = false;
    switch (f[1]) {
    case TYPE_BEACON:
        handle_beacon(f, item->len, item->rssi, item->snr);
        break;
    case TYPE_PUBLIC:
        counted = handle_public(f, item->len, item->rssi, item->snr);
        break;
    case TYPE_DIRECT:
        counted = handle_direct(f, item->len, item->rssi, item->snr);
        break;
    case TYPE_ACK:
        handle_ack(f, item->len, item->rssi, item->snr);
        break;
    default:
        xSemaphoreTakeRecursive(lock, portMAX_DELAY);
        add_log(false, f[1], f + 2, item->len, item->rssi, item->snr, "unknown type");
        xSemaphoreGiveRecursive(lock);
    }
    if (counted && heard_changed) {
        heard_changed();
    }
}

static void on_rx(const uint8_t *data, size_t len, int rssi, float snr)
{
    rx_item_t item = {.len = len, .rssi = rssi, .snr = snr};
    memcpy(item.data, data, len);
    if (xQueueSend(rx_queue, &item, 0) != pdTRUE) {
        ESP_LOGW(TAG, "RX queue full; packet dropped");
    }
}

static void on_tx(uint32_t cookie, bool sent)
{
    if (cookie == 0) {
        return;
    }
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    message_t *m = find_message(cookie);
    pending_t *p = NULL;
    for (size_t i = 0; i < MAX_PENDING; ++i) {
        if (pending[i].used && pending[i].message_id == cookie) {
            p = &pending[i];
        }
    }
    if (p) {
        p->in_radio = false;
        // Wait for the ACK, backing off on each attempt.
        p->next_ms = now_ms() + 2500LL * p->attempts + esp_random() % 1000;
    }
    if (m && m->state == MSG_QUEUED) {
        m->state = sent ? MSG_SENT : (p ? MSG_QUEUED : MSG_FAILED);
    }
    changed();
    xSemaphoreGiveRecursive(lock);
}

static void service_pending(void)
{
    for (size_t i = 0; i < MAX_PENDING; ++i) {
        pending_t *p = &pending[i];
        if (!p->used || p->in_radio || now_ms() < p->next_ms) {
            continue;
        }
        message_t *m = find_message(p->message_id);
        if (p->attempts >= MAX_ATTEMPTS) {
            if (m) {
                m->state = MSG_FAILED;
            }
            p->used = false;
            add_log(true, TYPE_DIRECT, p->peer, p->len, 0, 0, "no ack; failed");
            continue;
        }
        if (radio_send(p->frame, p->len, p->message_id)) {
            ++p->attempts;
            p->in_radio = true;
            if (m) {
                m->attempts = p->attempts;
            }
            add_log(true, TYPE_DIRECT, p->peer, p->len, 0, 0,
                    p->attempts > 1 ? "retry" : "direct");
        } else {
            p->next_ms = now_ms() + 500;
        }
    }
}

static void mesh_task(void *arg)
{
    rx_item_t item;
    for (;;) {
        if (xQueueReceive(rx_queue, &item, pdMS_TO_TICKS(200)) == pdTRUE) {
            handle_packet(&item);
        }
        xSemaphoreTakeRecursive(lock, portMAX_DELAY);
        if (radio_ok && now_ms() >= beacon_due_ms) {
            bool request = beacon_request;
            beacon_due_ms = now_ms() + BEACON_PERIOD_MS + esp_random() % 30000;
            beacon_request = false;
            send_beacon(request);
        }
        if (radio_ok) {
            service_pending();
        }
        xSemaphoreGiveRecursive(lock);
    }
}

esp_err_t mesh_init(const device_identity_t *identity, const char *name,
                    mesh_changed_cb_t on_heard_changed)
{
    self = identity;
    heard_changed = on_heard_changed;
    snprintf(self_name, sizeof(self_name), "%s", name);
    lock = xSemaphoreCreateRecursiveMutex();
    rx_queue = xQueueCreate(4, sizeof(rx_item_t));
    if (!lock || !rx_queue) {
        return ESP_ERR_NO_MEM;
    }

    nvs_handle_t nvs;
    esp_err_t err = nvs_open("lora_gate", NVS_READWRITE, &nvs);
    if (err != ESP_OK) {
        return err;
    }
    nvs_get_u16(nvs, "epoch", &epoch);
    ++epoch;
    err = nvs_set_u16(nvs, "epoch", epoch);
    if (err == ESP_OK) {
        err = nvs_commit(nvs);
    }
    for (size_t i = 0; i < MAX_PEERS; ++i) {
        char key[8];
        snprintf(key, sizeof(key), "peer%u", (unsigned)i);
        size_t size = sizeof(peers[i].rec);
        if (nvs_get_blob(nvs, key, &peers[i].rec, &size) == ESP_OK &&
            size == sizeof(peers[i].rec) && peers[i].rec.name[MESH_NAME_MAX] == '\0') {
            uint8_t digest[32];
            crypto_sha256(peers[i].rec.sign_pub, IDENTITY_PUB_LEN, digest);
            if (memcmp(digest, peers[i].rec.id, IDENTITY_ID_LEN) == 0) {
                peers[i].used = true;
                peers[i].last_seen_ms = -1;
                crypto_hex(digest, sizeof(digest), peers[i].fingerprint);
            }
        }
    }
    nvs_close(nvs);
    if (err != ESP_OK) {
        return err;
    }

    err = radio_init(on_rx, on_tx);
    radio_ok = err == ESP_OK;
    if (!radio_ok) {
        ESP_LOGE(TAG, "LoRa radio unavailable: %s", esp_err_to_name(err));
    }
    // Announce ourselves shortly after boot and ask nearby devices to respond.
    beacon_due_ms = now_ms() + 1000 + esp_random() % 2000;
    beacon_request = true;
    return xTaskCreate(mesh_task, "mesh", 8192, NULL, 5, NULL) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}

esp_err_t mesh_send(const char *peer_hex, const char *json, size_t len, uint32_t *message_id)
{
    char payload[MESH_DIRECT_MAX + 1];
    size_t payload_len;
    const size_t limit = peer_hex ? MESH_DIRECT_MAX : MESH_PUBLIC_MAX;
    char *minified = malloc(len ? len : 1);
    if (!minified) {
        return ESP_ERR_NO_MEM;
    }
    bool valid = json_minify(json, len, minified, len, &payload_len);
    if (valid && payload_len <= limit) {
        memcpy(payload, minified, payload_len);
    }
    free(minified);
    if (!valid) {
        return ESP_ERR_INVALID_ARG;
    }
    if (payload_len > limit) {
        return ESP_ERR_INVALID_SIZE;
    }
    uint8_t dst[IDENTITY_ID_LEN];
    if (peer_hex && !parse_id(peer_hex, dst)) {
        return ESP_ERR_NOT_FOUND;
    }
    if (!radio_ok) {
        return ESP_ERR_INVALID_STATE;
    }

    uint8_t frame[RADIO_MAX_PACKET];
    frame[0] = VERSION;
    frame[1] = peer_hex ? TYPE_DIRECT : TYPE_PUBLIC;
    memcpy(frame + 2, self->id, IDENTITY_ID_LEN);
    esp_err_t err = ESP_OK;
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    if (!peer_hex) {
        uint32_t seq = next_seq();
        put32(frame + HDR, seq);
        memcpy(frame + HDR + 4, payload, payload_len);
        size_t n = HDR + 4 + payload_len;
        if (identity_sign(self, frame, n, frame + n) != ESP_OK) {
            err = ESP_FAIL;
        } else {
            n += IDENTITY_SIG_LEN;
            message_t *m = add_message(false, true, self->id, seq, payload, payload_len);
            if (radio_send(frame, n, m->id)) {
                m->state = MSG_QUEUED;
                m->attempts = 1;
                *message_id = m->id;
                add_log_entry(true, TYPE_PUBLIC, NULL, n, 0, 0, "public", m->id);
            } else {
                m->state = MSG_FAILED;
                err = ESP_ERR_NO_MEM;
            }
        }
        xSemaphoreGiveRecursive(lock);
        return err;
    }

    peer_t *peer = find_peer(dst);
    pending_t *slot = NULL;
    for (size_t i = 0; i < MAX_PENDING && !slot; ++i) {
        if (!pending[i].used) {
            slot = &pending[i];
        }
    }
    if (!peer) {
        err = ESP_ERR_NOT_FOUND;
    } else if (!slot) {
        err = ESP_ERR_NO_MEM;
    } else if (derive_keys(peer) != ESP_OK) {
        err = ESP_FAIL;
    } else {
        uint32_t seq = next_seq();
        memcpy(frame + HDR, dst, IDENTITY_ID_LEN);
        put32(frame + HDR + IDENTITY_ID_LEN, seq);
        const size_t aad_len = HDR + IDENTITY_ID_LEN + 4;
        esp_fill_random(frame + aad_len, NONCE_LEN);
        size_t out_len;
        if (aead(true, peer->aead_key, frame + aad_len, frame, aad_len, (const uint8_t *)payload,
                 payload_len, frame + aad_len + NONCE_LEN,
                 sizeof(frame) - aad_len - NONCE_LEN, &out_len) != PSA_SUCCESS) {
            err = ESP_FAIL;
        } else {
            message_t *m = add_message(true, true, dst, seq, payload, payload_len);
            m->state = MSG_QUEUED;
            *slot = (pending_t){.used = true, .message_id = m->id, .seq = seq,
                                .len = aad_len + NONCE_LEN + out_len, .next_ms = 0};
            memcpy(slot->peer, dst, IDENTITY_ID_LEN);
            memcpy(slot->frame, frame, slot->len);
            *message_id = m->id;
            service_pending();
        }
    }
    xSemaphoreGiveRecursive(lock);
    return err;
}

esp_err_t mesh_set_name(const char *name)
{
    size_t len = strlen(name);
    if (!valid_name(name, len)) {
        return ESP_ERR_INVALID_ARG;
    }
    nvs_handle_t nvs;
    esp_err_t err = nvs_open("lora_gate", NVS_READWRITE, &nvs);
    if (err == ESP_OK) {
        err = nvs_set_str(nvs, "name", name);
        if (err == ESP_OK) {
            err = nvs_commit(nvs);
        }
        nvs_close(nvs);
    }
    if (err == ESP_OK) {
        xSemaphoreTakeRecursive(lock, portMAX_DELAY);
        snprintf(self_name, sizeof(self_name), "%s", name);
        schedule_beacon(200, false);
        changed();
        xSemaphoreGiveRecursive(lock);
    }
    return err;
}

void mesh_get_name(char out[MESH_NAME_MAX + 1])
{
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    memcpy(out, self_name, MESH_NAME_MAX + 1);
    xSemaphoreGiveRecursive(lock);
}

static esp_err_t with_peer(const char *peer_hex, int action)
{
    uint8_t id[IDENTITY_ID_LEN];
    if (!parse_id(peer_hex, id)) {
        return ESP_ERR_NOT_FOUND;
    }
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    peer_t *peer = find_peer(id);
    if (peer) {
        if (action == 0 || action == 1) {
            peer->rec.verified = action;
            save_peer(peer);
        } else if (action == 2) {
            for (size_t i = 0; i < MAX_PENDING; ++i) {
                if (pending[i].used && memcmp(pending[i].peer, id, IDENTITY_ID_LEN) == 0) {
                    message_t *m = find_message(pending[i].message_id);
                    if (m) {
                        m->state = MSG_FAILED;
                    }
                    pending[i].used = false;
                }
            }
            erase_peer(peer);
        } else {
            peer->unread = 0;
        }
        changed();
    }
    xSemaphoreGiveRecursive(lock);
    return peer ? ESP_OK : ESP_ERR_NOT_FOUND;
}

esp_err_t mesh_peer_set_verified(const char *peer_hex, bool verified)
{
    return with_peer(peer_hex, verified ? 1 : 0);
}

esp_err_t mesh_peer_forget(const char *peer_hex)
{
    return with_peer(peer_hex, 2);
}

esp_err_t mesh_mark_read(const char *peer_hex)
{
    if (peer_hex) {
        return with_peer(peer_hex, 3);
    }
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    public_unread = 0;
    changed();
    xSemaphoreGiveRecursive(lock);
    return ESP_OK;
}

void mesh_discover(void)
{
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    schedule_beacon(100, true);
    xSemaphoreGiveRecursive(lock);
}

uint32_t mesh_heard(void)
{
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    uint32_t value = heard;
    xSemaphoreGiveRecursive(lock);
    return value;
}

uint32_t mesh_version(void)
{
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    uint32_t value = version;
    xSemaphoreGiveRecursive(lock);
    return value;
}

static bool peer_active(const peer_t *peer)
{
    return peer->last_seen_ms >= 0 && now_ms() - peer->last_seen_ms < PEER_ACTIVE_MS;
}

unsigned mesh_active_peers(void)
{
    unsigned count = 0;
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    for (size_t i = 0; i < MAX_PEERS; ++i) {
        count += peers[i].used && peer_active(&peers[i]);
    }
    xSemaphoreGiveRecursive(lock);
    return count;
}

bool mesh_radio_ready(void)
{
    return radio_ok;
}

static const char *type_name(uint8_t type)
{
    switch (type) {
    case TYPE_BEACON: return "beacon";
    case TYPE_PUBLIC: return "public";
    case TYPE_DIRECT: return "direct";
    case TYPE_ACK: return "ack";
    default: return "unknown";
    }
}

static const char *state_name(msg_state_t state)
{
    static const char *names[] = {"received", "queued", "sent", "delivered", "failed"};
    return names[state];
}

static void export_peers_locked(strbuf_t *sb)
{
    sb_puts(sb, "[");
    bool first = true;
    for (size_t i = 0; i < MAX_PEERS; ++i) {
        const peer_t *p = &peers[i];
        if (!p->used) {
            continue;
        }
        bool conflict = strcmp(p->rec.name, self_name) == 0;
        for (size_t j = 0; j < MAX_PEERS && !conflict; ++j) {
            conflict = j != i && peers[j].used && strcmp(peers[j].rec.name, p->rec.name) == 0;
        }
        char id[17];
        id_hex(p->rec.id, id);
        sb_printf(sb, "%s{\"id\":\"%s\",\"name\":", first ? "" : ",", id);
        sb_json_string(sb, p->rec.name);
        sb_printf(sb, ",\"fingerprint\":\"%s\",\"short_id\":\"%s\",\"verified\":%s,"
                  "\"name_conflict\":%s,\"active\":%s,",
                  p->fingerprint, p->fingerprint + 60, p->rec.verified ? "true" : "false",
                  conflict ? "true" : "false", peer_active(p) ? "true" : "false");
        if (p->last_seen_ms >= 0) {
            sb_printf(sb, "\"last_seen_ms\":%" PRId64 ",\"rssi\":%d,\"snr\":%.1f,",
                      p->last_seen_ms, p->rssi, p->snr);
        } else {
            sb_puts(sb, "\"last_seen_ms\":null,\"rssi\":null,\"snr\":null,");
        }
        sb_printf(sb, "\"heard\":%" PRIu32 ",\"unread\":%u}", p->heard, p->unread);
        first = false;
    }
    sb_puts(sb, "]");
}

static void export_messages_locked(strbuf_t *sb, uint32_t after_id)
{
    sb_puts(sb, "[");
    bool first = true;
    size_t start = (message_head + MAX_MESSAGES - message_count) % MAX_MESSAGES;
    for (size_t k = 0; k < message_count; ++k) {
        const message_t *m = &messages[(start + k) % MAX_MESSAGES];
        if (m->id <= after_id) {
            continue;
        }
        char peer[17];
        id_hex(m->peer, peer);
        sb_printf(sb, "%s{\"id\":%" PRIu32 ",\"channel\":\"%s\",\"direction\":\"%s\","
                  "\"%s\":\"%s\",\"%s\":",
                  first ? "" : ",", m->id, m->direct ? "direct" : "public",
                  m->outgoing ? "out" : "in", m->outgoing ? "to" : "from",
                  m->outgoing && !m->direct ? "public" : peer,
                  m->outgoing ? "to_name" : "from_name");
        sb_json_string(sb, m->outgoing && !m->direct ? "" : m->peer_name);
        sb_printf(sb, ",\"seq\":%" PRIu32 ",\"at_ms\":%" PRId64 ",\"state\":\"%s\","
                  "\"attempts\":%u,",
                  m->seq, m->at_ms, state_name(m->state), m->attempts);
        if (!m->outgoing) {
            sb_printf(sb, "\"rssi\":%d,\"snr\":%.1f,", m->rssi, m->snr);
        }
        sb_puts(sb, "\"payload\":");
        sb_append(sb, m->payload, m->len);
        sb_puts(sb, "}");
        first = false;
    }
    sb_puts(sb, "]");
}

void mesh_export_peers(strbuf_t *sb)
{
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    export_peers_locked(sb);
    xSemaphoreGiveRecursive(lock);
}

void mesh_export_messages(strbuf_t *sb, uint32_t after_id)
{
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    export_messages_locked(sb, after_id);
    xSemaphoreGiveRecursive(lock);
}

void mesh_export_self(strbuf_t *sb)
{
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    char id[17];
    id_hex(self->id, id);
    sb_printf(sb, "{\"id\":\"%s\",\"name\":", id);
    sb_json_string(sb, self_name);
    sb_printf(sb, ",\"fingerprint\":\"%s\",\"short_id\":\"%s\",\"heard\":%" PRIu32 ","
              "\"public_unread\":%u,\"radio_ready\":%s,"
              "\"limits\":{\"public\":%d,\"direct\":%d}}",
              self->fingerprint, self->fingerprint + 60, heard, public_unread,
              radio_ok ? "true" : "false", MESH_PUBLIC_MAX, MESH_DIRECT_MAX);
    xSemaphoreGiveRecursive(lock);
}

void mesh_export(strbuf_t *sb)
{
    radio_stats_t rs;
    radio_get_stats(&rs);
    xSemaphoreTakeRecursive(lock, portMAX_DELAY);
    sb_printf(sb, "\"version\":%" PRIu32 ",\"now_ms\":%" PRId64 ",\"self\":", version,
              now_ms());
    mesh_export_self(sb);
    sb_puts(sb, ",");
    sb_printf(sb, "\"radio\":{\"ready\":%s,\"frequency_hz\":%lu,\"bandwidth_hz\":%lu,"
              "\"spreading_factor\":%d,\"coding_rate\":\"4/%d\",\"tx_power_dbm\":%d,",
              radio_ok ? "true" : "false", RADIO_FREQUENCY_HZ, RADIO_BANDWIDTH_HZ,
              RADIO_SPREADING_FACTOR, RADIO_CODING_RATE, RADIO_TX_POWER_DBM);
    sb_printf(sb, "\"rx_packets\":%" PRIu32 ",\"rx_crc_errors\":%" PRIu32 ","
              "\"tx_packets\":%" PRIu32 ",\"tx_dropped\":%" PRIu32 ",\"airtime_ms\":%" PRIu32
              ",\"queued\":%u},",
              rs.rx_packets, rs.rx_crc_errors, rs.tx_packets, rs.tx_dropped, rs.airtime_ms,
              rs.queued);
    sb_puts(sb, "\"peers\":");
    export_peers_locked(sb);
    sb_puts(sb, ",\"messages\":");
    export_messages_locked(sb, 0);
    sb_puts(sb, ",\"log\":[");
    size_t start = (log_head + MAX_LOG - log_count) % MAX_LOG;
    for (size_t k = 0; k < log_count; ++k) {
        const log_entry_t *e = &radio_log[(start + k) % MAX_LOG];
        char peer[17] = "";
        if (e->has_peer) {
            id_hex(e->peer, peer);
        }
        sb_printf(sb, "%s{\"at_ms\":%" PRId64 ",\"dir\":\"%s\",\"type\":\"%s\",\"len\":%u,",
                  k ? "," : "", e->at_ms, e->tx ? "tx" : "rx", type_name(e->type), e->len);
        if (e->has_peer) {
            sb_printf(sb, "\"peer\":\"%s\",", peer);
        } else {
            sb_puts(sb, "\"peer\":null,");
        }
        if (!e->tx) {
            sb_printf(sb, "\"rssi\":%d,\"snr\":%.1f,", e->rssi, e->snr);
        }
        if (e->message_id) {
            sb_printf(sb, "\"message_id\":%" PRIu32 ",", e->message_id);
        }
        sb_puts(sb, "\"note\":");
        sb_json_string(sb, e->note);
        sb_puts(sb, "}");
    }
    sb_puts(sb, "]");
    xSemaphoreGiveRecursive(lock);
}
