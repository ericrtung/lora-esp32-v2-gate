#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum { MESH_PAYLOAD_MAX = 512, FRAGMENT_HEADER = 2, MAX_FRAGMENTS = 3 };

static inline uint8_t fragment_mask(unsigned count)
{
    return (1u << count) - 1;
}

static inline bool fragment_status_valid(unsigned count, uint8_t received)
{
    return count >= 2 && count <= MAX_FRAGMENTS && received > 0 && received < fragment_mask(count);
}

static inline uint8_t fragment_retry_mask(unsigned count, uint8_t received, bool last_attempt)
{
    uint8_t all = fragment_mask(count);
    return !last_attempt && fragment_status_valid(count, received) ? all & ~received : all;
}

typedef struct {
    uint8_t count;
    uint8_t received;
    uint16_t len;
    uint8_t data[MESH_PAYLOAD_MAX];
} fragments_t;

static inline bool fragment_valid(size_t capacity, unsigned index, unsigned count, size_t len)
{
    return count >= 2 && count <= MAX_FRAGMENTS && index < count && len > 0 &&
           len <= capacity && (count - 1) * capacity < MESH_PAYLOAD_MAX &&
           (index + 1 != count ? len == capacity :
            index * capacity + len > capacity + FRAGMENT_HEADER &&
            index * capacity + len <= MESH_PAYLOAD_MAX);
}

static inline bool fragment_add(fragments_t *parts, size_t capacity, unsigned index,
                                unsigned count, const uint8_t *data, size_t len)
{
    if (!fragment_valid(capacity, index, count, len) || (parts->count && parts->count != count)) {
        return false;
    }
    size_t offset = index * capacity;
    unsigned bit = 1u << index;
    bool last = index + 1 == count;
    if (parts->received & bit) {
        return (!last || parts->len == offset + len) && memcmp(parts->data + offset, data, len) == 0;
    }
    memcpy(parts->data + offset, data, len);
    if (last) {
        parts->len = offset + len;
    }
    parts->count = count;
    parts->received |= bit;
    return true;
}

static inline bool fragments_complete(const fragments_t *parts)
{
    return parts->count && parts->received == fragment_mask(parts->count);
}
