#include <assert.h>

#include "jsonutil.h"
#include "mesh_fragments.h"

static void check_reassembly(size_t capacity, size_t len)
{
    uint8_t payload[MESH_PAYLOAD_MAX];
    memset(payload, 'a', len);
    payload[0] = '"';
    payload[capacity - 1] = 0xc3;
    payload[capacity] = 0xa9;
    payload[len - 1] = '"';

    fragments_t parts = {0};
    unsigned count = (len + capacity - 1) / capacity;
    size_t tail = len - (count - 1) * capacity;
    const uint8_t *last = payload + (count - 1) * capacity;

    assert(fragment_add(&parts, capacity, count - 1, count, last, tail));
    assert(!fragments_complete(&parts));
    assert(fragment_add(&parts, capacity, count - 1, count, last, tail));
    assert(!fragments_complete(&parts));
    for (unsigned i = 0; i + 1 < count; ++i) {
        assert(!fragments_complete(&parts));
        assert(fragment_add(&parts, capacity, i, count, payload + i * capacity, capacity));
    }

    char json[MESH_PAYLOAD_MAX];
    size_t parsed_len;
    assert(fragments_complete(&parts));
    assert(parts.len == len);
    assert(json_minify((const char *)parts.data, parts.len, json, sizeof(json), &parsed_len));
    assert(parsed_len == len && memcmp(json, payload, len) == 0);
}

static void check_bad_fragments(size_t capacity)
{
    size_t last = 512 - 2 * capacity;
    uint8_t payload[203] = {0};
    fragments_t parts = {0};

    assert(!fragment_add(&parts, capacity, 0, 3, payload, capacity - 1));
    assert(!fragment_add(&parts, capacity, 3, 3, payload, 1));
    assert(!fragment_add(&parts, capacity, 1, 2, payload, 2));
    assert(!fragment_add(&parts, capacity, 2, 3, payload, last + 1));
    assert(!fragments_complete(&parts));

    assert(fragment_add(&parts, capacity, 2, 3, payload, last));
    assert(!fragment_add(&parts, capacity, 2, 3, payload, last - 1));
    assert(!fragment_add(&parts, capacity, 0, 2, payload, capacity));
    payload[0] = 1;
    assert(!fragment_add(&parts, capacity, 2, 3, payload, last));
    assert(fragment_add(&parts, capacity, 0, 3, payload, capacity));
    assert(!fragments_complete(&parts));
    assert(fragment_add(&parts, capacity, 1, 3, payload, capacity));
    assert(fragments_complete(&parts) && parts.len == 512);
    assert(parts.data[2 * capacity] == 0);
}

static void check_selective_retry(void)
{
    const size_t capacity = 203;
    const unsigned count = 3;
    uint8_t data[203] = {0};
    for (unsigned missing = 0; missing < count; ++missing) {
        fragments_t parts = {0};
        for (unsigned i = count; i-- > 0;) {
            if (i != missing) {
                assert(fragment_add(&parts, capacity, i, count, data, i == 2 ? 106 : capacity));
            }
        }
        assert(!fragments_complete(&parts));
        assert(fragment_status_valid(count, parts.received));
        assert(fragment_retry_mask(count, parts.received, false) == (1u << missing));
        assert(fragment_retry_mask(count, parts.received, true) == 7);
        assert(fragment_add(&parts, capacity, missing, count, data, missing == 2 ? 106 : capacity));
        assert(fragments_complete(&parts));
    }

    assert(!fragment_status_valid(3, 0));
    assert(!fragment_status_valid(3, 7));
    assert(!fragment_status_valid(3, 9));
    assert(!fragment_status_valid(1, 1));
    assert(fragment_retry_mask(3, 0, false) == 7);
    assert(fragment_retry_mask(1, 0, false) == 1);
}

int main(void)
{
    check_reassembly(175, 178);
    check_reassembly(203, 206);
    check_reassembly(175, 511);
    check_reassembly(203, 511);
    check_reassembly(175, 512);
    check_reassembly(203, 512);
    check_bad_fragments(175);
    check_bad_fragments(203);
    check_selective_retry();
    return 0;
}
