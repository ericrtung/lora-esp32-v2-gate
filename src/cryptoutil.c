#include "cryptoutil.h"

#include <string.h>

#include "mbedtls/platform_util.h"

psa_status_t crypto_sha256(const void *data, size_t len, uint8_t out[32])
{
    size_t out_len;
    return psa_hash_compute(PSA_ALG_SHA_256, data, len, out, 32, &out_len);
}

static psa_status_t import_hmac_key(const uint8_t *key, size_t key_len, psa_key_id_t *id)
{
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_HMAC);
    psa_set_key_algorithm(&attrs, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_MESSAGE);
    // PSA rejects zero-length HMAC keys; HMAC pads short keys with zeros, so this is equivalent.
    static const uint8_t zero = 0;
    psa_status_t status = psa_import_key(&attrs, key_len ? key : &zero, key_len ? key_len : 1, id);
    psa_reset_key_attributes(&attrs);
    return status;
}

psa_status_t crypto_hmac_sha256(const uint8_t *key, size_t key_len, const void *data, size_t len,
                                uint8_t out[32])
{
    psa_key_id_t id;
    psa_status_t status = import_hmac_key(key, key_len, &id);
    if (status != PSA_SUCCESS) {
        return status;
    }
    size_t out_len;
    status = psa_mac_compute(id, PSA_ALG_HMAC(PSA_ALG_SHA_256), data, len, out, 32, &out_len);
    psa_destroy_key(id);
    return status;
}

psa_status_t crypto_hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm,
                                size_t ikm_len, const void *info, size_t info_len, uint8_t *out,
                                size_t out_len)
{
    if (out_len > 255 * 32 || info_len > 128) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    uint8_t prk[32], block[32 + 128 + 1], t[32];
    psa_status_t status = crypto_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    size_t t_len = 0;
    for (uint8_t counter = 1; status == PSA_SUCCESS && out_len > 0; ++counter) {
        memcpy(block, t, t_len);
        memcpy(block + t_len, info, info_len);
        block[t_len + info_len] = counter;
        status = crypto_hmac_sha256(prk, sizeof(prk), block, t_len + info_len + 1, t);
        t_len = sizeof(t);
        size_t n = out_len < sizeof(t) ? out_len : sizeof(t);
        memcpy(out, t, n);
        out += n;
        out_len -= n;
    }
    mbedtls_platform_zeroize(prk, sizeof(prk));
    mbedtls_platform_zeroize(block, sizeof(block));
    mbedtls_platform_zeroize(t, sizeof(t));
    return status;
}

// Minimal SHA-256 block function for PBKDF2. Precomputing the HMAC inner and outer
// states leaves two compressions per iteration, avoiding per-call PSA overhead.
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(uint32_t state[8], const uint32_t block[16])
{
    uint32_t w[64];
    memcpy(w, block, 64);
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) +
                      K256[i] + w[i];
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
    mbedtls_platform_zeroize(w, sizeof(w));
}

static void pad_state(const uint8_t key[64], uint8_t pad, uint32_t state[8])
{
    static const uint32_t init[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    };
    uint32_t block[16];
    for (int i = 0; i < 16; ++i) {
        block[i] = (uint32_t)(key[4 * i] ^ pad) << 24 | (uint32_t)(key[4 * i + 1] ^ pad) << 16 |
                   (uint32_t)(key[4 * i + 2] ^ pad) << 8 | (uint32_t)(key[4 * i + 3] ^ pad);
    }
    memcpy(state, init, sizeof(init));
    sha256_block(state, block);
    mbedtls_platform_zeroize(block, sizeof(block));
}

// Hashes a 32-byte message (as eight words) from a precomputed pad state.
static void finish_32(const uint32_t pad[8], const uint32_t msg[8], uint32_t out[8])
{
    uint32_t block[16] = {0};
    memcpy(block, msg, 32);
    block[8] = 0x80000000;
    block[15] = (64 + 32) * 8;
    memcpy(out, pad, 32);
    sha256_block(out, block);
}

psa_status_t crypto_pbkdf2_sha256(const void *password, size_t password_len, const uint8_t *salt,
                                  size_t salt_len, uint32_t iterations, uint8_t out[32])
{
    if (salt_len > 60 || iterations == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    uint8_t key[64] = {0};
    psa_status_t status = PSA_SUCCESS;
    if (password_len > sizeof(key)) {
        status = crypto_sha256(password, password_len, key);
    } else {
        memcpy(key, password, password_len);
    }
    uint8_t first[64], u[32];
    memcpy(first, salt, salt_len);
    memcpy(first + salt_len, "\0\0\0\1", 4);
    if (status == PSA_SUCCESS) {
        status = crypto_hmac_sha256(password, password_len, first, salt_len + 4, u);
    }
    uint32_t inner[8], outer[8], uw[8], acc[8];
    pad_state(key, 0x36, inner);
    pad_state(key, 0x5c, outer);
    for (int i = 0; i < 8; ++i) {
        uw[i] = (uint32_t)u[4 * i] << 24 | (uint32_t)u[4 * i + 1] << 16 |
                (uint32_t)u[4 * i + 2] << 8 | u[4 * i + 3];
        acc[i] = uw[i];
    }
    for (uint32_t n = 1; status == PSA_SUCCESS && n < iterations; ++n) {
        uint32_t tmp[8];
        finish_32(inner, uw, tmp);
        finish_32(outer, tmp, uw);
        for (int i = 0; i < 8; ++i) {
            acc[i] ^= uw[i];
        }
    }
    for (int i = 0; i < 8; ++i) {
        out[4 * i] = acc[i] >> 24;
        out[4 * i + 1] = acc[i] >> 16;
        out[4 * i + 2] = acc[i] >> 8;
        out[4 * i + 3] = acc[i];
    }
    mbedtls_platform_zeroize(key, sizeof(key));
    mbedtls_platform_zeroize(u, sizeof(u));
    mbedtls_platform_zeroize(inner, sizeof(inner));
    mbedtls_platform_zeroize(outer, sizeof(outer));
    mbedtls_platform_zeroize(uw, sizeof(uw));
    mbedtls_platform_zeroize(acc, sizeof(acc));
    return status;
}

bool crypto_equal(const void *a, const void *b, size_t len)
{
    const volatile uint8_t *x = a, *y = b;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= x[i] ^ y[i];
    }
    return diff == 0;
}

void crypto_hex(const uint8_t *data, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[2 * i] = digits[data[i] >> 4];
        out[2 * i + 1] = digits[data[i] & 15];
    }
    out[2 * len] = '\0';
}

static int nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

bool crypto_unhex(const char *hex, uint8_t *out, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        int hi = nibble(hex[2 * i]);
        int lo = hi < 0 ? -1 : nibble(hex[2 * i + 1]);
        if (lo < 0) {
            return false;
        }
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return hex[2 * len] == '\0';
}
