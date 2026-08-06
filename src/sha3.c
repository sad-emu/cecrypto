#include "cecrypto/sha3.h"
#include <string.h>

/*
 * Keccak-f[1600] sponge construction (FIPS 202).
 *
 * The state is 25 64-bit lanes. Messages are absorbed in blocks of
 * `rate` bytes, padded with a domain-separation byte (0x06 for SHA3,
 * 0x1F for SHAKE) and a final 0x80 bit.
 */

#define KECCAK_ROUNDS 24

static const uint64_t keccak_round_constants[KECCAK_ROUNDS] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL,
};

/* Rotation offsets for the rho step, indexed by lane (x + 5y) */
static const unsigned keccak_rho_offsets[25] = {
     0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
     3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14,
};

static inline uint64_t rotl64(uint64_t x, unsigned n) {
    if (n == 0) {
        return x;
    }
    return (x << n) | (x >> (64 - n));
}

static void keccak_f1600(uint64_t state[25]) {
    for (int round = 0; round < KECCAK_ROUNDS; round++) {
        /* Theta */
        uint64_t c[5], d[5];
        for (int x = 0; x < 5; x++) {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^
                   state[x + 15] ^ state[x + 20];
        }
        for (int x = 0; x < 5; x++) {
            d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
        }
        for (int x = 0; x < 5; x++) {
            for (int y = 0; y < 5; y++) {
                state[x + 5 * y] ^= d[x];
            }
        }

        /* Rho and Pi */
        uint64_t b[25];
        for (int x = 0; x < 5; x++) {
            for (int y = 0; y < 5; y++) {
                /* Lane (x, y) moves to (y, 2x + 3y) */
                b[y + 5 * ((2 * x + 3 * y) % 5)] =
                    rotl64(state[x + 5 * y], keccak_rho_offsets[x + 5 * y]);
            }
        }

        /* Chi */
        for (int x = 0; x < 5; x++) {
            for (int y = 0; y < 5; y++) {
                state[x + 5 * y] = b[x + 5 * y] ^
                    (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }

        /* Iota */
        state[0] ^= keccak_round_constants[round];
    }
}

static inline void state_xor_byte(uint64_t state[25], size_t pos, uint8_t byte) {
    state[pos / 8] ^= (uint64_t)byte << (8 * (pos % 8));
}

static inline uint8_t state_get_byte(const uint64_t state[25], size_t pos) {
    return (uint8_t)(state[pos / 8] >> (8 * (pos % 8)));
}

static void keccak_sponge(size_t rate, uint8_t domain,
                          const uint8_t *input, size_t len,
                          uint8_t *output, size_t output_len) {
    uint64_t state[25] = {0};

    /* Absorb */
    while (len >= rate) {
        for (size_t i = 0; i < rate; i++) {
            state_xor_byte(state, i, input[i]);
        }
        keccak_f1600(state);
        input += rate;
        len -= rate;
    }

    /* Final partial block with padding */
    for (size_t i = 0; i < len; i++) {
        state_xor_byte(state, i, input[i]);
    }
    state_xor_byte(state, len, domain);
    state_xor_byte(state, rate - 1, 0x80);
    keccak_f1600(state);

    /* Squeeze */
    while (output_len > 0) {
        size_t chunk = output_len < rate ? output_len : rate;
        for (size_t i = 0; i < chunk; i++) {
            output[i] = state_get_byte(state, i);
        }
        output += chunk;
        output_len -= chunk;
        if (output_len > 0) {
            keccak_f1600(state);
        }
    }
}

void sha3_256(const uint8_t *input, size_t len, uint8_t output[SHA3_256_DIGEST_SIZE]) {
    keccak_sponge(136, 0x06, input, len, output, SHA3_256_DIGEST_SIZE);
}

void sha3_512(const uint8_t *input, size_t len, uint8_t output[SHA3_512_DIGEST_SIZE]) {
    keccak_sponge(72, 0x06, input, len, output, SHA3_512_DIGEST_SIZE);
}

void shake_128(const uint8_t *input, size_t len, uint8_t *output, size_t output_len) {
    keccak_sponge(168, 0x1f, input, len, output, output_len);
}

void shake_256(const uint8_t *input, size_t len, uint8_t *output, size_t output_len) {
    keccak_sponge(136, 0x1f, input, len, output, output_len);
}
