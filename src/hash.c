#include "cecrypto/hash.h"
#include <stdint.h>
#include <string.h>

/* Minimal Keccak-f1600 implementation (public-domain style compact impl)
   Implements SHA3-256, SHA3-512, SHAKE128, SHAKE256 via sponge construction.
*/

static const uint64_t keccakf_rndc[24] = {
    0x0000000000000001ULL,0x0000000000008082ULL,0x800000000000808aULL,0x8000000080008000ULL,
    0x000000000000808bULL,0x0000000080000001ULL,0x8000000080008081ULL,0x8000000000008009ULL,
    0x000000000000008aULL,0x0000000000000088ULL,0x0000000080008009ULL,0x000000008000000aULL,
    0x000000008000808bULL,0x800000000000008bULL,0x8000000000008089ULL,0x8000000000008003ULL,
    0x8000000000008002ULL,0x8000000000000080ULL,0x000000000000800aULL,0x800000008000000aULL,
    0x8000000080008081ULL,0x8000000000008080ULL,0x0000000080000001ULL,0x8000000080008008ULL
};

static const int keccakf_rotc[24] = { 1,  3,   6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44 };
static const int keccakf_piln[24] = {10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1};

static void keccakf(uint64_t st[25]) {
    int round;
    for (round = 0; round < 24; round++) {
        uint64_t bc[5];
        for (int i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ ((bc[(i + 1) % 5] << 1) | (bc[(i + 1) % 5] >> (64 - 1)));
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        /* Rho and Pi */
        uint64_t t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = keccakf_piln[i];
            uint64_t tmp = st[j];
            st[j] = (t << keccakf_rotc[i]) | (t >> (64 - keccakf_rotc[i]));
            t = tmp;
        }
        /* Chi */
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) {
                st[j + i] = bc[i] ^ (~bc[(i + 1) % 5] & bc[(i + 2) % 5]);
            }
        }
        /* Iota: xor the round constant into lane 0 */
        st[0] ^= keccakf_rndc[round];
    }
}

/* Sponge function: bitrate in bytes, capacity bits = 1600 - 8*rate */
static void keccak_sponge(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen, size_t rate, int delimited_suffix) {
    uint64_t st[25];
    memset(st, 0, sizeof(st));
    size_t rate8 = rate;
    size_t i, j;

    /* Absorb */
    while (inlen >= rate8) {
        for (i = 0; i < rate8 / 8; i++) {
            uint64_t t = 0;
            for (j = 0; j < 8; j++) t |= (uint64_t)in[i*8 + j] << (8*j);
            st[i] ^= t;
        }
        keccakf(st);
        in += rate8;
        inlen -= rate8;
    }
    /* Partial block */
    uint8_t temp[200];
    memset(temp, 0, rate8);
    if (inlen) memcpy(temp, in, inlen);
    temp[inlen] |= delimited_suffix;
    temp[rate8 - 1] |= 0x80;
    for (i = 0; i < rate8 / 8; i++) {
        uint64_t t = 0;
        for (j = 0; j < 8; j++) t |= (uint64_t)temp[i*8 + j] << (8*j);
        st[i] ^= t;
    }
    keccakf(st);

    /* Squeeze */
    size_t offset = 0;
    while (outlen > 0) {
        size_t block = rate8 < outlen ? rate8 : outlen;
        /* emit */
        for (i = 0; i < block; i++) {
            size_t lane = i / 8;
            size_t loff = i % 8;
            out[offset + i] = (st[lane] >> (8*loff)) & 0xFF;
        }
        outlen -= block;
        offset += block;
        if (outlen > 0) keccakf(st);
    }
}

int sha3_256(const uint8_t *in, size_t inlen, uint8_t out[32]) {
    if (!out) return -1;
    /* SHA3-256: rate = 1088 bits = 136 bytes, delimited_suffix = 0x06 */
    keccak_sponge(in, inlen, out, 32, 136, 0x06);
    return 0;
}

int sha3_512(const uint8_t *in, size_t inlen, uint8_t out[64]) {
    if (!out) return -1;
    /* SHA3-512: rate = 576 bits = 72 bytes, delimited_suffix = 0x06 */
    keccak_sponge(in, inlen, out, 64, 72, 0x06);
    return 0;
}

int shake_128(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen) {
    if (!out) return -1;
    /* SHAKE128: rate = 1344 bits = 168 bytes, delimited_suffix = 0x1f */
    keccak_sponge(in, inlen, out, outlen, 168, 0x1f);
    return 0;
}

int shake_256(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen) {
    if (!out) return -1;
    /* SHAKE256: rate = 1088 bits = 136 bytes, delimited_suffix = 0x1f */
    keccak_sponge(in, inlen, out, outlen, 136, 0x1f);
    return 0;
}
