#ifndef CECRYPTO_HASH_H
#define CECRYPTO_HASH_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

int sha3_256(const uint8_t *in, size_t inlen, uint8_t out[32]);
int sha3_512(const uint8_t *in, size_t inlen, uint8_t out[64]);
int shake_128(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen);
int shake_256(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen);

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_HASH_H */
