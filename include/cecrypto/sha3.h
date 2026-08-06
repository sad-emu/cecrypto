#ifndef CECRYPTO_SHA3_H
#define CECRYPTO_SHA3_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * FIPS 202 hash functions and extendable-output functions.
 * These match hashlib's sha3_256 / sha3_512 / shake_128 / shake_256,
 * which are the primitives used by ML-KEM (FIPS 203 section 4).
 */

#define SHA3_256_DIGEST_SIZE 32
#define SHA3_512_DIGEST_SIZE 64

/**
 * Compute SHA3-256 of a message
 *
 * @param input Input bytes
 * @param len Length of input
 * @param output Output buffer of 32 bytes
 */
void sha3_256(const uint8_t *input, size_t len, uint8_t output[SHA3_256_DIGEST_SIZE]);

/**
 * Compute SHA3-512 of a message
 *
 * @param input Input bytes
 * @param len Length of input
 * @param output Output buffer of 64 bytes
 */
void sha3_512(const uint8_t *input, size_t len, uint8_t output[SHA3_512_DIGEST_SIZE]);

/**
 * Compute SHAKE128 of a message with arbitrary output length
 *
 * @param input Input bytes
 * @param len Length of input
 * @param output Output buffer
 * @param output_len Number of output bytes requested
 */
void shake_128(const uint8_t *input, size_t len, uint8_t *output, size_t output_len);

/**
 * Compute SHAKE256 of a message with arbitrary output length
 *
 * @param input Input bytes
 * @param len Length of input
 * @param output Output buffer
 * @param output_len Number of output bytes requested
 */
void shake_256(const uint8_t *input, size_t len, uint8_t *output, size_t output_len);

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_SHA3_H */
