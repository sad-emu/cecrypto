#ifndef CECRYPTO_POLYNOMIAL_KYBER_H
#define CECRYPTO_POLYNOMIAL_KYBER_H

#include "cecrypto/polynomial.h"
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Kyber-specific constants */
#define KYBER_Q 3329
#define KYBER_N 256
#define KYBER_ROOT_OF_UNITY 17

/**
 * Kyber Polynomial Ring structure
 * Represents R = GF(3329) / (X^256 + 1) with NTT support
 */
typedef struct {
    polynomial_ring_t base_ring;  /* Base polynomial ring */
    int32_t ntt_zetas[128];       /* Precomputed NTT constants */
    int32_t ntt_f;                /* Inverse of 128 mod 3329 */
} polynomial_ring_kyber_t;

/**
 * Kyber Polynomial structure
 */
typedef struct {
    polynomial_t base_poly;  /* Base polynomial */
    bool is_ntt;            /* Whether polynomial is in NTT form */
} polynomial_kyber_t;

/* Ring operations */

/**
 * Initialize a Kyber polynomial ring
 * 
 * @param ring Pointer to ring structure to initialize
 * @return 0 on success, -1 on failure
 */
int polynomial_ring_kyber_init(polynomial_ring_kyber_t *ring);

/**
 * Free resources associated with Kyber ring
 * 
 * @param ring Pointer to ring structure
 */
void polynomial_ring_kyber_free(polynomial_ring_kyber_t *ring);

/* Polynomial creation */

/**
 * Create a new Kyber polynomial from coefficients
 * 
 * @param ring Pointer to parent Kyber ring
 * @param coefficients Array of coefficients
 * @param len Length of coefficients array
 * @param is_ntt Whether polynomial is in NTT form
 * @return Pointer to new polynomial (must be freed)
 */
polynomial_kyber_t* polynomial_kyber_new(polynomial_ring_kyber_t *ring, 
                                         const int32_t *coefficients, 
                                         size_t len, 
                                         bool is_ntt);

/**
 * Create a constant Kyber polynomial
 * 
 * @param ring Pointer to parent Kyber ring
 * @param constant Constant value
 * @param is_ntt Whether polynomial is in NTT form
 * @return Pointer to new polynomial (must be freed)
 */
polynomial_kyber_t* polynomial_kyber_new_constant(polynomial_ring_kyber_t *ring, 
                                                   int32_t constant, 
                                                   bool is_ntt);

/**
 * Clone a Kyber polynomial
 * 
 * @param poly Pointer to polynomial to clone
 * @return Pointer to new polynomial (must be freed)
 */
polynomial_kyber_t* polynomial_kyber_clone(const polynomial_kyber_t *poly);

/**
 * Free a Kyber polynomial
 * 
 * @param poly Pointer to polynomial to free
 */
void polynomial_kyber_free(polynomial_kyber_t *poly);

/* Sampling functions */

/**
 * Algorithm 1 (Parse) + Algorithm 6 (Sample NTT)
 * Sample a polynomial in NTT form from input bytes
 * 
 * @param ring Pointer to Kyber ring
 * @param input_bytes Input byte array
 * @param len Length of input bytes (should be sufficient for sampling)
 * @return Pointer to new polynomial in NTT form (must be freed)
 */
polynomial_kyber_t* polynomial_kyber_ntt_sample(polynomial_ring_kyber_t *ring,
                                                const uint8_t *input_bytes,
                                                size_t len);

/**
 * Algorithm 2 (Centered Binomial Distribution)
 * Sample polynomial from centered binomial distribution
 * 
 * @param ring Pointer to Kyber ring
 * @param input_bytes Input byte array of length (64 * eta)
 * @param len Length of input bytes
 * @param eta Distribution parameter
 * @param is_ntt Whether to return in NTT form
 * @return Pointer to new polynomial (must be freed)
 */
polynomial_kyber_t* polynomial_kyber_cbd(polynomial_ring_kyber_t *ring,
                                        const uint8_t *input_bytes,
                                        size_t len,
                                        int eta,
                                        bool is_ntt);

/**
 * Algorithm 3 (Decode)
 * Decode byte array to polynomial
 * 
 * @param ring Pointer to Kyber ring
 * @param input_bytes Input byte array
 * @param len Length of input bytes
 * @param d Bit width per coefficient
 * @param is_ntt Whether to return in NTT form
 * @return Pointer to new polynomial (must be freed)
 */
polynomial_kyber_t* polynomial_kyber_decode(polynomial_ring_kyber_t *ring,
                                           const uint8_t *input_bytes,
                                           size_t len,
                                           int d,
                                           bool is_ntt);

/* Encoding/Decoding */

/**
 * Encode (Inverse of Algorithm 3)
 * Encode polynomial to byte array
 * 
 * @param poly Pointer to polynomial
 * @param d Bit width per coefficient
 * @param output_bytes Output buffer (must be at least 32*d bytes)
 * @return 0 on success, -1 on failure
 */
int polynomial_kyber_encode(const polynomial_kyber_t *poly, int d, uint8_t *output_bytes);

/* Compression */

/**
 * Compress the polynomial (lossy compression)
 * 
 * @param poly Pointer to polynomial (modified in place)
 * @param d Compression parameter
 */
void polynomial_kyber_compress(polynomial_kyber_t *poly, int d);

/**
 * Decompress the polynomial
 * 
 * @param poly Pointer to polynomial (modified in place)
 * @param d Compression parameter
 */
void polynomial_kyber_decompress(polynomial_kyber_t *poly, int d);

/* NTT transformations */

/**
 * Convert polynomial to NTT form
 * 
 * @param poly Pointer to polynomial in standard form
 * @return Pointer to new polynomial in NTT form (must be freed)
 */
polynomial_kyber_t* polynomial_kyber_to_ntt(const polynomial_kyber_t *poly);

/**
 * Convert polynomial from NTT form to standard form
 * 
 * @param poly Pointer to polynomial in NTT form
 * @return Pointer to new polynomial in standard form (must be freed)
 */
polynomial_kyber_t* polynomial_kyber_from_ntt(const polynomial_kyber_t *poly);

/* Arithmetic operations */

/**
 * Add two Kyber polynomials
 * Both must be in the same form (NTT or standard)
 * 
 * @param a First polynomial
 * @param b Second polynomial
 * @return Pointer to new polynomial (must be freed)
 */
polynomial_kyber_t* polynomial_kyber_add(const polynomial_kyber_t *a, 
                                        const polynomial_kyber_t *b);

/**
 * Subtract two Kyber polynomials
 * Both must be in the same form (NTT or standard)
 * 
 * @param a First polynomial
 * @param b Second polynomial
 * @return Pointer to new polynomial (must be freed)
 */
polynomial_kyber_t* polynomial_kyber_sub(const polynomial_kyber_t *a, 
                                        const polynomial_kyber_t *b);

/**
 * Multiply two Kyber polynomials
 * If in NTT form, uses fast NTT multiplication
 * Otherwise uses standard polynomial multiplication
 * 
 * @param a First polynomial
 * @param b Second polynomial
 * @return Pointer to new polynomial (must be freed)
 */
polynomial_kyber_t* polynomial_kyber_mul(const polynomial_kyber_t *a, 
                                        const polynomial_kyber_t *b);

/**
 * Multiply Kyber polynomial by scalar
 * 
 * @param poly Polynomial
 * @param scalar Scalar value
 * @return Pointer to new polynomial (must be freed)
 */
polynomial_kyber_t* polynomial_kyber_mul_scalar(const polynomial_kyber_t *poly, 
                                               int32_t scalar);

/* Utility functions */

/**
 * Check if two Kyber polynomials are equal
 * 
 * @param a First polynomial
 * @param b Second polynomial
 * @return true if equal, false otherwise
 */
bool polynomial_kyber_eq(const polynomial_kyber_t *a, const polynomial_kyber_t *b);

/**
 * Print Kyber polynomial
 * 
 * @param poly Pointer to polynomial
 */
void polynomial_kyber_print(const polynomial_kyber_t *poly);

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_POLYNOMIAL_KYBER_H */
