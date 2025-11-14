#include "cecrypto/polynomial_kyber.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Helper function for modular arithmetic */
static inline int32_t mod_q(int32_t x) {
    int32_t r = x % KYBER_Q;
    return r < 0 ? r + KYBER_Q : r;
}

/* Helper function: bit count (population count) */
static inline int bit_count(uint64_t x) {
    int count = 0;
    while (x) {
        count += x & 1;
        x >>= 1;
    }
    return count;
}

/* Helper function: bit reversal of k-bit integer */
static uint32_t bit_reverse(uint32_t i, int k) {
    uint32_t result = 0;
    for (int j = 0; j < k; j++) {
        result <<= 1;
        result |= (i & 1);
        i >>= 1;
    }
    return result;
}

/* Helper function: modular exponentiation */
static int32_t mod_pow(int32_t base, int32_t exp, int32_t mod) {
    int32_t result = 1;
    base = base % mod;
    while (exp > 0) {
        if (exp % 2 == 1) {
            result = (result * base) % mod;
        }
        exp = exp >> 1;
        base = (base * base) % mod;
    }
    return result;
}

/* Helper function: modular inverse using extended Euclidean algorithm */
static int32_t mod_inverse(int32_t a, int32_t m) {
    int32_t m0 = m, t, q;
    int32_t x0 = 0, x1 = 1;
    
    if (m == 1) return 0;
    
    while (a > 1) {
        q = a / m;
        t = m;
        m = a % m;
        a = t;
        t = x0;
        x0 = x1 - q * x0;
        x1 = t;
    }
    
    if (x1 < 0) x1 += m0;
    return x1;
}

/* Ring operations */

int polynomial_ring_kyber_init(polynomial_ring_kyber_t *ring) {
    if (ring == NULL) {
        return -1;
    }
    
    /* Initialize base ring */
    if (polynomial_ring_init(&ring->base_ring, KYBER_Q, KYBER_N) != 0) {
        return -1;
    }
    
    /* Precompute NTT zetas */
    for (int i = 0; i < 128; i++) {
        uint32_t br_i = bit_reverse(i, 7);
        ring->ntt_zetas[i] = mod_pow(KYBER_ROOT_OF_UNITY, br_i, KYBER_Q);
    }
    
    /* Compute inverse of 128 mod 3329 */
    ring->ntt_f = mod_inverse(128, KYBER_Q);
    
    return 0;
}

void polynomial_ring_kyber_free(polynomial_ring_kyber_t *ring) {
    /* Nothing to free currently, but keep for future extensions */
    (void)ring;
}

/* Polynomial creation */

polynomial_kyber_t* polynomial_kyber_new(polynomial_ring_kyber_t *ring,
                                        const int32_t *coefficients,
                                        size_t len,
                                        bool is_ntt) {
    if (ring == NULL) {
        return NULL;
    }
    
    polynomial_kyber_t *poly = malloc(sizeof(polynomial_kyber_t));
    if (poly == NULL) {
        return NULL;
    }
    
    /* Create base polynomial */
    polynomial_t *base = polynomial_new(&ring->base_ring, coefficients, len);
    if (base == NULL) {
        free(poly);
        return NULL;
    }
    
    poly->base_poly = *base;
    poly->is_ntt = is_ntt;
    free(base); /* We copied the contents, free the wrapper */
    
    return poly;
}

polynomial_kyber_t* polynomial_kyber_new_constant(polynomial_ring_kyber_t *ring,
                                                  int32_t constant,
                                                  bool is_ntt) {
    return polynomial_kyber_new(ring, &constant, 1, is_ntt);
}

polynomial_kyber_t* polynomial_kyber_clone(const polynomial_kyber_t *poly) {
    if (poly == NULL) {
        return NULL;
    }
    
    polynomial_kyber_t *clone = malloc(sizeof(polynomial_kyber_t));
    if (clone == NULL) {
        return NULL;
    }
    
    polynomial_t *base_clone = polynomial_clone(&poly->base_poly);
    if (base_clone == NULL) {
        free(clone);
        return NULL;
    }
    
    clone->base_poly = *base_clone;
    clone->is_ntt = poly->is_ntt;
    free(base_clone);
    
    return clone;
}

void polynomial_kyber_free(polynomial_kyber_t *poly) {
    if (poly != NULL) {
        free(poly->base_poly.coeffs);
        free(poly);
    }
}

/* Sampling functions */

polynomial_kyber_t* polynomial_kyber_ntt_sample(polynomial_ring_kyber_t *ring,
                                               const uint8_t *input_bytes,
                                               size_t len) {
    if (ring == NULL || input_bytes == NULL) {
        return NULL;
    }
    
    int32_t coefficients[KYBER_N] = {0};
    size_t i = 0, j = 0;
    
    while (j < KYBER_N && i + 2 < len) {
        uint32_t d1 = input_bytes[i] + 256 * (input_bytes[i + 1] % 16);
        uint32_t d2 = (input_bytes[i + 1] / 16) + 16 * input_bytes[i + 2];
        
        if (d1 < KYBER_Q) {
            coefficients[j] = d1;
            j++;
        }
        
        if (d2 < KYBER_Q && j < KYBER_N) {
            coefficients[j] = d2;
            j++;
        }
        
        i += 3;
    }
    
    return polynomial_kyber_new(ring, coefficients, KYBER_N, true);
}

polynomial_kyber_t* polynomial_kyber_cbd(polynomial_ring_kyber_t *ring,
                                        const uint8_t *input_bytes,
                                        size_t len,
                                        int eta,
                                        bool is_ntt) {
    if (ring == NULL || input_bytes == NULL) {
        return NULL;
    }
    
    if (64 * eta != (int)len) {
        fprintf(stderr, "Error: CBD input length must be 64 * eta\n");
        return NULL;
    }
    
    int32_t coefficients[KYBER_N];
    
    /* Convert bytes to large integer (little endian) */
    uint64_t mask = (1ULL << eta) - 1;
    uint64_t mask2 = (1ULL << (2 * eta)) - 1;
    
    /* Process in chunks since we might have more than 64 bits */
    size_t byte_idx = 0;
    for (int i = 0; i < 256; i++) {
        /* Read enough bits for this coefficient */
        size_t bits_needed = 2 * eta;
        size_t bit_offset = (i * bits_needed) % 8;
        
        /* Extract the bits */
        uint64_t x = 0;
        size_t bits_read = 0;
        while (bits_read < bits_needed && byte_idx < len) {
            uint8_t byte = input_bytes[byte_idx];
            byte >>= bit_offset;
            x |= ((uint64_t)byte) << bits_read;
            bits_read += (8 - bit_offset);
            bit_offset = 0;
            if (bits_read >= bits_needed) {
                byte_idx++;
                break;
            }
            byte_idx++;
        }
        
        x &= mask2;
        int a = bit_count(x & mask);
        int b = bit_count((x >> eta) & mask);
        coefficients[i] = mod_q(a - b);
    }
    
    return polynomial_kyber_new(ring, coefficients, KYBER_N, is_ntt);
}

polynomial_kyber_t* polynomial_kyber_decode(polynomial_ring_kyber_t *ring,
                                           const uint8_t *input_bytes,
                                           size_t len,
                                           int d,
                                           bool is_ntt) {
    if (ring == NULL || input_bytes == NULL) {
        return NULL;
    }
    
    if (256 * d != (int)len * 8) {
        fprintf(stderr, "Error: decode input length mismatch\n");
        return NULL;
    }
    
    int32_t m = (d == 12) ? KYBER_Q : (1 << d);
    int32_t coeffs[KYBER_N];
    uint64_t mask = (1ULL << d) - 1;
    
    /* Process bytes */
    size_t byte_idx = 0;
    size_t bit_offset = 0;
    
    for (int i = 0; i < 256; i++) {
        uint64_t value = 0;
        size_t bits_read = 0;
        
        /* Read d bits */
        while (bits_read < (size_t)d && byte_idx < len) {
            uint8_t byte = input_bytes[byte_idx];
            byte >>= bit_offset;
            value |= ((uint64_t)byte) << bits_read;
            
            size_t bits_available = 8 - bit_offset;
            if (bits_read + bits_available >= (size_t)d) {
                bit_offset += (d - bits_read);
                if (bit_offset >= 8) {
                    bit_offset -= 8;
                    byte_idx++;
                }
                break;
            } else {
                bits_read += bits_available;
                bit_offset = 0;
                byte_idx++;
            }
        }
        
        coeffs[i] = (value & mask) % m;
    }
    
    return polynomial_kyber_new(ring, coeffs, KYBER_N, is_ntt);
}

/* Encoding */

int polynomial_kyber_encode(const polynomial_kyber_t *poly, int d, uint8_t *output_bytes) {
    if (poly == NULL || output_bytes == NULL) {
        return -1;
    }
    
    size_t output_len = 32 * d;
    memset(output_bytes, 0, output_len);
    
    /* Build large integer from coefficients (reverse order) */
    size_t byte_idx = 0;
    size_t bit_offset = 0;
    
    for (int i = 0; i < 256; i++) {
        uint64_t coeff = poly->base_poly.coeffs[i];
        size_t bits_written = 0;
        
        while (bits_written < (size_t)d) {
            output_bytes[byte_idx] |= (coeff << bit_offset) & 0xFF;
            
            size_t bits_in_byte = 8 - bit_offset;
            if (bits_written + bits_in_byte >= (size_t)d) {
                bit_offset += (d - bits_written);
                if (bit_offset >= 8) {
                    bit_offset -= 8;
                    byte_idx++;
                }
                break;
            } else {
                bits_written += bits_in_byte;
                coeff >>= bits_in_byte;
                bit_offset = 0;
                byte_idx++;
            }
        }
    }
    
    return 0;
}

/* Compression */

static int32_t compress_element(int32_t x, int d) {
    int64_t t = 1LL << d;
    int64_t y = (t * x + 1664) / KYBER_Q;  /* 1664 = 3329 / 2 */
    return (int32_t)(y % t);
}

static int32_t decompress_element(int32_t x, int d) {
    int64_t t = 1LL << (d - 1);
    int64_t y = (KYBER_Q * x + t) >> d;
    return (int32_t)y;
}

void polynomial_kyber_compress(polynomial_kyber_t *poly, int d) {
    if (poly == NULL) {
        return;
    }
    
    for (int i = 0; i < KYBER_N; i++) {
        poly->base_poly.coeffs[i] = compress_element(poly->base_poly.coeffs[i], d);
    }
}

void polynomial_kyber_decompress(polynomial_kyber_t *poly, int d) {
    if (poly == NULL) {
        return;
    }
    
    for (int i = 0; i < KYBER_N; i++) {
        poly->base_poly.coeffs[i] = decompress_element(poly->base_poly.coeffs[i], d);
    }
}

/* NTT transformations */

polynomial_kyber_t* polynomial_kyber_to_ntt(const polynomial_kyber_t *poly) {
    if (poly == NULL) {
        return NULL;
    }
    
    if (poly->is_ntt) {
        fprintf(stderr, "Error: Polynomial already in NTT form\n");
        return NULL;
    }
    
    polynomial_kyber_t *result = polynomial_kyber_clone(poly);
    if (result == NULL) {
        return NULL;
    }
    
    polynomial_ring_kyber_t *ring = (polynomial_ring_kyber_t *)
        ((char *)poly->base_poly.parent - offsetof(polynomial_ring_kyber_t, base_ring));
    
    int32_t *coeffs = result->base_poly.coeffs;
    const int32_t *zetas = ring->ntt_zetas;
    
    int k = 1, l = 128;
    while (l >= 2) {
        int start = 0;
        while (start < 256) {
            int32_t zeta = zetas[k];
            k++;
            for (int j = start; j < start + l; j++) {
                int64_t t = (int64_t)zeta * coeffs[j + l];
                coeffs[j + l] = mod_q(coeffs[j] - t);
                coeffs[j] = mod_q(coeffs[j] + t);
            }
            start = start + 2 * l;
        }
        l >>= 1;
    }
    
    for (int j = 0; j < 256; j++) {
        coeffs[j] = mod_q(coeffs[j]);
    }
    
    result->is_ntt = true;
    return result;
}

polynomial_kyber_t* polynomial_kyber_from_ntt(const polynomial_kyber_t *poly) {
    if (poly == NULL) {
        return NULL;
    }
    
    if (!poly->is_ntt) {
        fprintf(stderr, "Error: Polynomial not in NTT form\n");
        return NULL;
    }
    
    polynomial_kyber_t *result = polynomial_kyber_clone(poly);
    if (result == NULL) {
        return NULL;
    }
    
    polynomial_ring_kyber_t *ring = (polynomial_ring_kyber_t *)
        ((char *)poly->base_poly.parent - offsetof(polynomial_ring_kyber_t, base_ring));
    
    int32_t *coeffs = result->base_poly.coeffs;
    const int32_t *zetas = ring->ntt_zetas;
    
    int l = 2;
    int k = 127;
    while (l <= 128) {
        int start = 0;
        while (start < 256) {
            int32_t zeta = zetas[k];
            k--;
            for (int j = start; j < start + l; j++) {
                int32_t t = coeffs[j];
                coeffs[j] = mod_q(t + coeffs[j + l]);
                coeffs[j + l] = mod_q(coeffs[j + l] - t);
                coeffs[j + l] = mod_q((int64_t)zeta * coeffs[j + l]);
            }
            start = start + 2 * l;
        }
        l <<= 1;
    }
    
    int32_t f = ring->ntt_f;
    for (int j = 0; j < 256; j++) {
        coeffs[j] = mod_q((int64_t)coeffs[j] * f);
    }
    
    result->is_ntt = false;
    return result;
}

/* NTT multiplication helpers */

static void ntt_base_multiplication(int32_t a0, int32_t a1, int32_t b0, int32_t b1,
                                   int32_t zeta, int32_t *r0, int32_t *r1) {
    int64_t temp0 = (int64_t)a0 * b0 + (int64_t)zeta * a1 * b1;
    int64_t temp1 = (int64_t)a1 * b0 + (int64_t)a0 * b1;
    *r0 = mod_q(temp0);
    *r1 = mod_q(temp1);
}

static void ntt_coefficient_multiplication(const int32_t *f_coeffs, 
                                          const int32_t *g_coeffs,
                                          const int32_t *zetas,
                                          int32_t *result) {
    for (int i = 0; i < 64; i++) {
        int32_t r0, r1, r2, r3;
        ntt_base_multiplication(
            f_coeffs[4*i + 0], f_coeffs[4*i + 1],
            g_coeffs[4*i + 0], g_coeffs[4*i + 1],
            zetas[64 + i], &r0, &r1
        );
        ntt_base_multiplication(
            f_coeffs[4*i + 2], f_coeffs[4*i + 3],
            g_coeffs[4*i + 2], g_coeffs[4*i + 3],
            -zetas[64 + i], &r2, &r3
        );
        result[4*i + 0] = r0;
        result[4*i + 1] = r1;
        result[4*i + 2] = r2;
        result[4*i + 3] = r3;
    }
}

/* Arithmetic operations */

polynomial_kyber_t* polynomial_kyber_add(const polynomial_kyber_t *a,
                                        const polynomial_kyber_t *b) {
    if (a == NULL || b == NULL) {
        return NULL;
    }
    
    if (a->is_ntt != b->is_ntt) {
        fprintf(stderr, "Error: Cannot add polynomials in different forms\n");
        return NULL;
    }
    
    polynomial_t *sum = polynomial_add(&a->base_poly, &b->base_poly);
    if (sum == NULL) {
        return NULL;
    }
    
    polynomial_kyber_t *result = malloc(sizeof(polynomial_kyber_t));
    if (result == NULL) {
        polynomial_free(sum);
        return NULL;
    }
    
    result->base_poly = *sum;
    result->is_ntt = a->is_ntt;
    free(sum);
    
    return result;
}

polynomial_kyber_t* polynomial_kyber_sub(const polynomial_kyber_t *a,
                                        const polynomial_kyber_t *b) {
    if (a == NULL || b == NULL) {
        return NULL;
    }
    
    if (a->is_ntt != b->is_ntt) {
        fprintf(stderr, "Error: Cannot subtract polynomials in different forms\n");
        return NULL;
    }
    
    polynomial_t *diff = polynomial_sub(&a->base_poly, &b->base_poly);
    if (diff == NULL) {
        return NULL;
    }
    
    polynomial_kyber_t *result = malloc(sizeof(polynomial_kyber_t));
    if (result == NULL) {
        polynomial_free(diff);
        return NULL;
    }
    
    result->base_poly = *diff;
    result->is_ntt = a->is_ntt;
    free(diff);
    
    return result;
}

polynomial_kyber_t* polynomial_kyber_mul(const polynomial_kyber_t *a,
                                        const polynomial_kyber_t *b) {
    if (a == NULL || b == NULL) {
        return NULL;
    }
    
    if (a->is_ntt != b->is_ntt) {
        fprintf(stderr, "Error: Cannot multiply polynomials in different forms\n");
        return NULL;
    }
    
    polynomial_kyber_t *result = malloc(sizeof(polynomial_kyber_t));
    if (result == NULL) {
        return NULL;
    }
    
    if (a->is_ntt) {
        /* NTT multiplication */
        polynomial_ring_kyber_t *ring = (polynomial_ring_kyber_t *)
            ((char *)a->base_poly.parent - offsetof(polynomial_ring_kyber_t, base_ring));
        
        int32_t *coeffs = calloc(KYBER_N, sizeof(int32_t));
        if (coeffs == NULL) {
            free(result);
            return NULL;
        }
        
        ntt_coefficient_multiplication(a->base_poly.coeffs, b->base_poly.coeffs,
                                      ring->ntt_zetas, coeffs);
        
        result->base_poly.parent = &ring->base_ring;
        result->base_poly.coeffs = coeffs;
        result->is_ntt = true;
    } else {
        /* Standard multiplication */
        polynomial_t *prod = polynomial_mul(&a->base_poly, &b->base_poly);
        if (prod == NULL) {
            free(result);
            return NULL;
        }
        result->base_poly = *prod;
        result->is_ntt = false;
        free(prod);
    }
    
    return result;
}

polynomial_kyber_t* polynomial_kyber_mul_scalar(const polynomial_kyber_t *poly,
                                               int32_t scalar) {
    if (poly == NULL) {
        return NULL;
    }
    
    polynomial_t *prod = polynomial_mul_scalar(&poly->base_poly, scalar);
    if (prod == NULL) {
        return NULL;
    }
    
    polynomial_kyber_t *result = malloc(sizeof(polynomial_kyber_t));
    if (result == NULL) {
        polynomial_free(prod);
        return NULL;
    }
    
    result->base_poly = *prod;
    result->is_ntt = poly->is_ntt;
    free(prod);
    
    return result;
}

/* Utility functions */

bool polynomial_kyber_eq(const polynomial_kyber_t *a, const polynomial_kyber_t *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    
    if (a->is_ntt != b->is_ntt) {
        return false;
    }
    
    return polynomial_eq(&a->base_poly, &b->base_poly);
}

void polynomial_kyber_print(const polynomial_kyber_t *poly) {
    if (poly == NULL) {
        printf("NULL\n");
        return;
    }
    
    printf("[%s] ", poly->is_ntt ? "NTT" : "STD");
    polynomial_print(&poly->base_poly);
}
