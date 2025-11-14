#include "cecrypto/polynomial_kyber.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>

#define TEST(name) do { \
    printf("Testing %s... ", name); \
    fflush(stdout); \
} while(0)

#define PASS() do { \
    printf("✓ PASSED\n"); \
} while(0)

void test_kyber_ring_initialization() {
    TEST("Kyber ring initialization");
    
    polynomial_ring_kyber_t ring;
    int result = polynomial_ring_kyber_init(&ring);
    
    assert(result == 0);
    assert(ring.base_ring.q == 3329);
    assert(ring.base_ring.n == 256);
    assert(ring.ntt_f != 0);
    
    /* Verify some NTT zetas are computed */
    assert(ring.ntt_zetas[0] != 0);
    
    polynomial_ring_kyber_free(&ring);
    PASS();
}

void test_kyber_polynomial_creation() {
    TEST("Kyber polynomial creation");
    
    polynomial_ring_kyber_t ring;
    polynomial_ring_kyber_init(&ring);
    
    int32_t coeffs[256] = {0};
    for (int i = 0; i < 10; i++) {
        coeffs[i] = i + 1;
    }
    
    polynomial_kyber_t *poly = polynomial_kyber_new(&ring, coeffs, 256, false);
    
    assert(poly != NULL);
    assert(!poly->is_ntt);
    assert(poly->base_poly.coeffs[0] == 1);
    assert(poly->base_poly.coeffs[9] == 10);
    
    polynomial_kyber_free(poly);
    polynomial_ring_kyber_free(&ring);
    PASS();
}

void test_kyber_constant() {
    TEST("Kyber constant polynomial");
    
    polynomial_ring_kyber_t ring;
    polynomial_ring_kyber_init(&ring);
    
    polynomial_kyber_t *poly = polynomial_kyber_new_constant(&ring, 42, false);
    
    assert(poly != NULL);
    assert(poly->base_poly.coeffs[0] == 42);
    assert(polynomial_is_constant(&poly->base_poly));
    
    polynomial_kyber_free(poly);
    polynomial_ring_kyber_free(&ring);
    PASS();
}

void test_kyber_addition() {
    TEST("Kyber polynomial addition");
    
    polynomial_ring_kyber_t ring;
    polynomial_ring_kyber_init(&ring);
    
    int32_t a_coeffs[256] = {0};
    int32_t b_coeffs[256] = {0};
    
    for (int i = 0; i < 256; i++) {
        a_coeffs[i] = i % 100;
        b_coeffs[i] = (256 - i) % 100;
    }
    
    polynomial_kyber_t *a = polynomial_kyber_new(&ring, a_coeffs, 256, false);
    polynomial_kyber_t *b = polynomial_kyber_new(&ring, b_coeffs, 256, false);
    polynomial_kyber_t *sum = polynomial_kyber_add(a, b);
    
    assert(sum != NULL);
    assert(!sum->is_ntt);
    
    /* Verify some coefficients */
    int expected = (a_coeffs[0] + b_coeffs[0]) % 3329;
    assert(sum->base_poly.coeffs[0] == expected);
    
    polynomial_kyber_free(a);
    polynomial_kyber_free(b);
    polynomial_kyber_free(sum);
    polynomial_ring_kyber_free(&ring);
    PASS();
}

void test_kyber_subtraction() {
    TEST("Kyber polynomial subtraction");
    
    polynomial_ring_kyber_t ring;
    polynomial_ring_kyber_init(&ring);
    
    int32_t a_coeffs[256] = {0};
    int32_t b_coeffs[256] = {0};
    
    for (int i = 0; i < 256; i++) {
        a_coeffs[i] = (i * 10) % 3329;
        b_coeffs[i] = (i * 5) % 3329;
    }
    
    polynomial_kyber_t *a = polynomial_kyber_new(&ring, a_coeffs, 256, false);
    polynomial_kyber_t *b = polynomial_kyber_new(&ring, b_coeffs, 256, false);
    polynomial_kyber_t *diff = polynomial_kyber_sub(a, b);
    
    assert(diff != NULL);
    assert(!diff->is_ntt);
    
    polynomial_kyber_free(a);
    polynomial_kyber_free(b);
    polynomial_kyber_free(diff);
    polynomial_ring_kyber_free(&ring);
    PASS();
}

void test_kyber_scalar_multiplication() {
    TEST("Kyber scalar multiplication");
    
    polynomial_ring_kyber_t ring;
    polynomial_ring_kyber_init(&ring);
    
    int32_t coeffs[256] = {0};
    for (int i = 0; i < 256; i++) {
        coeffs[i] = i % 100;
    }
    
    polynomial_kyber_t *poly = polynomial_kyber_new(&ring, coeffs, 256, false);
    polynomial_kyber_t *scaled = polynomial_kyber_mul_scalar(poly, 7);
    
    assert(scaled != NULL);
    assert(scaled->base_poly.coeffs[1] == (1 * 7) % 3329);
    assert(scaled->base_poly.coeffs[10] == (10 * 7) % 3329);
    
    polynomial_kyber_free(poly);
    polynomial_kyber_free(scaled);
    polynomial_ring_kyber_free(&ring);
    PASS();
}

void test_kyber_ntt_transform() {
    TEST("Kyber NTT transform");
    
    polynomial_ring_kyber_t ring;
    polynomial_ring_kyber_init(&ring);
    
    int32_t coeffs[256] = {0};
    for (int i = 0; i < 10; i++) {
        coeffs[i] = i + 1;
    }
    
    polynomial_kyber_t *poly = polynomial_kyber_new(&ring, coeffs, 256, false);
    assert(!poly->is_ntt);
    
    polynomial_kyber_t *ntt_poly = polynomial_kyber_to_ntt(poly);
    assert(ntt_poly != NULL);
    assert(ntt_poly->is_ntt);
    
    polynomial_kyber_free(poly);
    polynomial_kyber_free(ntt_poly);
    polynomial_ring_kyber_free(&ring);
    PASS();
}

void test_kyber_inverse_ntt() {
    TEST("Kyber inverse NTT");
    
    polynomial_ring_kyber_t ring;
    polynomial_ring_kyber_init(&ring);
    
    int32_t coeffs[256] = {0};
    for (int i = 0; i < 20; i++) {
        coeffs[i] = (i * 13) % 100;
    }
    
    polynomial_kyber_t *poly = polynomial_kyber_new(&ring, coeffs, 256, false);
    polynomial_kyber_t *ntt_poly = polynomial_kyber_to_ntt(poly);
    polynomial_kyber_t *back = polynomial_kyber_from_ntt(ntt_poly);
    
    assert(back != NULL);
    assert(!back->is_ntt);
    
    /* Check that we get back the original coefficients */
    for (int i = 0; i < 20; i++) {
        assert(back->base_poly.coeffs[i] == coeffs[i]);
    }
    
    polynomial_kyber_free(poly);
    polynomial_kyber_free(ntt_poly);
    polynomial_kyber_free(back);
    polynomial_ring_kyber_free(&ring);
    PASS();
}

void test_kyber_ntt_multiplication() {
    TEST("Kyber NTT multiplication");
    
    polynomial_ring_kyber_t ring;
    polynomial_ring_kyber_init(&ring);
    
    int32_t a_coeffs[256] = {0};
    int32_t b_coeffs[256] = {0};
    
    a_coeffs[0] = 1;
    a_coeffs[1] = 2;
    b_coeffs[0] = 3;
    b_coeffs[1] = 4;
    
    polynomial_kyber_t *a = polynomial_kyber_new(&ring, a_coeffs, 256, false);
    polynomial_kyber_t *b = polynomial_kyber_new(&ring, b_coeffs, 256, false);
    
    /* Convert to NTT form */
    polynomial_kyber_t *a_ntt = polynomial_kyber_to_ntt(a);
    polynomial_kyber_t *b_ntt = polynomial_kyber_to_ntt(b);
    
    /* Multiply in NTT domain */
    polynomial_kyber_t *prod_ntt = polynomial_kyber_mul(a_ntt, b_ntt);
    assert(prod_ntt != NULL);
    assert(prod_ntt->is_ntt);
    
    /* Convert back */
    polynomial_kyber_t *prod = polynomial_kyber_from_ntt(prod_ntt);
    
    /* (1 + 2x) * (3 + 4x) = 3 + 10x + 8x^2 */
    assert(prod->base_poly.coeffs[0] == 3);
    assert(prod->base_poly.coeffs[1] == 10);
    assert(prod->base_poly.coeffs[2] == 8);
    
    polynomial_kyber_free(a);
    polynomial_kyber_free(b);
    polynomial_kyber_free(a_ntt);
    polynomial_kyber_free(b_ntt);
    polynomial_kyber_free(prod_ntt);
    polynomial_kyber_free(prod);
    polynomial_ring_kyber_free(&ring);
    PASS();
}

void test_kyber_compression() {
    TEST("Kyber compression/decompression");
    
    polynomial_ring_kyber_t ring;
    polynomial_ring_kyber_init(&ring);
    
    int32_t coeffs[256] = {0};
    for (int i = 0; i < 256; i++) {
        coeffs[i] = (i * 17) % 3329;
    }
    
    polynomial_kyber_t *poly = polynomial_kyber_new(&ring, coeffs, 256, false);
    polynomial_kyber_t *copy = polynomial_kyber_clone(poly);
    
    /* Compress with d=4 */
    polynomial_kyber_compress(poly, 4);
    
    /* Verify compression happened (values should be smaller) */
    bool compressed = false;
    for (int i = 0; i < 256; i++) {
        if (poly->base_poly.coeffs[i] < 16) {
            compressed = true;
            break;
        }
    }
    assert(compressed);
    
    /* Decompress */
    polynomial_kyber_decompress(poly, 4);
    
    /* Values should be close to original but not exact (lossy compression) */
    
    polynomial_kyber_free(poly);
    polynomial_kyber_free(copy);
    polynomial_ring_kyber_free(&ring);
    PASS();
}

void test_kyber_encode_decode() {
    TEST("Kyber encode/decode");
    
    polynomial_ring_kyber_t ring;
    polynomial_ring_kyber_init(&ring);
    
    int32_t coeffs[256] = {0};
    for (int i = 0; i < 256; i++) {
        coeffs[i] = i % 16;  /* Small values for d=4 */
    }
    
    polynomial_kyber_t *poly = polynomial_kyber_new(&ring, coeffs, 256, false);
    
    /* Encode with d=4 */
    uint8_t encoded[32 * 4];
    int result = polynomial_kyber_encode(poly, 4, encoded);
    assert(result == 0);
    
    /* Decode */
    polynomial_kyber_t *decoded = polynomial_kyber_decode(&ring, encoded, 32 * 4, 4, false);
    assert(decoded != NULL);
    
    /* Verify coefficients match */
    for (int i = 0; i < 256; i++) {
        assert(decoded->base_poly.coeffs[i] == coeffs[i]);
    }
    
    polynomial_kyber_free(poly);
    polynomial_kyber_free(decoded);
    polynomial_ring_kyber_free(&ring);
    PASS();
}

void test_kyber_cbd() {
    TEST("Kyber CBD sampling");
    
    polynomial_ring_kyber_t ring;
    polynomial_ring_kyber_init(&ring);
    
    /* Create test input bytes */
    uint8_t input_bytes[64 * 2];  /* eta = 2 */
    for (size_t i = 0; i < sizeof(input_bytes); i++) {
        input_bytes[i] = i % 256;
    }
    
    polynomial_kyber_t *poly = polynomial_kyber_cbd(&ring, input_bytes, 
                                                    sizeof(input_bytes), 2, false);
    
    assert(poly != NULL);
    assert(!poly->is_ntt);
    
    /* All coefficients should be in valid range */
    for (int i = 0; i < 256; i++) {
        assert(poly->base_poly.coeffs[i] >= 0);
        assert(poly->base_poly.coeffs[i] < 3329);
    }
    
    polynomial_kyber_free(poly);
    polynomial_ring_kyber_free(&ring);
    PASS();
}

void test_kyber_ntt_sample() {
    TEST("Kyber NTT sampling");
    
    polynomial_ring_kyber_t ring;
    polynomial_ring_kyber_init(&ring);
    
    /* Create test input bytes (need enough for rejection sampling) */
    uint8_t input_bytes[768];  /* Should be enough */
    for (size_t i = 0; i < sizeof(input_bytes); i++) {
        input_bytes[i] = (i * 7) % 256;
    }
    
    polynomial_kyber_t *poly = polynomial_kyber_ntt_sample(&ring, input_bytes, 
                                                           sizeof(input_bytes));
    
    assert(poly != NULL);
    assert(poly->is_ntt);
    
    /* All coefficients should be in valid range */
    for (int i = 0; i < 256; i++) {
        assert(poly->base_poly.coeffs[i] >= 0);
        assert(poly->base_poly.coeffs[i] < 3329);
    }
    
    polynomial_kyber_free(poly);
    polynomial_ring_kyber_free(&ring);
    PASS();
}

void test_kyber_equality() {
    TEST("Kyber polynomial equality");
    
    polynomial_ring_kyber_t ring;
    polynomial_ring_kyber_init(&ring);
    
    int32_t coeffs[256] = {0};
    for (int i = 0; i < 256; i++) {
        coeffs[i] = i % 100;
    }
    
    polynomial_kyber_t *a = polynomial_kyber_new(&ring, coeffs, 256, false);
    polynomial_kyber_t *b = polynomial_kyber_new(&ring, coeffs, 256, false);
    polynomial_kyber_t *c = polynomial_kyber_new(&ring, coeffs, 256, true);
    
    assert(polynomial_kyber_eq(a, b));
    assert(!polynomial_kyber_eq(a, c));  /* Different NTT status */
    
    polynomial_kyber_free(a);
    polynomial_kyber_free(b);
    polynomial_kyber_free(c);
    polynomial_ring_kyber_free(&ring);
    PASS();
}

void test_kyber_clone() {
    TEST("Kyber polynomial clone");
    
    polynomial_ring_kyber_t ring;
    polynomial_ring_kyber_init(&ring);
    
    int32_t coeffs[256] = {0};
    for (int i = 0; i < 256; i++) {
        coeffs[i] = i;
    }
    
    polynomial_kyber_t *original = polynomial_kyber_new(&ring, coeffs, 256, false);
    polynomial_kyber_t *clone = polynomial_kyber_clone(original);
    
    assert(clone != NULL);
    assert(polynomial_kyber_eq(original, clone));
    assert(clone->is_ntt == original->is_ntt);
    
    /* Modify clone, original should be unchanged */
    clone->base_poly.coeffs[0] = 9999;
    assert(original->base_poly.coeffs[0] != 9999);
    
    polynomial_kyber_free(original);
    polynomial_kyber_free(clone);
    polynomial_ring_kyber_free(&ring);
    PASS();
}

int main(void) {
    printf("Running Kyber polynomial tests...\n\n");
    
    test_kyber_ring_initialization();
    test_kyber_polynomial_creation();
    test_kyber_constant();
    test_kyber_addition();
    test_kyber_subtraction();
    test_kyber_scalar_multiplication();
    test_kyber_ntt_transform();
    test_kyber_inverse_ntt();
    test_kyber_ntt_multiplication();
    test_kyber_compression();
    test_kyber_encode_decode();
    test_kyber_cbd();
    test_kyber_ntt_sample();
    test_kyber_equality();
    test_kyber_clone();
    
    printf("\n✓ All Kyber polynomial tests passed!\n");
    return 0;
}
