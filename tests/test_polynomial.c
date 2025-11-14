#include "cecrypto/polynomial.h"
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

void test_ring_initialization() {
    TEST("ring initialization");
    
    polynomial_ring_t ring;
    int result = polynomial_ring_init(&ring, 7, 4);
    
    assert(result == 0);
    assert(ring.q == 7);
    assert(ring.n == 4);
    
    PASS();
}

void test_polynomial_creation() {
    TEST("polynomial creation");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    int32_t coeffs[] = {1, 2, 3, 4};
    polynomial_t *poly = polynomial_new(&ring, coeffs, 4);
    
    assert(poly != NULL);
    assert(poly->parent == &ring);
    assert(poly->coeffs[0] == 1);
    assert(poly->coeffs[1] == 2);
    assert(poly->coeffs[2] == 3);
    assert(poly->coeffs[3] == 4);
    
    polynomial_free(poly);
    PASS();
}

void test_polynomial_constant() {
    TEST("constant polynomial");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    polynomial_t *poly = polynomial_new_constant(&ring, 5);
    
    assert(poly != NULL);
    assert(poly->coeffs[0] == 5);
    assert(polynomial_is_constant(poly));
    assert(!polynomial_is_zero(poly));
    
    polynomial_free(poly);
    PASS();
}

void test_polynomial_zero() {
    TEST("zero polynomial");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    int32_t coeffs[] = {0, 0, 0, 0};
    polynomial_t *poly = polynomial_new(&ring, coeffs, 4);
    
    assert(poly != NULL);
    assert(polynomial_is_zero(poly));
    assert(polynomial_is_constant(poly));
    
    polynomial_free(poly);
    PASS();
}

void test_polynomial_generator() {
    TEST("polynomial generator x");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    polynomial_t *x = polynomial_ring_gen(&ring);
    
    assert(x != NULL);
    assert(x->coeffs[0] == 0);
    assert(x->coeffs[1] == 1);
    assert(x->coeffs[2] == 0);
    assert(x->coeffs[3] == 0);
    
    polynomial_free(x);
    PASS();
}

void test_polynomial_addition() {
    TEST("polynomial addition");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    int32_t a_coeffs[] = {1, 2, 3, 4};
    int32_t b_coeffs[] = {4, 3, 2, 1};
    
    polynomial_t *a = polynomial_new(&ring, a_coeffs, 4);
    polynomial_t *b = polynomial_new(&ring, b_coeffs, 4);
    polynomial_t *c = polynomial_add(a, b);
    
    assert(c != NULL);
    assert(c->coeffs[0] == 5);
    assert(c->coeffs[1] == 5);
    assert(c->coeffs[2] == 5);
    assert(c->coeffs[3] == 5);
    
    polynomial_free(a);
    polynomial_free(b);
    polynomial_free(c);
    PASS();
}

void test_polynomial_addition_with_modulo() {
    TEST("polynomial addition with modulo reduction");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    int32_t a_coeffs[] = {5, 6, 4, 3};
    int32_t b_coeffs[] = {3, 2, 4, 5};
    
    polynomial_t *a = polynomial_new(&ring, a_coeffs, 4);
    polynomial_t *b = polynomial_new(&ring, b_coeffs, 4);
    polynomial_t *c = polynomial_add(a, b);
    
    assert(c != NULL);
    assert(c->coeffs[0] == 1);  // (5 + 3) % 7 = 1
    assert(c->coeffs[1] == 1);  // (6 + 2) % 7 = 1
    assert(c->coeffs[2] == 1);  // (4 + 4) % 7 = 1
    assert(c->coeffs[3] == 1);  // (3 + 5) % 7 = 1
    
    polynomial_free(a);
    polynomial_free(b);
    polynomial_free(c);
    PASS();
}

void test_polynomial_subtraction() {
    TEST("polynomial subtraction");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    int32_t a_coeffs[] = {5, 6, 4, 3};
    int32_t b_coeffs[] = {2, 3, 1, 2};
    
    polynomial_t *a = polynomial_new(&ring, a_coeffs, 4);
    polynomial_t *b = polynomial_new(&ring, b_coeffs, 4);
    polynomial_t *c = polynomial_sub(a, b);
    
    assert(c != NULL);
    assert(c->coeffs[0] == 3);  // (5 - 2) % 7 = 3
    assert(c->coeffs[1] == 3);  // (6 - 3) % 7 = 3
    assert(c->coeffs[2] == 3);  // (4 - 1) % 7 = 3
    assert(c->coeffs[3] == 1);  // (3 - 2) % 7 = 1
    
    polynomial_free(a);
    polynomial_free(b);
    polynomial_free(c);
    PASS();
}

void test_polynomial_negation() {
    TEST("polynomial negation");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    int32_t a_coeffs[] = {1, 2, 3, 4};
    polynomial_t *a = polynomial_new(&ring, a_coeffs, 4);
    polynomial_t *neg_a = polynomial_neg(a);
    
    assert(neg_a != NULL);
    assert(neg_a->coeffs[0] == 6);  // -1 % 7 = 6
    assert(neg_a->coeffs[1] == 5);  // -2 % 7 = 5
    assert(neg_a->coeffs[2] == 4);  // -3 % 7 = 4
    assert(neg_a->coeffs[3] == 3);  // -4 % 7 = 3
    
    polynomial_free(a);
    polynomial_free(neg_a);
    PASS();
}

void test_polynomial_scalar_multiplication() {
    TEST("polynomial scalar multiplication");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    int32_t a_coeffs[] = {1, 2, 3, 4};
    polynomial_t *a = polynomial_new(&ring, a_coeffs, 4);
    polynomial_t *result = polynomial_mul_scalar(a, 3);
    
    assert(result != NULL);
    assert(result->coeffs[0] == 3);   // 1 * 3 = 3
    assert(result->coeffs[1] == 6);   // 2 * 3 = 6
    assert(result->coeffs[2] == 2);   // 3 * 3 = 9 % 7 = 2
    assert(result->coeffs[3] == 5);   // 4 * 3 = 12 % 7 = 5
    
    polynomial_free(a);
    polynomial_free(result);
    PASS();
}

void test_polynomial_multiplication() {
    TEST("polynomial multiplication");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    // (x + 1) * (x + 1) = x^2 + 2x + 1
    int32_t a_coeffs[] = {1, 1, 0, 0};
    polynomial_t *a = polynomial_new(&ring, a_coeffs, 4);
    polynomial_t *result = polynomial_mul(a, a);
    
    assert(result != NULL);
    assert(result->coeffs[0] == 1);  // constant term
    assert(result->coeffs[1] == 2);  // x term
    assert(result->coeffs[2] == 1);  // x^2 term
    assert(result->coeffs[3] == 0);  // x^3 term
    
    polynomial_free(a);
    polynomial_free(result);
    PASS();
}

void test_polynomial_multiplication_with_reduction() {
    TEST("polynomial multiplication with X^n+1 reduction");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    // Test x^3 * x = x^4 = -1 (mod X^4 + 1)
    int32_t a_coeffs[] = {0, 0, 0, 1};  // x^3
    int32_t b_coeffs[] = {0, 1, 0, 0};  // x
    
    polynomial_t *a = polynomial_new(&ring, a_coeffs, 4);
    polynomial_t *b = polynomial_new(&ring, b_coeffs, 4);
    polynomial_t *result = polynomial_mul(a, b);
    
    assert(result != NULL);
    // x^3 * x = x^4 = -1 (mod X^4 + 1) = 6 (mod 7)
    assert(result->coeffs[0] == 6);
    assert(result->coeffs[1] == 0);
    assert(result->coeffs[2] == 0);
    assert(result->coeffs[3] == 0);
    
    polynomial_free(a);
    polynomial_free(b);
    polynomial_free(result);
    PASS();
}

void test_polynomial_power() {
    TEST("polynomial exponentiation");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    int32_t a_coeffs[] = {1, 1, 0, 0};  // x + 1
    polynomial_t *a = polynomial_new(&ring, a_coeffs, 4);
    
    // (x + 1)^0 = 1
    polynomial_t *p0 = polynomial_pow(a, 0);
    assert(polynomial_eq_constant(p0, 1));
    
    // (x + 1)^1 = x + 1
    polynomial_t *p1 = polynomial_pow(a, 1);
    assert(polynomial_eq(p1, a));
    
    // (x + 1)^2 = x^2 + 2x + 1
    polynomial_t *p2 = polynomial_pow(a, 2);
    assert(p2->coeffs[0] == 1);
    assert(p2->coeffs[1] == 2);
    assert(p2->coeffs[2] == 1);
    assert(p2->coeffs[3] == 0);
    
    polynomial_free(a);
    polynomial_free(p0);
    polynomial_free(p1);
    polynomial_free(p2);
    PASS();
}

void test_polynomial_equality() {
    TEST("polynomial equality");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    int32_t a_coeffs[] = {1, 2, 3, 4};
    int32_t b_coeffs[] = {1, 2, 3, 4};
    int32_t c_coeffs[] = {1, 2, 3, 5};
    
    polynomial_t *a = polynomial_new(&ring, a_coeffs, 4);
    polynomial_t *b = polynomial_new(&ring, b_coeffs, 4);
    polynomial_t *c = polynomial_new(&ring, c_coeffs, 4);
    
    assert(polynomial_eq(a, b));
    assert(!polynomial_eq(a, c));
    
    polynomial_free(a);
    polynomial_free(b);
    polynomial_free(c);
    PASS();
}

void test_polynomial_constant_operations() {
    TEST("polynomial constant operations");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    int32_t a_coeffs[] = {2, 3, 1, 0};
    polynomial_t *a = polynomial_new(&ring, a_coeffs, 4);
    
    // Add constant
    polynomial_t *b = polynomial_add_constant(a, 3);
    assert(b->coeffs[0] == 5);  // 2 + 3 = 5
    assert(b->coeffs[1] == 3);
    assert(b->coeffs[2] == 1);
    
    // Subtract constant
    polynomial_t *c = polynomial_sub_constant(a, 1);
    assert(c->coeffs[0] == 1);  // 2 - 1 = 1
    assert(c->coeffs[1] == 3);
    assert(c->coeffs[2] == 1);
    
    polynomial_free(a);
    polynomial_free(b);
    polynomial_free(c);
    PASS();
}

void test_polynomial_random_element() {
    TEST("random polynomial generation");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    polynomial_t *rand_poly = polynomial_ring_random_element(&ring);
    
    assert(rand_poly != NULL);
    assert(rand_poly->parent == &ring);
    
    // Check all coefficients are in range [0, q-1]
    for (int i = 0; i < ring.n; i++) {
        assert(rand_poly->coeffs[i] >= 0);
        assert(rand_poly->coeffs[i] < ring.q);
    }
    
    polynomial_free(rand_poly);
    PASS();
}

void test_polynomial_reduce_coefficients() {
    TEST("coefficient reduction");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    int32_t a_coeffs[] = {8, 14, -3, 10};
    polynomial_t *a = polynomial_new(&ring, a_coeffs, 4);
    
    polynomial_reduce_coefficients(a);
    
    assert(a->coeffs[0] == 1);  // 8 % 7 = 1
    assert(a->coeffs[1] == 0);  // 14 % 7 = 0
    assert(a->coeffs[2] == 4);  // -3 % 7 = 4
    assert(a->coeffs[3] == 3);  // 10 % 7 = 3
    
    polynomial_free(a);
    PASS();
}

void test_polynomial_print() {
    TEST("polynomial printing");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    printf("\n");
    
    // Test zero polynomial
    int32_t zero_coeffs[] = {0, 0, 0, 0};
    polynomial_t *zero = polynomial_new(&ring, zero_coeffs, 4);
    printf("  Zero polynomial: ");
    polynomial_print(zero);
    
    // Test constant
    polynomial_t *constant = polynomial_new_constant(&ring, 5);
    printf("  Constant: ");
    polynomial_print(constant);
    
    // Test x
    polynomial_t *x = polynomial_ring_gen(&ring);
    printf("  Generator x: ");
    polynomial_print(x);
    
    // Test complex polynomial
    int32_t poly_coeffs[] = {1, 2, 0, 3};
    polynomial_t *poly = polynomial_new(&ring, poly_coeffs, 4);
    printf("  Complex: ");
    polynomial_print(poly);
    
    polynomial_free(zero);
    polynomial_free(constant);
    polynomial_free(x);
    polynomial_free(poly);
    
    PASS();
}

int main(void) {
    printf("Running polynomial tests...\n\n");
    
    test_ring_initialization();
    test_polynomial_creation();
    test_polynomial_constant();
    test_polynomial_zero();
    test_polynomial_generator();
    test_polynomial_addition();
    test_polynomial_addition_with_modulo();
    test_polynomial_subtraction();
    test_polynomial_negation();
    test_polynomial_scalar_multiplication();
    test_polynomial_multiplication();
    test_polynomial_multiplication_with_reduction();
    test_polynomial_power();
    test_polynomial_equality();
    test_polynomial_constant_operations();
    test_polynomial_random_element();
    test_polynomial_reduce_coefficients();
    test_polynomial_print();
    
    printf("\n✓ All polynomial tests passed!\n");
    return 0;
}
