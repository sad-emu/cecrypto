#include "cecrypto/polynomial.h"
#include <stdio.h>

int main(void) {
    printf("CECrypto Polynomial Ring Example\n");
    printf("=================================\n\n");
    
    // Create a polynomial ring R = GF(7) / (X^4 + 1)
    polynomial_ring_t ring;
    if (polynomial_ring_init(&ring, 7, 4) != 0) {
        fprintf(stderr, "Failed to initialize polynomial ring\n");
        return 1;
    }
    
    printf("Polynomial Ring: GF(7)[X] / (X^4 + 1)\n\n");
    
    // Create the generator x
    polynomial_t *x = polynomial_ring_gen(&ring);
    printf("Generator x: ");
    polynomial_print(x);
    
    // Create some polynomials
    int32_t f_coeffs[] = {1, 2, 3, 0};  // 1 + 2x + 3x^2
    int32_t g_coeffs[] = {3, 0, 1, 1};  // 3 + x^2 + x^3
    
    polynomial_t *f = polynomial_new(&ring, f_coeffs, 4);
    polynomial_t *g = polynomial_new(&ring, g_coeffs, 4);
    
    printf("\nf(x) = ");
    polynomial_print(f);
    
    printf("g(x) = ");
    polynomial_print(g);
    
    // Addition
    polynomial_t *sum = polynomial_add(f, g);
    printf("\nf(x) + g(x) = ");
    polynomial_print(sum);
    
    // Subtraction
    polynomial_t *diff = polynomial_sub(f, g);
    printf("f(x) - g(x) = ");
    polynomial_print(diff);
    
    // Multiplication
    polynomial_t *product = polynomial_mul(f, g);
    printf("f(x) * g(x) = ");
    polynomial_print(product);
    
    // Power
    polynomial_t *f_squared = polynomial_pow(f, 2);
    printf("\nf(x)^2 = ");
    polynomial_print(f_squared);
    
    // Scalar multiplication
    polynomial_t *scaled = polynomial_mul_scalar(f, 3);
    printf("3 * f(x) = ");
    polynomial_print(scaled);
    
    // Demonstrate X^4 = -1 (mod X^4 + 1)
    printf("\nDemonstrating X^4 ≡ -1 (mod X^4 + 1):\n");
    polynomial_t *x4 = polynomial_pow(x, 4);
    printf("x^4 = ");
    polynomial_print(x4);
    printf("(which equals -1 = 6 in GF(7))\n");
    
    // Random element
    printf("\nRandom polynomial: ");
    polynomial_t *rand_poly = polynomial_ring_random_element(&ring);
    polynomial_print(rand_poly);
    
    // Cleanup
    polynomial_free(x);
    polynomial_free(f);
    polynomial_free(g);
    polynomial_free(sum);
    polynomial_free(diff);
    polynomial_free(product);
    polynomial_free(f_squared);
    polynomial_free(scaled);
    polynomial_free(x4);
    polynomial_free(rand_poly);
    
    printf("\n✓ Example completed successfully\n");
    return 0;
}
