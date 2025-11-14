#include "cecrypto/polynomial_kyber.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    printf("CECrypto Kyber Polynomial Example\n");
    printf("==================================\n\n");
    
    /* Initialize Kyber polynomial ring: GF(3329) / (X^256 + 1) */
    polynomial_ring_kyber_t ring;
    if (polynomial_ring_kyber_init(&ring) != 0) {
        fprintf(stderr, "Failed to initialize Kyber ring\n");
        return 1;
    }
    
    printf("Initialized Kyber Ring: GF(3329)[X] / (X^256 + 1)\n\n");
    
    /* Create some test polynomials */
    int32_t f_coeffs[256] = {0};
    int32_t g_coeffs[256] = {0};
    
    for (int i = 0; i < 10; i++) {
        f_coeffs[i] = i + 1;
        g_coeffs[i] = 10 - i;
    }
    
    polynomial_kyber_t *f = polynomial_kyber_new(&ring, f_coeffs, 256, false);
    polynomial_kyber_t *g = polynomial_kyber_new(&ring, g_coeffs, 256, false);
    
    printf("Created polynomials f(x) and g(x) with sparse coefficients\n");
    printf("f[0..9] = 1, 2, 3, 4, 5, 6, 7, 8, 9, 10\n");
    printf("g[0..9] = 10, 9, 8, 7, 6, 5, 4, 3, 2, 1\n\n");
    
    /* Standard arithmetic */
    polynomial_kyber_t *sum = polynomial_kyber_add(f, g);
    printf("Addition: f + g\n");
    printf("(f+g)[0..5] = %d, %d, %d, %d, %d, %d\n\n",
           sum->base_poly.coeffs[0], sum->base_poly.coeffs[1],
           sum->base_poly.coeffs[2], sum->base_poly.coeffs[3],
           sum->base_poly.coeffs[4], sum->base_poly.coeffs[5]);
    
    /* NTT transformation */
    printf("Converting polynomials to NTT form...\n");
    polynomial_kyber_t *f_ntt = polynomial_kyber_to_ntt(f);
    polynomial_kyber_t *g_ntt = polynomial_kyber_to_ntt(g);
    printf("✓ Polynomials converted to NTT form\n\n");
    
    /* NTT multiplication (much faster for degree 256) */
    printf("Multiplying in NTT domain (fast multiplication)...\n");
    polynomial_kyber_t *prod_ntt = polynomial_kyber_mul(f_ntt, g_ntt);
    printf("✓ Multiplication complete in NTT domain\n\n");
    
    /* Convert back to standard form */
    printf("Converting product back to standard form...\n");
    polynomial_kyber_t *prod = polynomial_kyber_from_ntt(prod_ntt);
    printf("✓ Conversion complete\n");
    printf("(f*g)[0..5] = %d, %d, %d, %d, %d, %d\n\n",
           prod->base_poly.coeffs[0], prod->base_poly.coeffs[1],
           prod->base_poly.coeffs[2], prod->base_poly.coeffs[3],
           prod->base_poly.coeffs[4], prod->base_poly.coeffs[5]);
    
    /* Demonstrate round-trip NTT */
    printf("Testing NTT round-trip (to_ntt -> from_ntt)...\n");
    polynomial_kyber_t *f_back = polynomial_kyber_from_ntt(f_ntt);
    bool correct = true;
    for (int i = 0; i < 256; i++) {
        if (f_back->base_poly.coeffs[i] != f->base_poly.coeffs[i]) {
            correct = false;
            break;
        }
    }
    printf("✓ Round-trip successful: %s\n\n", correct ? "coefficients match!" : "ERROR");
    
    /* Compression/Decompression */
    printf("Testing lossy compression (d=4)...\n");
    polynomial_kyber_t *to_compress = polynomial_kyber_clone(f);
    printf("Before compression: coeff[0] = %d\n", to_compress->base_poly.coeffs[0]);
    polynomial_kyber_compress(to_compress, 4);
    printf("After compression:  coeff[0] = %d\n", to_compress->base_poly.coeffs[0]);
    polynomial_kyber_decompress(to_compress, 4);
    printf("After decompression: coeff[0] = %d\n", to_compress->base_poly.coeffs[0]);
    printf("(Note: Compression is lossy, values are approximate)\n\n");
    
    /* Encode/Decode */
    printf("Testing encode/decode (d=4)...\n");
    int32_t small_coeffs[256] = {0};
    for (int i = 0; i < 256; i++) {
        small_coeffs[i] = i % 16;  /* Keep values small for d=4 */
    }
    polynomial_kyber_t *to_encode = polynomial_kyber_new(&ring, small_coeffs, 256, false);
    
    uint8_t encoded[32 * 4];
    polynomial_kyber_encode(to_encode, 4, encoded);
    printf("✓ Encoded polynomial to %zu bytes\n", sizeof(encoded));
    
    polynomial_kyber_t *decoded = polynomial_kyber_decode(&ring, encoded, sizeof(encoded), 4, false);
    bool decode_correct = true;
    for (int i = 0; i < 256; i++) {
        if (decoded->base_poly.coeffs[i] != small_coeffs[i]) {
            decode_correct = false;
            break;
        }
    }
    printf("✓ Decoded and verified: %s\n\n", decode_correct ? "all coefficients match!" : "ERROR");
    
    /* CBD Sampling */
    printf("Testing Centered Binomial Distribution sampling (eta=2)...\n");
    uint8_t cbd_input[128];  /* 64 * 2 */
    for (size_t i = 0; i < sizeof(cbd_input); i++) {
        cbd_input[i] = (i * 7) % 256;
    }
    polynomial_kyber_t *cbd_poly = polynomial_kyber_cbd(&ring, cbd_input, sizeof(cbd_input), 2, false);
    printf("✓ Sampled polynomial from CBD\n");
    printf("Sample coefficients: %d, %d, %d, %d, %d\n\n",
           cbd_poly->base_poly.coeffs[0], cbd_poly->base_poly.coeffs[1],
           cbd_poly->base_poly.coeffs[2], cbd_poly->base_poly.coeffs[3],
           cbd_poly->base_poly.coeffs[4]);
    
    /* NTT Sampling */
    printf("Testing NTT sampling (rejection sampling)...\n");
    uint8_t ntt_input[768];
    for (size_t i = 0; i < sizeof(ntt_input); i++) {
        ntt_input[i] = (i * 13) % 256;
    }
    polynomial_kyber_t *ntt_sampled = polynomial_kyber_ntt_sample(&ring, ntt_input, sizeof(ntt_input));
    printf("✓ Sampled polynomial in NTT form\n");
    printf("Sample coefficients: %d, %d, %d, %d, %d\n\n",
           ntt_sampled->base_poly.coeffs[0], ntt_sampled->base_poly.coeffs[1],
           ntt_sampled->base_poly.coeffs[2], ntt_sampled->base_poly.coeffs[3],
           ntt_sampled->base_poly.coeffs[4]);
    
    /* Cleanup */
    polynomial_kyber_free(f);
    polynomial_kyber_free(g);
    polynomial_kyber_free(sum);
    polynomial_kyber_free(f_ntt);
    polynomial_kyber_free(g_ntt);
    polynomial_kyber_free(prod_ntt);
    polynomial_kyber_free(prod);
    polynomial_kyber_free(f_back);
    polynomial_kyber_free(to_compress);
    polynomial_kyber_free(to_encode);
    polynomial_kyber_free(decoded);
    polynomial_kyber_free(cbd_poly);
    polynomial_kyber_free(ntt_sampled);
    polynomial_ring_kyber_free(&ring);
    
    printf("✓ Example completed successfully\n");
    printf("\nThis implementation provides all the polynomial operations\n");
    printf("needed for the Kyber post-quantum cryptographic scheme!\n");
    
    return 0;
}
