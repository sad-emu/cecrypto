#include "cecrypto/module_kyber.h"
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>

#define TEST(name) do { \
    printf("Testing %s... ", name); \
    fflush(stdout); \
} while(0)

#define PASS() do { \
    printf("PASSED\n"); \
} while(0)

void test_module_kyber_initialization() {
    TEST("Kyber module initialization");

    module_kyber_t module;
    int result = module_kyber_init(&module);
    assert(result == 0);
    assert(module.base.ring == &module.ring.base_ring);
    assert(module.ring.base_ring.q == KYBER_Q);
    assert(module.ring.base_ring.n == KYBER_N);

    module_kyber_free(&module);
    PASS();
}

void test_matrix_kyber_encode_compress_decompress() {
    TEST("Matrix Kyber encode/compress/decompress");

    module_kyber_t module;
    assert(module_kyber_init(&module) == 0);

    polynomial_kyber_t *a = polynomial_kyber_new_constant(&module.ring, 3, false);
    polynomial_kyber_t *b = polynomial_kyber_new_constant(&module.ring, 5, false);
    polynomial_kyber_t *c = polynomial_kyber_new_constant(&module.ring, 7, false);
    polynomial_kyber_t *d = polynomial_kyber_new_constant(&module.ring, 11, false);

    polynomial_kyber_t **row0 = malloc(2 * sizeof(polynomial_kyber_t*));
    polynomial_kyber_t **row1 = malloc(2 * sizeof(polynomial_kyber_t*));
    row0[0] = a; row0[1] = b;
    row1[0] = c; row1[1] = d;

    polynomial_kyber_t ***elements = malloc(2 * sizeof(polynomial_kyber_t**));
    elements[0] = row0;
    elements[1] = row1;

    matrix_kyber_t *matrix = matrix_kyber_new(&module, elements, 2, 2, false);
    assert(matrix != NULL);

    size_t encoded_len;
    uint8_t *encoded = matrix_kyber_encode(matrix, 4, &encoded_len);
    assert(encoded != NULL);
    assert(encoded_len == 2 * 2 * 32 * 4);

    matrix_kyber_compress(matrix, 4);
    matrix_kyber_decompress(matrix, 4);

    free(encoded);
    matrix_kyber_free(matrix);
    free(row0);
    free(row1);
    free(elements);
    module_kyber_free(&module);
    PASS();
}

void test_module_kyber_decode_vector() {
    TEST("Kyber module decode vector");

    module_kyber_t module;
    assert(module_kyber_init(&module) == 0);

    size_t k = 2;
    int d = 4;
    size_t len = 32 * d * k;
    uint8_t *bytes = calloc(len, 1);
    assert(bytes != NULL);

    for (size_t i = 0; i < len; i++) {
        bytes[i] = (uint8_t)(i & 0xFF);
    }

    matrix_kyber_t *vector = module_kyber_decode_vector(&module, bytes, len, k, d, false);
    assert(vector != NULL);
    assert(vector->rows == 1);
    assert(vector->cols == k);

    matrix_kyber_free(vector);
    free(bytes);
    module_kyber_free(&module);
    PASS();
}

void test_matrix_kyber_to_from_ntt() {
    TEST("Matrix Kyber to/from NTT");

    module_kyber_t module;
    assert(module_kyber_init(&module) == 0);

    polynomial_kyber_t *poly = polynomial_kyber_new_constant(&module.ring, 4, false);
    polynomial_kyber_t **elements = malloc(1 * sizeof(polynomial_kyber_t*));
    elements[0] = poly;

    matrix_kyber_t *vector = matrix_kyber_vector(&module, elements, 1);
    assert(vector != NULL);

    matrix_kyber_t *ntt = matrix_kyber_to_ntt(vector);
    assert(ntt != NULL);

    matrix_kyber_t *back = matrix_kyber_from_ntt(ntt);
    assert(back != NULL);

    matrix_kyber_free(back);
    matrix_kyber_free(ntt);
    matrix_kyber_free(vector);
    module_kyber_free(&module);
    PASS();
}

int main(void) {
    printf("Running Kyber module tests...\n\n");

    test_module_kyber_initialization();
    test_matrix_kyber_encode_compress_decompress();
    test_module_kyber_decode_vector();
    test_matrix_kyber_to_from_ntt();

    printf("\nAll Kyber module tests passed!\n");
    return 0;
}
