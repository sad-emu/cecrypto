#include "cecrypto/module.h"
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

#define TEST(name) do { \
    printf("Testing %s... ", name); \
    fflush(stdout); \
} while(0)

#define PASS() do { \
    printf("✓ PASSED\n"); \
} while(0)

void test_module_initialization() {
    TEST("module initialization");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    module_t module;
    int result = module_init(&module, &ring);
    
    assert(result == 0);
    assert(module.ring == &ring);
    
    PASS();
}

void test_matrix_creation() {
    TEST("matrix creation");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    module_t module;
    module_init(&module, &ring);
    
    /* Create 2x3 matrix */
    polynomial_t ***data = malloc(2 * sizeof(polynomial_t**));
    for (int i = 0; i < 2; i++) {
        data[i] = malloc(3 * sizeof(polynomial_t*));
        for (int j = 0; j < 3; j++) {
            data[i][j] = polynomial_new_constant(&ring, i * 3 + j + 1);
        }
    }
    
    matrix_t *mat = matrix_new(&module, data, 2, 3, false);
    
    assert(mat != NULL);
    size_t m, n;
    matrix_dim(mat, &m, &n);
    assert(m == 2);
    assert(n == 3);
    
    matrix_free(mat);
    for (int i = 0; i < 2; i++) {
        free(data[i]);
    }
    free(data);
    
    PASS();
}

void test_matrix_get_set() {
    TEST("matrix get/set");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    module_t module;
    module_init(&module, &ring);
    
    /* Create 2x2 matrix */
    polynomial_t ***data = malloc(2 * sizeof(polynomial_t**));
    for (int i = 0; i < 2; i++) {
        data[i] = malloc(2 * sizeof(polynomial_t*));
        for (int j = 0; j < 2; j++) {
            data[i][j] = polynomial_new_constant(&ring, 0);
        }
    }
    
    matrix_t *mat = matrix_new(&module, data, 2, 2, false);
    
    /* Test get */
    polynomial_t *elem = matrix_get(mat, 0, 0);
    assert(elem != NULL);
    assert(polynomial_eq_constant(elem, 0));
    
    /* Test set */
    polynomial_t *new_val = polynomial_new_constant(&ring, 5);
    matrix_set(mat, 0, 0, new_val);
    polynomial_free(new_val);
    
    elem = matrix_get(mat, 0, 0);
    assert(polynomial_eq_constant(elem, 5));
    
    matrix_free(mat);
    for (int i = 0; i < 2; i++) {
        free(data[i]);
    }
    free(data);
    
    PASS();
}

void test_matrix_dimensions() {
    TEST("matrix dimensions");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    module_t module;
    module_init(&module, &ring);
    
    matrix_t *mat = module_random_element(&module, 3, 4);
    
    size_t m, n;
    matrix_dim(mat, &m, &n);
    assert(m == 3);
    assert(n == 4);
    
    matrix_free(mat);
    PASS();
}

void test_matrix_transpose() {
    TEST("matrix transpose");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    module_t module;
    module_init(&module, &ring);
    
    /* Create 2x3 matrix */
    polynomial_t ***data = malloc(2 * sizeof(polynomial_t**));
    for (int i = 0; i < 2; i++) {
        data[i] = malloc(3 * sizeof(polynomial_t*));
        for (int j = 0; j < 3; j++) {
            data[i][j] = polynomial_new_constant(&ring, i * 3 + j + 1);
        }
    }
    
    matrix_t *mat = matrix_new(&module, data, 2, 3, false);
    matrix_t *mat_T = matrix_transpose(mat);
    
    size_t m, n;
    matrix_dim(mat_T, &m, &n);
    assert(m == 3);
    assert(n == 2);
    
    /* Check that mat[i,j] == mat_T[j,i] */
    for (size_t i = 0; i < 2; i++) {
        for (size_t j = 0; j < 3; j++) {
            polynomial_t *orig = matrix_get(mat, i, j);
            polynomial_t *trans = matrix_get(mat_T, j, i);
            assert(polynomial_eq(orig, trans));
        }
    }
    
    matrix_free(mat);
    matrix_free(mat_T);
    for (int i = 0; i < 2; i++) {
        free(data[i]);
    }
    free(data);
    
    PASS();
}

void test_matrix_addition() {
    TEST("matrix addition");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    module_t module;
    module_init(&module, &ring);
    
    /* Create two 2x2 matrices */
    polynomial_t ***data_a = malloc(2 * sizeof(polynomial_t**));
    polynomial_t ***data_b = malloc(2 * sizeof(polynomial_t**));
    for (int i = 0; i < 2; i++) {
        data_a[i] = malloc(2 * sizeof(polynomial_t*));
        data_b[i] = malloc(2 * sizeof(polynomial_t*));
        for (int j = 0; j < 2; j++) {
            data_a[i][j] = polynomial_new_constant(&ring, i + j);
            data_b[i][j] = polynomial_new_constant(&ring, i * 2 + j);
        }
    }
    
    matrix_t *mat_a = matrix_new(&module, data_a, 2, 2, false);
    matrix_t *mat_b = matrix_new(&module, data_b, 2, 2, false);
    matrix_t *sum = matrix_add(mat_a, mat_b);
    
    assert(sum != NULL);
    
    /* Verify sum */
    assert(polynomial_eq_constant(matrix_get(sum, 0, 0), 0));  /* 0 + 0 */
    assert(polynomial_eq_constant(matrix_get(sum, 0, 1), 2));  /* 1 + 1 */
    assert(polynomial_eq_constant(matrix_get(sum, 1, 0), 3));  /* 1 + 2 */
    assert(polynomial_eq_constant(matrix_get(sum, 1, 1), 5));  /* 2 + 3 */
    
    matrix_free(mat_a);
    matrix_free(mat_b);
    matrix_free(sum);
    for (int i = 0; i < 2; i++) {
        free(data_a[i]);
        free(data_b[i]);
    }
    free(data_a);
    free(data_b);
    
    PASS();
}

void test_matrix_subtraction() {
    TEST("matrix subtraction");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    module_t module;
    module_init(&module, &ring);
    
    /* Create two 2x2 matrices */
    polynomial_t ***data_a = malloc(2 * sizeof(polynomial_t**));
    polynomial_t ***data_b = malloc(2 * sizeof(polynomial_t**));
    for (int i = 0; i < 2; i++) {
        data_a[i] = malloc(2 * sizeof(polynomial_t*));
        data_b[i] = malloc(2 * sizeof(polynomial_t*));
        for (int j = 0; j < 2; j++) {
            data_a[i][j] = polynomial_new_constant(&ring, 5);
            data_b[i][j] = polynomial_new_constant(&ring, 2);
        }
    }
    
    matrix_t *mat_a = matrix_new(&module, data_a, 2, 2, false);
    matrix_t *mat_b = matrix_new(&module, data_b, 2, 2, false);
    matrix_t *diff = matrix_sub(mat_a, mat_b);
    
    assert(diff != NULL);
    
    /* All elements should be 3 */
    for (size_t i = 0; i < 2; i++) {
        for (size_t j = 0; j < 2; j++) {
            assert(polynomial_eq_constant(matrix_get(diff, i, j), 3));
        }
    }
    
    matrix_free(mat_a);
    matrix_free(mat_b);
    matrix_free(diff);
    for (int i = 0; i < 2; i++) {
        free(data_a[i]);
        free(data_b[i]);
    }
    free(data_a);
    free(data_b);
    
    PASS();
}

void test_matrix_negation() {
    TEST("matrix negation");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    module_t module;
    module_init(&module, &ring);
    
    /* Create 2x2 matrix */
    polynomial_t ***data = malloc(2 * sizeof(polynomial_t**));
    for (int i = 0; i < 2; i++) {
        data[i] = malloc(2 * sizeof(polynomial_t*));
        for (int j = 0; j < 2; j++) {
            data[i][j] = polynomial_new_constant(&ring, i + j + 1);
        }
    }
    
    matrix_t *mat = matrix_new(&module, data, 2, 2, false);
    matrix_t *neg_mat = matrix_neg(mat);
    
    assert(neg_mat != NULL);
    
    /* mat[0,0] = 1, so -mat[0,0] = 6 (mod 7) */
    assert(polynomial_eq_constant(matrix_get(neg_mat, 0, 0), 6));
    /* mat[1,1] = 3, so -mat[1,1] = 4 (mod 7) */
    assert(polynomial_eq_constant(matrix_get(neg_mat, 1, 1), 4));
    
    matrix_free(mat);
    matrix_free(neg_mat);
    for (int i = 0; i < 2; i++) {
        free(data[i]);
    }
    free(data);
    
    PASS();
}

void test_matrix_multiplication() {
    TEST("matrix multiplication");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    module_t module;
    module_init(&module, &ring);
    
    /* Create 2x3 and 3x2 matrices */
    polynomial_t ***data_a = malloc(2 * sizeof(polynomial_t**));
    for (int i = 0; i < 2; i++) {
        data_a[i] = malloc(3 * sizeof(polynomial_t*));
        for (int j = 0; j < 3; j++) {
            data_a[i][j] = polynomial_new_constant(&ring, 1);
        }
    }
    
    polynomial_t ***data_b = malloc(3 * sizeof(polynomial_t**));
    for (int i = 0; i < 3; i++) {
        data_b[i] = malloc(2 * sizeof(polynomial_t*));
        for (int j = 0; j < 2; j++) {
            data_b[i][j] = polynomial_new_constant(&ring, 2);
        }
    }
    
    matrix_t *mat_a = matrix_new(&module, data_a, 2, 3, false);
    matrix_t *mat_b = matrix_new(&module, data_b, 3, 2, false);
    matrix_t *prod = matrix_matmul(mat_a, mat_b);
    
    assert(prod != NULL);
    
    size_t m, n;
    matrix_dim(prod, &m, &n);
    assert(m == 2);
    assert(n == 2);
    
    /* Each element should be 1*2 + 1*2 + 1*2 = 6 */
    for (size_t i = 0; i < 2; i++) {
        for (size_t j = 0; j < 2; j++) {
            assert(polynomial_eq_constant(matrix_get(prod, i, j), 6));
        }
    }
    
    matrix_free(mat_a);
    matrix_free(mat_b);
    matrix_free(prod);
    for (int i = 0; i < 2; i++) {
        free(data_a[i]);
    }
    for (int i = 0; i < 3; i++) {
        free(data_b[i]);
    }
    free(data_a);
    free(data_b);
    
    PASS();
}

void test_matrix_equality() {
    TEST("matrix equality");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    module_t module;
    module_init(&module, &ring);
    
    /* Create two identical 2x2 matrices */
    polynomial_t ***data_a = malloc(2 * sizeof(polynomial_t**));
    polynomial_t ***data_b = malloc(2 * sizeof(polynomial_t**));
    for (int i = 0; i < 2; i++) {
        data_a[i] = malloc(2 * sizeof(polynomial_t*));
        data_b[i] = malloc(2 * sizeof(polynomial_t*));
        for (int j = 0; j < 2; j++) {
            data_a[i][j] = polynomial_new_constant(&ring, i + j);
            data_b[i][j] = polynomial_new_constant(&ring, i + j);
        }
    }
    
    matrix_t *mat_a = matrix_new(&module, data_a, 2, 2, false);
    matrix_t *mat_b = matrix_new(&module, data_b, 2, 2, false);
    
    assert(matrix_eq(mat_a, mat_b));
    
    /* Modify one element */
    polynomial_t *diff_val = polynomial_new_constant(&ring, 99);
    matrix_set(mat_b, 1, 1, diff_val);
    polynomial_free(diff_val);
    
    assert(!matrix_eq(mat_a, mat_b));
    
    matrix_free(mat_a);
    matrix_free(mat_b);
    for (int i = 0; i < 2; i++) {
        free(data_a[i]);
        free(data_b[i]);
    }
    free(data_a);
    free(data_b);
    
    PASS();
}

void test_matrix_clone() {
    TEST("matrix clone");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    module_t module;
    module_init(&module, &ring);
    
    matrix_t *original = module_random_element(&module, 2, 3);
    matrix_t *clone = matrix_clone(original);
    
    assert(clone != NULL);
    assert(matrix_eq(original, clone));
    
    /* Modify clone, original should be unchanged */
    polynomial_t *new_val = polynomial_new_constant(&ring, 999);
    matrix_set(clone, 0, 0, new_val);
    polynomial_free(new_val);
    
    assert(!matrix_eq(original, clone));
    
    matrix_free(original);
    matrix_free(clone);
    
    PASS();
}

void test_random_element() {
    TEST("random element generation");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    module_t module;
    module_init(&module, &ring);
    
    matrix_t *mat = module_random_element(&module, 3, 3);
    
    assert(mat != NULL);
    
    size_t m, n;
    matrix_dim(mat, &m, &n);
    assert(m == 3);
    assert(n == 3);
    
    /* Check all elements are valid polynomials */
    for (size_t i = 0; i < 3; i++) {
        for (size_t j = 0; j < 3; j++) {
            polynomial_t *elem = matrix_get(mat, i, j);
            assert(elem != NULL);
            assert(elem->parent == &ring);
        }
    }
    
    matrix_free(mat);
    PASS();
}

void test_vector_creation() {
    TEST("vector creation");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    module_t module;
    module_init(&module, &ring);
    
    /* Create vector */
    polynomial_t **elements = malloc(3 * sizeof(polynomial_t*));
    for (int i = 0; i < 3; i++) {
        elements[i] = polynomial_new_constant(&ring, i + 1);
    }
    
    matrix_t *vec = module_vector(&module, elements, 3);
    
    assert(vec != NULL);
    
    size_t m, n;
    matrix_dim(vec, &m, &n);
    assert(m == 3);
    assert(n == 1);
    
    matrix_free(vec);
    free(elements);
    
    PASS();
}

void test_matrix_identity_multiplication() {
    TEST("matrix identity multiplication");
    
    polynomial_ring_t ring;
    polynomial_ring_init(&ring, 7, 4);
    
    module_t module;
    module_init(&module, &ring);
    
    /* Create 2x2 identity matrix */
    polynomial_t ***identity_data = malloc(2 * sizeof(polynomial_t**));
    for (int i = 0; i < 2; i++) {
        identity_data[i] = malloc(2 * sizeof(polynomial_t*));
        for (int j = 0; j < 2; j++) {
            identity_data[i][j] = polynomial_new_constant(&ring, (i == j) ? 1 : 0);
        }
    }
    
    matrix_t *identity = matrix_new(&module, identity_data, 2, 2, false);
    
    /* Create another 2x2 matrix */
    polynomial_t ***data = malloc(2 * sizeof(polynomial_t**));
    for (int i = 0; i < 2; i++) {
        data[i] = malloc(2 * sizeof(polynomial_t*));
        for (int j = 0; j < 2; j++) {
            data[i][j] = polynomial_new_constant(&ring, i * 2 + j + 1);
        }
    }
    
    matrix_t *mat = matrix_new(&module, data, 2, 2, false);
    matrix_t *prod = matrix_matmul(mat, identity);
    
    /* mat * I should equal mat */
    assert(matrix_eq(mat, prod));
    
    matrix_free(identity);
    matrix_free(mat);
    matrix_free(prod);
    for (int i = 0; i < 2; i++) {
        free(identity_data[i]);
        free(data[i]);
    }
    free(identity_data);
    free(data);
    
    PASS();
}

int main(void) {
    printf("Running module and matrix tests...\n\n");
    
    test_module_initialization();
    test_matrix_creation();
    test_matrix_get_set();
    test_matrix_dimensions();
    test_matrix_transpose();
    test_matrix_addition();
    test_matrix_subtraction();
    test_matrix_negation();
    test_matrix_multiplication();
    test_matrix_equality();
    test_matrix_clone();
    test_random_element();
    test_vector_creation();
    test_matrix_identity_multiplication();
    
    printf("\n✓ All module and matrix tests passed!\n");
    return 0;
}
