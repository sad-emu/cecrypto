#include "cecrypto/module_kyber.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>

int module_kyber_init(module_kyber_t *module) {
    if (module == NULL) {
        return -1;
    }

    if (polynomial_ring_kyber_init(&module->ring) != 0) {
        return -1;
    }

    if (module_init(&module->base, &module->ring.base_ring) != 0) {
        polynomial_ring_kyber_free(&module->ring);
        return -1;
    }

    return 0;
}

void module_kyber_free(module_kyber_t *module) {
    if (module == NULL) {
        return;
    }
    polynomial_ring_kyber_free(&module->ring);
}

matrix_kyber_t* matrix_kyber_new(module_kyber_t *parent,
                                 polynomial_kyber_t ***data,
                                 size_t rows,
                                 size_t cols,
                                 bool transpose) {
    if (parent == NULL || data == NULL || rows == 0 || cols == 0) {
        return NULL;
    }

    matrix_kyber_t *matrix = malloc(sizeof(matrix_kyber_t));
    if (matrix == NULL) {
        return NULL;
    }

    matrix->parent = parent;
    matrix->rows = rows;
    matrix->cols = cols;
    matrix->transposed = transpose;
    matrix->data = malloc(rows * sizeof(polynomial_kyber_t**));
    if (matrix->data == NULL) {
        free(matrix);
        return NULL;
    }

    for (size_t i = 0; i < rows; i++) {
        matrix->data[i] = malloc(cols * sizeof(polynomial_kyber_t*));
        if (matrix->data[i] == NULL) {
            for (size_t k = 0; k < i; k++) {
                free(matrix->data[k]);
            }
            free(matrix->data);
            free(matrix);
            return NULL;
        }
        for (size_t j = 0; j < cols; j++) {
            matrix->data[i][j] = data[i][j];
        }
    }

    return matrix;
}

matrix_kyber_t* matrix_kyber_vector(module_kyber_t *parent,
                                    polynomial_kyber_t **elements,
                                    size_t length) {
    if (parent == NULL || elements == NULL || length == 0) {
        return NULL;
    }

    polynomial_kyber_t ***data = malloc(sizeof(polynomial_kyber_t**));
    if (data == NULL) {
        return NULL;
    }

    data[0] = elements;
    matrix_kyber_t *matrix = matrix_kyber_new(parent, data, 1, length, true);
    free(data);
    return matrix;
}

void matrix_kyber_free(matrix_kyber_t *matrix) {
    if (matrix == NULL) {
        return;
    }

    if (matrix->data != NULL) {
        for (size_t i = 0; i < matrix->rows; i++) {
            if (matrix->data[i] != NULL) {
                for (size_t j = 0; j < matrix->cols; j++) {
                    polynomial_kyber_free(matrix->data[i][j]);
                }
                free(matrix->data[i]);
            }
        }
        free(matrix->data);
    }

    free(matrix);
}

matrix_kyber_t* matrix_kyber_clone(const matrix_kyber_t *matrix) {
    if (matrix == NULL) {
        return NULL;
    }

    polynomial_kyber_t ***new_data = malloc(matrix->rows * sizeof(polynomial_kyber_t**));
    if (new_data == NULL) {
        return NULL;
    }

    for (size_t i = 0; i < matrix->rows; i++) {
        new_data[i] = malloc(matrix->cols * sizeof(polynomial_kyber_t*));
        if (new_data[i] == NULL) {
            for (size_t k = 0; k < i; k++) {
                free(new_data[k]);
            }
            free(new_data);
            return NULL;
        }

        for (size_t j = 0; j < matrix->cols; j++) {
            new_data[i][j] = polynomial_kyber_clone(matrix->data[i][j]);
            if (new_data[i][j] == NULL) {
                for (size_t jj = 0; jj < j; jj++) {
                    polynomial_kyber_free(new_data[i][jj]);
                }
                for (size_t k = 0; k < i; k++) {
                    for (size_t jj = 0; jj < matrix->cols; jj++) {
                        polynomial_kyber_free(new_data[k][jj]);
                    }
                    free(new_data[k]);
                }
                free(new_data[i]);
                free(new_data);
                return NULL;
            }
        }
    }

    matrix_kyber_t *result = matrix_kyber_new(matrix->parent, new_data, matrix->rows, matrix->cols, matrix->transposed);
    for (size_t i = 0; i < matrix->rows; i++) {
        free(new_data[i]);
    }
    free(new_data);

    return result;
}

polynomial_kyber_t* matrix_kyber_get(const matrix_kyber_t *matrix,
                                     size_t i,
                                     size_t j) {
    if (matrix == NULL) {
        return NULL;
    }

    if (!matrix->transposed) {
        if (i >= matrix->rows || j >= matrix->cols) {
            return NULL;
        }
        return matrix->data[i][j];
    }

    if (j >= matrix->rows || i >= matrix->cols) {
        return NULL;
    }
    return matrix->data[j][i];
}

static bool matrix_kyber_dim(const matrix_kyber_t *matrix, size_t *rows, size_t *cols);

matrix_kyber_t* matrix_kyber_to_ntt(const matrix_kyber_t *matrix) {
    if (matrix == NULL) {
        return NULL;
    }

    size_t rows, cols;
    matrix_kyber_dim(matrix, &rows, &cols);

    polynomial_kyber_t ***new_data = malloc(matrix->rows * sizeof(polynomial_kyber_t**));
    if (new_data == NULL) {
        return NULL;
    }

    for (size_t i = 0; i < matrix->rows; i++) {
        new_data[i] = calloc(matrix->cols, sizeof(polynomial_kyber_t*));
        if (new_data[i] == NULL) {
            for (size_t k = 0; k < i; k++) {
                free(new_data[k]);
            }
            free(new_data);
            return NULL;
        }
    }

    for (size_t i = 0; i < rows; i++) {
        for (size_t j = 0; j < cols; j++) {
            size_t raw_i = matrix->transposed ? j : i;
            size_t raw_j = matrix->transposed ? i : j;
            new_data[raw_i][raw_j] = polynomial_kyber_to_ntt(matrix_kyber_get(matrix, i, j));
            if (new_data[raw_i][raw_j] == NULL) {
                for (size_t r = 0; r < matrix->rows; r++) {
                    for (size_t c = 0; c < matrix->cols; c++) {
                        polynomial_kyber_free(new_data[r][c]);
                    }
                    free(new_data[r]);
                }
                free(new_data);
                return NULL;
            }
        }
    }

    matrix_kyber_t *result = matrix_kyber_new(matrix->parent, new_data, matrix->rows, matrix->cols, matrix->transposed);
    for (size_t i = 0; i < matrix->rows; i++) {
        free(new_data[i]);
    }
    free(new_data);
    return result;
}

matrix_kyber_t* matrix_kyber_from_ntt(const matrix_kyber_t *matrix) {
    if (matrix == NULL) {
        return NULL;
    }

    size_t rows, cols;
    matrix_kyber_dim(matrix, &rows, &cols);

    polynomial_kyber_t ***new_data = malloc(matrix->rows * sizeof(polynomial_kyber_t**));
    if (new_data == NULL) {
        return NULL;
    }

    for (size_t i = 0; i < matrix->rows; i++) {
        new_data[i] = calloc(matrix->cols, sizeof(polynomial_kyber_t*));
        if (new_data[i] == NULL) {
            for (size_t k = 0; k < i; k++) {
                free(new_data[k]);
            }
            free(new_data);
            return NULL;
        }
    }

    for (size_t i = 0; i < rows; i++) {
        for (size_t j = 0; j < cols; j++) {
            size_t raw_i = matrix->transposed ? j : i;
            size_t raw_j = matrix->transposed ? i : j;
            new_data[raw_i][raw_j] = polynomial_kyber_from_ntt(matrix_kyber_get(matrix, i, j));
            if (new_data[raw_i][raw_j] == NULL) {
                for (size_t r = 0; r < matrix->rows; r++) {
                    for (size_t c = 0; c < matrix->cols; c++) {
                        polynomial_kyber_free(new_data[r][c]);
                    }
                    free(new_data[r]);
                }
                free(new_data);
                return NULL;
            }
        }
    }

    matrix_kyber_t *result = matrix_kyber_new(matrix->parent, new_data, matrix->rows, matrix->cols, matrix->transposed);
    for (size_t i = 0; i < matrix->rows; i++) {
        free(new_data[i]);
    }
    free(new_data);
    return result;
}

static bool matrix_kyber_dim(const matrix_kyber_t *matrix, size_t *rows, size_t *cols) {
    if (matrix == NULL) {
        if (rows) *rows = 0;
        if (cols) *cols = 0;
        return false;
    }

    if (!matrix->transposed) {
        if (rows) *rows = matrix->rows;
        if (cols) *cols = matrix->cols;
    } else {
        if (rows) *rows = matrix->cols;
        if (cols) *cols = matrix->rows;
    }
    return true;
}

matrix_kyber_t* matrix_kyber_add(const matrix_kyber_t *a,
                                 const matrix_kyber_t *b) {
    if (a == NULL || b == NULL) {
        return NULL;
    }

    if (a->parent != b->parent) {
        fprintf(stderr, "Error: Kyber matrices must have the same parent module\n");
        return NULL;
    }

    size_t m1, n1, m2, n2;
    matrix_kyber_dim(a, &m1, &n1);
    matrix_kyber_dim(b, &m2, &n2);
    if (m1 != m2 || n1 != n2) {
        fprintf(stderr, "Error: Kyber matrices must have the same dimensions\n");
        return NULL;
    }

    polynomial_kyber_t ***sum_data = malloc(m1 * sizeof(polynomial_kyber_t**));
    if (sum_data == NULL) {
        return NULL;
    }

    for (size_t i = 0; i < m1; i++) {
        sum_data[i] = malloc(n1 * sizeof(polynomial_kyber_t*));
        if (sum_data[i] == NULL) {
            for (size_t k = 0; k < i; k++) {
                for (size_t j = 0; j < n1; j++) {
                    polynomial_kyber_free(sum_data[k][j]);
                }
                free(sum_data[k]);
            }
            free(sum_data);
            return NULL;
        }

        for (size_t j = 0; j < n1; j++) {
            polynomial_kyber_t *a_ij = matrix_kyber_get(a, i, j);
            polynomial_kyber_t *b_ij = matrix_kyber_get(b, i, j);
            sum_data[i][j] = polynomial_kyber_add(a_ij, b_ij);
            if (sum_data[i][j] == NULL) {
                for (size_t jj = 0; jj < j; jj++) {
                    polynomial_kyber_free(sum_data[i][jj]);
                }
                for (size_t k = 0; k < i; k++) {
                    for (size_t jj = 0; jj < n1; jj++) {
                        polynomial_kyber_free(sum_data[k][jj]);
                    }
                    free(sum_data[k]);
                }
                free(sum_data[i]);
                free(sum_data);
                return NULL;
            }
        }
    }

    matrix_kyber_t *result = matrix_kyber_new(a->parent, sum_data, m1, n1, false);
    for (size_t i = 0; i < m1; i++) {
        free(sum_data[i]);
    }
    free(sum_data);
    return result;
}

matrix_kyber_t* matrix_kyber_matmul(const matrix_kyber_t *a,
                                    const matrix_kyber_t *b) {
    if (a == NULL || b == NULL) {
        return NULL;
    }

    if (a->parent != b->parent) {
        fprintf(stderr, "Error: Kyber matrices must have the same parent module\n");
        return NULL;
    }

    size_t m, n, n2, l;
    matrix_kyber_dim(a, &m, &n);
    matrix_kyber_dim(b, &n2, &l);
    if (n != n2) {
        fprintf(stderr, "Error: Incompatible Kyber matrix dimensions for multiplication\n");
        return NULL;
    }

    polynomial_kyber_t ***prod_data = malloc(m * sizeof(polynomial_kyber_t**));
    if (prod_data == NULL) {
        return NULL;
    }

    for (size_t i = 0; i < m; i++) {
        prod_data[i] = malloc(l * sizeof(polynomial_kyber_t*));
        if (prod_data[i] == NULL) {
            for (size_t k = 0; k < i; k++) {
                for (size_t j = 0; j < l; j++) {
                    polynomial_kyber_free(prod_data[k][j]);
                }
                free(prod_data[k]);
            }
            free(prod_data);
            return NULL;
        }

        for (size_t j = 0; j < l; j++) {
            polynomial_kyber_t *sum = NULL;
            for (size_t k = 0; k < n; k++) {
                polynomial_kyber_t *a_ik = matrix_kyber_get(a, i, k);
                polynomial_kyber_t *b_kj = matrix_kyber_get(b, k, j);
                polynomial_kyber_t *prod = polynomial_kyber_mul(a_ik, b_kj);
                if (prod == NULL) {
                    polynomial_kyber_free(sum);
                    for (size_t kk = 0; kk < k; kk++) {
                        /* nothing to cleanup here, only sum is allocated */
                    }
                    for (size_t jj = 0; jj < j; jj++) {
                        polynomial_kyber_free(prod_data[i][jj]);
                    }
                    for (size_t kk = 0; kk < i; kk++) {
                        for (size_t jj = 0; jj < l; jj++) {
                            polynomial_kyber_free(prod_data[kk][jj]);
                        }
                        free(prod_data[kk]);
                    }
                    free(prod_data[i]);
                    free(prod_data);
                    return NULL;
                }

                if (sum == NULL) {
                    sum = prod;
                } else {
                    polynomial_kyber_t *new_sum = polynomial_kyber_add(sum, prod);
                    polynomial_kyber_free(prod);
                    polynomial_kyber_free(sum);
                    sum = new_sum;
                }
                if (sum == NULL) {
                    for (size_t jj = 0; jj < j; jj++) {
                        polynomial_kyber_free(prod_data[i][jj]);
                    }
                    for (size_t kk = 0; kk < i; kk++) {
                        for (size_t jj = 0; jj < l; jj++) {
                            polynomial_kyber_free(prod_data[kk][jj]);
                        }
                        free(prod_data[kk]);
                    }
                    free(prod_data[i]);
                    free(prod_data);
                    return NULL;
                }
            }
            prod_data[i][j] = sum;
        }
    }

    matrix_kyber_t *result = matrix_kyber_new(a->parent, prod_data, m, l, false);
    for (size_t i = 0; i < m; i++) {
        free(prod_data[i]);
    }
    free(prod_data);
    return result;
}

polynomial_kyber_t* matrix_kyber_dot(const matrix_kyber_t *a,
                                     const matrix_kyber_t *b) {
    if (a == NULL || b == NULL) {
        return NULL;
    }

    size_t m1, n1, m2, n2;
    matrix_kyber_dim(a, &m1, &n1);
    matrix_kyber_dim(b, &m2, &n2);
    if (m1 != m2 || n1 != n2 || n1 != 1) {
        fprintf(stderr, "Error: Kyber dot product requires two vectors of the same length\n");
        return NULL;
    }

    polynomial_kyber_t *sum = polynomial_kyber_new_constant(&a->parent->ring, 0, true);
    if (sum == NULL) {
        return NULL;
    }

    for (size_t i = 0; i < m1; i++) {
        polynomial_kyber_t *a_i = matrix_kyber_get(a, i, 0);
        polynomial_kyber_t *b_i = matrix_kyber_get(b, i, 0);
        polynomial_kyber_t *prod = polynomial_kyber_mul(a_i, b_i);
        polynomial_kyber_t *new_sum = polynomial_kyber_add(sum, prod);
        polynomial_kyber_free(prod);
        polynomial_kyber_free(sum);
        sum = new_sum;
        if (sum == NULL) {
            return NULL;
        }
    }

    return sum;
}

uint8_t* matrix_kyber_encode(const matrix_kyber_t *matrix,
                             int d,
                             size_t *output_len) {
    if (matrix == NULL || output_len == NULL) {
        return NULL;
    }

    size_t rows, cols;
    matrix_kyber_dim(matrix, &rows, &cols);

    size_t len = rows * cols * 32 * d;
    uint8_t *out = calloc(len, sizeof(uint8_t));
    if (out == NULL) {
        return NULL;
    }

    size_t offset = 0;
    for (size_t i = 0; i < rows; i++) {
        for (size_t j = 0; j < cols; j++) {
            int res = polynomial_kyber_encode(matrix_kyber_get(matrix, i, j), d, out + offset);
            if (res != 0) {
                free(out);
                return NULL;
            }
            offset += 32 * d;
        }
    }

    *output_len = len;
    return out;
}

void matrix_kyber_compress(matrix_kyber_t *matrix, int d) {
    if (matrix == NULL) {
        return;
    }

    for (size_t i = 0; i < matrix->rows; i++) {
        for (size_t j = 0; j < matrix->cols; j++) {
            polynomial_kyber_compress(matrix->data[i][j], d);
        }
    }
}

void matrix_kyber_decompress(matrix_kyber_t *matrix, int d) {
    if (matrix == NULL) {
        return;
    }

    for (size_t i = 0; i < matrix->rows; i++) {
        for (size_t j = 0; j < matrix->cols; j++) {
            polynomial_kyber_decompress(matrix->data[i][j], d);
        }
    }
}

matrix_kyber_t* module_kyber_decode_vector(module_kyber_t *module,
                                           const uint8_t *input_bytes,
                                           size_t len,
                                           size_t k,
                                           int d,
                                           bool is_ntt) {
    if (module == NULL || input_bytes == NULL || k == 0 || d <= 0) {
        return NULL;
    }

    size_t expected_bits = KYBER_N * d * k;
    if (expected_bits != len * 8) {
        return NULL;
    }

    size_t chunk_size = 32 * d;
    polynomial_kyber_t **elements = malloc(k * sizeof(polynomial_kyber_t*));
    if (elements == NULL) {
        return NULL;
    }

    for (size_t i = 0; i < k; i++) {
        elements[i] = polynomial_kyber_decode(&module->ring,
                                            input_bytes + i * chunk_size,
                                            chunk_size,
                                            d,
                                            is_ntt);
        if (elements[i] == NULL) {
            for (size_t j = 0; j < i; j++) {
                polynomial_kyber_free(elements[j]);
            }
            free(elements);
            return NULL;
        }
    }

    matrix_kyber_t *vector = matrix_kyber_vector(module, elements, k);
    if (vector == NULL) {
        for (size_t i = 0; i < k; i++) {
            polynomial_kyber_free(elements[i]);
        }
        free(elements);
        return NULL;
    }

    /* The matrix took ownership of the polynomials; only the
     * temporary pointer array needs freeing */
    free(elements);
    return vector;
}
