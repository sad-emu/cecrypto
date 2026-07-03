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

matrix_kyber_t* matrix_kyber_to_ntt(const matrix_kyber_t *matrix) {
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
            new_data[i][j] = polynomial_kyber_to_ntt(matrix->data[i][j]);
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

matrix_kyber_t* matrix_kyber_from_ntt(const matrix_kyber_t *matrix) {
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
            new_data[i][j] = polynomial_kyber_from_ntt(matrix->data[i][j]);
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

uint8_t* matrix_kyber_encode(const matrix_kyber_t *matrix,
                             int d,
                             size_t *output_len) {
    if (matrix == NULL || output_len == NULL) {
        return NULL;
    }

    size_t len = matrix->rows * matrix->cols * 32 * d;
    uint8_t *out = calloc(len, sizeof(uint8_t));
    if (out == NULL) {
        return NULL;
    }

    size_t offset = 0;
    for (size_t i = 0; i < matrix->rows; i++) {
        for (size_t j = 0; j < matrix->cols; j++) {
            int res = polynomial_kyber_encode(matrix->data[i][j], d, out + offset);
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

    return vector;
}
