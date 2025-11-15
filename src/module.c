#include "cecrypto/module.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Module operations */

int module_init(module_t *module, polynomial_ring_t *ring) {
    if (module == NULL || ring == NULL) {
        return -1;
    }
    module->ring = ring;
    return 0;
}

matrix_t* module_random_element(module_t *module, size_t m, size_t n) {
    if (module == NULL || m == 0 || n == 0) {
        return NULL;
    }
    
    /* Allocate 2D array of polynomial pointers */
    polynomial_t ***elements = malloc(m * sizeof(polynomial_t**));
    if (elements == NULL) {
        return NULL;
    }
    
    for (size_t i = 0; i < m; i++) {
        elements[i] = malloc(n * sizeof(polynomial_t*));
        if (elements[i] == NULL) {
            /* Cleanup on failure */
            for (size_t k = 0; k < i; k++) {
                free(elements[k]);
            }
            free(elements);
            return NULL;
        }
        
        for (size_t j = 0; j < n; j++) {
            elements[i][j] = polynomial_ring_random_element(module->ring);
            if (elements[i][j] == NULL) {
                /* Cleanup on failure */
                for (size_t jj = 0; jj < j; jj++) {
                    polynomial_free(elements[i][jj]);
                }
                for (size_t k = 0; k < i; k++) {
                    for (size_t jj = 0; jj < n; jj++) {
                        polynomial_free(elements[k][jj]);
                    }
                    free(elements[k]);
                }
                free(elements[i]);
                free(elements);
                return NULL;
            }
        }
    }
    
    matrix_t *result = matrix_new(module, elements, m, n, false);
    
    /* Free the temporary array structure (matrix_new copies the pointers) */
    for (size_t i = 0; i < m; i++) {
        free(elements[i]);
    }
    free(elements);
    
    return result;
}

matrix_t* module_matrix(module_t *module, polynomial_t ***elements,
                       size_t rows, size_t cols, bool transpose) {
    return matrix_new(module, elements, rows, cols, transpose);
}

matrix_t* module_vector(module_t *module, polynomial_t **elements, size_t length) {
    if (module == NULL || elements == NULL || length == 0) {
        return NULL;
    }
    
    /* Create a single row as 2D array */
    polynomial_t ***data = malloc(sizeof(polynomial_t**));
    if (data == NULL) {
        return NULL;
    }
    
    data[0] = elements;
    matrix_t *result = matrix_new(module, data, 1, length, true);
    free(data);
    
    return result;
}

/* Matrix operations */

matrix_t* matrix_new(module_t *parent, polynomial_t ***data,
                     size_t rows, size_t cols, bool transpose) {
    if (parent == NULL || data == NULL || rows == 0 || cols == 0) {
        return NULL;
    }
    
    matrix_t *matrix = malloc(sizeof(matrix_t));
    if (matrix == NULL) {
        return NULL;
    }
    
    matrix->parent = parent;
    matrix->rows = rows;
    matrix->cols = cols;
    matrix->transposed = transpose;
    
    /* Allocate and copy the data */
    matrix->data = malloc(rows * sizeof(polynomial_t**));
    if (matrix->data == NULL) {
        free(matrix);
        return NULL;
    }
    
    for (size_t i = 0; i < rows; i++) {
        matrix->data[i] = malloc(cols * sizeof(polynomial_t*));
        if (matrix->data[i] == NULL) {
            /* Cleanup on failure */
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

void matrix_free(matrix_t *matrix) {
    if (matrix == NULL) {
        return;
    }
    
    if (matrix->data != NULL) {
        for (size_t i = 0; i < matrix->rows; i++) {
            if (matrix->data[i] != NULL) {
                for (size_t j = 0; j < matrix->cols; j++) {
                    polynomial_free(matrix->data[i][j]);
                }
                free(matrix->data[i]);
            }
        }
        free(matrix->data);
    }
    
    free(matrix);
}

matrix_t* matrix_clone(const matrix_t *matrix) {
    if (matrix == NULL) {
        return NULL;
    }
    
    /* Allocate new data array */
    polynomial_t ***new_data = malloc(matrix->rows * sizeof(polynomial_t**));
    if (new_data == NULL) {
        return NULL;
    }
    
    for (size_t i = 0; i < matrix->rows; i++) {
        new_data[i] = malloc(matrix->cols * sizeof(polynomial_t*));
        if (new_data[i] == NULL) {
            for (size_t k = 0; k < i; k++) {
                for (size_t j = 0; j < matrix->cols; j++) {
                    polynomial_free(new_data[k][j]);
                }
                free(new_data[k]);
            }
            free(new_data);
            return NULL;
        }
        
        for (size_t j = 0; j < matrix->cols; j++) {
            new_data[i][j] = polynomial_clone(matrix->data[i][j]);
            if (new_data[i][j] == NULL) {
                for (size_t jj = 0; jj < j; jj++) {
                    polynomial_free(new_data[i][jj]);
                }
                for (size_t k = 0; k < i; k++) {
                    for (size_t jj = 0; jj < matrix->cols; jj++) {
                        polynomial_free(new_data[k][jj]);
                    }
                    free(new_data[k]);
                }
                free(new_data[i]);
                free(new_data);
                return NULL;
            }
        }
    }
    
    return matrix_new(matrix->parent, new_data, matrix->rows, matrix->cols, matrix->transposed);
}

void matrix_dim(const matrix_t *matrix, size_t *rows, size_t *cols) {
    if (matrix == NULL) {
        if (rows) *rows = 0;
        if (cols) *cols = 0;
        return;
    }
    
    if (!matrix->transposed) {
        if (rows) *rows = matrix->rows;
        if (cols) *cols = matrix->cols;
    } else {
        if (rows) *rows = matrix->cols;
        if (cols) *cols = matrix->rows;
    }
}

polynomial_t* matrix_get(const matrix_t *matrix, size_t i, size_t j) {
    if (matrix == NULL) {
        return NULL;
    }
    
    if (!matrix->transposed) {
        if (i >= matrix->rows || j >= matrix->cols) {
            return NULL;
        }
        return matrix->data[i][j];
    } else {
        if (j >= matrix->rows || i >= matrix->cols) {
            return NULL;
        }
        return matrix->data[j][i];
    }
}

int matrix_set(matrix_t *matrix, size_t i, size_t j, const polynomial_t *poly) {
    if (matrix == NULL || poly == NULL) {
        return -1;
    }
    
    polynomial_t **target_ptr;
    if (!matrix->transposed) {
        if (i >= matrix->rows || j >= matrix->cols) {
            return -1;
        }
        target_ptr = &matrix->data[i][j];
    } else {
        if (j >= matrix->rows || i >= matrix->cols) {
            return -1;
        }
        target_ptr = &matrix->data[j][i];
    }
    
    /* Clone new polynomial */
    polynomial_t *new_poly = polynomial_clone(poly);
    if (new_poly == NULL) {
        return -1;
    }
    
    /* Free old polynomial and assign new one */
    polynomial_free(*target_ptr);
    *target_ptr = new_poly;
    
    return 0;
}

matrix_t* matrix_transpose(const matrix_t *matrix) {
    if (matrix == NULL) {
        return NULL;
    }
    
    /* Create a new matrix with transposed dimensions */
    matrix_t *transposed = (matrix_t*)malloc(sizeof(matrix_t));
    if (transposed == NULL) {
        return NULL;
    }
    
    transposed->parent = matrix->parent;
    transposed->rows = matrix->cols;
    transposed->cols = matrix->rows;
    transposed->transposed = matrix->transposed;  /* Keep same flag since we physically transposed the data */
    
    /* Allocate new 2D array */
    transposed->data = (polynomial_t***)malloc(transposed->rows * sizeof(polynomial_t**));
    if (transposed->data == NULL) {
        free(transposed);
        return NULL;
    }
    
    for (size_t i = 0; i < transposed->rows; i++) {
        transposed->data[i] = (polynomial_t**)malloc(transposed->cols * sizeof(polynomial_t*));
        if (transposed->data[i] == NULL) {
            /* Cleanup on failure */
            for (size_t k = 0; k < i; k++) {
                for (size_t j = 0; j < transposed->cols; j++) {
                    polynomial_free(transposed->data[k][j]);
                }
                free(transposed->data[k]);
            }
            free(transposed->data);
            free(transposed);
            return NULL;
        }
    }
    
    /* Clone each polynomial to the transposed position */
    for (size_t i = 0; i < matrix->rows; i++) {
        for (size_t j = 0; j < matrix->cols; j++) {
            polynomial_t *elem = matrix_get(matrix, i, j);
            polynomial_t *cloned = polynomial_clone(elem);
            if (cloned == NULL) {
                /* Cleanup on failure */
                for (size_t ti = 0; ti < transposed->rows; ti++) {
                    for (size_t tj = 0; tj < transposed->cols; tj++) {
                        if (ti * transposed->cols + tj < i * matrix->cols + j) {
                            polynomial_free(transposed->data[ti][tj]);
                        }
                    }
                    free(transposed->data[ti]);
                }
                free(transposed->data);
                free(transposed);
                return NULL;
            }
            /* Transpose: (i,j) in original -> (j,i) in transposed */
            transposed->data[j][i] = cloned;
        }
    }
    
    return transposed;
}

void matrix_transpose_self(matrix_t *matrix) {
    if (matrix == NULL) {
        return;
    }
    matrix->transposed = !matrix->transposed;
}

void matrix_reduce_coefficients(matrix_t *matrix) {
    if (matrix == NULL) {
        return;
    }
    
    for (size_t i = 0; i < matrix->rows; i++) {
        for (size_t j = 0; j < matrix->cols; j++) {
            polynomial_reduce_coefficients(matrix->data[i][j]);
        }
    }
}

matrix_t* matrix_neg(const matrix_t *matrix) {
    if (matrix == NULL) {
        return NULL;
    }
    
    size_t m, n;
    matrix_dim(matrix, &m, &n);
    
    polynomial_t ***neg_data = malloc(m * sizeof(polynomial_t**));
    if (neg_data == NULL) {
        return NULL;
    }
    
    for (size_t i = 0; i < m; i++) {
        neg_data[i] = malloc(n * sizeof(polynomial_t*));
        if (neg_data[i] == NULL) {
            for (size_t k = 0; k < i; k++) {
                for (size_t j = 0; j < n; j++) {
                    polynomial_free(neg_data[k][j]);
                }
                free(neg_data[k]);
            }
            free(neg_data);
            return NULL;
        }
        
        for (size_t j = 0; j < n; j++) {
            polynomial_t *elem = matrix_get(matrix, i, j);
            neg_data[i][j] = polynomial_neg(elem);
            if (neg_data[i][j] == NULL) {
                for (size_t jj = 0; jj < j; jj++) {
                    polynomial_free(neg_data[i][jj]);
                }
                for (size_t k = 0; k < i; k++) {
                    for (size_t jj = 0; jj < n; jj++) {
                        polynomial_free(neg_data[k][jj]);
                    }
                    free(neg_data[k]);
                }
                free(neg_data[i]);
                free(neg_data);
                return NULL;
            }
        }
    }
    
    matrix_t *result = matrix_new(matrix->parent, neg_data, m, n, false);
    
    /* Free temporary array structure */
    for (size_t i = 0; i < m; i++) {
        free(neg_data[i]);
    }
    free(neg_data);
    
    return result;
}

matrix_t* matrix_add(const matrix_t *a, const matrix_t *b) {
    if (a == NULL || b == NULL) {
        return NULL;
    }
    
    if (a->parent != b->parent) {
        fprintf(stderr, "Error: Matrices must have the same base ring\n");
        return NULL;
    }
    
    size_t m1, n1, m2, n2;
    matrix_dim(a, &m1, &n1);
    matrix_dim(b, &m2, &n2);
    
    if (m1 != m2 || n1 != n2) {
        fprintf(stderr, "Error: Matrices must have the same dimensions\n");
        return NULL;
    }
    
    polynomial_t ***sum_data = malloc(m1 * sizeof(polynomial_t**));
    if (sum_data == NULL) {
        return NULL;
    }
    
    for (size_t i = 0; i < m1; i++) {
        sum_data[i] = malloc(n1 * sizeof(polynomial_t*));
        if (sum_data[i] == NULL) {
            for (size_t k = 0; k < i; k++) {
                for (size_t j = 0; j < n1; j++) {
                    polynomial_free(sum_data[k][j]);
                }
                free(sum_data[k]);
            }
            free(sum_data);
            return NULL;
        }
        
        for (size_t j = 0; j < n1; j++) {
            polynomial_t *a_ij = matrix_get(a, i, j);
            polynomial_t *b_ij = matrix_get(b, i, j);
            sum_data[i][j] = polynomial_add(a_ij, b_ij);
            if (sum_data[i][j] == NULL) {
                for (size_t jj = 0; jj < j; jj++) {
                    polynomial_free(sum_data[i][jj]);
                }
                for (size_t k = 0; k < i; k++) {
                    for (size_t jj = 0; jj < n1; jj++) {
                        polynomial_free(sum_data[k][jj]);
                    }
                    free(sum_data[k]);
                }
                free(sum_data[i]);
                free(sum_data);
                return NULL;
            }
        }
    }
    
    matrix_t *result = matrix_new(a->parent, sum_data, m1, n1, false);
    
    for (size_t i = 0; i < m1; i++) {
        free(sum_data[i]);
    }
    free(sum_data);
    
    return result;
}

matrix_t* matrix_sub(const matrix_t *a, const matrix_t *b) {
    if (a == NULL || b == NULL) {
        return NULL;
    }
    
    if (a->parent != b->parent) {
        fprintf(stderr, "Error: Matrices must have the same base ring\n");
        return NULL;
    }
    
    size_t m1, n1, m2, n2;
    matrix_dim(a, &m1, &n1);
    matrix_dim(b, &m2, &n2);
    
    if (m1 != m2 || n1 != n2) {
        fprintf(stderr, "Error: Matrices must have the same dimensions\n");
        return NULL;
    }
    
    polynomial_t ***diff_data = malloc(m1 * sizeof(polynomial_t**));
    if (diff_data == NULL) {
        return NULL;
    }
    
    for (size_t i = 0; i < m1; i++) {
        diff_data[i] = malloc(n1 * sizeof(polynomial_t*));
        if (diff_data[i] == NULL) {
            for (size_t k = 0; k < i; k++) {
                for (size_t j = 0; j < n1; j++) {
                    polynomial_free(diff_data[k][j]);
                }
                free(diff_data[k]);
            }
            free(diff_data);
            return NULL;
        }
        
        for (size_t j = 0; j < n1; j++) {
            polynomial_t *a_ij = matrix_get(a, i, j);
            polynomial_t *b_ij = matrix_get(b, i, j);
            diff_data[i][j] = polynomial_sub(a_ij, b_ij);
            if (diff_data[i][j] == NULL) {
                for (size_t jj = 0; jj < j; jj++) {
                    polynomial_free(diff_data[i][jj]);
                }
                for (size_t k = 0; k < i; k++) {
                    for (size_t jj = 0; jj < n1; jj++) {
                        polynomial_free(diff_data[k][jj]);
                    }
                    free(diff_data[k]);
                }
                free(diff_data[i]);
                free(diff_data);
                return NULL;
            }
        }
    }
    
    matrix_t *result = matrix_new(a->parent, diff_data, m1, n1, false);
    
    for (size_t i = 0; i < m1; i++) {
        free(diff_data[i]);
    }
    free(diff_data);
    
    return result;
}

matrix_t* matrix_matmul(const matrix_t *a, const matrix_t *b) {
    if (a == NULL || b == NULL) {
        return NULL;
    }
    
    if (a->parent != b->parent) {
        fprintf(stderr, "Error: Matrices must have the same base ring\n");
        return NULL;
    }
    
    size_t m, n, n2, l;
    matrix_dim(a, &m, &n);
    matrix_dim(b, &n2, &l);
    
    if (n != n2) {
        fprintf(stderr, "Error: Incompatible matrix dimensions for multiplication\n");
        return NULL;
    }
    
    polynomial_t ***prod_data = malloc(m * sizeof(polynomial_t**));
    if (prod_data == NULL) {
        return NULL;
    }
    
    for (size_t i = 0; i < m; i++) {
        prod_data[i] = malloc(l * sizeof(polynomial_t*));
        if (prod_data[i] == NULL) {
            for (size_t k = 0; k < i; k++) {
                for (size_t j = 0; j < l; j++) {
                    polynomial_free(prod_data[k][j]);
                }
                free(prod_data[k]);
            }
            free(prod_data);
            return NULL;
        }
        
        for (size_t j = 0; j < l; j++) {
            /* Compute sum of a[i,k] * b[k,j] for all k */
            polynomial_t *sum = polynomial_new_constant(a->parent->ring, 0);
            if (sum == NULL) {
                for (size_t jj = 0; jj < j; jj++) {
                    polynomial_free(prod_data[i][jj]);
                }
                for (size_t k = 0; k < i; k++) {
                    for (size_t jj = 0; jj < l; jj++) {
                        polynomial_free(prod_data[k][jj]);
                    }
                    free(prod_data[k]);
                }
                free(prod_data[i]);
                free(prod_data);
                return NULL;
            }
            
            for (size_t k = 0; k < n; k++) {
                polynomial_t *a_ik = matrix_get(a, i, k);
                polynomial_t *b_kj = matrix_get(b, k, j);
                polynomial_t *prod = polynomial_mul(a_ik, b_kj);
                polynomial_t *new_sum = polynomial_add(sum, prod);
                polynomial_free(prod);
                polynomial_free(sum);
                sum = new_sum;
                if (sum == NULL) {
                    for (size_t jj = 0; jj < j; jj++) {
                        polynomial_free(prod_data[i][jj]);
                    }
                    for (size_t kk = 0; kk < i; kk++) {
                        for (size_t jj = 0; jj < l; jj++) {
                            polynomial_free(prod_data[kk][jj]);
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
    
    matrix_t *result = matrix_new(a->parent, prod_data, m, l, false);
    
    for (size_t i = 0; i < m; i++) {
        free(prod_data[i]);
    }
    free(prod_data);
    
    return result;
}

polynomial_t* matrix_dot(const matrix_t *a, const matrix_t *b) {
    if (a == NULL || b == NULL) {
        return NULL;
    }
    
    matrix_t *a_T = matrix_transpose(a);
    if (a_T == NULL) {
        return NULL;
    }
    
    matrix_t *result_matrix = matrix_matmul(a_T, b);
    matrix_free(a_T);
    
    if (result_matrix == NULL) {
        return NULL;
    }
    
    size_t m, n;
    matrix_dim(result_matrix, &m, &n);
    
    if (m != 1 || n != 1) {
        fprintf(stderr, "Error: Dot product must result in 1x1 matrix\n");
        matrix_free(result_matrix);
        return NULL;
    }
    
    polynomial_t *result = polynomial_clone(matrix_get(result_matrix, 0, 0));
    matrix_free(result_matrix);
    
    return result;
}

bool matrix_eq(const matrix_t *a, const matrix_t *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    
    size_t m1, n1, m2, n2;
    matrix_dim(a, &m1, &n1);
    matrix_dim(b, &m2, &n2);
    
    if (m1 != m2 || n1 != n2) {
        return false;
    }
    
    for (size_t i = 0; i < m1; i++) {
        for (size_t j = 0; j < n1; j++) {
            polynomial_t *a_ij = matrix_get(a, i, j);
            polynomial_t *b_ij = matrix_get(b, i, j);
            if (!polynomial_eq(a_ij, b_ij)) {
                return false;
            }
        }
    }
    
    return true;
}

void matrix_print(const matrix_t *matrix) {
    if (matrix == NULL) {
        printf("NULL\n");
        return;
    }
    
    size_t m, n;
    matrix_dim(matrix, &m, &n);
    
    printf("[\n");
    for (size_t i = 0; i < m; i++) {
        printf("  [");
        for (size_t j = 0; j < n; j++) {
            polynomial_t *elem = matrix_get(matrix, i, j);
            if (polynomial_is_constant(elem)) {
                printf("%d", elem->coeffs[0]);
            } else {
                printf("poly");
            }
            if (j < n - 1) {
                printf(", ");
            }
        }
        printf("]");
        if (i < m - 1) {
            printf(",");
        }
        printf("\n");
    }
    printf("]\n");
}
