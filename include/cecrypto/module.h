#ifndef CECRYPTO_MODULE_H
#define CECRYPTO_MODULE_H

#include "cecrypto/polynomial.h"
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Forward declarations */
typedef struct matrix_t matrix_t;
typedef struct module_t module_t;

/**
 * Module structure
 * Represents a module over a polynomial ring
 */
struct module_t {
    polynomial_ring_t *ring;  /* Base ring */
};

/**
 * Matrix structure
 * Represents a matrix of polynomials
 */
struct matrix_t {
    module_t *parent;           /* Parent module */
    polynomial_t ***data;       /* 2D array of polynomial pointers */
    size_t rows;                /* Number of rows */
    size_t cols;                /* Number of columns */
    bool transposed;            /* Whether matrix is transposed */
};

/* Module operations */

/**
 * Initialize a module over a polynomial ring
 * 
 * @param module Pointer to module structure
 * @param ring Pointer to polynomial ring
 * @return 0 on success, -1 on failure
 */
int module_init(module_t *module, polynomial_ring_t *ring);

/**
 * Create a random matrix element of the module
 * 
 * @param module Pointer to module
 * @param m Number of rows
 * @param n Number of columns
 * @return Pointer to new matrix (must be freed with matrix_free)
 */
matrix_t* module_random_element(module_t *module, size_t m, size_t n);

/**
 * Create a matrix from polynomial elements
 * 
 * @param module Pointer to module
 * @param elements 2D array of polynomials
 * @param rows Number of rows
 * @param cols Number of columns
 * @param transpose Whether to transpose the matrix
 * @return Pointer to new matrix (must be freed with matrix_free)
 */
matrix_t* module_matrix(module_t *module, polynomial_t ***elements, 
                       size_t rows, size_t cols, bool transpose);

/**
 * Create a vector (column matrix) from polynomial elements
 * 
 * @param module Pointer to module
 * @param elements Array of polynomials
 * @param length Number of elements
 * @return Pointer to new matrix (must be freed with matrix_free)
 */
matrix_t* module_vector(module_t *module, polynomial_t **elements, size_t length);

/* Matrix operations */

/**
 * Create a new matrix
 * 
 * @param parent Parent module
 * @param data 2D array of polynomials
 * @param rows Number of rows
 * @param cols Number of columns
 * @param transpose Whether matrix is transposed
 * @return Pointer to new matrix (must be freed with matrix_free)
 */
matrix_t* matrix_new(module_t *parent, polynomial_t ***data, 
                     size_t rows, size_t cols, bool transpose);

/**
 * Free a matrix and its elements
 * 
 * @param matrix Pointer to matrix to free
 */
void matrix_free(matrix_t *matrix);

/**
 * Clone a matrix
 * 
 * @param matrix Pointer to matrix to clone
 * @return Pointer to new matrix (must be freed with matrix_free)
 */
matrix_t* matrix_clone(const matrix_t *matrix);

/**
 * Get dimensions of matrix
 * 
 * @param matrix Pointer to matrix
 * @param rows Output: number of rows
 * @param cols Output: number of columns
 */
void matrix_dim(const matrix_t *matrix, size_t *rows, size_t *cols);

/**
 * Get element at position (i, j)
 * 
 * @param matrix Pointer to matrix
 * @param i Row index
 * @param j Column index
 * @return Pointer to polynomial at position (i, j)
 */
polynomial_t* matrix_get(const matrix_t *matrix, size_t i, size_t j);

/**
 * Set element at position (i, j)
 * 
 * @param matrix Pointer to matrix
 * @param i Row index
 * @param j Column index
 * @param poly Pointer to polynomial to set (will be cloned)
 * @return 0 on success, -1 on failure
 */
int matrix_set(matrix_t *matrix, size_t i, size_t j, const polynomial_t *poly);

/**
 * Transpose a matrix (creates new matrix)
 * 
 * @param matrix Pointer to matrix
 * @return Pointer to transposed matrix (must be freed with matrix_free)
 */
matrix_t* matrix_transpose(const matrix_t *matrix);

/**
 * Transpose matrix in place
 * 
 * @param matrix Pointer to matrix
 */
void matrix_transpose_self(matrix_t *matrix);

/**
 * Reduce all polynomial coefficients in matrix
 * 
 * @param matrix Pointer to matrix
 */
void matrix_reduce_coefficients(matrix_t *matrix);

/**
 * Negate a matrix
 * 
 * @param matrix Pointer to matrix
 * @return Pointer to negated matrix (must be freed with matrix_free)
 */
matrix_t* matrix_neg(const matrix_t *matrix);

/**
 * Add two matrices
 * 
 * @param a First matrix
 * @param b Second matrix
 * @return Pointer to sum matrix (must be freed with matrix_free)
 */
matrix_t* matrix_add(const matrix_t *a, const matrix_t *b);

/**
 * Subtract two matrices
 * 
 * @param a First matrix
 * @param b Second matrix
 * @return Pointer to difference matrix (must be freed with matrix_free)
 */
matrix_t* matrix_sub(const matrix_t *a, const matrix_t *b);

/**
 * Matrix multiplication
 * 
 * @param a First matrix
 * @param b Second matrix
 * @return Pointer to product matrix (must be freed with matrix_free)
 */
matrix_t* matrix_matmul(const matrix_t *a, const matrix_t *b);

/**
 * Dot product of two vectors
 * 
 * @param a First vector
 * @param b Second vector
 * @return Pointer to result polynomial (must be freed with polynomial_free)
 */
polynomial_t* matrix_dot(const matrix_t *a, const matrix_t *b);

/**
 * Check if two matrices are equal
 * 
 * @param a First matrix
 * @param b Second matrix
 * @return true if equal, false otherwise
 */
bool matrix_eq(const matrix_t *a, const matrix_t *b);

/**
 * Print matrix to stdout
 * 
 * @param matrix Pointer to matrix
 */
void matrix_print(const matrix_t *matrix);

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_MODULE_H */
