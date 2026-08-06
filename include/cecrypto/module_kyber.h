#ifndef CECRYPTO_MODULE_KYBER_H
#define CECRYPTO_MODULE_KYBER_H

#include "cecrypto/module.h"
#include "cecrypto/polynomial_kyber.h"
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct module_kyber_t module_kyber_t;
typedef struct matrix_kyber_t matrix_kyber_t;

struct module_kyber_t {
    module_t base;
    polynomial_ring_kyber_t ring;
};

struct matrix_kyber_t {
    module_kyber_t *parent;
    polynomial_kyber_t ***data;
    size_t rows;
    size_t cols;
    bool transposed;
};

int module_kyber_init(module_kyber_t *module);
void module_kyber_free(module_kyber_t *module);

matrix_kyber_t* module_kyber_decode_vector(module_kyber_t *module,
                                           const uint8_t *input_bytes,
                                           size_t len,
                                           size_t k,
                                           int d,
                                           bool is_ntt);

matrix_kyber_t* matrix_kyber_new(module_kyber_t *parent,
                                 polynomial_kyber_t ***data,
                                 size_t rows,
                                 size_t cols,
                                 bool transpose);
matrix_kyber_t* matrix_kyber_vector(module_kyber_t *parent,
                                    polynomial_kyber_t **elements,
                                    size_t length);
void matrix_kyber_free(matrix_kyber_t *matrix);
matrix_kyber_t* matrix_kyber_clone(const matrix_kyber_t *matrix);

polynomial_kyber_t* matrix_kyber_get(const matrix_kyber_t *matrix,
                                     size_t i,
                                     size_t j);

matrix_kyber_t* matrix_kyber_to_ntt(const matrix_kyber_t *matrix);
matrix_kyber_t* matrix_kyber_from_ntt(const matrix_kyber_t *matrix);

matrix_kyber_t* matrix_kyber_add(const matrix_kyber_t *a,
                                 const matrix_kyber_t *b);

matrix_kyber_t* matrix_kyber_matmul(const matrix_kyber_t *a,
                                    const matrix_kyber_t *b);

polynomial_kyber_t* matrix_kyber_dot(const matrix_kyber_t *a,
                                     const matrix_kyber_t *b);

uint8_t* matrix_kyber_encode(const matrix_kyber_t *matrix,
                             int d,
                             size_t *output_len);

void matrix_kyber_compress(matrix_kyber_t *matrix, int d);
void matrix_kyber_decompress(matrix_kyber_t *matrix, int d);

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_MODULE_KYBER_H */
