#include "cecrypto/polynomial.h"
#include "cecrypto/utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>


/* Helper function for modulo operation that handles negative numbers */
static inline int32_t mod(int32_t a, int32_t m) {
    int32_t r = a % m;
    return r < 0 ? r + m : r;
}

/* Add two coefficients modulo q */
static inline int32_t add_mod_q(int32_t x, int32_t y, int32_t q) {
    return mod(x + y, q);
}

/* Subtract two coefficients modulo q */
static inline int32_t sub_mod_q(int32_t x, int32_t y, int32_t q) {
    return mod(x - y, q);
}

/* Schoolbook multiplication for polynomial multiplication */
static void schoolbook_multiplication(const polynomial_t *a, const polynomial_t *b, int32_t *result) {
    int32_t n = a->parent->n;
    int32_t q = a->parent->q;
    
    /* Initialize result to zero */
    memset(result, 0, n * sizeof(int32_t));
    
    /* Compute product without reduction */
    for (int32_t i = 0; i < n; i++) {
        for (int32_t j = 0; j < n - i; j++) {
            result[i + j] += a->coeffs[i] * b->coeffs[j];
        }
    }
    
    /* Apply reduction modulo X^n + 1 */
    for (int32_t j = 1; j < n; j++) {
        for (int32_t i = n - j; i < n; i++) {
            result[i + j - n] -= a->coeffs[i] * b->coeffs[j];
        }
    }
    
    /* Reduce coefficients modulo q */
    for (int32_t i = 0; i < n; i++) {
        result[i] = mod(result[i], q);
    }
}

/* Ring operations */

int polynomial_ring_init(polynomial_ring_t *ring, int32_t q, int32_t n) {
    if (ring == NULL || q <= 0 || n <= 0) {
        return -1;
    }
    ring->q = q;
    ring->n = n;
    
    seed_random();
    
    return 0;
}

polynomial_t* polynomial_ring_gen(polynomial_ring_t *ring) {
    if (ring == NULL) {
        return NULL;
    }
    int32_t coeffs[2] = {0, 1};
    return polynomial_new(ring, coeffs, 2);
}

polynomial_t* polynomial_ring_random_element(polynomial_ring_t *ring) {
    if (ring == NULL) {
        return NULL;
    }
    
    int32_t *coeffs = malloc(ring->n * sizeof(int32_t));
    if (coeffs == NULL) {
        return NULL;
    }
    
    for (int32_t i = 0; i < ring->n; i++) {
        seed_random();
        coeffs[i] = rand() % ring->q;
    }
    
    polynomial_t *poly = polynomial_new(ring, coeffs, ring->n);
    free(coeffs);
    return poly;
}

/* Polynomial operations */

polynomial_t* polynomial_new(polynomial_ring_t *ring, const int32_t *coefficients, size_t len) {
    if (ring == NULL) {
        return NULL;
    }
    
    if (len > (size_t)ring->n) {
        fprintf(stderr, "Error: Coefficients describe polynomial of degree greater than maximum degree %d\n", ring->n);
        return NULL;
    }
    
    polynomial_t *poly = malloc(sizeof(polynomial_t));
    if (poly == NULL) {
        return NULL;
    }
    
    poly->parent = ring;
    poly->coeffs = calloc(ring->n, sizeof(int32_t));
    if (poly->coeffs == NULL) {
        free(poly);
        return NULL;
    }
    
    /* Copy coefficients and pad with zeros if necessary */
    if (coefficients != NULL) {
        memcpy(poly->coeffs, coefficients, len * sizeof(int32_t));
    }
    
    return poly;
}

polynomial_t* polynomial_new_constant(polynomial_ring_t *ring, int32_t constant) {
    return polynomial_new(ring, &constant, 1);
}

void polynomial_free(polynomial_t *poly) {
    if (poly != NULL) {
        free(poly->coeffs);
        free(poly);
    }
}

polynomial_t* polynomial_clone(const polynomial_t *poly) {
    if (poly == NULL) {
        return NULL;
    }
    return polynomial_new(poly->parent, poly->coeffs, poly->parent->n);
}

bool polynomial_is_zero(const polynomial_t *poly) {
    if (poly == NULL) {
        return false;
    }
    
    for (int32_t i = 0; i < poly->parent->n; i++) {
        if (poly->coeffs[i] != 0) {
            return false;
        }
    }
    return true;
}

bool polynomial_is_constant(const polynomial_t *poly) {
    if (poly == NULL) {
        return false;
    }
    
    for (int32_t i = 1; i < poly->parent->n; i++) {
        if (poly->coeffs[i] != 0) {
            return false;
        }
    }
    return true;
}

void polynomial_reduce_coefficients(polynomial_t *poly) {
    if (poly == NULL) {
        return;
    }
    
    for (int32_t i = 0; i < poly->parent->n; i++) {
        poly->coeffs[i] = mod(poly->coeffs[i], poly->parent->q);
    }
}

polynomial_t* polynomial_neg(const polynomial_t *poly) {
    if (poly == NULL) {
        return NULL;
    }
    
    polynomial_t *result = polynomial_new(poly->parent, NULL, 0);
    if (result == NULL) {
        return NULL;
    }
    
    for (int32_t i = 0; i < poly->parent->n; i++) {
        result->coeffs[i] = mod(-poly->coeffs[i], poly->parent->q);
    }
    
    return result;
}

polynomial_t* polynomial_add(const polynomial_t *a, const polynomial_t *b) {
    if (a == NULL || b == NULL || a->parent != b->parent) {
        return NULL;
    }
    
    polynomial_t *result = polynomial_new(a->parent, NULL, 0);
    if (result == NULL) {
        return NULL;
    }
    
    for (int32_t i = 0; i < a->parent->n; i++) {
        result->coeffs[i] = add_mod_q(a->coeffs[i], b->coeffs[i], a->parent->q);
    }
    
    return result;
}

polynomial_t* polynomial_add_constant(const polynomial_t *poly, int32_t constant) {
    if (poly == NULL) {
        return NULL;
    }
    
    polynomial_t *result = polynomial_clone(poly);
    if (result == NULL) {
        return NULL;
    }
    
    result->coeffs[0] = add_mod_q(result->coeffs[0], constant, poly->parent->q);
    return result;
}

polynomial_t* polynomial_sub(const polynomial_t *a, const polynomial_t *b) {
    if (a == NULL || b == NULL || a->parent != b->parent) {
        return NULL;
    }
    
    polynomial_t *result = polynomial_new(a->parent, NULL, 0);
    if (result == NULL) {
        return NULL;
    }
    
    for (int32_t i = 0; i < a->parent->n; i++) {
        result->coeffs[i] = sub_mod_q(a->coeffs[i], b->coeffs[i], a->parent->q);
    }
    
    return result;
}

polynomial_t* polynomial_sub_constant(const polynomial_t *poly, int32_t constant) {
    if (poly == NULL) {
        return NULL;
    }
    
    polynomial_t *result = polynomial_clone(poly);
    if (result == NULL) {
        return NULL;
    }
    
    result->coeffs[0] = sub_mod_q(result->coeffs[0], constant, poly->parent->q);
    return result;
}

polynomial_t* polynomial_mul(const polynomial_t *a, const polynomial_t *b) {
    if (a == NULL || b == NULL || a->parent != b->parent) {
        return NULL;
    }
    
    polynomial_t *result = polynomial_new(a->parent, NULL, 0);
    if (result == NULL) {
        return NULL;
    }
    
    schoolbook_multiplication(a, b, result->coeffs);
    return result;
}

polynomial_t* polynomial_mul_scalar(const polynomial_t *poly, int32_t scalar) {
    if (poly == NULL) {
        return NULL;
    }
    
    polynomial_t *result = polynomial_new(poly->parent, NULL, 0);
    if (result == NULL) {
        return NULL;
    }
    
    for (int32_t i = 0; i < poly->parent->n; i++) {
        result->coeffs[i] = mod(poly->coeffs[i] * scalar, poly->parent->q);
    }
    
    return result;
}

polynomial_t* polynomial_pow(const polynomial_t *poly, uint32_t n) {
    if (poly == NULL) {
        return NULL;
    }
    
    polynomial_t *result = polynomial_new_constant(poly->parent, 1);
    polynomial_t *base = polynomial_clone(poly);
    
    if (result == NULL || base == NULL) {
        polynomial_free(result);
        polynomial_free(base);
        return NULL;
    }
    
    while (n > 0) {
        if (n % 2 == 1) {
            polynomial_t *temp = polynomial_mul(result, base);
            polynomial_free(result);
            result = temp;
            if (result == NULL) {
                polynomial_free(base);
                return NULL;
            }
        }
        polynomial_t *temp = polynomial_mul(base, base);
        polynomial_free(base);
        base = temp;
        if (base == NULL) {
            polynomial_free(result);
            return NULL;
        }
        n = n / 2;
    }
    
    polynomial_free(base);
    return result;
}

bool polynomial_eq(const polynomial_t *a, const polynomial_t *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    
    if (a->parent != b->parent) {
        return false;
    }
    
    for (int32_t i = 0; i < a->parent->n; i++) {
        if (a->coeffs[i] != b->coeffs[i]) {
            return false;
        }
    }
    
    return true;
}

bool polynomial_eq_constant(const polynomial_t *poly, int32_t constant) {
    if (poly == NULL) {
        return false;
    }
    
    if (!polynomial_is_constant(poly)) {
        return false;
    }
    
    return poly->coeffs[0] == mod(constant, poly->parent->q);
}

int32_t polynomial_get_coeff(const polynomial_t *poly, size_t idx) {
    if (poly == NULL || idx >= (size_t)poly->parent->n) {
        return 0;
    }
    return poly->coeffs[idx];
}

void polynomial_print(const polynomial_t *poly) {
    if (poly == NULL) {
        printf("NULL\n");
        return;
    }
    
    if (polynomial_is_zero(poly)) {
        printf("0\n");
        return;
    }
    
    bool first = true;
    for (int32_t i = 0; i < poly->parent->n; i++) {
        int32_t c = poly->coeffs[i];
        if (c != 0) {
            if (!first) {
                printf(" + ");
            }
            first = false;
            
            if (i == 0) {
                printf("%d", c);
            } else if (i == 1) {
                if (c == 1) {
                    printf("x");
                } else {
                    printf("%d*x", c);
                }
            } else {
                if (c == 1) {
                    printf("x^%d", i);
                } else {
                    printf("%d*x^%d", c, i);
                }
            }
        }
    }
    printf("\n");
}
