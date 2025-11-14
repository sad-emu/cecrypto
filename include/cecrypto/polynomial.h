#ifndef CECRYPTO_POLYNOMIAL_H
#define CECRYPTO_POLYNOMIAL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Polynomial Ring structure
 * Represents R = GF(q) / (X^n + 1)
 */
typedef struct {
    int32_t q;  /* Field size */
    int32_t n;  /* Polynomial degree */
} polynomial_ring_t;

/**
 * Polynomial structure
 * Represents a polynomial in the ring
 */
typedef struct {
    polynomial_ring_t *parent;  /* Parent ring */
    int32_t *coeffs;            /* Coefficients array */
} polynomial_t;

/* Ring operations */

/**
 * Initialize a polynomial ring
 * 
 * @param ring Pointer to ring structure to initialize
 * @param q Field size
 * @param n Polynomial degree
 * @return 0 on success, -1 on failure
 */
int polynomial_ring_init(polynomial_ring_t *ring, int32_t q, int32_t n);

/**
 * Create the generator x of the polynomial ring
 * 
 * @param ring Pointer to the ring
 * @return Pointer to new polynomial (must be freed with polynomial_free)
 */
polynomial_t* polynomial_ring_gen(polynomial_ring_t *ring);

/**
 * Create a random element of the polynomial ring
 * 
 * @param ring Pointer to the ring
 * @return Pointer to new polynomial (must be freed with polynomial_free)
 */
polynomial_t* polynomial_ring_random_element(polynomial_ring_t *ring);

/* Polynomial operations */

/**
 * Create a new polynomial from coefficients
 * 
 * @param ring Pointer to parent ring
 * @param coefficients Array of coefficients
 * @param len Length of coefficients array
 * @return Pointer to new polynomial (must be freed with polynomial_free)
 */
polynomial_t* polynomial_new(polynomial_ring_t *ring, const int32_t *coefficients, size_t len);

/**
 * Create a constant polynomial
 * 
 * @param ring Pointer to parent ring
 * @param constant Constant value
 * @return Pointer to new polynomial (must be freed with polynomial_free)
 */
polynomial_t* polynomial_new_constant(polynomial_ring_t *ring, int32_t constant);

/**
 * Free a polynomial
 * 
 * @param poly Pointer to polynomial to free
 */
void polynomial_free(polynomial_t *poly);

/**
 * Clone a polynomial
 * 
 * @param poly Pointer to polynomial to clone
 * @return Pointer to new polynomial (must be freed with polynomial_free)
 */
polynomial_t* polynomial_clone(const polynomial_t *poly);

/**
 * Check if polynomial is zero
 * 
 * @param poly Pointer to polynomial
 * @return true if polynomial is zero, false otherwise
 */
bool polynomial_is_zero(const polynomial_t *poly);

/**
 * Check if polynomial is constant
 * 
 * @param poly Pointer to polynomial
 * @return true if polynomial is constant, false otherwise
 */
bool polynomial_is_constant(const polynomial_t *poly);

/**
 * Reduce all coefficients modulo q
 * 
 * @param poly Pointer to polynomial
 */
void polynomial_reduce_coefficients(polynomial_t *poly);

/**
 * Negate a polynomial
 * 
 * @param poly Pointer to polynomial to negate
 * @return Pointer to new polynomial (must be freed with polynomial_free)
 */
polynomial_t* polynomial_neg(const polynomial_t *poly);

/**
 * Add two polynomials
 * 
 * @param a First polynomial
 * @param b Second polynomial
 * @return Pointer to new polynomial (must be freed with polynomial_free)
 */
polynomial_t* polynomial_add(const polynomial_t *a, const polynomial_t *b);

/**
 * Add a constant to a polynomial
 * 
 * @param poly Polynomial
 * @param constant Constant to add
 * @return Pointer to new polynomial (must be freed with polynomial_free)
 */
polynomial_t* polynomial_add_constant(const polynomial_t *poly, int32_t constant);

/**
 * Subtract two polynomials
 * 
 * @param a First polynomial
 * @param b Second polynomial
 * @return Pointer to new polynomial (must be freed with polynomial_free)
 */
polynomial_t* polynomial_sub(const polynomial_t *a, const polynomial_t *b);

/**
 * Subtract a constant from a polynomial
 * 
 * @param poly Polynomial
 * @param constant Constant to subtract
 * @return Pointer to new polynomial (must be freed with polynomial_free)
 */
polynomial_t* polynomial_sub_constant(const polynomial_t *poly, int32_t constant);

/**
 * Multiply two polynomials
 * 
 * @param a First polynomial
 * @param b Second polynomial
 * @return Pointer to new polynomial (must be freed with polynomial_free)
 */
polynomial_t* polynomial_mul(const polynomial_t *a, const polynomial_t *b);

/**
 * Multiply a polynomial by a constant (scalar multiplication)
 * 
 * @param poly Polynomial
 * @param scalar Scalar value
 * @return Pointer to new polynomial (must be freed with polynomial_free)
 */
polynomial_t* polynomial_mul_scalar(const polynomial_t *poly, int32_t scalar);

/**
 * Exponentiate a polynomial
 * 
 * @param poly Polynomial to exponentiate
 * @param n Exponent (must be non-negative)
 * @return Pointer to new polynomial (must be freed with polynomial_free)
 */
polynomial_t* polynomial_pow(const polynomial_t *poly, uint32_t n);

/**
 * Check if two polynomials are equal
 * 
 * @param a First polynomial
 * @param b Second polynomial
 * @return true if equal, false otherwise
 */
bool polynomial_eq(const polynomial_t *a, const polynomial_t *b);

/**
 * Check if polynomial equals a constant
 * 
 * @param poly Polynomial
 * @param constant Constant value
 * @return true if equal, false otherwise
 */
bool polynomial_eq_constant(const polynomial_t *poly, int32_t constant);

/**
 * Get coefficient at index
 * 
 * @param poly Polynomial
 * @param idx Index
 * @return Coefficient value
 */
int32_t polynomial_get_coeff(const polynomial_t *poly, size_t idx);

/**
 * Print polynomial to stdout
 * 
 * @param poly Polynomial to print
 */
void polynomial_print(const polynomial_t *poly);

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_POLYNOMIAL_H */
