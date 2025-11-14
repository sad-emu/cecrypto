# CECrypto API Documentation

## Overview

CECrypto is a C library for cryptographic operations, currently featuring polynomial ring arithmetic.

This has been converted from https://github.com/GiacomoPope/kyber-py

## Modules

### Polynomial Rings

The polynomial module implements polynomial rings over finite fields, specifically rings of the form:

```
R = GF(q) / (X^n + 1)
```

This is useful for lattice-based cryptography and other modern cryptographic schemes.

#### Data Structures

**`polynomial_ring_t`**: Represents a polynomial ring
- `int32_t q`: Field size (modulus)
- `int32_t n`: Polynomial degree

**`polynomial_t`**: Represents a polynomial in a ring
- `polynomial_ring_t *parent`: Parent ring
- `int32_t *coeffs`: Array of coefficients

#### Ring Operations

##### `int polynomial_ring_init(polynomial_ring_t *ring, int32_t q, int32_t n)`

Initializes a polynomial ring R = GF(q) / (X^n + 1).

**Parameters:**
- `ring`: Pointer to ring structure to initialize
- `q`: Field size (must be positive)
- `n`: Polynomial degree (must be positive)

**Returns:** 0 on success, -1 on failure

**Example:**
```c
polynomial_ring_t ring;
polynomial_ring_init(&ring, 7, 4);  // GF(7) / (X^4 + 1)
```

##### `polynomial_t* polynomial_ring_gen(polynomial_ring_t *ring)`

Creates the generator `x` of the polynomial ring.

**Returns:** Pointer to polynomial representing `x` (must be freed)

##### `polynomial_t* polynomial_ring_random_element(polynomial_ring_t *ring)`

Creates a random polynomial with coefficients in [0, q-1].

**Returns:** Pointer to random polynomial (must be freed)

#### Polynomial Construction

##### `polynomial_t* polynomial_new(polynomial_ring_t *ring, const int32_t *coefficients, size_t len)`

Creates a new polynomial from coefficients.

**Parameters:**
- `ring`: Parent ring
- `coefficients`: Array of coefficients (constant term first)
- `len`: Length of coefficients array

**Returns:** Pointer to new polynomial (must be freed)

##### `polynomial_t* polynomial_new_constant(polynomial_ring_t *ring, int32_t constant)`

Creates a constant polynomial.

##### `void polynomial_free(polynomial_t *poly)`

Frees a polynomial and its resources.

#### Polynomial Operations

##### Arithmetic Operations

- `polynomial_t* polynomial_add(const polynomial_t *a, const polynomial_t *b)` - Addition
- `polynomial_t* polynomial_sub(const polynomial_t *a, const polynomial_t *b)` - Subtraction
- `polynomial_t* polynomial_mul(const polynomial_t *a, const polynomial_t *b)` - Multiplication
- `polynomial_t* polynomial_neg(const polynomial_t *poly)` - Negation
- `polynomial_t* polynomial_pow(const polynomial_t *poly, uint32_t n)` - Exponentiation

##### Scalar Operations

- `polynomial_t* polynomial_add_constant(const polynomial_t *poly, int32_t constant)`
- `polynomial_t* polynomial_sub_constant(const polynomial_t *poly, int32_t constant)`
- `polynomial_t* polynomial_mul_scalar(const polynomial_t *poly, int32_t scalar)`

##### Utility Functions

- `bool polynomial_is_zero(const polynomial_t *poly)` - Check if polynomial is zero
- `bool polynomial_is_constant(const polynomial_t *poly)` - Check if polynomial is constant
- `bool polynomial_eq(const polynomial_t *a, const polynomial_t *b)` - Check equality
- `bool polynomial_eq_constant(const polynomial_t *poly, int32_t constant)` - Check if equals constant
- `int32_t polynomial_get_coeff(const polynomial_t *poly, size_t idx)` - Get coefficient at index
- `void polynomial_print(const polynomial_t *poly)` - Print polynomial to stdout
- `void polynomial_reduce_coefficients(polynomial_t *poly)` - Reduce all coefficients modulo q

## Core Library Functions

### `int cecrypto_init(void)`

Initializes the cecrypto library. Must be called before using any other library functions.

**Returns:**
- `0` on success
- `-1` on failure

**Example:**
```c
if (cecrypto_init() != 0) {
    fprintf(stderr, "Failed to initialize library\n");
    return 1;
}
```

### `void cecrypto_cleanup(void)`

Cleans up and releases resources used by the library. Should be called when you're done using the library.

**Example:**
```c
cecrypto_cleanup();
```

### `const char* cecrypto_version(void)`

Returns the library version as a string.

**Returns:**
- Version string in format "MAJOR.MINOR.PATCH"

**Example:**
```c
printf("Library version: %s\n", cecrypto_version());
```

## Constants

- `CECRYPTO_VERSION_MAJOR`: Major version number
- `CECRYPTO_VERSION_MINOR`: Minor version number
- `CECRYPTO_VERSION_PATCH`: Patch version number

### Kyber Polynomial Rings

The Kyber polynomial module extends the generic polynomial ring implementation with NTT (Number Theoretic Transform) support specifically for the Kyber post-quantum cryptographic scheme.

#### Data Structures

**`polynomial_ring_kyber_t`**: Kyber-specific polynomial ring
- `polynomial_ring_t base_ring`: Base ring (GF(3329) / (X^256 + 1))
- `int32_t ntt_zetas[128]`: Precomputed NTT constants
- `int32_t ntt_f`: Inverse of 128 mod 3329

**`polynomial_kyber_t`**: Kyber polynomial
- `polynomial_t base_poly`: Base polynomial structure
- `bool is_ntt`: Whether polynomial is in NTT form

#### Ring Operations

##### `int polynomial_ring_kyber_init(polynomial_ring_kyber_t *ring)`

Initializes the Kyber polynomial ring R = GF(3329) / (X^256 + 1).

**Returns:** 0 on success, -1 on failure

**Example:**
```c
polynomial_ring_kyber_t ring;
polynomial_ring_kyber_init(&ring);
```

#### Polynomial Creation

##### `polynomial_kyber_t* polynomial_kyber_new(polynomial_ring_kyber_t *ring, const int32_t *coefficients, size_t len, bool is_ntt)`

Creates a new Kyber polynomial from coefficients.

**Parameters:**
- `ring`: Parent ring
- `coefficients`: Array of coefficients
- `len`: Length of coefficients array
- `is_ntt`: Whether polynomial is in NTT form

**Returns:** Pointer to new polynomial (must be freed)

#### Sampling Functions

##### `polynomial_kyber_t* polynomial_kyber_ntt_sample(polynomial_ring_kyber_t *ring, const uint8_t *input_bytes, size_t len)`

Algorithm 1 (Parse) + Algorithm 6 (Sample NTT). Sample a polynomial in NTT form from input bytes using rejection sampling.

##### `polynomial_kyber_t* polynomial_kyber_cbd(polynomial_ring_kyber_t *ring, const uint8_t *input_bytes, size_t len, int eta, bool is_ntt)`

Algorithm 2 (Centered Binomial Distribution). Sample polynomial from centered binomial distribution.

**Parameters:**
- `eta`: Distribution parameter (typically 2 or 3 for Kyber)
- Input must be `64 * eta` bytes

##### `polynomial_kyber_t* polynomial_kyber_decode(polynomial_ring_kyber_t *ring, const uint8_t *input_bytes, size_t len, int d, bool is_ntt)`

Algorithm 3 (Decode). Decode byte array to polynomial.

#### NTT Transformations

##### `polynomial_kyber_t* polynomial_kyber_to_ntt(const polynomial_kyber_t *poly)`

Convert polynomial from standard form to NTT form. This enables fast multiplication.

**Example:**
```c
polynomial_kyber_t *ntt_poly = polynomial_kyber_to_ntt(poly);
```

##### `polynomial_kyber_t* polynomial_kyber_from_ntt(const polynomial_kyber_t *poly)`

Convert polynomial from NTT form back to standard form.

#### Arithmetic Operations

Kyber polynomials support standard arithmetic operations:
- `polynomial_kyber_add()` - Addition (both must be in same form)
- `polynomial_kyber_sub()` - Subtraction (both must be in same form)
- `polynomial_kyber_mul()` - Multiplication (uses fast NTT multiplication if in NTT form)
- `polynomial_kyber_mul_scalar()` - Scalar multiplication

#### Compression

##### `void polynomial_kyber_compress(polynomial_kyber_t *poly, int d)`

Compress polynomial coefficients (lossy compression). Used in Kyber to reduce ciphertext size.

##### `void polynomial_kyber_decompress(polynomial_kyber_t *poly, int d)`

Decompress polynomial coefficients. Note: compression is lossy, so decompressed values are approximate.

#### Encoding/Decoding

##### `int polynomial_kyber_encode(const polynomial_kyber_t *poly, int d, uint8_t *output_bytes)`

Encode polynomial to byte array. Inverse of decode operation.

**Parameters:**
- `d`: Bits per coefficient
- `output_bytes`: Output buffer (must be at least 32*d bytes)

**Example:**
```c
uint8_t encoded[128];  // For d=4
polynomial_kyber_encode(poly, 4, encoded);
```

## Examples

See the `examples/` directory for complete usage examples:
- `example_basic.c` - Basic library usage
- `example_polynomial.c` - Generic polynomial ring operations
- `example_polynomial_kyber.c` - Kyber-specific polynomial operations with NTT
