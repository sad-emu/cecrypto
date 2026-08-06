#include "cecrypto/mlkem.h"
#include "cecrypto/polynomial_kyber.h"
#include "cecrypto/sha3.h"
#include "cecrypto/utils.h"
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

/*
 * ML-KEM following FIPS 203, mirroring the python implementation in
 * ecrypto/asyn/ml_kem/ml_kem.py. Vectors and matrices of ring elements
 * are handled directly as arrays of polynomial_kyber_t so that the
 * NTT-domain multiplication is always used.
 */

const mlkem_params_t MLKEM_512  = {"ML-KEM-512",  2, 3, 2, 10, 4, 0x01};
const mlkem_params_t MLKEM_768  = {"ML-KEM-768",  3, 2, 2, 10, 4, 0x02};
const mlkem_params_t MLKEM_1024 = {"ML-KEM-1024", 4, 2, 2, 11, 5, 0x03};

/* Bytes of SHAKE128 output for rejection sampling one NTT polynomial */
#define MLKEM_XOF_BYTES 840
/* Largest PRF output: eta = 3 */
#define MLKEM_MAX_PRF_BYTES (3 * 64)

size_t mlkem_ek_size(const mlkem_params_t *params) {
    return 384 * (size_t)params->k + 32;
}

size_t mlkem_dk_size(const mlkem_params_t *params) {
    return 768 * (size_t)params->k + 96;
}

size_t mlkem_ct_size(const mlkem_params_t *params) {
    return 32 * ((size_t)params->du * params->k + params->dv);
}

/* Vector / matrix helpers ------------------------------------------------- */

static void free_vector(polynomial_kyber_t **v, int k) {
    for (int i = 0; i < k; i++) {
        polynomial_kyber_free(v[i]);
        v[i] = NULL;
    }
}

static void free_matrix(polynomial_kyber_t *A[MLKEM_MAX_K][MLKEM_MAX_K], int k) {
    for (int i = 0; i < k; i++) {
        free_vector(A[i], k);
    }
}

/**
 * eXtendable-Output Function (XOF), section 4.9 of FIPS 203.
 * Generates matrix A_hat (or its transpose) from seed rho, where
 * A_hat[i][j] = SampleNTT(XOF(rho || j || i)).
 */
static int generate_matrix_from_seed(polynomial_ring_kyber_t *ring,
                                     const uint8_t rho[32], int k, bool transpose,
                                     polynomial_kyber_t *A[MLKEM_MAX_K][MLKEM_MAX_K]) {
    uint8_t xof_in[34];
    uint8_t xof_out[MLKEM_XOF_BYTES];

    memcpy(xof_in, rho, 32);
    for (int i = 0; i < k; i++) {
        for (int j = 0; j < k; j++) {
            if (!transpose) {
                xof_in[32] = (uint8_t)j;
                xof_in[33] = (uint8_t)i;
            } else {
                xof_in[32] = (uint8_t)i;
                xof_in[33] = (uint8_t)j;
            }
            shake_128(xof_in, 34, xof_out, MLKEM_XOF_BYTES);
            A[i][j] = polynomial_kyber_ntt_sample(ring, xof_out, MLKEM_XOF_BYTES);
            if (A[i][j] == NULL) {
                free_matrix(A, k);
                return -1;
            }
        }
    }
    return 0;
}

/**
 * Pseudorandom function (PRF), section 4.3 of FIPS 203:
 * SHAKE256(s || b, eta * 64), fed to the centered binomial distribution.
 */
static polynomial_kyber_t* sample_cbd_poly(polynomial_ring_kyber_t *ring,
                                           const uint8_t sigma[32], int eta,
                                           uint8_t *counter) {
    uint8_t prf_in[33];
    uint8_t prf_out[MLKEM_MAX_PRF_BYTES];

    memcpy(prf_in, sigma, 32);
    prf_in[32] = *counter;
    shake_256(prf_in, 33, prf_out, (size_t)eta * 64);
    (*counter)++;

    return polynomial_kyber_cbd(ring, prf_out, (size_t)eta * 64, eta, false);
}

static int generate_error_vector(polynomial_ring_kyber_t *ring,
                                 const uint8_t sigma[32], int eta, uint8_t *counter,
                                 polynomial_kyber_t **v, int k) {
    for (int i = 0; i < k; i++) {
        v[i] = sample_cbd_poly(ring, sigma, eta, counter);
        if (v[i] == NULL) {
            free_vector(v, k);
            return -1;
        }
    }
    return 0;
}

/* Convert each element of a vector to/from NTT form in place */
static int vector_to_ntt(polynomial_kyber_t **v, int k) {
    for (int i = 0; i < k; i++) {
        polynomial_kyber_t *t = polynomial_kyber_to_ntt(v[i]);
        if (t == NULL) {
            return -1;
        }
        polynomial_kyber_free(v[i]);
        v[i] = t;
    }
    return 0;
}

/* out[i] = sum_j A[i][j] * v[j], all elements in NTT form */
static int matrix_vector_mul(polynomial_kyber_t *A[MLKEM_MAX_K][MLKEM_MAX_K],
                             polynomial_kyber_t **v, int k,
                             polynomial_kyber_t **out) {
    for (int i = 0; i < k; i++) {
        polynomial_kyber_t *acc = NULL;
        for (int j = 0; j < k; j++) {
            polynomial_kyber_t *prod = polynomial_kyber_mul(A[i][j], v[j]);
            if (prod == NULL) {
                polynomial_kyber_free(acc);
                free_vector(out, k);
                return -1;
            }
            if (acc == NULL) {
                acc = prod;
            } else {
                polynomial_kyber_t *sum = polynomial_kyber_add(acc, prod);
                polynomial_kyber_free(acc);
                polynomial_kyber_free(prod);
                acc = sum;
                if (acc == NULL) {
                    free_vector(out, k);
                    return -1;
                }
            }
        }
        out[i] = acc;
    }
    return 0;
}

/* Dot product of two vectors in NTT form */
static polynomial_kyber_t* vector_dot(polynomial_kyber_t **a,
                                      polynomial_kyber_t **b, int k) {
    polynomial_kyber_t *acc = NULL;
    for (int i = 0; i < k; i++) {
        polynomial_kyber_t *prod = polynomial_kyber_mul(a[i], b[i]);
        if (prod == NULL) {
            polynomial_kyber_free(acc);
            return NULL;
        }
        if (acc == NULL) {
            acc = prod;
        } else {
            polynomial_kyber_t *sum = polynomial_kyber_add(acc, prod);
            polynomial_kyber_free(acc);
            polynomial_kyber_free(prod);
            acc = sum;
            if (acc == NULL) {
                return NULL;
            }
        }
    }
    return acc;
}

static void encode_vector(polynomial_kyber_t **v, int k, int d, uint8_t *out) {
    for (int i = 0; i < k; i++) {
        polynomial_kyber_encode(v[i], d, out + (size_t)i * 32 * d);
    }
}

static int decode_vector(polynomial_ring_kyber_t *ring, const uint8_t *in,
                         int k, int d, bool is_ntt, polynomial_kyber_t **v) {
    for (int i = 0; i < k; i++) {
        v[i] = polynomial_kyber_decode(ring, in + (size_t)i * 32 * d,
                                       (size_t)32 * d, d, is_ntt);
        if (v[i] == NULL) {
            free_vector(v, k);
            return -1;
        }
    }
    return 0;
}

/* K-PKE ------------------------------------------------------------------- */

/**
 * Algorithm 13 (K-PKE.KeyGen)
 *
 * ek_pke must hold 384k + 32 bytes, dk_pke 384k bytes.
 */
static int k_pke_keygen(const mlkem_params_t *p, polynomial_ring_kyber_t *ring,
                        const uint8_t d[32], uint8_t *ek_pke, uint8_t *dk_pke) {
    const int k = p->k;
    polynomial_kyber_t *A[MLKEM_MAX_K][MLKEM_MAX_K] = {{NULL}};
    polynomial_kyber_t *s[MLKEM_MAX_K] = {NULL};
    polynomial_kyber_t *e[MLKEM_MAX_K] = {NULL};
    polynomial_kyber_t *t[MLKEM_MAX_K] = {NULL};
    int ret = -1;

    /* Expand 32 + 1 bytes to two 32-byte seeds; the lattice parameter k
     * is appended for domain separation between parameter sets */
    uint8_t g_in[33];
    uint8_t g_out[64];
    memcpy(g_in, d, 32);
    g_in[32] = (uint8_t)k;
    sha3_512(g_in, 33, g_out);
    const uint8_t *rho = g_out;
    const uint8_t *sigma = g_out + 32;

    if (generate_matrix_from_seed(ring, rho, k, false, A) != 0) {
        return -1;
    }

    uint8_t counter = 0;
    if (generate_error_vector(ring, sigma, p->eta_1, &counter, s, k) != 0 ||
        generate_error_vector(ring, sigma, p->eta_1, &counter, e, k) != 0) {
        goto cleanup;
    }

    if (vector_to_ntt(s, k) != 0 || vector_to_ntt(e, k) != 0) {
        goto cleanup;
    }

    /* t_hat = A_hat @ s_hat + e_hat */
    if (matrix_vector_mul(A, s, k, t) != 0) {
        goto cleanup;
    }
    for (int i = 0; i < k; i++) {
        polynomial_kyber_t *sum = polynomial_kyber_add(t[i], e[i]);
        if (sum == NULL) {
            goto cleanup;
        }
        polynomial_kyber_free(t[i]);
        t[i] = sum;
    }

    encode_vector(t, k, 12, ek_pke);
    memcpy(ek_pke + 384 * (size_t)k, rho, 32);
    encode_vector(s, k, 12, dk_pke);
    ret = 0;

cleanup:
    free_matrix(A, k);
    free_vector(s, k);
    free_vector(e, k);
    free_vector(t, k);
    return ret;
}

/**
 * Algorithm 14 (K-PKE.Encrypt)
 *
 * Performs the FIPS 203 type check (ek length) and modulus check
 * (canonical encoding of t_hat); returns -1 if either fails.
 */
static int k_pke_encrypt(const mlkem_params_t *p, polynomial_ring_kyber_t *ring,
                         const uint8_t *ek_pke, size_t ek_len,
                         const uint8_t m[32], const uint8_t r[32],
                         uint8_t *c_out) {
    const int k = p->k;
    polynomial_kyber_t *A_T[MLKEM_MAX_K][MLKEM_MAX_K] = {{NULL}};
    polynomial_kyber_t *t_hat[MLKEM_MAX_K] = {NULL};
    polynomial_kyber_t *y[MLKEM_MAX_K] = {NULL};
    polynomial_kyber_t *e1[MLKEM_MAX_K] = {NULL};
    polynomial_kyber_t *u[MLKEM_MAX_K] = {NULL};
    polynomial_kyber_t *e2 = NULL, *mu = NULL, *v = NULL, *tmp = NULL;
    int ret = -1;

    /* Type check */
    if (ek_len != mlkem_ek_size(p)) {
        return -1;
    }

    if (decode_vector(ring, ek_pke, k, 12, true, t_hat) != 0) {
        return -1;
    }

    /* Modulus check: t_hat must have been canonically encoded */
    uint8_t recoded[384 * MLKEM_MAX_K] = {0};
    encode_vector(t_hat, k, 12, recoded);
    if (memcmp(recoded, ek_pke, 384 * (size_t)k) != 0) {
        goto cleanup;
    }

    const uint8_t *rho = ek_pke + 384 * (size_t)k;
    if (generate_matrix_from_seed(ring, rho, k, true, A_T) != 0) {
        goto cleanup;
    }

    uint8_t counter = 0;
    if (generate_error_vector(ring, r, p->eta_1, &counter, y, k) != 0 ||
        generate_error_vector(ring, r, p->eta_2, &counter, e1, k) != 0) {
        goto cleanup;
    }
    e2 = sample_cbd_poly(ring, r, p->eta_2, &counter);
    if (e2 == NULL) {
        goto cleanup;
    }

    if (vector_to_ntt(y, k) != 0) {
        goto cleanup;
    }

    /* u = (A_hat^T @ y_hat).from_ntt() + e1 */
    if (matrix_vector_mul(A_T, y, k, u) != 0) {
        goto cleanup;
    }
    for (int i = 0; i < k; i++) {
        tmp = polynomial_kyber_from_ntt(u[i]);
        if (tmp == NULL) {
            goto cleanup;
        }
        polynomial_kyber_free(u[i]);
        u[i] = tmp;
        tmp = polynomial_kyber_add(u[i], e1[i]);
        if (tmp == NULL) {
            goto cleanup;
        }
        polynomial_kyber_free(u[i]);
        u[i] = tmp;
        tmp = NULL;
    }

    /* mu = Decompress(Decode(m, 1), 1) */
    mu = polynomial_kyber_decode(ring, m, 32, 1, false);
    if (mu == NULL) {
        goto cleanup;
    }
    polynomial_kyber_decompress(mu, 1);

    /* v = t_hat . y_hat (from NTT) + e2 + mu */
    tmp = vector_dot(t_hat, y, k);
    if (tmp == NULL) {
        goto cleanup;
    }
    v = polynomial_kyber_from_ntt(tmp);
    polynomial_kyber_free(tmp);
    tmp = NULL;
    if (v == NULL) {
        goto cleanup;
    }
    tmp = polynomial_kyber_add(v, e2);
    if (tmp == NULL) {
        goto cleanup;
    }
    polynomial_kyber_free(v);
    v = tmp;
    tmp = polynomial_kyber_add(v, mu);
    if (tmp == NULL) {
        goto cleanup;
    }
    polynomial_kyber_free(v);
    v = tmp;
    tmp = NULL;

    /* c1 = Encode(Compress(u, du), du), c2 = Encode(Compress(v, dv), dv) */
    for (int i = 0; i < k; i++) {
        polynomial_kyber_compress(u[i], p->du);
    }
    encode_vector(u, k, p->du, c_out);
    polynomial_kyber_compress(v, p->dv);
    polynomial_kyber_encode(v, p->dv, c_out + (size_t)32 * p->du * k);
    ret = 0;

cleanup:
    free_matrix(A_T, k);
    free_vector(t_hat, k);
    free_vector(y, k);
    free_vector(e1, k);
    free_vector(u, k);
    polynomial_kyber_free(e2);
    polynomial_kyber_free(mu);
    polynomial_kyber_free(v);
    polynomial_kyber_free(tmp);
    return ret;
}

/**
 * Algorithm 15 (K-PKE.Decrypt)
 */
static int k_pke_decrypt(const mlkem_params_t *p, polynomial_ring_kyber_t *ring,
                         const uint8_t *dk_pke, const uint8_t *c,
                         uint8_t m_out[32]) {
    const int k = p->k;
    polynomial_kyber_t *u[MLKEM_MAX_K] = {NULL};
    polynomial_kyber_t *s_hat[MLKEM_MAX_K] = {NULL};
    polynomial_kyber_t *v = NULL, *w = NULL, *tmp = NULL;
    int ret = -1;

    const size_t n = (size_t)32 * p->du * k;

    if (decode_vector(ring, c, k, p->du, false, u) != 0) {
        return -1;
    }
    for (int i = 0; i < k; i++) {
        polynomial_kyber_decompress(u[i], p->du);
    }

    v = polynomial_kyber_decode(ring, c + n, (size_t)32 * p->dv, p->dv, false);
    if (v == NULL) {
        goto cleanup;
    }
    polynomial_kyber_decompress(v, p->dv);

    if (decode_vector(ring, dk_pke, k, 12, true, s_hat) != 0) {
        goto cleanup;
    }

    /* w = v - (s_hat . u_hat).from_ntt() */
    if (vector_to_ntt(u, k) != 0) {
        goto cleanup;
    }
    tmp = vector_dot(s_hat, u, k);
    if (tmp == NULL) {
        goto cleanup;
    }
    w = polynomial_kyber_from_ntt(tmp);
    polynomial_kyber_free(tmp);
    tmp = NULL;
    if (w == NULL) {
        goto cleanup;
    }
    tmp = polynomial_kyber_sub(v, w);
    if (tmp == NULL) {
        goto cleanup;
    }
    polynomial_kyber_free(w);
    w = tmp;
    tmp = NULL;

    polynomial_kyber_compress(w, 1);
    polynomial_kyber_encode(w, 1, m_out);
    ret = 0;

cleanup:
    free_vector(u, k);
    free_vector(s_hat, k);
    polynomial_kyber_free(v);
    polynomial_kyber_free(w);
    polynomial_kyber_free(tmp);
    return ret;
}

/* ML-KEM ------------------------------------------------------------------ */

int mlkem_keygen_internal(const mlkem_params_t *params,
                          const uint8_t d[32], const uint8_t z[32],
                          uint8_t *ek, uint8_t *dk) {
    if (params == NULL || d == NULL || z == NULL || ek == NULL || dk == NULL) {
        return -1;
    }

    polynomial_ring_kyber_t ring;
    if (polynomial_ring_kyber_init(&ring) != 0) {
        return -1;
    }

    /* Algorithm 16: dk = dk_pke || ek || H(ek) || z */
    const size_t k = (size_t)params->k;
    if (k_pke_keygen(params, &ring, d, ek, dk) != 0) {
        polynomial_ring_kyber_free(&ring);
        return -1;
    }
    memcpy(dk + 384 * k, ek, 384 * k + 32);
    sha3_256(ek, 384 * k + 32, dk + 768 * k + 32);
    memcpy(dk + 768 * k + 64, z, 32);

    polynomial_ring_kyber_free(&ring);
    return 0;
}

int mlkem_key_derive(const mlkem_params_t *params, const uint8_t seed[MLKEM_SEED_SIZE],
                     uint8_t *ek, uint8_t *dk) {
    if (seed == NULL) {
        return -1;
    }
    return mlkem_keygen_internal(params, seed, seed + 32, ek, dk);
}

int mlkem_keygen(const mlkem_params_t *params, uint8_t *ek, uint8_t *dk) {
    uint8_t seed[MLKEM_SEED_SIZE];
    get_rand_bytes(seed, sizeof(seed));
    return mlkem_key_derive(params, seed, ek, dk);
}

int mlkem_encaps_internal(const mlkem_params_t *params,
                          const uint8_t *ek, size_t ek_len,
                          const uint8_t m[32],
                          uint8_t key[MLKEM_SHARED_KEY_SIZE], uint8_t *ct) {
    if (params == NULL || ek == NULL || m == NULL || key == NULL || ct == NULL) {
        return -1;
    }

    polynomial_ring_kyber_t ring;
    if (polynomial_ring_kyber_init(&ring) != 0) {
        return -1;
    }

    /* (K, r) = G(m || H(ek)) */
    uint8_t g_in[64];
    uint8_t g_out[64];
    memcpy(g_in, m, 32);
    sha3_256(ek, ek_len, g_in + 32);
    sha3_512(g_in, 64, g_out);

    /* The type and modulus checks on ek happen inside k_pke_encrypt */
    if (k_pke_encrypt(params, &ring, ek, ek_len, m, g_out + 32, ct) != 0) {
        polynomial_ring_kyber_free(&ring);
        return -1;
    }

    memcpy(key, g_out, 32);
    polynomial_ring_kyber_free(&ring);
    return 0;
}

int mlkem_encaps(const mlkem_params_t *params, const uint8_t *ek, size_t ek_len,
                 uint8_t key[MLKEM_SHARED_KEY_SIZE], uint8_t *ct) {
    uint8_t m[32];
    get_rand_bytes(m, sizeof(m));
    return mlkem_encaps_internal(params, ek, ek_len, m, key, ct);
}

int mlkem_decaps(const mlkem_params_t *params, const uint8_t *dk, size_t dk_len,
                 const uint8_t *ct, size_t ct_len,
                 uint8_t key[MLKEM_SHARED_KEY_SIZE]) {
    if (params == NULL || dk == NULL || ct == NULL || key == NULL) {
        return -1;
    }

    /* Ciphertext and decapsulation key type checks */
    if (ct_len != mlkem_ct_size(params) || dk_len != mlkem_dk_size(params)) {
        return -1;
    }

    const size_t k = (size_t)params->k;
    const uint8_t *dk_pke = dk;
    const uint8_t *ek_pke = dk + 384 * k;
    const uint8_t *h = dk + 768 * k + 32;
    const uint8_t *z = dk + 768 * k + 64;

    /* Hash check on the embedded encapsulation key */
    uint8_t h_check[32];
    sha3_256(ek_pke, 384 * k + 32, h_check);
    if (memcmp(h_check, h, 32) != 0) {
        return -1;
    }

    polynomial_ring_kyber_t ring;
    if (polynomial_ring_kyber_init(&ring) != 0) {
        return -1;
    }

    uint8_t m_prime[32];
    if (k_pke_decrypt(params, &ring, dk_pke, ct, m_prime) != 0) {
        polynomial_ring_kyber_free(&ring);
        return -1;
    }

    /* (K', r') = G(m' || h), K_bar = J(z || c) */
    uint8_t g_in[64];
    uint8_t g_out[64];
    memcpy(g_in, m_prime, 32);
    memcpy(g_in + 32, h, 32);
    sha3_512(g_in, 64, g_out);

    uint8_t j_in[32 + MLKEM_MAX_CT_SIZE];
    uint8_t k_bar[32];
    memcpy(j_in, z, 32);
    memcpy(j_in + 32, ct, ct_len);
    shake_256(j_in, 32 + ct_len, k_bar, 32);

    /* Re-encrypt the recovered message; ek comes from dk so the
     * type/modulus checks can never fail here */
    uint8_t c_prime[MLKEM_MAX_CT_SIZE];
    if (k_pke_encrypt(params, &ring, ek_pke, 384 * k + 32, m_prime,
                      g_out + 32, c_prime) != 0) {
        polynomial_ring_kyber_free(&ring);
        return -1;
    }
    polynomial_ring_kyber_free(&ring);

    /* Constant-time select: K' if c == c', otherwise the implicit
     * rejection key K_bar */
    uint8_t diff = 0;
    for (size_t i = 0; i < ct_len; i++) {
        diff |= ct[i] ^ c_prime[i];
    }
    uint8_t mask = (uint8_t)((-(uint16_t)diff) >> 8); /* 0xFF iff diff != 0 */
    for (int i = 0; i < 32; i++) {
        key[i] = g_out[i] ^ (mask & (g_out[i] ^ k_bar[i]));
    }

    return 0;
}
