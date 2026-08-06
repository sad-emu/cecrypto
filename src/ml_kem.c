#include "cecrypto/ml_kem.h"
#include "cecrypto/hash.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static int ml_kem_xof(const uint8_t bytes32[32], uint8_t i, uint8_t j, uint8_t *out, size_t outlen) {
    uint8_t input[34];
    memcpy(input, bytes32, 32);
    input[32] = i;
    input[33] = j;
    return shake_128(input, sizeof(input), out, outlen);
}

static int ml_kem_prf(int eta, const uint8_t s[32], uint8_t b, uint8_t *out) {
    uint8_t input[33];
    memcpy(input, s, 32);
    input[32] = b;
    return shake_256(input, sizeof(input), out, eta * 64);
}

static int ml_kem_H(const uint8_t *in, size_t inlen, uint8_t out[32]) {
    return sha3_256(in, inlen, out);
}

static int ml_kem_J(const uint8_t *in, size_t inlen, uint8_t out[32]) {
    return shake_256(in, inlen, out, 32);
}

static int ml_kem_G(const uint8_t *in, size_t inlen, uint8_t out[64]) {
    return sha3_512(in, inlen, out);
}

static int ml_kem_generate_matrix_from_seed(ml_kem_t *kem,
                                            const uint8_t rho[32],
                                            matrix_kyber_t **out_matrix,
                                            bool transpose) {
    if (kem == NULL || out_matrix == NULL) {
        return -1;
    }

    polynomial_kyber_t ***data = calloc(kem->k, sizeof(polynomial_kyber_t**));
    if (data == NULL) {
        return -1;
    }

    for (size_t i = 0; i < kem->k; i++) {
        data[i] = calloc(kem->k, sizeof(polynomial_kyber_t*));
        if (data[i] == NULL) {
            for (size_t r = 0; r < i; r++) {
                free(data[r]);
            }
            free(data);
            return -1;
        }
        for (size_t j = 0; j < kem->k; j++) {
            uint8_t xof[840];
            if (ml_kem_xof(rho, (uint8_t)j, (uint8_t)i, xof, sizeof(xof)) != 0) {
                for (size_t r = 0; r <= i; r++) {
                    free(data[r]);
                }
                free(data);
                return -1;
            }
            data[i][j] = polynomial_kyber_ntt_sample(&kem->module.ring, xof, sizeof(xof));
            if (data[i][j] == NULL) {
                for (size_t r = 0; r <= i; r++) {
                    for (size_t c = 0; c < (r < i ? kem->k : j); c++) {
                        polynomial_kyber_free(data[r][c]);
                    }
                    free(data[r]);
                }
                free(data);
                return -1;
            }
        }
    }

    *out_matrix = matrix_kyber_new(&kem->module, data, kem->k, kem->k, transpose);
    for (size_t i = 0; i < kem->k; i++) {
        free(data[i]);
    }
    free(data);

    if (*out_matrix == NULL) {
        return -1;
    }
    return 0;
}

static int ml_kem_generate_error_vector(ml_kem_t *kem,
                                        const uint8_t sigma[32],
                                        int eta,
                                        uint8_t *N,
                                        matrix_kyber_t **out_vec) {
    if (kem == NULL || N == NULL || out_vec == NULL) {
        return -1;
    }

    polynomial_kyber_t **elements = calloc(kem->k, sizeof(polynomial_kyber_t*));
    if (elements == NULL) {
        return -1;
    }

    for (size_t i = 0; i < kem->k; i++) {
        uint8_t prf_out[64 * 4];
        if (ml_kem_prf(eta, sigma, *N, prf_out) != 0) {
            for (size_t j = 0; j < i; j++) {
                polynomial_kyber_free(elements[j]);
            }
            free(elements);
            return -1;
        }
        elements[i] = polynomial_kyber_cbd(&kem->module.ring, prf_out, 64 * eta, eta, false);
        if (elements[i] == NULL) {
            for (size_t j = 0; j < i; j++) {
                polynomial_kyber_free(elements[j]);
            }
            free(elements);
            return -1;
        }
        (*N)++;
    }

    *out_vec = matrix_kyber_vector(&kem->module, elements, kem->k);
    if (*out_vec == NULL) {
        for (size_t i = 0; i < kem->k; i++) {
            polynomial_kyber_free(elements[i]);
        }
        free(elements);
        return -1;
    }

    /* The matrix took ownership of the polynomials; only the
     * temporary pointer array needs freeing */
    free(elements);
    return 0;
}

static int ml_kem_generate_polynomial(ml_kem_t *kem,
                                      const uint8_t sigma[32],
                                      int eta,
                                      uint8_t *N,
                                      polynomial_kyber_t **out_poly) {
    if (kem == NULL || N == NULL || out_poly == NULL) {
        return -1;
    }

    uint8_t prf_out[64 * 4];
    if (ml_kem_prf(eta, sigma, *N, prf_out) != 0) {
        return -1;
    }

    *out_poly = polynomial_kyber_cbd(&kem->module.ring, prf_out, 64 * eta, eta, false);
    if (*out_poly == NULL) {
        return -1;
    }

    (*N)++;
    return 0;
}

static int ml_kem_k_pke_keygen(ml_kem_t *kem,
                               const uint8_t d[32],
                               uint8_t **ek_pke,
                               size_t *ek_pke_len,
                               uint8_t **dk_pke,
                               size_t *dk_pke_len) {
    if (kem == NULL || d == NULL || ek_pke == NULL || ek_pke_len == NULL || dk_pke == NULL || dk_pke_len == NULL) {
        return -1;
    }

    /* G(d || k): the lattice parameter is appended for domain
     * separation between parameter sets (Algorithm 13, FIPS 203) */
    uint8_t g_in[33];
    uint8_t g_out[64];
    memcpy(g_in, d, 32);
    g_in[32] = (uint8_t)kem->k;
    if (ml_kem_G(g_in, 33, g_out) != 0) {
        return -1;
    }

    uint8_t rho[32];
    uint8_t sigma[32];
    memcpy(rho, g_out, 32);
    memcpy(sigma, g_out + 32, 32);

    matrix_kyber_t *A_hat = NULL;
    if (ml_kem_generate_matrix_from_seed(kem, rho, &A_hat, false) != 0) {
        return -1;
    }

    uint8_t N = 0;
    matrix_kyber_t *s = NULL;
    matrix_kyber_t *e = NULL;
    if (ml_kem_generate_error_vector(kem, sigma, kem->eta_1, &N, &s) != 0 ||
        ml_kem_generate_error_vector(kem, sigma, kem->eta_1, &N, &e) != 0) {
        matrix_kyber_free(A_hat);
        return -1;
    }

    matrix_kyber_t *s_hat = matrix_kyber_to_ntt(s);
    matrix_kyber_t *e_hat = matrix_kyber_to_ntt(e);
    matrix_kyber_t *t_hat = matrix_kyber_matmul(A_hat, s_hat);
    matrix_kyber_t *tmp = matrix_kyber_add(t_hat, e_hat);

    size_t encode_len = 0;
    uint8_t *t_hat_bytes = matrix_kyber_encode(tmp, 12, &encode_len);
    if (t_hat_bytes == NULL) {
        matrix_kyber_free(A_hat);
        matrix_kyber_free(s);
        matrix_kyber_free(e);
        matrix_kyber_free(s_hat);
        matrix_kyber_free(e_hat);
        matrix_kyber_free(t_hat);
        matrix_kyber_free(tmp);
        return -1;
    }

    *ek_pke_len = encode_len + 32;
    *ek_pke = malloc(*ek_pke_len);
    if (*ek_pke == NULL) {
        free(t_hat_bytes);
        matrix_kyber_free(A_hat);
        matrix_kyber_free(s);
        matrix_kyber_free(e);
        matrix_kyber_free(s_hat);
        matrix_kyber_free(e_hat);
        matrix_kyber_free(t_hat);
        matrix_kyber_free(tmp);
        return -1;
    }
    memcpy(*ek_pke, t_hat_bytes, encode_len);
    memcpy(*ek_pke + encode_len, rho, 32);

    *dk_pke_len = kem->k * 384;
    *dk_pke = malloc(*dk_pke_len);
    if (*dk_pke == NULL) {
        free(*ek_pke);
        free(t_hat_bytes);
        matrix_kyber_free(A_hat);
        matrix_kyber_free(s);
        matrix_kyber_free(e);
        matrix_kyber_free(s_hat);
        matrix_kyber_free(e_hat);
        matrix_kyber_free(t_hat);
        matrix_kyber_free(tmp);
        return -1;
    }

    size_t output_offset = 0;
    for (size_t i = 0; i < kem->k; i++) {
        size_t poly_size = 32 * 12;
        int result = polynomial_kyber_encode(matrix_kyber_get(s_hat, i, 0), 12, *dk_pke + output_offset);
        if (result != 0) {
            free(*ek_pke);
            free(*dk_pke);
            free(t_hat_bytes);
            matrix_kyber_free(A_hat);
            matrix_kyber_free(s);
            matrix_kyber_free(e);
            matrix_kyber_free(s_hat);
            matrix_kyber_free(e_hat);
            matrix_kyber_free(t_hat);
            matrix_kyber_free(tmp);
            return -1;
        }
        output_offset += poly_size;
    }

    matrix_kyber_free(A_hat);
    matrix_kyber_free(s);
    matrix_kyber_free(e);
    matrix_kyber_free(s_hat);
    matrix_kyber_free(e_hat);
    matrix_kyber_free(t_hat);
    matrix_kyber_free(tmp);
    free(t_hat_bytes);

    return 0;
}

int ml_kem_init(ml_kem_t *kem,
                size_t k,
                int eta_1,
                int eta_2,
                int du,
                int dv) {
    if (kem == NULL) {
        return -1;
    }

    if (k == 0 || eta_1 <= 0 || eta_2 <= 0 || du <= 0 || dv <= 0) {
        return -1;
    }

    memset(kem, 0, sizeof(*kem));
    kem->k = k;
    kem->eta_1 = eta_1;
    kem->eta_2 = eta_2;
    kem->du = du;
    kem->dv = dv;
    kem->name = NULL;
    kem->oid_last = 0;

    if (module_kyber_init(&kem->module) != 0) {
        return -1;
    }

    kem->rng.mode = RANDOM_MODE_SYSTEM;
    kem->rng.seed = 0;
    kem->initialized = true;

    return 0;
}

static int ml_kem_init_named(ml_kem_t *kem, const char *name,
                             size_t k, int eta_1, int eta_2, int du, int dv,
                             uint8_t oid_last) {
    if (ml_kem_init(kem, k, eta_1, eta_2, du, dv) != 0) {
        return -1;
    }
    kem->name = name;
    kem->oid_last = oid_last;
    return 0;
}

/* Standard parameter sets from FIPS 203 table 2 */
int ml_kem_init_512(ml_kem_t *kem) {
    return ml_kem_init_named(kem, "ML-KEM-512", 2, 3, 2, 10, 4, 0x01);
}

int ml_kem_init_768(ml_kem_t *kem) {
    return ml_kem_init_named(kem, "ML-KEM-768", 3, 2, 2, 10, 4, 0x02);
}

int ml_kem_init_1024(ml_kem_t *kem) {
    return ml_kem_init_named(kem, "ML-KEM-1024", 4, 2, 2, 11, 5, 0x03);
}

void ml_kem_free(ml_kem_t *kem) {
    if (kem == NULL || !kem->initialized) {
        return;
    }
    module_kyber_free(&kem->module);
    kem->initialized = false;
}

int ml_kem_set_seed(ml_kem_t *kem, uint32_t seed) {
    if (kem == NULL || !kem->initialized) {
        return -1;
    }
    kem->rng.mode = RANDOM_MODE_IOT;
    kem->rng.seed = seed;
    return 0;
}

static int ml_kem_random_bytes(ml_kem_t *kem, uint8_t *out, size_t len) {
    if (kem == NULL || out == NULL) {
        return -1;
    }
    if (kem->rng.mode == RANDOM_MODE_SYSTEM) {
        return get_random_bytes(out, len);
    }
    uint32_t state = kem->rng.seed;
    for (size_t i = 0; i < len; i++) {
        state = 1664525u * state + 1013904223u;
        out[i] = (uint8_t)(state >> 24);
    }
    kem->rng.seed = state;
    return 0;
}

size_t ml_kem_ek_size(const ml_kem_t *kem) {
    if (kem == NULL || !kem->initialized) {
        return 0;
    }
    return 384 * kem->k + 32;
}

size_t ml_kem_dk_size(const ml_kem_t *kem) {
    if (kem == NULL || !kem->initialized) {
        return 0;
    }
    return 768 * kem->k + 96;
}

size_t ml_kem_ct_size(const ml_kem_t *kem) {
    if (kem == NULL || !kem->initialized) {
        return 0;
    }
    return 32 * (kem->du * kem->k + kem->dv);
}

int ml_kem_keygen_internal(ml_kem_t *kem,
                           const uint8_t d[32],
                           const uint8_t z[32],
                           uint8_t **ek,
                           size_t *ek_len,
                           uint8_t **dk,
                           size_t *dk_len) {
    if (kem == NULL || !kem->initialized || d == NULL || z == NULL ||
        ek == NULL || ek_len == NULL || dk == NULL || dk_len == NULL) {
        return -1;
    }

    uint8_t *ek_pke = NULL;
    uint8_t *dk_pke = NULL;
    size_t ek_pke_len = 0;
    size_t dk_pke_len = 0;
    if (ml_kem_k_pke_keygen(kem, d, &ek_pke, &ek_pke_len, &dk_pke, &dk_pke_len) != 0) {
        return -1;
    }

    /* Algorithm 16: dk = dk_pke || ek || H(ek) || z */
    *ek_len = ek_pke_len;
    *dk_len = dk_pke_len + ek_pke_len + 32 + 32;
    *ek = ek_pke;
    *dk = malloc(*dk_len);
    if (*dk == NULL) {
        free(ek_pke);
        free(dk_pke);
        return -1;
    }

    memcpy(*dk, dk_pke, dk_pke_len);
    memcpy(*dk + dk_pke_len, ek_pke, ek_pke_len);
    uint8_t h[32];
    ml_kem_H(ek_pke, ek_pke_len, h);
    memcpy(*dk + dk_pke_len + ek_pke_len, h, 32);
    memcpy(*dk + dk_pke_len + ek_pke_len + 32, z, 32);

    free(dk_pke);
    return 0;
}

int ml_kem_keygen(ml_kem_t *kem,
                  uint8_t **ek,
                  size_t *ek_len,
                  uint8_t **dk,
                  size_t *dk_len) {
    if (kem == NULL || !kem->initialized) {
        return -1;
    }

    uint8_t d[32];
    uint8_t z[32];
    if (ml_kem_random_bytes(kem, d, sizeof(d)) != 0 || ml_kem_random_bytes(kem, z, sizeof(z)) != 0) {
        return -1;
    }

    return ml_kem_keygen_internal(kem, d, z, ek, ek_len, dk, dk_len);
}

int ml_kem_key_derive(ml_kem_t *kem,
                      const uint8_t seed[ML_KEM_SEED_SIZE],
                      uint8_t **ek,
                      size_t *ek_len,
                      uint8_t **dk,
                      size_t *dk_len) {
    if (seed == NULL) {
        return -1;
    }
    return ml_kem_keygen_internal(kem, seed, seed + 32, ek, ek_len, dk, dk_len);
}

static int ml_kem_decode_vector(matrix_kyber_t **out_vec,
                                ml_kem_t *kem,
                                const uint8_t *input,
                                size_t len,
                                int d,
                                bool is_ntt) {
    if (out_vec == NULL || kem == NULL || input == NULL) {
        return -1;
    }
    *out_vec = module_kyber_decode_vector(&kem->module, input, len, kem->k, d, is_ntt);
    return *out_vec == NULL ? -1 : 0;
}

static int ml_kem_k_pke_encrypt(ml_kem_t *kem,
                                const uint8_t *ek_pke,
                                size_t ek_pke_len,
                                const uint8_t m[32],
                                const uint8_t r[32],
                                uint8_t **c,
                                size_t *c_len) {
    if (kem == NULL || ek_pke == NULL || m == NULL || r == NULL || c == NULL || c_len == NULL) {
        return -1;
    }

    if (ek_pke_len != ml_kem_ek_size(kem)) {
        return -1;
    }

    size_t t_hat_len = 32 * 12 * kem->k;
    const uint8_t *t_hat_bytes = ek_pke;
    const uint8_t *rho = ek_pke + t_hat_len;

    matrix_kyber_t *t_hat = NULL;
    if (ml_kem_decode_vector(&t_hat, kem, t_hat_bytes, t_hat_len, 12, true) != 0) {
        return -1;
    }
    size_t dummy_len;
    uint8_t *reencoded = matrix_kyber_encode(t_hat, 12, &dummy_len);
    if (reencoded == NULL || dummy_len != t_hat_len || memcmp(reencoded, t_hat_bytes, t_hat_len) != 0) {
        matrix_kyber_free(t_hat);
        free(reencoded);
        return -1;
    }
    free(reencoded);

    matrix_kyber_t *A_hat_T = NULL;
    if (ml_kem_generate_matrix_from_seed(kem, rho, &A_hat_T, true) != 0) {
        matrix_kyber_free(t_hat);
        return -1;
    }

    uint8_t N = 0;
    matrix_kyber_t *y = NULL;
    matrix_kyber_t *e1 = NULL;
    polynomial_kyber_t *e2 = NULL;
    if (ml_kem_generate_error_vector(kem, r, kem->eta_1, &N, &y) != 0 ||
        ml_kem_generate_error_vector(kem, r, kem->eta_2, &N, &e1) != 0 ||
        ml_kem_generate_polynomial(kem, r, kem->eta_2, &N, &e2) != 0) {
        matrix_kyber_free(t_hat);
        matrix_kyber_free(A_hat_T);
        return -1;
    }

    matrix_kyber_t *y_hat = matrix_kyber_to_ntt(y);
    matrix_kyber_t *u = matrix_kyber_matmul(A_hat_T, y_hat);
    matrix_kyber_t *u_from = matrix_kyber_from_ntt(u);
    matrix_kyber_t *u_add = matrix_kyber_add(u_from, e1);
    matrix_kyber_free(u);
    matrix_kyber_free(u_from);

    /* mu = Decompress(Decode(m, 1), 1) */
    polynomial_kyber_t *mu = polynomial_kyber_decode(&kem->module.ring, m, 32, 1, false);
    if (mu == NULL) {
        matrix_kyber_free(t_hat);
        matrix_kyber_free(A_hat_T);
        matrix_kyber_free(y);
        matrix_kyber_free(e1);
        matrix_kyber_free(y_hat);
        polynomial_kyber_free(e2);
        matrix_kyber_free(u_add);
        return -1;
    }
    polynomial_kyber_decompress(mu, 1);

    polynomial_kyber_t *t_hat_y = matrix_kyber_dot(t_hat, y_hat);
    polynomial_kyber_t *t_hat_y_from = polynomial_kyber_from_ntt(t_hat_y);
    polynomial_kyber_free(t_hat_y);
    polynomial_kyber_t *v_poly = polynomial_kyber_add(t_hat_y_from, e2);
    polynomial_kyber_free(e2);
    polynomial_kyber_t *v_plus_mu = polynomial_kyber_add(v_poly, mu);
    polynomial_kyber_free(v_poly);
    polynomial_kyber_free(t_hat_y_from);

    matrix_kyber_t *c1_mat = matrix_kyber_clone(u_add);
    matrix_kyber_compress(c1_mat, kem->du);
    size_t c1_len = kem->k * 32 * kem->du;
    uint8_t *c1 = malloc(c1_len);
    if (c1 == NULL) {
        matrix_kyber_free(t_hat);
        matrix_kyber_free(A_hat_T);
        matrix_kyber_free(y);
        matrix_kyber_free(e1);
        matrix_kyber_free(y_hat);
        matrix_kyber_free(u_add);
        polynomial_kyber_free(v_plus_mu);
        polynomial_kyber_free(mu);
        return -1;
    }
    size_t encoded_len;
    uint8_t *encoded_u = matrix_kyber_encode(c1_mat, kem->du, &encoded_len);
    if (encoded_u == NULL || encoded_len != c1_len) {
        free(c1);
        matrix_kyber_free(c1_mat);
        matrix_kyber_free(t_hat);
        matrix_kyber_free(A_hat_T);
        matrix_kyber_free(y);
        matrix_kyber_free(e1);
        matrix_kyber_free(y_hat);
        matrix_kyber_free(u_add);
        polynomial_kyber_free(v_plus_mu);
        polynomial_kyber_free(mu);
        return -1;
    }
    memcpy(c1, encoded_u, c1_len);
    free(encoded_u);
    matrix_kyber_free(c1_mat);

    size_t c2_len = 32 * kem->dv;
    uint8_t *c2 = malloc(c2_len);
    if (c2 == NULL) {
        free(c1);
        matrix_kyber_free(t_hat);
        matrix_kyber_free(A_hat_T);
        matrix_kyber_free(y);
        matrix_kyber_free(e1);
        matrix_kyber_free(y_hat);
        matrix_kyber_free(u_add);
        polynomial_kyber_free(v_plus_mu);
        polynomial_kyber_free(mu);
        return -1;
    }
    /* c2 = Encode(Compress(v, dv), dv) */
    polynomial_kyber_compress(v_plus_mu, kem->dv);
    if (polynomial_kyber_encode(v_plus_mu, kem->dv, c2) != 0) {
        free(c1);
        free(c2);
        matrix_kyber_free(t_hat);
        matrix_kyber_free(A_hat_T);
        matrix_kyber_free(y);
        matrix_kyber_free(e1);
        matrix_kyber_free(y_hat);
        matrix_kyber_free(u_add);
        polynomial_kyber_free(v_plus_mu);
        polynomial_kyber_free(mu);
        return -1;
    }

    *c_len = c1_len + c2_len;
    *c = malloc(*c_len);
    if (*c == NULL) {
        free(c1);
        free(c2);
        matrix_kyber_free(t_hat);
        matrix_kyber_free(A_hat_T);
        matrix_kyber_free(y);
        matrix_kyber_free(e1);
        matrix_kyber_free(y_hat);
        matrix_kyber_free(u_add);
        polynomial_kyber_free(v_plus_mu);
        polynomial_kyber_free(mu);
        return -1;
    }
    memcpy(*c, c1, c1_len);
    memcpy(*c + c1_len, c2, c2_len);
    free(c1);
    free(c2);

    matrix_kyber_free(t_hat);
    matrix_kyber_free(A_hat_T);
    matrix_kyber_free(y);
    matrix_kyber_free(e1);
    matrix_kyber_free(y_hat);
    matrix_kyber_free(u_add);
    polynomial_kyber_free(v_plus_mu);
    polynomial_kyber_free(mu);
    return 0;
}

int ml_kem_encaps_internal(ml_kem_t *kem,
                           const uint8_t *ek,
                           size_t ek_len,
                           const uint8_t m[32],
                           uint8_t K[ML_KEM_SHARED_KEY_SIZE],
                           uint8_t **c,
                           size_t *c_len) {
    if (kem == NULL || !kem->initialized || ek == NULL || m == NULL ||
        K == NULL || c == NULL || c_len == NULL) {
        return -1;
    }

    /* (K, r) = G(m || H(ek)) per Algorithm 17 (FIPS 203) */
    uint8_t g_in[64];
    uint8_t g_out[64];
    memcpy(g_in, m, 32);
    if (ml_kem_H(ek, ek_len, g_in + 32) != 0) {
        return -1;
    }
    if (ml_kem_G(g_in, 64, g_out) != 0) {
        return -1;
    }

    /* The type and modulus checks on ek happen inside k_pke_encrypt */
    if (ml_kem_k_pke_encrypt(kem, ek, ek_len, m, g_out + 32, c, c_len) != 0) {
        return -1;
    }

    memcpy(K, g_out, 32);
    return 0;
}

int ml_kem_encaps(ml_kem_t *kem,
                  const uint8_t *ek,
                  size_t ek_len,
                  uint8_t K[ML_KEM_SHARED_KEY_SIZE],
                  uint8_t **c,
                  size_t *c_len) {
    if (kem == NULL || !kem->initialized) {
        return -1;
    }

    uint8_t m[32];
    if (ml_kem_random_bytes(kem, m, sizeof(m)) != 0) {
        return -1;
    }

    return ml_kem_encaps_internal(kem, ek, ek_len, m, K, c, c_len);
}

int ml_kem_decaps(ml_kem_t *kem,
                  const uint8_t *dk,
                  size_t dk_len,
                  const uint8_t *c,
                  size_t c_len,
                  uint8_t K[32]) {
    if (kem == NULL || !kem->initialized || dk == NULL || c == NULL || K == NULL) {
        return -1;
    }

    size_t dk_pke_len = 384 * kem->k;
    size_t ek_len = 384 * kem->k + 32;
    size_t expected_len = dk_pke_len + ek_len + 32 + 32;
    if (dk_len != expected_len) {
        return -1;
    }

    const uint8_t *dk_pke = dk;
    const uint8_t *ek_pke = dk + dk_pke_len;
    const uint8_t *h = ek_pke + ek_len;
    const uint8_t *z = h + 32;

    uint8_t expected_h[32];
    if (ml_kem_H(ek_pke, ek_len, expected_h) != 0) {
        return -1;
    }
    if (memcmp(expected_h, h, 32) != 0) {
        return -1;
    }

    size_t c1_len = kem->k * 32 * kem->du;
    size_t c2_len = 32 * kem->dv;
    if (c_len != c1_len + c2_len) {
        return -1;
    }

    matrix_kyber_t *s_hat = NULL;
    if (ml_kem_decode_vector(&s_hat, kem, dk_pke, dk_pke_len, 12, true) != 0) {
        return -1;
    }

    matrix_kyber_t *u = NULL;
    if (ml_kem_decode_vector(&u, kem, c, c1_len, kem->du, false) != 0) {
        matrix_kyber_free(s_hat);
        return -1;
    }
    matrix_kyber_decompress(u, kem->du);

    polynomial_kyber_t *v_poly = polynomial_kyber_decode(&kem->module.ring,
                                                         c + c1_len,
                                                         c2_len,
                                                         kem->dv,
                                                         false);
    if (v_poly == NULL) {
        matrix_kyber_free(s_hat);
        matrix_kyber_free(u);
        return -1;
    }
    polynomial_kyber_decompress(v_poly, kem->dv);

    matrix_kyber_t *u_hat = matrix_kyber_to_ntt(u);
    if (u_hat == NULL) {
        matrix_kyber_free(s_hat);
        matrix_kyber_free(u);
        polynomial_kyber_free(v_poly);
        return -1;
    }

    polynomial_kyber_t *st_u = matrix_kyber_dot(u_hat, s_hat);
    if (st_u == NULL) {
        matrix_kyber_free(s_hat);
        matrix_kyber_free(u);
        matrix_kyber_free(u_hat);
        polynomial_kyber_free(v_poly);
        return -1;
    }

    polynomial_kyber_t *st_u_std = polynomial_kyber_from_ntt(st_u);
    polynomial_kyber_free(st_u);
    if (st_u_std == NULL) {
        matrix_kyber_free(s_hat);
        matrix_kyber_free(u);
        matrix_kyber_free(u_hat);
        polynomial_kyber_free(v_poly);
        return -1;
    }

    polynomial_kyber_t *v_minus = polynomial_kyber_sub(v_poly, st_u_std);
    polynomial_kyber_free(st_u_std);
    polynomial_kyber_free(v_poly);
    if (v_minus == NULL) {
        matrix_kyber_free(s_hat);
        matrix_kyber_free(u);
        matrix_kyber_free(u_hat);
        return -1;
    }

    /* m' = Encode(Compress(w, 1), 1) */
    uint8_t m_prime[32];
    polynomial_kyber_compress(v_minus, 1);
    int rc = polynomial_kyber_encode(v_minus, 1, m_prime);
    polynomial_kyber_free(v_minus);
    matrix_kyber_free(s_hat);
    matrix_kyber_free(u);
    matrix_kyber_free(u_hat);
    if (rc != 0) {
        return -1;
    }

    /* (K', r') = G(m' || h), K_bar = J(z || c) per Algorithm 18 */
    uint8_t g_in[64];
    uint8_t g_out[64];
    memcpy(g_in, m_prime, 32);
    memcpy(g_in + 32, h, 32);
    if (ml_kem_G(g_in, 64, g_out) != 0) {
        return -1;
    }

    uint8_t *j_in = malloc(32 + c_len);
    if (j_in == NULL) {
        return -1;
    }
    memcpy(j_in, z, 32);
    memcpy(j_in + 32, c, c_len);
    uint8_t k_bar[32];
    rc = ml_kem_J(j_in, 32 + c_len, k_bar);
    free(j_in);
    if (rc != 0) {
        return -1;
    }

    /* Re-encrypt the recovered message; the ek comes from dk so the
     * type/modulus checks can never fail here */
    uint8_t *c_prime = NULL;
    size_t c_prime_len = 0;
    if (ml_kem_k_pke_encrypt(kem, ek_pke, ek_len, m_prime, g_out + 32,
                             &c_prime, &c_prime_len) != 0) {
        return -1;
    }
    if (c_prime_len != c_len) {
        free(c_prime);
        return -1;
    }

    /* Constant-time select: K' if c == c', otherwise the implicit
     * rejection key K_bar */
    uint8_t diff = 0;
    for (size_t i = 0; i < c_len; i++) {
        diff |= c[i] ^ c_prime[i];
    }
    free(c_prime);
    uint8_t mask = (uint8_t)((-(uint16_t)diff) >> 8); /* 0xFF iff diff != 0 */
    for (int i = 0; i < 32; i++) {
        K[i] = g_out[i] ^ (mask & (g_out[i] ^ k_bar[i]));
    }

    return 0;
}
