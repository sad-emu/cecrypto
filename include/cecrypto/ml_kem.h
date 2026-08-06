#ifndef CECRYPTO_ML_KEM_H
#define CECRYPTO_ML_KEM_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "cecrypto/utils.h"
#include "cecrypto/module_kyber.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * ML-KEM (FIPS 203)
 *
 * Key and ciphertext encodings are byte-compatible with the python
 * ecrypto implementation (ecrypto/asyn/ml_kem/ml_kem.py).
 *
 * Sizes for a parameter set:
 *   ek:         384 * k + 32 bytes
 *   dk:         768 * k + 96 bytes
 *   ciphertext: 32 * (du * k + dv) bytes
 *   shared key: 32 bytes
 */

#define ML_KEM_SEED_SIZE 64          /* d || z */
#define ML_KEM_SHARED_KEY_SIZE 32

/* Largest sizes across the standard parameter sets (ML-KEM-1024),
 * for static buffer allocation */
#define ML_KEM_MAX_K 4
#define ML_KEM_MAX_EK_SIZE (384 * ML_KEM_MAX_K + 32)
#define ML_KEM_MAX_DK_SIZE (768 * ML_KEM_MAX_K + 96)
#define ML_KEM_MAX_CT_SIZE 1568

typedef enum {
    RANDOM_MODE_SYSTEM = 0,
    RANDOM_MODE_IOT = 1,
} random_mode_t;

typedef struct {
    random_mode_t mode;
    uint32_t seed;
} random_ctx_t;

typedef struct ml_kem_t ml_kem_t;

struct ml_kem_t {
    module_kyber_t module;
    random_ctx_t rng;
    const char *name;   /* e.g. "ML-KEM-768", NULL for custom parameters */
    size_t k;           /* Module rank */
    int eta_1;          /* CBD parameter for secret/error vectors */
    int eta_2;          /* CBD parameter for encryption noise */
    int du;             /* Ciphertext compression bits (vector part) */
    int dv;             /* Ciphertext compression bits (ring part) */
    uint8_t oid_last;   /* Last arc of OID 2.16.840.1.101.3.4.4.x, 0 if none */
    bool initialized;
};

/**
 * Initialise with custom lattice parameters (FIPS 203 table 2 for the
 * standard values). Keys with custom parameters cannot be serialized
 * to DER/PEM since they carry no OID.
 *
 * @return 0 on success, -1 on failure
 */
int ml_kem_init(ml_kem_t *kem,
                size_t k,
                int eta_1,
                int eta_2,
                int du,
                int dv);

/**
 * Initialise with a standard parameter set: ML-KEM-512 (about 128 bit
 * security), ML-KEM-768 (192 bit) or ML-KEM-1024 (256 bit).
 *
 * @return 0 on success, -1 on failure
 */
int ml_kem_init_512(ml_kem_t *kem);
int ml_kem_init_768(ml_kem_t *kem);
int ml_kem_init_1024(ml_kem_t *kem);

void ml_kem_free(ml_kem_t *kem);

/**
 * Switch the entropy source from the system RNG to a small seeded
 * generator (for deterministic testing / constrained targets).
 */
int ml_kem_set_seed(ml_kem_t *kem, uint32_t seed);

/* Encoded sizes for the configured parameters (0 if not initialized) */
size_t ml_kem_ek_size(const ml_kem_t *kem);
size_t ml_kem_dk_size(const ml_kem_t *kem);
size_t ml_kem_ct_size(const ml_kem_t *kem);

/**
 * Generate a fresh keypair (Algorithm 19)
 *
 * @param ek Output: malloc'd encapsulation key (caller frees)
 * @param ek_len Output: length of ek
 * @param dk Output: malloc'd decapsulation key (caller frees)
 * @param dk_len Output: length of dk
 * @return 0 on success, -1 on failure
 */
int ml_kem_keygen(ml_kem_t *kem,
                  uint8_t **ek,
                  size_t *ek_len,
                  uint8_t **dk,
                  size_t *dk_len);

/**
 * Derive a keypair from a 64-byte seed (d || z), following section 7.1
 * of FIPS 203. Deterministic.
 */
int ml_kem_key_derive(ml_kem_t *kem,
                      const uint8_t seed[ML_KEM_SEED_SIZE],
                      uint8_t **ek,
                      size_t *ek_len,
                      uint8_t **dk,
                      size_t *dk_len);

/**
 * Deterministic keypair generation from randomness d and z
 * (Algorithm 16). Exposed for known-answer testing.
 */
int ml_kem_keygen_internal(ml_kem_t *kem,
                           const uint8_t d[32],
                           const uint8_t z[32],
                           uint8_t **ek,
                           size_t *ek_len,
                           uint8_t **dk,
                           size_t *dk_len);

/**
 * Encapsulate: generate a shared key and its ciphertext (Algorithm 20)
 *
 * Validates the encapsulation key (type and modulus checks).
 *
 * @param ek Encapsulation key
 * @param ek_len Length of ek (must equal ml_kem_ek_size)
 * @param K Output 32-byte shared key
 * @param c Output: malloc'd ciphertext (caller frees)
 * @param c_len Output: length of c
 * @return 0 on success, -1 on failure (invalid key)
 */
int ml_kem_encaps(ml_kem_t *kem,
                  const uint8_t *ek,
                  size_t ek_len,
                  uint8_t K[ML_KEM_SHARED_KEY_SIZE],
                  uint8_t **c,
                  size_t *c_len);

/**
 * Deterministic encapsulation with caller-provided message m
 * (Algorithm 17). Exposed for known-answer testing.
 */
int ml_kem_encaps_internal(ml_kem_t *kem,
                           const uint8_t *ek,
                           size_t ek_len,
                           const uint8_t m[32],
                           uint8_t K[ML_KEM_SHARED_KEY_SIZE],
                           uint8_t **c,
                           size_t *c_len);

/**
 * Decapsulate: recover the shared key from a ciphertext (Algorithm 21)
 *
 * Validates lengths and the hash of the embedded encapsulation key.
 * On ciphertext mismatch the implicit-rejection key is returned, as
 * required by FIPS 203.
 *
 * @return 0 on success, -1 on failure (invalid key or ciphertext)
 */
int ml_kem_decaps(ml_kem_t *kem,
                  const uint8_t *dk,
                  size_t dk_len,
                  const uint8_t *c,
                  size_t c_len,
                  uint8_t K[ML_KEM_SHARED_KEY_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_ML_KEM_H */
