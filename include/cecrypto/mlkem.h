#ifndef CECRYPTO_MLKEM_H
#define CECRYPTO_MLKEM_H

#include <stdint.h>
#include <stddef.h>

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

#define MLKEM_SEED_SIZE 64          /* d || z */
#define MLKEM_SHARED_KEY_SIZE 32

/* Largest sizes across parameter sets (ML-KEM-1024), for static buffers */
#define MLKEM_MAX_K 4
#define MLKEM_MAX_EK_SIZE (384 * MLKEM_MAX_K + 32)
#define MLKEM_MAX_DK_SIZE (768 * MLKEM_MAX_K + 96)
#define MLKEM_MAX_CT_SIZE 1568

/**
 * ML-KEM parameter set (FIPS 203 table 2)
 */
typedef struct {
    const char *name;   /* e.g. "ML-KEM-768" */
    int k;              /* Module rank */
    int eta_1;          /* CBD parameter for secret/error vectors */
    int eta_2;          /* CBD parameter for encryption noise */
    int du;             /* Ciphertext compression bits (vector part) */
    int dv;             /* Ciphertext compression bits (ring part) */
    uint8_t oid_last;   /* Last arc of OID 2.16.840.1.101.3.4.4.x */
} mlkem_params_t;

extern const mlkem_params_t MLKEM_512;
extern const mlkem_params_t MLKEM_768;
extern const mlkem_params_t MLKEM_1024;

/* Encoded sizes for the given parameter set */
size_t mlkem_ek_size(const mlkem_params_t *params);
size_t mlkem_dk_size(const mlkem_params_t *params);
size_t mlkem_ct_size(const mlkem_params_t *params);

/**
 * Generate a fresh keypair using system randomness (Algorithm 19)
 *
 * @param params Parameter set
 * @param ek Output encapsulation key (mlkem_ek_size bytes)
 * @param dk Output decapsulation key (mlkem_dk_size bytes)
 * @return 0 on success, -1 on failure
 */
int mlkem_keygen(const mlkem_params_t *params, uint8_t *ek, uint8_t *dk);

/**
 * Derive a keypair from a 64-byte seed (d || z), following
 * section 7.1 of FIPS 203. Deterministic.
 *
 * @param params Parameter set
 * @param seed 64-byte seed
 * @param ek Output encapsulation key (mlkem_ek_size bytes)
 * @param dk Output decapsulation key (mlkem_dk_size bytes)
 * @return 0 on success, -1 on failure
 */
int mlkem_key_derive(const mlkem_params_t *params, const uint8_t seed[MLKEM_SEED_SIZE],
                     uint8_t *ek, uint8_t *dk);

/**
 * Deterministic keypair generation from randomness d and z (Algorithm 16)
 *
 * @param params Parameter set
 * @param d 32 bytes of randomness for the PKE keys
 * @param z 32 bytes of randomness for implicit rejection
 * @param ek Output encapsulation key (mlkem_ek_size bytes)
 * @param dk Output decapsulation key (mlkem_dk_size bytes)
 * @return 0 on success, -1 on failure
 */
int mlkem_keygen_internal(const mlkem_params_t *params,
                          const uint8_t d[32], const uint8_t z[32],
                          uint8_t *ek, uint8_t *dk);

/**
 * Encapsulate: generate a shared key and its ciphertext (Algorithm 20)
 *
 * Validates the encapsulation key (type and modulus checks).
 *
 * @param params Parameter set
 * @param ek Encapsulation key
 * @param ek_len Length of ek (must equal mlkem_ek_size)
 * @param key Output 32-byte shared key
 * @param ct Output ciphertext (mlkem_ct_size bytes)
 * @return 0 on success, -1 on failure (invalid key)
 */
int mlkem_encaps(const mlkem_params_t *params, const uint8_t *ek, size_t ek_len,
                 uint8_t key[MLKEM_SHARED_KEY_SIZE], uint8_t *ct);

/**
 * Deterministic encapsulation with caller-provided message m (Algorithm 17)
 * Used for testing against known-answer vectors.
 */
int mlkem_encaps_internal(const mlkem_params_t *params,
                          const uint8_t *ek, size_t ek_len,
                          const uint8_t m[32],
                          uint8_t key[MLKEM_SHARED_KEY_SIZE], uint8_t *ct);

/**
 * Decapsulate: recover the shared key from a ciphertext (Algorithm 21)
 *
 * Validates lengths and the hash of the embedded encapsulation key.
 * On ciphertext mismatch the implicit-rejection key is returned, as
 * required by FIPS 203.
 *
 * @param params Parameter set
 * @param dk Decapsulation key
 * @param dk_len Length of dk (must equal mlkem_dk_size)
 * @param ct Ciphertext
 * @param ct_len Length of ct (must equal mlkem_ct_size)
 * @param key Output 32-byte shared key
 * @return 0 on success, -1 on failure (invalid key or ciphertext length)
 */
int mlkem_decaps(const mlkem_params_t *params, const uint8_t *dk, size_t dk_len,
                 const uint8_t *ct, size_t ct_len,
                 uint8_t key[MLKEM_SHARED_KEY_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_MLKEM_H */
