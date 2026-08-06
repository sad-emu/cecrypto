#ifndef CECRYPTO_PKCS_H
#define CECRYPTO_PKCS_H

#include "cecrypto/ml_kem.h"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Import and export of ML-KEM keys to PKCS #8 and SPKI formats,
 * compatible with ecrypto/asyn/ml_kem/pkcs.py.
 *
 * Encapsulation keys use the SubjectPublicKeyInfo structure (as in
 * X.509 certificates); decapsulation keys use PKCS #8 with the
 * seed / expandedKey / both choice from draft-ietf-lamps-kyber-certificates.
 *
 * Only kems initialised with a standard parameter set
 * (ml_kem_init_512/768/1024) can be serialized: the OID identifies
 * the parameter set in the encoding. Parsers initialise the caller's
 * ml_kem_t from that OID (free with ml_kem_free when done).
 */

/**
 * Content of a serialized decapsulation key
 */
typedef enum {
    ML_KEM_DK_FORM_AUTO = 0,  /* Pick based on what is provided (both > expanded > seed) */
    ML_KEM_DK_FORM_SEED,      /* 64-byte seed only */
    ML_KEM_DK_FORM_EXPANDED,  /* Expanded decapsulation key only */
    ML_KEM_DK_FORM_BOTH,      /* Seed and expanded key */
} ml_kem_dk_form_t;

/**
 * Encode an encapsulation key as a SPKI DER structure.
 *
 * @param kem Initialised kem with a standard parameter set
 * @param ek Encapsulation key (ml_kem_ek_size bytes)
 * @param out_len Output: length of the returned buffer
 * @return malloc'd DER bytes, or NULL on failure (must be freed)
 */
uint8_t* ml_kem_ek_to_der(const ml_kem_t *kem, const uint8_t *ek, size_t *out_len);

/**
 * Encode an encapsulation key as a SPKI PEM structure ("PUBLIC KEY").
 *
 * @return malloc'd NUL-terminated PEM text, or NULL on failure (must be freed)
 */
uint8_t* ml_kem_ek_to_pem(const ml_kem_t *kem, const uint8_t *ek, size_t *out_len);

/**
 * Extract an encapsulation key from SPKI DER encoding.
 *
 * @param der DER bytes
 * @param der_len Length of der
 * @param kem Output: initialised with the parameter set from the OID
 * @param ek Output buffer of at least ML_KEM_MAX_EK_SIZE bytes
 * @param ek_len Output: actual key length
 * @return 0 on success, -1 on parse failure
 */
int ml_kem_ek_from_der(const uint8_t *der, size_t der_len,
                       ml_kem_t *kem, uint8_t *ek, size_t *ek_len);

/**
 * Extract an encapsulation key from SPKI PEM encoding.
 */
int ml_kem_ek_from_pem(const uint8_t *pem, size_t pem_len,
                       ml_kem_t *kem, uint8_t *ek, size_t *ek_len);

/**
 * Encode a decapsulation key (and/or its seed) as a PKCS #8 DER structure.
 *
 * At least one of dk and seed must be provided (non-NULL); forms that
 * include content not provided fail, except that the expanded key is
 * derived from the seed when needed.
 *
 * @param kem Initialised kem with a standard parameter set
 * @param dk Decapsulation key (ml_kem_dk_size bytes), or NULL
 * @param seed 64-byte seed, or NULL
 * @param form Which content to serialize
 * @param out_len Output: length of the returned buffer
 * @return malloc'd DER bytes, or NULL on failure (must be freed)
 */
uint8_t* ml_kem_dk_to_der(ml_kem_t *kem, const uint8_t *dk,
                          const uint8_t *seed, ml_kem_dk_form_t form, size_t *out_len);

/**
 * Encode a decapsulation key as a PKCS #8 PEM structure ("PRIVATE KEY").
 */
uint8_t* ml_kem_dk_to_pem(ml_kem_t *kem, const uint8_t *dk,
                          const uint8_t *seed, ml_kem_dk_form_t form, size_t *out_len);

/**
 * Extract keys from a PKCS #8 DER encoding.
 *
 * Mirrors dk_from_der in pkcs.py: always recovers the expanded
 * decapsulation key and the encapsulation key (deriving them from the
 * seed if only the seed was stored).
 *
 * @param der DER bytes
 * @param der_len Length of der
 * @param kem Output: initialised with the parameter set from the OID
 * @param dk Output buffer of at least ML_KEM_MAX_DK_SIZE bytes
 * @param dk_len Output: actual decapsulation key length
 * @param seed Output buffer of 64 bytes
 * @param has_seed Output: whether the encoding contained a seed
 * @param ek Output buffer of at least ML_KEM_MAX_EK_SIZE bytes
 * @param ek_len Output: actual encapsulation key length
 * @return 0 on success, -1 on parse failure
 */
int ml_kem_dk_from_der(const uint8_t *der, size_t der_len,
                       ml_kem_t *kem,
                       uint8_t *dk, size_t *dk_len,
                       uint8_t *seed, bool *has_seed,
                       uint8_t *ek, size_t *ek_len);

/**
 * Extract keys from a PKCS #8 PEM encoding.
 */
int ml_kem_dk_from_pem(const uint8_t *pem, size_t pem_len,
                       ml_kem_t *kem,
                       uint8_t *dk, size_t *dk_len,
                       uint8_t *seed, bool *has_seed,
                       uint8_t *ek, size_t *ek_len);

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_PKCS_H */
