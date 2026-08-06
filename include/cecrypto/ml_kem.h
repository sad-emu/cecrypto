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
    size_t k;
    int eta_1;
    int eta_2;
    int du;
    int dv;
    bool initialized;
};

int ml_kem_init(ml_kem_t *kem,
                size_t k,
                int eta_1,
                int eta_2,
                int du,
                int dv);
void ml_kem_free(ml_kem_t *kem);

int ml_kem_set_seed(ml_kem_t *kem, uint32_t seed);

size_t ml_kem_ek_size(const ml_kem_t *kem);
size_t ml_kem_dk_size(const ml_kem_t *kem);
size_t ml_kem_ct_size(const ml_kem_t *kem);

int ml_kem_keygen(ml_kem_t *kem,
                  uint8_t **ek,
                  size_t *ek_len,
                  uint8_t **dk,
                  size_t *dk_len);

int ml_kem_key_derive(ml_kem_t *kem,
                      const uint8_t seed[64],
                      uint8_t **ek,
                      size_t *ek_len,
                      uint8_t **dk,
                      size_t *dk_len);

int ml_kem_encaps(ml_kem_t *kem,
                  const uint8_t *ek,
                  size_t ek_len,
                  uint8_t K[32],
                  uint8_t **c,
                  size_t *c_len);

int ml_kem_decaps(ml_kem_t *kem,
                  const uint8_t *dk,
                  size_t dk_len,
                  const uint8_t *c,
                  size_t c_len,
                  uint8_t K[32]);

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_ML_KEM_H */
