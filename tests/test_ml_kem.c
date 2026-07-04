#include "cecrypto/ml_kem.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_ml_kem_round_trip(void) {
    ml_kem_t kem;
    assert(ml_kem_init(&kem, 2, 3, 3, 11, 5) == 0);
    assert(ml_kem_set_seed(&kem, 0x1234u) == 0);

    uint8_t *ek = NULL;
    size_t ek_len = 0;
    uint8_t *dk = NULL;
    size_t dk_len = 0;
    assert(ml_kem_keygen(&kem, &ek, &ek_len, &dk, &dk_len) == 0);
    assert(ek_len == ml_kem_ek_size(&kem));
    assert(dk_len == ml_kem_dk_size(&kem));

    uint8_t K_enc[32] = {0};
    uint8_t K_dec[32] = {0};
    uint8_t *ct = NULL;
    size_t ct_len = 0;
    assert(ml_kem_encaps(&kem, ek, ek_len, K_enc, &ct, &ct_len) == 0);
    assert(ct_len == ml_kem_ct_size(&kem));
    assert(ml_kem_decaps(&kem, dk, dk_len, ct, ct_len, K_dec) == 0);
    assert(memcmp(K_enc, K_dec, sizeof(K_enc)) == 0);

    free(ek);
    free(dk);
    free(ct);
    ml_kem_free(&kem);
}

int main(void) {
    printf("Running ML-KEM tests...\n");
    test_ml_kem_round_trip();
    printf("ML-KEM round-trip test passed\n");
    return 0;
}
