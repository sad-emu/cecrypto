#include "cecrypto/ml_kem.h"
#include "cecrypto/pkcs.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_hex(const char *label, const uint8_t *data, size_t len) {
    printf("%s: ", label);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

int main(void) {
    printf("CECrypto ML-KEM Example\n");
    printf("=======================\n\n");

    ml_kem_t kem;
    if (ml_kem_init_768(&kem) != 0) {
        fprintf(stderr, "init failed\n");
        return 1;
    }
    printf("Using %s\n\n", kem.name);

    /* Alice generates a keypair */
    uint8_t *ek = NULL, *dk = NULL;
    size_t ek_len = 0, dk_len = 0;
    if (ml_kem_keygen(&kem, &ek, &ek_len, &dk, &dk_len) != 0) {
        fprintf(stderr, "keygen failed\n");
        ml_kem_free(&kem);
        return 1;
    }
    printf("Generated keypair: ek %zu bytes, dk %zu bytes\n", ek_len, dk_len);

    /* Bob encapsulates a shared secret against Alice's public key */
    uint8_t bob_key[ML_KEM_SHARED_KEY_SIZE];
    uint8_t *ct = NULL;
    size_t ct_len = 0;
    if (ml_kem_encaps(&kem, ek, ek_len, bob_key, &ct, &ct_len) != 0) {
        fprintf(stderr, "encaps failed\n");
        free(ek);
        free(dk);
        ml_kem_free(&kem);
        return 1;
    }
    printf("Encapsulated: ciphertext %zu bytes\n", ct_len);

    /* Alice decapsulates */
    uint8_t alice_key[ML_KEM_SHARED_KEY_SIZE];
    if (ml_kem_decaps(&kem, dk, dk_len, ct, ct_len, alice_key) != 0) {
        fprintf(stderr, "decaps failed\n");
        free(ek);
        free(dk);
        free(ct);
        ml_kem_free(&kem);
        return 1;
    }

    print_hex("Bob's shared key  ", bob_key, 32);
    print_hex("Alice's shared key", alice_key, 32);
    printf("Keys %s\n\n", memcmp(bob_key, alice_key, 32) == 0 ? "match!" : "DO NOT MATCH");

    /* Export the public key as PEM (readable by the python ecrypto tools) */
    size_t pem_len;
    uint8_t *pem = ml_kem_ek_to_pem(&kem, ek, &pem_len);
    if (pem != NULL) {
        printf("%.*s", (int)(pem_len < 200 ? pem_len : 200), (const char*)pem);
        printf("...\n");
        free(pem);
    }

    free(ek);
    free(dk);
    free(ct);
    ml_kem_free(&kem);
    return 0;
}
