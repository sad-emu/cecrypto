#include "cecrypto/mlkem.h"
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

    const mlkem_params_t *params = &MLKEM_768;
    printf("Using %s\n\n", params->name);

    /* Alice generates a keypair */
    uint8_t ek[MLKEM_MAX_EK_SIZE];
    uint8_t dk[MLKEM_MAX_DK_SIZE];
    if (mlkem_keygen(params, ek, dk) != 0) {
        fprintf(stderr, "keygen failed\n");
        return 1;
    }
    printf("Generated keypair: ek %zu bytes, dk %zu bytes\n",
           mlkem_ek_size(params), mlkem_dk_size(params));

    /* Bob encapsulates a shared secret against Alice's public key */
    uint8_t bob_key[MLKEM_SHARED_KEY_SIZE];
    uint8_t ct[MLKEM_MAX_CT_SIZE];
    if (mlkem_encaps(params, ek, mlkem_ek_size(params), bob_key, ct) != 0) {
        fprintf(stderr, "encaps failed\n");
        return 1;
    }
    printf("Encapsulated: ciphertext %zu bytes\n", mlkem_ct_size(params));

    /* Alice decapsulates */
    uint8_t alice_key[MLKEM_SHARED_KEY_SIZE];
    if (mlkem_decaps(params, dk, mlkem_dk_size(params),
                     ct, mlkem_ct_size(params), alice_key) != 0) {
        fprintf(stderr, "decaps failed\n");
        return 1;
    }

    print_hex("Bob's shared key  ", bob_key, 32);
    print_hex("Alice's shared key", alice_key, 32);
    printf("Keys %s\n\n", memcmp(bob_key, alice_key, 32) == 0 ? "match!" : "DO NOT MATCH");

    /* Export the public key as PEM (readable by the python ecrypto tools) */
    size_t pem_len;
    uint8_t *pem = mlkem_ek_to_pem(params, ek, &pem_len);
    if (pem != NULL) {
        printf("%.*s", (int)(pem_len < 200 ? pem_len : 200), (const char*)pem);
        printf("...\n");
        free(pem);
    }

    return 0;
}
