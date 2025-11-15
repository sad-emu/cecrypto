#include "cecrypto/utils.h"
#include <sys/random.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

int32_t get_rand_int() {
    int32_t x;
    if (getrandom(&x, sizeof(x), GRND_RANDOM) != sizeof(x)) {
        perror("getrandom failed");
        exit(EXIT_FAILURE);
    }
    return x;
}

uint32_t get_rand_uint() {
    uint32_t x;
    if (getrandom(&x, sizeof(x), GRND_RANDOM) != sizeof(x)) {
        perror("getrandom failed");
        exit(EXIT_FAILURE);
    }
    return x;
}