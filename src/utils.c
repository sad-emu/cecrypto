#include "cecrypto/utils.h"
#include <sys/random.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>



int get_random_bytes(uint8_t *out, size_t len) {
    if (out == NULL) {
        return -1;
    }

    size_t offset = 0;
    while (offset < len) {
        ssize_t ret = getrandom(out + offset, len - offset, 0);
        if (ret < 0) {
            perror("getrandom failed");
            return -1;
        }
        offset += (size_t)ret;
    }
    return 0;
}

uint32_t get_rand_uint() {
    uint32_t x;
    if (getrandom(&x, sizeof(x), GRND_RANDOM) != sizeof(x)) {
        perror("getrandom failed");
        exit(EXIT_FAILURE);
    }
    return x;
}

void get_rand_bytes(uint8_t *buf, size_t len) {
    size_t filled = 0;
    while (filled < len) {
        ssize_t got = getrandom(buf + filled, len - filled, GRND_RANDOM);
        if (got < 0) {
            perror("getrandom failed");
            exit(EXIT_FAILURE);
        }
        filled += (size_t)got;
    }
}