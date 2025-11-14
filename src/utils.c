#include "cecrypto/utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>


void seed_random() {
    static int seeded = 0;
    if (seeded == 0) {
            // Use a secure random number generator
            FILE *urandom = fopen("/dev/urandom", "rb");
            if (urandom != NULL) {
                unsigned int seed;
                if (fread(&seed, sizeof(seed), 1, urandom) == 1) {
                    srand(seed);
                    seeded = 1;
                }
                fclose(urandom);
            
        } else {
            // Use the current time as a seed
            srand((unsigned int)time(NULL));
            seeded = 1;
        }
    }
}
