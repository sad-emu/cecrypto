#include "cecrypto/cecrypto.h"
#include <stdio.h>

int cecrypto_init(void) {
    /* Initialize library resources here */
    return 0;
}

void cecrypto_cleanup(void) {
    /* Cleanup library resources here */
}

const char* cecrypto_version(void) {
    static char version[32];
    snprintf(version, sizeof(version), "%d.%d.%d",
             CECRYPTO_VERSION_MAJOR,
             CECRYPTO_VERSION_MINOR,
             CECRYPTO_VERSION_PATCH);
    return version;
}
