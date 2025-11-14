#include "cecrypto/cecrypto.h"
#include <stdio.h>

int main(void) {
    printf("CECrypto Library Example\n");
    printf("========================\n\n");
    
    // Initialize the library
    if (cecrypto_init() != 0) {
        fprintf(stderr, "Failed to initialize cecrypto\n");
        return 1;
    }
    
    printf("Library initialized successfully\n");
    printf("Library version: %s\n", cecrypto_version());
    
    // Add your library usage examples here
    
    // Cleanup
    cecrypto_cleanup();
    printf("\nLibrary cleanup complete\n");
    
    return 0;
}
