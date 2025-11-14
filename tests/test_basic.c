#include "cecrypto/cecrypto.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>

int main(void) {
    printf("Running basic tests...\n");
    
    // Test initialization
    int result = cecrypto_init();
    assert(result == 0 && "cecrypto_init should return 0");
    printf("✓ Initialization test passed\n");
    
    // Test version string
    const char* version = cecrypto_version();
    assert(version != NULL && "Version string should not be NULL");
    assert(strlen(version) > 0 && "Version string should not be empty");
    printf("✓ Version test passed (version: %s)\n", version);
    
    // Test cleanup
    cecrypto_cleanup();
    printf("✓ Cleanup test passed\n");
    
    printf("\nAll tests passed!\n");
    return 0;
}
