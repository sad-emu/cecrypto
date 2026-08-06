#include "cecrypto/hash.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>

#define TEST(name) do { printf("Testing %s... ", name); fflush(stdout);} while(0)
#define PASS() do { printf("PASSED\n"); } while(0)

void test_sha3_lengths() {
    TEST("sha3 output lengths");
    uint8_t out256[32];
    uint8_t out512[64];
    const uint8_t msg[] = "abc";
    assert(sha3_256(msg, 3, out256) == 0);
    assert(sha3_512(msg, 3, out512) == 0);
    /* ensure different outputs for same input */
    assert(memcmp(out256, out512, 32) != 0);
    PASS();
}

void test_shake_properties() {
    TEST("shake produce correct length and reproducible");
    uint8_t out1[64];
    uint8_t out2[64];
    const uint8_t msg[] = "hello shake";
    assert(shake_128(msg, sizeof(msg)-1, out1, sizeof(out1)) == 0);
    assert(shake_128(msg, sizeof(msg)-1, out2, sizeof(out2)) == 0);
    assert(memcmp(out1, out2, sizeof(out1)) == 0);
    /* Different output lengths should have same prefix */
    uint8_t prefix[32];
    assert(shake_128(msg, sizeof(msg)-1, prefix, sizeof(prefix)) == 0);
    assert(memcmp(prefix, out1, sizeof(prefix)) == 0);
    PASS();
}

int main(void) {
    printf("Running hash tests...\n\n");
    test_sha3_lengths();
    test_shake_properties();
    printf("\nAll hash tests passed!\n");
    return 0;
}
