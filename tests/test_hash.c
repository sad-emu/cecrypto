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

/* Known-answer vectors generated with python hashlib (the primitives
 * used by the ecrypto reference implementation). These catch subtle
 * permutation bugs that length/reproducibility checks cannot. */

static void hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    for (size_t i = 0; i < out_len; i++) {
        unsigned value;
        sscanf(hex + 2 * i, "%2x", &value);
        out[i] = (uint8_t)value;
    }
}

static void assert_hex_equal(const uint8_t *actual, const char *expected_hex, size_t len) {
    uint8_t expected[256];
    assert(len <= sizeof(expected));
    hex_to_bytes(expected_hex, expected, len);
    assert(memcmp(actual, expected, len) == 0);
}

void test_sha3_256_vectors() {
    TEST("SHA3-256 known-answer vectors");
    uint8_t digest[32];
    sha3_256((const uint8_t*)"", 0, digest);
    assert_hex_equal(digest,
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a", 32);
    sha3_256((const uint8_t*)"abc", 3, digest);
    assert_hex_equal(digest,
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", 32);
    PASS();
}

void test_sha3_512_vectors() {
    TEST("SHA3-512 known-answer vectors");
    uint8_t digest[64];
    sha3_512((const uint8_t*)"abc", 3, digest);
    assert_hex_equal(digest,
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
        "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0", 64);
    PASS();
}

void test_shake_vectors() {
    TEST("SHAKE128/256 known-answer vectors");
    uint8_t out128[32];
    shake_128((const uint8_t*)"abc", 3, out128, 32);
    assert_hex_equal(out128,
        "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8", 32);

    uint8_t out256[64];
    shake_256((const uint8_t*)"abc", 3, out256, 64);
    assert_hex_equal(out256,
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4", 64);
    PASS();
}

/* Multi-block absorb (512 bytes input) and multi-block squeeze (200 bytes) */
void test_multi_block() {
    TEST("multi-block absorb and squeeze");

    uint8_t input[512];
    for (int i = 0; i < 512; i++) {
        input[i] = (uint8_t)i;
    }

    uint8_t digest[32];
    sha3_256(input, 512, digest);
    assert_hex_equal(digest,
        "d4728ea5e9f3819f2b4760151a8f802dbe9f941fd6fb59b3715892436555772a", 32);

    uint8_t out[200];
    shake_128(input, 512, out, 200);
    assert_hex_equal(out,
        "8890ed204d2289e172e9ae68481823770820908060a4df3351a3f184ebb6dd0f"
        "9d231560680f2c658ac48497adb5a4839936a3165516fa5e13bf8a15babc141f"
        "864500e3013ed50904be703d8176b3fa9c41c86a2938dab6e6e5872a2ce378c2"
        "78cec5e32690877e77ffd415530238bc4205db89221d6ea9598bf5530a38fac2"
        "3d5611333c68d04e45757a78a57f132c7a1bc7c338ed699079087f7ebd90e723"
        "7e0df69d9ea201effda1c54667daa8d5e30c1e334e23cf38ff9b5c6ca8ea36b9"
        "36b3f6ad27682387", 200);
    PASS();
}

int main(void) {
    printf("Running hash tests...\n\n");
    test_sha3_lengths();
    test_shake_properties();
    test_sha3_256_vectors();
    test_sha3_512_vectors();
    test_shake_vectors();
    test_multi_block();
    printf("\nAll hash tests passed!\n");
    return 0;
}
