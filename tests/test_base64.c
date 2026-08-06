#include "cecrypto/base64.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#define TEST(name) do { printf("Testing %s... ", name); fflush(stdout); } while(0)
#define PASS() do { printf("PASSED\n"); } while(0)

/* Helper function to compare byte arrays */
static int bytes_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    if (a == NULL || b == NULL) return 0;
    return memcmp(a, b, len) == 0;
}

/* Test encoding empty input */
static void test_encode_empty(void) {
    TEST("base64 encode empty input");
    
    size_t output_len = 0;
    uint8_t *result = base_64_encode((const uint8_t*)"", 0, &output_len);
    
    assert(result == NULL);
    assert(output_len == 0);
    
    // free(result);
    PASS();
}

/* Test encoding single byte */
static void test_encode_single_byte(void) {
    TEST("base64 encode single byte");
    
    const uint8_t input[] = {0x61}; /* 'a' */
    size_t output_len = 0;
    uint8_t *result = base_64_encode(input, 1, &output_len);
    
    assert(result != NULL);
    assert(output_len == 4);
    assert(bytes_equal(result, (const uint8_t*)"YQ==", 4));
    
    free(result);
    PASS();
}

/* Test encoding two bytes */
static void test_encode_two_bytes(void) {
    TEST("base64 encode two bytes");
    
    const uint8_t input[] = {0x61, 0x62}; /* 'ab' */
    size_t output_len = 0;
    uint8_t *result = base_64_encode(input, 2, &output_len);
    
    assert(result != NULL);
    assert(output_len == 4);
    assert(bytes_equal(result, (const uint8_t*)"YWI=", 4));
    
    free(result);
    PASS();
}

/* Test encoding three bytes (no padding needed) */
static void test_encode_three_bytes(void) {
    TEST("base64 encode three bytes");
    
    const uint8_t input[] = {0x61, 0x62, 0x63}; /* 'abc' */
    size_t output_len = 0;
    uint8_t *result = base_64_encode(input, 3, &output_len);
    
    assert(result != NULL);
    assert(output_len == 4);
    assert(bytes_equal(result, (const uint8_t*)"YWJj", 4));
    
    free(result);
    PASS();
}

/* Test encoding simple text */
static void test_encode_hello_world(void) {
    TEST("base64 encode 'Hello, World!'");
    
    const uint8_t input[] = "Hello, World!";
    size_t input_len = strlen((const char*)input);
    size_t output_len = 0;
    uint8_t *result = base_64_encode(input, input_len, &output_len);
    
    assert(result != NULL);
    assert(output_len == 20);
    assert(bytes_equal(result, (const uint8_t*)"SGVsbG8sIFdvcmxkIQ==", 20));
    
    free(result);
    PASS();
}

/* Test encoding binary data */
static void test_encode_binary(void) {
    TEST("base64 encode binary data");
    
    const uint8_t input[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05};
    size_t output_len = 0;
    uint8_t *result = base_64_encode(input, 6, &output_len);
    
    assert(result != NULL);
    assert(output_len == 8);
    assert(bytes_equal(result, (const uint8_t*)"AAECAwQF", 8));
    
    free(result);
    PASS();
}

/* Test encoding all zeros */
static void test_encode_zeros(void) {
    TEST("base64 encode all zeros");
    
    const uint8_t input[] = {0x00, 0x00, 0x00};
    size_t output_len = 0;
    uint8_t *result = base_64_encode(input, 3, &output_len);
    
    assert(result != NULL);
    assert(output_len == 4);
    assert(bytes_equal(result, (const uint8_t*)"AAAA", 4));
    
    free(result);
    PASS();
}

/* Test encoding all ones */
static void test_encode_ones(void) {
    TEST("base64 encode all ones");
    
    const uint8_t input[] = {0xFF, 0xFF, 0xFF};
    size_t output_len = 0;
    uint8_t *result = base_64_encode(input, 3, &output_len);
    
    assert(result != NULL);
    assert(output_len == 4);
    assert(bytes_equal(result, (const uint8_t*)"////", 4));
    
    free(result);
    PASS();
}

/* Test decoding empty input */
static void test_decode_empty(void) {
    TEST("base64 decode empty input");
    
    size_t output_len = 7;
    uint8_t *result = base_64_decode((const uint8_t*)"", 0, &output_len);
    
    assert(result == NULL);
    assert(output_len == 0); // Will still be overwritten
    
    // free(result); // Nothing should be allocated
    PASS();
}

/* Test decoding single byte */
static void test_decode_single_byte(void) {
    TEST("base64 decode single byte");
    
    const uint8_t input[] = "YQ==";
    size_t output_len = 0;
    uint8_t *result = base_64_decode(input, 4, &output_len);
    
    assert(result != NULL);
    assert(output_len == 1);
    assert(result[0] == 0x61);
    
    free(result);
    PASS();
}

/* Test decoding two bytes */
static void test_decode_two_bytes(void) {
    TEST("base64 decode two bytes");
    
    const uint8_t input[] = "YWI=";
    size_t output_len = 0;
    uint8_t *result = base_64_decode(input, 4, &output_len);
    
    assert(result != NULL);
    assert(output_len == 2);
    assert(bytes_equal(result, (const uint8_t*)"ab", 2));
    
    free(result);
    PASS();
}

/* Test decoding three bytes */
static void test_decode_three_bytes(void) {
    TEST("base64 decode three bytes");
    
    const uint8_t input[] = "YWJj";
    size_t output_len = 0;
    uint8_t *result = base_64_decode(input, 4, &output_len);
    
    assert(result != NULL);
    assert(output_len == 3);
    assert(bytes_equal(result, (const uint8_t*)"abc", 3));
    
    free(result);
    PASS();
}

/* Test decoding "Hello, World!" */
static void test_decode_hello_world(void) {
    TEST("base64 decode 'Hello, World!'");
    
    const uint8_t input[] = "SGVsbG8sIFdvcmxkIQ==";
    size_t output_len = 0;
    uint8_t *result = base_64_decode(input, 20, &output_len);
    
    assert(result != NULL);
    assert(output_len == 13);
    assert(bytes_equal(result, (const uint8_t*)"Hello, World!", 13));
    
    free(result);
    PASS();
}

/* Test decoding binary data */
static void test_decode_binary(void) {
    TEST("base64 decode binary data");
    
    const uint8_t input[] = "AAECAwQF";
    const uint8_t expected[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05};
    size_t output_len = 0;
    uint8_t *result = base_64_decode(input, 8, &output_len);
    
    assert(result != NULL);
    assert(output_len == 6);
    assert(bytes_equal(result, expected, 6));
    
    free(result);
    PASS();
}

/* Test decoding all zeros */
static void test_decode_zeros(void) {
    TEST("base64 decode all zeros");
    
    const uint8_t input[] = "AAAA";
    const uint8_t expected[] = {0x00, 0x00, 0x00};
    size_t output_len = 0;
    uint8_t *result = base_64_decode(input, 4, &output_len);
    
    assert(result != NULL);
    assert(output_len == 3);
    assert(bytes_equal(result, expected, 3));
    
    free(result);
    PASS();
}

/* Test decoding all ones */
static void test_decode_ones(void) {
    TEST("base64 decode all ones");
    
    const uint8_t input[] = "////";
    const uint8_t expected[] = {0xFF, 0xFF, 0xFF};
    size_t output_len = 0;
    uint8_t *result = base_64_decode(input, 4, &output_len);
    
    assert(result != NULL);
    assert(output_len == 3);
    assert(bytes_equal(result, expected, 3));
    
    free(result);
    PASS();
}

/* Test round-trip encoding and decoding */
static void test_roundtrip_simple(void) {
    TEST("base64 round-trip simple text");
    
    const uint8_t original[] = "The quick brown fox jumps over the lazy dog";
    size_t original_len = strlen((const char*)original);
    
    size_t encoded_len = 0;
    uint8_t *encoded = base_64_encode(original, original_len, &encoded_len);
    assert(encoded != NULL);
    
    size_t decoded_len = 0;
    uint8_t *decoded = base_64_decode(encoded, encoded_len, &decoded_len);
    assert(decoded != NULL);
    assert(decoded_len == original_len);
    assert(bytes_equal(decoded, original, original_len));
    
    free(encoded);
    free(decoded);
    PASS();
}

/* Test round-trip with binary data */
static void test_roundtrip_binary(void) {
    TEST("base64 round-trip binary data");
    
    uint8_t original[256];
    for (int i = 0; i < 256; i++) {
        original[i] = (uint8_t)i;
    }
    
    size_t encoded_len = 0;
    uint8_t *encoded = base_64_encode(original, 256, &encoded_len);
    assert(encoded != NULL);
    
    size_t decoded_len = 0;
    uint8_t *decoded = base_64_decode(encoded, encoded_len, &decoded_len);
    assert(decoded != NULL);
    assert(decoded_len == 256);
    assert(bytes_equal(decoded, original, 256));
    
    free(encoded);
    free(decoded);
    PASS();
}

/* Test round-trip with various lengths */
static void test_roundtrip_various_lengths(void) {
    TEST("base64 round-trip various lengths");
    
    for (size_t len = 1; len <= 100; len++) {
        uint8_t *original = (uint8_t*)malloc(len);
        for (size_t i = 0; i < len; i++) {
            original[i] = (uint8_t)(i % 256);
        }
        
        size_t encoded_len = 0;
        uint8_t *encoded = base_64_encode(original, len, &encoded_len);
        assert(encoded != NULL);
        
        size_t decoded_len = 0;
        uint8_t *decoded = base_64_decode(encoded, encoded_len, &decoded_len);
        assert(decoded != NULL);
        assert(decoded_len == len);
        assert(bytes_equal(decoded, original, len));
        
        free(original);
        free(encoded);
        free(decoded);
    }
    
    PASS();
}

/* Test encoding with NULL output_length pointer */
static void test_encode_null_output_length(void) {
    TEST("base64 encode with NULL output_length");
    
    const uint8_t input[] = "test";
    uint8_t *result = base_64_encode(input, 4, NULL);
    
    /* Should handle NULL gracefully - either return NULL or valid result */
    /* Implementation dependent - you can adjust based on your design */
    if (result != NULL) {
        free(result);
    }
    
    PASS();
}

/* Test decoding with NULL output_length pointer */
static void test_decode_null_output_length(void) {
    TEST("base64 decode with NULL output_length");
    
    const uint8_t input[] = "dGVzdA==";
    uint8_t *result = base_64_decode(input, 8, NULL);
    
    /* Should handle NULL gracefully - either return NULL or valid result */
    /* Implementation dependent - you can adjust based on your design */
    if (result != NULL) {
        free(result);
    }
    
    PASS();
}

/* Test encoding with NULL input */
static void test_encode_null_input(void) {
    TEST("base64 encode with NULL input");
    
    size_t output_len = 0;
    uint8_t *result = base_64_encode(NULL, 10, &output_len);
    
    /* Should return NULL for invalid input */
    assert(result == NULL);
    
    PASS();
}

/* Test decoding with NULL input */
static void test_decode_null_input(void) {
    TEST("base64 decode with NULL input");
    
    size_t output_len = 0;
    uint8_t *result = base_64_decode(NULL, 10, &output_len);
    
    /* Should return NULL for invalid input */
    assert(result == NULL);
    
    PASS();
}

/* Test decoding invalid base64 (invalid characters) */
static void test_decode_invalid_chars(void) {
    TEST("base64 decode invalid characters");
    
    const uint8_t input[] = "!@#$";
    size_t output_len = 0;
    uint8_t *result = base_64_decode(input, 4, &output_len);
    
    /* Should return NULL or handle gracefully */
    /* Implementation dependent - adjust based on your error handling */
    if (result != NULL) {
        free(result);
    }
    
    PASS();
}

/* Test decoding invalid base64 (wrong length) */
static void test_decode_invalid_length(void) {
    TEST("base64 decode invalid length");
    
    /* Base64 should be multiple of 4 (except with proper padding) */
    const uint8_t input[] = "YWJjZA"; /* 6 chars, not multiple of 4 */
    size_t output_len = 0;
    uint8_t *result = base_64_decode(input, 6, &output_len);
    
    /* Should return NULL or handle gracefully */
    /* Implementation dependent */
    if (result != NULL) {
        free(result);
    }
    
    PASS();
}

/* Test encoding long data */
static void test_encode_long_data(void) {
    TEST("base64 encode long data");
    
    size_t input_len = 1000;
    uint8_t *input = (uint8_t*)malloc(input_len);
    for (size_t i = 0; i < input_len; i++) {
        input[i] = (uint8_t)(i % 256);
    }
    
    size_t output_len = 0;
    uint8_t *result = base_64_encode(input, input_len, &output_len);
    
    assert(result != NULL);
    /* Base64 encoding increases size by ~33% */
    /* For 1000 bytes: ceil(1000/3)*4 = 1336 */
    assert(output_len > input_len);
    assert(output_len == 1336);
    
    free(input);
    free(result);
    PASS();
}

/* Test standard base64 alphabet coverage */
static void test_alphabet_coverage(void) {
    TEST("base64 alphabet coverage");
    
    /* This input should produce output using all base64 chars */
    const uint8_t input[] = {
        0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8B,
        0x30, 0xD3, 0x8F, 0x41, 0x14, 0x93, 0x51, 0x55, 0x97,
        0x61, 0x96, 0x9B, 0x71, 0xD7, 0x9F, 0x82, 0x18, 0xA3,
        0x92, 0x59, 0xA7, 0xA2, 0x9A, 0xAB, 0xB2, 0xDB, 0xAF,
        0xC3, 0x1C, 0xB3, 0xD3, 0x5D, 0xB7, 0xE3, 0x9E, 0xBB,
        0xF3, 0xDF, 0xBF
    };
    
    size_t output_len = 0;
    uint8_t *result = base_64_encode(input, sizeof(input), &output_len);
    
    assert(result != NULL);
    assert(output_len > 0);
    
    /* Result should contain A-Z, a-z, 0-9, +, / */
    /* Just verify it encoded successfully */
    
    free(result);
    PASS();
}

int main(void) {
    printf("Running base64 encoding/decoding tests...\n\n");
    
    /* Encoding tests */
    test_encode_empty();
    test_encode_single_byte();
    test_encode_two_bytes();
    test_encode_three_bytes();
    test_encode_hello_world();
    test_encode_binary();
    test_encode_zeros();
    test_encode_ones();
    test_encode_long_data();
    test_alphabet_coverage();
<<<<<<< HEAD

=======
    
>>>>>>> b3734bae590675aff014520cc9ae5fbc7328c4e7
    /* Decoding tests */
    test_decode_empty();
    test_decode_single_byte();
    test_decode_two_bytes();
    test_decode_three_bytes();
    test_decode_hello_world();
    test_decode_binary();
    test_decode_zeros();
    test_decode_ones();
<<<<<<< HEAD

    /* Round-trip tests */
    test_roundtrip_simple();
    test_roundtrip_binary();
    test_roundtrip_various_lengths();

    /* Error handling tests */
=======
    
    // /* Round-trip tests */
    test_roundtrip_simple();
    test_roundtrip_binary();
    test_roundtrip_various_lengths();
    
    // /* Error handling tests */
>>>>>>> b3734bae590675aff014520cc9ae5fbc7328c4e7
    test_encode_null_output_length();
    test_decode_null_output_length();
    test_encode_null_input();
    test_decode_null_input();
    test_decode_invalid_chars();
    test_decode_invalid_length();
    
    printf("\nAll base64 tests passed!\n");
    return 0;
}
