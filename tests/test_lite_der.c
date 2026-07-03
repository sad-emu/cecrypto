#include "cecrypto/lite_der.h"
#include <stdio.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>

#define TEST(name) do { printf("Testing %s... ", name); fflush(stdout); } while(0)
#define PASS() do { printf("PASSED\n"); } while(0)

void test_pem_roundtrip() {
    TEST("PEM topem/unpem roundtrip");
    uint8_t der[] = {0x01,0x02,0x03,0x04,0x05};
    size_t pem_len;
    uint8_t* pem = lite_topem(der, sizeof(der), "PRIVATE KEY", &pem_len);
    assert(pem != NULL);
    printf("\nPEM (%zu bytes):\n%.*s\n", pem_len, (int)pem_len, pem);
    size_t out_len;
    uint8_t* decoded = lite_unpem(pem, pem_len, &out_len);
    printf("decoded len = %zu\n", out_len);
    assert(decoded != NULL);
    assert(out_len == sizeof(der));
    assert(memcmp(decoded, der, out_len) == 0);
    free(pem);
    free(decoded);
    PASS();
}

void test_integer_encode_parse() {
    TEST("Integer encode/parse");
    uint64_t val = 0x12345678ABCDEFULL;
    size_t enc_len;
    uint8_t* enc = lite_encode_integer(val, &enc_len);
    assert(enc != NULL);
    uint64_t got;
    const uint8_t* rem;
    size_t rem_len;
    int r = lite_remove_integer_value(enc, enc_len, &got, &rem, &rem_len);
    assert(r == 0);
    assert(got == val);
    free(enc);
    PASS();
}

void test_bitstring_encode_parse() {
    TEST("Bitstring encode/parse");
    uint8_t data[] = {0xAA,0xBB,0xCC};
    size_t enc_len;
    uint8_t* enc = lite_encode_bitstring(data, sizeof(data), -1, &enc_len);
    assert(enc != NULL);
    uint8_t* content;
    size_t content_len;
    const uint8_t* rem;
    size_t rem_len;
    int r = lite_remove_bitstring(enc, enc_len, -1, &content, &content_len, &rem, &rem_len);
    assert(r == 0);
    assert(content_len == sizeof(data));
    assert(memcmp(content, data, content_len) == 0);
    free(enc);
    free(content);
    PASS();
}

int main(void) {
    printf("Running lite DER tests...\n\n");
    test_pem_roundtrip();
    test_integer_encode_parse();
    test_bitstring_encode_parse();
    printf("\nAll lite DER tests passed!\n");
    return 0;
}
