#include "cecrypto/base64.h"
#include <stdlib.h>

static const char base64_chars[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789+/";

uint8_t* base_64_encode(const uint8_t* input, size_t length, size_t* output_length) {
    if (input == NULL || output_length == NULL) {
        return NULL;
    }

    /* Every group of 3 input bytes (rounded up) becomes 4 output chars */
    size_t encoded_len = ((length + 2) / 3) * 4;
    uint8_t* output = malloc(encoded_len + 1);
    if (output == NULL) {
        return NULL;
    }

    size_t out_pos = 0;
    size_t i = 0;
    while (i + 3 <= length) {
        uint32_t group = ((uint32_t)input[i] << 16) |
                         ((uint32_t)input[i + 1] << 8) |
                         (uint32_t)input[i + 2];
        output[out_pos++] = base64_chars[(group >> 18) & 0x3F];
        output[out_pos++] = base64_chars[(group >> 12) & 0x3F];
        output[out_pos++] = base64_chars[(group >> 6) & 0x3F];
        output[out_pos++] = base64_chars[group & 0x3F];
        i += 3;
    }

    size_t remaining = length - i;
    if (remaining == 1) {
        uint32_t group = (uint32_t)input[i] << 16;
        output[out_pos++] = base64_chars[(group >> 18) & 0x3F];
        output[out_pos++] = base64_chars[(group >> 12) & 0x3F];
        output[out_pos++] = '=';
        output[out_pos++] = '=';
    } else if (remaining == 2) {
        uint32_t group = ((uint32_t)input[i] << 16) |
                         ((uint32_t)input[i + 1] << 8);
        output[out_pos++] = base64_chars[(group >> 18) & 0x3F];
        output[out_pos++] = base64_chars[(group >> 12) & 0x3F];
        output[out_pos++] = base64_chars[(group >> 6) & 0x3F];
        output[out_pos++] = '=';
    }

    output[out_pos] = '\0';
    *output_length = out_pos;
    return output;
}

/* Value of a base64 character, -1 for padding/whitespace, -2 for invalid */
static int base64_char_value(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    if (c == '=' || c == '\n' || c == '\r' || c == ' ' || c == '\t') return -1;
    return -2;
}

uint8_t* base_64_decode(const uint8_t* input, size_t length, size_t* output_length) {
    if (input == NULL || output_length == NULL) {
        return NULL;
    }

    /* Upper bound: 3 output bytes for every 4 input chars */
    uint8_t* output = malloc((length / 4) * 3 + 3);
    if (output == NULL) {
        return NULL;
    }

    size_t out_pos = 0;
    uint32_t group = 0;
    int bits = 0;
    for (size_t i = 0; i < length; i++) {
        int value = base64_char_value(input[i]);
        if (value == -2) {
            free(output);
            return NULL;
        }
        if (value < 0) {
            /* Padding or whitespace: skip */
            continue;
        }
        group = (group << 6) | (uint32_t)value;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            output[out_pos++] = (uint8_t)(group >> bits);
        }
    }

    *output_length = out_pos;
    return output;
}
