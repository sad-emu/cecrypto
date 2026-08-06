#include "cecrypto/base64.h"
#include <stdlib.h>

<<<<<<< HEAD
static const char base64_chars[] =
=======

static const char BASE64_CHARS [] =
>>>>>>> b3734bae590675aff014520cc9ae5fbc7328c4e7
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789+/";

<<<<<<< HEAD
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
=======
// Returns the index of a Base64 character
static int base64_index(char c) {
    for (int i = 0; i < 64; i++) {
        if (BASE64_CHARS[i] == c) {
            return i;
        }
    }
    return -1;
}

// Allocates a new buffer for the return value
// Callers are responsible for freeing the returned buffer
uint8_t* base_64_encode(const uint8_t* input, size_t length, size_t* output_length) {

    // Don't allocate anything if the input is NULL or length is 0
    if (input == NULL || length == 0 || output_length == NULL) {
        if (output_length != NULL) {
            *output_length = 0;
        }
        return NULL;
    }

    // Calculate the length of the output buffer
    size_t full_groups = length / 3;
    size_t remaining_bytes = length % 3;
    size_t output_len = (full_groups * 4) + (remaining_bytes ? 4 : 0);
    *output_length = output_len;

    uint8_t* converted = calloc(output_len, sizeof(uint8_t));

    for(size_t i = 0; i < output_len; i = i + 4){

        size_t index = (i / 4) * 3;

        // First char
        if(index >= length){
            break;
        }

        uint8_t char1 = input[index];
        char1 = char1 >> 2;
        converted[i] = BASE64_CHARS[char1];

        // Second char
        uint8_t char2 = input[index];
        char2 = char2 << 6;
        char2 = char2 >> 2;

        if(index + 1 >= length){
            converted[i + 1] = BASE64_CHARS[char2];
            converted[i + 2] = '=';
            converted[i + 3] = '=';
            break;
        }

        uint8_t char3 = input[index + 1];
        char3 = char3 >> 4;
        char2 = char2 | char3;
        converted[i + 1] = BASE64_CHARS[char2];

        // Third char
        char3 = input[index + 1];
        char3 = char3 << 4;
        char3 = char3 >> 2;

        if(index + 2 >= length){
            converted[i + 2] = BASE64_CHARS[char3];
            converted[i + 3] = '=';
            break;
        }

        uint8_t char4 = input[index + 2];
        char4 = char4 >> 6;
        char3 = char3 | char4;
        converted[i + 2] = BASE64_CHARS[char3];

        // Fourth char
        char4 = input[index + 2];
        char4 = char4 << 2;
        char4 = char4 >> 2;

        converted[i + 3] = BASE64_CHARS[char4];
    }
    
    return converted;
>>>>>>> b3734bae590675aff014520cc9ae5fbc7328c4e7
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

// Allocates a new buffer for the return value
// Callers are responsible for freeing the returned buffer
uint8_t* base_64_decode(const uint8_t* input, size_t length, size_t* output_length) {
<<<<<<< HEAD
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
=======

    // Don't allocate anything if the input is NULL or length is 0
    if (input == NULL || length == 0 || output_length == NULL || length % 4 != 0) {
        if (output_length != NULL) {
            *output_length = 0;
        }
        return NULL;
    }

    size_t padding = 0;
    if (input[length - 1] == '=') padding++;
    if (input[length - 2] == '=') padding++;

    size_t decoded_len = (length / 4) * 3 - padding;
    *output_length = decoded_len;

    uint8_t* converted = calloc(decoded_len, sizeof(uint8_t));
    if (converted == NULL) {
        *output_length = 0;
        return NULL;
    }

    for (size_t i = 0; i < length; i += 4) {

        size_t index = (i / 4) * 3;

        int char1 = base64_index(input[i]);
        int char2 = base64_index(input[i + 1]);
        int char3 = (input[i + 2] == '=') ? 0 : base64_index(input[i + 2]);
        int char4 = (input[i + 3] == '=') ? 0 : base64_index(input[i + 3]);

        // First byte
        converted[index] = (char1 << 2) | (char2 >> 4);

        // Second byte
        if (index + 1 < decoded_len) {
            converted[index + 1] = (char2 << 4) | (char3 >> 2);
        }

        // Third byte
        if (index + 2 < decoded_len) {
            converted[index + 2] = (char3 << 6) | char4;
        }
    }

    return converted;
}
>>>>>>> b3734bae590675aff014520cc9ae5fbc7328c4e7
