#include "cecrypto/base64.h"
#include <stdlib.h>


static const char BASE64_CHARS [] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789+/";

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
}


// Allocates a new buffer for the return value
// Callers are responsible for freeing the returned buffer
uint8_t* base_64_decode(const uint8_t* input, size_t length, size_t* output_length) {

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