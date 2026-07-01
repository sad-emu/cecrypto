#include "cecrypto/base64.h"
#include <stdlib.h>



uint8_t* base_64_encode(const uint8_t* input, size_t length, size_t* output_length) {

    const char base64_chars[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz"
        "0123456789+/";
    
    if (input == NULL || length == 0 || output_length == NULL) {
        return NULL;
    }

    // Calculate the length of the output buffer
    size_t full_groups = length / 3;
    size_t remaining_bytes = length % 3;
    size_t output_len = (full_groups * 4) + (remaining_bytes ? 4 : 0);
    *output_length = output_len;

    uint8_t* converted = calloc(output_len, sizeof(uint8_t));

    for(size_t i = 0; i < output_len; i = i + 4){

        int index = i / 4 * 3;

        // First char
        if(index >= length){
            break;
        }

        uint8_t char1 = input[index];
        char1 = char1 >> 2;
        converted[i] = base64_chars[char1];

        // Second char
        uint8_t char2 = input[index];
        char2 = char2 << 6;
        char2 = char2 >> 2;

        if(index + 1 >= length){
            converted[i + 1] = base64_chars[char2];
            converted[i + 2] = '=';
            converted[i + 3] = '=';
            break;
        }

        uint8_t char3 = input[index + 1];
        char3 = char3 >> 4;
        char2 = char2 | char3;
        converted[i + 1] = base64_chars[char2];

        // Third char
        char3 = input[index + 1];
        char3 = char3 << 4;
        char3 = char3 >> 2;

        if(index + 2 >= length){
            converted[i + 2] = base64_chars[char3];
            converted[i + 3] = '=';
            break;
        }

        uint8_t char4 = input[index + 2];
        char4 = char4 >> 6;
        char3 = char3 | char4;
        converted[i + 2] = base64_chars[char3];

        // Fourth char
        char4 = input[index + 2];
        char4 = char4 << 2;
        char4 = char4 >> 2;

        converted[i + 3] = base64_chars[char4];
    }
    
    return converted;
}


uint8_t* base_64_decode(const uint8_t* input, size_t length, size_t* output_length) {
    *output_length = length;
    return input;
}