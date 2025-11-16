#include "cecrypto/base64.h"
#include <stdlib.h>

uint8_t* base_64_encode(const uint8_t* input, size_t length, size_t* output_length) {

    uint8_t* converted = calloc(length*2, sizeof(uint8_t));

    const char base64_chars[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz"
        "0123456789+/";
    
    if (input == NULL || length == 0 || output_length == NULL) {
        return NULL;
    }

    int convertedPos = 0;
    for (size_t i = 0; i < length; i++) {
        if (i == 0 || i % 3 == 0){
            uint8_t oct = input[i];
            uint8_t six = (oct >> 2);
            converted[convertedPos] = six;
            convertedPos++;
        } else if (i == 1 || i % 3 == 1){
            uint8_t oct = input[i-1];
            uint8_t oct2 = input[i];
            uint8_t six = (oct << 6);
            six = six >> 2;
            six = six | (oct2 >> 4);
            converted[convertedPos] = six;
            convertedPos++;
        } else if (i == 2 || i % 3 == 2){
            uint8_t oct = input[i-1];
            uint8_t oct2 = input[i];
            uint8_t six = oct << 4;
            six = six >> 2;
            uint8_t cut_oct = oct2 >> 6;
            six = six | cut_oct;
            converted[convertedPos] = six;
            convertedPos++;

            uint8_t six2 = oct2 << 2;
            six2 = six2 >> 2;
            converted[convertedPos] = six2;
            convertedPos++;
        }
    }
    

    uint8_t* base64_out = calloc(convertedPos, sizeof(uint8_t));
    *output_length = convertedPos;
    for (int i = 0; i < convertedPos; i++) {
        base64_out[i] = base64_chars[converted[i]];
    }
    free(converted);

    return base64_out;
}


uint8_t* base_64_decode(const uint8_t* input, size_t length, size_t* output_length) {
    *output_length = length;
    return input;
}