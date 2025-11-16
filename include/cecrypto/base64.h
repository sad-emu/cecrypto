#ifndef CECRYPTO_BASE64_H
#define CECRYPTO_BASE64_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif


uint8_t* base_64_encode(const uint8_t* input, size_t length, size_t* output_length);
uint8_t* base_64_decode(const uint8_t* input, size_t length, size_t* output_length);


#ifdef __cplusplus
}
#endif

#endif // CECRYPTO_BASE64_H