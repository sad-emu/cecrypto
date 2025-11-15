#ifndef CECRYPTO_UTILS_H
#define CECRYPTO_UTILS_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

int32_t get_rand_int();
uint32_t get_rand_uint();

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_UTILS_H */