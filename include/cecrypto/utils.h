#ifndef CECRYPTO_UTILS_H
#define CECRYPTO_UTILS_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

int32_t get_rand_int(void);
uint32_t get_rand_uint(void);
int get_random_bytes(uint8_t *out, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_UTILS_H */