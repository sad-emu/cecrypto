#ifndef CECRYPTO_UTILS_H
#define CECRYPTO_UTILS_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

<<<<<<< HEAD
#include <stddef.h>

int32_t get_rand_int();
uint32_t get_rand_uint();
=======
int32_t get_rand_int(void);
uint32_t get_rand_uint(void);
int get_random_bytes(uint8_t *out, size_t len);
>>>>>>> b3734bae590675aff014520cc9ae5fbc7328c4e7

/**
 * Fill a buffer with random bytes from the system entropy source.
 * Blocks until enough entropy is available.
 *
 * @param buf Output buffer
 * @param len Number of bytes to generate
 */
void get_rand_bytes(uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_UTILS_H */