#ifndef CECRYPTO_H
#define CECRYPTO_H

#define CECRYPTO_VERSION_MAJOR 1
#define CECRYPTO_VERSION_MINOR 0
#define CECRYPTO_VERSION_PATCH 0

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Initialize the cecrypto library.
 * Call this before using any other library functions.
 * 
 * @return 0 on success, -1 on failure
 */
int cecrypto_init(void);

/**
 * Cleanup and release resources used by the library.
 * Call this when you're done using the library.
 */
void cecrypto_cleanup(void);

/**
 * Get the library version as a string.
 * 
 * @return Version string in format "MAJOR.MINOR.PATCH"
 */
const char* cecrypto_version(void);

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_H */
