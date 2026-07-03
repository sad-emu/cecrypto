#ifndef CECRYPTO_LITE_DER_H
#define CECRYPTO_LITE_DER_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* PEM helpers */
uint8_t* lite_topem(const uint8_t* der_bytes, size_t der_len, const char* label, size_t* out_len);
uint8_t* lite_unpem(const uint8_t* pem_data, size_t pem_len, size_t* out_len);

/* Encoding helpers (allocate returned buffer; free with free()) */
uint8_t* lite_encode_length(size_t length, size_t* out_len);
uint8_t* lite_encode_integer(uint64_t n, size_t* out_len);
uint8_t* lite_encode_sequence(const uint8_t* data, size_t data_len, size_t* out_len);
uint8_t* lite_encode_octet_string(const uint8_t* data, size_t data_len, size_t* out_len);
uint8_t* lite_encode_bitstring(const uint8_t* data, size_t data_len, int tag_num, size_t* out_len);
uint8_t* lite_encode_oid(const uint32_t* oid, size_t oid_len, size_t* out_len);
uint8_t* lite_encode_implicit(int tag_num, const uint8_t* content, size_t content_len, size_t* out_len);

/* Parsing helpers */
int lite_is_sequence(const uint8_t* data, size_t data_len);

/* Remove and parse integer; returns 0 on success and sets *value and updates remaining ptr/len */
int lite_remove_integer_value(const uint8_t* data, size_t data_len, uint64_t* value, const uint8_t** remaining, size_t* remaining_len);

/* Remove generic tag: returns 0 on success and sets tag, content pointer (allocated copy), content_len, remaining pointer/len */
int lite_remove_tag(const uint8_t* data, size_t data_len, uint8_t expected_tag, uint8_t** content, size_t* content_len, const uint8_t** remaining, size_t* remaining_len);

/* Remove BIT STRING; if tag_num >=0 expect implicit tag */
int lite_remove_bitstring(const uint8_t* data, size_t data_len, int tag_num, uint8_t** content, size_t* content_len, const uint8_t** remaining, size_t* remaining_len);

#ifdef __cplusplus
}
#endif

#endif /* CECRYPTO_LITE_DER_H */
