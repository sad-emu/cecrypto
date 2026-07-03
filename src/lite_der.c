#include "cecrypto/lite_der.h"
#include "cecrypto/base64.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <inttypes.h>

/* Helper: encode length like Python encode_length */
uint8_t* lite_encode_length(size_t length, size_t* out_len) {
    if (out_len == NULL) return NULL;
    if (length < 0x80) {
        uint8_t* b = malloc(1);
        if (!b) return NULL;
        b[0] = (uint8_t)length;
        *out_len = 1;
        return b;
    }
    /* portable way: compute number of bytes needed */
    size_t bits = 0;
    size_t tmp = length;
    while (tmp) { bits++; tmp >>= 1; }
    size_t nbytes = (bits + 7) / 8;
    uint8_t* b = malloc(1 + nbytes);
    if (!b) return NULL;
    b[0] = 0x80 | (uint8_t)nbytes;
    for (size_t i = 0; i < nbytes; i++) {
        b[1 + nbytes - 1 - i] = (uint8_t)((length >> (8 * i)) & 0xFF);
    }
    *out_len = 1 + nbytes;
    return b;
}

/* Topem: base64 encode and wrap lines at 76 chars */
uint8_t* lite_topem(const uint8_t* der_bytes, size_t der_len, const char* label, size_t* out_len) {
    if (der_bytes == NULL || der_len == 0 || label == NULL || out_len == NULL) return NULL;
    size_t b64_len = 0;
    uint8_t* b64 = base_64_encode(der_bytes, der_len, &b64_len);
    if (!b64) return NULL;

    const char* begin_fmt = "-----BEGIN %s-----\n";
    const char* end_fmt = "-----END %s-----\n";
    size_t header_len = strlen(begin_fmt) - 2 + strlen(label); /* approximate */
    /* compute needed size conservatively */
    size_t lines = (b64_len + 75) / 76;
    size_t total = strlen("-----BEGIN ") + strlen(label) + strlen("-----\n") + (lines * 77) + strlen("-----END ") + strlen(label) + strlen("-----\n");
    uint8_t* out = malloc(total + 1);
    if (!out) { free(b64); return NULL; }
    size_t pos = 0;
    pos += sprintf((char*)out + pos, "-----BEGIN %s-----\n", label);
    for (size_t i = 0; i < b64_len; i += 76) {
        size_t take = (b64_len - i) < 76 ? (b64_len - i) : 76;
        memcpy(out + pos, b64 + i, take);
        pos += take;
        out[pos++] = '\n';
    }
    pos += sprintf((char*)out + pos, "-----END %s-----\n", label);
    *out_len = pos;
    free(b64);
    return out;
}

/* unpem: remove header/footer and whitespace then base64-decode */
uint8_t* lite_unpem(const uint8_t* pem_data, size_t pem_len, size_t* out_len) {
    if (pem_data == NULL || pem_len == 0 || out_len == NULL) return NULL;
    /* Copy to temporary buffer and remove BEGIN/END lines */
    char* tmp = malloc(pem_len + 1);
    if (!tmp) return NULL;
    memcpy(tmp, pem_data, pem_len);
    tmp[pem_len] = '\0';

    /* Remove possible header/footer tokens */
    const char* markers[] = {
        "-----BEGIN PRIVATE KEY-----",
        "-----END PRIVATE KEY-----",
        "-----BEGIN PUBLIC KEY-----",
        "-----END PUBLIC KEY-----",
        NULL
    };
    for (int i = 0; markers[i]; i++) {
        char *p;
        while ((p = strstr(tmp, markers[i])) != NULL) {
            memmove(p, p + strlen(markers[i]), strlen(p + strlen(markers[i])) + 1);
        }
    }
    /* Remove whitespace (\r,\n, spaces) from the null-terminated string */
    size_t j = 0;
    for (size_t i = 0; tmp[i] != '\0'; i++) {
        char c = tmp[i];
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        tmp[j++] = c;
    }
    tmp[j] = '\0';

    /* Decode base64 - length must be multiple of 4; pad if necessary */
    size_t in_len = j;
    size_t pad = (4 - (in_len % 4)) % 4;
    char* padded = malloc(in_len + pad + 1);
    if (!padded) { free(tmp); return NULL; }
    memcpy(padded, tmp, in_len);
    for (size_t i = 0; i < pad; i++) padded[in_len + i] = '=';
    padded[in_len + pad] = '\0';

    size_t decoded_len = 0;
    uint8_t* decoded = base_64_decode((const uint8_t*)padded, in_len + pad, &decoded_len);
    free(tmp);
    free(padded);
    if (!decoded) { *out_len = 0; return NULL; }
    *out_len = decoded_len;
    return decoded;
}

/* read_length helper */
static int read_length(const uint8_t* data, size_t data_len, size_t* length, size_t* header_len) {
    if (data_len == 0) return -1;
    uint8_t first = data[0];
    if (first < 0x80) {
        *length = first;
        *header_len = 1;
        return 0;
    }
    uint8_t n = first & 0x7F;
    if (n == 0 || n > 8) return -1;
    if (data_len < 1 + n) return -1;
    size_t val = 0;
    for (uint8_t i = 0; i < n; i++) {
        val = (val << 8) | data[1 + i];
    }
    *length = val;
    *header_len = 1 + n;
    return 0;
}

/* read_tag helper */
static int read_tag(const uint8_t* data, size_t data_len, uint8_t* tag, const uint8_t** content, size_t* content_len, const uint8_t** remaining, size_t* remaining_len) {
    if (data_len < 2) return -1;
    *tag = data[0];
    size_t len = 0, hlen = 0;
    if (read_length(data + 1, data_len - 1, &len, &hlen) != 0) return -1;
    if (data_len < 1 + hlen + len) return -1;
    *content = data + 1 + hlen;
    *content_len = len;
    *remaining = data + 1 + hlen + len;
    *remaining_len = data_len - (1 + hlen + len);
    return 0;
}

int lite_remove_tag(const uint8_t* data, size_t data_len, uint8_t expected_tag, uint8_t** content_copy, size_t* content_len, const uint8_t** remaining, size_t* remaining_len) {
    if (!data || data_len == 0 || !content_copy || !content_len || !remaining || !remaining_len) return -1;
    uint8_t tag;
    const uint8_t* content;
    size_t c_len;
    const uint8_t* rem;
    size_t rem_len;
    if (read_tag(data, data_len, &tag, &content, &c_len, &rem, &rem_len) != 0) return -1;
    if (expected_tag != 0 && tag != expected_tag) return -1;
    uint8_t* out = malloc(c_len);
    if (!out) return -1;
    memcpy(out, content, c_len);
    *content_copy = out;
    *content_len = c_len;
    *remaining = rem;
    *remaining_len = rem_len;
    return 0;
}

int lite_remove_integer_value(const uint8_t* data, size_t data_len, uint64_t* value, const uint8_t** remaining, size_t* remaining_len) {
    uint8_t* content;
    size_t content_len;
    const uint8_t* rem;
    size_t rem_len;
    int r = lite_remove_tag(data, data_len, 0x02, &content, &content_len, &rem, &rem_len);
    if (r != 0) return -1;
    /* interpret big-endian integer */
    uint64_t val = 0;
    for (size_t i = 0; i < content_len; i++) {
        val = (val << 8) | content[i];
    }
    free(content);
    *value = val;
    if (remaining) *remaining = rem;
    if (remaining_len) *remaining_len = rem_len;
    return 0;
}

int lite_remove_bitstring(const uint8_t* data, size_t data_len, int tag_num, uint8_t** content_copy, size_t* content_len, const uint8_t** remaining, size_t* remaining_len) {
    if (!data) return -1;
    uint8_t expected = 0;
    if (tag_num >= 0) expected = 0x80 | (uint8_t)tag_num;
    uint8_t tag;
    const uint8_t* content;
    size_t c_len;
    const uint8_t* rem;
    size_t rem_len;
    if (read_tag(data, data_len, &tag, &content, &c_len, &rem, &rem_len) != 0) return -1;
    if (tag_num >= 0 && tag != expected) return -1;
    if (c_len == 0) return -1;
    uint8_t unused = content[0];
    if (unused != 0) return -1;
    uint8_t* out = malloc(c_len - 1);
    if (!out) return -1;
    memcpy(out, content + 1, c_len - 1);
    *content_copy = out;
    *content_len = c_len - 1;
    if (remaining) *remaining = rem;
    if (remaining_len) *remaining_len = rem_len;
    return 0;
}

int lite_is_sequence(const uint8_t* data, size_t data_len) {
    return data && data_len > 0 && data[0] == 0x30;
}

/* Encode integer */
uint8_t* lite_encode_integer(uint64_t n, size_t* out_len) {
    /* minimal big-endian */
    uint8_t tmp[9];
    int tlen = 0;
    if (n == 0) {
        tmp[0] = 0x00; tlen = 1;
    } else {
        uint64_t x = n;
        while (x) { tmp[tlen++] = (uint8_t)(x & 0xFF); x >>= 8; }
        /* reverse */
        for (int i = 0; i < tlen/2; i++) { uint8_t tmpc = tmp[i]; tmp[i] = tmp[tlen-1-i]; tmp[tlen-1-i] = tmpc; }
    }
    if (tmp[0] & 0x80) {
        /* prepend 0 */
        uint8_t* out = malloc(2 + tlen + 1);
        if (!out) return NULL;
        out[0] = 0x02;
        size_t llen; uint8_t* llen_b = lite_encode_length(tlen + 1, &llen);
        memcpy(out + 1, llen_b, llen);
        free(llen_b);
        out[1 + llen] = 0x00;
        memcpy(out + 1 + llen + 1, tmp, tlen);
        *out_len = 1 + llen + 1 + tlen;
        return out;
    } else {
        size_t llen; uint8_t* llen_b = lite_encode_length(tlen, &llen);
        uint8_t* out = malloc(1 + llen + tlen);
        if (!out) { free(llen_b); return NULL; }
        out[0] = 0x02;
        memcpy(out + 1, llen_b, llen);
        memcpy(out + 1 + llen, tmp, tlen);
        *out_len = 1 + llen + tlen;
        free(llen_b);
        return out;
    }
}

uint8_t* lite_encode_sequence(const uint8_t* data, size_t data_len, size_t* out_len) {
    size_t llen; uint8_t* llen_b = lite_encode_length(data_len, &llen);
    if (!llen_b) return NULL;
    uint8_t* out = malloc(1 + llen + data_len);
    if (!out) { free(llen_b); return NULL; }
    out[0] = 0x30;
    memcpy(out + 1, llen_b, llen);
    memcpy(out + 1 + llen, data, data_len);
    *out_len = 1 + llen + data_len;
    free(llen_b);
    return out;
}

uint8_t* lite_encode_octet_string(const uint8_t* data, size_t data_len, size_t* out_len) {
    size_t llen; uint8_t* llen_b = lite_encode_length(data_len, &llen);
    if (!llen_b) return NULL;
    uint8_t* out = malloc(1 + llen + data_len);
    if (!out) { free(llen_b); return NULL; }
    out[0] = 0x04;
    memcpy(out + 1, llen_b, llen);
    memcpy(out + 1 + llen, data, data_len);
    *out_len = 1 + llen + data_len;
    free(llen_b);
    return out;
}

uint8_t* lite_encode_bitstring(const uint8_t* data, size_t data_len, int tag_num, size_t* out_len) {
    size_t content_len = 1 + data_len; /* unused bits + data */
    size_t llen; uint8_t* llen_b = lite_encode_length(content_len, &llen);
    if (!llen_b) return NULL;
    uint8_t tag = (tag_num < 0) ? 0x03 : (0x80 | (uint8_t)tag_num);
    uint8_t* out = malloc(1 + llen + content_len);
    if (!out) { free(llen_b); return NULL; }
    out[0] = tag;
    memcpy(out + 1, llen_b, llen);
    out[1 + llen] = 0x00; /* unused bits */
    if (data_len) memcpy(out + 1 + llen + 1, data, data_len);
    *out_len = 1 + llen + content_len;
    free(llen_b);
    return out;
}

uint8_t* lite_encode_oid(const uint32_t* oid, size_t oid_len, size_t* out_len) {
    if (!oid || oid_len < 2 || !out_len) return NULL;
    size_t est = 2 + (oid_len * 5);
    uint8_t* buf = malloc(est);
    if (!buf) return NULL;
    size_t pos = 0;
    uint8_t first = (uint8_t)(40 * oid[0] + oid[1]);
    buf[pos++] = first;
    for (size_t i = 2; i < oid_len; i++) {
        uint32_t num = oid[i];
        uint8_t tmp[6]; int t = 0;
        if (num == 0) { tmp[t++] = 0; }
        while (num) {
            tmp[t++] = (uint8_t)(0x80 | (num & 0x7F));
            num >>= 7;
        }
        tmp[t-1] &= 0x7F; /* clear high bit on last */
        /* reverse */
        for (int j = t - 1; j >= 0; j--) {
            buf[pos++] = tmp[j];
        }
    }
    /* allocate final with tag and length */
    size_t len = pos;
    size_t llen; uint8_t* llen_b = lite_encode_length(len, &llen);
    uint8_t* out = malloc(1 + llen + len);
    if (!out) { free(buf); free(llen_b); return NULL; }
    out[0] = 0x06;
    memcpy(out + 1, llen_b, llen);
    memcpy(out + 1 + llen, buf, len);
    *out_len = 1 + llen + len;
    free(buf);
    free(llen_b);
    return out;
}

uint8_t* lite_encode_implicit(int tag_num, const uint8_t* content, size_t content_len, size_t* out_len) {
    if (!content || !out_len) return NULL;
    size_t llen; uint8_t* llen_b = lite_encode_length(content_len, &llen);
    if (!llen_b) return NULL;
    uint8_t tag = 0x80 | (uint8_t)tag_num;
    uint8_t* out = malloc(1 + llen + content_len);
    if (!out) { free(llen_b); return NULL; }
    out[0] = tag;
    memcpy(out + 1, llen_b, llen);
    memcpy(out + 1 + llen, content, content_len);
    *out_len = 1 + llen + content_len;
    free(llen_b);
    return out;
}
