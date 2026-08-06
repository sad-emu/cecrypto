#include "cecrypto/pkcs.h"
#include "cecrypto/base64.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Minimal DER encoder/decoder for the two ML-KEM key structures,
 * compatible with ecrypto/asyn/ml_kem/lite_der.py and pkcs.py.
 *
 * SPKI:    SEQUENCE { SEQUENCE { OID }, BIT STRING { ek } }
 * PKCS#8:  SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING { key } }
 *   where key is one of
 *     [0] IMPLICIT seed
 *     OCTET STRING expandedKey
 *     SEQUENCE { OCTET STRING seed, OCTET STRING expandedKey }
 */

/* OID 2.16.840.1.101.3.4.4.x without the final arc */
static const uint8_t ML_KEM_OID_PREFIX[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04
};
#define ML_KEM_OID_LEN (sizeof(ML_KEM_OID_PREFIX) + 1)

#define TAG_INTEGER      0x02
#define TAG_BITSTRING    0x03
#define TAG_OCTETSTRING  0x04
#define TAG_OID          0x06
#define TAG_SEQUENCE     0x30
#define TAG_CONTEXT_0    0x80

/* DER writing ------------------------------------------------------------- */

static size_t der_len_size(size_t len) {
    if (len < 0x80) return 1;
    if (len <= 0xFF) return 2;
    return 3; /* all our structures are < 65536 bytes */
}

static size_t der_put_len(uint8_t *out, size_t len) {
    if (len < 0x80) {
        out[0] = (uint8_t)len;
        return 1;
    }
    if (len <= 0xFF) {
        out[0] = 0x81;
        out[1] = (uint8_t)len;
        return 2;
    }
    out[0] = 0x82;
    out[1] = (uint8_t)(len >> 8);
    out[2] = (uint8_t)len;
    return 3;
}

static size_t der_put_tlv(uint8_t *out, uint8_t tag, const uint8_t *content, size_t len) {
    size_t pos = 0;
    out[pos++] = tag;
    pos += der_put_len(out + pos, len);
    if (content != NULL) {
        memcpy(out + pos, content, len);
    }
    pos += len;
    return pos;
}

/* Algorithm identifier: SEQUENCE { OID } */
static size_t der_put_alg_id(uint8_t *out, uint8_t oid_last) {
    uint8_t oid[ML_KEM_OID_LEN];
    memcpy(oid, ML_KEM_OID_PREFIX, sizeof(ML_KEM_OID_PREFIX));
    oid[sizeof(ML_KEM_OID_PREFIX)] = oid_last;

    size_t pos = 0;
    out[pos++] = TAG_SEQUENCE;
    pos += der_put_len(out + pos, 2 + ML_KEM_OID_LEN);
    pos += der_put_tlv(out + pos, TAG_OID, oid, ML_KEM_OID_LEN);
    return pos;
}

/* DER reading ------------------------------------------------------------- */

typedef struct {
    const uint8_t *p;
    size_t len;
} der_slice_t;

/* Read one TLV from *in, returning its content and advancing past it */
static int der_read_tlv(der_slice_t *in, uint8_t *tag, der_slice_t *content) {
    if (in->len < 2) {
        return -1;
    }
    *tag = in->p[0];

    size_t len, header;
    if (in->p[1] < 0x80) {
        len = in->p[1];
        header = 2;
    } else {
        size_t n = in->p[1] & 0x7F;
        if (n == 0 || n > sizeof(size_t) || in->len < 2 + n) {
            return -1;
        }
        len = 0;
        for (size_t i = 0; i < n; i++) {
            len = (len << 8) | in->p[2 + i];
        }
        header = 2 + n;
    }

    if (in->len < header + len) {
        return -1;
    }
    content->p = in->p + header;
    content->len = len;
    in->p += header + len;
    in->len -= header + len;
    return 0;
}

static int der_expect_tlv(der_slice_t *in, uint8_t expected_tag, der_slice_t *content) {
    uint8_t tag;
    if (der_read_tlv(in, &tag, content) != 0 || tag != expected_tag) {
        return -1;
    }
    return 0;
}

/* Parse SEQUENCE { OID } and initialise the kem for the parameter set */
static int der_read_alg_id(der_slice_t *in, ml_kem_t *kem) {
    der_slice_t alg, oid;
    if (der_expect_tlv(in, TAG_SEQUENCE, &alg) != 0 ||
        der_expect_tlv(&alg, TAG_OID, &oid) != 0 ||
        alg.len != 0) {
        return -1;
    }
    if (oid.len != ML_KEM_OID_LEN ||
        memcmp(oid.p, ML_KEM_OID_PREFIX, sizeof(ML_KEM_OID_PREFIX)) != 0) {
        return -1;
    }
    switch (oid.p[ML_KEM_OID_LEN - 1]) {
        case 0x01: return ml_kem_init_512(kem);
        case 0x02: return ml_kem_init_768(kem);
        case 0x03: return ml_kem_init_1024(kem);
        default: return -1;
    }
}

/* PEM --------------------------------------------------------------------- */

static uint8_t* to_pem(const uint8_t *der, size_t der_len, const char *label,
                       size_t *out_len) {
    size_t b64_len;
    uint8_t *b64 = base_64_encode(der, der_len, &b64_len);
    if (b64 == NULL) {
        return NULL;
    }

    /* "-----BEGIN <label>-----\n" + 76-char lines + "-----END <label>-----\n" */
    size_t label_len = strlen(label);
    size_t lines = (b64_len + 75) / 76;
    size_t total = (17 + label_len)        /* BEGIN line */
                 + (b64_len + lines)       /* body with newlines */
                 + (16 + label_len)        /* END line */
                 + 1;                      /* NUL terminator */
    uint8_t *pem = malloc(total);
    if (pem == NULL) {
        free(b64);
        return NULL;
    }

    size_t pos = 0;
    pos += (size_t)sprintf((char*)pem + pos, "-----BEGIN %s-----\n", label);
    for (size_t i = 0; i < b64_len; i += 76) {
        size_t chunk = b64_len - i < 76 ? b64_len - i : 76;
        memcpy(pem + pos, b64 + i, chunk);
        pos += chunk;
        pem[pos++] = '\n';
    }
    pos += (size_t)sprintf((char*)pem + pos, "-----END %s-----\n", label);
    free(b64);

    *out_len = pos;
    return pem;
}

/* Strip PEM armour lines and base64-decode the body */
static uint8_t* from_pem(const uint8_t *pem, size_t pem_len, size_t *der_len) {
    uint8_t *body = malloc(pem_len + 1);
    if (body == NULL) {
        return NULL;
    }

    size_t body_len = 0;
    size_t i = 0;
    while (i < pem_len) {
        size_t line_end = i;
        while (line_end < pem_len && pem[line_end] != '\n') {
            line_end++;
        }
        if (pem[i] != '-') {
            memcpy(body + body_len, pem + i, line_end - i);
            body_len += line_end - i;
        }
        i = line_end + 1;
    }

    uint8_t *der = base_64_decode(body, body_len, der_len);
    free(body);
    return der;
}

/* Encapsulation keys ------------------------------------------------------ */

uint8_t* ml_kem_ek_to_der(const ml_kem_t *kem, const uint8_t *ek, size_t *out_len) {
    if (kem == NULL || !kem->initialized || kem->oid_last == 0 ||
        ek == NULL || out_len == NULL) {
        return NULL;
    }
    size_t ek_len = ml_kem_ek_size(kem);

    size_t alg_len = 2 + 2 + ML_KEM_OID_LEN;
    size_t bits_content = 1 + ek_len; /* leading unused-bits byte */
    size_t bits_len = 1 + der_len_size(bits_content) + bits_content;
    size_t content_len = alg_len + bits_len;
    size_t total = 1 + der_len_size(content_len) + content_len;

    uint8_t *der = malloc(total);
    if (der == NULL) {
        return NULL;
    }

    size_t pos = 0;
    der[pos++] = TAG_SEQUENCE;
    pos += der_put_len(der + pos, content_len);
    pos += der_put_alg_id(der + pos, kem->oid_last);
    /* NOTE: the python lite_der writes the SPKI bit string with a
     * context-specific [0] tag (0x80) rather than the universal BIT
     * STRING tag (0x03), and its parser only accepts 0x80. We emit the
     * same for compatibility, and accept either on parse. */
    der[pos++] = TAG_CONTEXT_0;
    pos += der_put_len(der + pos, bits_content);
    der[pos++] = 0x00; /* no unused bits */
    memcpy(der + pos, ek, ek_len);
    pos += ek_len;

    *out_len = pos;
    return der;
}

uint8_t* ml_kem_ek_to_pem(const ml_kem_t *kem, const uint8_t *ek, size_t *out_len) {
    size_t der_len;
    uint8_t *der = ml_kem_ek_to_der(kem, ek, &der_len);
    if (der == NULL) {
        return NULL;
    }
    uint8_t *pem = to_pem(der, der_len, "PUBLIC KEY", out_len);
    free(der);
    return pem;
}

int ml_kem_ek_from_der(const uint8_t *der, size_t der_len,
                       ml_kem_t *kem, uint8_t *ek, size_t *ek_len) {
    if (der == NULL || kem == NULL || ek == NULL || ek_len == NULL) {
        return -1;
    }

    der_slice_t in = {der, der_len};
    der_slice_t outer, bits;
    if (der_expect_tlv(&in, TAG_SEQUENCE, &outer) != 0 || in.len != 0) {
        return -1;
    }

    if (der_read_alg_id(&outer, kem) != 0) {
        return -1;
    }

    uint8_t bits_tag;
    if (der_read_tlv(&outer, &bits_tag, &bits) != 0 || outer.len != 0 ||
        (bits_tag != TAG_BITSTRING && bits_tag != TAG_CONTEXT_0) ||
        bits.len < 1 || bits.p[0] != 0x00 ||
        bits.len - 1 != ml_kem_ek_size(kem)) {
        ml_kem_free(kem);
        return -1;
    }

    memcpy(ek, bits.p + 1, bits.len - 1);
    *ek_len = bits.len - 1;
    return 0;
}

int ml_kem_ek_from_pem(const uint8_t *pem, size_t pem_len,
                       ml_kem_t *kem, uint8_t *ek, size_t *ek_len) {
    size_t der_len;
    uint8_t *der = from_pem(pem, pem_len, &der_len);
    if (der == NULL) {
        return -1;
    }
    int rc = ml_kem_ek_from_der(der, der_len, kem, ek, ek_len);
    free(der);
    return rc;
}

/* Decapsulation keys ------------------------------------------------------ */

uint8_t* ml_kem_dk_to_der(ml_kem_t *kem, const uint8_t *dk,
                          const uint8_t *seed, ml_kem_dk_form_t form, size_t *out_len) {
    if (kem == NULL || !kem->initialized || kem->oid_last == 0 ||
        out_len == NULL || (dk == NULL && seed == NULL)) {
        return NULL;
    }

    if (form == ML_KEM_DK_FORM_AUTO) {
        if (dk != NULL && seed != NULL) {
            form = ML_KEM_DK_FORM_BOTH;
        } else if (dk != NULL) {
            form = ML_KEM_DK_FORM_EXPANDED;
        } else {
            form = ML_KEM_DK_FORM_SEED;
        }
    }

    if ((form == ML_KEM_DK_FORM_SEED || form == ML_KEM_DK_FORM_BOTH) && seed == NULL) {
        return NULL;
    }
    if (form == ML_KEM_DK_FORM_EXPANDED && dk == NULL) {
        return NULL;
    }

    /* Expand the seed if the expanded key is needed but wasn't given */
    size_t dk_len = ml_kem_dk_size(kem);
    uint8_t *derived_ek = NULL;
    uint8_t *derived_dk = NULL;
    if (form == ML_KEM_DK_FORM_BOTH && dk == NULL) {
        size_t derived_ek_len, derived_dk_len;
        if (ml_kem_key_derive(kem, seed, &derived_ek, &derived_ek_len,
                              &derived_dk, &derived_dk_len) != 0) {
            return NULL;
        }
        free(derived_ek);
        dk = derived_dk;
    }

    /* Inner key encoding */
    size_t key_len;
    switch (form) {
        case ML_KEM_DK_FORM_SEED:
            key_len = 2 + ML_KEM_SEED_SIZE;
            break;
        case ML_KEM_DK_FORM_EXPANDED:
            key_len = 1 + der_len_size(dk_len) + dk_len;
            break;
        default: { /* both */
            size_t inner = (2 + ML_KEM_SEED_SIZE) + (1 + der_len_size(dk_len) + dk_len);
            key_len = 1 + der_len_size(inner) + inner;
            break;
        }
    }

    size_t ver_len = 3;
    size_t alg_len = 2 + 2 + ML_KEM_OID_LEN;
    size_t priv_len = 1 + der_len_size(key_len) + key_len;
    size_t content_len = ver_len + alg_len + priv_len;
    size_t total = 1 + der_len_size(content_len) + content_len;

    uint8_t *der = malloc(total);
    if (der == NULL) {
        free(derived_dk);
        return NULL;
    }

    size_t pos = 0;
    der[pos++] = TAG_SEQUENCE;
    pos += der_put_len(der + pos, content_len);
    static const uint8_t version_zero[] = {0x00};
    pos += der_put_tlv(der + pos, TAG_INTEGER, version_zero, 1);
    pos += der_put_alg_id(der + pos, kem->oid_last);
    der[pos++] = TAG_OCTETSTRING;
    pos += der_put_len(der + pos, key_len);
    switch (form) {
        case ML_KEM_DK_FORM_SEED:
            pos += der_put_tlv(der + pos, TAG_CONTEXT_0, seed, ML_KEM_SEED_SIZE);
            break;
        case ML_KEM_DK_FORM_EXPANDED:
            pos += der_put_tlv(der + pos, TAG_OCTETSTRING, dk, dk_len);
            break;
        default: { /* both */
            size_t inner = (2 + ML_KEM_SEED_SIZE) + (1 + der_len_size(dk_len) + dk_len);
            der[pos++] = TAG_SEQUENCE;
            pos += der_put_len(der + pos, inner);
            pos += der_put_tlv(der + pos, TAG_OCTETSTRING, seed, ML_KEM_SEED_SIZE);
            pos += der_put_tlv(der + pos, TAG_OCTETSTRING, dk, dk_len);
            break;
        }
    }

    free(derived_dk);
    *out_len = pos;
    return der;
}

uint8_t* ml_kem_dk_to_pem(ml_kem_t *kem, const uint8_t *dk,
                          const uint8_t *seed, ml_kem_dk_form_t form, size_t *out_len) {
    size_t der_len;
    uint8_t *der = ml_kem_dk_to_der(kem, dk, seed, form, &der_len);
    if (der == NULL) {
        return NULL;
    }
    uint8_t *pem = to_pem(der, der_len, "PRIVATE KEY", out_len);
    free(der);
    return pem;
}

int ml_kem_dk_from_der(const uint8_t *der, size_t der_len,
                       ml_kem_t *kem,
                       uint8_t *dk, size_t *dk_len,
                       uint8_t *seed, bool *has_seed,
                       uint8_t *ek, size_t *ek_len) {
    if (der == NULL || kem == NULL || dk == NULL || dk_len == NULL ||
        seed == NULL || has_seed == NULL || ek == NULL || ek_len == NULL) {
        return -1;
    }
    *has_seed = false;

    der_slice_t in = {der, der_len};
    der_slice_t outer, ver, priv;
    if (der_expect_tlv(&in, TAG_SEQUENCE, &outer) != 0 || in.len != 0) {
        return -1;
    }

    if (der_expect_tlv(&outer, TAG_INTEGER, &ver) != 0 ||
        ver.len != 1 || ver.p[0] != 0x00) {
        return -1;
    }

    if (der_read_alg_id(&outer, kem) != 0) {
        return -1;
    }

    /* Anything after the private key (public key, attributes) is ignored */
    if (der_expect_tlv(&outer, TAG_OCTETSTRING, &priv) != 0) {
        ml_kem_free(kem);
        return -1;
    }

    bool have_expanded = false;
    if (priv.len > 0 && priv.p[0] == TAG_OCTETSTRING) {
        /* expandedKey only */
        der_slice_t expanded;
        if (der_expect_tlv(&priv, TAG_OCTETSTRING, &expanded) != 0 || priv.len != 0 ||
            expanded.len != ml_kem_dk_size(kem)) {
            ml_kem_free(kem);
            return -1;
        }
        memcpy(dk, expanded.p, expanded.len);
        *dk_len = expanded.len;
        have_expanded = true;
    } else if (priv.len > 0 && priv.p[0] == TAG_SEQUENCE) {
        /* both: SEQUENCE { seed, expandedKey } */
        der_slice_t both, seed_slice, expanded;
        if (der_expect_tlv(&priv, TAG_SEQUENCE, &both) != 0 || priv.len != 0 ||
            der_expect_tlv(&both, TAG_OCTETSTRING, &seed_slice) != 0 ||
            der_expect_tlv(&both, TAG_OCTETSTRING, &expanded) != 0 || both.len != 0 ||
            seed_slice.len != ML_KEM_SEED_SIZE ||
            expanded.len != ml_kem_dk_size(kem)) {
            ml_kem_free(kem);
            return -1;
        }
        memcpy(seed, seed_slice.p, ML_KEM_SEED_SIZE);
        *has_seed = true;
        memcpy(dk, expanded.p, expanded.len);
        *dk_len = expanded.len;
        have_expanded = true;
    } else {
        /* [0] IMPLICIT seed */
        der_slice_t seed_slice;
        if (der_expect_tlv(&priv, TAG_CONTEXT_0, &seed_slice) != 0 || priv.len != 0 ||
            seed_slice.len != ML_KEM_SEED_SIZE) {
            ml_kem_free(kem);
            return -1;
        }
        memcpy(seed, seed_slice.p, ML_KEM_SEED_SIZE);
        *has_seed = true;
    }

    if (!have_expanded) {
        uint8_t *derived_ek = NULL;
        uint8_t *derived_dk = NULL;
        size_t derived_ek_len, derived_dk_len;
        if (ml_kem_key_derive(kem, seed, &derived_ek, &derived_ek_len,
                              &derived_dk, &derived_dk_len) != 0) {
            ml_kem_free(kem);
            return -1;
        }
        memcpy(ek, derived_ek, derived_ek_len);
        *ek_len = derived_ek_len;
        memcpy(dk, derived_dk, derived_dk_len);
        *dk_len = derived_dk_len;
        free(derived_ek);
        free(derived_dk);
    } else {
        /* ek is embedded in the expanded key */
        *ek_len = ml_kem_ek_size(kem);
        memcpy(ek, dk + 384 * kem->k, *ek_len);
    }

    return 0;
}

int ml_kem_dk_from_pem(const uint8_t *pem, size_t pem_len,
                       ml_kem_t *kem,
                       uint8_t *dk, size_t *dk_len,
                       uint8_t *seed, bool *has_seed,
                       uint8_t *ek, size_t *ek_len) {
    size_t der_len;
    uint8_t *der = from_pem(pem, pem_len, &der_len);
    if (der == NULL) {
        return -1;
    }
    int rc = ml_kem_dk_from_der(der, der_len, kem, dk, dk_len, seed, has_seed, ek, ek_len);
    free(der);
    return rc;
}
