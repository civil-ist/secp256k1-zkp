/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_FROST_SESSION_IMPL_H
#define SECP256K1_MODULE_FROST_SESSION_IMPL_H

#include <string.h>

#include "../../../include/secp256k1.h"
#include "../../../include/secp256k1_frost.h"

#include "keygen.h"
#include "session.h"
#include "../../eckey.h"
#include "../../hash.h"
#include "../../util.h"

/* Initializes SHA256 with the BIP 445 "BIP0445/aux" tag. */
static void secp256k1_frost_sha256_tagged_aux(const secp256k1_hash_ctx *hash_ctx, secp256k1_sha256 *sha) {
    secp256k1_sha256_initialize_tagged(hash_ctx, sha, (const unsigned char *)"BIP0445/aux", sizeof("BIP0445/aux") - 1);
}

/* Initializes SHA256 with the BIP 445 "BIP0445/nonce" tag. */
static void secp256k1_frost_sha256_tagged_nonce(const secp256k1_hash_ctx *hash_ctx, secp256k1_sha256 *sha) {
    secp256k1_sha256_initialize_tagged(hash_ctx, sha, (const unsigned char *)"BIP0445/nonce", sizeof("BIP0445/nonce") - 1);
}

/* Initializes SHA256 with the BIP 445 "BIP0445/noncecoef" tag. */
static void secp256k1_frost_sha256_tagged_noncecoef(const secp256k1_hash_ctx *hash_ctx, secp256k1_sha256 *sha) {
    secp256k1_sha256_initialize_tagged(hash_ctx, sha, (const unsigned char *)"BIP0445/noncecoef", sizeof("BIP0445/noncecoef") - 1);
}

/* Initializes SHA256 with the BIP 445 "BIP0445/deterministic/nonce" tag. */
static void secp256k1_frost_sha256_tagged_deterministic_nonce(const secp256k1_hash_ctx *hash_ctx, secp256k1_sha256 *sha) {
    secp256k1_sha256_initialize_tagged(hash_ctx, sha, (const unsigned char *)"BIP0445/deterministic/nonce", sizeof("BIP0445/deterministic/nonce") - 1);
}

/* Writes data into the hash, framed with a big-endian length prefix of
 * prefix_size bytes, matching the framing of optional and variable-length
 * inputs in the BIP 445 nonce_hash and det_nonce_hash algorithms. If data is
 * NULL, only the (zero) length prefix is written. */
static void secp256k1_frost_sha256_write_prefixed(const secp256k1_hash_ctx *hash_ctx, secp256k1_sha256 *sha, unsigned int prefix_size, const unsigned char *data, size_t data_len) {
    unsigned char prefix[8];
    size_t len = data_len;
    unsigned int i;

    /* The spec requires length prefixes to be between 1 and 8 bytes
     * (inclusive) */
    VERIFY_CHECK(prefix_size >= 1 && prefix_size <= 8);
    VERIFY_CHECK(data != NULL || data_len == 0);
    for (i = prefix_size; i-- > 0; ) {
        prefix[i] = len & 0xFF;
        len >>= 8;
    }
    /* The length must fit into the prefix */
    VERIFY_CHECK(len == 0);
    secp256k1_sha256_write(hash_ctx, sha, prefix, prefix_size);
    if (data != NULL) {
        secp256k1_sha256_write(hash_ctx, sha, data, data_len);
    }
}

static const unsigned char secp256k1_frost_secnonce_magic[4] = { 0x5c, 0xcf, 0xb9, 0x99 };

static void secp256k1_frost_secnonce_save(secp256k1_frost_secnonce *secnonce, const secp256k1_scalar *k) {
    memcpy(&secnonce->data[0], secp256k1_frost_secnonce_magic, 4);
    secp256k1_scalar_get_b32(&secnonce->data[4], &k[0]);
    secp256k1_scalar_get_b32(&secnonce->data[36], &k[1]);
}

static int secp256k1_frost_secnonce_load(const secp256k1_context* ctx, secp256k1_scalar *k, const secp256k1_frost_secnonce *secnonce) {
    int is_zero;
    ARG_CHECK(secp256k1_memcmp_var(&secnonce->data[0], secp256k1_frost_secnonce_magic, 4) == 0);
    /* We make very sure that the nonce isn't invalidated by checking the
     * values in addition to the magic. */
    is_zero = secp256k1_is_zero_array(&secnonce->data[4], 2 * 32);
    secp256k1_declassify(ctx, &is_zero, sizeof(is_zero));
    ARG_CHECK(!is_zero);

    secp256k1_scalar_set_b32(&k[0], &secnonce->data[4], NULL);
    secp256k1_scalar_set_b32(&k[1], &secnonce->data[36], NULL);
    return 1;
}

static const unsigned char secp256k1_frost_pubnonce_magic[4] = { 0x70, 0xd5, 0x1c, 0xff };

/* Saves two group elements into a pubnonce. Requires that none of the
 * provided group elements is infinity. */
static void secp256k1_frost_pubnonce_save(secp256k1_frost_pubnonce *nonce, const secp256k1_ge *ges) {
    int i;
    memcpy(&nonce->data[0], secp256k1_frost_pubnonce_magic, 4);
    for (i = 0; i < 2; i++) {
        VERIFY_CHECK(!secp256k1_ge_is_infinity(&ges[i]));
        secp256k1_ge_to_bytes(&nonce->data[4 + 64*i], &ges[i]);
    }
}

/* Loads two group elements from a pubnonce. Returns 1 unless the nonce wasn't
 * properly initialized */
static int secp256k1_frost_pubnonce_load(const secp256k1_context* ctx, secp256k1_ge *ges, const secp256k1_frost_pubnonce *nonce) {
    int i;

    ARG_CHECK(secp256k1_memcmp_var(&nonce->data[0], secp256k1_frost_pubnonce_magic, 4) == 0);
    for (i = 0; i < 2; i++) {
        secp256k1_ge_from_bytes(&ges[i], &nonce->data[4 + 64*i]);
    }
    return 1;
}

static const unsigned char secp256k1_frost_aggnonce_magic[4] = { 0xcd, 0x45, 0x0f, 0x4a };

/* Saves two group elements into an aggnonce. In contrast to a pubnonce, the
 * group elements are allowed to be the point at infinity. */
static void secp256k1_frost_aggnonce_save(secp256k1_frost_aggnonce *nonce, const secp256k1_ge *ges) {
    int i;
    memcpy(&nonce->data[0], secp256k1_frost_aggnonce_magic, 4);
    for (i = 0; i < 2; i++) {
        secp256k1_ge_to_bytes_ext(&nonce->data[4 + 64*i], &ges[i]);
    }
}

static int secp256k1_frost_aggnonce_load(const secp256k1_context* ctx, secp256k1_ge *ges, const secp256k1_frost_aggnonce *nonce) {
    int i;

    ARG_CHECK(secp256k1_memcmp_var(&nonce->data[0], secp256k1_frost_aggnonce_magic, 4) == 0);
    for (i = 0; i < 2; i++) {
        secp256k1_ge_from_bytes_ext(&ges[i], &nonce->data[4 + 64*i]);
    }
    return 1;
}

static const unsigned char secp256k1_frost_session_magic[4] = { 0x34, 0xb5, 0x27, 0x3d };

/* A session consists of
 * - 4 byte session magic
 * - 32 byte x-only encoding of the final nonce R
 * - 32 byte nonce coefficient b
 * - 32 byte signature challenge hash e
 * - 32 byte scalar s_part = e*g*tacc that is added to the aggregate partial
 *   signature
 * - 4 byte number of signers u (big-endian)
 * - 1 byte with the parity of the final nonce in bit 0 and the parity of
 *   g*gacc in bit 1
 */
static void secp256k1_frost_session_save(secp256k1_frost_session *session, const secp256k1_frost_session_internal *session_i) {
    unsigned char *ptr = session->data;

    memcpy(ptr, secp256k1_frost_session_magic, 4);
    ptr += 4;
    memcpy(ptr, session_i->fin_nonce, 32);
    ptr += 32;
    secp256k1_scalar_get_b32(ptr, &session_i->noncecoef);
    ptr += 32;
    secp256k1_scalar_get_b32(ptr, &session_i->challenge);
    ptr += 32;
    secp256k1_scalar_get_b32(ptr, &session_i->s_part);
    ptr += 32;
    secp256k1_write_be32(ptr, session_i->n_signers);
    ptr += 4;
    *ptr = (session_i->fin_nonce_parity & 1) | ((session_i->g_times_gacc_parity & 1) << 1);
}

static int secp256k1_frost_session_load(const secp256k1_context* ctx, secp256k1_frost_session_internal *session_i, const secp256k1_frost_session *session) {
    const unsigned char *ptr = session->data;

    ARG_CHECK(secp256k1_memcmp_var(ptr, secp256k1_frost_session_magic, 4) == 0);
    ptr += 4;
    memcpy(session_i->fin_nonce, ptr, 32);
    ptr += 32;
    secp256k1_scalar_set_b32(&session_i->noncecoef, ptr, NULL);
    ptr += 32;
    secp256k1_scalar_set_b32(&session_i->challenge, ptr, NULL);
    ptr += 32;
    secp256k1_scalar_set_b32(&session_i->s_part, ptr, NULL);
    ptr += 32;
    session_i->n_signers = secp256k1_read_be32(ptr);
    ptr += 4;
    session_i->fin_nonce_parity = *ptr & 1;
    session_i->g_times_gacc_parity = (*ptr >> 1) & 1;
    return 1;
}

static const unsigned char secp256k1_frost_partial_sig_magic[4] = { 0x58, 0x0a, 0x17, 0x4e };

static void secp256k1_frost_partial_sig_save(secp256k1_frost_partial_sig *sig, const secp256k1_scalar *s) {
    memcpy(&sig->data[0], secp256k1_frost_partial_sig_magic, 4);
    secp256k1_scalar_get_b32(&sig->data[4], s);
}

static int secp256k1_frost_partial_sig_load(const secp256k1_context* ctx, secp256k1_scalar *s, const secp256k1_frost_partial_sig *sig) {
    int overflow;

    ARG_CHECK(secp256k1_memcmp_var(&sig->data[0], secp256k1_frost_partial_sig_magic, 4) == 0);
    secp256k1_scalar_set_b32(s, &sig->data[4], &overflow);
    /* Parsed signatures can not overflow */
    VERIFY_CHECK(!overflow);
    return 1;
}

int secp256k1_frost_pubnonce_parse(const secp256k1_context* ctx, secp256k1_frost_pubnonce *nonce, const unsigned char *in66) {
    secp256k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(nonce != NULL);
    memset(nonce, 0, sizeof(*nonce));
    ARG_CHECK(in66 != NULL);

    for (i = 0; i < 2; i++) {
        /* A 33-byte compressed encoding can never be the point at infinity */
        if (!secp256k1_eckey_pubkey_parse(&ges[i], &in66[33*i], 33)) {
            return 0;
        }
        if (!secp256k1_ge_is_in_correct_subgroup(&ges[i])) {
            return 0;
        }
    }
    secp256k1_frost_pubnonce_save(nonce, ges);
    return 1;
}

int secp256k1_frost_pubnonce_serialize(const secp256k1_context* ctx, unsigned char *out66, const secp256k1_frost_pubnonce *nonce) {
    secp256k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out66 != NULL);
    memset(out66, 0, 66);
    ARG_CHECK(nonce != NULL);

    if (!secp256k1_frost_pubnonce_load(ctx, ges, nonce)) {
        return 0;
    }
    for (i = 0; i < 2; i++) {
        /* serialize must succeed because the point was just loaded and is not
         * the point at infinity */
        secp256k1_eckey_pubkey_serialize33(&ges[i], &out66[33*i]);
    }
    return 1;
}

int secp256k1_frost_aggnonce_parse(const secp256k1_context* ctx, secp256k1_frost_aggnonce *nonce, const unsigned char *in66) {
    secp256k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(nonce != NULL);
    memset(nonce, 0, sizeof(*nonce));
    ARG_CHECK(in66 != NULL);

    for (i = 0; i < 2; i++) {
        /* 33 zero bytes encode the point at infinity (BIP 445 cbytes_ext) */
        if (!secp256k1_ge_parse_ext(&ges[i], &in66[33*i])) {
            return 0;
        }
        if (!secp256k1_ge_is_infinity(&ges[i])
                && !secp256k1_ge_is_in_correct_subgroup(&ges[i])) {
            return 0;
        }
    }
    secp256k1_frost_aggnonce_save(nonce, ges);
    return 1;
}

int secp256k1_frost_aggnonce_serialize(const secp256k1_context* ctx, unsigned char *out66, const secp256k1_frost_aggnonce *nonce) {
    secp256k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out66 != NULL);
    memset(out66, 0, 66);
    ARG_CHECK(nonce != NULL);

    if (!secp256k1_frost_aggnonce_load(ctx, ges, nonce)) {
        return 0;
    }
    for (i = 0; i < 2; i++) {
        /* A point at infinity is encoded as 33 zero bytes (BIP 445
         * cbytes_ext) */
        secp256k1_ge_serialize_ext(&out66[33*i], &ges[i]);
    }
    return 1;
}

int secp256k1_frost_partial_sig_parse(const secp256k1_context* ctx, secp256k1_frost_partial_sig *sig, const unsigned char *in32) {
    secp256k1_scalar tmp;
    int overflow;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(in32 != NULL);

    /* Ensure that using the signature will fail if parsing fails (and the
     * user doesn't check the return value). */
    memset(sig, 0, sizeof(*sig));

    secp256k1_scalar_set_b32(&tmp, in32, &overflow);
    if (overflow) {
        return 0;
    }
    secp256k1_frost_partial_sig_save(sig, &tmp);
    return 1;
}

int secp256k1_frost_partial_sig_serialize(const secp256k1_context* ctx, unsigned char *out32, const secp256k1_frost_partial_sig *sig) {
    secp256k1_scalar s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out32 != NULL);
    ARG_CHECK(sig != NULL);

    if (!secp256k1_frost_partial_sig_load(ctx, &s, sig)) {
        return 0;
    }
    secp256k1_scalar_get_b32(out32, &s);
    return 1;
}

#endif
