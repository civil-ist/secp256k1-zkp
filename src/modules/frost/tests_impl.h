/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_FROST_TESTS_IMPL_H
#define SECP256K1_MODULE_FROST_TESTS_IMPL_H

#include <string.h>

#include "../../../include/secp256k1.h"
#include "../../../include/secp256k1_frost.h"

#include "keygen.h"
#include "session.h"
#include "../../group.h"
#include "../../scalar.h"
#include "../../util.h"

/* Fixed-value test of the trusted dealer key generation (BIP 445
 * TrustedDealerKeyGen) with threshold_seckey32 = 0x0102...20, n = 5, t = 3.
 * This is the first fixed-value anchor of the module. */
static void frost_trusted_dealer_vector_test(void) {
    static const unsigned char expected_thresh_pk[33] = {
        0x02, 0x84, 0xbf, 0x75, 0x62, 0x26, 0x2b, 0xbd, 0x69, 0x40, 0x08, 0x57,
        0x48, 0xf3, 0xbe, 0x6a, 0xfa, 0x52, 0xae, 0x31, 0x71, 0x55, 0x18, 0x1e,
        0xce, 0x31, 0xb6, 0x63, 0x51, 0xcc, 0xff, 0xa4, 0xb0
    };
    static const unsigned char expected_secshares[5][32] = {
        { 0x68, 0x4d, 0x12, 0xac, 0xd2, 0x49, 0x4c, 0x6b, 0x3b, 0x87, 0xb4, 0x57,
          0x29, 0x8b, 0xb8, 0x66, 0xd3, 0xdd, 0x2c, 0x0d, 0x11, 0x5a, 0x40, 0xaa,
          0xd8, 0x37, 0x08, 0xcc, 0x9a, 0xc0, 0x4f, 0xc0 },
        { 0x85, 0x7a, 0x31, 0x82, 0x63, 0xa1, 0xd2, 0x53, 0x26, 0x1c, 0xdb, 0x1a,
          0x36, 0x55, 0x45, 0x26, 0x78, 0xaa, 0x92, 0xb2, 0x9d, 0xcc, 0x4b, 0x23,
          0xc0, 0xa1, 0xa0, 0xfe, 0x29, 0x0b, 0xd6, 0xac },
        { 0x58, 0x89, 0x5f, 0x84, 0xb9, 0x0f, 0x98, 0xbf, 0xc8, 0xc9, 0x7f, 0x55,
          0x33, 0x6a, 0xb5, 0x4e, 0xff, 0x7a, 0x47, 0x04, 0xba, 0x6c, 0x36, 0x82,
          0xd2, 0x59, 0xe3, 0xb0, 0xc8, 0x00, 0xb3, 0xe4 },
        { 0xe1, 0x7a, 0x9c, 0xb3, 0xd2, 0x92, 0x9f, 0xb1, 0x23, 0x8d, 0xa1, 0x08,
          0x20, 0xcc, 0x08, 0xdf, 0x22, 0xfb, 0x25, 0xea, 0x16, 0x82, 0xa3, 0x03,
          0xcd, 0x32, 0x2f, 0x71, 0x47, 0xd5, 0x28, 0xa9 },
        { 0x20, 0x4d, 0xe9, 0x0f, 0xb0, 0x2a, 0xe7, 0x27, 0x36, 0x69, 0x40, 0x32,
          0xfe, 0x79, 0x3f, 0xd9, 0x6d, 0xcf, 0x75, 0x95, 0x53, 0x7e, 0x50, 0x2f,
          0x31, 0x85, 0xc7, 0x26, 0x08, 0x1c, 0xb2, 0x79 }
    };
    static const unsigned char expected_pubshares[5][33] = {
        { 0x03, 0x8f, 0x88, 0x0d, 0xa3, 0x11, 0x06, 0xe8, 0x0e, 0xc2, 0x9e, 0xf3,
          0xe8, 0x60, 0x91, 0xc7, 0x6a, 0x3e, 0x4e, 0xc9, 0x1d, 0xdc, 0x57, 0xf4,
          0x34, 0x5e, 0x79, 0xc8, 0x10, 0x47, 0xe0, 0xe7, 0x61 },
        { 0x03, 0x2f, 0x80, 0x8b, 0x2a, 0x21, 0x24, 0x3d, 0xc2, 0x28, 0x62, 0xdf,
          0x5c, 0x60, 0x79, 0x89, 0x7e, 0x77, 0xe0, 0xfb, 0x39, 0xb1, 0x8b, 0x6b,
          0x92, 0x10, 0xf3, 0xba, 0xab, 0x76, 0x5a, 0x08, 0x2d },
        { 0x02, 0xd9, 0xa1, 0xfd, 0x34, 0xd8, 0xe3, 0x9f, 0xba, 0x3f, 0xcb, 0x59,
          0x9c, 0x98, 0x78, 0x3d, 0x88, 0xfe, 0xd1, 0x1a, 0xf4, 0xb8, 0x94, 0x9e,
          0x4b, 0x4a, 0xe3, 0xd9, 0x51, 0xe9, 0xed, 0xab, 0x6f },
        { 0x03, 0x8a, 0x07, 0x53, 0xbd, 0xf9, 0x11, 0x15, 0x50, 0x44, 0x99, 0xb0,
          0x92, 0xc3, 0x7a, 0x91, 0x9d, 0x08, 0x26, 0x4b, 0x59, 0xf7, 0x80, 0x28,
          0xb2, 0x0a, 0x85, 0x19, 0x05, 0xb0, 0x53, 0x81, 0xf5 },
        { 0x03, 0x7a, 0x34, 0xc6, 0x4b, 0x81, 0x55, 0xac, 0xfe, 0x23, 0x3e, 0x8c,
          0xab, 0xa3, 0xce, 0x15, 0xe9, 0xf4, 0xfb, 0x83, 0x10, 0xb3, 0xdf, 0xee,
          0xb9, 0x7d, 0xd2, 0x50, 0xdb, 0xe3, 0x08, 0x54, 0x0d }
    };
    unsigned char thresh_sk[32];
    unsigned char secshares[5 * 32];
    secp256k1_pubkey thresh_pk;
    secp256k1_pubkey pubshares[5];
    unsigned char buf[33];
    size_t outl;
    size_t i;

    for (i = 0; i < 32; i++) {
        thresh_sk[i] = (unsigned char)(i + 1);
    }
    CHECK(secp256k1_frost_trusted_dealer_keygen(CTX, secshares, &thresh_pk, pubshares, 5, 3, thresh_sk) == 1);

    outl = sizeof(buf);
    CHECK(secp256k1_ec_pubkey_serialize(CTX, buf, &outl, &thresh_pk, SECP256K1_EC_COMPRESSED) == 1);
    CHECK(outl == 33);
    CHECK(secp256k1_memcmp_var(buf, expected_thresh_pk, 33) == 0);

    for (i = 0; i < 5; i++) {
        CHECK(secp256k1_memcmp_var(&secshares[32 * i], expected_secshares[i], 32) == 0);
        outl = sizeof(buf);
        CHECK(secp256k1_ec_pubkey_serialize(CTX, buf, &outl, &pubshares[i], SECP256K1_EC_COMPRESSED) == 1);
        CHECK(outl == 33);
        CHECK(secp256k1_memcmp_var(buf, expected_pubshares[i], 33) == 0);
    }

    CHECK(secp256k1_frost_threshold_info_validate(CTX, &thresh_pk, pubshares, 5, 3) == 1);
}

static void frost_trusted_dealer_test_internal(void) {
    unsigned char thresh_sk[32];
    unsigned char secshares[SECP256K1_FROST_MAX_PARTICIPANTS * 32];
    secp256k1_pubkey thresh_pk;
    secp256k1_pubkey pubshares[SECP256K1_FROST_MAX_PARTICIPANTS];
    size_t n = 1 + testrand_int(SECP256K1_FROST_MAX_PARTICIPANTS);
    uint32_t t = 1 + testrand_int(n);
    size_t i;

    testutil_random_scalar_order_b32(thresh_sk);
    CHECK(secp256k1_frost_trusted_dealer_keygen(CTX, secshares, &thresh_pk, pubshares, n, t, thresh_sk) == 1);

    /* Every pubshare matches its secshare. */
    for (i = 0; i < n; i++) {
        secp256k1_scalar share;
        secp256k1_ge expected, actual;
        int overflow;

        secp256k1_scalar_set_b32(&share, &secshares[32 * i], &overflow);
        CHECK(!overflow);
        CHECK(!secp256k1_scalar_is_zero(&share));
        secp256k1_ecmult_gen_ge(&CTX->ecmult_gen_ctx, &expected, &share);
        CHECK(secp256k1_pubkey_load(CTX, &actual, &pubshares[i]));
        CHECK(secp256k1_ge_eq_var(&expected, &actual));
        secp256k1_scalar_clear(&share);
    }

    /* The shares of a random subset of t signers combine to the threshold
     * secret. */
    {
        uint32_t ids[SECP256K1_FROST_MAX_PARTICIPANTS];
        secp256k1_scalar secret, combined, lambda, share;

        for (i = 0; i < n; i++) {
            ids[i] = (uint32_t)i;
        }
        /* Partial Fisher-Yates shuffle of the ids */
        for (i = 0; i < n; i++) {
            size_t j = i + testrand_int((uint32_t)(n - i));
            uint32_t tmp = ids[i];
            ids[i] = ids[j];
            ids[j] = tmp;
        }
        secp256k1_scalar_set_int(&combined, 0);
        for (i = 0; i < t; i++) {
            secp256k1_scalar_set_b32(&share, &secshares[32 * ids[i]], NULL);
            CHECK(secp256k1_frost_derive_interpolating_value(&lambda, ids, t, ids[i]) == 1);
            secp256k1_scalar_mul(&share, &share, &lambda);
            secp256k1_scalar_add(&combined, &combined, &share);
        }
        secp256k1_scalar_set_b32(&secret, thresh_sk, NULL);
        CHECK(secp256k1_scalar_eq(&combined, &secret));
        secp256k1_scalar_clear(&secret);
        secp256k1_scalar_clear(&combined);
        secp256k1_scalar_clear(&lambda);
        secp256k1_scalar_clear(&share);
    }

    /* The generated key material validates. */
    CHECK(secp256k1_frost_threshold_info_validate(CTX, &thresh_pk, pubshares, n, t) == 1);

    /* Replacing a pubshare with a valid but inconsistent point invalidates the
     * key material. */
    {
        secp256k1_pubkey backup = pubshares[n - 1];
        secp256k1_pubkey other_pk;
        unsigned char other_sk[32];

        testutil_random_scalar_order_b32(other_sk);
        CHECK(secp256k1_ec_pubkey_create(CTX, &other_pk, other_sk) == 1);
        pubshares[n - 1] = other_pk;
        CHECK(secp256k1_frost_threshold_info_validate(CTX, &thresh_pk, pubshares, n, t) == 0);
        pubshares[n - 1] = backup;
    }

    /* Swapping two pubshares invalidates the key material (unless t = 1, in
     * which case all pubshares are equal and the swap is undetectable). */
    if (t > 1) {
        secp256k1_pubkey tmp = pubshares[0];
        pubshares[0] = pubshares[1];
        pubshares[1] = tmp;
        CHECK(secp256k1_frost_threshold_info_validate(CTX, &thresh_pk, pubshares, n, t) == 0);
        tmp = pubshares[0];
        pubshares[0] = pubshares[1];
        pubshares[1] = tmp;
    }

    /* Invalid n and t are rejected. */
    CHECK(secp256k1_frost_threshold_info_validate(CTX, &thresh_pk, pubshares, n, 0) == 0);
    CHECK(secp256k1_frost_threshold_info_validate(CTX, &thresh_pk, pubshares, n, (uint32_t)(n + 1)) == 0);
    CHECK(secp256k1_frost_threshold_info_validate(CTX, &thresh_pk, pubshares, 0, t) == 0);
    CHECK(secp256k1_frost_threshold_info_validate(CTX, &thresh_pk, pubshares, SECP256K1_FROST_MAX_PARTICIPANTS + 1, t) == 0);
    CHECK(secp256k1_frost_trusted_dealer_keygen(CTX, secshares, &thresh_pk, pubshares, 0, 1, thresh_sk) == 0);
    CHECK(secp256k1_frost_trusted_dealer_keygen(CTX, secshares, &thresh_pk, pubshares, SECP256K1_FROST_MAX_PARTICIPANTS + 1, 1, thresh_sk) == 0);
    CHECK(secp256k1_frost_trusted_dealer_keygen(CTX, secshares, &thresh_pk, pubshares, n, 0, thresh_sk) == 0);
    CHECK(secp256k1_frost_trusted_dealer_keygen(CTX, secshares, &thresh_pk, pubshares, n, (uint32_t)(n + 1), thresh_sk) == 0);
}
REPEAT_TEST(frost_trusted_dealer_test)

/* Fixed-value test of the tweak cache functions (BIP 445 TweakCtxInit and
 * ApplyTweak). The expected values have been verified against the BIP 445
 * Python reference implementation. */
static void frost_tweak_vector_test(void) {
    static const unsigned char thresh_pk33[33] = {
        0x02, 0x84, 0xbf, 0x75, 0x62, 0x26, 0x2b, 0xbd, 0x69, 0x40, 0x08, 0x57,
        0x48, 0xf3, 0xbe, 0x6a, 0xfa, 0x52, 0xae, 0x31, 0x71, 0x55, 0x18, 0x1e,
        0xce, 0x31, 0xb6, 0x63, 0x51, 0xcc, 0xff, 0xa4, 0xb0
    };
    static const unsigned char thresh_pk33_odd[33] = {
        0x03, 0x84, 0xbf, 0x75, 0x62, 0x26, 0x2b, 0xbd, 0x69, 0x40, 0x08, 0x57,
        0x48, 0xf3, 0xbe, 0x6a, 0xfa, 0x52, 0xae, 0x31, 0x71, 0x55, 0x18, 0x1e,
        0xce, 0x31, 0xb6, 0x63, 0x51, 0xcc, 0xff, 0xa4, 0xb0
    };
    /* xonly(thresh_pk) */
    static const unsigned char expected0[32] = {
        0x84, 0xbf, 0x75, 0x62, 0x26, 0x2b, 0xbd, 0x69, 0x40, 0x08, 0x57, 0x48,
        0xf3, 0xbe, 0x6a, 0xfa, 0x52, 0xae, 0x31, 0x71, 0x55, 0x18, 0x1e, 0xce,
        0x31, 0xb6, 0x63, 0x51, 0xcc, 0xff, 0xa4, 0xb0
    };
    /* after xonly tweak 0x02...02 */
    static const unsigned char expected1[32] = {
        0x55, 0xd2, 0xac, 0xd9, 0x3c, 0xcd, 0x26, 0x82, 0xc7, 0x49, 0xd5, 0x97,
        0xaf, 0x74, 0x26, 0x72, 0x6d, 0x31, 0x65, 0x42, 0x62, 0x04, 0x70, 0x8b,
        0xe4, 0xaa, 0x8e, 0x81, 0xe2, 0xbb, 0x8c, 0xd4
    };
    /* after plain tweak 0x03...03 */
    static const unsigned char expected2[32] = {
        0xdb, 0x5f, 0x9c, 0x2e, 0x60, 0xeb, 0xfb, 0x9e, 0x91, 0x74, 0xaa, 0xf9,
        0x0c, 0xa2, 0xab, 0x51, 0x8b, 0xb4, 0x9a, 0x56, 0x75, 0xd6, 0x36, 0x50,
        0x1d, 0x2f, 0x05, 0x84, 0x31, 0x54, 0xb8, 0x41
    };
    /* after xonly tweak 0x04...04 */
    static const unsigned char expected3[32] = {
        0xc8, 0xf3, 0x62, 0xf9, 0x68, 0x68, 0x60, 0xba, 0x45, 0x75, 0xc8, 0xd8,
        0xb2, 0x31, 0xb9, 0xcd, 0xed, 0x9e, 0x87, 0xec, 0x3a, 0x85, 0xff, 0x53,
        0x1a, 0x98, 0x2e, 0xd1, 0xb4, 0x70, 0xae, 0xfd
    };
    secp256k1_pubkey thresh_pk;
    secp256k1_frost_tweak_cache cache;
    secp256k1_xonly_pubkey tweaked_pk;
    unsigned char tweak[32];
    unsigned char out32[32];

    /* Even-Y base point. */
    CHECK(secp256k1_ec_pubkey_parse(CTX, &thresh_pk, thresh_pk33, 33) == 1);
    CHECK(secp256k1_frost_tweak_cache_init(CTX, &cache, &thresh_pk) == 1);
    CHECK(secp256k1_frost_tweaked_pubkey_get(CTX, &tweaked_pk, &cache) == 1);
    CHECK(secp256k1_xonly_pubkey_serialize(CTX, out32, &tweaked_pk) == 1);
    CHECK(secp256k1_memcmp_var(out32, expected0, 32) == 0);

    memset(tweak, 0x02, 32);
    CHECK(secp256k1_frost_pubkey_xonly_tweak_add(CTX, &tweaked_pk, &cache, tweak) == 1);
    CHECK(secp256k1_xonly_pubkey_serialize(CTX, out32, &tweaked_pk) == 1);
    CHECK(secp256k1_memcmp_var(out32, expected1, 32) == 0);

    memset(tweak, 0x03, 32);
    CHECK(secp256k1_frost_pubkey_ec_tweak_add(CTX, &tweaked_pk, &cache, tweak) == 1);
    CHECK(secp256k1_xonly_pubkey_serialize(CTX, out32, &tweaked_pk) == 1);
    CHECK(secp256k1_memcmp_var(out32, expected2, 32) == 0);

    memset(tweak, 0x04, 32);
    CHECK(secp256k1_frost_pubkey_xonly_tweak_add(CTX, &tweaked_pk, &cache, tweak) == 1);
    CHECK(secp256k1_xonly_pubkey_serialize(CTX, out32, &tweaked_pk) == 1);
    CHECK(secp256k1_memcmp_var(out32, expected3, 32) == 0);

    /* Odd-Y encoding of the same base point: x-only normalization makes the
     * result of an xonly tweak identical to the even-Y base point. */
    CHECK(secp256k1_ec_pubkey_parse(CTX, &thresh_pk, thresh_pk33_odd, 33) == 1);
    CHECK(secp256k1_frost_tweak_cache_init(CTX, &cache, &thresh_pk) == 1);
    memset(tweak, 0x02, 32);
    CHECK(secp256k1_frost_pubkey_xonly_tweak_add(CTX, &tweaked_pk, &cache, tweak) == 1);
    CHECK(secp256k1_xonly_pubkey_serialize(CTX, out32, &tweaked_pk) == 1);
    CHECK(secp256k1_memcmp_var(out32, expected1, 32) == 0);
}

static void frost_tweak_test_internal(void) {
    /* The curve order n; any tweak >= n is out of range. */
    static const unsigned char order32[32] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
        0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41
    };
    unsigned char sk[32];
    secp256k1_pubkey thresh_pk, invalid_pk;
    secp256k1_frost_tweak_cache cache, invalid_cache;
    secp256k1_xonly_pubkey tweaked_pk;
    unsigned char tweak[32];
    int i;

    memset(&invalid_pk, 0, sizeof(invalid_pk));
    memset(&invalid_cache, 0, sizeof(invalid_cache));
    testutil_random_scalar_order_b32(sk);
    CHECK(secp256k1_ec_pubkey_create(CTX, &thresh_pk, sk) == 1);
    CHECK(secp256k1_frost_tweak_cache_init(CTX, &cache, &thresh_pk) == 1);

    /* NULL and invalid argument coverage. */
    CHECK_ILLEGAL(CTX, secp256k1_frost_tweak_cache_init(CTX, NULL, &thresh_pk));
    {
        /* tweak_cache_init wipes the cache before checking arguments. */
        secp256k1_frost_tweak_cache tmp_cache = cache;
        CHECK_ILLEGAL(CTX, secp256k1_frost_tweak_cache_init(CTX, &tmp_cache, NULL));
        CHECK_ILLEGAL(CTX, secp256k1_frost_tweak_cache_init(CTX, &tmp_cache, &invalid_pk));
    }
    CHECK_ILLEGAL(CTX, secp256k1_frost_tweaked_pubkey_get(CTX, NULL, &cache));
    CHECK_ILLEGAL(CTX, secp256k1_frost_tweaked_pubkey_get(CTX, &tweaked_pk, NULL));
    CHECK_ILLEGAL(CTX, secp256k1_frost_tweaked_pubkey_get(CTX, &tweaked_pk, &invalid_cache));
    testrand256(tweak);
    {
        secp256k1_frost_tweak_cache tmp_cache = cache;
        CHECK_ILLEGAL(CTX, secp256k1_frost_pubkey_xonly_tweak_add(CTX, &tweaked_pk, NULL, tweak));
        CHECK_ILLEGAL(CTX, secp256k1_frost_pubkey_xonly_tweak_add(CTX, &tweaked_pk, &tmp_cache, NULL));
        CHECK_ILLEGAL(CTX, secp256k1_frost_pubkey_xonly_tweak_add(CTX, &tweaked_pk, &invalid_cache, tweak));
        CHECK_ILLEGAL(CTX, secp256k1_frost_pubkey_ec_tweak_add(CTX, &tweaked_pk, NULL, tweak));
        CHECK_ILLEGAL(CTX, secp256k1_frost_pubkey_ec_tweak_add(CTX, &tweaked_pk, &tmp_cache, NULL));
        CHECK_ILLEGAL(CTX, secp256k1_frost_pubkey_ec_tweak_add(CTX, &tweaked_pk, &invalid_cache, tweak));
        CHECK(secp256k1_memcmp_var(tmp_cache.data, cache.data, sizeof(cache.data)) == 0);
    }

    /* Apply a chain of random xonly/plain tweaks and cross-check each step:
     * the frost tweak must match secp256k1_xonly_pubkey_tweak_add applied to
     * xonly(current Q) or secp256k1_ec_pubkey_tweak_add applied to the full
     * current Q, respectively. The reference point ref_pk tracks the full
     * current Q. */
    {
        secp256k1_pubkey ref_pk = thresh_pk;

        for (i = 0; i < 8; i++) {
            secp256k1_xonly_pubkey ref_xonly;
            unsigned char out32[32], ref32[32];

            testrand256(tweak);
            if (testrand_bits(1)) {
                CHECK(secp256k1_frost_pubkey_xonly_tweak_add(CTX, &tweaked_pk, &cache, tweak) == 1);
                CHECK(secp256k1_xonly_pubkey_from_pubkey(CTX, &ref_xonly, NULL, &ref_pk) == 1);
                CHECK(secp256k1_xonly_pubkey_tweak_add(CTX, &ref_pk, &ref_xonly, tweak) == 1);
            } else {
                CHECK(secp256k1_frost_pubkey_ec_tweak_add(CTX, &tweaked_pk, &cache, tweak) == 1);
                CHECK(secp256k1_ec_pubkey_tweak_add(CTX, &ref_pk, tweak) == 1);
            }
            CHECK(secp256k1_xonly_pubkey_serialize(CTX, out32, &tweaked_pk) == 1);
            CHECK(secp256k1_xonly_pubkey_from_pubkey(CTX, &ref_xonly, NULL, &ref_pk) == 1);
            CHECK(secp256k1_xonly_pubkey_serialize(CTX, ref32, &ref_xonly) == 1);
            CHECK(secp256k1_memcmp_var(out32, ref32, 32) == 0);

            /* tweaked_pubkey_get agrees with the tweak_add output. */
            CHECK(secp256k1_frost_tweaked_pubkey_get(CTX, &tweaked_pk, &cache) == 1);
            CHECK(secp256k1_xonly_pubkey_serialize(CTX, ref32, &tweaked_pk) == 1);
            CHECK(secp256k1_memcmp_var(out32, ref32, 32) == 0);
        }
    }

    /* A failing tweak (out of range) must leave the cache unchanged: applying
     * a known tweak after the failed one must give the same result as applying
     * it to a cache that never saw the failed tweak. */
    {
        secp256k1_frost_tweak_cache failed_cache = cache;
        secp256k1_frost_tweak_cache backup_cache = cache;
        secp256k1_xonly_pubkey out_pk1, out_pk2;
        unsigned char ser1[32], ser2[32];

        CHECK(secp256k1_frost_pubkey_xonly_tweak_add(CTX, &tweaked_pk, &failed_cache, order32) == 0);
        CHECK(secp256k1_frost_pubkey_ec_tweak_add(CTX, &tweaked_pk, &failed_cache, order32) == 0);
        CHECK(secp256k1_memcmp_var(failed_cache.data, cache.data, sizeof(cache.data)) == 0);

        testrand256(tweak);
        CHECK(secp256k1_frost_pubkey_xonly_tweak_add(CTX, &out_pk1, &failed_cache, tweak) == 1);
        CHECK(secp256k1_frost_pubkey_xonly_tweak_add(CTX, &out_pk2, &backup_cache, tweak) == 1);
        CHECK(secp256k1_xonly_pubkey_serialize(CTX, ser1, &out_pk1) == 1);
        CHECK(secp256k1_xonly_pubkey_serialize(CTX, ser2, &out_pk2) == 1);
        CHECK(secp256k1_memcmp_var(ser1, ser2, 32) == 0);
    }
}
REPEAT_TEST(frost_tweak_test)

/* Fixed-value tests of nonce generation and aggregation (BIP 445 NonceGen and
 * NonceAgg). The expected values have been verified against the BIP 445
 * Python reference implementation. */
static void frost_nonce_vector_test(void) {
    static const unsigned char pubshare33[33] = {
        0x03, 0x8f, 0x88, 0x0d, 0xa3, 0x11, 0x06, 0xe8, 0x0e, 0xc2, 0x9e, 0xf3,
        0xe8, 0x60, 0x91, 0xc7, 0x6a, 0x3e, 0x4e, 0xc9, 0x1d, 0xdc, 0x57, 0xf4,
        0x34, 0x5e, 0x79, 0xc8, 0x10, 0x47, 0xe0, 0xe7, 0x61
    };
    static const unsigned char thresh_pk32[32] = {
        0x84, 0xbf, 0x75, 0x62, 0x26, 0x2b, 0xbd, 0x69, 0x40, 0x08, 0x57, 0x48,
        0xf3, 0xbe, 0x6a, 0xfa, 0x52, 0xae, 0x31, 0x71, 0x55, 0x18, 0x1e, 0xce,
        0x31, 0xb6, 0x63, 0x51, 0xcc, 0xff, 0xa4, 0xb0
    };
    static const unsigned char msg[] = "frost test message";
    static const unsigned char expected_full_secnonce[64] = {
        0xc8, 0x5b, 0xe4, 0xd1, 0x05, 0x92, 0xcb, 0xf3, 0x94, 0xe6, 0xe2, 0x7f,
        0x7c, 0xa8, 0x78, 0x46, 0x4b, 0x1b, 0xd0, 0x3e, 0x81, 0x6a, 0x7a, 0x77,
        0xec, 0xf2, 0x93, 0x7e, 0x13, 0xdf, 0x8b, 0x16, 0x5e, 0x8c, 0xc9, 0x24,
        0x00, 0xd9, 0xa8, 0x4d, 0xa5, 0x3e, 0xfb, 0x9b, 0x25, 0x7b, 0x62, 0x37,
        0x65, 0x76, 0xb4, 0x2d, 0xe5, 0x74, 0xec, 0x9d, 0x9f, 0xcf, 0x82, 0x9c,
        0xc6, 0xbd, 0x14, 0xe8
    };
    static const unsigned char expected_full_pubnonce[66] = {
        0x03, 0x2e, 0x36, 0xc1, 0x27, 0x26, 0x27, 0x31, 0x41, 0x9a, 0xa1, 0x65,
        0xa9, 0xcc, 0xce, 0xcd, 0xb0, 0x03, 0x1c, 0x50, 0x19, 0xe1, 0x24, 0xb6,
        0x9c, 0x18, 0xd7, 0xa7, 0x5a, 0xa4, 0xa2, 0x27, 0x7c, 0x03, 0x77, 0x53,
        0xb9, 0xd7, 0xaf, 0x60, 0x16, 0x4a, 0x27, 0x18, 0x79, 0x2e, 0xa4, 0x95,
        0x60, 0xc7, 0xe1, 0xfe, 0x13, 0x7b, 0xea, 0xc1, 0x3d, 0x43, 0x85, 0xda,
        0x5e, 0xe1, 0xd6, 0x6d, 0x35, 0x75
    };
    static const unsigned char expected_min_secnonce[64] = {
        0x3e, 0x7f, 0xc5, 0xe4, 0x3a, 0xac, 0x89, 0xce, 0x22, 0x9f, 0x07, 0x9a,
        0x2b, 0x85, 0xd3, 0x10, 0xfd, 0x6d, 0x5a, 0x8f, 0x24, 0xa2, 0xc1, 0x13,
        0xb1, 0x3e, 0xdd, 0x37, 0x40, 0x3e, 0x0a, 0x21, 0xfc, 0xea, 0x76, 0x24,
        0x34, 0x5b, 0x3f, 0xab, 0xa0, 0xd0, 0xe1, 0xb6, 0x7f, 0xce, 0xb0, 0x7c,
        0xd4, 0x7b, 0x3c, 0xc3, 0x3c, 0x7c, 0x1e, 0xd0, 0x0b, 0xd4, 0x34, 0x6a,
        0xaf, 0x4e, 0x4f, 0xc6
    };
    static const unsigned char expected_min_pubnonce[66] = {
        0x03, 0x7d, 0xc8, 0xa9, 0xd6, 0x99, 0x91, 0xd5, 0x6e, 0x50, 0xf5, 0x85,
        0xbc, 0x79, 0x0a, 0xa3, 0x6b, 0x83, 0xfd, 0x16, 0x6c, 0xa2, 0x6d, 0x16,
        0x7c, 0x66, 0x84, 0xa5, 0xa6, 0xa4, 0x7d, 0x35, 0x0d, 0x03, 0xd5, 0x9d,
        0x58, 0xe9, 0xa6, 0x63, 0xaf, 0xa6, 0xfe, 0x00, 0xe8, 0xb7, 0x3c, 0x60,
        0xde, 0x79, 0x52, 0x68, 0x8b, 0x44, 0x6d, 0xe9, 0xb7, 0x2c, 0x34, 0x9f,
        0xa5, 0xb7, 0xdb, 0x5a, 0x27, 0x3a
    };
    static const unsigned char expected_aggnonce[66] = {
        0x02, 0xca, 0x8f, 0x0a, 0x06, 0x95, 0x1f, 0xed, 0x10, 0x82, 0x96, 0x00,
        0xcb, 0x15, 0x81, 0xb1, 0xf6, 0x15, 0x31, 0xa5, 0x98, 0x97, 0xa8, 0x27,
        0x11, 0x6a, 0xd0, 0x57, 0xae, 0x91, 0x68, 0x28, 0x74, 0x03, 0xa8, 0x0f,
        0xb3, 0x5e, 0x70, 0xa9, 0xc1, 0xfd, 0x00, 0xd4, 0xcb, 0x4b, 0x79, 0x6f,
        0x60, 0xf1, 0x9d, 0x33, 0x05, 0x01, 0x86, 0x45, 0x52, 0xdb, 0xa6, 0xf1,
        0x69, 0xed, 0x8b, 0xb6, 0x8c, 0xeb
    };
    static const unsigned char expected_inf_second[33] = {
        0x02, 0x2f, 0x8c, 0x4c, 0x80, 0xa4, 0x9f, 0x4e, 0x7b, 0x97, 0x35, 0x6a,
        0xed, 0x72, 0x3c, 0x3a, 0x17, 0xb8, 0x86, 0x0a, 0x58, 0x68, 0x8e, 0x83,
        0x03, 0x0d, 0x36, 0x95, 0xbe, 0x1e, 0x5f, 0x99, 0x91
    };
    secp256k1_pubkey pubshare;
    secp256k1_frost_secnonce secnonce;
    secp256k1_frost_secnonce secnonce2;
    secp256k1_frost_pubnonce pubnonce;
    secp256k1_frost_pubnonce pubnonce2;
    secp256k1_frost_aggnonce aggnonce;
    unsigned char rand[32];
    unsigned char secshare[32];
    unsigned char extra_in[16];
    unsigned char buf[66];
    secp256k1_scalar k[2];
    secp256k1_ge ges[2];

    /* Full-input case: all optional inputs present. */
    memset(rand, 0x0a, 32);
    memset(secshare, 0x0b, 32);
    memset(extra_in, 0x0c, 16);
    CHECK(secp256k1_ec_pubkey_parse(CTX, &pubshare, pubshare33, 33) == 1);
    CHECK(secp256k1_frost_nonce_gen(CTX, &secnonce, &pubnonce, rand, secshare, &pubshare, thresh_pk32, msg, sizeof(msg) - 1, extra_in, sizeof(extra_in)) == 1);
    CHECK(secp256k1_frost_secnonce_load(CTX, k, &secnonce) == 1);
    secp256k1_scalar_get_b32(&buf[0], &k[0]);
    secp256k1_scalar_get_b32(&buf[32], &k[1]);
    CHECK(secp256k1_memcmp_var(buf, expected_full_secnonce, 64) == 0);
    CHECK(secp256k1_frost_pubnonce_serialize(CTX, buf, &pubnonce) == 1);
    CHECK(secp256k1_memcmp_var(buf, expected_full_pubnonce, 66) == 0);
    /* nonce_gen wipes the session randomness before returning. */
    CHECK(secp256k1_is_zero_array(rand, 32));

    /* Minimal case: no optional inputs. */
    memset(rand, 0x0d, 32);
    CHECK(secp256k1_frost_nonce_gen(CTX, &secnonce2, &pubnonce2, rand, NULL, NULL, NULL, NULL, 0, NULL, 0) == 1);
    CHECK(secp256k1_frost_secnonce_load(CTX, k, &secnonce2) == 1);
    secp256k1_scalar_get_b32(&buf[0], &k[0]);
    secp256k1_scalar_get_b32(&buf[32], &k[1]);
    CHECK(secp256k1_memcmp_var(buf, expected_min_secnonce, 64) == 0);
    CHECK(secp256k1_frost_pubnonce_serialize(CTX, buf, &pubnonce2) == 1);
    CHECK(secp256k1_memcmp_var(buf, expected_min_pubnonce, 66) == 0);
    CHECK(secp256k1_is_zero_array(rand, 32));

    /* Aggregating the two pubnonces. */
    {
        const secp256k1_frost_pubnonce *pubnonce_ptrs[2] = { &pubnonce, &pubnonce2 };
        CHECK(secp256k1_frost_nonce_agg(CTX, &aggnonce, NULL, pubnonce_ptrs, 2) == 1);
        CHECK(secp256k1_frost_aggnonce_serialize(CTX, buf, &aggnonce) == 1);
        CHECK(secp256k1_memcmp_var(buf, expected_aggnonce, 66) == 0);
    }

    /* A column whose sum is the point at infinity is allowed in an aggnonce
     * and serializes as 33 zero bytes. */
    {
        secp256k1_frost_pubnonce pubnonce_neg;
        const secp256k1_frost_pubnonce *pubnonce_ptrs[2] = { &pubnonce, &pubnonce_neg };

        CHECK(secp256k1_frost_pubnonce_load(CTX, ges, &pubnonce) == 1);
        secp256k1_ge_neg(&ges[0], &ges[0]);
        secp256k1_frost_pubnonce_save(&pubnonce_neg, ges);
        CHECK(secp256k1_frost_nonce_agg(CTX, &aggnonce, NULL, pubnonce_ptrs, 2) == 1);
        CHECK(secp256k1_frost_aggnonce_serialize(CTX, buf, &aggnonce) == 1);
        CHECK(secp256k1_is_zero_array(buf, 33));
        CHECK(secp256k1_memcmp_var(&buf[33], expected_inf_second, 33) == 0);

        /* An aggnonce with an infinity component can be parsed; a pubnonce
         * can not. */
        CHECK(secp256k1_frost_aggnonce_parse(CTX, &aggnonce, buf) == 1);
        CHECK(secp256k1_frost_pubnonce_parse(CTX, &pubnonce_neg, buf) == 0);
    }
}

static void frost_nonce_test_internal(void) {
    secp256k1_frost_secnonce secnonce[3];
    secp256k1_frost_pubnonce pubnonce[3];
    secp256k1_frost_aggnonce aggnonce;
    unsigned char rand[32];
    unsigned char msg[32];
    unsigned char extra_in[16];
    unsigned char secshare[32];
    unsigned char thresh_pk32[32];
    secp256k1_pubkey pubshare;
    unsigned char buf66[66];
    size_t msglen, extra_in_len;
    size_t i;
    int j;

    /* Generate nonces with randomly chosen optional inputs. */
    for (i = 0; i < 3; i++) {
        const unsigned char *secshare_ptr = NULL;
        const secp256k1_pubkey *pubshare_ptr = NULL;
        const unsigned char *thresh_pk32_ptr = NULL;
        const unsigned char *msg_ptr = NULL;
        const unsigned char *extra_in_ptr = NULL;

        testrand256(rand);
        testutil_random_scalar_order_b32(secshare);
        testrand256(thresh_pk32);
        msglen = testrand_int(sizeof(msg) + 1);
        testrand256(msg);
        extra_in_len = testrand_int(sizeof(extra_in) + 1);
        testrand256(extra_in);
        if (testrand_bits(1)) {
            secp256k1_pubkey pubshare_tmp;
            CHECK(secp256k1_ec_pubkey_create(CTX, &pubshare_tmp, secshare) == 1);
            pubshare = pubshare_tmp;
            secshare_ptr = secshare;
            pubshare_ptr = &pubshare;
        }
        if (testrand_bits(1)) {
            thresh_pk32_ptr = thresh_pk32;
        }
        if (testrand_bits(1)) {
            msg_ptr = msg;
        } else {
            msglen = 0;
        }
        if (testrand_bits(1)) {
            extra_in_ptr = extra_in;
        } else {
            extra_in_len = 0;
        }
        CHECK(secp256k1_frost_nonce_gen(CTX, &secnonce[i], &pubnonce[i], rand, secshare_ptr, pubshare_ptr, thresh_pk32_ptr, msg_ptr, msglen, extra_in_ptr, extra_in_len) == 1);
        CHECK(secp256k1_is_zero_array(rand, 32));
    }

    /* Serialize/parse round-trip preserves the internal representation. */
    for (i = 0; i < 3; i++) {
        secp256k1_frost_pubnonce parsed;
        secp256k1_ge ges[2], ges_parsed[2];

        CHECK(secp256k1_frost_pubnonce_serialize(CTX, buf66, &pubnonce[i]) == 1);
        CHECK(secp256k1_frost_pubnonce_parse(CTX, &parsed, buf66) == 1);
        CHECK(secp256k1_frost_pubnonce_load(CTX, ges, &pubnonce[i]) == 1);
        CHECK(secp256k1_frost_pubnonce_load(CTX, ges_parsed, &parsed) == 1);
        for (j = 0; j < 2; j++) {
            CHECK(secp256k1_ge_eq_var(&ges[j], &ges_parsed[j]));
        }
    }

    /* Aggregating a single pubnonce (u = 1) yields the same points. */
    {
        const secp256k1_frost_pubnonce *pubnonce_ptrs[1] = { &pubnonce[0] };
        secp256k1_ge ges[2], ges_agg[2];

        CHECK(secp256k1_frost_nonce_agg(CTX, &aggnonce, NULL, pubnonce_ptrs, 1) == 1);
        CHECK(secp256k1_frost_pubnonce_load(CTX, ges, &pubnonce[0]) == 1);
        CHECK(secp256k1_frost_aggnonce_load(CTX, ges_agg, &aggnonce) == 1);
        for (j = 0; j < 2; j++) {
            CHECK(secp256k1_ge_eq_var(&ges[j], &ges_agg[j]));
        }
    }

    /* Aggregating u nonces matches the manual column sums. */
    {
        const secp256k1_frost_pubnonce *pubnonce_ptrs[3] = { &pubnonce[0], &pubnonce[1], &pubnonce[2] };
        secp256k1_gej sumj[2];
        secp256k1_ge sums[2], ges_agg[2];

        CHECK(secp256k1_frost_nonce_agg(CTX, &aggnonce, NULL, pubnonce_ptrs, 3) == 1);
        secp256k1_gej_set_infinity(&sumj[0]);
        secp256k1_gej_set_infinity(&sumj[1]);
        for (i = 0; i < 3; i++) {
            secp256k1_ge ges[2];
            CHECK(secp256k1_frost_pubnonce_load(CTX, ges, &pubnonce[i]) == 1);
            for (j = 0; j < 2; j++) {
                secp256k1_gej_add_ge_var(&sumj[j], &sumj[j], &ges[j], NULL);
            }
        }
        secp256k1_ge_set_all_gej_var(sums, sumj, 2);
        CHECK(secp256k1_frost_aggnonce_load(CTX, ges_agg, &aggnonce) == 1);
        for (j = 0; j < 2; j++) {
            CHECK(secp256k1_ge_eq_var(&sums[j], &ges_agg[j]));
        }
    }

    /* A NULL array element is a missing contribution: nonce_agg fails and
     * reports its index. */
    {
        const secp256k1_frost_pubnonce *pubnonce_ptrs[3] = { &pubnonce[0], &pubnonce[1], &pubnonce[2] };
        size_t null_index = testrand_int(3);
        size_t error_index = 0xFF;

        pubnonce_ptrs[null_index] = NULL;
        CHECK(secp256k1_frost_nonce_agg(CTX, &aggnonce, &error_index, pubnonce_ptrs, 3) == 0);
        CHECK(error_index == null_index);
        CHECK(secp256k1_frost_nonce_agg(CTX, &aggnonce, NULL, pubnonce_ptrs, 3) == 0);
    }

    /* Domain separation: changing any optional input changes the pubnonce. */
    {
        unsigned char buf_base[66], buf_variant[66];
        unsigned char rand_copy[32];

        testrand256(rand);
        memcpy(rand_copy, rand, 32);
        CHECK(secp256k1_frost_nonce_gen(CTX, &secnonce[0], &pubnonce[0], rand_copy, NULL, NULL, NULL, NULL, 0, NULL, 0) == 1);
        CHECK(secp256k1_frost_pubnonce_serialize(CTX, buf_base, &pubnonce[0]) == 1);

        /* msg = NULL differs from msg present (even when empty). */
        memcpy(rand_copy, rand, 32);
        CHECK(secp256k1_frost_nonce_gen(CTX, &secnonce[0], &pubnonce[1], rand_copy, NULL, NULL, NULL, msg, 0, NULL, 0) == 1);
        CHECK(secp256k1_frost_pubnonce_serialize(CTX, buf_variant, &pubnonce[1]) == 1);
        CHECK(secp256k1_memcmp_var(buf_base, buf_variant, 66) != 0);

        /* A different msg. */
        memcpy(rand_copy, rand, 32);
        CHECK(secp256k1_frost_nonce_gen(CTX, &secnonce[0], &pubnonce[1], rand_copy, NULL, NULL, NULL, msg, 1, NULL, 0) == 1);
        CHECK(secp256k1_frost_pubnonce_serialize(CTX, buf_variant, &pubnonce[1]) == 1);
        CHECK(secp256k1_memcmp_var(buf_base, buf_variant, 66) != 0);

        /* extra_in present. */
        memcpy(rand_copy, rand, 32);
        CHECK(secp256k1_frost_nonce_gen(CTX, &secnonce[0], &pubnonce[1], rand_copy, NULL, NULL, NULL, NULL, 0, extra_in, 1) == 1);
        CHECK(secp256k1_frost_pubnonce_serialize(CTX, buf_variant, &pubnonce[1]) == 1);
        CHECK(secp256k1_memcmp_var(buf_base, buf_variant, 66) != 0);

        /* secshare and pubshare present. */
        testutil_random_scalar_order_b32(secshare);
        CHECK(secp256k1_ec_pubkey_create(CTX, &pubshare, secshare) == 1);
        memcpy(rand_copy, rand, 32);
        CHECK(secp256k1_frost_nonce_gen(CTX, &secnonce[0], &pubnonce[1], rand_copy, secshare, &pubshare, NULL, NULL, 0, NULL, 0) == 1);
        CHECK(secp256k1_frost_pubnonce_serialize(CTX, buf_variant, &pubnonce[1]) == 1);
        CHECK(secp256k1_memcmp_var(buf_base, buf_variant, 66) != 0);

        /* thresh_pk32 present. */
        testrand256(thresh_pk32);
        memcpy(rand_copy, rand, 32);
        CHECK(secp256k1_frost_nonce_gen(CTX, &secnonce[0], &pubnonce[1], rand_copy, NULL, NULL, thresh_pk32, NULL, 0, NULL, 0) == 1);
        CHECK(secp256k1_frost_pubnonce_serialize(CTX, buf_variant, &pubnonce[1]) == 1);
        CHECK(secp256k1_memcmp_var(buf_base, buf_variant, 66) != 0);
    }

    /* Invalid arguments. */
    testrand256(rand);
    testutil_random_scalar_order_b32(secshare);
    CHECK_ILLEGAL(STATIC_CTX, secp256k1_frost_nonce_gen(STATIC_CTX, &secnonce[0], &pubnonce[0], rand, NULL, NULL, NULL, NULL, 0, NULL, 0));
    CHECK_ILLEGAL(CTX, secp256k1_frost_nonce_gen(CTX, NULL, &pubnonce[0], rand, NULL, NULL, NULL, NULL, 0, NULL, 0));
    CHECK_ILLEGAL(CTX, secp256k1_frost_nonce_gen(CTX, &secnonce[0], NULL, rand, NULL, NULL, NULL, NULL, 0, NULL, 0));
    CHECK_ILLEGAL(CTX, secp256k1_frost_nonce_gen(CTX, &secnonce[0], &pubnonce[0], NULL, NULL, NULL, NULL, NULL, 0, NULL, 0));
    CHECK_ILLEGAL(CTX, secp256k1_frost_nonce_gen(CTX, &secnonce[0], &pubnonce[0], rand, NULL, NULL, NULL, NULL, 1, NULL, 0));
    CHECK_ILLEGAL(CTX, secp256k1_frost_nonce_gen(CTX, &secnonce[0], &pubnonce[0], rand, NULL, NULL, NULL, NULL, 0, NULL, 1));

    /* An invalid secshare (zero) makes nonce_gen fail and still wipes the
     * session randomness. */
    {
        unsigned char zero_seckey[32] = { 0 };
        CHECK(secp256k1_frost_nonce_gen(CTX, &secnonce[0], &pubnonce[0], rand, zero_seckey, NULL, NULL, NULL, 0, NULL, 0) == 0);
        CHECK(secp256k1_is_zero_array(rand, 32));
    }

    /* nonce_agg argument validation. */
    {
        const secp256k1_frost_pubnonce *pubnonce_ptrs[3] = { &pubnonce[0], &pubnonce[1], &pubnonce[2] };
        CHECK_ILLEGAL(CTX, secp256k1_frost_nonce_agg(CTX, NULL, NULL, pubnonce_ptrs, 3));
        CHECK_ILLEGAL(CTX, secp256k1_frost_nonce_agg(CTX, &aggnonce, NULL, NULL, 3));
        CHECK_ILLEGAL(CTX, secp256k1_frost_nonce_agg(CTX, &aggnonce, NULL, pubnonce_ptrs, 0));
    }
}
REPEAT_TEST(frost_nonce_test)

static const struct tf_test_entry tests_frost[] = {
    CASE1(frost_trusted_dealer_vector_test),
    CASE1(frost_trusted_dealer_test),
    CASE1(frost_tweak_vector_test),
    CASE1(frost_tweak_test),
    CASE1(frost_nonce_vector_test),
    CASE1(frost_nonce_test),
};

#endif
