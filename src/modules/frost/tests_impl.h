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

static const struct tf_test_entry tests_frost[] = {
    CASE1(frost_trusted_dealer_vector_test),
    CASE1(frost_trusted_dealer_test),
};

#endif
