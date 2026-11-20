/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_TESTS_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_TESTS_IMPL_H

#include "../../../include/secp256k1_confederation.h"
#include "config_impl.h"
#include "vectors.h"

static void run_confederation_descriptor_vector_test(void) {
    secp256k1_confederation_rpd rpd, bad_rpd;
    secp256k1_confederation_ksd ksd, bad_ksd;
    unsigned char buf[2048];
    unsigned char hash[32];
    size_t len;
    uint32_t i;

    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_rpd_validate(CTX, &rpd) == 1);
    CHECK(secp256k1_confederation_rpd_serialized_size(CTX, &rpd) == sizeof(confederation_vec_rpd));
    CHECK(secp256k1_confederation_rpd_hash(CTX, hash, &rpd) == 1);
    CHECK(secp256k1_memcmp_var(hash, confederation_vec_rpd_hash, 32) == 0);
    len = sizeof(buf);
    CHECK(secp256k1_confederation_rpd_serialize(CTX, buf, &len, &rpd) == 1);
    CHECK(len == sizeof(confederation_vec_rpd));
    CHECK(secp256k1_memcmp_var(buf, confederation_vec_rpd, len) == 0);

    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);
    CHECK(secp256k1_confederation_ksd_validate(CTX, &ksd, &rpd) == 1);
    CHECK(secp256k1_confederation_ksd_serialized_size(CTX, &ksd, &rpd) == sizeof(confederation_vec_ksd));
    CHECK(secp256k1_confederation_ksd_hash(CTX, hash, &ksd, &rpd) == 1);
    CHECK(secp256k1_memcmp_var(hash, confederation_vec_ksd_hash, 32) == 0);
    len = sizeof(buf);
    CHECK(secp256k1_confederation_ksd_serialize(CTX, buf, &len, &ksd, &rpd) == 1);
    CHECK(len == sizeof(confederation_vec_ksd));
    CHECK(secp256k1_memcmp_var(buf, confederation_vec_ksd, len) == 0);

    {
        const secp256k1_confederation_ksd_internal *internal = secp256k1_confederation_ksd_get(&ksd);
        CHECK(secp256k1_ge_eq_var(&internal->x, &internal->outer[0]));
        CHECK(secp256k1_ge_eq_var(&internal->inner[0], &internal->inner[0]));
        for (i = 0; i < 3; i++) {
            secp256k1_ge expected;
            secp256k1_eckey_pubkey_parse(&expected, i == 0 ? confederation_vec_y_0 : (i == 1 ? confederation_vec_y_1 : confederation_vec_y_2), 33);
            CHECK(secp256k1_ge_eq_var(&internal->inner[2 * i], &expected));
        }
        for (i = 0; i < 9; i++) {
            static const unsigned char *const expected_hex[9] = {
                confederation_vec_pubshare_0, confederation_vec_pubshare_1, confederation_vec_pubshare_2,
                confederation_vec_pubshare_3, confederation_vec_pubshare_4, confederation_vec_pubshare_5,
                confederation_vec_pubshare_6, confederation_vec_pubshare_7, confederation_vec_pubshare_8
            };
            secp256k1_ge expected;
            secp256k1_eckey_pubkey_parse(&expected, expected_hex[i], 33);
            CHECK(secp256k1_ge_eq_var(&internal->pubshares[i], &expected));
        }
    }

    bad_rpd = rpd;
    secp256k1_confederation_rpd_mut(&bad_rpd)->groups[0].threshold = 1;
    CHECK(secp256k1_confederation_rpd_validate(CTX, &bad_rpd) == 0);
    CHECK(secp256k1_confederation_rpd_serialized_size(CTX, &bad_rpd) == 0);
    bad_rpd = rpd;
    memcpy(secp256k1_confederation_rpd_mut(&bad_rpd)->roles[1].host_pubkey,
           secp256k1_confederation_rpd_mut(&bad_rpd)->roles[0].host_pubkey, 33);
    CHECK(secp256k1_confederation_rpd_validate(CTX, &bad_rpd) == 0);
    bad_rpd = rpd;
    secp256k1_confederation_rpd_mut(&bad_rpd)->groups[0].group_id = 1;
    CHECK(secp256k1_confederation_rpd_validate(CTX, &bad_rpd) == 0);
    bad_rpd = rpd;
    secp256k1_confederation_rpd_mut(&bad_rpd)->roles[0].admin_id = 2;
    CHECK(secp256k1_confederation_rpd_validate(CTX, &bad_rpd) == 0);
    CHECK(secp256k1_confederation_rpd_parse(CTX, &bad_rpd, confederation_vec_rpd, 3) == 0);
    CHECK(secp256k1_confederation_rpd_parse(CTX, &bad_rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd) + 1) == 0);
    memcpy(buf, confederation_vec_rpd, 4);
    buf[0] ^= 1;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &bad_rpd, buf, 4) == 0);

    bad_ksd = ksd;
    secp256k1_confederation_ksd_mut(&bad_ksd)->rpd_hash[0] ^= 1;
    CHECK(secp256k1_confederation_ksd_validate(CTX, &bad_ksd, &rpd) == 0);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &bad_ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd) + 1, &rpd) == 0);
    bad_ksd = ksd;
    secp256k1_confederation_ksd_mut(&bad_ksd)->inner[0] = secp256k1_confederation_ksd_mut(&bad_ksd)->inner[1];
    CHECK(secp256k1_confederation_ksd_validate(CTX, &bad_ksd, &rpd) == 0);
    bad_ksd = ksd;
    secp256k1_confederation_ksd_mut(&bad_ksd)->pubshares[0] = secp256k1_confederation_ksd_mut(&bad_ksd)->pubshares[1];
    CHECK(secp256k1_confederation_ksd_validate(CTX, &bad_ksd, &rpd) == 0);
    bad_ksd = ksd;
    secp256k1_confederation_ksd_mut(&bad_ksd)->x = secp256k1_confederation_ksd_mut(&bad_ksd)->outer[1];
    CHECK(secp256k1_confederation_ksd_validate(CTX, &bad_ksd, &rpd) == 0);
    bad_ksd = ksd;
    secp256k1_confederation_ksd_mut(&bad_ksd)->outer_count = 3;
    CHECK(secp256k1_confederation_ksd_validate(CTX, &bad_ksd, &rpd) == 0);
}

static void run_confederation_smoke_test(void) {
    CHECK(SECP256K1_CONFEDERATION_VERSION == 1);
    CHECK(SECP256K1_CONFEDERATION_MAX_GROUPS == 64);
    CHECK(SECP256K1_CONFEDERATION_MAX_ROLES == 128);
}

static const struct tf_test_entry tests_confederation[] = {
    CASE1(run_confederation_smoke_test),
    CASE1(run_confederation_descriptor_vector_test),
};

#endif /* SECP256K1_MODULE_CONFEDERATION_TESTS_IMPL_H */
