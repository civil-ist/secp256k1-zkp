/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_FROST_ENROLLMENT_TESTS_IMPL_H
#define SECP256K1_MODULE_FROST_ENROLLMENT_TESTS_IMPL_H

#include "../../../include/secp256k1_frost_enrollment.h"

/* Everything one enrollment run needs, so a test can set one up in a line and
 * then poke at individual pieces. */
typedef struct {
    size_t n, t, u;
    uint32_t new_id;
    unsigned char thresh_sk[32];
    unsigned char secshares[SECP256K1_FROST_MAX_PARTICIPANTS][32];
    secp256k1_pubkey pubshares[SECP256K1_FROST_MAX_PARTICIPANTS];
    secp256k1_pubkey thresh_pk;
    uint32_t ids[SECP256K1_FROST_MAX_PARTICIPANTS];

    /* shares[i][j] is what helper ids[i] produced for helper ids[j]. */
    unsigned char shares[SECP256K1_FROST_MAX_PARTICIPANTS][SECP256K1_FROST_MAX_PARTICIPANTS * 32];
    unsigned char params_hashes[SECP256K1_FROST_MAX_PARTICIPANTS][32];
    unsigned char sigmas[SECP256K1_FROST_MAX_PARTICIPANTS * 32];

    secp256k1_pubkey new_pubshare;
    unsigned char new_secshare[32];
} frost_enrollment_test_run;

/* Deals a fresh (t, n) group and fills in the helper set: the first u
 * identifiers that are not new_id, in ascending order. */
static void frost_enrollment_test_deal(frost_enrollment_test_run *r, size_t n, size_t t, size_t u, uint32_t new_id) {
    size_t i, k;

    r->n = n;
    r->t = t;
    r->u = u;
    r->new_id = new_id;
    testrand256(r->thresh_sk);
    CHECK(secp256k1_frost_trusted_dealer_keygen(CTX, r->secshares[0], &r->thresh_pk, r->pubshares, n, (uint32_t)t, r->thresh_sk) == 1);
    k = 0;
    for (i = 0; i < n && k < u; i++) {
        if ((uint32_t)i == new_id) {
            continue;
        }
        r->ids[k] = (uint32_t)i;
        k++;
    }
    CHECK(k == u);
}

/* Runs round 1.1 for every helper. */
static void frost_enrollment_test_round1_gen(frost_enrollment_test_run *r) {
    size_t i;

    for (i = 0; i < r->u; i++) {
        unsigned char secrand[32];
        testrand256(secrand);
        CHECK(secp256k1_frost_enrollment_shares_gen(CTX, r->shares[i], r->params_hashes[i], secrand, r->secshares[r->ids[i]], &r->thresh_pk, r->ids, r->u, r->ids[i], r->new_id, r->n, (uint32_t)r->t) == 1);
        CHECK(secp256k1_is_zero_array(secrand, sizeof(secrand)));
    }
}

/* Runs round 1.2 for every helper, transposing the round 1.1 outputs on the
 * way: helper j aggregates entry j of every helper's share buffer. */
static void frost_enrollment_test_round1_agg(frost_enrollment_test_run *r) {
    size_t i, j;

    for (j = 0; j < r->u; j++) {
        unsigned char all_shares[SECP256K1_FROST_MAX_PARTICIPANTS * 32];
        unsigned char received[SECP256K1_FROST_MAX_PARTICIPANTS * 32];
        uint32_t mismatch_id = 0;

        memset(received, 0, r->u * 32);
        for (i = 0; i < r->u; i++) {
            memcpy(&all_shares[32 * i], &r->shares[i][32 * j], 32);
            if (i != j) {
                memcpy(&received[32 * i], r->params_hashes[i], 32);
            }
        }
        CHECK(secp256k1_frost_enrollment_share_agg(CTX, &r->sigmas[32 * j], &mismatch_id, all_shares, received, &r->thresh_pk, r->ids, r->u, r->ids[j], r->new_id, r->n, (uint32_t)r->t) == 1);
        CHECK(mismatch_id == UINT32_MAX);
    }
}

/* Runs round 2, with both optional checks enabled. */
static void frost_enrollment_test_round2(frost_enrollment_test_run *r) {
    CHECK(secp256k1_frost_enrollment_pubshare_derive(CTX, &r->new_pubshare, r->pubshares, r->ids, r->u, r->new_id, r->n, (uint32_t)r->t) == 1);
    CHECK(secp256k1_frost_enrollment_secshare_gen(CTX, r->new_secshare, r->sigmas, &r->thresh_pk, r->ids, r->u, r->new_id, r->n, (uint32_t)r->t, r->params_hashes[0], &r->new_pubshare) == 1);
}

static void frost_enrollment_test_full_run(frost_enrollment_test_run *r, size_t n, size_t t, size_t u, uint32_t new_id) {
    frost_enrollment_test_deal(r, n, t, u, new_id);
    frost_enrollment_test_round1_gen(r);
    frost_enrollment_test_round1_agg(r);
    frost_enrollment_test_round2(r);
}

/* Reconstructs the threshold secret from the shares of the given identifiers
 * and checks it against the threshold public key. shares[k] must be the share
 * of ids[k]. */
static void frost_enrollment_test_check_reconstruction(const uint32_t *ids, const unsigned char *const *shares, size_t n_ids, const secp256k1_pubkey *thresh_pk) {
    secp256k1_scalar secret, share, lambda;
    secp256k1_ge pk, expected;
    secp256k1_gej pkj;
    size_t i;

    secp256k1_scalar_set_int(&secret, 0);
    for (i = 0; i < n_ids; i++) {
        CHECK(secp256k1_frost_derive_interpolating_value(&lambda, ids, n_ids, ids[i]) == 1);
        CHECK(secp256k1_scalar_set_b32_seckey(&share, shares[i]) == 1);
        secp256k1_scalar_mul(&share, &share, &lambda);
        secp256k1_scalar_add(&secret, &secret, &share);
    }
    CHECK(!secp256k1_scalar_is_zero(&secret));
    secp256k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &pkj, &secret);
    secp256k1_ge_set_gej(&pk, &pkj);
    CHECK(secp256k1_pubkey_load(CTX, &expected, thresh_pk) == 1);
    CHECK(secp256k1_ge_eq_var(&pk, &expected) == 1);
}

/* A 2-of-3 group grows to 2-of-4, and the new participant's share sits on the
 * same polynomial as the old ones: every threshold-sized subset that contains
 * it reconstructs the original threshold secret. */
static void run_frost_enrollment_smoke_test(void) {
    frost_enrollment_test_run r;
    const unsigned char *shares[2];
    uint32_t ids[2];
    size_t i;

    frost_enrollment_test_full_run(&r, 3, 2, 2, 3);

    /* The pair that ran the protocol, and every other pair including the new
     * participant. */
    for (i = 0; i < 3; i++) {
        ids[0] = (uint32_t)i;
        ids[1] = 3;
        shares[0] = r.secshares[i];
        shares[1] = r.new_secshare;
        frost_enrollment_test_check_reconstruction(ids, shares, 2, &r.thresh_pk);
    }
    /* And the old group still reconstructs, unchanged. */
    ids[0] = 0;
    ids[1] = 1;
    shares[0] = r.secshares[0];
    shares[1] = r.secshares[1];
    frost_enrollment_test_check_reconstruction(ids, shares, 2, &r.thresh_pk);
}

/* Every entry point must reject an empty helper set and leave its output
 * zeroed. This also checks that all five symbols are reachable from the test
 * binary. */
static void run_frost_enrollment_rejects_empty_set_test(void) {
    secp256k1_pubkey pk;
    secp256k1_pubkey pubshare;
    unsigned char buf32[32];
    unsigned char secrand32[32];
    unsigned char hash32[32];
    uint32_t ids[1] = { 0 };

    memset(&pk, 0, sizeof(pk));
    memset(&pubshare, 0xff, sizeof(pubshare));
    memset(secrand32, 0x11, sizeof(secrand32));

    memset(buf32, 0xff, sizeof(buf32));
    CHECK(secp256k1_frost_enrollment_params_hash(CTX, buf32, &pk, ids, 0, 0, 1, 2) == 0);
    CHECK(secp256k1_is_zero_array(buf32, sizeof(buf32)));

    memset(buf32, 0xff, sizeof(buf32));
    memset(hash32, 0xff, sizeof(hash32));
    CHECK(secp256k1_frost_enrollment_shares_gen(CTX, buf32, hash32, secrand32, buf32, &pk, ids, 0, 0, 1, 1, 2) == 0);
    CHECK(secp256k1_is_zero_array(hash32, sizeof(hash32)));

    memset(buf32, 0xff, sizeof(buf32));
    CHECK(secp256k1_frost_enrollment_share_agg(CTX, buf32, NULL, buf32, hash32, &pk, ids, 0, 0, 1, 1, 2) == 0);
    CHECK(secp256k1_is_zero_array(buf32, sizeof(buf32)));

    CHECK(secp256k1_frost_enrollment_pubshare_derive(CTX, &pubshare, &pk, ids, 0, 0, 1, 2) == 0);
    CHECK(secp256k1_is_zero_array((unsigned char *)&pubshare, sizeof(pubshare)));

    memset(buf32, 0xff, sizeof(buf32));
    CHECK(secp256k1_frost_enrollment_secshare_gen(CTX, buf32, buf32, &pk, ids, 0, 0, 1, 2, NULL, NULL) == 0);
    CHECK(secp256k1_is_zero_array(buf32, sizeof(buf32)));
}

static const struct tf_test_entry tests_frost_enrollment[] = {
    CASE1(run_frost_enrollment_smoke_test),
    CASE1(run_frost_enrollment_rejects_empty_set_test),
};

#endif /* SECP256K1_MODULE_FROST_ENROLLMENT_TESTS_IMPL_H */
