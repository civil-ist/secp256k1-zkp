/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_FROST_REFRESH_TESTS_IMPL_H
#define SECP256K1_MODULE_FROST_REFRESH_TESTS_IMPL_H

#include "../../../include/secp256k1_frost_refresh.h"
#include "../../../include/secp256k1_frost.h"
#include "../../../include/secp256k1_schnorrsig.h"

#include "vectors.h"

/* Small groups only: the properties do not depend on size, and the buffers
 * are static. */
#define FROST_REFRESH_TEST_N_MAX 8
#define FROST_REFRESH_TEST_PMSG1_MAX (33 * (FROST_REFRESH_TEST_N_MAX - 1) + 33 + 32 * FROST_REFRESH_TEST_N_MAX)
#define FROST_REFRESH_TEST_CMSG1_MAX (33 * (FROST_REFRESH_TEST_N_MAX - 1) + 65 * FROST_REFRESH_TEST_N_MAX)
#define FROST_REFRESH_TEST_RECOVERY_MAX (12 + 33 + 66 * FROST_REFRESH_TEST_N_MAX + 4 + 4 * FROST_REFRESH_TEST_N_MAX + 32 + FROST_REFRESH_TEST_CMSG1_MAX + 64 * FROST_REFRESH_TEST_N_MAX)

/* A (t, n) group and everything one refresh of it produces, so that a test can
 * run the protocol in a line and then look at, or break, any piece of it. */
typedef struct {
    size_t n, t, r;
    uint32_t generation;
    uint32_t ids[FROST_REFRESH_TEST_N_MAX];
    unsigned char refresh_id[32];

    unsigned char hostseckeys[FROST_REFRESH_TEST_N_MAX][32];
    unsigned char hostpubkeys33[33 * FROST_REFRESH_TEST_N_MAX];
    unsigned char secret[32];
    unsigned char thresh_pk33[33];
    unsigned char secshares[FROST_REFRESH_TEST_N_MAX][32];
    unsigned char pubshares33[33 * FROST_REFRESH_TEST_N_MAX];

    secp256k1_frost_refresh_params params;
    unsigned char pmsgs1[FROST_REFRESH_TEST_N_MAX][FROST_REFRESH_TEST_PMSG1_MAX];
    unsigned char cmsg1[FROST_REFRESH_TEST_CMSG1_MAX];
    unsigned char new_secshares[FROST_REFRESH_TEST_N_MAX][32];
    unsigned char new_pubshares33[FROST_REFRESH_TEST_N_MAX][33 * FROST_REFRESH_TEST_N_MAX];
    unsigned char sigs[FROST_REFRESH_TEST_N_MAX][64];
    unsigned char cmsg2[64 * FROST_REFRESH_TEST_N_MAX];
    unsigned char recovery[FROST_REFRESH_TEST_RECOVERY_MAX];
    size_t recovery_len;
} frost_refresh_test_run;

static frost_refresh_test_run frost_refresh_run_a;

/* Deals a fresh (t, n) group from a random polynomial, as ChillDKG's output
 * would look, with random host keys. Recipients are everyone but `withheld`
 * (UINT32_MAX for nobody). */
static void frost_refresh_test_deal(frost_refresh_test_run *r, size_t n, size_t t, uint32_t withheld) {
    secp256k1_scalar coeffs[FROST_REFRESH_TEST_N_MAX], share;
    secp256k1_ge coms[FROST_REFRESH_TEST_N_MAX], ge;
    secp256k1_gej gej;
    unsigned char buf[32];
    size_t i, k;

    memset(r, 0, sizeof(*r));
    r->n = n;
    r->t = t;
    for (i = 0; i < t; i++) {
        testrand256(buf);
        CHECK(secp256k1_scalar_set_b32_seckey(&coeffs[i], buf));
    }
    secp256k1_scalar_get_b32(r->secret, &coeffs[0]);
    secp256k1_chilldkg_vss_commit(CTX, coms, coeffs, t);
    secp256k1_chilldkg_point_save(r->thresh_pk33, &coms[0]);
    for (i = 0; i < n; i++) {
        secp256k1_chilldkg_vss_secshare_for(&share, coeffs, t, (uint32_t)i);
        secp256k1_scalar_get_b32(r->secshares[i], &share);
        secp256k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &gej, &share);
        secp256k1_ge_set_gej(&ge, &gej);
        secp256k1_chilldkg_point_save(r->pubshares33 + 33 * i, &ge);
        do {
            testrand256(r->hostseckeys[i]);
        } while (!secp256k1_chilldkg_hostpubkey_gen(CTX, r->hostpubkeys33 + 33 * i, r->hostseckeys[i]));
    }
    k = 0;
    for (i = 0; i < n; i++) {
        if ((uint32_t)i != withheld) {
            r->ids[k++] = (uint32_t)i;
        }
    }
    r->r = k;
    testrand256(r->refresh_id);
}

static void frost_refresh_test_params(frost_refresh_test_run *r) {
    CHECK(secp256k1_frost_refresh_params_init(CTX, &r->params, r->thresh_pk33, r->hostpubkeys33, r->pubshares33, r->n, (uint32_t)r->t, r->generation, r->ids, r->r, r->refresh_id) == 1);
}

static void frost_refresh_test_round1(frost_refresh_test_run *r) {
    size_t i;
    for (i = 0; i < r->r; i++) {
        unsigned char random32[32];
        testrand256(random32);
        CHECK(secp256k1_frost_refresh_participant_step1(CTX, r->pmsgs1[i], r->hostseckeys[r->ids[i]], &r->params, r->ids[i], random32) == 1);
    }
}

static secp256k1_chilldkg_fault frost_refresh_test_coordinate(frost_refresh_test_run *r, uint32_t *fault_index) {
    const unsigned char *ptrs[FROST_REFRESH_TEST_N_MAX];
    size_t i;
    for (i = 0; i < r->r; i++) {
        ptrs[i] = r->pmsgs1[i];
    }
    return secp256k1_frost_refresh_coordinator_step1(CTX, r->cmsg1, fault_index, ptrs, &r->params);
}

static secp256k1_chilldkg_fault frost_refresh_test_step2(frost_refresh_test_run *r, size_t pos, uint32_t *fault_index) {
    unsigned char aux[32];
    uint32_t id = r->ids[pos];
    testrand256(aux);
    return secp256k1_frost_refresh_participant_step2(CTX, r->new_secshares[id], r->new_pubshares33[pos], r->sigs[pos], fault_index, r->hostseckeys[id], r->secshares[id], &r->params, id, r->cmsg1, aux);
}

static secp256k1_chilldkg_fault frost_refresh_test_finalize(frost_refresh_test_run *r, uint32_t *fault_index) {
    const unsigned char *ptrs[FROST_REFRESH_TEST_N_MAX];
    size_t i;
    for (i = 0; i < r->r; i++) {
        ptrs[i] = r->sigs[i];
    }
    return secp256k1_frost_refresh_coordinator_finalize(CTX, r->cmsg2, fault_index, &r->params, r->cmsg1, ptrs);
}

/* The whole protocol, every step checked to succeed. */
static void frost_refresh_test_full_run(frost_refresh_test_run *r) {
    uint32_t fault_index;
    size_t i;

    frost_refresh_test_params(r);
    frost_refresh_test_round1(r);
    CHECK(frost_refresh_test_coordinate(r, &fault_index) == SECP256K1_CHILLDKG_OK);
    for (i = 0; i < r->r; i++) {
        CHECK(frost_refresh_test_step2(r, i, &fault_index) == SECP256K1_CHILLDKG_OK);
        /* Every recipient arrives at the same table. */
        CHECK(secp256k1_memcmp_var(r->new_pubshares33[i], r->new_pubshares33[0], 33 * r->n) == 0);
    }
    CHECK(frost_refresh_test_finalize(r, &fault_index) == SECP256K1_CHILLDKG_OK);
    CHECK(secp256k1_frost_refresh_participant_finalize(CTX, r->recovery, &fault_index, &r->params, r->cmsg1, r->cmsg2) == SECP256K1_CHILLDKG_OK);
    r->recovery_len = secp256k1_frost_refresh_recovery_data_len(r->n, r->r, (uint32_t)r->t);
}

/* Moves a finished run on to the next generation: the new shares and table
 * become the ones the next refresh starts from. Withheld participants keep the
 * share they had, which is no longer on the polynomial. */
static void frost_refresh_test_advance(frost_refresh_test_run *r) {
    size_t i;
    for (i = 0; i < r->r; i++) {
        memcpy(r->secshares[r->ids[i]], r->new_secshares[r->ids[i]], 32);
    }
    memcpy(r->pubshares33, r->new_pubshares33[0], 33 * r->n);
    r->generation++;
    testrand256(r->refresh_id);
}

/* lambda_i(at) over the identifiers ids, with identifier id at x = id + 1. */
static void frost_refresh_test_lagrange(secp256k1_scalar *out, const uint32_t *ids, size_t k, uint32_t me, const secp256k1_scalar *at) {
    secp256k1_scalar num, den, xm, xj, tmp;
    size_t j;

    secp256k1_scalar_set_int(&num, 1);
    secp256k1_scalar_set_int(&den, 1);
    secp256k1_scalar_set_int(&xm, me + 1);
    for (j = 0; j < k; j++) {
        if (ids[j] == me) {
            continue;
        }
        secp256k1_scalar_set_int(&xj, ids[j] + 1);
        secp256k1_scalar_negate(&tmp, &xj);
        secp256k1_scalar_add(&tmp, &tmp, at);
        secp256k1_scalar_mul(&num, &num, &tmp);
        secp256k1_scalar_negate(&tmp, &xj);
        secp256k1_scalar_add(&tmp, &tmp, &xm);
        secp256k1_scalar_mul(&den, &den, &tmp);
    }
    secp256k1_scalar_inverse_var(&den, &den);
    secp256k1_scalar_mul(out, &num, &den);
}

/* The polynomial through (ids[i], shares[i]), evaluated at `at`. */
static void frost_refresh_test_interpolate(secp256k1_scalar *out, const uint32_t *ids, unsigned char (*const shares)[32], size_t k, const secp256k1_scalar *at) {
    secp256k1_scalar lambda, s;
    size_t i;
    secp256k1_scalar_set_int(out, 0);
    for (i = 0; i < k; i++) {
        frost_refresh_test_lagrange(&lambda, ids, k, ids[i], at);
        secp256k1_scalar_set_b32(&s, shares[i], NULL);
        secp256k1_scalar_mul(&s, &s, &lambda);
        secp256k1_scalar_add(out, out, &s);
    }
}

/* Whether the shares of ids[0..k) (taken from table) reconstruct the secret. */
static int frost_refresh_test_reconstructs(const frost_refresh_test_run *r, const uint32_t *ids, size_t k, unsigned char (*const table)[32]) {
    unsigned char shares[FROST_REFRESH_TEST_N_MAX][32];
    secp256k1_scalar zero, got, want;
    size_t i;
    for (i = 0; i < k; i++) {
        memcpy(shares[i], table[ids[i]], 32);
    }
    secp256k1_scalar_set_int(&zero, 0);
    frost_refresh_test_interpolate(&got, ids, shares, k, &zero);
    secp256k1_scalar_set_b32(&want, r->secret, NULL);
    return secp256k1_scalar_eq(&got, &want);
}

/* Signs with the frost module, with the first t recipients' new shares, and
 * verifies under the threshold key the group always had. */
static void frost_refresh_test_sign(const frost_refresh_test_run *r) {
    secp256k1_frost_tweak_cache cache;
    secp256k1_frost_secnonce secnonces[FROST_REFRESH_TEST_N_MAX];
    secp256k1_frost_pubnonce pubnonces[FROST_REFRESH_TEST_N_MAX];
    const secp256k1_frost_pubnonce *pubnonce_ptrs[FROST_REFRESH_TEST_N_MAX];
    secp256k1_frost_partial_sig partial_sigs[FROST_REFRESH_TEST_N_MAX];
    const secp256k1_frost_partial_sig *partial_sig_ptrs[FROST_REFRESH_TEST_N_MAX];
    secp256k1_pubkey pubshares[FROST_REFRESH_TEST_N_MAX];
    secp256k1_pubkey thresh_pk;
    secp256k1_frost_aggnonce aggnonce;
    secp256k1_frost_session session;
    secp256k1_xonly_pubkey tweaked_pk;
    unsigned char tweaked_pk32[32];
    unsigned char msg[32];
    unsigned char sig64[64];
    uint32_t ids[FROST_REFRESH_TEST_N_MAX];
    size_t i, k = r->t;

    CHECK(secp256k1_ec_pubkey_parse(CTX, &thresh_pk, r->thresh_pk33, 33) == 1);
    for (i = 0; i < k; i++) {
        ids[i] = r->ids[i];
        CHECK(secp256k1_ec_pubkey_parse(CTX, &pubshares[i], r->new_pubshares33[0] + 33 * ids[i], 33) == 1);
    }
    testrand256(msg);
    CHECK(secp256k1_frost_tweak_cache_init(CTX, &cache, &thresh_pk) == 1);
    CHECK(secp256k1_frost_tweaked_pubkey_get(CTX, &tweaked_pk, &cache) == 1);
    CHECK(secp256k1_xonly_pubkey_serialize(CTX, tweaked_pk32, &tweaked_pk) == 1);
    for (i = 0; i < k; i++) {
        unsigned char secrand[32];
        testrand256(secrand);
        CHECK(secp256k1_frost_nonce_gen(CTX, &secnonces[i], &pubnonces[i], secrand, r->new_secshares[ids[i]], &pubshares[i], tweaked_pk32, msg, sizeof(msg), NULL, 0) == 1);
        pubnonce_ptrs[i] = &pubnonces[i];
    }
    CHECK(secp256k1_frost_nonce_agg(CTX, &aggnonce, NULL, pubnonce_ptrs, k) == 1);
    CHECK(secp256k1_frost_session_init(CTX, &session, &aggnonce, ids, pubshares, k, r->n, (uint32_t)r->t, &cache, msg, sizeof(msg)) == 1);
    for (i = 0; i < k; i++) {
        CHECK(secp256k1_frost_sign(CTX, &partial_sigs[i], &secnonces[i], r->new_secshares[ids[i]], &session, ids, pubshares, k, ids[i]) == 1);
        CHECK(secp256k1_frost_partial_sig_verify(CTX, &partial_sigs[i], &pubnonces[i], &pubshares[i], &session, ids, k, i) == 1);
        partial_sig_ptrs[i] = &partial_sigs[i];
    }
    CHECK(secp256k1_frost_partial_sig_agg(CTX, sig64, NULL, &session, partial_sig_ptrs, k) == 1);
    CHECK(secp256k1_schnorrsig_verify(CTX, sig64, msg, sizeof(msg), &tweaked_pk) == 1);
}

/* ---- the properties ------------------------------------------------------ */

/* The headline, over every small group: the key does not move, every share
 * does, the new shares reconstruct the secret, a new share mixed with old ones
 * does not, and t old shares still do -- which is why a refresh is worth only
 * as much as the deletion of the old ones. */
static void run_frost_refresh_roundtrip_test(void) {
    frost_refresh_test_run *r = &frost_refresh_run_a;
    size_t n, t;

    for (n = 2; n <= 5; n++) {
        for (t = 2; t <= n; t++) {
            uint32_t mixed_ids[FROST_REFRESH_TEST_N_MAX];
            unsigned char mixed[FROST_REFRESH_TEST_N_MAX][32];
            secp256k1_ge ge;
            size_t i;

            frost_refresh_test_deal(r, n, t, UINT32_MAX);
            frost_refresh_test_full_run(r);

            for (i = 0; i < n; i++) {
                secp256k1_scalar s;
                secp256k1_gej gej;
                unsigned char pub33[33];
                CHECK(secp256k1_memcmp_var(r->new_secshares[i], r->secshares[i], 32) != 0);
                CHECK(secp256k1_memcmp_var(r->new_pubshares33[0] + 33 * i, r->pubshares33 + 33 * i, 33) != 0);
                /* Each new share is the secret key of its new public share. */
                secp256k1_scalar_set_b32(&s, r->new_secshares[i], NULL);
                secp256k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &gej, &s);
                secp256k1_ge_set_gej(&ge, &gej);
                secp256k1_chilldkg_point_save(pub33, &ge);
                CHECK(secp256k1_memcmp_var(pub33, r->new_pubshares33[0] + 33 * i, 33) == 0);
            }
            CHECK(frost_refresh_test_reconstructs(r, r->ids, t, r->new_secshares));
            CHECK(frost_refresh_test_reconstructs(r, r->ids, t, r->secshares));

            /* t - 1 new shares and one old one: not the secret. */
            for (i = 0; i < t; i++) {
                mixed_ids[i] = r->ids[i];
                memcpy(mixed[r->ids[i]], i == 0 ? r->secshares[r->ids[i]] : r->new_secshares[r->ids[i]], 32);
            }
            CHECK(!frost_refresh_test_reconstructs(r, mixed_ids, t, mixed));

            frost_refresh_test_sign(r);
        }
    }
}

/* A withheld participant learns nothing of the new polynomial, but its public
 * share moves with everyone else's, to exactly the point a repair at its
 * identifier would give it. */
static void run_frost_refresh_withheld_test(void) {
    frost_refresh_test_run *r = &frost_refresh_run_a;
    size_t n, t;

    for (n = 3; n <= 5; n++) {
        for (t = 2; t < n; t++) {
            uint32_t withheld = (uint32_t)(n / 2);
            unsigned char shares[FROST_REFRESH_TEST_N_MAX][32];
            secp256k1_scalar at, repaired;
            secp256k1_gej gej;
            secp256k1_ge expected;
            unsigned char expected33[33];
            size_t i;

            frost_refresh_test_deal(r, n, t, withheld);
            CHECK(r->r == n - 1);
            frost_refresh_test_full_run(r);

            for (i = 0; i < t; i++) {
                memcpy(shares[i], r->new_secshares[r->ids[i]], 32);
            }
            secp256k1_scalar_set_int(&at, withheld + 1);
            frost_refresh_test_interpolate(&repaired, r->ids, shares, t, &at);
            secp256k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &gej, &repaired);
            secp256k1_ge_set_gej(&expected, &gej);
            secp256k1_chilldkg_point_save(expected33, &expected);
            CHECK(secp256k1_memcmp_var(expected33, r->new_pubshares33[0] + 33 * withheld, 33) == 0);
            CHECK(secp256k1_memcmp_var(expected33, r->pubshares33 + 33 * withheld, 33) != 0);

            /* Its old share is no longer on the polynomial. */
            {
                uint32_t mixed_ids[FROST_REFRESH_TEST_N_MAX];
                unsigned char mixed[FROST_REFRESH_TEST_N_MAX][32];
                mixed_ids[0] = withheld;
                memcpy(mixed[withheld], r->secshares[withheld], 32);
                for (i = 1; i < t; i++) {
                    mixed_ids[i] = r->ids[i];
                    memcpy(mixed[r->ids[i]], r->new_secshares[r->ids[i]], 32);
                }
                CHECK(!frost_refresh_test_reconstructs(r, mixed_ids, t, mixed));
            }

            /* And a withheld participant cannot take part. */
            {
                unsigned char random32[32], pmsg[FROST_REFRESH_TEST_PMSG1_MAX];
                testrand256(random32);
                CHECK(secp256k1_frost_refresh_participant_step1(CTX, pmsg, r->hostseckeys[withheld], &r->params, withheld, random32) == 0);
            }
            frost_refresh_test_sign(r);
        }
    }
}

/* Refreshes compose: three in a row, each starting from the last one's table,
 * with a different participant withheld from the second. */
static void run_frost_refresh_sequential_test(void) {
    frost_refresh_test_run *r = &frost_refresh_run_a;
    unsigned char first_secret[32];

    frost_refresh_test_deal(r, 5, 3, UINT32_MAX);
    memcpy(first_secret, r->secret, 32);
    frost_refresh_test_full_run(r);
    frost_refresh_test_advance(r);

    r->ids[0] = 0; r->ids[1] = 1; r->ids[2] = 3; r->ids[3] = 4;
    r->r = 4;
    frost_refresh_test_full_run(r);
    frost_refresh_test_advance(r);

    /* Participant 2 was withheld last time: its share is stale, so it cannot
     * take part in this one either, and the refresh runs without it. */
    frost_refresh_test_full_run(r);
    CHECK(r->generation == 2);
    CHECK(secp256k1_memcmp_var(r->secret, first_secret, 32) == 0);
    CHECK(frost_refresh_test_reconstructs(r, r->ids, 3, r->new_secshares));
    frost_refresh_test_sign(r);
}

/* Recovery data, the host key and the old share give back the new share; the
 * recovery data alone gives the table. */
static void run_frost_refresh_recovery_test(void) {
    frost_refresh_test_run *r = &frost_refresh_run_a;
    secp256k1_frost_refresh_params recovered;
    unsigned char share[32], table[33 * FROST_REFRESH_TEST_N_MAX], hash_a[32], hash_b[32];
    uint32_t id;
    size_t i;

    frost_refresh_test_deal(r, 4, 3, 2);
    frost_refresh_test_full_run(r);

    for (i = 0; i < r->r; i++) {
        uint32_t want = r->ids[i];
        CHECK(secp256k1_frost_refresh_participant_recover(CTX, share, table, &id, r->hostseckeys[want], r->secshares[want], r->recovery, r->recovery_len) == SECP256K1_CHILLDKG_OK);
        CHECK(id == want);
        CHECK(secp256k1_memcmp_var(share, r->new_secshares[want], 32) == 0);
        CHECK(secp256k1_memcmp_var(table, r->new_pubshares33[0], 33 * r->n) == 0);
    }

    /* A withheld participant cannot recover a share it was never dealt... */
    CHECK(secp256k1_frost_refresh_participant_recover(CTX, share, table, &id, r->hostseckeys[2], r->secshares[2], r->recovery, r->recovery_len) == SECP256K1_CHILLDKG_INVALID_INPUT);
    /* ...but anyone can learn the table. */
    CHECK(secp256k1_frost_refresh_public_recover(CTX, &recovered, table, r->recovery, r->recovery_len) == SECP256K1_CHILLDKG_OK);
    CHECK(secp256k1_memcmp_var(table, r->new_pubshares33[0], 33 * r->n) == 0);
    CHECK(secp256k1_frost_refresh_params_hash(CTX, hash_a, &recovered) == 1);
    CHECK(secp256k1_frost_refresh_params_hash(CTX, hash_b, &r->params) == 1);
    CHECK(secp256k1_memcmp_var(hash_a, hash_b, 32) == 0);

    /* The wrong old share is a caller error. */
    CHECK(secp256k1_frost_refresh_participant_recover(CTX, share, table, &id, r->hostseckeys[0], r->secshares[1], r->recovery, r->recovery_len) == SECP256K1_CHILLDKG_INVALID_INPUT);

    /* Recovery data that is truncated, or whose certificate does not verify,
     * is refused. */
    CHECK(secp256k1_frost_refresh_public_recover(CTX, NULL, table, r->recovery, r->recovery_len - 1) == SECP256K1_CHILLDKG_INVALID_INPUT);
    r->recovery[r->recovery_len - 1] ^= 1;
    CHECK(secp256k1_frost_refresh_public_recover(CTX, NULL, table, r->recovery, r->recovery_len) == SECP256K1_CHILLDKG_INVALID_INPUT);
    CHECK(secp256k1_frost_refresh_participant_recover(CTX, share, table, &id, r->hostseckeys[0], r->secshares[0], r->recovery, r->recovery_len) == SECP256K1_CHILLDKG_INVALID_INPUT);
}

/* Each kind of misbehaviour lands on the right party. */
static void run_frost_refresh_fault_test(void) {
    frost_refresh_test_run *r = &frost_refresh_run_a;
    uint32_t fault_index;
    size_t i;

    /* A dealer's pubnonce is not a point: the coordinator blames that dealer. */
    frost_refresh_test_deal(r, 4, 2, UINT32_MAX);
    frost_refresh_test_params(r);
    frost_refresh_test_round1(r);
    memset(r->pmsgs1[2] + 33 * (r->t - 1), 0, 33);
    CHECK(frost_refresh_test_coordinate(r, &fault_index) == SECP256K1_CHILLDKG_FAULTY_PARTICIPANT);
    CHECK(fault_index == 2);

    /* A ciphertext the coordinator altered: the recipient it was for cannot
     * square what it was dealt with the commitments, and cannot say who. The
     * others are unaffected. */
    frost_refresh_test_round1(r);
    CHECK(frost_refresh_test_coordinate(r, &fault_index) == SECP256K1_CHILLDKG_OK);
    r->cmsg1[33 * (r->t - 1) + 33 * r->r + 32 * 1 + 31] ^= 1;
    CHECK(frost_refresh_test_step2(r, 1, &fault_index) == SECP256K1_CHILLDKG_UNKNOWN_FAULTY_PARTICIPANT_OR_COORDINATOR);
    CHECK(frost_refresh_test_step2(r, 0, &fault_index) == SECP256K1_CHILLDKG_OK);

    /* A malformed commitment in cmsg1 is the coordinator's. */
    CHECK(frost_refresh_test_coordinate(r, &fault_index) == SECP256K1_CHILLDKG_OK);
    memset(r->cmsg1, 0xff, 33);
    CHECK(frost_refresh_test_step2(r, 0, &fault_index) == SECP256K1_CHILLDKG_FAULTY_COORDINATOR);

    /* A bad confirmation: the coordinator names it, and a certificate carrying
     * it is refused by everyone. */
    CHECK(frost_refresh_test_coordinate(r, &fault_index) == SECP256K1_CHILLDKG_OK);
    for (i = 0; i < r->r; i++) {
        CHECK(frost_refresh_test_step2(r, i, &fault_index) == SECP256K1_CHILLDKG_OK);
    }
    r->sigs[3][5] ^= 1;
    CHECK(frost_refresh_test_finalize(r, &fault_index) == SECP256K1_CHILLDKG_FAULTY_PARTICIPANT);
    CHECK(fault_index == 3);
    for (i = 0; i < r->r; i++) {
        memcpy(r->cmsg2 + 64 * i, r->sigs[i], 64);
    }
    CHECK(secp256k1_frost_refresh_participant_finalize(CTX, r->recovery, &fault_index, &r->params, r->cmsg1, r->cmsg2) == SECP256K1_CHILLDKG_FAULTY_PARTICIPANT_OR_COORDINATOR);
    CHECK(fault_index == 3);

    /* The wrong share, the wrong host key, or an identifier that is not a
     * recipient's: the caller's error, nobody's fault. */
    frost_refresh_test_deal(r, 3, 2, 1);
    frost_refresh_test_params(r);
    frost_refresh_test_round1(r);
    CHECK(frost_refresh_test_coordinate(r, &fault_index) == SECP256K1_CHILLDKG_OK);
    memcpy(r->secshares[0], r->secshares[2], 32);
    CHECK(frost_refresh_test_step2(r, 0, &fault_index) == SECP256K1_CHILLDKG_INVALID_INPUT);
    {
        unsigned char aux[32], sig[64], share[32], table[33 * FROST_REFRESH_TEST_N_MAX];
        testrand256(aux);
        CHECK(secp256k1_frost_refresh_participant_step2(CTX, share, table, sig, &fault_index, r->hostseckeys[1], r->secshares[1], &r->params, 1, r->cmsg1, aux) == SECP256K1_CHILLDKG_INVALID_INPUT);
        CHECK(secp256k1_frost_refresh_participant_step2(CTX, share, table, sig, &fault_index, r->hostseckeys[0], r->secshares[2], &r->params, 2, r->cmsg1, aux) == SECP256K1_CHILLDKG_INVALID_INPUT);
    }
}

/* Every input is bound: messages dealt under one session's parameters are
 * worthless in another's, even one that differs only in its generation. */
static void run_frost_refresh_binding_test(void) {
    frost_refresh_test_run *r = &frost_refresh_run_a;
    secp256k1_frost_refresh_params other;
    unsigned char hash_a[32], hash_b[32];
    uint32_t fault_index;

    frost_refresh_test_deal(r, 3, 2, UINT32_MAX);
    frost_refresh_test_params(r);
    frost_refresh_test_round1(r);

    CHECK(secp256k1_frost_refresh_params_init(CTX, &other, r->thresh_pk33, r->hostpubkeys33, r->pubshares33, r->n, (uint32_t)r->t, r->generation + 1, r->ids, r->r, r->refresh_id) == 1);
    CHECK(secp256k1_frost_refresh_params_hash(CTX, hash_a, &r->params) == 1);
    CHECK(secp256k1_frost_refresh_params_hash(CTX, hash_b, &other) == 1);
    CHECK(secp256k1_memcmp_var(hash_a, hash_b, 32) != 0);

    r->params = other;
    CHECK(frost_refresh_test_coordinate(r, &fault_index) == SECP256K1_CHILLDKG_OK);
    CHECK(frost_refresh_test_step2(r, 0, &fault_index) == SECP256K1_CHILLDKG_UNKNOWN_FAULTY_PARTICIPANT_OR_COORDINATOR);
}

static void run_frost_refresh_invalid_params_test(void) {
    frost_refresh_test_run *r = &frost_refresh_run_a;
    secp256k1_frost_refresh_params p;
    uint32_t ids[4];
    unsigned char zeros32[32] = { 0 }, pmsg[FROST_REFRESH_TEST_PMSG1_MAX], saved[33];

    frost_refresh_test_deal(r, 4, 3, UINT32_MAX);
    /* t = 1 has nothing to refresh; t > n and r < t are not sessions. */
    CHECK(secp256k1_frost_refresh_params_init(CTX, &p, r->thresh_pk33, r->hostpubkeys33, r->pubshares33, 4, 1, 0, r->ids, 4, r->refresh_id) == 0);
    CHECK(secp256k1_frost_refresh_params_init(CTX, &p, r->thresh_pk33, r->hostpubkeys33, r->pubshares33, 4, 5, 0, r->ids, 4, r->refresh_id) == 0);
    CHECK(secp256k1_frost_refresh_params_init(CTX, &p, r->thresh_pk33, r->hostpubkeys33, r->pubshares33, 4, 3, 0, r->ids, 2, r->refresh_id) == 0);
    /* Recipients must be strictly ascending and below n. */
    ids[0] = 0; ids[1] = 2; ids[2] = 1;
    CHECK(secp256k1_frost_refresh_params_init(CTX, &p, r->thresh_pk33, r->hostpubkeys33, r->pubshares33, 4, 3, 0, ids, 3, r->refresh_id) == 0);
    ids[0] = 0; ids[1] = 1; ids[2] = 1;
    CHECK(secp256k1_frost_refresh_params_init(CTX, &p, r->thresh_pk33, r->hostpubkeys33, r->pubshares33, 4, 3, 0, ids, 3, r->refresh_id) == 0);
    ids[0] = 0; ids[1] = 1; ids[2] = 4;
    CHECK(secp256k1_frost_refresh_params_init(CTX, &p, r->thresh_pk33, r->hostpubkeys33, r->pubshares33, 4, 3, 0, ids, 3, r->refresh_id) == 0);
    /* Duplicate host keys, and a public share that is not a point. */
    memcpy(saved, r->hostpubkeys33 + 33, 33);
    memcpy(r->hostpubkeys33 + 33, r->hostpubkeys33, 33);
    CHECK(secp256k1_frost_refresh_params_init(CTX, &p, r->thresh_pk33, r->hostpubkeys33, r->pubshares33, 4, 3, 0, r->ids, 4, r->refresh_id) == 0);
    memcpy(r->hostpubkeys33 + 33, saved, 33);
    memcpy(saved, r->pubshares33 + 66, 33);
    memset(r->pubshares33 + 66, 0, 33);
    CHECK(secp256k1_frost_refresh_params_init(CTX, &p, r->thresh_pk33, r->hostpubkeys33, r->pubshares33, 4, 3, 0, r->ids, 4, r->refresh_id) == 0);
    memcpy(r->pubshares33 + 66, saved, 33);
    CHECK(secp256k1_frost_refresh_params_init(CTX, &p, r->thresh_pk33, r->hostpubkeys33, r->pubshares33, 4, 3, 0, r->ids, 4, r->refresh_id) == 1);

    /* Round 1 refuses zero randomness and a host key that is not the
     * identifier's. */
    CHECK(secp256k1_frost_refresh_participant_step1(CTX, pmsg, r->hostseckeys[0], &p, 0, zeros32) == 0);
    CHECK(secp256k1_frost_refresh_participant_step1(CTX, pmsg, r->hostseckeys[1], &p, 0, r->refresh_id) == 0);
    CHECK(secp256k1_frost_refresh_participant_step1(CTX, pmsg, r->hostseckeys[0], &p, 0, r->refresh_id) == 1);
}

static void run_frost_refresh_lengths_test(void) {
    frost_refresh_test_run *r = &frost_refresh_run_a;
    unsigned char ser[12 + 33 + 66 * FROST_REFRESH_TEST_N_MAX + 4 + 4 * FROST_REFRESH_TEST_N_MAX + 32];

    frost_refresh_test_deal(r, 5, 3, 4);
    frost_refresh_test_full_run(r);
    CHECK(secp256k1_frost_refresh_participant_msg1_len(4, 3) == 33 * 2 + 33 + 32 * 4);
    CHECK(secp256k1_frost_refresh_coordinator_msg1_len(4, 3) == 33 * 2 + 65 * 4);
    CHECK(secp256k1_frost_refresh_participant_msg2_len() == 64);
    CHECK(secp256k1_frost_refresh_coordinator_msg2_len(4) == 256);
    CHECK(secp256k1_frost_refresh_params_serialized_len(5, 4) == 12 + 33 + 330 + 4 + 16 + 32);
    CHECK(r->recovery_len == secp256k1_frost_refresh_params_serialized_len(5, 4) + secp256k1_frost_refresh_coordinator_msg1_len(4, 3) + 256);
    CHECK(secp256k1_frost_refresh_params_serialize(CTX, ser, &r->params) == 1);
    CHECK(secp256k1_memcmp_var(ser, r->recovery, secp256k1_frost_refresh_params_serialized_len(5, 4)) == 0);

    /* Serialization round-trips, and parsing refuses anything but exactly one
     * valid serialization. */
    {
        secp256k1_frost_refresh_params parsed;
        unsigned char hash_a[32], hash_b[32];
        size_t len = secp256k1_frost_refresh_params_serialized_len(5, 4);
        CHECK(secp256k1_frost_refresh_params_parse(CTX, &parsed, ser, len) == 1);
        CHECK(secp256k1_frost_refresh_params_hash(CTX, hash_a, &parsed) == 1);
        CHECK(secp256k1_frost_refresh_params_hash(CTX, hash_b, &r->params) == 1);
        CHECK(secp256k1_memcmp_var(hash_a, hash_b, 32) == 0);
        CHECK(secp256k1_frost_refresh_params_parse(CTX, &parsed, ser, len - 1) == 0);
        CHECK(secp256k1_frost_refresh_params_parse(CTX, &parsed, r->recovery, r->recovery_len) == 0);
        ser[12 + 33 + 330 + 4 + 3] = 9;
        CHECK(secp256k1_frost_refresh_params_parse(CTX, &parsed, ser, len) == 0);
    }
}

/* The frozen vectors from tools/test_vectors_frost_refresh_generate.py: every
 * message and output byte for byte, from fixed inputs. */
static void run_frost_refresh_vectors_test(void) {
    size_t c;

    for (c = 0; c < sizeof(frost_refresh_vectors) / sizeof(frost_refresh_vectors[0]); c++) {
        const struct frost_refresh_vec_case *v = &frost_refresh_vectors[c];
        secp256k1_frost_refresh_params params;
        unsigned char hostpubkeys33[33 * FROST_REFRESH_VEC_MAX_N];
        unsigned char hash32[32];
        unsigned char pmsgs1[FROST_REFRESH_VEC_MAX_N][FROST_REFRESH_TEST_PMSG1_MAX];
        const unsigned char *ptrs[FROST_REFRESH_VEC_MAX_N];
        unsigned char cmsg1[FROST_REFRESH_TEST_CMSG1_MAX];
        unsigned char share[32], table[33 * FROST_REFRESH_VEC_MAX_N], sig[64];
        unsigned char sigs[FROST_REFRESH_VEC_MAX_N][64];
        unsigned char cmsg2[64 * FROST_REFRESH_VEC_MAX_N];
        uint32_t fault_index;
        size_t i;
        size_t pmsg1_len = secp256k1_frost_refresh_participant_msg1_len(v->n_recipients, v->threshold);
        size_t cmsg1_len = secp256k1_frost_refresh_coordinator_msg1_len(v->n_recipients, v->threshold);

        for (i = 0; i < v->n; i++) {
            CHECK(secp256k1_chilldkg_hostpubkey_gen(CTX, hostpubkeys33 + 33 * i, v->hostseckeys[i]) == 1);
        }
        CHECK(secp256k1_frost_refresh_params_init(CTX, &params, v->thresh_pk, hostpubkeys33, v->pubshares, v->n, v->threshold, v->generation, v->recipient_ids, v->n_recipients, v->refresh_id) == 1);
        CHECK(secp256k1_frost_refresh_params_hash(CTX, hash32, &params) == 1);
        CHECK(secp256k1_memcmp_var(hash32, v->params_hash, 32) == 0);

        for (i = 0; i < v->n_recipients; i++) {
            CHECK(secp256k1_frost_refresh_participant_step1(CTX, pmsgs1[i], v->hostseckeys[v->recipient_ids[i]], &params, v->recipient_ids[i], v->randoms[i]) == 1);
            CHECK(secp256k1_memcmp_var(pmsgs1[i], v->pmsgs1[i], pmsg1_len) == 0);
            ptrs[i] = pmsgs1[i];
        }
        CHECK(secp256k1_frost_refresh_coordinator_step1(CTX, cmsg1, &fault_index, ptrs, &params) == SECP256K1_CHILLDKG_OK);
        CHECK(secp256k1_memcmp_var(cmsg1, v->cmsg1, cmsg1_len) == 0);

        for (i = 0; i < v->n_recipients; i++) {
            uint32_t id = v->recipient_ids[i];
            CHECK(secp256k1_frost_refresh_participant_step2(CTX, share, table, sig, &fault_index, v->hostseckeys[id], v->secshares[id], &params, id, cmsg1, v->aux_rands[i]) == SECP256K1_CHILLDKG_OK);
            CHECK(secp256k1_memcmp_var(share, v->new_secshares[id], 32) == 0);
            CHECK(secp256k1_memcmp_var(table, v->new_pubshares, 33 * v->n) == 0);
            CHECK(secp256k1_memcmp_var(sig, v->sigs[i], 64) == 0);
            memcpy(sigs[i], sig, 64);
            ptrs[i] = sigs[i];
        }
        CHECK(secp256k1_frost_refresh_coordinator_finalize(CTX, cmsg2, &fault_index, &params, cmsg1, ptrs) == SECP256K1_CHILLDKG_OK);
    }
}

static const struct tf_test_entry tests_frost_refresh[] = {
    CASE1(run_frost_refresh_vectors_test),
    CASE1(run_frost_refresh_roundtrip_test),
    CASE1(run_frost_refresh_withheld_test),
    CASE1(run_frost_refresh_sequential_test),
    CASE1(run_frost_refresh_recovery_test),
    CASE1(run_frost_refresh_fault_test),
    CASE1(run_frost_refresh_binding_test),
    CASE1(run_frost_refresh_invalid_params_test),
    CASE1(run_frost_refresh_lengths_test),
};

#endif /* SECP256K1_MODULE_FROST_REFRESH_TESTS_IMPL_H */
