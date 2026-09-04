/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_FROST_ENROLLMENT_IMPL_H
#define SECP256K1_MODULE_FROST_ENROLLMENT_IMPL_H

#include <string.h>

#include "../../../include/secp256k1.h"
#include "../../../include/secp256k1_frost_enrollment.h"

/* This module is compiled into the same translation unit as frost and is
 * included after it, so it may use frost's static internals. It adds nothing
 * to them: the Lagrange machinery, the identifier conventions and the id
 * canonicalization all come from there. */
#include "../frost/keygen.h"
#include "../frost/session.h"

#include "../../eckey.h"
#include "../../group.h"
#include "../../hash.h"
#include "../../scalar.h"
#include "../../util.h"

int secp256k1_frost_enrollment_params_hash(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t new_id, size_t n_participants, uint32_t threshold) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out32 != NULL);
    memset(out32, 0, 32);
    ARG_CHECK(thresh_pk != NULL);
    ARG_CHECK(ids != NULL);
    (void)n_ids;
    (void)new_id;
    (void)n_participants;
    (void)threshold;
    return 0;
}

int secp256k1_frost_enrollment_shares_gen(const secp256k1_context *ctx, unsigned char *shares32_out, unsigned char *params_hash32_out, unsigned char *session_secrand32, const unsigned char *secshare32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t my_id, uint32_t new_id, size_t n_participants, uint32_t threshold) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(shares32_out != NULL);
    ARG_CHECK(params_hash32_out != NULL);
    memset(params_hash32_out, 0, 32);
    ARG_CHECK(session_secrand32 != NULL);
    ARG_CHECK(secshare32 != NULL);
    ARG_CHECK(thresh_pk != NULL);
    ARG_CHECK(ids != NULL);
    (void)n_ids;
    (void)my_id;
    (void)new_id;
    (void)n_participants;
    (void)threshold;
    return 0;
}

int secp256k1_frost_enrollment_share_agg(const secp256k1_context *ctx, unsigned char *sigma32_out, uint32_t *mismatch_id, const unsigned char *all_shares32, const unsigned char *received_params_hashes32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t my_id, uint32_t new_id, size_t n_participants, uint32_t threshold) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sigma32_out != NULL);
    memset(sigma32_out, 0, 32);
    if (mismatch_id != NULL) {
        *mismatch_id = UINT32_MAX;
    }
    ARG_CHECK(all_shares32 != NULL);
    ARG_CHECK(received_params_hashes32 != NULL);
    ARG_CHECK(thresh_pk != NULL);
    ARG_CHECK(ids != NULL);
    (void)n_ids;
    (void)my_id;
    (void)new_id;
    (void)n_participants;
    (void)threshold;
    return 0;
}

int secp256k1_frost_enrollment_pubshare_derive(const secp256k1_context *ctx, secp256k1_pubkey *new_pubshare_out, const secp256k1_pubkey *pubshares, const uint32_t *ids, size_t n_ids, uint32_t new_id, size_t n_participants, uint32_t threshold) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(new_pubshare_out != NULL);
    memset(new_pubshare_out, 0, sizeof(*new_pubshare_out));
    ARG_CHECK(pubshares != NULL);
    ARG_CHECK(ids != NULL);
    (void)n_ids;
    (void)new_id;
    (void)n_participants;
    (void)threshold;
    return 0;
}

int secp256k1_frost_enrollment_secshare_gen(const secp256k1_context *ctx, unsigned char *secshare32_out, const unsigned char *sigmas32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t new_id, size_t n_participants, uint32_t threshold, const unsigned char *expected_params_hash32, const secp256k1_pubkey *expected_pubshare) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secshare32_out != NULL);
    memset(secshare32_out, 0, 32);
    ARG_CHECK(sigmas32 != NULL);
    ARG_CHECK(thresh_pk != NULL);
    ARG_CHECK(ids != NULL);
    (void)n_ids;
    (void)new_id;
    (void)n_participants;
    (void)threshold;
    (void)expected_params_hash32;
    (void)expected_pubshare;
    return 0;
}

#endif
