/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_MASK_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_MASK_IMPL_H

#include "mask.h"
#include "channel.h"
#include "../../eckey.h"
#include "../../hash.h"
#include "../../util.h"

typedef struct {
    secp256k1_confederation_role_id role;
    unsigned char matrix_hash[32];
    unsigned char ephemeral_pubnonce[33];
    uint32_t coefficient_count;
    secp256k1_ge inner[SECP256K1_CONFEDERATION_MAX_ROLES];
    uint32_t evaluation_count;
    unsigned char evaluation_hashes[32 * SECP256K1_CONFEDERATION_MAX_ROLES];
    unsigned char signature[64];
} secp256k1_confederation_mask_dealing;

static int secp256k1_confederation_mask_proposal_sign(const secp256k1_context *ctx, secp256k1_confederation_signature *out, const secp256k1_confederation_transition *proposal, const secp256k1_confederation_rpd *old_rpd, secp256k1_confederation_role_id role, const unsigned char *hostseckey32) {
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(proposal);
    unsigned char params_hash[32];
    const char *tag = t->operation == 6 ? "Confederation/reshare/proposal" : "Confederation/outer-enroll/proposal";
    if (!secp256k1_confederation_params_hash(ctx, params_hash, t)) {
        return 0;
    }
    out->role = role;
    return secp256k1_confederation_transition_evidence_sign(ctx, out->signature, old_rpd, role, hostseckey32, params_hash, tag);
}

static int secp256k1_confederation_mask_proposal_valid(const secp256k1_context *ctx, const secp256k1_confederation_transition *proposal, const secp256k1_confederation_rpd_internal *old_rpd) {
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(proposal);
    unsigned char params_hash[32];
    return secp256k1_confederation_params_hash(ctx, params_hash, t)
        && secp256k1_confederation_proposal_signers_valid(ctx, t, old_rpd, params_hash);
}

static int secp256k1_confederation_mask_weights(const secp256k1_context *ctx, secp256k1_scalar *weights, secp256k1_ge *expected, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_role_id *helpers, uint32_t helper_count, uint32_t target) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_ksd_internal *ksd = secp256k1_confederation_ksd_get(old_ksd);
    uint32_t group_counts[SECP256K1_CONFEDERATION_MAX_GROUPS] = {0};
    uint32_t group_ids[SECP256K1_CONFEDERATION_MAX_GROUPS];
    secp256k1_scalar at;
    secp256k1_gej sum;
    uint32_t previous = 0;
    uint32_t groups = 0;
    uint32_t i, j;
    (void)ctx;
    if (!secp256k1_confederation_ksd_validate(ctx, old_ksd, old_rpd)
            || (target != rpd->n_groups && target != UINT32_MAX) || helper_count == 0) {
        return 0;
    }
    if (target == UINT32_MAX) {
        secp256k1_scalar_set_int(&at, 0);
        *expected = ksd->x;
    } else {
        secp256k1_scalar_set_int(&at, target + 1);
        secp256k1_confederation_eval_commitment(expected, ksd->outer, ksd->outer_count, &at);
    }
    for (i = 0; i < helper_count; i++) {
        uint32_t index;
        if (!secp256k1_confederation_role_index(rpd, helpers[i], &index)
                || (i > 0 && index <= previous)) {
            return 0;
        }
        previous = index;
        if (group_counts[helpers[i].group_id] == 0) {
            group_ids[groups++] = helpers[i].group_id;
        }
        group_counts[helpers[i].group_id]++;
    }
    if (groups < rpd->threshold) {
        return 0;
    }
    for (i = 0; i < rpd->n_groups; i++) {
        if (group_counts[i] != 0 && group_counts[i] < rpd->groups[i].threshold) {
            return 0;
        }
    }
    secp256k1_gej_set_infinity(&sum);
    for (i = 0; i < helper_count; i++) {
        uint32_t group = helpers[i].group_id;
        uint32_t inner_coordinates[SECP256K1_CONFEDERATION_MAX_ROLES];
        uint32_t outer_coordinates[SECP256K1_CONFEDERATION_MAX_GROUPS];
        secp256k1_scalar zero, outer_lambda, inner_lambda;
        uint32_t index;
        uint32_t inner_count = 0;
        secp256k1_scalar_set_int(&zero, 0);
        for (j = 0; j < groups; j++) {
            outer_coordinates[j] = group_ids[j] + 1;
        }
        for (j = 0; j < helper_count; j++) {
            if (helpers[j].group_id == group) {
                inner_coordinates[inner_count++] = helpers[j].admin_id + 1;
            }
        }
        if (!secp256k1_confederation_lagrange(&outer_lambda, outer_coordinates, groups, group + 1, &at)
                || !secp256k1_confederation_lagrange(&inner_lambda, inner_coordinates, inner_count, helpers[i].admin_id + 1, &zero)
                || !secp256k1_confederation_role_index(rpd, helpers[i], &index)) {
            return 0;
        }
        secp256k1_scalar_mul(&weights[i], &outer_lambda, &inner_lambda);
        {
            secp256k1_gej term;
            secp256k1_gej_set_ge(&term, &ksd->pubshares[index]);
            secp256k1_ecmult(&term, &term, &weights[i], NULL);
            secp256k1_gej_add_var(&sum, &sum, &term, NULL);
        }
    }
    {
        secp256k1_ge actual;
        secp256k1_ge_set_gej_var(&actual, &sum);
        return secp256k1_ge_eq_var(&actual, expected);
    }
}

static void secp256k1_confederation_mask_channel(secp256k1_confederation_channel_context *context, const secp256k1_confederation_transition_internal *proposal, const secp256k1_confederation_rpd_internal *old_rpd, const secp256k1_confederation_rpd_internal *new_rpd, const unsigned char *params_hash32, uint32_t operation, secp256k1_confederation_role_id sender, secp256k1_confederation_role_id recipient, const secp256k1_ge *ephemeral_pub) {
    uint32_t index;
    memset(context, 0, sizeof(*context));
    context->operation = operation;
    memcpy(context->old_rpd_hash, proposal->old_rpd_hash, 32);
    memcpy(context->old_ksd_hash, proposal->old_ksd_hash, 32);
    memcpy(context->new_rpd_hash, proposal->new_rpd_hash, 32);
    context->old_config_seq = old_rpd->config_seq;
    context->old_outer_epoch = old_rpd->outer_epoch;
    context->target_share_epoch = proposal->operation == 6 ? 0 : new_rpd->groups[proposal->recipients[0].group_id].share_epoch;
    memcpy(context->session_context, proposal->proposal_session_id, 32);
    memcpy(context->params_hash, params_hash32, 32);
    context->target_group_id = proposal->operation == 6 ? UINT32_MAX : proposal->recipients[0].group_id;
    context->target_coordinate = proposal->operation == 6 ? 0 : proposal->recipients[0].group_id + 1;
    context->helpers = proposal->helpers;
    context->helper_count = proposal->helper_count;
    context->sender = sender;
    context->recipient = recipient;
    context->ephemeral_pub = *ephemeral_pub;
    if (secp256k1_confederation_role_index(operation == 10 || operation == 13 ? old_rpd : new_rpd, recipient, &index)) {
        context->recipient_index = index;
    }
    context->message_index = 0;
}

static int secp256k1_confederation_mask_read_point_ext(secp256k1_ge *out, const unsigned char *in33) {
    if (secp256k1_is_zero_array(in33, 33)) {
        secp256k1_ge_set_infinity(out);
        return 1;
    }
    return secp256k1_eckey_pubkey_parse(out, in33, 33);
}

static void secp256k1_confederation_mask_row_hash(const secp256k1_context *ctx, unsigned char *out32, const unsigned char *params_hash32, uint32_t operation, secp256k1_confederation_role_id source, const unsigned char *ephemeral_pubnonce33, const unsigned char *commitments33, uint32_t count) {
    secp256k1_sha256 sha;
    unsigned char role[8];
    const char *tag = operation == 6 ? "Confederation/reshare/row" : "Confederation/outer-enroll/row";
    secp256k1_write_be32(role, source.group_id);
    secp256k1_write_be32(role + 4, source.admin_id);
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)tag, strlen(tag));
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, params_hash32, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, role, 8);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, ephemeral_pubnonce33, 33);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, commitments33, 33 * (size_t)count);
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
}

static int secp256k1_confederation_mask_delta_row(const secp256k1_context *ctx, secp256k1_confederation_mask_row *out, unsigned char *ciphertexts32, const secp256k1_confederation_transition *proposal, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_share *share, const secp256k1_scalar *weight, uint32_t source_index, const unsigned char *hostseckey32, const unsigned char *dealer_seed32) {
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(proposal);
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(old_rpd);
    const char *delta_name = t->operation == 6 ? "reshare-delta" : "outer-enroll-delta";
    uint32_t delta_operation = t->operation == 6 ? 13 : 10;
    const secp256k1_confederation_share_internal *share_internal = secp256k1_confederation_share_get(share);
    secp256k1_scalar deltas[SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_scalar weighted, delta_sum, ephemeral_sec;
    secp256k1_scalar weights[SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_ge ephemeral_pub, expected;
    unsigned char params_hash[32];
    uint32_t role_index;
    uint32_t i;
    int ret = 0;
    (void)new_rpd;
    memset(out, 0, sizeof(*out));
    secp256k1_scalar_clear(&weighted);
    secp256k1_scalar_clear(&ephemeral_sec);
    if (!secp256k1_confederation_mask_proposal_valid(ctx, proposal, rpd)) {
        goto cleanup;
    }
    if (source_index >= t->helper_count
            || !secp256k1_confederation_params_hash(ctx, params_hash, t)) {
        goto cleanup;
    }
    if (!secp256k1_confederation_mask_weights(ctx, weights, &expected, old_rpd, old_ksd, t->helpers, t->helper_count, t->operation == 6 ? UINT32_MAX : t->recipients[0].group_id)
            || !secp256k1_scalar_eq(&weights[source_index], weight)) {
        goto cleanup;
    }
    if (!secp256k1_confederation_share_validate(ctx, share, old_ksd, old_rpd)
            || t->helpers[source_index].group_id != share_internal->role.group_id
            || t->helpers[source_index].admin_id != share_internal->role.admin_id) {
        goto cleanup;
    }
    if (!secp256k1_confederation_role_index(rpd, share_internal->role, &role_index)
            || !secp256k1_confederation_host_matches_bytes(ctx, rpd, share_internal->role, hostseckey32)) {
        goto cleanup;
    }
    if (!secp256k1_confederation_channel_dealer_scalar(ctx, &ephemeral_sec, dealer_seed32, (const unsigned char *)"nonce", 5, delta_name)) {
        goto cleanup;
    }
    {
        int valid = secp256k1_scalar_set_b32_seckey(&weighted, share_internal->scalar);
        secp256k1_declassify(ctx, &valid, sizeof(valid));
        if (!valid) {
            goto cleanup;
        }
    }
    secp256k1_scalar_mul(&weighted, weight, &weighted);
    secp256k1_scalar_set_int(&delta_sum, 0);
    {
        secp256k1_gej pubj;
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &pubj, &ephemeral_sec);
        secp256k1_ge_set_gej(&ephemeral_pub, &pubj);
        secp256k1_eckey_pubkey_serialize33(&ephemeral_pub, out->ephemeral_pubnonce);
        secp256k1_gej_clear(&pubj);
    }
    for (i = 0; i < t->helper_count; i++) {
        if (i != source_index) {
            unsigned char label[22];
            memcpy(label, "delta/", 6);
            secp256k1_write_be32(label + 6, share_internal->role.group_id);
            secp256k1_write_be32(label + 10, share_internal->role.admin_id);
            secp256k1_write_be32(label + 14, t->helpers[i].group_id);
            secp256k1_write_be32(label + 18, t->helpers[i].admin_id);
            if (!secp256k1_confederation_channel_dealer_scalar(ctx, &deltas[i], dealer_seed32, label, sizeof(label), delta_name)) {
                goto cleanup;
            }
            secp256k1_scalar_add(&delta_sum, &delta_sum, &deltas[i]);
        }
    }
    for (i = 0; i < t->helper_count; i++) {
        secp256k1_confederation_channel_context channel;
        secp256k1_scalar pad, ciphertext;
        secp256k1_gej commitment;
        secp256k1_ge point;
        if (i == source_index) {
            deltas[i] = weighted;
            secp256k1_scalar_negate(&delta_sum, &delta_sum);
            secp256k1_scalar_add(&deltas[i], &deltas[i], &delta_sum);
        }
        secp256k1_confederation_mask_channel(&channel, t, rpd, rpd, params_hash, delta_operation, share_internal->role, t->helpers[i], &ephemeral_pub);
        if (!secp256k1_confederation_channel_pad(ctx, &pad, rpd, rpd, &channel, &ephemeral_sec, hostseckey32, delta_name)) {
            goto cleanup;
        }
        secp256k1_scalar_add(&ciphertext, &deltas[i], &pad);
        secp256k1_scalar_get_b32(ciphertexts32 + 32 * i, &ciphertext);
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &commitment, &deltas[i]);
        secp256k1_ge_set_gej(&point, &commitment);
        secp256k1_ge_serialize_ext(out->commitments + 33 * i, &point);
        secp256k1_gej_clear(&commitment);
        secp256k1_scalar_clear(&pad);
        secp256k1_scalar_clear(&ciphertext);
    }
    {
        unsigned char hash[32];
        secp256k1_confederation_mask_row_hash(ctx, hash, params_hash, t->operation, share_internal->role, out->ephemeral_pubnonce, out->commitments, t->helper_count);
        if (!secp256k1_confederation_sign_raw_host(ctx, out->signature, rpd, share_internal->role, hostseckey32, hash)) {
            goto cleanup;
        }
    }
    ret = 1;
cleanup:
    for (i = 0; i < SECP256K1_CONFEDERATION_MAX_ROLES; i++) {
        secp256k1_scalar_clear(&deltas[i]);
    }
    secp256k1_scalar_clear(&weighted);
    secp256k1_scalar_clear(&delta_sum);
    secp256k1_scalar_clear(&ephemeral_sec);
    if (!ret) {
        secp256k1_memzero_explicit(ciphertexts32, 32 * (size_t)t->helper_count);
    }
    return ret;
}

static void secp256k1_confederation_mask_matrix_hash(const secp256k1_context *ctx, unsigned char *out32, const unsigned char *params_hash32, uint32_t operation, const secp256k1_confederation_mask_row *rows, uint32_t count) {
    secp256k1_sha256 sha;
    unsigned char count32[4];
    const char *tag = operation == 6 ? "Confederation/reshare/matrix" : "Confederation/outer-enroll/matrix";
    uint32_t i;
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)tag, strlen(tag));
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, params_hash32, 32);
    secp256k1_write_be32(count32, count);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, count32, 4);
    for (i = 0; i < count; i++) {
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, count32, 4);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, rows[i].commitments, 33 * (size_t)count);
    }
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
}

static int secp256k1_confederation_mask_delta_verify(const secp256k1_context *ctx, secp256k1_scalar *sigma, unsigned char *matrix_hash32, const secp256k1_confederation_transition *proposal, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_mask_row *rows, const unsigned char *ciphertexts32, secp256k1_confederation_role_id recipient, const unsigned char *hostseckey32) {
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(proposal);
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_ksd_internal *ksd = secp256k1_confederation_ksd_get(old_ksd);
    const char *delta_name = t->operation == 6 ? "reshare-delta" : "outer-enroll-delta";
    uint32_t delta_operation = t->operation == 6 ? 13 : 10;
    secp256k1_scalar weights[SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_ge expected;
    secp256k1_gej columnj, sigmaj;
    secp256k1_ge column, sigma_point;
    unsigned char params_hash[32];
    uint32_t recipient_index;
    uint32_t recipient_helper_index = t->helper_count;
    uint32_t i, j;
    secp256k1_scalar_set_int(sigma, 0);
    if (!secp256k1_confederation_mask_proposal_valid(ctx, proposal, rpd)
            || !secp256k1_confederation_params_hash(ctx, params_hash, t)
            || !secp256k1_confederation_mask_weights(ctx, weights, &expected, old_rpd, old_ksd, t->helpers, t->helper_count, t->operation == 6 ? UINT32_MAX : t->recipients[0].group_id)
            || !secp256k1_confederation_role_index(rpd, recipient, &recipient_index)) {
        return 0;
    }
    for (i = 0; i < t->helper_count; i++) {
        if (t->helpers[i].group_id == recipient.group_id && t->helpers[i].admin_id == recipient.admin_id) {
            recipient_helper_index = i;
            break;
        }
    }
    if (recipient_helper_index == t->helper_count) {
        return 0;
    }
    for (i = 0; i < t->helper_count; i++) {
        secp256k1_gej sum;
        secp256k1_ge actual;
        unsigned char row_hash[32];
        secp256k1_gej_set_infinity(&sum);
        for (j = 0; j < t->helper_count; j++) {
            secp256k1_ge point;
            if (!secp256k1_confederation_mask_read_point_ext(&point, rows[i].commitments + 33 * j)) {
                return 0;
            }
            secp256k1_gej_add_ge_var(&sum, &sum, &point, NULL);
        }
        secp256k1_ge_set_gej_var(&actual, &sum);
        {
            secp256k1_gej expectedj;
            secp256k1_ge expected_point;
            uint32_t source_index;
            if (!secp256k1_confederation_role_index(rpd, t->helpers[i], &source_index)) {
                return 0;
            }
            secp256k1_gej_set_ge(&expectedj, &ksd->pubshares[source_index]);
            secp256k1_ecmult(&expectedj, &expectedj, &weights[i], NULL);
            secp256k1_ge_set_gej_var(&expected_point, &expectedj);
            if (!secp256k1_ge_eq_var(&actual, &expected_point)) {
                return 0;
            }
        }
        secp256k1_confederation_mask_row_hash(ctx, row_hash, params_hash, t->operation, t->helpers[i], rows[i].ephemeral_pubnonce, rows[i].commitments, t->helper_count);
        {
            uint32_t source_index;
            if (!secp256k1_confederation_role_index(rpd, t->helpers[i], &source_index)
                    || !secp256k1_confederation_verify_raw_host_signature(ctx, rpd->roles[source_index].host_pubkey, rows[i].signature, row_hash)) {
                return 0;
            }
        }
    }
    for (i = 0; i < t->helper_count; i++) {
        secp256k1_confederation_channel_context channel;
        secp256k1_ge nonce, expected_point, actual;
        secp256k1_gej actualj;
        secp256k1_scalar pad, plaintext;
        if (!secp256k1_eckey_pubkey_parse(&nonce, rows[i].ephemeral_pubnonce, 33)
                || !secp256k1_confederation_mask_read_point_ext(&expected_point, rows[i].commitments + 33 * recipient_helper_index)) {
            return 0;
        }
        secp256k1_confederation_mask_channel(&channel, t, rpd, rpd, params_hash, delta_operation, t->helpers[i], recipient, &nonce);
        if (!secp256k1_confederation_channel_recipient_pad(ctx, &pad, rpd, rpd, &channel, hostseckey32, delta_name)) {
            return 0;
        }
        secp256k1_scalar_set_b32(&plaintext, ciphertexts32 + (i * t->helper_count + recipient_helper_index) * 32, NULL);
        secp256k1_scalar_negate(&pad, &pad);
        secp256k1_scalar_add(&plaintext, &plaintext, &pad);
        secp256k1_scalar_add(sigma, sigma, &plaintext);
        secp256k1_scalar_clear(&pad);
        if (!secp256k1_scalar_is_zero(&plaintext)) {
            secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &actualj, &plaintext);
            secp256k1_ge_set_gej(&actual, &actualj);
            secp256k1_gej_clear(&actualj);
            secp256k1_declassify(ctx, &actual, sizeof(actual));
            if (!secp256k1_ge_eq_var(&actual, &expected_point)) {
                return 0;
            }
        } else if (!secp256k1_ge_is_infinity(&expected_point)) {
            return 0;
        }
        secp256k1_scalar_clear(&plaintext);
    }
    secp256k1_gej_set_infinity(&columnj);
    for (i = 0; i < t->helper_count; i++) {
        secp256k1_ge point;
        if (!secp256k1_confederation_mask_read_point_ext(&point, rows[i].commitments + 33 * recipient_helper_index)) {
            return 0;
        }
        secp256k1_gej_add_ge_var(&columnj, &columnj, &point, NULL);
    }
    secp256k1_ge_set_gej_var(&column, &columnj);
    secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &sigmaj, sigma);
    secp256k1_ge_set_gej(&sigma_point, &sigmaj);
    secp256k1_gej_clear(&sigmaj);
    secp256k1_declassify(ctx, &sigma_point, sizeof(sigma_point));
    if (!secp256k1_ge_eq_var(&sigma_point, &column)) {
        return 0;
    }
    secp256k1_confederation_mask_matrix_hash(ctx, matrix_hash32, params_hash, t->operation, rows, t->helper_count);
    return 1;
}

static int secp256k1_confederation_mask_confirm_sign(const secp256k1_context *ctx, secp256k1_confederation_signature *out, const secp256k1_confederation_transition *proposal, const secp256k1_confederation_rpd *old_rpd, secp256k1_confederation_role_id role, const unsigned char *hostseckey32, const unsigned char *matrix_hash32) {
    unsigned char params_hash[32], hash[32];
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(proposal);
    const char *tag = t->operation == 6 ? "Confederation/reshare/confirm" : "Confederation/outer-enroll/confirm";
    if (!secp256k1_confederation_params_hash(ctx, params_hash, t)) {
        return 0;
    }
    {
        secp256k1_sha256 sha;
        secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)tag, strlen(tag));
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, params_hash, 32);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, matrix_hash32, 32);
        secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, hash);
    }
    out->role = role;
    return secp256k1_confederation_sign_raw_host(ctx, out->signature, secp256k1_confederation_rpd_get(old_rpd), role, hostseckey32, hash);
}

static int secp256k1_confederation_mask_confirm_valid(const secp256k1_context *ctx, const secp256k1_confederation_transition *proposal, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_signature *confirmations, const secp256k1_confederation_mask_row *rows, const unsigned char *matrix_hash32) {
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(proposal);
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(old_rpd);
    unsigned char params_hash[32], hash[32], expected_matrix_hash[32];
    const char *tag = t->operation == 6 ? "Confederation/reshare/confirm" : "Confederation/outer-enroll/confirm";
    uint32_t i;
    if (!secp256k1_confederation_params_hash(ctx, params_hash, t)) {
        return 0;
    }
    secp256k1_confederation_mask_matrix_hash(ctx, expected_matrix_hash, params_hash, t->operation, rows, t->helper_count);
    if (secp256k1_memcmp_var(expected_matrix_hash, matrix_hash32, 32) != 0) {
        return 0;
    }
    {
        secp256k1_sha256 sha;
        secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)tag, strlen(tag));
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, params_hash, 32);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, matrix_hash32, 32);
        secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, hash);
    }
    for (i = 0; i < t->helper_count; i++) {
        uint32_t index;
        if (confirmations[i].role.group_id != t->helpers[i].group_id || confirmations[i].role.admin_id != t->helpers[i].admin_id
                || !secp256k1_confederation_role_index(rpd, confirmations[i].role, &index)
                || !secp256k1_confederation_verify_raw_host_signature(ctx, rpd->roles[index].host_pubkey, confirmations[i].signature, hash)) {
            return 0;
        }
    }
    return 1;
}

static size_t secp256k1_confederation_mask_dealing_size(const secp256k1_confederation_rpd_internal *new_rpd, uint32_t target) {
    return 145 + 33 * (size_t)(new_rpd->groups[target].threshold - 1) + 32 * (size_t)secp256k1_confederation_rpd_role_count(new_rpd);
}

static int secp256k1_confederation_mask_dealing_write(const secp256k1_confederation_mask_dealing *record, secp256k1_confederation_writer *writer, int include_signature) {
    uint32_t i;
    if (!secp256k1_confederation_write_role(writer, record->role)
            || !secp256k1_confederation_write(writer, record->matrix_hash, 32)
            || !secp256k1_confederation_write(writer, record->ephemeral_pubnonce, 33)
            || !secp256k1_confederation_write_u32(writer, record->coefficient_count)) {
        return 0;
    }
    for (i = 0; i < record->coefficient_count; i++) {
        if (!secp256k1_confederation_write_point(writer, &record->inner[i])) {
            return 0;
        }
    }
    if (!secp256k1_confederation_write_u32(writer, record->evaluation_count)) {
        return 0;
    }
    for (i = 0; i < record->evaluation_count; i++) {
        if (!secp256k1_confederation_write(writer, record->evaluation_hashes + 32 * i, 32)) {
            return 0;
        }
    }
    return !include_signature || secp256k1_confederation_write(writer, record->signature, 64);
}

static int secp256k1_confederation_mask_dealing_parse(secp256k1_confederation_mask_dealing *out, const secp256k1_confederation_rpd_internal *new_rpd, uint32_t target, const unsigned char *in, size_t inlen) {
    secp256k1_confederation_reader reader;
    uint32_t i;
    if (inlen != secp256k1_confederation_mask_dealing_size(new_rpd, target)) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    reader.p = in;
    reader.end = in + inlen;
    if (!secp256k1_confederation_read_role(&reader, &out->role)
            || !secp256k1_confederation_read(&reader, out->matrix_hash, 32)
            || !secp256k1_confederation_read(&reader, out->ephemeral_pubnonce, 33)
            || !secp256k1_confederation_read_u32(&reader, &out->coefficient_count)
            || out->coefficient_count != new_rpd->groups[target].threshold - 1) {
        return 0;
    }
    for (i = 0; i < out->coefficient_count; i++) {
        if (!secp256k1_confederation_read_point(&reader, &out->inner[i])) {
            return 0;
        }
    }
    if (!secp256k1_confederation_read_u32(&reader, &out->evaluation_count)
            || out->evaluation_count != secp256k1_confederation_rpd_role_count(new_rpd)) {
        return 0;
    }
    for (i = 0; i < out->evaluation_count; i++) {
        if (!secp256k1_confederation_read(&reader, out->evaluation_hashes + 32 * i, 32)) {
            return 0;
        }
    }
    return secp256k1_confederation_read(&reader, out->signature, 64) && reader.p == reader.end;
}

static void secp256k1_confederation_mask_dealing_hash(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_confederation_mask_dealing *record, const unsigned char *params_hash32) {
    unsigned char encoded[SECP256K1_CONFEDERATION_MASK_DEALING_MAX_SIZE];
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    secp256k1_sha256 sha;
    writer.p = encoded;
    writer.end = encoded + sizeof(encoded);
    {
        int write_ok = secp256k1_confederation_mask_dealing_write(record, &writer, 0);
        VERIFY_CHECK(write_ok);
        (void)write_ok;
    }
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/outer-enroll/dealing", sizeof("Confederation/outer-enroll/dealing") - 1);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, params_hash32, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, record->matrix_hash, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, encoded, (size_t)(writer.p - encoded));
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
}

static void secp256k1_confederation_mask_evaluation_hash(const secp256k1_context *ctx, unsigned char *out32, const unsigned char *params_hash32, secp256k1_confederation_role_id dealer, secp256k1_confederation_role_id recipient, const unsigned char *ciphertext32) {
    secp256k1_sha256 sha;
    unsigned char roles[16];
    secp256k1_write_be32(roles, dealer.group_id);
    secp256k1_write_be32(roles + 4, dealer.admin_id);
    secp256k1_write_be32(roles + 8, recipient.group_id);
    secp256k1_write_be32(roles + 12, recipient.admin_id);
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/outer-enroll/evaluation", sizeof("Confederation/outer-enroll/evaluation") - 1);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, params_hash32, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, roles, sizeof(roles));
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, ciphertext32, 32);
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
}

static int secp256k1_confederation_mask_deal(const secp256k1_context *ctx, secp256k1_confederation_mask_dealing *out, unsigned char *ciphertexts32, const secp256k1_confederation_transition *proposal, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_mask_row *rows, const secp256k1_confederation_signature *confirmations, const unsigned char *matrix_hash32, const secp256k1_scalar *sigma, uint32_t helper_index, const unsigned char *hostseckey32, const unsigned char *dealer_seed32) {
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(proposal);
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    secp256k1_scalar coefficients[SECP256K1_CONFEDERATION_MAX_ROLES], ephemeral_sec;
    secp256k1_ge ephemeral_pub;
    unsigned char params_hash[32];
    uint32_t target = t->recipients[0].group_id;
    uint32_t i, j;
    int ret = 0;
    memset(out, 0, sizeof(*out));
    secp256k1_scalar_clear(&ephemeral_sec);
    if (helper_index >= t->helper_count
            || !secp256k1_confederation_mask_proposal_valid(ctx, proposal, old_internal)
            || !secp256k1_confederation_mask_confirm_valid(ctx, proposal, old_rpd, confirmations, rows, matrix_hash32)
            || !secp256k1_confederation_params_hash(ctx, params_hash, t)
            || !secp256k1_confederation_host_matches_bytes(ctx, old_internal, t->helpers[helper_index], hostseckey32)
            || !secp256k1_confederation_channel_dealer_scalar(ctx, &ephemeral_sec, dealer_seed32, (const unsigned char *)"nonce", 5, "outer-enroll-delta")) {
        goto cleanup;
    }
    out->role = t->helpers[helper_index];
    memcpy(out->matrix_hash, matrix_hash32, 32);
    out->coefficient_count = new_internal->groups[target].threshold - 1;
    out->evaluation_count = secp256k1_confederation_rpd_role_count(new_internal);
    {
        secp256k1_gej pubj;
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &pubj, &ephemeral_sec);
        secp256k1_ge_set_gej(&ephemeral_pub, &pubj);
        secp256k1_eckey_pubkey_serialize33(&ephemeral_pub, out->ephemeral_pubnonce);
        secp256k1_gej_clear(&pubj);
    }
    if (secp256k1_memcmp_var(out->ephemeral_pubnonce, rows[helper_index].ephemeral_pubnonce, 33) != 0) {
        goto cleanup;
    }
    for (i = 0; i < out->coefficient_count; i++) {
        unsigned char label[13];
        secp256k1_gej commitment;
        memcpy(label, "deal/", 5);
        secp256k1_write_be32(label + 5, target);
        secp256k1_write_be32(label + 9, i + 1);
        if (!secp256k1_confederation_channel_dealer_scalar(ctx, &coefficients[i], dealer_seed32, label, sizeof(label), "outer-enroll-deal")) {
            goto cleanup;
        }
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &commitment, &coefficients[i]);
        secp256k1_ge_set_gej(&out->inner[i], &commitment);
        secp256k1_gej_clear(&commitment);
    }
    for (j = 0; j < out->evaluation_count; j++) {
        secp256k1_confederation_channel_context channel;
        secp256k1_scalar beta, power, plaintext, pad, ciphertext;
        secp256k1_confederation_role_id recipient;
        recipient.group_id = new_internal->roles[j].group_id;
        recipient.admin_id = new_internal->roles[j].admin_id;
        secp256k1_confederation_mask_channel(&channel, t, old_internal, new_internal, params_hash, 11, out->role, recipient, &ephemeral_pub);
        secp256k1_scalar_set_int(&beta, recipient.admin_id + 1);
        secp256k1_scalar_set_int(&power, 1);
        plaintext = *sigma;
        for (i = 0; i < out->coefficient_count; i++) {
            secp256k1_scalar term;
            secp256k1_scalar_mul(&power, &power, &beta);
            secp256k1_scalar_mul(&term, &coefficients[i], &power);
            secp256k1_scalar_add(&plaintext, &plaintext, &term);
        }
        if (!secp256k1_confederation_channel_pad(ctx, &pad, old_internal, new_internal, &channel, &ephemeral_sec, hostseckey32, "outer-enroll-deal")) {
            secp256k1_scalar_clear(&plaintext);
            goto cleanup;
        }
        secp256k1_scalar_add(&ciphertext, &plaintext, &pad);
        secp256k1_scalar_get_b32(ciphertexts32 + 32 * j, &ciphertext);
        secp256k1_confederation_mask_evaluation_hash(ctx, out->evaluation_hashes + 32 * j, params_hash, out->role, recipient, ciphertexts32 + 32 * j);
        secp256k1_scalar_clear(&plaintext);
        secp256k1_scalar_clear(&pad);
        secp256k1_scalar_clear(&ciphertext);
    }
    {
        unsigned char hash[32];
        secp256k1_confederation_mask_dealing_hash(ctx, hash, out, params_hash);
        if (!secp256k1_confederation_sign_raw_host(ctx, out->signature, old_internal, out->role, hostseckey32, hash)) {
            goto cleanup;
        }
    }
    ret = 1;
cleanup:
    for (i = 0; i < SECP256K1_CONFEDERATION_MAX_ROLES; i++) {
        secp256k1_scalar_clear(&coefficients[i]);
    }
    secp256k1_scalar_clear(&ephemeral_sec);
    if (!ret) {
        secp256k1_memzero_explicit(ciphertexts32, 32 * (size_t)secp256k1_confederation_rpd_role_count(new_internal));
    }
    return ret;
}

static int secp256k1_confederation_mask_derive_ksd(const secp256k1_context *ctx, secp256k1_confederation_ksd *out, const secp256k1_confederation_transition *proposal, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_mask_row *rows, const secp256k1_confederation_mask_dealing *dealings) {
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(proposal);
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    secp256k1_confederation_ksd_internal *new_ksd = secp256k1_confederation_ksd_mut(out);
    secp256k1_ge expected;
    unsigned char params_hash[32];
    uint32_t target = t->recipients[0].group_id;
    uint32_t inner_offset = 0, role_offset = 0;
    uint32_t i, j;
    *out = *old_ksd;
    if (!secp256k1_confederation_ksd_validate(ctx, old_ksd, old_rpd)
            || target != old_internal->n_groups || new_internal->n_groups != old_internal->n_groups + 1
            || !secp256k1_confederation_params_hash(ctx, params_hash, t)) {
        return 0;
    }
    for (i = 0; i < target; i++) {
        inner_offset += old_internal->groups[i].threshold;
        role_offset += old_internal->groups[i].n_roles;
    }
    {
        secp256k1_scalar at;
        secp256k1_gej constantj;
        secp256k1_scalar_set_int(&at, target + 1);
        secp256k1_confederation_eval_commitment(&expected, secp256k1_confederation_ksd_get(old_ksd)->outer, secp256k1_confederation_ksd_get(old_ksd)->outer_count, &at);
        secp256k1_gej_set_infinity(&constantj);
        for (i = 0; i < t->helper_count; i++) {
            for (j = 0; j < t->helper_count; j++) {
                secp256k1_ge point;
                if (!secp256k1_confederation_mask_read_point_ext(&point, rows[i].commitments + 33 * j)) {
                    return 0;
                }
                secp256k1_gej_add_ge_var(&constantj, &constantj, &point, NULL);
            }
        }
        secp256k1_ge_set_gej_var(&new_ksd->inner[inner_offset], &constantj);
        if (!secp256k1_ge_eq_var(&new_ksd->inner[inner_offset], &expected)) {
            return 0;
        }
    }
    for (j = 0; j < new_internal->groups[target].threshold - 1; j++) {
        secp256k1_gej sum;
        secp256k1_gej_set_infinity(&sum);
        for (i = 0; i < t->helper_count; i++) {
            secp256k1_gej_add_ge_var(&sum, &sum, &dealings[i].inner[j], NULL);
        }
        secp256k1_ge_set_gej_var(&new_ksd->inner[inner_offset + 1 + j], &sum);
    }
    for (j = 0; j < new_internal->groups[target].n_roles; j++) {
        secp256k1_scalar beta;
        secp256k1_scalar_set_int(&beta, j + 1);
        secp256k1_confederation_eval_commitment(&new_ksd->pubshares[role_offset + j], &new_ksd->inner[inner_offset], new_internal->groups[target].threshold, &beta);
    }
    if (!secp256k1_confederation_rpd_hash(ctx, new_ksd->rpd_hash, new_rpd)) {
        return 0;
    }
    memcpy(new_ksd->session_id, params_hash, 32);
    return secp256k1_confederation_ksd_validate(ctx, out, new_rpd);
}

static int secp256k1_confederation_mask_recipient_share(const secp256k1_context *ctx, unsigned char *out32, secp256k1_confederation_ksd *new_ksd, const secp256k1_confederation_transition *proposal, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_mask_row *rows, const secp256k1_confederation_signature *confirmations, const unsigned char *matrix_hash32, const secp256k1_confederation_mask_dealing *dealings, const unsigned char *ciphertexts32, secp256k1_confederation_role_id recipient, const unsigned char *hostseckey32) {
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(proposal);
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    secp256k1_scalar share;
    secp256k1_scalar weights[SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_ge expected_interpolation;
    unsigned char params_hash[32];
    uint32_t recipient_index;
    uint32_t i, j;
    memset(out32, 0, 32);
    secp256k1_scalar_set_int(&share, 0);
    if (!secp256k1_confederation_mask_proposal_valid(ctx, proposal, old_internal)
            || !secp256k1_confederation_mask_confirm_valid(ctx, proposal, old_rpd, confirmations, rows, matrix_hash32)
            || !secp256k1_confederation_params_hash(ctx, params_hash, t)
            || !secp256k1_confederation_mask_weights(ctx, weights, &expected_interpolation, old_rpd, old_ksd, t->helpers, t->helper_count, t->recipients[0].group_id)
            || !secp256k1_confederation_role_index(new_internal, recipient, &recipient_index)
            || recipient.group_id != t->recipients[0].group_id) {
        return 0;
    }
    for (i = 0; i < t->helper_count; i++) {
        secp256k1_gej columnj, expectedj, actualj;
        secp256k1_ge column, expected, actual, nonce;
        secp256k1_scalar pad, plaintext, beta, power;
        if (!secp256k1_eckey_pubkey_parse(&nonce, dealings[i].ephemeral_pubnonce, 33)
                || secp256k1_memcmp_var(dealings[i].matrix_hash, matrix_hash32, 32) != 0
                || secp256k1_memcmp_var(dealings[i].ephemeral_pubnonce, rows[i].ephemeral_pubnonce, 33) != 0) {
            return 0;
        }
        {
            unsigned char hash[32];
            uint32_t source_index;
            secp256k1_confederation_mask_dealing_hash(ctx, hash, &dealings[i], params_hash);
            if (!secp256k1_confederation_role_index(old_internal, dealings[i].role, &source_index)
                    || !secp256k1_confederation_verify_raw_host_signature(ctx, old_internal->roles[source_index].host_pubkey, dealings[i].signature, hash)) {
                return 0;
            }
        }
        secp256k1_gej_set_infinity(&columnj);
        for (j = 0; j < t->helper_count; j++) {
            secp256k1_ge point;
            if (!secp256k1_confederation_mask_read_point_ext(&point, rows[j].commitments + 33 * i)) {
                return 0;
            }
            secp256k1_gej_add_ge_var(&columnj, &columnj, &point, NULL);
        }
        secp256k1_ge_set_gej_var(&column, &columnj);
        expectedj = columnj;
        secp256k1_scalar_set_int(&beta, recipient.admin_id + 1);
        secp256k1_scalar_set_int(&power, 1);
        for (j = 0; j < dealings[i].coefficient_count; j++) {
            secp256k1_gej term;
            secp256k1_scalar_mul(&power, &power, &beta);
            secp256k1_gej_set_ge(&term, &dealings[i].inner[j]);
            secp256k1_ecmult(&term, &term, &power, NULL);
            secp256k1_gej_add_var(&expectedj, &expectedj, &term, NULL);
        }
        secp256k1_ge_set_gej_var(&expected, &expectedj);
        {
            secp256k1_confederation_channel_context channel;
            secp256k1_confederation_mask_channel(&channel, t, old_internal, new_internal, params_hash, 11, dealings[i].role, recipient, &nonce);
            if (!secp256k1_confederation_channel_recipient_pad(ctx, &pad, old_internal, new_internal, &channel, hostseckey32, "outer-enroll-deal")) {
                return 0;
            }
        }
        secp256k1_scalar_set_b32(&plaintext, ciphertexts32 + i * secp256k1_confederation_rpd_role_count(new_internal) * 32 + recipient_index * 32, NULL);
        {
            unsigned char hash[32];
            secp256k1_confederation_mask_evaluation_hash(ctx, hash, params_hash, dealings[i].role, recipient, ciphertexts32 + i * secp256k1_confederation_rpd_role_count(new_internal) * 32 + recipient_index * 32);
            if (secp256k1_memcmp_var(hash, dealings[i].evaluation_hashes + 32 * recipient_index, 32) != 0) {
                return 0;
            }
        }
        secp256k1_scalar_negate(&pad, &pad);
        secp256k1_scalar_add(&plaintext, &plaintext, &pad);
        secp256k1_scalar_add(&share, &share, &plaintext);
        secp256k1_scalar_clear(&pad);
        if (!secp256k1_scalar_is_zero(&plaintext)) {
            secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &actualj, &plaintext);
            secp256k1_ge_set_gej(&actual, &actualj);
            secp256k1_gej_clear(&actualj);
            secp256k1_declassify(ctx, &actual, sizeof(actual));
            if (!secp256k1_ge_eq_var(&actual, &expected)) {
                return 0;
            }
        } else if (!secp256k1_ge_is_infinity(&expected)) {
            return 0;
        }
        secp256k1_scalar_clear(&plaintext);
    }
    secp256k1_scalar_get_b32(out32, &share);
    if (!secp256k1_confederation_mask_derive_ksd(ctx, new_ksd, proposal, old_rpd, old_ksd, new_rpd, rows, dealings)
            || !secp256k1_confederation_scalar_matches_pubshare(ctx, secp256k1_confederation_ksd_get(new_ksd), recipient_index, out32)) {
        secp256k1_memzero_explicit(out32, 32);
        secp256k1_scalar_clear(&share);
        return 0;
    }
    secp256k1_scalar_clear(&share);
    return 1;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_MASK_IMPL_H */
