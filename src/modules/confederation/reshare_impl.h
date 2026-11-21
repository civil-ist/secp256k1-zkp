/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_RESHARE_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_RESHARE_IMPL_H

#include "reshare.h"
#include "channel.h"
#include "../../eckey.h"
#include "../../hash.h"
#include "../../util.h"

static size_t secp256k1_confederation_reshare_dealing_size(const secp256k1_confederation_rpd_internal *new_rpd) {
    size_t size = 145 + 33 * (size_t)new_rpd->threshold + 32 * (size_t)secp256k1_confederation_rpd_role_count(new_rpd);
    uint32_t i;
    for (i = 0; i < new_rpd->n_groups; i++) {
        size += 4 + 33 * (size_t)(new_rpd->groups[i].threshold - 1);
    }
    return size;
}

static int secp256k1_confederation_reshare_dealing_write(const secp256k1_confederation_reshare_dealing *record, const secp256k1_confederation_rpd_internal *new_rpd, secp256k1_confederation_writer *writer, int include_signature) {
    uint32_t i, j, offset = 0;
    if (!secp256k1_confederation_write_role(writer, record->role)
            || !secp256k1_confederation_write(writer, record->matrix_hash, 32)
            || !secp256k1_confederation_write(writer, record->ephemeral_pubnonce, 33)
            || !secp256k1_confederation_write_u32(writer, record->outer_count)) {
        return 0;
    }
    for (i = 0; i < record->outer_count; i++) {
        if (!secp256k1_confederation_write_point(writer, &record->outer[i])) {
            return 0;
        }
    }
    for (i = 0; i < new_rpd->n_groups; i++) {
        if (!secp256k1_confederation_write_u32(writer, new_rpd->groups[i].threshold - 1)) {
            return 0;
        }
        for (j = 0; j < new_rpd->groups[i].threshold - 1; j++) {
            if (!secp256k1_confederation_write_point(writer, &record->inner[offset + j])) {
                return 0;
            }
        }
        offset += new_rpd->groups[i].threshold - 1;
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

static int secp256k1_confederation_reshare_dealing_parse(secp256k1_confederation_reshare_dealing *out, const secp256k1_confederation_rpd_internal *new_rpd, const unsigned char *in, size_t inlen) {
    secp256k1_confederation_reader reader;
    uint32_t i, j, offset = 0;
    if (inlen != secp256k1_confederation_reshare_dealing_size(new_rpd)) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    reader.p = in;
    reader.end = in + inlen;
    if (!secp256k1_confederation_read_role(&reader, &out->role)
            || !secp256k1_confederation_read(&reader, out->matrix_hash, 32)
            || !secp256k1_confederation_read(&reader, out->ephemeral_pubnonce, 33)
            || !secp256k1_confederation_read_u32(&reader, &out->outer_count)
            || out->outer_count != new_rpd->threshold) {
        return 0;
    }
    for (i = 0; i < out->outer_count; i++) {
        if (!secp256k1_confederation_read_point(&reader, &out->outer[i])) {
            return 0;
        }
    }
    for (i = 0; i < new_rpd->n_groups; i++) {
        uint32_t count;
        if (!secp256k1_confederation_read_u32(&reader, &count) || count != new_rpd->groups[i].threshold - 1) {
            return 0;
        }
        for (j = 0; j < count; j++) {
            if (!secp256k1_confederation_read_point(&reader, &out->inner[offset + j])) {
                return 0;
            }
        }
        offset += count;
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

static void secp256k1_confederation_reshare_dealing_hash(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_confederation_reshare_dealing *record, const secp256k1_confederation_rpd_internal *new_rpd, const unsigned char *params_hash32) {
    unsigned char encoded[SECP256K1_CONFEDERATION_RESHARE_DEALING_MAX_SIZE];
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    secp256k1_sha256 sha;
    writer.p = encoded;
    writer.end = encoded + sizeof(encoded);
    {
        int write_ok = secp256k1_confederation_reshare_dealing_write(record, new_rpd, &writer, 0);
        VERIFY_CHECK(write_ok);
        (void)write_ok;
    }
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/reshare/dealing", sizeof("Confederation/reshare/dealing") - 1);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, params_hash32, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, record->matrix_hash, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, encoded, (size_t)(writer.p - encoded));
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
}

static void secp256k1_confederation_reshare_evaluation_hash(const secp256k1_context *ctx, unsigned char *out32, const unsigned char *params_hash32, secp256k1_confederation_role_id dealer, secp256k1_confederation_role_id recipient, const unsigned char *ciphertext32) {
    secp256k1_sha256 sha;
    unsigned char roles[16];
    secp256k1_write_be32(roles, dealer.group_id);
    secp256k1_write_be32(roles + 4, dealer.admin_id);
    secp256k1_write_be32(roles + 8, recipient.group_id);
    secp256k1_write_be32(roles + 12, recipient.admin_id);
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/reshare/evaluation", sizeof("Confederation/reshare/evaluation") - 1);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, params_hash32, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, roles, sizeof(roles));
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, ciphertext32, 32);
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
}

static int secp256k1_confederation_reshare_deal(const secp256k1_context *ctx, secp256k1_confederation_reshare_dealing *out, unsigned char *ciphertexts32, const secp256k1_confederation_transition *proposal, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_mask_row *rows, const secp256k1_confederation_signature *confirmations, const unsigned char *matrix_hash32, const secp256k1_scalar *sigma, uint32_t helper_index, const unsigned char *hostseckey32, const unsigned char *dealer_seed32) {
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(proposal);
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    secp256k1_scalar outer[SECP256K1_CONFEDERATION_MAX_OUTER_COEFFICIENTS], inner[SECP256K1_CONFEDERATION_MAX_ROLES], ephemeral_sec;
    secp256k1_ge ephemeral_pub;
    unsigned char params_hash[32];
    uint32_t inner_offset = 0;
    uint32_t i, j, k;
    int ret = 0;
    memset(out, 0, sizeof(*out));
    secp256k1_scalar_clear(&ephemeral_sec);
    if (helper_index >= t->helper_count
            || !secp256k1_confederation_mask_proposal_valid(ctx, proposal, old_internal)
            || !secp256k1_confederation_mask_confirm_valid(ctx, proposal, old_rpd, confirmations, rows, matrix_hash32)
            || !secp256k1_confederation_params_hash(ctx, params_hash, t)
            || !secp256k1_confederation_host_matches_bytes(ctx, old_internal, t->helpers[helper_index], hostseckey32)
            || !secp256k1_confederation_channel_dealer_scalar(ctx, &ephemeral_sec, dealer_seed32, (const unsigned char *)"nonce", 5, "reshare-delta")) {
        goto cleanup;
    }
    out->role = t->helpers[helper_index];
    memcpy(out->matrix_hash, matrix_hash32, 32);
    out->outer_count = new_internal->threshold;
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
    outer[0] = *sigma;
    for (k = 1; k < new_internal->threshold; k++) {
        unsigned char label[10];
        memcpy(label, "outer/", 6);
        secp256k1_write_be32(label + 6, k);
        if (!secp256k1_confederation_channel_dealer_scalar(ctx, &outer[k], dealer_seed32, label, sizeof(label), "reshare-deal")) {
            goto cleanup;
        }
    }
    if (!secp256k1_confederation_commit_coefficients(ctx, out->outer, outer, new_internal->threshold)) {
        goto cleanup;
    }
    for (i = 0; i < new_internal->n_groups; i++) {
        secp256k1_scalar alpha;
        secp256k1_scalar_set_int(&alpha, i + 1);
        secp256k1_confederation_poly_eval(&inner[0], outer, new_internal->threshold, &alpha);
        for (k = 1; k < new_internal->groups[i].threshold; k++) {
            unsigned char label[13];
            secp256k1_gej commitment;
            memcpy(label, "deal/", 5);
            secp256k1_write_be32(label + 5, i);
            secp256k1_write_be32(label + 9, k);
            if (!secp256k1_confederation_channel_dealer_scalar(ctx, &inner[k], dealer_seed32, label, sizeof(label), "reshare-deal")) {
                goto cleanup;
            }
            secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &commitment, &inner[k]);
            secp256k1_ge_set_gej(&out->inner[inner_offset + k - 1], &commitment);
            secp256k1_gej_clear(&commitment);
        }
        for (j = 0; j < new_internal->groups[i].n_roles; j++) {
            secp256k1_confederation_role_id recipient;
            secp256k1_confederation_channel_context channel;
            secp256k1_scalar beta, plaintext, pad, ciphertext;
            uint32_t recipient_index;
            recipient.group_id = i;
            recipient.admin_id = j;
            if (!secp256k1_confederation_role_index(new_internal, recipient, &recipient_index)) {
                goto cleanup;
            }
            secp256k1_confederation_mask_channel(&channel, t, old_internal, new_internal, params_hash, 14, out->role, recipient, &ephemeral_pub);
            secp256k1_scalar_set_int(&beta, j + 1);
            secp256k1_confederation_poly_eval(&plaintext, inner, new_internal->groups[i].threshold, &beta);
            if (!secp256k1_confederation_channel_pad(ctx, &pad, old_internal, new_internal, &channel, &ephemeral_sec, hostseckey32, "reshare-deal")) {
                secp256k1_scalar_clear(&plaintext);
                goto cleanup;
            }
            secp256k1_scalar_add(&ciphertext, &plaintext, &pad);
            secp256k1_scalar_get_b32(ciphertexts32 + 32 * recipient_index, &ciphertext);
            secp256k1_confederation_reshare_evaluation_hash(ctx, out->evaluation_hashes + 32 * recipient_index, params_hash, out->role, recipient, ciphertexts32 + 32 * recipient_index);
            secp256k1_scalar_clear(&plaintext);
            secp256k1_scalar_clear(&pad);
            secp256k1_scalar_clear(&ciphertext);
        }
        inner_offset += new_internal->groups[i].threshold - 1;
    }
    {
        unsigned char hash[32];
        secp256k1_confederation_reshare_dealing_hash(ctx, hash, out, new_internal, params_hash);
        if (!secp256k1_confederation_sign_raw_host(ctx, out->signature, old_internal, out->role, hostseckey32, hash)) {
            goto cleanup;
        }
    }
    ret = 1;
cleanup:
    for (k = 0; k < SECP256K1_CONFEDERATION_MAX_OUTER_COEFFICIENTS; k++) {
        secp256k1_scalar_clear(&outer[k]);
    }
    for (k = 0; k < SECP256K1_CONFEDERATION_MAX_ROLES; k++) {
        secp256k1_scalar_clear(&inner[k]);
    }
    secp256k1_scalar_clear(&ephemeral_sec);
    if (!ret) {
        secp256k1_memzero_explicit(ciphertexts32, 32 * (size_t)secp256k1_confederation_rpd_role_count(new_internal));
    }
    return ret;
}

static int secp256k1_confederation_reshare_derive_ksd(const secp256k1_context *ctx, secp256k1_confederation_ksd *out, const secp256k1_confederation_transition *proposal, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_reshare_dealing *dealings) {
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(proposal);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    const secp256k1_confederation_ksd_internal *old_ksd_internal = secp256k1_confederation_ksd_get(old_ksd);
    secp256k1_confederation_ksd_internal *new_ksd = secp256k1_confederation_ksd_mut(out);
    unsigned char params_hash[32];
    uint32_t inner_offset = 0, record_inner_offset = 0, role_offset = 0;
    uint32_t i, j, k;
    memset(out, 0, sizeof(*out));
    if (!secp256k1_confederation_ksd_validate(ctx, old_ksd, old_rpd)
            || !secp256k1_confederation_rpd_validate(ctx, new_rpd)
            || !secp256k1_confederation_params_hash(ctx, params_hash, t)) {
        return 0;
    }
    new_ksd->magic = SECP256K1_CONFEDERATION_KSD_STRUCT_MAGIC;
    new_ksd->outer_count = new_internal->threshold;
    for (k = 0; k < new_internal->threshold; k++) {
        secp256k1_gej sum;
        secp256k1_gej_set_infinity(&sum);
        for (i = 0; i < t->helper_count; i++) {
            secp256k1_gej_add_ge_var(&sum, &sum, &dealings[i].outer[k], NULL);
        }
        secp256k1_ge_set_gej_var(&new_ksd->outer[k], &sum);
    }
    new_ksd->x = new_ksd->outer[0];
    if (!secp256k1_ge_eq_var(&new_ksd->x, &old_ksd_internal->x)) {
        return 0;
    }
    for (i = 0; i < new_internal->n_groups; i++) {
        if (!secp256k1_confederation_derive_inner_constant(&new_ksd->inner[inner_offset], new_ksd->outer, new_ksd->outer_count, i)) {
            return 0;
        }
        for (j = 0; j < new_internal->groups[i].threshold - 1; j++) {
            secp256k1_gej sum;
            secp256k1_gej_set_infinity(&sum);
            for (k = 0; k < t->helper_count; k++) {
                secp256k1_gej_add_ge_var(&sum, &sum, &dealings[k].inner[record_inner_offset + j], NULL);
            }
            secp256k1_ge_set_gej_var(&new_ksd->inner[inner_offset + 1 + j], &sum);
        }
        for (j = 0; j < new_internal->groups[i].n_roles; j++) {
            secp256k1_scalar beta;
            secp256k1_scalar_set_int(&beta, j + 1);
            secp256k1_confederation_eval_commitment(&new_ksd->pubshares[role_offset + j], &new_ksd->inner[inner_offset], new_internal->groups[i].threshold, &beta);
        }
        record_inner_offset += new_internal->groups[i].threshold - 1;
        inner_offset += new_internal->groups[i].threshold;
        role_offset += new_internal->groups[i].n_roles;
    }
    memcpy(new_ksd->session_id, params_hash, 32);
    if (!secp256k1_confederation_rpd_hash(ctx, new_ksd->rpd_hash, new_rpd)) {
        return 0;
    }
    return secp256k1_confederation_ksd_validate(ctx, out, new_rpd);
}

static int secp256k1_confederation_reshare_recipient_share(const secp256k1_context *ctx, unsigned char *out32, secp256k1_confederation_ksd *new_ksd, const secp256k1_confederation_transition *proposal, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_mask_row *rows, const secp256k1_confederation_signature *confirmations, const unsigned char *matrix_hash32, const secp256k1_confederation_reshare_dealing *dealings, const unsigned char *ciphertexts32, secp256k1_confederation_role_id recipient, const unsigned char *hostseckey32) {
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(proposal);
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    secp256k1_scalar weights[SECP256K1_CONFEDERATION_MAX_ROLES], share;
    secp256k1_ge expected;
    unsigned char params_hash[32];
    uint32_t recipient_index;
    uint32_t i, j, k;
    memset(out32, 0, 32);
    secp256k1_scalar_set_int(&share, 0);
    if (!secp256k1_confederation_mask_proposal_valid(ctx, proposal, old_internal)
            || !secp256k1_confederation_mask_confirm_valid(ctx, proposal, old_rpd, confirmations, rows, matrix_hash32)
            || !secp256k1_confederation_params_hash(ctx, params_hash, t)
            || !secp256k1_confederation_mask_weights(ctx, weights, &expected, old_rpd, old_ksd, t->helpers, t->helper_count, UINT32_MAX)
            || !secp256k1_confederation_role_index(new_internal, recipient, &recipient_index)) {
        return 0;
    }
    for (i = 0; i < t->helper_count; i++) {
        secp256k1_gej columnj, expectedj, actualj;
        secp256k1_ge column, expected_point, actual, nonce, constant;
        secp256k1_scalar pad, plaintext, beta, power;
        if (!secp256k1_eckey_pubkey_parse(&nonce, dealings[i].ephemeral_pubnonce, 33)
                || secp256k1_memcmp_var(dealings[i].matrix_hash, matrix_hash32, 32) != 0
                || secp256k1_memcmp_var(dealings[i].ephemeral_pubnonce, rows[i].ephemeral_pubnonce, 33) != 0) {
            return 0;
        }
        {
            unsigned char hash[32];
            uint32_t source_index;
            secp256k1_confederation_reshare_dealing_hash(ctx, hash, &dealings[i], new_internal, params_hash);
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
        if (!secp256k1_ge_eq_var(&column, &dealings[i].outer[0])) {
            return 0;
        }
        if (!secp256k1_confederation_derive_inner_constant(&constant, dealings[i].outer, dealings[i].outer_count, recipient.group_id)) {
            return 0;
        }
        secp256k1_gej_set_ge(&expectedj, &constant);
        secp256k1_scalar_set_int(&beta, recipient.admin_id + 1);
        secp256k1_scalar_set_int(&power, 1);
        {
            uint32_t inner_offset = 0;
            for (j = 0; j < recipient.group_id; j++) {
                inner_offset += new_internal->groups[j].threshold - 1;
            }
            for (k = 0; k < new_internal->groups[recipient.group_id].threshold - 1; k++) {
                secp256k1_gej term;
                secp256k1_scalar_mul(&power, &power, &beta);
                secp256k1_gej_set_ge(&term, &dealings[i].inner[inner_offset + k]);
                secp256k1_ecmult(&term, &term, &power, NULL);
                secp256k1_gej_add_var(&expectedj, &expectedj, &term, NULL);
            }
        }
        secp256k1_ge_set_gej_var(&expected_point, &expectedj);
        {
            secp256k1_confederation_channel_context channel;
            secp256k1_confederation_mask_channel(&channel, t, old_internal, new_internal, params_hash, 14, dealings[i].role, recipient, &nonce);
            if (!secp256k1_confederation_channel_recipient_pad(ctx, &pad, old_internal, new_internal, &channel, hostseckey32, "reshare-deal")) {
                return 0;
            }
        }
        secp256k1_scalar_set_b32(&plaintext, ciphertexts32 + i * secp256k1_confederation_rpd_role_count(new_internal) * 32 + recipient_index * 32, NULL);
        {
            unsigned char hash[32];
            secp256k1_confederation_reshare_evaluation_hash(ctx, hash, params_hash, dealings[i].role, recipient, ciphertexts32 + i * secp256k1_confederation_rpd_role_count(new_internal) * 32 + recipient_index * 32);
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
            if (!secp256k1_ge_eq_var(&actual, &expected_point)) {
                return 0;
            }
        } else if (!secp256k1_ge_is_infinity(&expected_point)) {
            return 0;
        }
        secp256k1_scalar_clear(&plaintext);
    }
    secp256k1_scalar_get_b32(out32, &share);
    if (!secp256k1_confederation_reshare_derive_ksd(ctx, new_ksd, proposal, old_rpd, old_ksd, new_rpd, dealings)
            || !secp256k1_confederation_scalar_matches_pubshare(ctx, secp256k1_confederation_ksd_get(new_ksd), recipient_index, out32)) {
        secp256k1_memzero_explicit(out32, 32);
        secp256k1_scalar_clear(&share);
        return 0;
    }
    secp256k1_scalar_clear(&share);
    return 1;
}

static int secp256k1_confederation_reshare_rotation_sign(const secp256k1_context *ctx, secp256k1_confederation_rotation *out, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_rpd *new_rpd, secp256k1_confederation_role_id old_role, secp256k1_confederation_role_id new_role, const unsigned char *old_hostsec32, const unsigned char *new_hostsec32, const unsigned char *session_id32) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    secp256k1_ge new_host;
    unsigned char new_host33[33];
    unsigned char rotation_hash[32], proof_hash[32];
    uint32_t old_index, new_index;
    memset(out, 0, sizeof(*out));
    out->old_role = old_role;
    out->new_role = new_role;
    if (!secp256k1_confederation_role_index(old_internal, old_role, &old_index)
            || !secp256k1_confederation_role_index(new_internal, new_role, &new_index)
            || secp256k1_memcmp_var(old_internal->roles[old_index].entity_id, new_internal->roles[new_index].entity_id, 32) != 0
            || !secp256k1_confederation_hostpubkey_from_secret(ctx, &new_host, new_hostsec32)) {
        return 0;
    }
    secp256k1_eckey_pubkey_serialize33(&new_host, new_host33);
    if (secp256k1_memcmp_var(new_internal->roles[new_index].host_pubkey, new_host33, 33) != 0) {
        return 0;
    }
    if (!secp256k1_confederation_rpd_hash(ctx, out->old_rpd_hash, old_rpd)) {
        return 0;
    }
    secp256k1_eckey_pubkey_serialize33(&new_host, out->new_host_pubkey);
    memcpy(out->session_id, session_id32, 32);
    secp256k1_confederation_rotation_hash(ctx, rotation_hash, out, session_id32);
    if (!secp256k1_confederation_sign_raw_host(ctx, out->old_signature, old_internal, old_role, old_hostsec32, rotation_hash)) {
        return 0;
    }
    secp256k1_confederation_hash_tagged(ctx, "Confederation/reshare/host-proof", rotation_hash, 32, proof_hash);
    return secp256k1_confederation_sign_raw_host(ctx, out->new_signature, new_internal, new_role, new_hostsec32, proof_hash);
}

static int secp256k1_confederation_reshare_proposal_prepare(const secp256k1_context *ctx, secp256k1_confederation_transition *out, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_role_id *helpers, uint32_t helper_count, const secp256k1_confederation_rotation *rotations, uint32_t rotation_count, const unsigned char *session_id32) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(out);
    secp256k1_scalar weights[SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_ge expected;
    uint32_t i;
    memset(out, 0, sizeof(*out));
    if (!secp256k1_confederation_ksd_validate(ctx, old_ksd, old_rpd)
            || !secp256k1_confederation_rpd_validate(ctx, new_rpd)
            || new_internal->config_seq != old_internal->config_seq + 1
            || old_internal->config_seq == UINT64_MAX || old_internal->outer_epoch == UINT64_MAX
            || new_internal->outer_epoch != old_internal->outer_epoch + 1
            || secp256k1_is_zero_array(session_id32, 32)
            || !secp256k1_confederation_mask_weights(ctx, weights, &expected, old_rpd, old_ksd, helpers, helper_count, UINT32_MAX)
            || !secp256k1_confederation_rpd_host_keys_are_fresh(old_internal, new_internal)) {
        return 0;
    }
    {
        unsigned char previous_hash[32];
        if (!secp256k1_confederation_rpd_hash(ctx, previous_hash, old_rpd)
                || secp256k1_memcmp_var(new_internal->previous_rpd_hash, previous_hash, 32) != 0) {
            return 0;
        }
    }
    for (i = 0; i < new_internal->n_groups; i++) {
        uint64_t expected_epoch = 1;
        if (i < old_internal->n_groups) {
            if (old_internal->groups[i].share_epoch == UINT64_MAX) {
                return 0;
            }
            expected_epoch = old_internal->groups[i].share_epoch + 1;
        }
        if (new_internal->groups[i].share_epoch != expected_epoch) {
            return 0;
        }
    }
    t->magic = SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC;
    t->operation = 6;
    if (!secp256k1_confederation_rpd_hash(ctx, t->old_rpd_hash, old_rpd)
            || !secp256k1_confederation_ksd_hash(ctx, t->old_ksd_hash, old_ksd, old_rpd)
            || !secp256k1_confederation_rpd_hash(ctx, t->new_rpd_hash, new_rpd)) {
        return 0;
    }
    t->old_config_seq = old_internal->config_seq;
    t->new_config_seq = new_internal->config_seq;
    t->old_outer_epoch = old_internal->outer_epoch;
    t->new_outer_epoch = new_internal->outer_epoch;
    t->old_epoch_count = old_internal->n_groups;
    t->new_epoch_count = new_internal->n_groups;
    for (i = 0; i < old_internal->n_groups; i++) {
        t->old_epochs[i].group_id = i;
        t->old_epochs[i].share_epoch = old_internal->groups[i].share_epoch;
    }
    for (i = 0; i < new_internal->n_groups; i++) {
        t->new_epochs[i].group_id = i;
        t->new_epochs[i].share_epoch = new_internal->groups[i].share_epoch;
    }
    memcpy(t->proposal_session_id, session_id32, 32);
    memcpy(t->attestation_ref, new_internal->attestation_ref, 32);
    t->rotation_count = rotation_count;
    for (i = 0; i < rotation_count; i++) {
        t->rotations[i] = rotations[i];
    }
    t->helper_count = helper_count;
    for (i = 0; i < helper_count; i++) {
        t->helpers[i] = helpers[i];
    }
    t->recipient_count = secp256k1_confederation_rpd_role_count(new_internal);
    for (i = 0; i < t->recipient_count; i++) {
        t->recipients[i].group_id = new_internal->roles[i].group_id;
        t->recipients[i].admin_id = new_internal->roles[i].admin_id;
    }
    return secp256k1_confederation_rotation_records_valid(ctx, t, old_internal, new_internal);
}

static int secp256k1_confederation_reshare_transition_prepare(const secp256k1_context *ctx, secp256k1_confederation_transition *transition, unsigned char *transition_hash32, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd) {
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(transition);
    if (t->magic != SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC || t->operation != 6
            || !secp256k1_confederation_params_hash(ctx, t->session_id, t)
            || !secp256k1_confederation_ksd_hash(ctx, t->new_ksd_hash, new_ksd, new_rpd)) {
        return 0;
    }
    if (!secp256k1_confederation_transition_hash(ctx, transition_hash32, transition)) {
        return 0;
    }
    memcpy(t->transcript_hash, transition_hash32, 32);
    return 1;
}

static int secp256k1_confederation_reshare_coordinator_finalize(const secp256k1_context *ctx, secp256k1_confederation_transition *transition, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd, const secp256k1_confederation_signature *authorizations, uint32_t authorization_count, const secp256k1_confederation_signature *acknowledgments, uint32_t acknowledgment_count) {
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(transition);
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    uint32_t i;
    if (t->magic != SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC || t->operation != 6 || t->signature_count != 0
            || authorization_count != t->helper_count || acknowledgment_count != t->recipient_count) {
        return 0;
    }
    for (i = 0; i < authorization_count; i++) {
        if (authorizations[i].role.group_id != t->helpers[i].group_id || authorizations[i].role.admin_id != t->helpers[i].admin_id
                || !secp256k1_confederation_verify_host_signature(ctx, old_internal, authorizations[i].role, authorizations[i].signature, t->transcript_hash, "Confederation/transition/authorize")) {
            return 0;
        }
        t->signatures[i] = authorizations[i];
    }
    for (i = 0; i < acknowledgment_count; i++) {
        if (acknowledgments[i].role.group_id != t->recipients[i].group_id || acknowledgments[i].role.admin_id != t->recipients[i].admin_id
                || !secp256k1_confederation_verify_host_signature(ctx, new_internal, acknowledgments[i].role, acknowledgments[i].signature, t->transcript_hash, "Confederation/transition/acknowledge")) {
            return 0;
        }
        t->signatures[authorization_count + i] = acknowledgments[i];
    }
    t->signature_count = authorization_count + acknowledgment_count;
    if (!secp256k1_confederation_transition_validate(ctx, transition, old_rpd, old_ksd, new_rpd, new_ksd)) {
        t->signature_count = 0;
        return 0;
    }
    return 1;
}

static int secp256k1_confederation_reshare_participant_finalize(const secp256k1_context *ctx, secp256k1_confederation_share *out_share, secp256k1_confederation_recovery *out_recovery, const secp256k1_confederation_transition *transition, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd, secp256k1_confederation_role_id role, const unsigned char *secshare32, const unsigned char *hostseckey32, const unsigned char *recovery_nonce32) {
    secp256k1_confederation_share share;
    secp256k1_confederation_recovery recovery;
    unsigned char transition_hash[32];
    memset(out_share, 0, sizeof(*out_share));
    memset(out_recovery, 0, sizeof(*out_recovery));
    memset(&share, 0, sizeof(share));
    memset(&recovery, 0, sizeof(recovery));
    if (!secp256k1_confederation_transition_validate(ctx, transition, old_rpd, old_ksd, new_rpd, new_ksd)
            || !secp256k1_confederation_transition_hash(ctx, transition_hash, transition)
            || !secp256k1_confederation_share_wrap(ctx, &share, role.group_id, role.admin_id, secshare32, new_ksd, new_rpd)
            || !secp256k1_confederation_recovery_issue(ctx, &recovery, &share, hostseckey32, new_ksd, new_rpd, 6, transition_hash, recovery_nonce32)) {
        secp256k1_memclear_explicit(&share, sizeof(share));
        secp256k1_memclear_explicit(&recovery, sizeof(recovery));
        return 0;
    }
    *out_share = share;
    *out_recovery = recovery;
    secp256k1_memclear_explicit(&share, sizeof(share));
    secp256k1_memclear_explicit(&recovery, sizeof(recovery));
    return 1;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_RESHARE_IMPL_H */
