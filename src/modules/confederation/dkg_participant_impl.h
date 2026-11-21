/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_DKG_PARTICIPANT_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_DKG_PARTICIPANT_IMPL_H

#include "dkg.h"

static size_t secp256k1_confederation_dkg_decimal(unsigned char *out, uint32_t value) {
    unsigned char reversed[10];
    size_t count = 0;
    size_t i;
    do {
        reversed[count++] = (unsigned char)('0' + value % 10);
        value /= 10;
    } while (value != 0);
    for (i = 0; i < count; i++) {
        out[i] = reversed[count - 1 - i];
    }
    return count;
}

static size_t secp256k1_confederation_dkg_outer_label(unsigned char *out, uint32_t coefficient) {
    memcpy(out, "outer-", 6);
    return 6 + secp256k1_confederation_dkg_decimal(out + 6, coefficient);
}

static size_t secp256k1_confederation_dkg_inner_label(unsigned char *out, uint32_t group_id, uint32_t coefficient) {
    size_t offset;
    memcpy(out, "inner-", 6);
    offset = 6 + secp256k1_confederation_dkg_decimal(out + 6, group_id);
    out[offset++] = '-';
    return offset + secp256k1_confederation_dkg_decimal(out + offset, coefficient);
}

static int secp256k1_confederation_dkg_participant_step1_internal(const secp256k1_context *ctx, unsigned char *record_out, size_t *record_outlen, unsigned char *ciphertexts_out, size_t *ciphertexts_outlen, const secp256k1_confederation_rpd *rpd_pub, secp256k1_confederation_role_id dealer_role, const unsigned char *hostseckey32, const unsigned char *dealer_seed32, const unsigned char *session_seed32) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    secp256k1_confederation_dkg_record record;
    secp256k1_scalar outer[SECP256K1_CONFEDERATION_MAX_OUTER_COEFFICIENTS];
    secp256k1_scalar inner[SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_scalar ephemeral_sec;
    secp256k1_ge ephemeral_pub;
    unsigned char rpd_hash[32];
    size_t record_capacity = *record_outlen;
    size_t ciphertexts_capacity = *ciphertexts_outlen;
    size_t required_record = secp256k1_confederation_dkg_record_size(rpd);
    size_t role_count = secp256k1_confederation_rpd_role_count(rpd);
    uint32_t dealer_index;
    uint32_t role_index = 0;
    uint32_t inner_offset = 0;
    uint32_t i, j, k;
    int ret = 0;
    memset(&record, 0, sizeof(record));
    secp256k1_scalar_clear(&ephemeral_sec);
    if (!secp256k1_confederation_rpd_validate(ctx, rpd_pub)
            || !secp256k1_confederation_role_index(rpd, dealer_role, &dealer_index)
            || !secp256k1_confederation_host_matches_bytes(ctx, rpd, dealer_role, hostseckey32)
            || !secp256k1_confederation_rpd_hash(ctx, rpd_hash, rpd_pub)) {
        goto cleanup;
    }
    if (record_capacity < required_record || ciphertexts_capacity < role_count * 32) {
        *record_outlen = required_record;
        *ciphertexts_outlen = role_count * 32;
        goto cleanup;
    }
    record.role = dealer_role;
    record.outer_count = rpd->threshold;
    {
        secp256k1_gej ephemeral_pubj;
        if (!secp256k1_confederation_dkg_dealer_scalar(ctx, &ephemeral_sec, dealer_seed32, (const unsigned char *)"nonce", 5)) {
            goto cleanup;
        }
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &ephemeral_pubj, &ephemeral_sec);
        secp256k1_ge_set_gej(&ephemeral_pub, &ephemeral_pubj);
        secp256k1_declassify(ctx, &ephemeral_pub, sizeof(ephemeral_pub));
        secp256k1_eckey_pubkey_serialize33(&ephemeral_pub, record.ephemeral_pubnonce);
        secp256k1_gej_clear(&ephemeral_pubj);
    }
    for (k = 0; k < rpd->threshold; k++) {
        unsigned char label[32];
        size_t label_len = secp256k1_confederation_dkg_outer_label(label, k);
        if (!secp256k1_confederation_dkg_dealer_scalar(ctx, &outer[k], dealer_seed32, label, label_len)) {
            goto cleanup;
        }
    }
    if (!secp256k1_confederation_commit_coefficients(ctx, record.outer, outer, rpd->threshold)) {
        goto cleanup;
    }
    {
        secp256k1_keypair pop_keypair;
        secp256k1_ge a0 = record.outer[0];
        unsigned char a0_bytes[33];
        unsigned char outer0[32];
        unsigned char pop_hash[32];
        int sign_ret;
        secp256k1_scalar_get_b32(outer0, &outer[0]);
        secp256k1_declassify(ctx, &a0, sizeof(a0));
        secp256k1_eckey_pubkey_serialize33(&a0, a0_bytes);
        secp256k1_confederation_dkg_pop_hash(ctx, pop_hash, rpd_hash, session_seed32, dealer_role, a0_bytes);
        sign_ret = secp256k1_keypair_create(ctx, &pop_keypair, outer0);
        secp256k1_declassify(ctx, &sign_ret, sizeof(sign_ret));
        if (sign_ret) {
            sign_ret = secp256k1_schnorrsig_sign32(ctx, record.pop, pop_hash, &pop_keypair, NULL);
            secp256k1_declassify(ctx, &sign_ret, sizeof(sign_ret));
        }
        secp256k1_memclear_explicit(&pop_keypair, sizeof(pop_keypair));
        secp256k1_memclear_explicit(outer0, sizeof(outer0));
        if (sign_ret) {
            secp256k1_declassify(ctx, record.pop, sizeof(record.pop));
        } else {
            goto cleanup;
        }
    }
    for (i = 0; i < rpd->n_groups; i++) {
        secp256k1_scalar alpha;
        uint32_t threshold = rpd->groups[i].threshold;
        secp256k1_scalar_set_int(&alpha, i + 1);
        secp256k1_confederation_poly_eval(&inner[0], outer, rpd->threshold, &alpha);
        for (k = 1; k < threshold; k++) {
            unsigned char label[32];
            size_t label_len = secp256k1_confederation_dkg_inner_label(label, i, k);
            if (!secp256k1_confederation_dkg_dealer_scalar(ctx, &inner[k], dealer_seed32, label, label_len)) {
                goto cleanup;
            }
            {
                secp256k1_gej commitment;
                secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &commitment, &inner[k]);
                secp256k1_ge_set_gej(&record.inner[inner_offset + k - 1], &commitment);
                secp256k1_gej_clear(&commitment);
            }
        }
        for (j = 0; j < rpd->groups[i].n_roles; j++) {
            secp256k1_confederation_role_id recipient;
            secp256k1_scalar beta, plaintext, pad, ciphertext;
            recipient.group_id = i;
            recipient.admin_id = j;
            secp256k1_scalar_set_int(&beta, j + 1);
            secp256k1_confederation_poly_eval(&plaintext, inner, threshold, &beta);
            if (!secp256k1_confederation_dkg_pad(ctx, &pad, rpd, rpd_hash, dealer_role, recipient, &ephemeral_sec, hostseckey32, &ephemeral_pub, session_seed32, 0)) {
                secp256k1_scalar_clear(&plaintext);
                secp256k1_scalar_clear(&pad);
                secp256k1_scalar_clear(&ciphertext);
                goto cleanup;
            }
            secp256k1_scalar_add(&ciphertext, &plaintext, &pad);
            secp256k1_scalar_get_b32(ciphertexts_out + role_index * 32, &ciphertext);
            role_index++;
            secp256k1_scalar_clear(&plaintext);
            secp256k1_scalar_clear(&pad);
            secp256k1_scalar_clear(&ciphertext);
        }
        inner_offset += threshold - 1;
    }
    if (role_index != role_count) {
        goto cleanup;
    }
    secp256k1_confederation_dkg_evaluation_digest(ctx, record.evaluation_digest, rpd_hash, session_seed32, dealer_role, ciphertexts_out, role_count);
    if (!secp256k1_confederation_dkg_record_sign(ctx, &record, rpd, rpd_hash, hostseckey32, session_seed32)) {
        goto cleanup;
    }
    secp256k1_declassify(ctx, &record, sizeof(record));
    secp256k1_declassify(ctx, ciphertexts_out, role_count * 32);
    if (!secp256k1_confederation_dkg_record_verify(ctx, rpd, rpd_hash, &record, session_seed32)
            || !secp256k1_confederation_dkg_record_serialize(ctx, record_out, &record_capacity, rpd, &record, 1)
            || record_capacity != required_record) {
        goto cleanup;
    }
    *record_outlen = required_record;
    *ciphertexts_outlen = role_count * 32;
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
        if (record_capacity >= required_record) {
            secp256k1_memzero_explicit(record_out, required_record);
        }
        if (ciphertexts_capacity >= role_count * 32) {
            secp256k1_memzero_explicit(ciphertexts_out, role_count * 32);
        }
    }
    return ret;
}

static int secp256k1_confederation_transition_evidence_sign(const secp256k1_context *ctx, unsigned char *signature64, const secp256k1_confederation_rpd *rpd_pub, secp256k1_confederation_role_id role, const unsigned char *hostseckey32, const unsigned char *transition_hash32, const char *purpose_tag) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    secp256k1_keypair keypair;
    unsigned char evidence_hash[32];
    int ret;
    if (!secp256k1_confederation_rpd_validate(ctx, rpd_pub)
            || !secp256k1_confederation_host_matches_bytes(ctx, rpd, role, hostseckey32)) {
        return 0;
    }
    secp256k1_confederation_transition_evidence_hash(ctx, evidence_hash, purpose_tag, role, transition_hash32);
    ret = secp256k1_keypair_create(ctx, &keypair, hostseckey32);
    secp256k1_declassify(ctx, &ret, sizeof(ret));
    if (ret) {
        ret = secp256k1_schnorrsig_sign32(ctx, signature64, evidence_hash, &keypair, NULL);
        secp256k1_declassify(ctx, &ret, sizeof(ret));
    }
    secp256k1_memclear_explicit(&keypair, sizeof(keypair));
    if (ret) {
        secp256k1_declassify(ctx, signature64, 64);
    }
    return ret;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_DKG_PARTICIPANT_IMPL_H */
