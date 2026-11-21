/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_API_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_API_IMPL_H

#include "sign.h"
#include "../../hash.h"
#include "../../util.h"

size_t secp256k1_confederation_dkg_work_size(const secp256k1_context *ctx, const secp256k1_confederation_rpd *rpd) {
    const secp256k1_confederation_rpd_internal *internal = secp256k1_confederation_rpd_get(rpd);
    size_t roles;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(rpd != NULL);
    if (!secp256k1_confederation_rpd_validate(ctx, rpd)) {
        return 0;
    }
    roles = secp256k1_confederation_rpd_role_count(internal);
    /* records | ciphertext matrix | broadcast | authorizations | acknowledgments
     * | authorization list | acknowledgment list */
    return roles * secp256k1_confederation_dkg_record_size(internal)
        + roles * roles * 32
        + secp256k1_confederation_dkg_broadcast_size(internal)
        + roles * 128
        + 2 * secp256k1_confederation_dkg_evidence_list_size(internal);
}

/* The one-process DKG, driven through the public distributed steps in protocol
 * order (implementation plan section 3.8): every role derives the KSD and the
 * genesis itself, authorizes, verifies every authorization, and only then
 * acknowledges. */
int secp256k1_confederation_dkg(const secp256k1_context *ctx, secp256k1_confederation_ksd *out_ksd, secp256k1_confederation_transition *out_transition, const secp256k1_confederation_rpd *rpd, const unsigned char *session_seed32, const unsigned char *hostseckeys32, const unsigned char *dealer_seeds32, const unsigned char *recovery_nonces32, secp256k1_confederation_share *out_shares, secp256k1_confederation_recovery *out_recoveries, unsigned char *work, size_t *worklen) {
    const secp256k1_confederation_rpd_internal *internal = secp256k1_confederation_rpd_get(rpd);
    secp256k1_confederation_ksd role_ksd;
    secp256k1_confederation_fault_code fault;
    uint32_t fault_index;
    unsigned char transition_hash[32], role_hash[32];
    size_t roles = secp256k1_confederation_rpd_role_count(internal);
    size_t record_len = secp256k1_confederation_dkg_record_size(internal);
    size_t records_len = roles * record_len;
    size_t ciphertexts_len = roles * roles * 32;
    size_t broadcast_len = secp256k1_confederation_dkg_broadcast_size(internal);
    size_t evidence_len = secp256k1_confederation_dkg_evidence_list_size(internal);
    size_t required = records_len + ciphertexts_len + broadcast_len + roles * 128 + 2 * evidence_len;
    unsigned char *records, *ciphertexts, *broadcast, *authorizations, *acknowledgments, *authorization_list, *acknowledgment_list;
    size_t i;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out_ksd != NULL);
    ARG_CHECK(out_transition != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(session_seed32 != NULL);
    ARG_CHECK(hostseckeys32 != NULL);
    ARG_CHECK(dealer_seeds32 != NULL);
    ARG_CHECK(recovery_nonces32 != NULL);
    ARG_CHECK(worklen != NULL);
    memset(out_ksd, 0, sizeof(*out_ksd));
    memset(out_transition, 0, sizeof(*out_transition));
    memset(&role_ksd, 0, sizeof(role_ksd));
    if (out_shares != NULL) {
        memset(out_shares, 0, roles * sizeof(*out_shares));
    }
    if (out_recoveries != NULL) {
        memset(out_recoveries, 0, roles * sizeof(*out_recoveries));
    }
    if (*worklen < required || work == NULL) {
        *worklen = required;
        return 0;
    }
    if (!secp256k1_confederation_rpd_validate(ctx, rpd)) {
        return 0;
    }
    records = work;
    ciphertexts = records + records_len;
    broadcast = ciphertexts + ciphertexts_len;
    authorizations = broadcast + broadcast_len;
    acknowledgments = authorizations + roles * 64;
    authorization_list = acknowledgments + roles * 64;
    acknowledgment_list = authorization_list + evidence_len;
    for (i = 0; i < roles; i++) {
        size_t record_outlen = record_len;
        size_t ciphertext_outlen = roles * 32;
        if (!secp256k1_confederation_dkg_participant_step1(ctx, records + i * record_len, &record_outlen, ciphertexts + i * roles * 32, &ciphertext_outlen, rpd, internal->roles[i].group_id, internal->roles[i].admin_id, hostseckeys32 + 32 * i, dealer_seeds32 + 32 * i, session_seed32)) {
            goto cleanup;
        }
    }
    {
        size_t outlen = broadcast_len;
        if (!secp256k1_confederation_dkg_coordinator_step1(ctx, &fault, &fault_index, broadcast, &outlen, rpd, session_seed32, records, records_len, ciphertexts, ciphertexts_len)
                || outlen != broadcast_len) {
            goto cleanup;
        }
    }
    for (i = 0; i < roles; i++) {
        if (!secp256k1_confederation_dkg_participant_step2(ctx, &fault, &fault_index, &role_ksd, role_hash, authorizations + 64 * i, rpd, internal->roles[i].group_id, internal->roles[i].admin_id, hostseckeys32 + 32 * i, session_seed32, records + i * record_len, record_len, broadcast, broadcast_len)) {
            goto cleanup;
        }
        if (i == 0) {
            memcpy(transition_hash, role_hash, 32);
        } else if (secp256k1_memcmp_var(transition_hash, role_hash, 32) != 0) {
            goto cleanup;
        }
    }
    {
        size_t outlen = evidence_len;
        if (!secp256k1_confederation_dkg_evidence_list_write(ctx, authorization_list, &outlen, rpd, authorizations)) {
            goto cleanup;
        }
    }
    for (i = 0; i < roles; i++) {
        if (!secp256k1_confederation_dkg_participant_acknowledge(ctx, &fault, &fault_index, acknowledgments + 64 * i, rpd, internal->roles[i].group_id, internal->roles[i].admin_id, hostseckeys32 + 32 * i, transition_hash, authorization_list, evidence_len)) {
            goto cleanup;
        }
    }
    {
        size_t outlen = evidence_len;
        if (!secp256k1_confederation_dkg_evidence_list_write(ctx, acknowledgment_list, &outlen, rpd, acknowledgments)
                || !secp256k1_confederation_dkg_derive_ksd(ctx, out_ksd, rpd, broadcast, broadcast_len)
                || !secp256k1_confederation_dkg_coordinator_finalize(ctx, &fault, &fault_index, out_transition, rpd, out_ksd, authorization_list, evidence_len, acknowledgment_list, evidence_len)) {
            goto cleanup;
        }
    }
    for (i = 0; i < roles; i++) {
        secp256k1_confederation_share share;
        secp256k1_confederation_recovery recovery;
        if (!secp256k1_confederation_dkg_participant_finalize(ctx, &share, &recovery, out_transition, rpd, out_ksd, internal->roles[i].group_id, internal->roles[i].admin_id, hostseckeys32 + 32 * i, records + i * record_len, record_len, broadcast, broadcast_len, recovery_nonces32 + 32 * i)) {
            secp256k1_memclear_explicit(&share, sizeof(share));
            secp256k1_memclear_explicit(&recovery, sizeof(recovery));
            goto cleanup;
        }
        if (out_shares != NULL) {
            out_shares[i] = share;
        }
        if (out_recoveries != NULL) {
            out_recoveries[i] = recovery;
        }
        secp256k1_memclear_explicit(&share, sizeof(share));
        secp256k1_memclear_explicit(&recovery, sizeof(recovery));
    }
    ret = 1;
cleanup:
    secp256k1_memclear_explicit(work, required);
    secp256k1_memclear_explicit(&role_ksd, sizeof(role_ksd));
    if (!ret) {
        memset(out_ksd, 0, sizeof(*out_ksd));
        memset(out_transition, 0, sizeof(*out_transition));
        if (out_shares != NULL) {
            secp256k1_memzero_explicit(out_shares, roles * sizeof(*out_shares));
        }
        if (out_recoveries != NULL) {
            secp256k1_memzero_explicit(out_recoveries, roles * sizeof(*out_recoveries));
        }
    }
    return ret;
}

/* The one-process signing attempt, through the public distributed steps
 * (implementation plan section 3.8). Each signer's nonce randomness comes from
 * the caller: deriving it from the session identifier would make two attempts
 * under one identifier reuse a nonce. */
int secp256k1_confederation_sign(const secp256k1_context *ctx, unsigned char *sig64, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const secp256k1_confederation_share *shares, const unsigned char *hostseckeys32, const unsigned char *signing_session_id32, const uint32_t *group_ids, uint32_t outer_count, const uint32_t *inner_counts, const uint32_t *admin_ids, uint32_t signer_count, const unsigned char *tweak_sequence, size_t tweak_sequence_len, const unsigned char *message32, unsigned char *nonce_secrands32) {
    secp256k1_confederation_sign_session session;
    secp256k1_confederation_signer signers[SECP256K1_CONFEDERATION_MAX_ROLES];
    unsigned char pubnonces[SECP256K1_CONFEDERATION_MAX_ROLES][66];
    unsigned char confirmations[SECP256K1_CONFEDERATION_MAX_ROLES][64];
    unsigned char partials[SECP256K1_CONFEDERATION_MAX_ROLES][32];
    const unsigned char *pointers[SECP256K1_CONFEDERATION_MAX_ROLES];
    unsigned char group_partials[SECP256K1_CONFEDERATION_MAX_GROUPS * SECP256K1_CONFEDERATION_GROUP_PARTIAL_SIZE];
    unsigned char d_sign[SECP256K1_CONFEDERATION_MAX_D_SIGN_SIZE];
    unsigned char transcript[SECP256K1_CONFEDERATION_MAX_NONCE_TRANSCRIPT_SIZE];
    unsigned char certificate[SECP256K1_CONFEDERATION_MAX_CONFIRMATION_SIZE];
    size_t d_sign_len = sizeof(d_sign);
    size_t transcript_len, certificate_len;
    uint32_t offset = 0;
    uint32_t i, g;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig64 != NULL);
    memset(sig64, 0, 64);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(shares != NULL);
    ARG_CHECK(hostseckeys32 != NULL);
    ARG_CHECK(signing_session_id32 != NULL);
    ARG_CHECK(group_ids != NULL);
    ARG_CHECK(inner_counts != NULL);
    ARG_CHECK(admin_ids != NULL);
    ARG_CHECK(tweak_sequence != NULL);
    ARG_CHECK(message32 != NULL);
    ARG_CHECK(nonce_secrands32 != NULL);
    memset(signers, 0, sizeof(signers));
    if (signer_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || !secp256k1_confederation_sign_session_init(ctx, &session, d_sign, &d_sign_len, rpd, ksd, signing_session_id32, group_ids, outer_count, inner_counts, admin_ids, signer_count, tweak_sequence, tweak_sequence_len)
            || !secp256k1_confederation_sign_session_check(ctx, &session, rpd, ksd, d_sign, d_sign_len)) {
        goto cleanup;
    }
    for (i = 0; i < signer_count; i++) {
        uint32_t role_index = secp256k1_confederation_sign_session_get(&session)->role_indices[i];
        if (!secp256k1_confederation_signer_nonce_gen(ctx, &signers[i], pubnonces[i], &session, rpd, ksd, &shares[role_index], d_sign, d_sign_len, nonce_secrands32 + 32 * (size_t)i)) {
            goto cleanup;
        }
        pointers[i] = pubnonces[i];
    }
    transcript_len = sizeof(transcript);
    if (!secp256k1_confederation_nonce_transcript_write(ctx, transcript, &transcript_len, &session, pointers)) {
        goto cleanup;
    }
    for (i = 0; i < signer_count; i++) {
        uint32_t role_index = secp256k1_confederation_sign_session_get(&session)->role_indices[i];
        if (!secp256k1_confederation_signer_confirm(ctx, &signers[i], confirmations[i], &session, rpd, ksd, d_sign, d_sign_len, transcript, transcript_len, message32, hostseckeys32 + 32 * (size_t)role_index)) {
            goto cleanup;
        }
        pointers[i] = confirmations[i];
    }
    certificate_len = sizeof(certificate);
    if (!secp256k1_confederation_confirmation_certificate_write(ctx, certificate, &certificate_len, &session, d_sign, d_sign_len, transcript, transcript_len, message32, pointers)) {
        goto cleanup;
    }
    for (i = 0; i < signer_count; i++) {
        uint32_t role_index = secp256k1_confederation_sign_session_get(&session)->role_indices[i];
        if (!secp256k1_confederation_signer_partial(ctx, partials[i], &signers[i], &session, rpd, ksd, &shares[role_index], d_sign, d_sign_len, transcript, transcript_len, message32, certificate, certificate_len)) {
            goto cleanup;
        }
    }
    for (g = 0; g < outer_count; g++) {
        for (i = 0; i < inner_counts[g]; i++) {
            pointers[i] = partials[offset + i];
        }
        if (!secp256k1_confederation_group_partial_aggregate(ctx, group_partials + SECP256K1_CONFEDERATION_GROUP_PARTIAL_SIZE * (size_t)g, &session, rpd, ksd, d_sign, d_sign_len, transcript, transcript_len, message32, certificate, certificate_len, g, pointers)) {
            goto cleanup;
        }
        offset += inner_counts[g];
    }
    if (!secp256k1_confederation_outer_aggregate(ctx, sig64, &session, rpd, ksd, d_sign, d_sign_len, transcript, transcript_len, message32, certificate, certificate_len, group_partials)) {
        goto cleanup;
    }
    ret = 1;
cleanup:
    for (i = 0; i < SECP256K1_CONFEDERATION_MAX_ROLES; i++) {
        secp256k1_memclear_explicit(&signers[i], sizeof(signers[i]));
    }
    if (signer_count <= SECP256K1_CONFEDERATION_MAX_ROLES) {
        secp256k1_memclear_explicit(nonce_secrands32, 32 * (size_t)signer_count);
    }
    secp256k1_memclear_explicit(partials, sizeof(partials));
    if (!ret) {
        memset(sig64, 0, 64);
    }
    return ret;
}

int secp256k1_confederation_ksd_pubkey_get(const secp256k1_context *ctx, secp256k1_xonly_pubkey *out, const secp256k1_confederation_ksd *ksd, const secp256k1_confederation_rpd *rpd) {
    secp256k1_ge point;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(rpd != NULL);
    memset(out, 0, sizeof(*out));
    if (!secp256k1_confederation_ksd_validate(ctx, ksd, rpd)) {
        return 0;
    }
    point = secp256k1_confederation_ksd_get(ksd)->x;
    secp256k1_declassify(ctx, &point, sizeof(point));
    secp256k1_fe_normalize_var(&point.x);
    secp256k1_fe_normalize_var(&point.y);
    secp256k1_extrakeys_ge_even_y(&point);
    secp256k1_xonly_pubkey_save(out, &point);
    secp256k1_declassify(ctx, out, sizeof(*out));
    return 1;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_API_IMPL_H */
