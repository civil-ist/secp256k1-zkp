/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_DKG_FINALIZATION_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_DKG_FINALIZATION_IMPL_H

#include "dkg.h"
#include "recovery.h"

static int secp256k1_confederation_dkg_genesis_prepare_internal(const secp256k1_context *ctx, secp256k1_confederation_transition *out, unsigned char *transition_hash32, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd) {
    const secp256k1_confederation_rpd_internal *rpd_internal = secp256k1_confederation_rpd_get(rpd);
    const secp256k1_confederation_ksd_internal *ksd_internal = secp256k1_confederation_ksd_get(ksd);
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(out);
    uint32_t role_count = secp256k1_confederation_rpd_role_count(rpd_internal);
    uint32_t i;
    memset(out, 0, sizeof(*out));
    if (!secp256k1_confederation_ksd_validate(ctx, ksd, rpd)
            || rpd_internal->config_seq != 1 || rpd_internal->outer_epoch != 1
            || !secp256k1_is_zero_array(rpd_internal->previous_rpd_hash, 32)) {
        return 0;
    }
    for (i = 0; i < rpd_internal->n_groups; i++) {
        if (rpd_internal->groups[i].share_epoch != 1) {
            memset(out, 0, sizeof(*out));
            return 0;
        }
        t->new_epochs[i].group_id = i;
        t->new_epochs[i].share_epoch = 1;
    }
    t->magic = SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC;
    t->operation = 0;
    t->new_config_seq = 1;
    t->new_outer_epoch = 1;
    t->new_epoch_count = rpd_internal->n_groups;
    if (!secp256k1_confederation_rpd_hash(ctx, t->new_rpd_hash, rpd)
            || !secp256k1_confederation_ksd_hash(ctx, t->new_ksd_hash, ksd, rpd)) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    memcpy(t->session_id, ksd_internal->session_id, 32);
    memcpy(t->attestation_ref, rpd_internal->attestation_ref, 32);
    t->helper_count = role_count;
    t->recipient_count = role_count;
    for (i = 0; i < role_count; i++) {
        t->helpers[i].group_id = rpd_internal->roles[i].group_id;
        t->helpers[i].admin_id = rpd_internal->roles[i].admin_id;
        t->recipients[i] = t->helpers[i];
    }
    if (!secp256k1_confederation_transition_hash(ctx, transition_hash32, out)) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    memcpy(t->transcript_hash, transition_hash32, 32);
    secp256k1_declassify(ctx, out, sizeof(*out));
    secp256k1_declassify(ctx, transition_hash32, 32);
    return 1;
}

static int secp256k1_confederation_dkg_verify_authorizations(const secp256k1_context *ctx, const secp256k1_confederation_transition *transition, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_signature *authorizations, uint32_t count) {
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(transition);
    const secp256k1_confederation_rpd_internal *rpd_internal = secp256k1_confederation_rpd_get(rpd);
    unsigned char expected_hash[32];
    uint32_t role_count = secp256k1_confederation_rpd_role_count(rpd_internal);
    uint32_t i;
    if (!secp256k1_confederation_rpd_validate(ctx, rpd)
            || t->magic != SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC
            || t->operation != 0 || t->signature_count != 0
            || t->helper_count != role_count || t->recipient_count != role_count
            || count != role_count
            || !secp256k1_confederation_transition_hash(ctx, expected_hash, transition)
            || secp256k1_memcmp_var(expected_hash, t->transcript_hash, 32) != 0) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        if (authorizations[i].role.group_id != t->helpers[i].group_id
                || authorizations[i].role.admin_id != t->helpers[i].admin_id
                || !secp256k1_confederation_verify_host_signature(ctx, rpd_internal, authorizations[i].role, authorizations[i].signature, t->transcript_hash, "Confederation/transition/authorize")) {
            return 0;
        }
    }
    return 1;
}

static int secp256k1_confederation_dkg_coordinator_finalize_internal(const secp256k1_context *ctx, secp256k1_confederation_transition *transition, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const secp256k1_confederation_signature *authorizations, uint32_t authorization_count, const secp256k1_confederation_signature *acknowledgments, uint32_t acknowledgment_count) {
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(transition);
    const secp256k1_confederation_rpd_internal *rpd_internal = secp256k1_confederation_rpd_get(rpd);
    uint32_t role_count = secp256k1_confederation_rpd_role_count(rpd_internal);
    uint32_t i;
    if (!secp256k1_confederation_dkg_verify_authorizations(ctx, transition, rpd, authorizations, authorization_count)
            || acknowledgment_count != role_count) {
        return 0;
    }
    for (i = 0; i < role_count; i++) {
        if (acknowledgments[i].role.group_id != t->recipients[i].group_id
                || acknowledgments[i].role.admin_id != t->recipients[i].admin_id
                || !secp256k1_confederation_verify_host_signature(ctx, rpd_internal, acknowledgments[i].role, acknowledgments[i].signature, t->transcript_hash, "Confederation/transition/acknowledge")) {
            return 0;
        }
    }
    for (i = 0; i < role_count; i++) {
        t->signatures[i] = authorizations[i];
        t->signatures[role_count + i] = acknowledgments[i];
    }
    t->signature_count = 2 * role_count;
    if (!secp256k1_confederation_transition_validate(ctx, transition, NULL, NULL, rpd, ksd)) {
        t->signature_count = 0;
        return 0;
    }
    secp256k1_declassify(ctx, transition, sizeof(*transition));
    return 1;
}

static int secp256k1_confederation_dkg_participant_finalize_internal(const secp256k1_context *ctx, secp256k1_confederation_share *out_share, secp256k1_confederation_recovery *out_recovery, const secp256k1_confederation_transition *transition, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, secp256k1_confederation_role_id role, const unsigned char *secshare32, const unsigned char *hostseckey32, const unsigned char *recovery_nonce32) {
    secp256k1_confederation_share share;
    secp256k1_confederation_recovery recovery;
    unsigned char transition_hash[32];
    memset(out_share, 0, sizeof(*out_share));
    memset(out_recovery, 0, sizeof(*out_recovery));
    memset(&share, 0, sizeof(share));
    memset(&recovery, 0, sizeof(recovery));
    if (!secp256k1_confederation_transition_validate(ctx, transition, NULL, NULL, rpd, ksd)
            || !secp256k1_confederation_transition_hash(ctx, transition_hash, transition)
            || !secp256k1_confederation_share_wrap(ctx, &share, role.group_id, role.admin_id, secshare32, ksd, rpd)
            || !secp256k1_confederation_recovery_issue(ctx, &recovery, &share, hostseckey32, ksd, rpd, 0, transition_hash, recovery_nonce32)) {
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

static size_t secp256k1_confederation_dkg_investigation_response_size(const secp256k1_confederation_rpd_internal *rpd) {
    return 32 + 32 * (size_t)secp256k1_confederation_rpd_role_count(rpd);
}

static void secp256k1_confederation_dkg_investigation_hash(const secp256k1_context *ctx, unsigned char *out32, const unsigned char *rpd_hash32, const unsigned char *session_seed32, secp256k1_confederation_role_id dealer_role, const unsigned char *ciphertexts32, uint32_t count) {
    secp256k1_sha256 sha;
    unsigned char role_bytes[8], count_bytes[4];
    secp256k1_write_be32(role_bytes, dealer_role.group_id);
    secp256k1_write_be32(role_bytes + 4, dealer_role.admin_id);
    secp256k1_write_be32(count_bytes, count);
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/dkg/investigation", sizeof("Confederation/dkg/investigation") - 1);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, rpd_hash32, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, session_seed32, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, role_bytes, 8);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, count_bytes, 4);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, ciphertexts32, 32 * (size_t)count);
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
}

static int secp256k1_confederation_dkg_investigation_response_internal(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_rpd *rpd_pub, const unsigned char *session_seed32, secp256k1_confederation_role_id dealer_role, const unsigned char *ciphertexts32, size_t ciphertexts_len) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    unsigned char rpd_hash[32];
    uint32_t dealer_index;
    uint32_t role_count = secp256k1_confederation_rpd_role_count(rpd);
    size_t required = secp256k1_confederation_dkg_investigation_response_size(rpd);
    if (!secp256k1_confederation_rpd_validate(ctx, rpd_pub)
            || !secp256k1_confederation_role_index(rpd, dealer_role, &dealer_index)
            || ciphertexts_len != 32 * (size_t)role_count
            || !secp256k1_confederation_rpd_hash(ctx, rpd_hash, rpd_pub)) {
        return 0;
    }
    if (*outlen < required) {
        *outlen = required;
        return 0;
    }
    secp256k1_confederation_dkg_investigation_hash(ctx, out, rpd_hash, session_seed32, dealer_role, ciphertexts32, role_count);
    memcpy(out + 32, ciphertexts32, ciphertexts_len);
    *outlen = required;
    return 1;
}

static int secp256k1_confederation_dkg_partial_pubshare(secp256k1_ge *out, const secp256k1_confederation_rpd_internal *rpd, const secp256k1_confederation_dkg_record *record, secp256k1_confederation_role_id recipient) {
    secp256k1_ge derived;
    secp256k1_gej acc;
    secp256k1_scalar beta, power;
    uint32_t record_inner_offset = 0;
    uint32_t i;
    if (!secp256k1_confederation_derive_inner_constant(&derived, record->outer, record->outer_count, recipient.group_id)) {
        return 0;
    }
    for (i = 0; i < recipient.group_id; i++) {
        record_inner_offset += rpd->groups[i].threshold - 1;
    }
    secp256k1_gej_set_ge(&acc, &derived);
    secp256k1_scalar_set_int(&beta, recipient.admin_id + 1);
    secp256k1_scalar_set_int(&power, recipient.admin_id + 1);
    for (i = 0; i < rpd->groups[recipient.group_id].threshold - 1; i++) {
        secp256k1_gej term;
        secp256k1_gej_set_ge(&term, &record->inner[record_inner_offset + i]);
        secp256k1_ecmult(&term, &term, &power, NULL);
        secp256k1_gej_add_var(&acc, &acc, &term, NULL);
        secp256k1_scalar_mul(&power, &power, &beta);
    }
    secp256k1_ge_set_gej_var(out, &acc);
    return !secp256k1_ge_is_infinity(out);
}

static int secp256k1_confederation_dkg_investigate_internal(const secp256k1_context *ctx, secp256k1_confederation_fault_code *fault_code, uint32_t *fault_index, const secp256k1_confederation_rpd *rpd_pub, const secp256k1_confederation_dkg_broadcast *broadcast, secp256k1_confederation_role_id recipient, const unsigned char *recipient_seckey32, const unsigned char *responses, size_t responses_len) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    unsigned char rpd_hash[32], expected_hash[32];
    const unsigned char *session_seed = broadcast->data + 32;
    size_t record_len = secp256k1_confederation_dkg_record_size(rpd);
    size_t response_len = secp256k1_confederation_dkg_investigation_response_size(rpd);
    uint32_t role_count = secp256k1_confederation_rpd_role_count(rpd);
    uint32_t recipient_index;
    uint32_t i;
    secp256k1_scalar ciphertext_sum;
    *fault_code = SECP256K1_CONFEDERATION_FAULT_UNKNOWN;
    *fault_index = SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE;
    secp256k1_scalar_set_int(&ciphertext_sum, 0);
    if (!secp256k1_confederation_rpd_validate(ctx, rpd_pub)
            || !secp256k1_confederation_role_index(rpd, recipient, &recipient_index)
            || broadcast->dealer_count != role_count || broadcast->recipient_count != role_count
            || broadcast->len != secp256k1_confederation_dkg_broadcast_size(rpd)
            || responses_len != response_len * role_count
            || !secp256k1_confederation_rpd_hash(ctx, rpd_hash, rpd_pub)
            || secp256k1_memcmp_var(rpd_hash, broadcast->data, 32) != 0) {
        return 0;
    }
    for (i = 0; i < role_count; i++) {
        secp256k1_confederation_dkg_record record;
        const unsigned char *response = responses + i * response_len;
        if (!secp256k1_confederation_dkg_broadcast_record(&record, broadcast, rpd, i)
                || record.role.group_id != rpd->roles[i].group_id
                || record.role.admin_id != rpd->roles[i].admin_id
                || !secp256k1_confederation_dkg_record_verify(ctx, rpd, rpd_hash, &record, session_seed)) {
            return 0;
        }
        secp256k1_confederation_dkg_investigation_hash(ctx, expected_hash, rpd_hash, session_seed, record.role, response + 32, role_count);
        if (secp256k1_memcmp_var(expected_hash, response, 32) != 0) {
            return 0;
        }
        secp256k1_confederation_dkg_evaluation_digest(ctx, expected_hash, rpd_hash, session_seed, record.role, response + 32, role_count);
        if (secp256k1_memcmp_var(expected_hash, record.evaluation_digest, 32) != 0) {
            *fault_code = SECP256K1_CONFEDERATION_FAULT_COORDINATOR;
            return 1;
        }
    }
    for (i = 0; i < role_count; i++) {
        secp256k1_confederation_dkg_record record;
        secp256k1_ge nonce, expected, actual;
        secp256k1_gej actualj;
        secp256k1_scalar pad, ciphertext, plaintext;
        const unsigned char *ciphertext32 = responses + i * response_len + 32 + recipient_index * 32;
        int overflow;
        if (!secp256k1_confederation_dkg_broadcast_record(&record, broadcast, rpd, i)
                || !secp256k1_eckey_pubkey_parse(&nonce, record.ephemeral_pubnonce, 33)
                || !secp256k1_confederation_dkg_partial_pubshare(&expected, rpd, &record, recipient)
                || !secp256k1_confederation_dkg_recipient_pad(ctx, &pad, rpd, rpd_hash, record.role, recipient, &nonce, recipient_seckey32, session_seed, 0)) {
            secp256k1_scalar_clear(&pad);
            secp256k1_scalar_clear(&ciphertext);
            secp256k1_scalar_clear(&plaintext);
            return 0;
        }
        secp256k1_scalar_set_b32(&ciphertext, ciphertext32, &overflow);
        secp256k1_scalar_negate(&pad, &pad);
        secp256k1_scalar_add(&plaintext, &ciphertext, &pad);
        secp256k1_scalar_add(&ciphertext_sum, &ciphertext_sum, &ciphertext);
        secp256k1_scalar_clear(&pad);
        if (overflow || secp256k1_scalar_is_zero(&plaintext)) {
            secp256k1_scalar_clear(&plaintext);
            *fault_code = SECP256K1_CONFEDERATION_FAULT_ROLE;
            *fault_index = i;
            return 1;
        }
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &actualj, &plaintext);
        secp256k1_ge_set_gej(&actual, &actualj);
        secp256k1_gej_clear(&actualj);
        secp256k1_scalar_clear(&plaintext);
        secp256k1_declassify(ctx, &actual, sizeof(actual));
        if (!secp256k1_ge_eq_var(&actual, &expected)) {
            *fault_code = SECP256K1_CONFEDERATION_FAULT_ROLE;
            *fault_index = i;
            return 1;
        }
    }
    {
        secp256k1_scalar broadcast_ciphertext;
        int overflow;
        const unsigned char *ciphertext32 = broadcast->data + 68 + role_count * record_len + 4 + recipient_index * 32;
        secp256k1_scalar_set_b32(&broadcast_ciphertext, ciphertext32, &overflow);
        if (overflow || !secp256k1_scalar_eq(&broadcast_ciphertext, &ciphertext_sum)) {
            *fault_code = SECP256K1_CONFEDERATION_FAULT_COORDINATOR;
            return 1;
        }
    }
    *fault_code = SECP256K1_CONFEDERATION_FAULT_NONE;
    return 1;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_DKG_FINALIZATION_IMPL_H */
