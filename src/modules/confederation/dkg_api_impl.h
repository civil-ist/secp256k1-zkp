/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_DKG_API_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_DKG_API_IMPL_H

/* The distributed step interface of the initial DKG (implementation plan
 * section 3.8). Every function here is a stateless wrapper over the internal
 * steps: a role that restarts recomputes from what it stored. */

#include "dkg.h"

static void secp256k1_confederation_dkg_set_fault(secp256k1_confederation_fault_code *fault, uint32_t *fault_index, secp256k1_confederation_fault_code code, uint32_t index) {
    if (fault != NULL) {
        *fault = code;
    }
    if (fault_index != NULL) {
        *fault_index = index;
    }
}

static size_t secp256k1_confederation_dkg_evidence_list_size(const secp256k1_confederation_rpd_internal *rpd) {
    return 4 + 72 * (size_t)secp256k1_confederation_rpd_role_count(rpd);
}

/* Parses an evidence list into one signature per role, in RPD role order. Any
 * other count, order or length is rejected. */
static int secp256k1_confederation_dkg_evidence_list_parse(secp256k1_confederation_signature *out, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *in, size_t inlen) {
    uint32_t role_count = secp256k1_confederation_rpd_role_count(rpd);
    uint32_t i;
    if (inlen != secp256k1_confederation_dkg_evidence_list_size(rpd) || secp256k1_read_be32(in) != role_count) {
        return 0;
    }
    for (i = 0; i < role_count; i++) {
        const unsigned char *entry = in + 4 + 72 * (size_t)i;
        out[i].role.group_id = secp256k1_read_be32(entry);
        out[i].role.admin_id = secp256k1_read_be32(entry + 4);
        if (out[i].role.group_id != rpd->roles[i].group_id || out[i].role.admin_id != rpd->roles[i].admin_id) {
            return 0;
        }
        memcpy(out[i].signature, entry + 8, 64);
    }
    return 1;
}

/* Verifies every signature of a parsed list over transition_hash32 under
 * purpose_tag. On failure *bad_index names the first role whose signature does
 * not verify. */
static int secp256k1_confederation_dkg_evidence_check(const secp256k1_context *ctx, uint32_t *bad_index, const secp256k1_confederation_rpd_internal *rpd, const secp256k1_confederation_signature *signatures, const unsigned char *transition_hash32, const char *purpose_tag) {
    uint32_t role_count = secp256k1_confederation_rpd_role_count(rpd);
    uint32_t i;
    for (i = 0; i < role_count; i++) {
        if (!secp256k1_confederation_verify_host_signature(ctx, rpd, signatures[i].role, signatures[i].signature, transition_hash32, purpose_tag)) {
            *bad_index = i;
            return 0;
        }
    }
    return 1;
}

static const char *secp256k1_confederation_dkg_evidence_tag(unsigned int purpose) {
    return purpose == SECP256K1_CONFEDERATION_EVIDENCE_ACKNOWLEDGE
        ? "Confederation/transition/acknowledge"
        : "Confederation/transition/authorize";
}

int secp256k1_confederation_dkg_message_sizes(const secp256k1_context *ctx, const secp256k1_confederation_rpd *rpd, size_t *record_len, size_t *ciphertexts_len, size_t *broadcast_len, size_t *evidence_list_len, size_t *investigation_response_len) {
    const secp256k1_confederation_rpd_internal *internal = secp256k1_confederation_rpd_get(rpd);
    size_t role_count;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(rpd != NULL);
    if (!secp256k1_confederation_rpd_validate(ctx, rpd)) {
        return 0;
    }
    role_count = secp256k1_confederation_rpd_role_count(internal);
    if (record_len != NULL) {
        *record_len = secp256k1_confederation_dkg_record_size(internal);
    }
    if (ciphertexts_len != NULL) {
        *ciphertexts_len = 32 * role_count;
    }
    if (broadcast_len != NULL) {
        *broadcast_len = secp256k1_confederation_dkg_broadcast_size(internal);
    }
    if (evidence_list_len != NULL) {
        *evidence_list_len = secp256k1_confederation_dkg_evidence_list_size(internal);
    }
    if (investigation_response_len != NULL) {
        *investigation_response_len = secp256k1_confederation_dkg_investigation_response_size(internal);
    }
    return 1;
}

int secp256k1_confederation_dkg_participant_step1(const secp256k1_context *ctx, unsigned char *record_out, size_t *record_outlen, unsigned char *ciphertexts_out, size_t *ciphertexts_outlen, const secp256k1_confederation_rpd *rpd, uint32_t group_id, uint32_t admin_id, const unsigned char *hostseckey32, const unsigned char *dealer_seed32, const unsigned char *session_seed32) {
    secp256k1_confederation_role_id role;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(record_outlen != NULL);
    ARG_CHECK(ciphertexts_outlen != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(hostseckey32 != NULL);
    ARG_CHECK(dealer_seed32 != NULL);
    ARG_CHECK(session_seed32 != NULL);
    role.group_id = group_id;
    role.admin_id = admin_id;
    return secp256k1_confederation_dkg_participant_step1_internal(ctx, record_out, record_outlen, ciphertexts_out, ciphertexts_outlen, rpd, role, hostseckey32, dealer_seed32, session_seed32);
}

int secp256k1_confederation_dkg_coordinator_step1(const secp256k1_context *ctx, secp256k1_confederation_fault_code *fault, uint32_t *fault_index, unsigned char *broadcast_out, size_t *broadcast_outlen, const secp256k1_confederation_rpd *rpd, const unsigned char *session_seed32, const unsigned char *records, size_t records_len, const unsigned char *ciphertexts, size_t ciphertexts_len) {
    const secp256k1_confederation_rpd_internal *internal = secp256k1_confederation_rpd_get(rpd);
    unsigned char rpd_hash[32], digest[32];
    size_t record_len, role_count;
    uint32_t i, j;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(fault != NULL);
    ARG_CHECK(fault_index != NULL);
    ARG_CHECK(broadcast_outlen != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(session_seed32 != NULL);
    ARG_CHECK(records != NULL);
    ARG_CHECK(ciphertexts != NULL);
    secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_INVALID_INPUT, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
    if (!secp256k1_confederation_rpd_validate(ctx, rpd) || !secp256k1_confederation_rpd_hash(ctx, rpd_hash, rpd)) {
        return 0;
    }
    record_len = secp256k1_confederation_dkg_record_size(internal);
    role_count = secp256k1_confederation_rpd_role_count(internal);
    if (records_len != role_count * record_len || ciphertexts_len != role_count * role_count * 32) {
        return 0;
    }
    /* The internal step refuses the same things without saying whose they
     * were. Each dealer's record and vector are checked here first, so a
     * refusal names the dealer (section 7.3). */
    for (j = 0; j < role_count; j++) {
        secp256k1_confederation_dkg_record record;
        size_t consumed = 0;
        int overflow = 0;
        if (!secp256k1_confederation_dkg_record_parse(&record, &consumed, internal, records + j * record_len, record_len)
                || consumed != record_len
                || record.role.group_id != internal->roles[j].group_id
                || record.role.admin_id != internal->roles[j].admin_id
                || !secp256k1_confederation_dkg_record_verify(ctx, internal, rpd_hash, &record, session_seed32)) {
            secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_ROLE, j);
            return 0;
        }
        secp256k1_confederation_dkg_evaluation_digest(ctx, digest, rpd_hash, session_seed32, record.role, ciphertexts + j * role_count * 32, role_count);
        for (i = 0; i < role_count && !overflow; i++) {
            secp256k1_scalar ciphertext;
            secp256k1_scalar_set_b32(&ciphertext, ciphertexts + (j * role_count + i) * 32, &overflow);
        }
        if (overflow || secp256k1_memcmp_var(digest, record.evaluation_digest, 32) != 0) {
            secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_ROLE, j);
            return 0;
        }
    }
    if (!secp256k1_confederation_dkg_coordinator_step1_internal(ctx, broadcast_out, broadcast_outlen, rpd, session_seed32, records, records_len, ciphertexts, ciphertexts_len)) {
        return 0;
    }
    secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_NONE, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
    return 1;
}

int secp256k1_confederation_dkg_derive_ksd(const secp256k1_context *ctx, secp256k1_confederation_ksd *out, const secp256k1_confederation_rpd *rpd, const unsigned char *broadcast, size_t broadcast_len) {
    secp256k1_confederation_dkg_broadcast parsed;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    memset(out, 0, sizeof(*out));
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(broadcast != NULL);
    if (!secp256k1_confederation_rpd_validate(ctx, rpd)
            || !secp256k1_confederation_dkg_broadcast_parse(&parsed, secp256k1_confederation_rpd_get(rpd), broadcast, broadcast_len)) {
        return 0;
    }
    return secp256k1_confederation_dkg_derive_ksd_internal(ctx, out, rpd, &parsed);
}

int secp256k1_confederation_dkg_genesis_prepare(const secp256k1_context *ctx, secp256k1_confederation_transition *out, unsigned char *transition_hash32, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(transition_hash32 != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(ksd != NULL);
    return secp256k1_confederation_dkg_genesis_prepare_internal(ctx, out, transition_hash32, rpd, ksd);
}

int secp256k1_confederation_dkg_participant_step2(const secp256k1_context *ctx, secp256k1_confederation_fault_code *fault, uint32_t *fault_index, secp256k1_confederation_ksd *out_ksd, unsigned char *transition_hash32, unsigned char *authorization64, const secp256k1_confederation_rpd *rpd, uint32_t group_id, uint32_t admin_id, const unsigned char *hostseckey32, const unsigned char *session_seed32, const unsigned char *own_record, size_t own_record_len, const unsigned char *broadcast, size_t broadcast_len) {
    const secp256k1_confederation_rpd_internal *internal = secp256k1_confederation_rpd_get(rpd);
    secp256k1_confederation_dkg_broadcast parsed;
    secp256k1_confederation_transition transition;
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_role_id role;
    unsigned char rpd_hash[32], hash[32], signature[64], secshare[32];
    size_t record_len;
    uint32_t index, i;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(fault != NULL);
    ARG_CHECK(fault_index != NULL);
    ARG_CHECK(out_ksd != NULL);
    ARG_CHECK(transition_hash32 != NULL);
    ARG_CHECK(authorization64 != NULL);
    memset(out_ksd, 0, sizeof(*out_ksd));
    memset(transition_hash32, 0, 32);
    memset(authorization64, 0, 64);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(hostseckey32 != NULL);
    ARG_CHECK(session_seed32 != NULL);
    ARG_CHECK(own_record != NULL);
    ARG_CHECK(broadcast != NULL);
    secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_INVALID_INPUT, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
    role.group_id = group_id;
    role.admin_id = admin_id;
    memset(&ksd, 0, sizeof(ksd));
    memset(&transition, 0, sizeof(transition));
    memset(secshare, 0, sizeof(secshare));
    if (!secp256k1_confederation_rpd_validate(ctx, rpd)
            || !secp256k1_confederation_role_index(internal, role, &index)
            || !secp256k1_confederation_host_matches_bytes(ctx, internal, role, hostseckey32)
            || !secp256k1_confederation_rpd_hash(ctx, rpd_hash, rpd)) {
        return 0;
    }
    record_len = secp256k1_confederation_dkg_record_size(internal);
    if (own_record_len != record_len) {
        return 0;
    }
    /* Section 7.4 step 1: a noncanonical broadcast, or one for another RPD or
     * another session, is the coordinator's. */
    if (!secp256k1_confederation_dkg_broadcast_parse(&parsed, internal, broadcast, broadcast_len)
            || secp256k1_memcmp_var(rpd_hash, broadcast, 32) != 0
            || secp256k1_memcmp_var(session_seed32, broadcast + 32, 32) != 0) {
        secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_COORDINATOR, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
        return 0;
    }
    /* Step 3: the role's own record, byte for byte. */
    if (secp256k1_memcmp_var(own_record, broadcast + 68 + (size_t)index * record_len, record_len) != 0) {
        secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_COORDINATOR, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
        return 0;
    }
    /* Step 2: every record. A record out of order is the coordinator's; one
     * whose signature or proof fails is an unknown fault, never the dealer's. */
    for (i = 0; i < parsed.dealer_count; i++) {
        secp256k1_confederation_dkg_record record;
        if (!secp256k1_confederation_dkg_broadcast_record(&record, &parsed, internal, i)
                || record.role.group_id != internal->roles[i].group_id
                || record.role.admin_id != internal->roles[i].admin_id) {
            secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_COORDINATOR, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
            return 0;
        }
        if (!secp256k1_confederation_dkg_record_verify(ctx, internal, rpd_hash, &record, session_seed32)) {
            secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_UNKNOWN, i);
            return 0;
        }
    }
    /* Step 4: the KSD, derived here and never accepted from the coordinator. */
    if (!secp256k1_confederation_dkg_derive_ksd_internal(ctx, &ksd, rpd, &parsed)) {
        secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_INVALID_CONFIGURATION, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
        goto cleanup;
    }
    /* Step 5: the role's own share, decrypted and checked, then discarded. A
     * failure here cannot say whether a dealer or the coordinator lied: the
     * caller runs the investigation of section 7.5. */
    if (!secp256k1_confederation_dkg_recipient_verify(ctx, secshare, rpd, &parsed, role, own_record, hostseckey32)) {
        secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_ROLE_OR_COORDINATOR, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
        goto cleanup;
    }
    secp256k1_memclear_explicit(secshare, sizeof(secshare));
    /* Section 7.6 step 1: the genesis transition, derived here too, and the
     * authorization over its hash. */
    if (!secp256k1_confederation_dkg_genesis_prepare_internal(ctx, &transition, hash, rpd, &ksd)
            || !secp256k1_confederation_transition_evidence_sign(ctx, signature, rpd, role, hostseckey32, hash, "Confederation/transition/authorize")) {
        goto cleanup;
    }
    *out_ksd = ksd;
    memcpy(transition_hash32, hash, 32);
    memcpy(authorization64, signature, 64);
    secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_NONE, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
    ret = 1;
cleanup:
    secp256k1_memclear_explicit(secshare, sizeof(secshare));
    return ret;
}

int secp256k1_confederation_dkg_evidence_list_write(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_rpd *rpd, const unsigned char *signatures64) {
    const secp256k1_confederation_rpd_internal *internal = secp256k1_confederation_rpd_get(rpd);
    size_t required;
    uint32_t role_count, i;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(outlen != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(signatures64 != NULL);
    if (!secp256k1_confederation_rpd_validate(ctx, rpd)) {
        return 0;
    }
    role_count = secp256k1_confederation_rpd_role_count(internal);
    required = secp256k1_confederation_dkg_evidence_list_size(internal);
    if (out == NULL || *outlen < required) {
        *outlen = required;
        return 0;
    }
    secp256k1_write_be32(out, role_count);
    for (i = 0; i < role_count; i++) {
        unsigned char *entry = out + 4 + 72 * (size_t)i;
        secp256k1_write_be32(entry, internal->roles[i].group_id);
        secp256k1_write_be32(entry + 4, internal->roles[i].admin_id);
        memcpy(entry + 8, signatures64 + 64 * (size_t)i, 64);
    }
    *outlen = required;
    return 1;
}

int secp256k1_confederation_dkg_verify_evidence(const secp256k1_context *ctx, secp256k1_confederation_fault_code *fault, uint32_t *fault_index, const secp256k1_confederation_rpd *rpd, const unsigned char *transition_hash32, unsigned int purpose, const unsigned char *evidence_list, size_t evidence_list_len) {
    const secp256k1_confederation_rpd_internal *internal = secp256k1_confederation_rpd_get(rpd);
    secp256k1_confederation_signature signatures[SECP256K1_CONFEDERATION_MAX_ROLES];
    uint32_t bad = SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(fault != NULL);
    ARG_CHECK(fault_index != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(transition_hash32 != NULL);
    ARG_CHECK(evidence_list != NULL);
    ARG_CHECK(purpose == SECP256K1_CONFEDERATION_EVIDENCE_AUTHORIZE || purpose == SECP256K1_CONFEDERATION_EVIDENCE_ACKNOWLEDGE);
    secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_INVALID_INPUT, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
    if (!secp256k1_confederation_rpd_validate(ctx, rpd)) {
        return 0;
    }
    /* The list arrives from the coordinator, so a malformed one is its. */
    if (!secp256k1_confederation_dkg_evidence_list_parse(signatures, internal, evidence_list, evidence_list_len)) {
        secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_COORDINATOR, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
        return 0;
    }
    /* A signature that does not verify is the named role's, or the
     * coordinator's for relaying it: the host signature binds the role, but
     * the coordinator chose what to put in the list. */
    if (!secp256k1_confederation_dkg_evidence_check(ctx, &bad, internal, signatures, transition_hash32, secp256k1_confederation_dkg_evidence_tag(purpose))) {
        secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_ROLE_OR_COORDINATOR, bad);
        return 0;
    }
    secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_NONE, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
    return 1;
}

int secp256k1_confederation_dkg_participant_acknowledge(const secp256k1_context *ctx, secp256k1_confederation_fault_code *fault, uint32_t *fault_index, unsigned char *acknowledgment64, const secp256k1_confederation_rpd *rpd, uint32_t group_id, uint32_t admin_id, const unsigned char *hostseckey32, const unsigned char *transition_hash32, const unsigned char *authorizations, size_t authorizations_len) {
    const secp256k1_confederation_rpd_internal *internal = secp256k1_confederation_rpd_get(rpd);
    secp256k1_confederation_role_id role;
    uint32_t index;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(fault != NULL);
    ARG_CHECK(fault_index != NULL);
    ARG_CHECK(acknowledgment64 != NULL);
    memset(acknowledgment64, 0, 64);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(hostseckey32 != NULL);
    ARG_CHECK(transition_hash32 != NULL);
    ARG_CHECK(authorizations != NULL);
    secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_INVALID_INPUT, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
    role.group_id = group_id;
    role.admin_id = admin_id;
    if (!secp256k1_confederation_rpd_validate(ctx, rpd)
            || !secp256k1_confederation_role_index(internal, role, &index)
            || !secp256k1_confederation_host_matches_bytes(ctx, internal, role, hostseckey32)) {
        return 0;
    }
    /* Section 7.6 step 2: every role's authorization, for this hash. Only then
     * may the role acknowledge -- and the caller must already have stored what
     * step 3 lists, because the acknowledgment says it has. */
    if (!secp256k1_confederation_dkg_verify_evidence(ctx, fault, fault_index, rpd, transition_hash32, SECP256K1_CONFEDERATION_EVIDENCE_AUTHORIZE, authorizations, authorizations_len)) {
        return 0;
    }
    if (!secp256k1_confederation_transition_evidence_sign(ctx, acknowledgment64, rpd, role, hostseckey32, transition_hash32, "Confederation/transition/acknowledge")) {
        memset(acknowledgment64, 0, 64);
        secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_INVALID_INPUT, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
        return 0;
    }
    return 1;
}

int secp256k1_confederation_dkg_coordinator_finalize(const secp256k1_context *ctx, secp256k1_confederation_fault_code *fault, uint32_t *fault_index, secp256k1_confederation_transition *out, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *authorizations, size_t authorizations_len, const unsigned char *acknowledgments, size_t acknowledgments_len) {
    const secp256k1_confederation_rpd_internal *internal = secp256k1_confederation_rpd_get(rpd);
    secp256k1_confederation_signature auth[SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_confederation_signature ack[SECP256K1_CONFEDERATION_MAX_ROLES];
    unsigned char hash[32];
    uint32_t role_count, bad = SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(fault != NULL);
    ARG_CHECK(fault_index != NULL);
    ARG_CHECK(out != NULL);
    memset(out, 0, sizeof(*out));
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(authorizations != NULL);
    ARG_CHECK(acknowledgments != NULL);
    secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_INVALID_INPUT, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
    if (!secp256k1_confederation_rpd_validate(ctx, rpd)
            || !secp256k1_confederation_dkg_genesis_prepare_internal(ctx, out, hash, rpd, ksd)
            || !secp256k1_confederation_dkg_evidence_list_parse(auth, internal, authorizations, authorizations_len)
            || !secp256k1_confederation_dkg_evidence_list_parse(ack, internal, acknowledgments, acknowledgments_len)) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    role_count = secp256k1_confederation_rpd_role_count(internal);
    /* The coordinator collected these from the roles directly, so a signature
     * that does not verify is the role's. */
    if (!secp256k1_confederation_dkg_evidence_check(ctx, &bad, internal, auth, hash, "Confederation/transition/authorize")
            || !secp256k1_confederation_dkg_evidence_check(ctx, &bad, internal, ack, hash, "Confederation/transition/acknowledge")) {
        memset(out, 0, sizeof(*out));
        secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_ROLE, bad);
        return 0;
    }
    if (!secp256k1_confederation_dkg_coordinator_finalize_internal(ctx, out, rpd, ksd, auth, role_count, ack, role_count)) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_NONE, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
    return 1;
}

int secp256k1_confederation_dkg_participant_finalize(const secp256k1_context *ctx, secp256k1_confederation_share *out_share, secp256k1_confederation_recovery *out_recovery, const secp256k1_confederation_transition *transition, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, uint32_t group_id, uint32_t admin_id, const unsigned char *hostseckey32, const unsigned char *own_record, size_t own_record_len, const unsigned char *broadcast, size_t broadcast_len, const unsigned char *recovery_nonce32) {
    const secp256k1_confederation_rpd_internal *internal = secp256k1_confederation_rpd_get(rpd);
    secp256k1_confederation_dkg_broadcast parsed;
    secp256k1_confederation_role_id role;
    unsigned char secshare[32];
    int ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(out_share != NULL);
    ARG_CHECK(out_recovery != NULL);
    memset(out_share, 0, sizeof(*out_share));
    memset(out_recovery, 0, sizeof(*out_recovery));
    ARG_CHECK(transition != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(hostseckey32 != NULL);
    ARG_CHECK(own_record != NULL);
    ARG_CHECK(broadcast != NULL);
    ARG_CHECK(recovery_nonce32 != NULL);
    role.group_id = group_id;
    role.admin_id = admin_id;
    if (!secp256k1_confederation_rpd_validate(ctx, rpd)
            || own_record_len != secp256k1_confederation_dkg_record_size(internal)
            || !secp256k1_confederation_dkg_broadcast_parse(&parsed, internal, broadcast, broadcast_len)) {
        return 0;
    }
    /* The share is recomputed from the record and the broadcast rather than
     * handed in, so no public function holds a bare scalar (section 7.6 step 3).
     * share_wrap checks it against the KSD's public share. */
    if (!secp256k1_confederation_dkg_recipient_verify(ctx, secshare, rpd, &parsed, role, own_record, hostseckey32)) {
        secp256k1_memclear_explicit(secshare, sizeof(secshare));
        return 0;
    }
    ret = secp256k1_confederation_dkg_participant_finalize_internal(ctx, out_share, out_recovery, transition, rpd, ksd, role, secshare, hostseckey32, recovery_nonce32);
    secp256k1_memclear_explicit(secshare, sizeof(secshare));
    return ret;
}

int secp256k1_confederation_dkg_investigation_response(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_rpd *rpd, const unsigned char *session_seed32, uint32_t dealer_group_id, uint32_t dealer_admin_id, const unsigned char *ciphertexts, size_t ciphertexts_len) {
    secp256k1_confederation_role_id dealer;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(outlen != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(session_seed32 != NULL);
    ARG_CHECK(ciphertexts != NULL);
    dealer.group_id = dealer_group_id;
    dealer.admin_id = dealer_admin_id;
    return secp256k1_confederation_dkg_investigation_response_internal(ctx, out, outlen, rpd, session_seed32, dealer, ciphertexts, ciphertexts_len);
}

int secp256k1_confederation_dkg_investigate(const secp256k1_context *ctx, secp256k1_confederation_fault_code *fault, uint32_t *fault_index, const secp256k1_confederation_rpd *rpd, uint32_t group_id, uint32_t admin_id, const unsigned char *hostseckey32, const unsigned char *broadcast, size_t broadcast_len, const unsigned char *responses, size_t responses_len) {
    secp256k1_confederation_dkg_broadcast parsed;
    secp256k1_confederation_role_id role;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(fault != NULL);
    ARG_CHECK(fault_index != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(hostseckey32 != NULL);
    ARG_CHECK(broadcast != NULL);
    ARG_CHECK(responses != NULL);
    secp256k1_confederation_dkg_set_fault(fault, fault_index, SECP256K1_CONFEDERATION_FAULT_INVALID_INPUT, SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
    role.group_id = group_id;
    role.admin_id = admin_id;
    if (!secp256k1_confederation_rpd_validate(ctx, rpd)
            || !secp256k1_confederation_dkg_broadcast_parse(&parsed, secp256k1_confederation_rpd_get(rpd), broadcast, broadcast_len)) {
        return 0;
    }
    return secp256k1_confederation_dkg_investigate_internal(ctx, fault, fault_index, rpd, &parsed, role, hostseckey32, responses, responses_len);
}

#endif /* SECP256K1_MODULE_CONFEDERATION_DKG_API_IMPL_H */
