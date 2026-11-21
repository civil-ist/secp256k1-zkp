/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_ENROLL_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_ENROLL_IMPL_H

#include "transition.h"
#include "../../eckey.h"
#include "../../hash.h"
#include "../../util.h"
#include "../../../include/secp256k1_frost_enrollment.h"

#define SECP256K1_CONFEDERATION_ENROLL_REQUEST_MAGIC 0x43454e52

typedef struct {
    uint32_t magic;
    uint32_t operation;
    secp256k1_confederation_role_id target;
    unsigned char old_rpd_hash[32];
    unsigned char old_ksd_hash[32];
    unsigned char new_rpd_hash[32];
    unsigned char entity_id[32];
    unsigned char host_pubkey[33];
    unsigned char session_id[32];
    uint32_t helper_count;
    secp256k1_confederation_role_id helpers[SECP256K1_CONFEDERATION_MAX_ROLES];
    unsigned char target_signature[64];
} secp256k1_confederation_enroll_request;

static void secp256k1_confederation_enroll_request_hash(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_confederation_enroll_request *request) {
    unsigned char encoded[SECP256K1_CONFEDERATION_PARAMS_MAX_SIZE];
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    uint32_t i;
    int write_ok;
    writer.p = encoded;
    writer.end = encoded + sizeof(encoded);
    write_ok = secp256k1_confederation_write_u32(&writer, SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION)
        && secp256k1_confederation_write_u32(&writer, request->operation)
        && secp256k1_confederation_write(&writer, request->old_rpd_hash, 32)
        && secp256k1_confederation_write(&writer, request->old_ksd_hash, 32)
        && secp256k1_confederation_write(&writer, request->new_rpd_hash, 32)
        && secp256k1_confederation_write_role(&writer, request->target)
        && secp256k1_confederation_write(&writer, request->entity_id, 32)
        && secp256k1_confederation_write(&writer, request->host_pubkey, 33)
        && secp256k1_confederation_write(&writer, request->session_id, 32)
        && secp256k1_confederation_write_u32(&writer, request->helper_count);
    VERIFY_CHECK(write_ok);
    (void)write_ok;
    for (i = 0; i < request->helper_count; i++) {
        write_ok = secp256k1_confederation_write_role(&writer, request->helpers[i]);
        VERIFY_CHECK(write_ok);
        (void)write_ok;
    }
    secp256k1_confederation_hash_tagged(ctx, "Confederation/enroll/params", encoded, (size_t)(writer.p - encoded), out32);
}

static int secp256k1_confederation_enroll_sign(const secp256k1_context *ctx, unsigned char *signature64, const secp256k1_confederation_rpd_internal *rpd, secp256k1_confederation_role_id role, const unsigned char *hostseckey32, const unsigned char *request_hash32, const char *tag) {
    unsigned char evidence_hash[32];
    secp256k1_confederation_transition_evidence_hash(ctx, evidence_hash, tag, role, request_hash32);
    return secp256k1_confederation_sign_raw_host(ctx, signature64, rpd, role, hostseckey32, evidence_hash);
}

static int secp256k1_confederation_enroll_consents_valid(const secp256k1_context *ctx, const secp256k1_confederation_enroll_request *request, const secp256k1_confederation_rpd_internal *rpd, const secp256k1_confederation_signature *consents, uint32_t count) {
    uint32_t counts[SECP256K1_CONFEDERATION_MAX_GROUPS] = {0};
    unsigned char request_hash[32];
    uint32_t previous = 0;
    uint32_t groups = 0;
    uint32_t i, j;
    if (count == 0 || count > secp256k1_confederation_rpd_role_count(rpd)) {
        return 0;
    }
    secp256k1_confederation_enroll_request_hash(ctx, request_hash, request);
    for (i = 0; i < count; i++) {
        uint32_t index;
        if (!secp256k1_confederation_role_index(rpd, consents[i].role, &index)
                || (i > 0 && index <= previous)
                || !secp256k1_confederation_verify_host_signature(ctx, rpd, consents[i].role, consents[i].signature, request_hash, "Confederation/enroll/epoch-consent")) {
            return 0;
        }
        previous = index;
        counts[rpd->roles[index].group_id]++;
    }
    for (i = 0; i < request->helper_count; i++) {
        int found = 0;
        for (j = 0; j < count; j++) {
            if (request->helpers[i].group_id == consents[j].role.group_id
                    && request->helpers[i].admin_id == consents[j].role.admin_id) {
                found = 1;
                break;
            }
        }
        if (!found) {
            return 0;
        }
    }
    for (i = 0; i < rpd->n_groups; i++) {
        if (2 * counts[i] >= rpd->groups[i].n_roles + rpd->groups[i].threshold) {
            groups++;
        }
    }
    return 2 * groups >= rpd->n_groups + rpd->threshold;
}

static int secp256k1_confederation_enroll_request_valid(const secp256k1_context *ctx, const secp256k1_confederation_enroll_request *request, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_signature *consents, uint32_t consent_count) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    unsigned char old_rpd_hash[32], old_ksd_hash[32], new_rpd_hash[32], request_hash[32], evidence_hash[32];
    uint32_t target_index;
    uint32_t previous = 0;
    uint32_t i;
    if (request->magic != SECP256K1_CONFEDERATION_ENROLL_REQUEST_MAGIC
            || (request->operation != 1 && request->operation != 2)
            || request->target.group_id >= old_internal->n_groups
            || !secp256k1_confederation_ksd_validate(ctx, old_ksd, old_rpd)
            || !secp256k1_confederation_rpd_validate(ctx, new_rpd)
            || !secp256k1_confederation_rpd_hash(ctx, old_rpd_hash, old_rpd)
            || !secp256k1_confederation_ksd_hash(ctx, old_ksd_hash, old_ksd, old_rpd)
            || !secp256k1_confederation_rpd_hash(ctx, new_rpd_hash, new_rpd)
            || secp256k1_memcmp_var(request->old_rpd_hash, old_rpd_hash, 32) != 0
            || secp256k1_memcmp_var(request->old_ksd_hash, old_ksd_hash, 32) != 0
            || secp256k1_memcmp_var(request->new_rpd_hash, new_rpd_hash, 32) != 0) {
        return 0;
    }
    if ((request->operation == 1 && request->target.admin_id != old_internal->groups[request->target.group_id].n_roles)
            || (request->operation == 2 && !secp256k1_confederation_role_index(old_internal, request->target, &target_index))
            || (request->operation == 2 && secp256k1_memcmp_var(old_rpd_hash, new_rpd_hash, 32) != 0)) {
        return 0;
    }
    if (!secp256k1_confederation_role_index(new_internal, request->target, &target_index)
            || secp256k1_memcmp_var(request->entity_id, new_internal->roles[target_index].entity_id, 32) != 0
            || secp256k1_memcmp_var(request->host_pubkey, new_internal->roles[target_index].host_pubkey, 33) != 0) {
        return 0;
    }
    if (request->helper_count < old_internal->groups[request->target.group_id].threshold) {
        return 0;
    }
    for (i = 0; i < request->helper_count; i++) {
        uint32_t index;
        if (request->helpers[i].group_id != request->target.group_id
                || request->helpers[i].admin_id == request->target.admin_id
                || !secp256k1_confederation_role_index(old_internal, request->helpers[i], &index)
                || (i > 0 && index <= previous)) {
            return 0;
        }
        previous = index;
    }
    secp256k1_confederation_enroll_request_hash(ctx, request_hash, request);
    secp256k1_confederation_transition_evidence_hash(ctx, evidence_hash, "Confederation/enroll/request", request->target, request_hash);
    if (!secp256k1_confederation_verify_raw_host_signature(ctx, request->host_pubkey, request->target_signature, evidence_hash)) {
        return 0;
    }
    return secp256k1_confederation_enroll_consents_valid(ctx, request, old_internal, consents, consent_count);
}

static int secp256k1_confederation_enroll_prepare(const secp256k1_context *ctx, secp256k1_confederation_enroll_request *out, secp256k1_confederation_rpd *new_rpd, secp256k1_confederation_ksd *new_ksd, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, uint32_t operation, secp256k1_confederation_role_id target, const unsigned char *entity_id32, const unsigned char *target_hostsec32, const unsigned char *session_id32, const secp256k1_confederation_role_id *helpers, uint32_t helper_count) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_ksd_internal *old_ksd_internal = secp256k1_confederation_ksd_get(old_ksd);
    secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_mut(new_rpd);
    secp256k1_confederation_ksd_internal *new_ksd_internal = secp256k1_confederation_ksd_mut(new_ksd);
    secp256k1_ge host_pub;
    uint32_t target_index = 0;
    uint32_t old_role_count = secp256k1_confederation_rpd_role_count(old_internal);
    uint32_t i;
    memset(out, 0, sizeof(*out));
    *new_rpd = *old_rpd;
    *new_ksd = *old_ksd;
    if (!secp256k1_confederation_ksd_validate(ctx, old_ksd, old_rpd)
            || (operation != 1 && operation != 2)
            || target.group_id >= old_internal->n_groups
            || helper_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || secp256k1_is_zero_array(session_id32, 32)
            || !secp256k1_confederation_hostpubkey_from_secret(ctx, &host_pub, target_hostsec32)) {
        return 0;
    }
    if (operation == 1) {
        for (i = 0; i < target.group_id; i++) {
            target_index += old_internal->groups[i].n_roles;
        }
        target_index += old_internal->groups[target.group_id].n_roles;
    } else {
        target_index = old_role_count;
        for (i = 0; i < old_role_count; i++) {
            if (old_internal->roles[i].group_id == target.group_id && old_internal->roles[i].admin_id == target.admin_id) {
                target_index = i;
                break;
            }
        }
    }
    if (operation == 1) {
        secp256k1_pubkey expected;
        secp256k1_ge expected_ge;
        unsigned char commitments[33 * SECP256K1_CONFEDERATION_MAX_ROLES];
        secp256k1_pubkey thresh_pk;
        uint32_t inner_offset = 0;
        if (target.admin_id != old_internal->groups[target.group_id].n_roles
                || old_role_count >= SECP256K1_CONFEDERATION_MAX_ROLES
                || old_internal->config_seq == UINT64_MAX) {
            return 0;
        }
        new_internal->groups[target.group_id].n_roles++;
        new_internal->config_seq++;
        if (!secp256k1_confederation_rpd_hash(ctx, new_internal->previous_rpd_hash, old_rpd)) {
            return 0;
        }
        memmove(&new_internal->roles[target_index + 1], &old_internal->roles[target_index], (old_role_count - target_index) * sizeof(old_internal->roles[0]));
        memmove(&new_ksd_internal->pubshares[target_index + 1], &old_ksd_internal->pubshares[target_index], (old_role_count - target_index) * sizeof(old_ksd_internal->pubshares[0]));
        new_internal->roles[target_index].group_id = target.group_id;
        new_internal->roles[target_index].admin_id = target.admin_id;
        memcpy(new_internal->roles[target_index].entity_id, entity_id32, 32);
        secp256k1_eckey_pubkey_serialize33(&host_pub, new_internal->roles[target_index].host_pubkey);
        for (i = 0; i < target.group_id; i++) {
            inner_offset += old_internal->groups[i].threshold;
        }
        {
            secp256k1_ge point = old_ksd_internal->inner[inner_offset];
            secp256k1_eckey_pubkey_serialize33(&point, commitments);
            if (!secp256k1_ec_pubkey_parse(ctx, &thresh_pk, commitments, 33)) {
                return 0;
            }
        }
        for (i = 0; i < old_internal->groups[target.group_id].threshold; i++) {
            secp256k1_ge point = old_ksd_internal->inner[inner_offset + i];
            secp256k1_eckey_pubkey_serialize33(&point, commitments + 33 * (size_t)i);
        }
        if (!secp256k1_frost_enrollment_pubshare_derive_from_commitments(ctx, &expected, &thresh_pk, commitments, old_internal->groups[target.group_id].threshold, target.admin_id, old_internal->groups[target.group_id].n_roles)
                || !secp256k1_pubkey_load(ctx, &expected_ge, &expected)) {
            return 0;
        }
        new_ksd_internal->pubshares[target_index] = expected_ge;
        memcpy(new_ksd_internal->session_id, session_id32, 32);
    } else if (!secp256k1_confederation_role_index(old_internal, target, &target_index)
            || target.admin_id >= old_internal->groups[target.group_id].n_roles) {
        return 0;
    }
    if (!secp256k1_confederation_rpd_validate(ctx, new_rpd)
            || !secp256k1_confederation_rpd_hash(ctx, new_ksd_internal->rpd_hash, new_rpd)
            || !secp256k1_confederation_ksd_validate(ctx, new_ksd, new_rpd)) {
        return 0;
    }
    out->magic = SECP256K1_CONFEDERATION_ENROLL_REQUEST_MAGIC;
    out->operation = operation;
    out->target = target;
    if (!secp256k1_confederation_rpd_hash(ctx, out->old_rpd_hash, old_rpd)
            || !secp256k1_confederation_ksd_hash(ctx, out->old_ksd_hash, old_ksd, old_rpd)
            || !secp256k1_confederation_rpd_hash(ctx, out->new_rpd_hash, new_rpd)) {
        return 0;
    }
    memcpy(out->entity_id, entity_id32, 32);
    secp256k1_eckey_pubkey_serialize33(&host_pub, out->host_pubkey);
    memcpy(out->session_id, session_id32, 32);
    out->helper_count = helper_count;
    for (i = 0; i < helper_count; i++) {
        uint32_t index;
        if (helpers[i].group_id != target.group_id
                || (helpers[i].group_id == target.group_id && helpers[i].admin_id == target.admin_id)
                || !secp256k1_confederation_role_index(old_internal, helpers[i], &index)) {
            return 0;
        }
        out->helpers[i] = helpers[i];
    }
    if (helper_count < old_internal->groups[target.group_id].threshold) {
        return 0;
    }
    for (i = 1; i < helper_count; i++) {
        uint32_t previous, current;
        if (!secp256k1_confederation_role_index(old_internal, out->helpers[i - 1], &previous)
                || !secp256k1_confederation_role_index(old_internal, out->helpers[i], &current)
                || current <= previous) {
            return 0;
        }
    }
    {
        unsigned char request_hash[32];
        secp256k1_confederation_enroll_request_hash(ctx, request_hash, out);
        return secp256k1_confederation_enroll_sign(ctx, out->target_signature, new_internal, target, target_hostsec32, request_hash, "Confederation/enroll/request");
    }
}

static int secp256k1_confederation_enroll_consent_sign(const secp256k1_context *ctx, secp256k1_confederation_signature *out, const secp256k1_confederation_enroll_request *request, const secp256k1_confederation_rpd *rpd, secp256k1_confederation_role_id role, const unsigned char *hostseckey32) {
    unsigned char request_hash[32];
    out->role = role;
    secp256k1_confederation_enroll_request_hash(ctx, request_hash, request);
    return secp256k1_confederation_enroll_sign(ctx, out->signature, secp256k1_confederation_rpd_get(rpd), role, hostseckey32, request_hash, "Confederation/enroll/epoch-consent");
}

static int secp256k1_confederation_enroll_thresh_pk(const secp256k1_context *ctx, secp256k1_pubkey *out, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, uint32_t group_id) {
    const secp256k1_confederation_rpd_internal *rpd_internal = secp256k1_confederation_rpd_get(rpd);
    const secp256k1_confederation_ksd_internal *ksd_internal = secp256k1_confederation_ksd_get(ksd);
    secp256k1_ge point;
    unsigned char encoded[33];
    uint32_t offset = 0;
    uint32_t i;
    if (group_id >= rpd_internal->n_groups) {
        return 0;
    }
    for (i = 0; i < group_id; i++) {
        offset += rpd_internal->groups[i].threshold;
    }
    point = ksd_internal->inner[offset];
    secp256k1_eckey_pubkey_serialize33(&point, encoded);
    return secp256k1_ec_pubkey_parse(ctx, out, encoded, sizeof(encoded));
}

static int secp256k1_confederation_enroll_helper_step1(const secp256k1_context *ctx, unsigned char *shares32, unsigned char *params_hash32, unsigned char *session_secrand32, const secp256k1_confederation_enroll_request *request, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_signature *consents, uint32_t consent_count, const secp256k1_confederation_share *share) {
    const secp256k1_confederation_share_internal *share_internal = secp256k1_confederation_share_get(share);
    secp256k1_pubkey thresh_pk;
    uint32_t ids[SECP256K1_CONFEDERATION_MAX_ROLES];
    uint32_t i;
    int found = 0;
    if (!secp256k1_confederation_enroll_request_valid(ctx, request, old_rpd, old_ksd, new_rpd, consents, consent_count)
            || !secp256k1_confederation_share_validate(ctx, share, old_ksd, old_rpd)
            || !secp256k1_confederation_enroll_thresh_pk(ctx, &thresh_pk, old_rpd, old_ksd, request->target.group_id)) {
        return 0;
    }
    for (i = 0; i < request->helper_count; i++) {
        ids[i] = request->helpers[i].admin_id;
        if (request->helpers[i].group_id == share_internal->role.group_id
                && request->helpers[i].admin_id == share_internal->role.admin_id) {
            found = 1;
        }
    }
    if (!found || share_internal->role.group_id != request->target.group_id) {
        return 0;
    }
    return secp256k1_frost_enrollment_reduced_shares_gen(ctx, shares32, params_hash32, session_secrand32, share_internal->scalar, &thresh_pk, ids, request->helper_count, share_internal->role.admin_id, request->target.admin_id, secp256k1_confederation_rpd_get(old_rpd)->groups[request->target.group_id].n_roles, secp256k1_confederation_rpd_get(old_rpd)->groups[request->target.group_id].threshold, request->session_id);
}

static int secp256k1_confederation_enroll_helper_step2(const secp256k1_context *ctx, unsigned char *sigma32, uint32_t *mismatch_id, const secp256k1_confederation_enroll_request *request, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_signature *consents, uint32_t consent_count, secp256k1_confederation_role_id helper, const unsigned char *column_shares32, const unsigned char *received_params_hashes32) {
    secp256k1_pubkey thresh_pk;
    uint32_t ids[SECP256K1_CONFEDERATION_MAX_ROLES];
    uint32_t i;
    if (!secp256k1_confederation_enroll_request_valid(ctx, request, old_rpd, old_ksd, new_rpd, consents, consent_count)
            || !secp256k1_confederation_enroll_thresh_pk(ctx, &thresh_pk, old_rpd, old_ksd, request->target.group_id)) {
        return 0;
    }
    for (i = 0; i < request->helper_count; i++) {
        ids[i] = request->helpers[i].admin_id;
    }
    return secp256k1_frost_enrollment_reduced_share_agg(ctx, sigma32, mismatch_id, column_shares32, received_params_hashes32, &thresh_pk, ids, request->helper_count, helper.admin_id, request->target.admin_id, secp256k1_confederation_rpd_get(old_rpd)->groups[request->target.group_id].n_roles, secp256k1_confederation_rpd_get(old_rpd)->groups[request->target.group_id].threshold, request->session_id);
}

static int secp256k1_confederation_enroll_target_share(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_confederation_enroll_request *request, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd, const secp256k1_confederation_signature *consents, uint32_t consent_count, const unsigned char *sigmas32, const unsigned char *received_params_hashes32) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    const secp256k1_confederation_ksd_internal *old_ksd_internal = secp256k1_confederation_ksd_get(old_ksd);
    const secp256k1_confederation_ksd_internal *new_ksd_internal = secp256k1_confederation_ksd_get(new_ksd);
    secp256k1_pubkey thresh_pk, expected;
    secp256k1_ge expected_ge;
    unsigned char commitments[33 * SECP256K1_CONFEDERATION_MAX_ROLES];
    uint32_t ids[SECP256K1_CONFEDERATION_MAX_ROLES];
    uint32_t inner_offset = 0;
    uint32_t target_index;
    uint32_t i;
    if (!secp256k1_confederation_enroll_request_valid(ctx, request, old_rpd, old_ksd, new_rpd, consents, consent_count)
            || !secp256k1_confederation_enroll_thresh_pk(ctx, &thresh_pk, old_rpd, old_ksd, request->target.group_id)
            || !secp256k1_confederation_role_index(new_internal, request->target, &target_index)) {
        return 0;
    }
    for (i = 0; i < request->target.group_id; i++) {
        inner_offset += old_internal->groups[i].threshold;
    }
    for (i = 0; i < old_internal->groups[request->target.group_id].threshold; i++) {
        secp256k1_ge point = old_ksd_internal->inner[inner_offset + i];
        secp256k1_eckey_pubkey_serialize33(&point, commitments + 33 * (size_t)i);
    }
    for (i = 0; i < request->helper_count; i++) {
        ids[i] = request->helpers[i].admin_id;
    }
    if (!secp256k1_frost_enrollment_pubshare_derive_from_commitments(ctx, &expected, &thresh_pk, commitments, old_internal->groups[request->target.group_id].threshold, request->target.admin_id, old_internal->groups[request->target.group_id].n_roles)
            || !secp256k1_pubkey_load(ctx, &expected_ge, &expected)
            || !secp256k1_ge_eq_var(&expected_ge, &new_ksd_internal->pubshares[target_index])) {
        return 0;
    }
    return secp256k1_frost_enrollment_reduced_secshare_gen(ctx, out32, sigmas32, received_params_hashes32, &thresh_pk, ids, request->helper_count, request->target.admin_id, old_internal->groups[request->target.group_id].n_roles, old_internal->groups[request->target.group_id].threshold, request->session_id, &expected);
}

static int secp256k1_confederation_enroll_transition_prepare(const secp256k1_context *ctx, secp256k1_confederation_transition *out, unsigned char *transition_hash32, const secp256k1_confederation_enroll_request *request, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(out);
    uint32_t i;
    memset(out, 0, sizeof(*out));
    t->magic = SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC;
    t->operation = request->operation;
    if (!secp256k1_confederation_rpd_hash(ctx, t->old_rpd_hash, old_rpd)
            || !secp256k1_confederation_ksd_hash(ctx, t->old_ksd_hash, old_ksd, old_rpd)
            || !secp256k1_confederation_rpd_hash(ctx, t->new_rpd_hash, new_rpd)
            || !secp256k1_confederation_ksd_hash(ctx, t->new_ksd_hash, new_ksd, new_rpd)) {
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
        t->new_epochs[i].group_id = i;
        t->new_epochs[i].share_epoch = new_internal->groups[i].share_epoch;
    }
    memcpy(t->session_id, request->session_id, 32);
    memcpy(t->attestation_ref, new_internal->attestation_ref, 32);
    t->helper_count = request->helper_count;
    for (i = 0; i < request->helper_count; i++) {
        t->helpers[i] = request->helpers[i];
    }
    t->recipient_count = 1;
    t->recipients[0] = request->target;
    if (!secp256k1_confederation_transition_hash(ctx, transition_hash32, out)) {
        return 0;
    }
    memcpy(t->transcript_hash, transition_hash32, 32);
    return 1;
}

static int secp256k1_confederation_enroll_coordinator_finalize(const secp256k1_context *ctx, secp256k1_confederation_transition *transition, const secp256k1_confederation_enroll_request *request, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd, const secp256k1_confederation_signature *authorizations, const secp256k1_confederation_signature *acknowledgment) {
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(transition);
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    uint32_t i;
    if (t->magic != SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC
            || t->operation != request->operation || t->signature_count != 0) {
        return 0;
    }
    for (i = 0; i < request->helper_count; i++) {
        if (authorizations[i].role.group_id != request->helpers[i].group_id
                || authorizations[i].role.admin_id != request->helpers[i].admin_id
                || !secp256k1_confederation_verify_host_signature(ctx, old_internal, authorizations[i].role, authorizations[i].signature, t->transcript_hash, "Confederation/transition/authorize")) {
            return 0;
        }
        t->signatures[i] = authorizations[i];
    }
    if (acknowledgment->role.group_id != request->target.group_id
            || acknowledgment->role.admin_id != request->target.admin_id
            || !secp256k1_confederation_verify_host_signature(ctx, new_internal, acknowledgment->role, acknowledgment->signature, t->transcript_hash, "Confederation/transition/acknowledge")) {
        return 0;
    }
    t->signatures[request->helper_count] = *acknowledgment;
    t->signature_count = request->helper_count + 1;
    if (!secp256k1_confederation_transition_validate(ctx, transition, old_rpd, old_ksd, new_rpd, new_ksd)) {
        t->signature_count = 0;
        return 0;
    }
    return 1;
}

static int secp256k1_confederation_enroll_target_finalize(const secp256k1_context *ctx, secp256k1_confederation_share *out_share, secp256k1_confederation_recovery *out_recovery, const secp256k1_confederation_transition *transition, const secp256k1_confederation_enroll_request *request, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd, const unsigned char *secshare32, const unsigned char *hostseckey32, const unsigned char *recovery_nonce32) {
    secp256k1_confederation_share share;
    secp256k1_confederation_recovery recovery;
    unsigned char transition_hash[32];
    memset(out_share, 0, sizeof(*out_share));
    memset(out_recovery, 0, sizeof(*out_recovery));
    memset(&share, 0, sizeof(share));
    memset(&recovery, 0, sizeof(recovery));
    if (!secp256k1_confederation_transition_validate(ctx, transition, old_rpd, old_ksd, new_rpd, new_ksd)
            || !secp256k1_confederation_transition_hash(ctx, transition_hash, transition)
            || !secp256k1_confederation_share_wrap(ctx, &share, request->target.group_id, request->target.admin_id, secshare32, new_ksd, new_rpd)
            || !secp256k1_confederation_recovery_issue(ctx, &recovery, &share, hostseckey32, new_ksd, new_rpd, request->operation, transition_hash, recovery_nonce32)) {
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

#endif /* SECP256K1_MODULE_CONFEDERATION_ENROLL_IMPL_H */
