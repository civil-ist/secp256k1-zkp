/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_OUTER_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_OUTER_IMPL_H

#include "mask.h"
#include "../../hash.h"
#include "../../util.h"

static int secp256k1_confederation_outer_proposal_prepare(const secp256k1_context *ctx, secp256k1_confederation_transition *out, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_role_id *helpers, uint32_t helper_count, const unsigned char *session_id32) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(out);
    secp256k1_scalar weights[SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_ge expected;
    unsigned char previous_hash[32];
    uint32_t target = old_internal->n_groups;
    uint32_t i;
    memset(out, 0, sizeof(*out));
    if (!secp256k1_confederation_ksd_validate(ctx, old_ksd, old_rpd)
            || !secp256k1_confederation_rpd_validate(ctx, new_rpd)
            || new_internal->n_groups != target + 1
            || old_internal->config_seq == UINT64_MAX
            || new_internal->config_seq != old_internal->config_seq + 1
            || new_internal->outer_epoch != old_internal->outer_epoch
            || new_internal->groups[target].share_epoch != 1
            || secp256k1_is_zero_array(session_id32, 32)
            || !secp256k1_confederation_mask_weights(ctx, weights, &expected, old_rpd, old_ksd, helpers, helper_count, target)) {
        return 0;
    }
    for (i = 0; i < target; i++) {
        if (new_internal->groups[i].share_epoch != old_internal->groups[i].share_epoch) {
            return 0;
        }
    }
    if (!secp256k1_confederation_rpd_hash(ctx, previous_hash, old_rpd)
            || secp256k1_memcmp_var(new_internal->previous_rpd_hash, previous_hash, 32) != 0) {
        return 0;
    }
    t->magic = SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC;
    t->operation = 4;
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
    for (i = 0; i < new_internal->n_groups; i++) {
        if (i < old_internal->n_groups) {
            t->old_epochs[i].group_id = i;
            t->old_epochs[i].share_epoch = old_internal->groups[i].share_epoch;
        }
        t->new_epochs[i].group_id = i;
        t->new_epochs[i].share_epoch = new_internal->groups[i].share_epoch;
    }
    memcpy(t->proposal_session_id, session_id32, 32);
    memcpy(t->attestation_ref, new_internal->attestation_ref, 32);
    t->helper_count = helper_count;
    for (i = 0; i < helper_count; i++) {
        t->helpers[i] = helpers[i];
    }
    t->recipient_count = new_internal->groups[target].n_roles;
    for (i = 0; i < t->recipient_count; i++) {
        t->recipients[i].group_id = target;
        t->recipients[i].admin_id = i;
    }
    return 1;
}

static int secp256k1_confederation_outer_transition_prepare(const secp256k1_context *ctx, secp256k1_confederation_transition *transition, unsigned char *transition_hash32, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd) {
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(transition);
    (void)old_rpd;
    (void)old_ksd;
    if (t->magic != SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC || t->operation != 4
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

static int secp256k1_confederation_outer_coordinator_finalize(const secp256k1_context *ctx, secp256k1_confederation_transition *transition, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd, const secp256k1_confederation_signature *authorizations, uint32_t authorization_count, const secp256k1_confederation_signature *acknowledgments, uint32_t acknowledgment_count) {
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(transition);
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    uint32_t i;
    if (t->magic != SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC || t->operation != 4 || t->signature_count != 0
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

static int secp256k1_confederation_outer_participant_finalize(const secp256k1_context *ctx, secp256k1_confederation_share *out_share, secp256k1_confederation_recovery *out_recovery, const secp256k1_confederation_transition *transition, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd, secp256k1_confederation_role_id role, const unsigned char *secshare32, const unsigned char *hostseckey32, const unsigned char *recovery_nonce32) {
    secp256k1_confederation_share share;
    secp256k1_confederation_recovery recovery;
    unsigned char transition_hash[32];
    memset(out_share, 0, sizeof(*out_share));
    memset(out_recovery, 0, sizeof(*out_recovery));
    memset(&share, 0, sizeof(share));
    memset(&recovery, 0, sizeof(recovery));
    if (!secp256k1_confederation_transition_validate(ctx, transition, old_rpd, old_ksd, new_rpd, new_ksd)
            || !secp256k1_confederation_transition_hash(ctx, transition_hash, transition)
            || role.group_id != secp256k1_confederation_transition_get(transition)->recipients[0].group_id
            || !secp256k1_confederation_share_wrap(ctx, &share, role.group_id, role.admin_id, secshare32, new_ksd, new_rpd)
            || !secp256k1_confederation_recovery_issue(ctx, &recovery, &share, hostseckey32, new_ksd, new_rpd, 4, transition_hash, recovery_nonce32)) {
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

#endif /* SECP256K1_MODULE_CONFEDERATION_OUTER_IMPL_H */
