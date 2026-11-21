/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_TRANSITION_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_TRANSITION_IMPL_H

#include <string.h>

#include "transition.h"
#include "../../eckey.h"
#include "../../util.h"
#include "../../../include/secp256k1_extrakeys.h"
#include "../../../include/secp256k1_schnorrsig.h"

static int secp256k1_confederation_read_role(secp256k1_confederation_reader *reader, secp256k1_confederation_role_id *role) {
    return secp256k1_confederation_read_u32(reader, &role->group_id)
        && secp256k1_confederation_read_u32(reader, &role->admin_id);
}

static int secp256k1_confederation_write_role(secp256k1_confederation_writer *writer, secp256k1_confederation_role_id role) {
    return secp256k1_confederation_write_u32(writer, role.group_id)
        && secp256k1_confederation_write_u32(writer, role.admin_id);
}

static int secp256k1_confederation_write_epochs(secp256k1_confederation_writer *writer, const secp256k1_confederation_epoch *epochs, uint32_t count) {
    uint32_t i;
    if (!secp256k1_confederation_write_u32(writer, count)) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        if (!secp256k1_confederation_write_u32(writer, epochs[i].group_id)
                || !secp256k1_confederation_write_u64(writer, epochs[i].share_epoch)) {
            return 0;
        }
    }
    return 1;
}

static int secp256k1_confederation_read_epochs(secp256k1_confederation_reader *reader, secp256k1_confederation_epoch *epochs, uint32_t *count) {
    uint32_t i;
    if (!secp256k1_confederation_read_u32(reader, count) || *count > SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS) {
        return 0;
    }
    for (i = 0; i < *count; i++) {
        if (!secp256k1_confederation_read_u32(reader, &epochs[i].group_id)
                || !secp256k1_confederation_read_u64(reader, &epochs[i].share_epoch)) {
            return 0;
        }
    }
    return 1;
}

static int secp256k1_confederation_write_rotation(secp256k1_confederation_writer *writer, const secp256k1_confederation_rotation *rotation) {
    return secp256k1_confederation_write_role(writer, rotation->old_role)
        && secp256k1_confederation_write_role(writer, rotation->new_role)
        && secp256k1_confederation_write(writer, rotation->old_rpd_hash, 32)
        && secp256k1_confederation_write(writer, rotation->new_host_pubkey, 33)
        && secp256k1_confederation_write(writer, rotation->session_id, 32)
        && secp256k1_confederation_write(writer, rotation->old_signature, 64)
        && secp256k1_confederation_write(writer, rotation->new_signature, 64);
}

static int secp256k1_confederation_read_rotation(secp256k1_confederation_reader *reader, secp256k1_confederation_rotation *rotation) {
    return secp256k1_confederation_read_role(reader, &rotation->old_role)
        && secp256k1_confederation_read_role(reader, &rotation->new_role)
        && secp256k1_confederation_read(reader, rotation->old_rpd_hash, 32)
        && secp256k1_confederation_read(reader, rotation->new_host_pubkey, 33)
        && secp256k1_confederation_read(reader, rotation->session_id, 32)
        && secp256k1_confederation_read(reader, rotation->old_signature, 64)
        && secp256k1_confederation_read(reader, rotation->new_signature, 64);
}

static int secp256k1_confederation_write_roles(secp256k1_confederation_writer *writer, const secp256k1_confederation_role_id *roles, uint32_t count) {
    uint32_t i;
    if (!secp256k1_confederation_write_u32(writer, count)) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        if (!secp256k1_confederation_write_role(writer, roles[i])) {
            return 0;
        }
    }
    return 1;
}

static int secp256k1_confederation_read_roles(secp256k1_confederation_reader *reader, secp256k1_confederation_role_id *roles, uint32_t *count) {
    uint32_t i;
    if (!secp256k1_confederation_read_u32(reader, count) || *count > SECP256K1_CONFEDERATION_MAX_ROLES) {
        return 0;
    }
    for (i = 0; i < *count; i++) {
        if (!secp256k1_confederation_read_role(reader, &roles[i])) {
            return 0;
        }
    }
    return 1;
}

static int secp256k1_confederation_transition_write(const secp256k1_confederation_transition_internal *transition, secp256k1_confederation_writer *writer, int include_signatures) {
    static const unsigned char zeros[32] = {0};
    uint32_t i;
    if (!secp256k1_confederation_write(writer, (const unsigned char *)"CTRN", 4)
            || !secp256k1_confederation_write_u32(writer, SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION)
            || !secp256k1_confederation_write_u32(writer, transition->operation)
            || !secp256k1_confederation_write(writer, transition->old_rpd_hash, 32)
            || !secp256k1_confederation_write(writer, transition->old_ksd_hash, 32)
            || !secp256k1_confederation_write(writer, transition->new_rpd_hash, 32)
            || !secp256k1_confederation_write(writer, transition->new_ksd_hash, 32)
            || !secp256k1_confederation_write_u64(writer, transition->old_config_seq)
            || !secp256k1_confederation_write_u64(writer, transition->new_config_seq)
            || !secp256k1_confederation_write_u64(writer, transition->old_outer_epoch)
            || !secp256k1_confederation_write_u64(writer, transition->new_outer_epoch)
            || !secp256k1_confederation_write_epochs(writer, transition->old_epochs, transition->old_epoch_count)
            || !secp256k1_confederation_write_epochs(writer, transition->new_epochs, transition->new_epoch_count)
            || !secp256k1_confederation_write(writer, transition->session_id, 32)
            || !secp256k1_confederation_write(writer, include_signatures ? transition->transcript_hash : zeros, 32)
            || !secp256k1_confederation_write(writer, transition->attestation_ref, 32)
            || !secp256k1_confederation_write(writer, transition->proposal_session_id, 32)
            || !secp256k1_confederation_write_u32(writer, transition->rotation_count)) {
        return 0;
    }
    for (i = 0; i < transition->rotation_count; i++) {
        if (!secp256k1_confederation_write_rotation(writer, &transition->rotations[i])) {
            return 0;
        }
    }
    if (!secp256k1_confederation_write_u32(writer, transition->proposal_signature_count)) {
        return 0;
    }
    for (i = 0; i < transition->proposal_signature_count; i++) {
        if (!secp256k1_confederation_write_role(writer, transition->proposal_signatures[i].role)
                || !secp256k1_confederation_write(writer, transition->proposal_signatures[i].signature, 64)) {
            return 0;
        }
    }
    if (!secp256k1_confederation_write_roles(writer, transition->helpers, transition->helper_count)
            || !secp256k1_confederation_write_roles(writer, transition->recipients, transition->recipient_count)) {
        return 0;
    }
    if (!include_signatures) {
        return secp256k1_confederation_write_u32(writer, 0);
    }
    if (!secp256k1_confederation_write_u32(writer, transition->signature_count)) {
        return 0;
    }
    for (i = 0; i < transition->signature_count; i++) {
        if (!secp256k1_confederation_write_role(writer, transition->signatures[i].role)
                || !secp256k1_confederation_write(writer, transition->signatures[i].signature, 64)) {
            return 0;
        }
    }
    return 1;
}

static size_t secp256k1_confederation_transition_size(const secp256k1_confederation_transition_internal *transition, int include_signatures) {
    size_t size = 4 + 4 + 4 + 4 * 32 + 4 * 8 + 2 * 4 + 4 * 32 + 5 * 4;
    size += (size_t)transition->rotation_count * SECP256K1_CONFEDERATION_ROTATION_SIZE;
    size += (size_t)transition->proposal_signature_count * 72;
    size += (size_t)(transition->old_epoch_count + transition->new_epoch_count) * 12;
    size += (size_t)(transition->helper_count + transition->recipient_count) * 8;
    if (include_signatures) {
        size += (size_t)transition->signature_count * 72;
    }
    return size;
}

int secp256k1_confederation_transition_hash(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_confederation_transition *transition_pub) {
    const secp256k1_confederation_transition_internal *transition = secp256k1_confederation_transition_get(transition_pub);
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    secp256k1_sha256 sha;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out32 != NULL);
    ARG_CHECK(transition_pub != NULL);
    if (transition->magic != SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC
            || transition->old_epoch_count > SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS
            || transition->new_epoch_count > SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS
            || transition->helper_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || transition->recipient_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || transition->signature_count > SECP256K1_CONFEDERATION_MAX_SIGNATURES
            || transition->rotation_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || transition->proposal_signature_count > SECP256K1_CONFEDERATION_MAX_ROLES) {
        return 0;
    }
    STATIC_ASSERT(SECP256K1_CONFEDERATION_TRANSITION_UNSIGNED_SIZE == 43976);
    /* Streamed: the unsigned encoding is up to 43,976 bytes, too much stack for
     * an application thread (review F-38). */
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/transition", sizeof("Confederation/transition") - 1);
    writer.sha = &sha;
    writer.hash_ctx = secp256k1_get_hash_context(ctx);
    if (!secp256k1_confederation_transition_write(transition, &writer, 0)) {
        return 0;
    }
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
    return 1;
}

static int secp256k1_confederation_roles_are_canonical(const secp256k1_confederation_rpd_internal *rpd, const secp256k1_confederation_role_id *roles, uint32_t count) {
    uint32_t i;
    uint32_t previous = 0;
    for (i = 0; i < count; i++) {
        uint32_t index;
        if (!secp256k1_confederation_role_index(rpd, roles[i], &index)) {
            return 0;
        }
        if (i > 0 && index <= previous) {
            return 0;
        }
        previous = index;
    }
    return 1;
}

static int secp256k1_confederation_roles_cover_group(const secp256k1_confederation_rpd_internal *rpd, uint32_t group_id, const secp256k1_confederation_role_id *roles, uint32_t count) {
    uint32_t i;
    if (count != rpd->groups[group_id].n_roles) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        if (roles[i].group_id != group_id || roles[i].admin_id != i) {
            return 0;
        }
    }
    return 1;
}

static int secp256k1_confederation_roles_cover_all(const secp256k1_confederation_rpd_internal *rpd, const secp256k1_confederation_role_id *roles, uint32_t count) {
    uint32_t i;
    if (count != secp256k1_confederation_rpd_role_count(rpd)) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        if (roles[i].group_id != rpd->roles[i].group_id || roles[i].admin_id != rpd->roles[i].admin_id) {
            return 0;
        }
    }
    return 1;
}

static int secp256k1_confederation_roles_are_authorized(const secp256k1_confederation_rpd_internal *rpd, const secp256k1_confederation_role_id *roles, uint32_t count, int require_complete_groups) {
    uint32_t counts[SECP256K1_CONFEDERATION_MAX_GROUPS] = {0};
    uint32_t i;
    uint32_t groups = 0;
    if (!secp256k1_confederation_roles_are_canonical(rpd, roles, count)) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        counts[roles[i].group_id]++;
    }
    for (i = 0; i < rpd->n_groups; i++) {
        if (require_complete_groups && counts[i] > 0 && counts[i] < rpd->groups[i].threshold) {
            return 0;
        }
        if (counts[i] >= rpd->groups[i].threshold) {
            groups++;
        }
    }
    return groups >= rpd->threshold;
}

static void secp256k1_confederation_transition_evidence_hash(const secp256k1_context *ctx, unsigned char *out32, const char *tag, secp256k1_confederation_role_id role, const unsigned char *transition_hash) {
    unsigned char preimage[40];
    memcpy(preimage, transition_hash, 32);
    secp256k1_write_be32(preimage + 32, role.group_id);
    secp256k1_write_be32(preimage + 36, role.admin_id);
    secp256k1_confederation_hash_tagged(ctx, tag, preimage, sizeof(preimage), out32);
}

static int secp256k1_confederation_verify_host_signature(const secp256k1_context *ctx, const secp256k1_confederation_rpd_internal *rpd, secp256k1_confederation_role_id role, const unsigned char *signature, const unsigned char *transition_hash, const char *purpose_tag) {
    secp256k1_xonly_pubkey host;
    unsigned char evidence_hash[32];
    uint32_t index;
    if (!secp256k1_confederation_role_index(rpd, role, &index)
            || !secp256k1_xonly_pubkey_parse(ctx, &host, rpd->roles[index].host_pubkey + 1)) {
        return 0;
    }
    secp256k1_confederation_transition_evidence_hash(ctx, evidence_hash, purpose_tag, role, transition_hash);
    return secp256k1_schnorrsig_verify(ctx, signature, evidence_hash, 32, &host);
}

static int secp256k1_confederation_epochs_match(const secp256k1_confederation_rpd_internal *rpd, const secp256k1_confederation_epoch *epochs, uint32_t count) {
    uint32_t i;
    if (count != rpd->n_groups) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        if (epochs[i].group_id != i || epochs[i].share_epoch != rpd->groups[i].share_epoch) {
            return 0;
        }
    }
    return 1;
}

static int secp256k1_confederation_group_policy_equal(const secp256k1_confederation_group *a, const secp256k1_confederation_group *b) {
    return a->group_id == b->group_id && a->threshold == b->threshold && a->n_roles == b->n_roles;
}

static int secp256k1_confederation_role_equal(const secp256k1_confederation_role *a, const secp256k1_confederation_role *b) {
    return a->group_id == b->group_id && a->admin_id == b->admin_id
        && secp256k1_memcmp_var(a->entity_id, b->entity_id, 32) == 0
        && secp256k1_memcmp_var(a->host_pubkey, b->host_pubkey, 33) == 0;
}

static int secp256k1_confederation_rpd_policy_equal(const secp256k1_confederation_rpd_internal *a, const secp256k1_confederation_rpd_internal *b) {
    return a->threshold == b->threshold
        && secp256k1_memcmp_var(a->attestation_ref, b->attestation_ref, 32) == 0;
}

static int secp256k1_confederation_rpd_roster_equal(const secp256k1_confederation_rpd_internal *a, const secp256k1_confederation_rpd_internal *b) {
    uint32_t i;
    uint32_t role_count;
    if (a->n_groups != b->n_groups || !secp256k1_confederation_rpd_policy_equal(a, b)) {
        return 0;
    }
    for (i = 0; i < a->n_groups; i++) {
        if (!secp256k1_confederation_group_policy_equal(&a->groups[i], &b->groups[i])) {
            return 0;
        }
    }
    role_count = secp256k1_confederation_rpd_role_count(a);
    for (i = 0; i < role_count; i++) {
        if (!secp256k1_confederation_role_equal(&a->roles[i], &b->roles[i])) {
            return 0;
        }
    }
    return 1;
}

static int secp256k1_confederation_ksd_outer_equal(const secp256k1_confederation_ksd_internal *a, const secp256k1_confederation_ksd_internal *b) {
    uint32_t i;
    if (a->outer_count != b->outer_count) {
        return 0;
    }
    for (i = 0; i < a->outer_count; i++) {
        if (!secp256k1_ge_eq_var(&a->outer[i], &b->outer[i])) {
            return 0;
        }
    }
    return 1;
}

static int secp256k1_confederation_admin_enrollment_continuity(const secp256k1_confederation_rpd_internal *old_rpd, const secp256k1_confederation_ksd_internal *old_ksd, const secp256k1_confederation_rpd_internal *new_rpd, const secp256k1_confederation_ksd_internal *new_ksd, uint32_t target) {
    uint32_t g;
    uint32_t old_role_offset = 0;
    uint32_t new_role_offset = 0;
    uint32_t inner_count = 0;
    if (target >= old_rpd->n_groups || old_rpd->n_groups != new_rpd->n_groups
            || !secp256k1_confederation_rpd_policy_equal(old_rpd, new_rpd)
            || !secp256k1_confederation_ksd_outer_equal(old_ksd, new_ksd)) {
        return 0;
    }
    for (g = 0; g < old_rpd->n_groups; g++) {
        uint32_t j;
        uint32_t old_count = old_rpd->groups[g].n_roles;
        uint32_t expected_count = old_count + (g == target ? 1 : 0);
        if (new_rpd->groups[g].n_roles != expected_count
                || new_rpd->groups[g].threshold != old_rpd->groups[g].threshold
                || new_rpd->groups[g].group_id != old_rpd->groups[g].group_id
                || new_rpd->groups[g].share_epoch != old_rpd->groups[g].share_epoch) {
            return 0;
        }
        for (j = 0; j < old_count; j++) {
            if (!secp256k1_confederation_role_equal(&old_rpd->roles[old_role_offset + j], &new_rpd->roles[new_role_offset + j])
                    || !secp256k1_ge_eq_var(&old_ksd->pubshares[old_role_offset + j], &new_ksd->pubshares[new_role_offset + j])) {
                return 0;
            }
        }
        old_role_offset += old_count;
        new_role_offset += expected_count;
        inner_count += old_rpd->groups[g].threshold;
    }
    for (g = 0; g < inner_count; g++) {
        if (!secp256k1_ge_eq_var(&old_ksd->inner[g], &new_ksd->inner[g])) {
            return 0;
        }
    }
    return 1;
}

static int secp256k1_confederation_outer_enrollment_continuity(const secp256k1_confederation_rpd_internal *old_rpd, const secp256k1_confederation_ksd_internal *old_ksd, const secp256k1_confederation_rpd_internal *new_rpd, const secp256k1_confederation_ksd_internal *new_ksd, uint32_t target) {
    uint32_t i;
    uint32_t role_count = secp256k1_confederation_rpd_role_count(old_rpd);
    uint32_t inner_count = 0;
    if (target != old_rpd->n_groups || new_rpd->n_groups != old_rpd->n_groups + 1
            || !secp256k1_confederation_rpd_policy_equal(old_rpd, new_rpd)
            || !secp256k1_confederation_ksd_outer_equal(old_ksd, new_ksd)) {
        return 0;
    }
    for (i = 0; i < old_rpd->n_groups; i++) {
        if (!secp256k1_confederation_group_policy_equal(&old_rpd->groups[i], &new_rpd->groups[i])
                || old_rpd->groups[i].share_epoch != new_rpd->groups[i].share_epoch) {
            return 0;
        }
        inner_count += old_rpd->groups[i].threshold;
    }
    for (i = 0; i < role_count; i++) {
        if (!secp256k1_confederation_role_equal(&old_rpd->roles[i], &new_rpd->roles[i])
                || !secp256k1_ge_eq_var(&old_ksd->pubshares[i], &new_ksd->pubshares[i])) {
            return 0;
        }
    }
    for (i = 0; i < inner_count; i++) {
        if (!secp256k1_ge_eq_var(&old_ksd->inner[i], &new_ksd->inner[i])) {
            return 0;
        }
    }
    return new_rpd->groups[target].share_epoch == 1;
}

static int secp256k1_confederation_group_update_ksd_continuity(const secp256k1_confederation_rpd_internal *old_rpd, const secp256k1_confederation_ksd_internal *old_ksd, const secp256k1_confederation_rpd_internal *new_rpd, const secp256k1_confederation_ksd_internal *new_ksd, uint32_t target) {
    uint32_t g;
    uint32_t old_inner = 0;
    uint32_t new_inner = 0;
    uint32_t old_role = 0;
    uint32_t new_role = 0;
    if (target >= old_rpd->n_groups || target >= new_rpd->n_groups
            || !secp256k1_confederation_ksd_outer_equal(old_ksd, new_ksd)) {
        return 0;
    }
    for (g = 0; g < old_rpd->n_groups; g++) {
        uint32_t j;
        if (g == target) {
            if (!secp256k1_ge_eq_var(&old_ksd->inner[old_inner], &new_ksd->inner[new_inner])) {
                return 0;
            }
        } else {
            if (!secp256k1_confederation_group_policy_equal(&old_rpd->groups[g], &new_rpd->groups[g])
                    || old_rpd->groups[g].share_epoch != new_rpd->groups[g].share_epoch) {
                return 0;
            }
            for (j = 0; j < old_rpd->groups[g].threshold; j++) {
                if (!secp256k1_ge_eq_var(&old_ksd->inner[old_inner + j], &new_ksd->inner[new_inner + j])) {
                    return 0;
                }
            }
            for (j = 0; j < old_rpd->groups[g].n_roles; j++) {
                if (!secp256k1_confederation_role_equal(&old_rpd->roles[old_role + j], &new_rpd->roles[new_role + j])
                        || !secp256k1_ge_eq_var(&old_ksd->pubshares[old_role + j], &new_ksd->pubshares[new_role + j])) {
                    return 0;
                }
            }
        }
        old_inner += old_rpd->groups[g].threshold;
        new_inner += new_rpd->groups[g].threshold;
        old_role += old_rpd->groups[g].n_roles;
        new_role += new_rpd->groups[g].n_roles;
    }
    return 1;
}

static int secp256k1_confederation_rebuild_rpd_continuity(const secp256k1_confederation_rpd_internal *old_rpd, const secp256k1_confederation_rpd_internal *new_rpd, uint32_t target) {
    return target < old_rpd->n_groups && target < new_rpd->n_groups
        && old_rpd->n_groups == new_rpd->n_groups
        && secp256k1_confederation_rpd_policy_equal(old_rpd, new_rpd);
}

static int secp256k1_confederation_rpd_host_keys_are_fresh(const secp256k1_confederation_rpd_internal *old_rpd, const secp256k1_confederation_rpd_internal *new_rpd) {
    uint32_t i, j;
    uint32_t old_count = secp256k1_confederation_rpd_role_count(old_rpd);
    uint32_t new_count = secp256k1_confederation_rpd_role_count(new_rpd);
    for (i = 0; i < new_count; i++) {
        for (j = 0; j < old_count; j++) {
            if (secp256k1_memcmp_var(new_rpd->roles[i].host_pubkey + 1, old_rpd->roles[j].host_pubkey + 1, 32) == 0) {
                return 0;
            }
        }
    }
    return 1;
}

static int secp256k1_confederation_transition_continuity_valid(const secp256k1_confederation_transition_internal *t, const secp256k1_confederation_rpd_internal *old_rpd, const secp256k1_confederation_ksd_internal *old_ksd, const secp256k1_confederation_rpd_internal *new_rpd, const secp256k1_confederation_ksd_internal *new_ksd) {
    uint32_t i;
    uint32_t target = t->recipient_count != 0 ? t->recipients[0].group_id : SECP256K1_CONFEDERATION_MAX_GROUPS;
    if (t->operation == 0) {
        return 1;
    }
    if ((t->operation != 2 && secp256k1_memcmp_var(new_rpd->previous_rpd_hash, t->old_rpd_hash, 32) != 0)
            || !secp256k1_ge_eq_var(&old_ksd->x, &new_ksd->x)) {
        return 0;
    }
    if (t->operation == 1) {
        return secp256k1_confederation_admin_enrollment_continuity(old_rpd, old_ksd, new_rpd, new_ksd, target);
    }
    if (t->operation == 2) {
        return secp256k1_confederation_rpd_roster_equal(old_rpd, new_rpd);
    }
    if (t->operation == 3) {
        if (!secp256k1_confederation_rpd_roster_equal(old_rpd, new_rpd)) {
            return 0;
        }
        for (i = 0; i < old_rpd->n_groups; i++) {
            if (i != target && old_rpd->groups[i].share_epoch != new_rpd->groups[i].share_epoch) {
                return 0;
            }
        }
        return secp256k1_confederation_group_update_ksd_continuity(old_rpd, old_ksd, new_rpd, new_ksd, target);
    }
    if (t->operation == 4) {
        return secp256k1_confederation_outer_enrollment_continuity(old_rpd, old_ksd, new_rpd, new_ksd, target);
    }
    if (t->operation == 5) {
        return secp256k1_confederation_rebuild_rpd_continuity(old_rpd, new_rpd, target)
            && secp256k1_confederation_group_update_ksd_continuity(old_rpd, old_ksd, new_rpd, new_ksd, target);
    }
    if (t->operation == 6) {
        return secp256k1_confederation_rpd_host_keys_are_fresh(old_rpd, new_rpd);
    }
    if (t->operation == 7) {
        return secp256k1_confederation_rpd_roster_equal(old_rpd, new_rpd);
    }
    return 0;
}

static int secp256k1_confederation_transition_sequence_valid(const secp256k1_confederation_transition_internal *t, const secp256k1_confederation_rpd_internal *old_rpd, const secp256k1_confederation_rpd_internal *new_rpd) {
    static const unsigned char zeros[32] = {0};
    uint32_t i;
    uint32_t target;
    if (t->operation == 0) {
        if (t->old_config_seq != 0 || t->new_config_seq != 1
                || t->old_outer_epoch != 0 || t->new_outer_epoch != 1
                || t->old_epoch_count != 0
                || new_rpd->config_seq != 1 || new_rpd->outer_epoch != 1
                || secp256k1_memcmp_var(new_rpd->previous_rpd_hash, zeros, 32) != 0) {
            return 0;
        }
        for (i = 0; i < new_rpd->n_groups; i++) {
            if (new_rpd->groups[i].share_epoch != 1) {
                return 0;
            }
        }
        return 1;
    }
    if (t->old_config_seq != old_rpd->config_seq || t->new_config_seq != new_rpd->config_seq
            || t->old_outer_epoch != old_rpd->outer_epoch || t->new_outer_epoch != new_rpd->outer_epoch) {
        return 0;
    }
    if (t->operation >= 1 && t->operation <= 5 && t->recipient_count == 0) {
        return 0;
    }
    if (t->operation == 2) {
        return t->new_config_seq == old_rpd->config_seq && t->new_outer_epoch == old_rpd->outer_epoch;
    }
    if (old_rpd->config_seq == UINT64_MAX || t->new_config_seq != old_rpd->config_seq + 1) {
        return 0;
    }
    if (t->operation == 6 || t->operation == 7) {
        if (old_rpd->outer_epoch == UINT64_MAX || t->new_outer_epoch != old_rpd->outer_epoch + 1) {
            return 0;
        }
        for (i = 0; i < new_rpd->n_groups; i++) {
            uint64_t expected = 1;
            if (i < old_rpd->n_groups) {
                if (old_rpd->groups[i].share_epoch == UINT64_MAX) {
                    return 0;
                }
                expected = old_rpd->groups[i].share_epoch + 1;
            }
            if (t->new_epochs[i].share_epoch != expected) {
                return 0;
            }
        }
    } else if (t->new_outer_epoch != old_rpd->outer_epoch) {
        return 0;
    }
    target = t->recipient_count != 0 ? t->recipients[0].group_id : SECP256K1_CONFEDERATION_MAX_GROUPS;
    if (t->operation == 3 || t->operation == 5) {
        if (target >= old_rpd->n_groups || target >= new_rpd->n_groups
                || old_rpd->groups[target].share_epoch == UINT64_MAX
                || t->new_epochs[target].share_epoch != old_rpd->groups[target].share_epoch + 1) {
            return 0;
        }
    }
    if (t->operation == 4) {
        if (target != old_rpd->n_groups || target >= new_rpd->n_groups
                || t->new_epochs[target].share_epoch != 1) {
            return 0;
        }
    }
    return 1;
}

static int secp256k1_confederation_params_hash(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_confederation_transition_internal *t) {
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    secp256k1_sha256 sha;
    uint32_t i;
    const char *tag = t->operation == 6 ? "Confederation/reshare/params" : "Confederation/outer-enroll/params";
    if (t->recipient_count == 0) {
        return 0;
    }
    /* Streamed rather than buffered: the old 32,020-byte buffer was 4 bytes short
     * of the largest reshare preimage, and too much stack (review F-38). */
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)tag, strlen(tag));
    writer.sha = &sha;
    writer.hash_ctx = secp256k1_get_hash_context(ctx);
    if (!secp256k1_confederation_write_u32(&writer, SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION)
            || !secp256k1_confederation_write_u32(&writer, t->operation)
            || !secp256k1_confederation_write(&writer, t->old_rpd_hash, 32)
            || !secp256k1_confederation_write(&writer, t->old_ksd_hash, 32)
            || !secp256k1_confederation_write(&writer, t->new_rpd_hash, 32)) {
        return 0;
    }
    if (t->operation == 6) {
        if (!secp256k1_confederation_write_u32(&writer, t->rotation_count)) {
            return 0;
        }
        for (i = 0; i < t->rotation_count; i++) {
            if (!secp256k1_confederation_write_rotation(&writer, &t->rotations[i])) {
                return 0;
            }
        }
    }
    if (!secp256k1_confederation_write_u32(&writer, t->operation == 6 ? UINT32_MAX : t->recipients[0].group_id)
            || !secp256k1_confederation_write_u32(&writer, t->operation == 6 ? 0 : t->recipients[0].group_id + 1)
            || !secp256k1_confederation_write_roles(&writer, t->helpers, t->helper_count)
            || !secp256k1_confederation_write(&writer, t->proposal_session_id, 32)) {
        return 0;
    }
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
    return 1;
}

static int secp256k1_confederation_verify_raw_host_signature(const secp256k1_context *ctx, const unsigned char *host_pubkey, const unsigned char *signature, const unsigned char *hash32) {
    secp256k1_xonly_pubkey host;
    return secp256k1_xonly_pubkey_parse(ctx, &host, host_pubkey + 1)
        && secp256k1_schnorrsig_verify(ctx, signature, hash32, 32, &host);
}

static void secp256k1_confederation_rotation_hash(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_confederation_rotation *rotation, const unsigned char *proposal_session_id) {
    unsigned char preimage[113];
    memcpy(preimage, rotation->old_rpd_hash, 32);
    secp256k1_write_be32(preimage + 32, rotation->old_role.group_id);
    secp256k1_write_be32(preimage + 36, rotation->old_role.admin_id);
    secp256k1_write_be32(preimage + 40, rotation->new_role.group_id);
    secp256k1_write_be32(preimage + 44, rotation->new_role.admin_id);
    memcpy(preimage + 48, rotation->new_host_pubkey, 33);
    memcpy(preimage + 81, proposal_session_id, 32);
    secp256k1_confederation_hash_tagged(ctx, "Confederation/reshare/host-rotation", preimage, sizeof(preimage), out32);
}

static int secp256k1_confederation_rotation_records_valid(const secp256k1_context *ctx, const secp256k1_confederation_transition_internal *t, const secp256k1_confederation_rpd_internal *old_rpd, const secp256k1_confederation_rpd_internal *new_rpd) {
    uint32_t i, j;
    uint32_t old_count = secp256k1_confederation_rpd_role_count(old_rpd);
    uint32_t new_count = secp256k1_confederation_rpd_role_count(new_rpd);
    /* One record per continuing entity role. An old role without a record
     * must be absent from the new roster, which the loops below check. */
    if (t->rotation_count > old_count) {
        return 0;
    }
    for (i = 0; i < t->rotation_count; i++) {
        const secp256k1_confederation_rotation *rotation = &t->rotations[i];
        uint32_t old_index, new_index;
        unsigned char rotation_hash[32], proof_hash[32];
        if (secp256k1_memcmp_var(rotation->old_rpd_hash, t->old_rpd_hash, 32) != 0
                || secp256k1_memcmp_var(rotation->session_id, t->proposal_session_id, 32) != 0
                || !secp256k1_confederation_role_index(old_rpd, rotation->old_role, &old_index)
                || !secp256k1_confederation_role_index(new_rpd, rotation->new_role, &new_index)
                || secp256k1_memcmp_var(old_rpd->roles[old_index].entity_id, new_rpd->roles[new_index].entity_id, 32) != 0
                || secp256k1_memcmp_var(rotation->new_host_pubkey, new_rpd->roles[new_index].host_pubkey, 33) != 0) {
            return 0;
        }
        for (j = 0; j < i; j++) {
            if ((rotation->old_role.group_id == t->rotations[j].old_role.group_id
                    && rotation->old_role.admin_id == t->rotations[j].old_role.admin_id)
                    || (rotation->new_role.group_id == t->rotations[j].new_role.group_id
                    && rotation->new_role.admin_id == t->rotations[j].new_role.admin_id)) {
                return 0;
            }
        }
        secp256k1_confederation_rotation_hash(ctx, rotation_hash, rotation, t->proposal_session_id);
        secp256k1_confederation_hash_tagged(ctx, "Confederation/reshare/host-proof", rotation_hash, 32, proof_hash);
        if (!secp256k1_confederation_verify_raw_host_signature(ctx, old_rpd->roles[old_index].host_pubkey, rotation->old_signature, rotation_hash)
                || !secp256k1_confederation_verify_raw_host_signature(ctx, new_rpd->roles[new_index].host_pubkey, rotation->new_signature, proof_hash)) {
            return 0;
        }
    }
    for (i = 0; i < old_count; i++) {
        int found = 0;
        for (j = 0; j < t->rotation_count; j++) {
            if (old_rpd->roles[i].group_id == t->rotations[j].old_role.group_id
                    && old_rpd->roles[i].admin_id == t->rotations[j].old_role.admin_id) {
                found = 1;
                break;
            }
        }
        if (!found) {
            for (j = 0; j < new_count; j++) {
                if (secp256k1_memcmp_var(old_rpd->roles[i].entity_id, new_rpd->roles[j].entity_id, 32) == 0) {
                    return 0;
                }
            }
        }
    }
    for (i = 0; i < new_count; i++) {
        int found = 0;
        for (j = 0; j < t->rotation_count; j++) {
            if (new_rpd->roles[i].group_id == t->rotations[j].new_role.group_id
                    && new_rpd->roles[i].admin_id == t->rotations[j].new_role.admin_id) {
                found = 1;
                break;
            }
        }
        if (!found) {
            for (j = 0; j < old_count; j++) {
                if (secp256k1_memcmp_var(new_rpd->roles[i].entity_id, old_rpd->roles[j].entity_id, 32) == 0) {
                    return 0;
                }
            }
        }
    }
    return 1;
}

/* Proposal signers are a countersigning quorum of the old roster (protocol
 * section 11.1): strictly ascending old roles, every helper among them, and at
 * least ceil((n_g + t_g) / 2) roles in each of at least ceil((N + T) / 2)
 * groups. Any two such sets share t_g roles in each of T groups. */
static int secp256k1_confederation_proposal_signers_valid(const secp256k1_context *ctx, const secp256k1_confederation_transition_internal *t, const secp256k1_confederation_rpd_internal *old_rpd, const unsigned char *params_hash) {
    const char *tag = t->operation == 6 ? "Confederation/reshare/proposal" : "Confederation/outer-enroll/proposal";
    uint32_t counts[SECP256K1_CONFEDERATION_MAX_GROUPS] = {0};
    uint32_t i, j;
    uint32_t previous = 0;
    uint32_t groups = 0;
    if (t->proposal_signature_count == 0
            || t->proposal_signature_count > secp256k1_confederation_rpd_role_count(old_rpd)) {
        return 0;
    }
    for (i = 0; i < t->proposal_signature_count; i++) {
        uint32_t index;
        if (!secp256k1_confederation_role_index(old_rpd, t->proposal_signatures[i].role, &index)
                || (i > 0 && index <= previous)
                || !secp256k1_confederation_verify_host_signature(ctx, old_rpd, t->proposal_signatures[i].role, t->proposal_signatures[i].signature, params_hash, tag)) {
            return 0;
        }
        previous = index;
        counts[old_rpd->roles[index].group_id]++;
    }
    for (i = 0; i < t->helper_count; i++) {
        int found = 0;
        for (j = 0; j < t->proposal_signature_count; j++) {
            if (t->helpers[i].group_id == t->proposal_signatures[j].role.group_id
                    && t->helpers[i].admin_id == t->proposal_signatures[j].role.admin_id) {
                found = 1;
                break;
            }
        }
        if (!found) {
            return 0;
        }
    }
    for (i = 0; i < old_rpd->n_groups; i++) {
        if (2 * counts[i] >= old_rpd->groups[i].n_roles + old_rpd->groups[i].threshold) {
            groups++;
        }
    }
    return 2 * groups >= old_rpd->n_groups + old_rpd->threshold;
}

static int secp256k1_confederation_masked_evidence_valid(const secp256k1_context *ctx, const secp256k1_confederation_transition_internal *t, const secp256k1_confederation_rpd_internal *old_rpd, const secp256k1_confederation_rpd_internal *new_rpd) {
    static const unsigned char zeros[32] = {0};
    unsigned char params_hash[32];
    uint32_t old_count;
    if (t->operation < 4 || t->operation > 6) {
        return secp256k1_memcmp_var(t->proposal_session_id, zeros, 32) == 0
            && t->rotation_count == 0 && t->proposal_signature_count == 0;
    }
    old_count = secp256k1_confederation_rpd_role_count(old_rpd);
    if (secp256k1_is_zero_array(t->proposal_session_id, 32)
            || (t->operation == 6 && t->rotation_count > old_count)
            || (t->operation != 6 && t->rotation_count != 0)
            || !secp256k1_confederation_params_hash(ctx, params_hash, t)
            || secp256k1_memcmp_var(params_hash, t->session_id, 32) != 0) {
        return 0;
    }
    if (!secp256k1_confederation_proposal_signers_valid(ctx, t, old_rpd, params_hash)) {
        return 0;
    }
    return t->operation != 6 || secp256k1_confederation_rotation_records_valid(ctx, t, old_rpd, new_rpd);
}

static int secp256k1_confederation_transition_evidence_valid(const secp256k1_context *ctx, const secp256k1_confederation_transition_internal *t, const secp256k1_confederation_rpd_internal *old_rpd, const secp256k1_confederation_rpd_internal *new_rpd) {
    uint32_t i;
    if (!secp256k1_confederation_masked_evidence_valid(ctx, t, old_rpd, new_rpd)) {
        return 0;
    }
    if (t->signature_count != t->helper_count + t->recipient_count) {
        return 0;
    }
    for (i = 0; i < t->helper_count; i++) {
        if (secp256k1_memcmp_var(&t->signatures[i].role, &t->helpers[i], sizeof(secp256k1_confederation_role_id)) != 0) {
            return 0;
        }
        if (!secp256k1_confederation_verify_host_signature(ctx, t->operation == 0 ? new_rpd : old_rpd, t->helpers[i], t->signatures[i].signature, t->transcript_hash, "Confederation/transition/authorize")) {
            return 0;
        }
    }
    for (i = 0; i < t->recipient_count; i++) {
        if (secp256k1_memcmp_var(&t->signatures[t->helper_count + i].role, &t->recipients[i], sizeof(secp256k1_confederation_role_id)) != 0) {
            return 0;
        }
        if (!secp256k1_confederation_verify_host_signature(ctx, new_rpd, t->recipients[i], t->signatures[t->helper_count + i].signature, t->transcript_hash, "Confederation/transition/acknowledge")) {
            return 0;
        }
    }
    if (t->operation == 0) {
        return secp256k1_confederation_roles_cover_all(new_rpd, t->helpers, t->helper_count)
            && secp256k1_confederation_roles_cover_all(new_rpd, t->recipients, t->recipient_count);
    }
    if (t->operation == 1 || t->operation == 2) {
        uint32_t target = t->recipients[0].group_id;
        if (t->recipient_count != 1 || target >= old_rpd->n_groups || target >= new_rpd->n_groups
                || (t->operation == 1 && t->recipients[0].admin_id != old_rpd->groups[target].n_roles)
                || !secp256k1_confederation_roles_are_canonical(old_rpd, t->helpers, t->helper_count)
                || t->helper_count < old_rpd->groups[target].threshold) {
            return 0;
        }
        for (i = 0; i < t->helper_count; i++) {
            if (t->helpers[i].group_id != target
                    || (t->operation == 2 && t->helpers[i].admin_id == t->recipients[0].admin_id)) {
                return 0;
            }
        }
        return 1;
    }
    if (t->operation == 3) {
        uint32_t target = t->recipients[0].group_id;
        if (target >= old_rpd->n_groups || target >= new_rpd->n_groups
                || t->helper_count < old_rpd->groups[target].threshold
                || !secp256k1_confederation_roles_are_canonical(old_rpd, t->helpers, t->helper_count)
                || !secp256k1_confederation_roles_cover_group(new_rpd, target, t->recipients, t->recipient_count)) {
            return 0;
        }
        for (i = 0; i < t->helper_count; i++) {
            if (t->helpers[i].group_id != target) {
                return 0;
            }
        }
        return 1;
    }
    if (t->operation == 4 || t->operation == 5) {
        uint32_t target = t->recipients[0].group_id;
        if (target >= new_rpd->n_groups || (t->operation == 5 && target >= old_rpd->n_groups)) {
            return 0;
        }
        if (t->operation == 5) {
            for (i = 0; i < t->helper_count; i++) {
                if (t->helpers[i].group_id == target) {
                    return 0;
                }
            }
        }
        return secp256k1_confederation_roles_are_authorized(old_rpd, t->helpers, t->helper_count, 1)
            && secp256k1_confederation_roles_cover_group(new_rpd, target, t->recipients, t->recipient_count);
    }
    if (t->operation == 6 || t->operation == 7) {
        return secp256k1_confederation_roles_are_authorized(old_rpd, t->helpers, t->helper_count, t->operation != 7)
            && secp256k1_confederation_roles_cover_all(new_rpd, t->recipients, t->recipient_count);
    }
    return 0;
}

int secp256k1_confederation_transition_validate(const secp256k1_context *ctx, const secp256k1_confederation_transition *transition_pub, const secp256k1_confederation_rpd *old_rpd_pub, const secp256k1_confederation_ksd *old_ksd_pub, const secp256k1_confederation_rpd *new_rpd_pub, const secp256k1_confederation_ksd *new_ksd_pub) {
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(transition_pub);
    const secp256k1_confederation_rpd_internal *old_rpd = old_rpd_pub != NULL ? secp256k1_confederation_rpd_get(old_rpd_pub) : NULL;
    const secp256k1_confederation_rpd_internal *new_rpd = secp256k1_confederation_rpd_get(new_rpd_pub);
    unsigned char expected_rpd[32], expected_ksd[32];
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(transition_pub != NULL);
    ARG_CHECK(new_rpd_pub != NULL);
    ARG_CHECK(new_ksd_pub != NULL);
    if (t->magic != SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC || t->operation > 7
            || t->old_epoch_count > SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS
            || t->new_epoch_count > SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS
            || t->helper_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || t->recipient_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || t->signature_count > SECP256K1_CONFEDERATION_MAX_SIGNATURES
            || t->rotation_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || t->proposal_signature_count > SECP256K1_CONFEDERATION_MAX_ROLES) {
        return 0;
    }
    if (t->operation != 0 && (old_rpd_pub == NULL || old_ksd_pub == NULL)) {
        return 0;
    }
    if (!secp256k1_confederation_ksd_validate(ctx, new_ksd_pub, new_rpd_pub)
            || !secp256k1_confederation_epochs_match(new_rpd, t->new_epochs, t->new_epoch_count)
            || secp256k1_memcmp_var(t->attestation_ref, new_rpd->attestation_ref, 32) != 0
            || (t->operation != 2 && secp256k1_memcmp_var(t->session_id, secp256k1_confederation_ksd_get(new_ksd_pub)->session_id, 32) != 0)) {
        return 0;
    }
    if (!secp256k1_confederation_rpd_hash(ctx, expected_rpd, new_rpd_pub)
            || !secp256k1_confederation_ksd_hash(ctx, expected_ksd, new_ksd_pub, new_rpd_pub)
            || secp256k1_memcmp_var(t->new_rpd_hash, expected_rpd, 32) != 0
            || secp256k1_memcmp_var(t->new_ksd_hash, expected_ksd, 32) != 0) {
        return 0;
    }
    if (t->operation == 0) {
        static const unsigned char zeros[32] = {0};
        if (secp256k1_memcmp_var(t->old_rpd_hash, zeros, 32) != 0
                || secp256k1_memcmp_var(t->old_ksd_hash, zeros, 32) != 0) {
            return 0;
        }
    } else {
        if (!secp256k1_confederation_ksd_validate(ctx, old_ksd_pub, old_rpd_pub)
                || !secp256k1_confederation_rpd_hash(ctx, expected_rpd, old_rpd_pub)
                || !secp256k1_confederation_ksd_hash(ctx, expected_ksd, old_ksd_pub, old_rpd_pub)
                || secp256k1_memcmp_var(t->old_rpd_hash, expected_rpd, 32) != 0
                || secp256k1_memcmp_var(t->old_ksd_hash, expected_ksd, 32) != 0
                || !secp256k1_confederation_epochs_match(old_rpd, t->old_epochs, t->old_epoch_count)) {
            return 0;
        }
        if (t->operation == 2
                && (secp256k1_memcmp_var(t->old_rpd_hash, t->new_rpd_hash, 32) != 0
                    || secp256k1_memcmp_var(t->old_ksd_hash, t->new_ksd_hash, 32) != 0)) {
            return 0;
        }
    }
    if (!secp256k1_confederation_transition_sequence_valid(t, old_rpd, new_rpd)
            || !secp256k1_confederation_transition_continuity_valid(t, old_rpd, old_ksd_pub != NULL ? secp256k1_confederation_ksd_get(old_ksd_pub) : NULL, new_rpd, secp256k1_confederation_ksd_get(new_ksd_pub))) {
        return 0;
    }
    if (!secp256k1_confederation_transition_hash(ctx, expected_ksd, transition_pub)
            || secp256k1_memcmp_var(expected_ksd, t->transcript_hash, 32) != 0) {
        return 0;
    }
    return secp256k1_confederation_transition_evidence_valid(ctx, t, old_rpd, new_rpd);
}

int secp256k1_confederation_transition_parse(const secp256k1_context *ctx, secp256k1_confederation_transition *out, const unsigned char *in, size_t inlen, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd) {
    secp256k1_confederation_reader reader;
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(out);
    uint32_t version;
    uint32_t i;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(in != NULL);
    ARG_CHECK(new_rpd != NULL);
    ARG_CHECK(new_ksd != NULL);
    memset(out, 0, sizeof(*out));
    reader.p = in;
    reader.end = in + inlen;
    t->magic = SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC;
    if (inlen < 4 || memcmp(in, "CTRN", 4) != 0) {
        goto fail;
    }
    reader.p = in + 4;
    if (!secp256k1_confederation_read_u32(&reader, &version)
            || version != SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION
            || !secp256k1_confederation_read_u32(&reader, &t->operation)
            || !secp256k1_confederation_read(&reader, t->old_rpd_hash, 32)
            || !secp256k1_confederation_read(&reader, t->old_ksd_hash, 32)
            || !secp256k1_confederation_read(&reader, t->new_rpd_hash, 32)
            || !secp256k1_confederation_read(&reader, t->new_ksd_hash, 32)
            || !secp256k1_confederation_read_u64(&reader, &t->old_config_seq)
            || !secp256k1_confederation_read_u64(&reader, &t->new_config_seq)
            || !secp256k1_confederation_read_u64(&reader, &t->old_outer_epoch)
            || !secp256k1_confederation_read_u64(&reader, &t->new_outer_epoch)
            || !secp256k1_confederation_read_epochs(&reader, t->old_epochs, &t->old_epoch_count)
            || !secp256k1_confederation_read_epochs(&reader, t->new_epochs, &t->new_epoch_count)
            || !secp256k1_confederation_read(&reader, t->session_id, 32)
            || !secp256k1_confederation_read(&reader, t->transcript_hash, 32)
            || !secp256k1_confederation_read(&reader, t->attestation_ref, 32)
            || !secp256k1_confederation_read(&reader, t->proposal_session_id, 32)
            || !secp256k1_confederation_read_u32(&reader, &t->rotation_count)
            || t->rotation_count > SECP256K1_CONFEDERATION_MAX_ROLES) {
        goto fail;
    }
    for (i = 0; i < t->rotation_count; i++) {
        if (!secp256k1_confederation_read_rotation(&reader, &t->rotations[i])) {
            goto fail;
        }
    }
    if (!secp256k1_confederation_read_u32(&reader, &t->proposal_signature_count)
            || t->proposal_signature_count > SECP256K1_CONFEDERATION_MAX_ROLES) {
        goto fail;
    }
    for (i = 0; i < t->proposal_signature_count; i++) {
        if (!secp256k1_confederation_read_role(&reader, &t->proposal_signatures[i].role)
                || !secp256k1_confederation_read(&reader, t->proposal_signatures[i].signature, 64)) {
            goto fail;
        }
    }
    if (!secp256k1_confederation_read_roles(&reader, t->helpers, &t->helper_count)
            || !secp256k1_confederation_read_roles(&reader, t->recipients, &t->recipient_count)
            || !secp256k1_confederation_read_u32(&reader, &t->signature_count)) {
        goto fail;
    }
    if (t->signature_count > SECP256K1_CONFEDERATION_MAX_SIGNATURES) {
        goto fail;
    }
    for (i = 0; i < t->signature_count; i++) {
        if (!secp256k1_confederation_read_role(&reader, &t->signatures[i].role)
                || !secp256k1_confederation_read(&reader, t->signatures[i].signature, 64)) {
            goto fail;
        }
    }
    if (reader.p != reader.end
            || !secp256k1_confederation_transition_validate(ctx, out, old_rpd, old_ksd, new_rpd, new_ksd)) {
        goto fail;
    }
    return 1;
fail:
    memset(out, 0, sizeof(*out));
    return 0;
}

int secp256k1_confederation_transition_serialize(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_transition *transition, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd) {
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    size_t required;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(outlen != NULL);
    ARG_CHECK(transition != NULL);
    ARG_CHECK(new_rpd != NULL);
    ARG_CHECK(new_ksd != NULL);
    if (!secp256k1_confederation_transition_validate(ctx, transition, old_rpd, old_ksd, new_rpd, new_ksd)) {
        return 0;
    }
    required = secp256k1_confederation_transition_size(secp256k1_confederation_transition_get(transition), 1);
    if (*outlen < required) {
        *outlen = required;
        return 0;
    }
    writer.p = out;
    writer.end = out + *outlen;
    if (!secp256k1_confederation_transition_write(secp256k1_confederation_transition_get(transition), &writer, 1)) {
        return 0;
    }
    *outlen = (size_t)(writer.p - out);
    return 1;
}

size_t secp256k1_confederation_transition_serialized_size(const secp256k1_context *ctx, const secp256k1_confederation_transition *transition, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(transition != NULL);
    ARG_CHECK(new_rpd != NULL);
    ARG_CHECK(new_ksd != NULL);
    if (!secp256k1_confederation_transition_validate(ctx, transition, old_rpd, old_ksd, new_rpd, new_ksd)) {
        return 0;
    }
    return secp256k1_confederation_transition_size(secp256k1_confederation_transition_get(transition), 1);
}

int secp256k1_confederation_transition_conflicts(const secp256k1_context *ctx, const secp256k1_confederation_transition *first, const secp256k1_confederation_transition *second) {
    const secp256k1_confederation_transition_internal *a = secp256k1_confederation_transition_get(first);
    const secp256k1_confederation_transition_internal *b = secp256k1_confederation_transition_get(second);
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(first != NULL);
    ARG_CHECK(second != NULL);
    if (a->magic != SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC
            || b->magic != SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC
            || a->operation > 7 || b->operation > 7
            || a->operation == 2 || b->operation == 2
            || a->old_epoch_count > SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS
            || b->old_epoch_count > SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS
            || a->new_epoch_count > SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS
            || b->new_epoch_count > SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS
            || a->helper_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || b->helper_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || a->recipient_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || b->recipient_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || a->rotation_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || b->rotation_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || a->proposal_signature_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || b->proposal_signature_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || a->signature_count != a->helper_count + a->recipient_count
            || b->signature_count != b->helper_count + b->recipient_count
            || a->new_config_seq != b->new_config_seq
            || secp256k1_memcmp_var(a->old_rpd_hash, b->old_rpd_hash, 32) != 0
            || secp256k1_memcmp_var(a->old_ksd_hash, b->old_ksd_hash, 32) != 0) {
        return 0;
    }
    return secp256k1_memcmp_var(a->new_rpd_hash, b->new_rpd_hash, 32) != 0
        || secp256k1_memcmp_var(a->new_ksd_hash, b->new_ksd_hash, 32) != 0;
}

int secp256k1_confederation_transition_check_successor(const secp256k1_context *ctx, const secp256k1_confederation_transition *transition, const secp256k1_confederation_rpd *current_rpd, const secp256k1_confederation_ksd *current_ksd) {
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(transition);
    unsigned char expected_rpd[32], expected_ksd[32];
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(transition != NULL);
    ARG_CHECK(current_rpd != NULL);
    ARG_CHECK(current_ksd != NULL);
    if (t->magic != SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC
            || t->operation > 7
            || t->old_epoch_count > SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS
            || t->new_epoch_count > SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS
            || t->helper_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || t->recipient_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || t->signature_count > SECP256K1_CONFEDERATION_MAX_SIGNATURES
            || t->rotation_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || t->proposal_signature_count > SECP256K1_CONFEDERATION_MAX_ROLES) {
        return 0;
    }
    if (!secp256k1_confederation_rpd_hash(ctx, expected_rpd, current_rpd)
            || !secp256k1_confederation_ksd_hash(ctx, expected_ksd, current_ksd, current_rpd)) {
        return 0;
    }
    return secp256k1_memcmp_var(t->old_rpd_hash, expected_rpd, 32) == 0
        && secp256k1_memcmp_var(t->old_ksd_hash, expected_ksd, 32) == 0;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_TRANSITION_IMPL_H */
