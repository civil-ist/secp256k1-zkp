/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_ACCESS_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_ACCESS_IMPL_H

#include "transition.h"
#include "../../util.h"

static uint32_t secp256k1_confederation_popcount(uint32_t value) {
    uint32_t count = 0;
    while (value != 0) {
        count += value & 1;
        value >>= 1;
    }
    return count;
}

static int secp256k1_confederation_access_authorized(const secp256k1_confederation_rpd_internal *rpd, const uint32_t *counts) {
    uint32_t groups = 0;
    uint32_t i;
    for (i = 0; i < rpd->n_groups; i++) {
        if (counts[i] >= rpd->groups[i].threshold) {
            groups++;
        }
    }
    return groups >= rpd->threshold;
}

int secp256k1_confederation_access_analyze(const secp256k1_context *ctx, secp256k1_confederation_access *out, const secp256k1_confederation_rpd *rpd_pub) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    uint32_t role_count;
    uint32_t entity_count = 0;
    uint32_t min_signers;
    uint32_t min_blockers;
    uint32_t mask;
    uint32_t i;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(rpd_pub != NULL);
    if (!secp256k1_confederation_rpd_validate(ctx, rpd_pub)) {
        return 0;
    }
    role_count = secp256k1_confederation_rpd_role_count(rpd);
    if (role_count > SECP256K1_CONFEDERATION_ANALYSIS_MAX_ROLES) {
        return 0;
    }
    for (i = 0; i < role_count; i++) {
        uint32_t j;
        for (j = 0; j < i; j++) {
            if (secp256k1_memcmp_var(rpd->roles[i].entity_id, rpd->roles[j].entity_id, 32) == 0) {
                break;
            }
        }
        if (j == i) {
            entity_count++;
        }
    }
    min_signers = entity_count + 1;
    min_blockers = entity_count + 1;
    for (mask = 1; mask < (1U << role_count); mask++) {
        uint32_t counts[SECP256K1_CONFEDERATION_MAX_GROUPS] = {0};
        uint32_t remaining[SECP256K1_CONFEDERATION_MAX_GROUPS] = {0};
        unsigned char entities[SECP256K1_CONFEDERATION_ANALYSIS_MAX_ROLES][32];
        uint32_t entity_mask = 0;
        for (i = 0; i < rpd->n_groups; i++) {
            remaining[i] = rpd->groups[i].n_roles;
        }
        for (i = 0; i < role_count; i++) {
            uint32_t j;
            if ((mask & (1U << i)) == 0) {
                continue;
            }
            counts[rpd->roles[i].group_id]++;
            remaining[rpd->roles[i].group_id]--;
            for (j = 0; j < i; j++) {
                if ((entity_mask & (1U << j)) != 0
                        && secp256k1_memcmp_var(entities[j], rpd->roles[i].entity_id, 32) == 0) {
                    break;
                }
            }
            if (j < i) {
                entity_mask |= 1U << j;
            } else {
                memcpy(entities[j], rpd->roles[i].entity_id, 32);
                entity_mask |= 1U << j;
            }
        }
        if (secp256k1_confederation_access_authorized(rpd, counts)) {
            uint32_t bits = secp256k1_confederation_popcount(entity_mask);
            if (bits < min_signers) {
                min_signers = bits;
            }
        }
        if (!secp256k1_confederation_access_authorized(rpd, remaining)) {
            uint32_t bits = secp256k1_confederation_popcount(entity_mask);
            if (bits < min_blockers) {
                min_blockers = bits;
            }
        }
    }
    out->min_signers = min_signers;
    out->min_blockers = min_blockers;
    return 1;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_ACCESS_IMPL_H */
