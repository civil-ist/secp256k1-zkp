/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_TRANSITION_H
#define SECP256K1_MODULE_CONFEDERATION_TRANSITION_H

#include "config.h"

#define SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC 0x4354524e
#define SECP256K1_CONFEDERATION_SHARE_STRUCT_MAGIC 0x43534852
#define SECP256K1_CONFEDERATION_ANALYSIS_MAX_ROLES 16
#define SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS SECP256K1_CONFEDERATION_MAX_GROUPS
#define SECP256K1_CONFEDERATION_MAX_SIGNATURES (2 * SECP256K1_CONFEDERATION_MAX_ROLES)
#define SECP256K1_CONFEDERATION_ROTATION_SIZE 241
#define SECP256K1_CONFEDERATION_PARAMS_MAX_SIZE 32020
#define SECP256K1_CONFEDERATION_TRANSITION_UNSIGNED_SIZE (328 + 24 * SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS + 16 * SECP256K1_CONFEDERATION_MAX_ROLES + SECP256K1_CONFEDERATION_ROTATION_SIZE * SECP256K1_CONFEDERATION_MAX_ROLES + 72 * SECP256K1_CONFEDERATION_MAX_ROLES)
#define SECP256K1_CONFEDERATION_TRANSITION_MAX_SIZE (SECP256K1_CONFEDERATION_TRANSITION_UNSIGNED_SIZE + 72 * SECP256K1_CONFEDERATION_MAX_SIGNATURES)

typedef struct {
    uint32_t group_id;
    uint64_t share_epoch;
} secp256k1_confederation_epoch;

typedef struct {
    uint32_t group_id;
    uint32_t admin_id;
} secp256k1_confederation_role_id;

typedef struct {
    secp256k1_confederation_role_id role;
    unsigned char signature[64];
} secp256k1_confederation_signature;

typedef struct {
    secp256k1_confederation_role_id old_role;
    secp256k1_confederation_role_id new_role;
    unsigned char old_rpd_hash[32];
    unsigned char new_host_pubkey[33];
    unsigned char session_id[32];
    unsigned char old_signature[64];
    unsigned char new_signature[64];
} secp256k1_confederation_rotation;

typedef struct {
    uint32_t magic;
    uint32_t operation;
    unsigned char old_rpd_hash[32];
    unsigned char old_ksd_hash[32];
    unsigned char new_rpd_hash[32];
    unsigned char new_ksd_hash[32];
    uint64_t old_config_seq;
    uint64_t new_config_seq;
    uint64_t old_outer_epoch;
    uint64_t new_outer_epoch;
    uint32_t old_epoch_count;
    secp256k1_confederation_epoch old_epochs[SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS];
    uint32_t new_epoch_count;
    secp256k1_confederation_epoch new_epochs[SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS];
    unsigned char session_id[32];
    unsigned char transcript_hash[32];
    unsigned char attestation_ref[32];
    unsigned char proposal_session_id[32];
    uint32_t rotation_count;
    secp256k1_confederation_rotation rotations[SECP256K1_CONFEDERATION_MAX_ROLES];
    uint32_t proposal_signature_count;
    secp256k1_confederation_signature proposal_signatures[SECP256K1_CONFEDERATION_MAX_ROLES];
    uint32_t helper_count;
    secp256k1_confederation_role_id helpers[SECP256K1_CONFEDERATION_MAX_ROLES];
    uint32_t recipient_count;
    secp256k1_confederation_role_id recipients[SECP256K1_CONFEDERATION_MAX_ROLES];
    uint32_t signature_count;
    secp256k1_confederation_signature signatures[SECP256K1_CONFEDERATION_MAX_SIGNATURES];
} secp256k1_confederation_transition_internal;

typedef struct {
    uint32_t magic;
    secp256k1_confederation_role_id role;
    unsigned char rpd_hash[32];
    unsigned char ksd_hash[32];
    uint64_t config_seq;
    uint64_t outer_epoch;
    uint64_t share_epoch;
    unsigned char scalar[32];
} secp256k1_confederation_share_internal;

static secp256k1_confederation_transition_internal *secp256k1_confederation_transition_mut(secp256k1_confederation_transition *transition) {
    STATIC_ASSERT(sizeof(secp256k1_confederation_transition_internal) <= sizeof(secp256k1_confederation_transition));
    return (secp256k1_confederation_transition_internal *)(void *)transition->data;
}

static const secp256k1_confederation_transition_internal *secp256k1_confederation_transition_get(const secp256k1_confederation_transition *transition) {
    STATIC_ASSERT(sizeof(secp256k1_confederation_transition_internal) <= sizeof(secp256k1_confederation_transition));
    return (const secp256k1_confederation_transition_internal *)(const void *)transition->data;
}

static secp256k1_confederation_share_internal *secp256k1_confederation_share_mut(secp256k1_confederation_share *share) {
    STATIC_ASSERT(sizeof(secp256k1_confederation_share_internal) <= sizeof(secp256k1_confederation_share));
    return (secp256k1_confederation_share_internal *)(void *)share->data;
}

static const secp256k1_confederation_share_internal *secp256k1_confederation_share_get(const secp256k1_confederation_share *share) {
    STATIC_ASSERT(sizeof(secp256k1_confederation_share_internal) <= sizeof(secp256k1_confederation_share));
    return (const secp256k1_confederation_share_internal *)(const void *)share->data;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_TRANSITION_H */
