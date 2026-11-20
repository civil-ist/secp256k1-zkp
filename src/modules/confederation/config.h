/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_CONFIG_H
#define SECP256K1_MODULE_CONFEDERATION_CONFIG_H

#include "../../../include/secp256k1_confederation.h"
#include "../../group.h"

#define SECP256K1_CONFEDERATION_RPD_STRUCT_MAGIC 0x43525044
#define SECP256K1_CONFEDERATION_KSD_STRUCT_MAGIC 0x434b5344
#define SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION 1
#define SECP256K1_CONFEDERATION_MAX_OUTER_COEFFICIENTS SECP256K1_CONFEDERATION_MAX_GROUPS

typedef struct {
    uint32_t group_id;
    uint64_t share_epoch;
    uint32_t threshold;
    uint32_t n_roles;
} secp256k1_confederation_group;

typedef struct {
    uint32_t group_id;
    uint32_t admin_id;
    unsigned char entity_id[32];
    unsigned char host_pubkey[33];
} secp256k1_confederation_role;

typedef struct {
    uint32_t magic;
    uint64_t config_seq;
    uint64_t outer_epoch;
    unsigned char previous_rpd_hash[32];
    unsigned char attestation_ref[32];
    uint32_t threshold;
    uint32_t n_groups;
    secp256k1_confederation_group groups[SECP256K1_CONFEDERATION_MAX_GROUPS];
    secp256k1_confederation_role roles[SECP256K1_CONFEDERATION_MAX_ROLES];
} secp256k1_confederation_rpd_internal;

typedef struct {
    uint32_t magic;
    unsigned char rpd_hash[32];
    unsigned char session_id[32];
    secp256k1_ge x;
    uint32_t outer_count;
    secp256k1_ge outer[SECP256K1_CONFEDERATION_MAX_OUTER_COEFFICIENTS];
    secp256k1_ge inner[SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_ge pubshares[SECP256K1_CONFEDERATION_MAX_ROLES];
} secp256k1_confederation_ksd_internal;

#endif /* SECP256K1_MODULE_CONFEDERATION_CONFIG_H */
