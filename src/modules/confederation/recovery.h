/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_RECOVERY_H
#define SECP256K1_MODULE_CONFEDERATION_RECOVERY_H

#include "transition.h"

#define SECP256K1_CONFEDERATION_RECOVERY_STRUCT_MAGIC 0x43524543
#define SECP256K1_CONFEDERATION_RECOVERY_SIZE 269

typedef struct {
    uint32_t magic;
    secp256k1_confederation_role_id role;
    unsigned char rpd_hash[32];
    unsigned char ksd_hash[32];
    uint64_t config_seq;
    uint64_t outer_epoch;
    uint64_t share_epoch;
    uint32_t operation;
    unsigned char transition_hash[32];
    unsigned char expected_pubshare[33];
    unsigned char nonce[32];
    unsigned char ciphertext[32];
    unsigned char tag[32];
} secp256k1_confederation_recovery_internal;

static secp256k1_confederation_recovery_internal *secp256k1_confederation_recovery_mut(secp256k1_confederation_recovery *recovery) {
    STATIC_ASSERT(sizeof(secp256k1_confederation_recovery_internal) <= sizeof(secp256k1_confederation_recovery));
    return (secp256k1_confederation_recovery_internal *)(void *)recovery->data;
}

static const secp256k1_confederation_recovery_internal *secp256k1_confederation_recovery_get(const secp256k1_confederation_recovery *recovery) {
    STATIC_ASSERT(sizeof(secp256k1_confederation_recovery_internal) <= sizeof(secp256k1_confederation_recovery));
    return (const secp256k1_confederation_recovery_internal *)(const void *)recovery->data;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_RECOVERY_H */
