/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_SIGN_H
#define SECP256K1_MODULE_CONFEDERATION_SIGN_H

#include "transition.h"
#include "../frost/keygen.h"
#include "../frost/session.h"

#define SECP256K1_CONFEDERATION_SIGN_SESSION_MAGIC 0x4353474e
#define SECP256K1_CONFEDERATION_SIGNER_MAGIC 0x43534947
#define SECP256K1_CONFEDERATION_SIGNER_ISSUED 1
#define SECP256K1_CONFEDERATION_SIGNER_CONFIRMED 2
#define SECP256K1_CONFEDERATION_MAX_TWEAKS 64
#define SECP256K1_CONFEDERATION_MAX_D_SIGN_SIZE 4096
#define SECP256K1_CONFEDERATION_MAX_TWEAK_SEQUENCE_SIZE (4 + 33 * SECP256K1_CONFEDERATION_MAX_TWEAKS)
#define SECP256K1_CONFEDERATION_MAX_NONCE_TRANSCRIPT_SIZE (12 + 74 * SECP256K1_CONFEDERATION_MAX_ROLES)
#define SECP256K1_CONFEDERATION_MAX_CONFIRMATION_SIZE (44 + 72 * SECP256K1_CONFEDERATION_MAX_ROLES)

typedef struct {
    uint32_t magic;
    unsigned char session_id[32];
    unsigned char rpd_hash[32];
    unsigned char ksd_hash[32];
    uint64_t config_seq;
    uint64_t outer_epoch;
    uint32_t group_count;
    uint64_t share_epochs[SECP256K1_CONFEDERATION_MAX_GROUPS];
    unsigned char tweak_cache_hash[32];
    secp256k1_frost_tweak_cache_internal tweak;
    uint32_t outer_count;
    uint32_t inner_count;
    uint32_t signer_count;
    uint32_t group_ids[SECP256K1_CONFEDERATION_MAX_GROUPS];
    uint32_t inner_counts[SECP256K1_CONFEDERATION_MAX_GROUPS];
    uint32_t admin_ids[SECP256K1_CONFEDERATION_MAX_ROLES];
    uint32_t role_indices[SECP256K1_CONFEDERATION_MAX_ROLES];
    size_t d_sign_len;
    unsigned char d_sign_hash[32];
} secp256k1_confederation_sign_session_internal;

typedef struct {
    uint32_t magic;
    int state;
    uint32_t role_index;
    secp256k1_frost_secnonce secnonce;
    secp256k1_frost_pubnonce pubnonce;
    unsigned char d_sign_hash[32];
    unsigned char confirmation_hash[32];
    unsigned char confirmation_signature[64];
} secp256k1_confederation_signer_internal;

typedef struct {
    uint32_t group_id;
    unsigned char scalar[32];
} secp256k1_confederation_group_partial;

#endif /* SECP256K1_MODULE_CONFEDERATION_SIGN_H */
