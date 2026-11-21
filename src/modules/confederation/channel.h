/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_CHANNEL_H
#define SECP256K1_MODULE_CONFEDERATION_CHANNEL_H

#include "transition.h"

typedef struct {
    uint32_t operation;
    unsigned char old_rpd_hash[32];
    unsigned char old_ksd_hash[32];
    unsigned char new_rpd_hash[32];
    unsigned char new_ksd_hash[32];
    uint64_t old_config_seq;
    uint64_t old_outer_epoch;
    uint64_t target_share_epoch;
    unsigned char session_context[32];
    unsigned char params_hash[32];
    uint32_t target_group_id;
    uint32_t target_coordinate;
    const secp256k1_confederation_role_id *helpers;
    uint32_t helper_count;
    secp256k1_confederation_role_id sender;
    secp256k1_confederation_role_id recipient;
    secp256k1_ge ephemeral_pub;
    uint32_t recipient_index;
    uint32_t message_index;
} secp256k1_confederation_channel_context;

#endif /* SECP256K1_MODULE_CONFEDERATION_CHANNEL_H */
