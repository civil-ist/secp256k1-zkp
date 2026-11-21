/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_RESHARE_H
#define SECP256K1_MODULE_CONFEDERATION_RESHARE_H

#include "transition.h"

#define SECP256K1_CONFEDERATION_RESHARE_DEALING_MAX_SIZE 16384

typedef struct {
    secp256k1_confederation_role_id role;
    unsigned char matrix_hash[32];
    unsigned char ephemeral_pubnonce[33];
    uint32_t outer_count;
    secp256k1_ge outer[SECP256K1_CONFEDERATION_MAX_OUTER_COEFFICIENTS];
    secp256k1_ge inner[SECP256K1_CONFEDERATION_MAX_ROLES];
    uint32_t evaluation_count;
    unsigned char evaluation_hashes[32 * SECP256K1_CONFEDERATION_MAX_ROLES];
    unsigned char signature[64];
} secp256k1_confederation_reshare_dealing;

#endif /* SECP256K1_MODULE_CONFEDERATION_RESHARE_H */
