/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_MASK_H
#define SECP256K1_MODULE_CONFEDERATION_MASK_H

#include "transition.h"

#define SECP256K1_CONFEDERATION_MASK_ROW_MAX_SIZE (128 * 33 + 33 + 64)
#define SECP256K1_CONFEDERATION_MASK_DEALING_MAX_SIZE (145 + 33 * SECP256K1_CONFEDERATION_MAX_ROLES + 32 * SECP256K1_CONFEDERATION_MAX_ROLES)
#define SECP256K1_CONFEDERATION_MASK_MATRIX_MAX_SIZE (4 + SECP256K1_CONFEDERATION_MAX_ROLES * (4 + 33 * SECP256K1_CONFEDERATION_MAX_ROLES))

typedef struct {
    unsigned char ephemeral_pubnonce[33];
    unsigned char signature[64];
    unsigned char commitments[33 * SECP256K1_CONFEDERATION_MAX_ROLES];
} secp256k1_confederation_mask_row;

#endif /* SECP256K1_MODULE_CONFEDERATION_MASK_H */
