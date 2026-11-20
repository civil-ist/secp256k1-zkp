#ifndef SECP256K1_CONFEDERATION_H
#define SECP256K1_CONFEDERATION_H

#include "secp256k1.h"

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>

/** Experimental nested threshold key generation and signing.
 *
 *  This module is under active design and review. It is not secure or stable,
 *  and MUST NOT be used in production or to protect anything of value.
 *
 *  The version 1 candidate protocol is specified in
 *  doc/confederation-protocol.md. Its independent security review is still
 *  open; see src/modules/confederation/security.md.
 */
#define SECP256K1_CONFEDERATION_VERSION 1
#define SECP256K1_CONFEDERATION_MAX_GROUPS 64
#define SECP256K1_CONFEDERATION_MAX_ROLES 128

#ifdef __cplusplus
}
#endif

#endif /* SECP256K1_CONFEDERATION_H */
