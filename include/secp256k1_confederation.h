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

/** Opaque roster/policy and key-state descriptors.
 *
 *  Their layouts are implementation-defined. They contain public metadata and
 *  may be copied. Use the parse/serialize functions rather than accessing the
 *  layouts directly.
 */
typedef union secp256k1_confederation_rpd {
    unsigned char data[65536];
    long double align;
} secp256k1_confederation_rpd;

typedef union secp256k1_confederation_ksd {
    unsigned char data[65536];
    long double align;
} secp256k1_confederation_ksd;

/** Parse and validate a canonical RosterPolicyDescriptor. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_rpd_parse(
    const secp256k1_context *ctx,
    secp256k1_confederation_rpd *out,
    const unsigned char *in,
    size_t inlen
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3);

/** Validate an RPD previously produced by rpd_parse. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_rpd_validate(
    const secp256k1_context *ctx,
    const secp256k1_confederation_rpd *rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2);

/** Serialize an RPD canonically. outlen receives the required size on failure
 *  and the written size on success. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_rpd_serialize(
    const secp256k1_context *ctx,
    unsigned char *out,
    size_t *outlen,
    const secp256k1_confederation_rpd *rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4);

/** Return the canonical serialized size of an RPD, or 0 if it is invalid. */
SECP256K1_API size_t secp256k1_confederation_rpd_serialized_size(
    const secp256k1_context *ctx,
    const secp256k1_confederation_rpd *rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2);

/** Compute the tagged RPD hash. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_rpd_hash(
    const secp256k1_context *ctx,
    unsigned char *out32,
    const secp256k1_confederation_rpd *rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3);

/** Parse a KSD and validate its linkage and commitment invariants. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_ksd_parse(
    const secp256k1_context *ctx,
    secp256k1_confederation_ksd *out,
    const unsigned char *in,
    size_t inlen,
    const secp256k1_confederation_rpd *rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(5);

/** Validate a KSD against its RPD. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_ksd_validate(
    const secp256k1_context *ctx,
    const secp256k1_confederation_ksd *ksd,
    const secp256k1_confederation_rpd *rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3);

/** Serialize a KSD canonically. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_ksd_serialize(
    const secp256k1_context *ctx,
    unsigned char *out,
    size_t *outlen,
    const secp256k1_confederation_ksd *ksd,
    const secp256k1_confederation_rpd *rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5);

/** Return the canonical serialized size of a KSD, or 0 if it is invalid. */
SECP256K1_API size_t secp256k1_confederation_ksd_serialized_size(
    const secp256k1_context *ctx,
    const secp256k1_confederation_ksd *ksd,
    const secp256k1_confederation_rpd *rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3);

/** Compute the tagged KSD hash. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_ksd_hash(
    const secp256k1_context *ctx,
    unsigned char *out32,
    const secp256k1_confederation_ksd *ksd,
    const secp256k1_confederation_rpd *rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4);

#ifdef __cplusplus
}
#endif

#endif /* SECP256K1_CONFEDERATION_H */
