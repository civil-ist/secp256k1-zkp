#ifndef SECP256K1_CONFEDERATION_H
#define SECP256K1_CONFEDERATION_H

#include "secp256k1.h"
#include "secp256k1_extrakeys.h"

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
 *  The library is stateless: applications must persist accepted descriptor
 *  hashes, reject stale successors, and quarantine conflicting certificates.
 *  Share and recovery calls require a context with secret-key support. Opaque
 *  objects are build-specific, and host-key uniqueness does not attest entity
 *  independence. RecoveryPackage encryption is a non-standard candidate.
 *
 *  The version 1 candidate protocol is specified in
 *  doc/confederation-protocol.md. M0 and the remediated M1 implementation were
 *  accepted with limitations; full masking as changed has no independent
 *  review, and the DKG, signing, and lifecycle implementations require
 *  independent implementation review before experimental release. See
 *  src/modules/confederation/security.md.
 */
#define SECP256K1_CONFEDERATION_VERSION 1
#define SECP256K1_CONFEDERATION_MAX_GROUPS 64
#define SECP256K1_CONFEDERATION_MAX_ROLES 128
#define SECP256K1_CONFEDERATION_RECOVERY_SIZE 269
#define SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE UINT32_MAX

typedef enum secp256k1_confederation_fault_code {
    SECP256K1_CONFEDERATION_FAULT_NONE = 0,
    SECP256K1_CONFEDERATION_FAULT_INVALID_INPUT = 1,
    SECP256K1_CONFEDERATION_FAULT_INVALID_CONFIGURATION = 2,
    SECP256K1_CONFEDERATION_FAULT_COORDINATOR = 3,
    SECP256K1_CONFEDERATION_FAULT_ROLE = 4,
    SECP256K1_CONFEDERATION_FAULT_ROLE_OR_COORDINATOR = 5,
    SECP256K1_CONFEDERATION_FAULT_UNKNOWN = 6
} secp256k1_confederation_fault_code;

/** Opaque roster/policy and key-state descriptors.
 *
 *  Their layouts are implementation-defined. They contain public metadata and
 *  may be copied within one library build. Use the parse/serialize functions
 *  rather than accessing the layouts directly. The implementation relies on
 *  toolchain support for accessing aligned union storage through internal
 *  struct pointers; compile-time checks prevent internal size overflows. The
 *  opaque representations are not stable across library versions or ABIs.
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

typedef union secp256k1_confederation_transition {
    unsigned char data[65536];
    long double align;
} secp256k1_confederation_transition;

typedef union secp256k1_confederation_share {
    unsigned char data[256];
    long double align;
} secp256k1_confederation_share;

typedef union secp256k1_confederation_recovery {
    unsigned char data[1024];
    long double align;
} secp256k1_confederation_recovery;

typedef struct secp256k1_confederation_access {
    uint32_t min_signers;
    uint32_t min_blockers;
} secp256k1_confederation_access;

/** Compute exact minimum signing and blocking coalitions. Configurations with
 *  more than 16 roles are rejected rather than approximated. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_access_analyze(
    const secp256k1_context *ctx,
    secp256k1_confederation_access *out,
    const secp256k1_confederation_rpd *rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3);

/** Parse a transition certificate and validate it against old and new states. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_transition_parse(
    const secp256k1_context *ctx,
    secp256k1_confederation_transition *out,
    const unsigned char *in,
    size_t inlen,
    const secp256k1_confederation_rpd *old_rpd,
    const secp256k1_confederation_ksd *old_ksd,
    const secp256k1_confederation_rpd *new_rpd,
    const secp256k1_confederation_ksd *new_ksd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(8);

/** Serialize a transition certificate, including its signature envelope. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_transition_serialize(
    const secp256k1_context *ctx,
    unsigned char *out,
    size_t *outlen,
    const secp256k1_confederation_transition *transition,
    const secp256k1_confederation_rpd *old_rpd,
    const secp256k1_confederation_ksd *old_ksd,
    const secp256k1_confederation_rpd *new_rpd,
    const secp256k1_confederation_ksd *new_ksd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(8);

/** Return the serialized transition size after full state validation, or 0. */
SECP256K1_API size_t secp256k1_confederation_transition_serialized_size(
    const secp256k1_context *ctx,
    const secp256k1_confederation_transition *transition,
    const secp256k1_confederation_rpd *old_rpd,
    const secp256k1_confederation_ksd *old_ksd,
    const secp256k1_confederation_rpd *new_rpd,
    const secp256k1_confederation_ksd *new_ksd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6);

/** Return 1 when two non-repair certificates have the same predecessor and new
 *  sequence number but different successor RPD/KSD hashes. Equivalent evidence
 *  for one successor is not a conflict. Callers must separately validate both
 *  certificates and quarantine conflicts. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_transition_conflicts(
    const secp256k1_context *ctx,
    const secp256k1_confederation_transition *first,
    const secp256k1_confederation_transition *second
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3);

/** Hash the unsigned transition envelope. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_transition_hash(
    const secp256k1_context *ctx,
    unsigned char *out32,
    const secp256k1_confederation_transition *transition
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3);

/** Validate sequence rules, required evidence, and host signatures. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_transition_validate(
    const secp256k1_context *ctx,
    const secp256k1_confederation_transition *transition,
    const secp256k1_confederation_rpd *old_rpd,
    const secp256k1_confederation_ksd *old_ksd,
    const secp256k1_confederation_rpd *new_rpd,
    const secp256k1_confederation_ksd *new_ksd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6);

/** Check that a certificate's predecessor is the currently accepted state. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_transition_check_successor(
    const secp256k1_context *ctx,
    const secp256k1_confederation_transition *transition,
    const secp256k1_confederation_rpd *current_rpd,
    const secp256k1_confederation_ksd *current_ksd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4);

/** Create an opaque share after validating its public share and metadata. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_share_wrap(
    const secp256k1_context *ctx,
    secp256k1_confederation_share *out,
    uint32_t group_id,
    uint32_t admin_id,
    const unsigned char *secshare32,
    const secp256k1_confederation_ksd *ksd,
    const secp256k1_confederation_rpd *rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(7);

/** Rebind a still-valid scalar to current descriptor metadata. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_share_rebind(
    const secp256k1_context *ctx,
    secp256k1_confederation_share *share,
    const unsigned char *hostseckey32,
    const secp256k1_confederation_ksd *current_ksd,
    const secp256k1_confederation_rpd *current_rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5);

/** Validate an opaque share against current descriptor metadata. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_share_validate(
    const secp256k1_context *ctx,
    const secp256k1_confederation_share *share,
    const secp256k1_confederation_ksd *current_ksd,
    const secp256k1_confederation_rpd *current_rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4);

/** Issue an authenticated RecoveryPackage for a newly created share. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_recovery_issue(
    const secp256k1_context *ctx,
    secp256k1_confederation_recovery *out,
    const secp256k1_confederation_share *share,
    const unsigned char *hostseckey32,
    const secp256k1_confederation_ksd *ksd,
    const secp256k1_confederation_rpd *rpd,
    uint32_t operation,
    const unsigned char *transition_hash32,
    const unsigned char *recovery_nonce32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(8) SECP256K1_ARG_NONNULL(9);

/** Open a RecoveryPackage and rebind its scalar to current metadata. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_recovery_open(
    const secp256k1_context *ctx,
    secp256k1_confederation_share *out,
    const secp256k1_confederation_recovery *recovery,
    const unsigned char *hostseckey32,
    const secp256k1_confederation_ksd *current_ksd,
    const secp256k1_confederation_rpd *current_rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6);

/** Serialize a RecoveryPackage. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_recovery_serialize(
    const secp256k1_context *ctx,
    unsigned char *out,
    size_t *outlen,
    const secp256k1_confederation_recovery *recovery
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4);

/** Return 269 for a structurally valid RecoveryPackage, or 0. */
SECP256K1_API size_t secp256k1_confederation_recovery_serialized_size(
    const secp256k1_context *ctx,
    const secp256k1_confederation_recovery *recovery
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2);

/** Parse and authenticate a serialized RecoveryPackage. Current-state validation
 *  and scalar rebinding are performed separately by recovery_open. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_recovery_parse(
    const secp256k1_context *ctx,
    secp256k1_confederation_recovery *out,
    const unsigned char *in,
    size_t inlen,
    const unsigned char *hostseckey32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(5);

/** Return the scratch bytes required by the high-level DKG orchestration call.
 *  Returns 0 for an invalid RPD. The work buffer is cleansed on return. */
SECP256K1_API size_t secp256k1_confederation_dkg_work_size(
    const secp256k1_context *ctx,
    const secp256k1_confederation_rpd *rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2);

/** Run all roles of the initial nested DKG in one process. This convenience
 *  orchestration executes the real dealer, coordinator, recipient, certificate,
 *  and recovery steps; it does not provide network transport or durable attempt
 *  records. hostseckeys32, dealer_seeds32, and recovery_nonces32 contain one
 *  32-byte value per flattened RPD role and must be freshly generated for every
 *  ceremony. out_shares and out_recoveries are optional arrays of role-count
 *  entries. work points to dkg_work_size bytes; worklen is set to the required
 *  size on failure. Secret intermediates are erased on success and failure.
 *  This unreviewed experimental API is not a production DKG protocol driver. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_dkg(
    const secp256k1_context *ctx,
    secp256k1_confederation_ksd *out_ksd,
    secp256k1_confederation_transition *out_transition,
    const secp256k1_confederation_rpd *rpd,
    const unsigned char *session_seed32,
    const unsigned char *hostseckeys32,
    const unsigned char *dealer_seeds32,
    const unsigned char *recovery_nonces32,
    secp256k1_confederation_share *out_shares,
    secp256k1_confederation_recovery *out_recoveries,
    unsigned char *work,
    size_t *worklen
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(8) SECP256K1_ARG_NONNULL(12);

/** Run a complete Option A nested signing attempt in one process. shares is an
 *  array of role-count opaque shares and hostseckeys32 the corresponding host
 *  secrets. group_ids and inner_counts select outer groups; admin_ids is the
 *  flattened, canonically ordered selection. tweak_sequence is the exact
 *  section 8 encoding (four zero bytes for no tweaks). message32 is exactly 32
 *  bytes. Secret nonces are consumed on every attempt. Network attempt records,
 *  timeout handling, and coordinator aggregation are the application's job. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_sign(
    const secp256k1_context *ctx,
    unsigned char *sig64,
    const secp256k1_confederation_rpd *rpd,
    const secp256k1_confederation_ksd *ksd,
    const secp256k1_confederation_share *shares,
    const unsigned char *hostseckeys32,
    const unsigned char *signing_session_id32,
    const uint32_t *group_ids,
    uint32_t outer_count,
    const uint32_t *inner_counts,
    const uint32_t *admin_ids,
    uint32_t signer_count,
    const unsigned char *tweak_sequence,
    size_t tweak_sequence_len,
    const unsigned char *message32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(8) SECP256K1_ARG_NONNULL(10) SECP256K1_ARG_NONNULL(11) SECP256K1_ARG_NONNULL(13) SECP256K1_ARG_NONNULL(15);

/** Return the supergroup key as an even-Y x-only public key. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_ksd_pubkey_get(
    const secp256k1_context *ctx,
    secp256k1_xonly_pubkey *out,
    const secp256k1_confederation_ksd *ksd,
    const secp256k1_confederation_rpd *rpd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4);

#ifdef __cplusplus
}
#endif

#endif /* SECP256K1_CONFEDERATION_H */
