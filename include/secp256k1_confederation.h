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

/** Distributed initial DKG: one role per device.
 *
 *  These steps are what the one-process secp256k1_confederation_dkg calls,
 *  made callable by each role separately (doc/confederation-implementation-plan.md
 *  section 3.8). Messages are byte strings in the canonical encodings of
 *  doc/confederation-protocol.md section 7; secp256k1_confederation_dkg_message_sizes
 *  gives their lengths. Roles are named by (group_id, admin_id).
 *
 *  Every step is a deterministic function of its explicit inputs: a role that
 *  restarts recomputes a step from what it stored and gets the same bytes. No
 *  participant state is kept between calls, and no step returns a bare secret
 *  scalar.
 *
 *  The flow, with the coordinator relaying everything:
 *
 *   1. Every role:    dkg_participant_step1      -> dealer record, ciphertext vector
 *                     (store both; then erase the dealer seed, section 6.2)
 *   2. Coordinator:   dkg_coordinator_step1      -> broadcast
 *   3. Every role:    dkg_participant_step2      -> KSD, transition hash, authorization
 *                     (the KSD is derived by the role, never accepted)
 *   4. Coordinator:   dkg_evidence_list_write    -> authorization list
 *   5. Every role:    durably store the RPD, the KSD, the broadcast, its own
 *                     record and its recovery nonce (section 7.6 step 3); then
 *                     dkg_participant_acknowledge -> acknowledgment
 *   6. Coordinator:   dkg_evidence_list_write    -> acknowledgment list
 *                     dkg_derive_ksd and dkg_coordinator_finalize -> certified genesis
 *   7. Every role:    dkg_participant_finalize   -> share, recovery package
 *
 *  Steps that judge another party's message report a fault and the flattened
 *  RPD index of the role it implicates, or SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE.
 *  SECP256K1_CONFEDERATION_FAULT_ROLE_OR_COORDINATOR from step 3 means the
 *  role's share did not decrypt: run the investigation of section 7.5 with
 *  dkg_investigation_response and dkg_investigate.
 *
 *  Like the rest of this module, these functions are unreviewed and
 *  experimental. They provide no transport, sender authentication, timeouts,
 *  attempt records or atomic persistence.
 */
#define SECP256K1_CONFEDERATION_EVIDENCE_AUTHORIZE 0
#define SECP256K1_CONFEDERATION_EVIDENCE_ACKNOWLEDGE 1

/** Set each non-NULL out-parameter to the length of a DKG message for this RPD:
 *  a dealer record, a ciphertext vector, the coordinator broadcast, an
 *  authorization or acknowledgment list, and one investigation response.
 *  Returns 0 for an invalid RPD. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_dkg_message_sizes(
    const secp256k1_context *ctx,
    const secp256k1_confederation_rpd *rpd,
    size_t *record_len,
    size_t *ciphertexts_len,
    size_t *broadcast_len,
    size_t *evidence_list_len,
    size_t *investigation_response_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2);

/** Step 1, every role: the signed dealer record and the ciphertext vector,
 *  one 32-byte encrypted evaluation per role in RPD order. dealer_seed32 is a
 *  fresh single-use secret; the outputs are a pure function of it, the host
 *  key, the RPD and session_seed32. Store both outputs, send them to the
 *  coordinator, and erase the dealer seed once they are stored. A short buffer
 *  receives its required length and the call returns 0. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_dkg_participant_step1(
    const secp256k1_context *ctx,
    unsigned char *record_out,
    size_t *record_outlen,
    unsigned char *ciphertexts_out,
    size_t *ciphertexts_outlen,
    const secp256k1_confederation_rpd *rpd,
    uint32_t group_id,
    uint32_t admin_id,
    const unsigned char *hostseckey32,
    const unsigned char *dealer_seed32,
    const unsigned char *session_seed32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(9) SECP256K1_ARG_NONNULL(10) SECP256K1_ARG_NONNULL(11);

/** Step 2, coordinator: verify every record and vector and write the broadcast.
 *  records is every role's record and ciphertexts every role's vector,
 *  concatenated in RPD role order. A record or vector that fails is reported
 *  as SECP256K1_CONFEDERATION_FAULT_ROLE with that dealer's index. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_dkg_coordinator_step1(
    const secp256k1_context *ctx,
    secp256k1_confederation_fault_code *fault,
    uint32_t *fault_index,
    unsigned char *broadcast_out,
    size_t *broadcast_outlen,
    const secp256k1_confederation_rpd *rpd,
    const unsigned char *session_seed32,
    const unsigned char *records,
    size_t records_len,
    const unsigned char *ciphertexts,
    size_t ciphertexts_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(8) SECP256K1_ARG_NONNULL(10);

/** Derive the KSD from a broadcast (section 7.3). Every role derives it inside
 *  dkg_participant_step2; the coordinator calls this before finalizing. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_dkg_derive_ksd(
    const secp256k1_context *ctx,
    secp256k1_confederation_ksd *out,
    const secp256k1_confederation_rpd *rpd,
    const unsigned char *broadcast,
    size_t broadcast_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4);

/** The unsigned genesis transition for an RPD and KSD, and its hash. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_dkg_genesis_prepare(
    const secp256k1_context *ctx,
    secp256k1_confederation_transition *out,
    unsigned char *transition_hash32,
    const secp256k1_confederation_rpd *rpd,
    const secp256k1_confederation_ksd *ksd
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5);

/** Step 3, every role: every check of section 7.4, then the authorization.
 *  Parses the broadcast, compares the role's own record with own_record byte
 *  for byte, verifies every record, derives the KSD itself, decrypts and checks
 *  its own share and discards it, derives the genesis transition, and signs
 *  the authorization over its hash. session_seed32 is the seed the role
 *  accepted at session start. Faults: COORDINATOR for a noncanonical broadcast,
 *  another RPD or session, or a changed own record; UNKNOWN with the dealer's
 *  index for a record whose signature or proof fails; INVALID_CONFIGURATION for
 *  an infinite aggregate; ROLE_OR_COORDINATOR when the share does not check. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_dkg_participant_step2(
    const secp256k1_context *ctx,
    secp256k1_confederation_fault_code *fault,
    uint32_t *fault_index,
    secp256k1_confederation_ksd *out_ksd,
    unsigned char *transition_hash32,
    unsigned char *authorization64,
    const secp256k1_confederation_rpd *rpd,
    uint32_t group_id,
    uint32_t admin_id,
    const unsigned char *hostseckey32,
    const unsigned char *session_seed32,
    const unsigned char *own_record,
    size_t own_record_len,
    const unsigned char *broadcast,
    size_t broadcast_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(10) SECP256K1_ARG_NONNULL(11) SECP256K1_ARG_NONNULL(12) SECP256K1_ARG_NONNULL(14);

/** Write an authorization or acknowledgment list: u32 count, then each role's
 *  role_id and 64-byte signature in RPD role order. signatures64 holds one
 *  signature per role in that order. A short buffer receives its length. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_dkg_evidence_list_write(
    const secp256k1_context *ctx,
    unsigned char *out,
    size_t *outlen,
    const secp256k1_confederation_rpd *rpd,
    const unsigned char *signatures64
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5);

/** Verify a list of every role's evidence over transition_hash32. purpose is
 *  SECP256K1_CONFEDERATION_EVIDENCE_AUTHORIZE or _ACKNOWLEDGE. A malformed list
 *  is the coordinator's; a signature that does not verify is
 *  ROLE_OR_COORDINATOR with that role's index. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_dkg_verify_evidence(
    const secp256k1_context *ctx,
    secp256k1_confederation_fault_code *fault,
    uint32_t *fault_index,
    const secp256k1_confederation_rpd *rpd,
    const unsigned char *transition_hash32,
    unsigned int purpose,
    const unsigned char *evidence_list,
    size_t evidence_list_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(7);

/** Step 5, every role: verify every authorization, then acknowledge. Call it
 *  only after durably storing what section 7.6 step 3 lists: the
 *  acknowledgment says the role can never lose its share. transition_hash32 is
 *  the role's own output from dkg_participant_step2. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_dkg_participant_acknowledge(
    const secp256k1_context *ctx,
    secp256k1_confederation_fault_code *fault,
    uint32_t *fault_index,
    unsigned char *acknowledgment64,
    const secp256k1_confederation_rpd *rpd,
    uint32_t group_id,
    uint32_t admin_id,
    const unsigned char *hostseckey32,
    const unsigned char *transition_hash32,
    const unsigned char *authorizations,
    size_t authorizations_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(8) SECP256K1_ARG_NONNULL(9) SECP256K1_ARG_NONNULL(10);

/** Step 6, coordinator: the certified genesis transition from both lists. The
 *  KSD is the coordinator's own, from dkg_derive_ksd. A signature that does
 *  not verify is SECP256K1_CONFEDERATION_FAULT_ROLE with that role's index. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_dkg_coordinator_finalize(
    const secp256k1_context *ctx,
    secp256k1_confederation_fault_code *fault,
    uint32_t *fault_index,
    secp256k1_confederation_transition *out,
    const secp256k1_confederation_rpd *rpd,
    const secp256k1_confederation_ksd *ksd,
    const unsigned char *authorizations,
    size_t authorizations_len,
    const unsigned char *acknowledgments,
    size_t acknowledgments_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(9);

/** Step 7, every role: validate the certified transition, recompute the share
 *  from own_record and the broadcast, and issue its recovery package with the
 *  fresh recovery_nonce32. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_dkg_participant_finalize(
    const secp256k1_context *ctx,
    secp256k1_confederation_share *out_share,
    secp256k1_confederation_recovery *out_recovery,
    const secp256k1_confederation_transition *transition,
    const secp256k1_confederation_rpd *rpd,
    const secp256k1_confederation_ksd *ksd,
    uint32_t group_id,
    uint32_t admin_id,
    const unsigned char *hostseckey32,
    const unsigned char *own_record,
    size_t own_record_len,
    const unsigned char *broadcast,
    size_t broadcast_len,
    const unsigned char *recovery_nonce32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(9) SECP256K1_ARG_NONNULL(10) SECP256K1_ARG_NONNULL(12) SECP256K1_ARG_NONNULL(14);

/** Section 7.5, coordinator: one dealer's investigation response, from the
 *  ciphertext vector it received from that dealer. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_dkg_investigation_response(
    const secp256k1_context *ctx,
    unsigned char *out,
    size_t *outlen,
    const secp256k1_confederation_rpd *rpd,
    const unsigned char *session_seed32,
    uint32_t dealer_group_id,
    uint32_t dealer_admin_id,
    const unsigned char *ciphertexts,
    size_t ciphertexts_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(8);

/** Section 7.5, a recipient: judge every dealer's response, concatenated in
 *  RPD role order. Sets fault to COORDINATOR, ROLE with the dealer's index, or
 *  NONE; returns 0 when the responses themselves are malformed. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_dkg_investigate(
    const secp256k1_context *ctx,
    secp256k1_confederation_fault_code *fault,
    uint32_t *fault_index,
    const secp256k1_confederation_rpd *rpd,
    uint32_t group_id,
    uint32_t admin_id,
    const unsigned char *hostseckey32,
    const unsigned char *broadcast,
    size_t broadcast_len,
    const unsigned char *responses,
    size_t responses_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(8) SECP256K1_ARG_NONNULL(10);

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

/** Distributed Option A signing: one signer per device.
 *
 *  The steps secp256k1_confederation_sign calls, callable by each party
 *  (doc/confederation-implementation-plan.md section 3.8; protocol section 8):
 *
 *   1. Every party:      sign_session_init         -> session, D_sign
 *                        (each signer builds D_sign itself and compares the
 *                        coordinator's with sign_session_check)
 *   2. Every signer:     signer_nonce_gen          -> signer state, public nonce
 *   3. Outer coordinator: nonce_transcript_write   -> transcript
 *   4. Every signer:     signer_confirm            -> confirmation signature
 *   5. Outer coordinator: confirmation_certificate_write -> certificate
 *   6. Every signer:     signer_partial            -> member partial (32 bytes)
 *   7. Group coordinator: group_partial_aggregate  -> group partial (36 bytes)
 *   8. Outer coordinator: outer_aggregate          -> BIP 340 signature
 *
 *  The session is public: it holds no secret and is recomputed from its inputs.
 *  The signer state holds a secret nonce. It MUST NOT be copied, serialized,
 *  persisted or restored: doing so can reuse a nonce and reveal the share. It
 *  confirms at most once, is consumed before a partial is computed, and is wiped
 *  on every failure. A restart abandons the attempt; retry with a new session
 *  identifier and fresh randomness. Which selected admin is a group coordinator
 *  is the application's choice. Unreviewed and experimental, like the rest of
 *  this module. */
typedef union secp256k1_confederation_sign_session {
    unsigned char data[4096];
    long double align;
} secp256k1_confederation_sign_session;

typedef union secp256k1_confederation_signer {
    unsigned char data[512];
    long double align;
} secp256k1_confederation_signer;

#define SECP256K1_CONFEDERATION_GROUP_PARTIAL_SIZE 36

/** Build the session and its D_sign from the installed RPD and KSD, the
 *  selection and the tweak sequence (section 8.1). Every signer calls this
 *  itself; d_sign_out receives the canonical encoding, and a short buffer
 *  receives its length. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_sign_session_init(
    const secp256k1_context *ctx,
    secp256k1_confederation_sign_session *out,
    unsigned char *d_sign_out,
    size_t *d_sign_outlen,
    const secp256k1_confederation_rpd *rpd,
    const secp256k1_confederation_ksd *ksd,
    const unsigned char *session_id32,
    const uint32_t *group_ids,
    uint32_t outer_count,
    const uint32_t *inner_counts,
    const uint32_t *admin_ids,
    uint32_t signer_count,
    const unsigned char *tweak_sequence,
    size_t tweak_sequence_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(8) SECP256K1_ARG_NONNULL(10) SECP256K1_ARG_NONNULL(11) SECP256K1_ARG_NONNULL(13);

/** Whether d_sign, as the coordinator sent it, is exactly the D_sign this
 *  session encodes. A signer reveals no nonce until it is. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_sign_session_check(
    const secp256k1_context *ctx,
    const secp256k1_confederation_sign_session *session,
    const secp256k1_confederation_rpd *rpd,
    const secp256k1_confederation_ksd *ksd,
    const unsigned char *d_sign,
    size_t d_sign_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5);

/** The lengths of this session's D_sign, nonce transcript and confirmation
 *  certificate. Each out-parameter may be NULL. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_sign_message_sizes(
    const secp256k1_context *ctx,
    const secp256k1_confederation_sign_session *session,
    size_t *d_sign_len,
    size_t *nonce_transcript_len,
    size_t *certificate_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2);

/** Section 8.2: a fresh signer state and its 66-byte public nonce. out is
 *  overwritten. session_secrand32 MUST be fresh secret randomness, unique to
 *  this call; it is never derived from public data, and it is wiped. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_signer_nonce_gen(
    const secp256k1_context *ctx,
    secp256k1_confederation_signer *out,
    unsigned char *pubnonce66,
    const secp256k1_confederation_sign_session *session,
    const secp256k1_confederation_rpd *rpd,
    const secp256k1_confederation_ksd *ksd,
    const secp256k1_confederation_share *share,
    const unsigned char *d_sign,
    size_t d_sign_len,
    unsigned char *session_secrand32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(8) SECP256K1_ARG_NONNULL(10);

/** Wipe a signer state: on timeout, restart or a superseded attempt. */
SECP256K1_API void secp256k1_confederation_signer_abort(
    const secp256k1_context *ctx,
    secp256k1_confederation_signer *signer
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2);

/** Outer coordinator: the nonce transcript from every selected signer's
 *  66-byte public nonce, in the flattened selection order. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_nonce_transcript_write(
    const secp256k1_context *ctx,
    unsigned char *out,
    size_t *outlen,
    const secp256k1_confederation_sign_session *session,
    const unsigned char *const *pubnonces66
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5);

/** Section 8.3: check the transcript holds this signer's nonce, host-sign the
 *  confirmation hash, and move the state to confirmed. At most once per state;
 *  any failure wipes it. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_signer_confirm(
    const secp256k1_context *ctx,
    secp256k1_confederation_signer *signer,
    unsigned char *confirmation64,
    const secp256k1_confederation_sign_session *session,
    const secp256k1_confederation_rpd *rpd,
    const secp256k1_confederation_ksd *ksd,
    const unsigned char *d_sign,
    size_t d_sign_len,
    const unsigned char *nonce_transcript,
    size_t nonce_transcript_len,
    const unsigned char *message32,
    const unsigned char *hostseckey32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(9) SECP256K1_ARG_NONNULL(11) SECP256K1_ARG_NONNULL(12);

/** Outer coordinator: the confirmation certificate from every selected
 *  signer's 64-byte confirmation, in selection order. It does not verify them;
 *  confirmation_verify does. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_confirmation_certificate_write(
    const secp256k1_context *ctx,
    unsigned char *out,
    size_t *outlen,
    const secp256k1_confederation_sign_session *session,
    const unsigned char *d_sign,
    size_t d_sign_len,
    const unsigned char *nonce_transcript,
    size_t nonce_transcript_len,
    const unsigned char *message32,
    const unsigned char *const *confirmations64
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(9) SECP256K1_ARG_NONNULL(10);

/** Verify a confirmation certificate against the session and its messages. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_confirmation_verify(
    const secp256k1_context *ctx,
    const secp256k1_confederation_sign_session *session,
    const secp256k1_confederation_rpd *rpd,
    const secp256k1_confederation_ksd *ksd,
    const unsigned char *d_sign,
    size_t d_sign_len,
    const unsigned char *nonce_transcript,
    size_t nonce_transcript_len,
    const unsigned char *message32,
    const unsigned char *certificate,
    size_t certificate_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(9) SECP256K1_ARG_NONNULL(10);

/** Section 8.5: the signer's 32-byte member partial, under a valid certificate
 *  for the hash it confirmed. The state is consumed before the partial is
 *  computed and wiped either way. A partial may be cached and resent, never
 *  recomputed. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_signer_partial(
    const secp256k1_context *ctx,
    unsigned char *partial32,
    secp256k1_confederation_signer *signer,
    const secp256k1_confederation_sign_session *session,
    const secp256k1_confederation_rpd *rpd,
    const secp256k1_confederation_ksd *ksd,
    const secp256k1_confederation_share *share,
    const unsigned char *d_sign,
    size_t d_sign_len,
    const unsigned char *nonce_transcript,
    size_t nonce_transcript_len,
    const unsigned char *message32,
    const unsigned char *certificate,
    size_t certificate_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(8) SECP256K1_ARG_NONNULL(10) SECP256K1_ARG_NONNULL(12) SECP256K1_ARG_NONNULL(13);

/** Group coordinator: verify one member partial; selected_index is the
 *  signer's position in the flattened selection. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_member_partial_verify(
    const secp256k1_context *ctx,
    const unsigned char *partial32,
    const secp256k1_confederation_sign_session *session,
    const secp256k1_confederation_rpd *rpd,
    const secp256k1_confederation_ksd *ksd,
    const unsigned char *d_sign,
    size_t d_sign_len,
    const unsigned char *nonce_transcript,
    size_t nonce_transcript_len,
    const unsigned char *message32,
    const unsigned char *certificate,
    size_t certificate_len,
    uint32_t selected_index
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(8) SECP256K1_ARG_NONNULL(10) SECP256K1_ARG_NONNULL(11);

/** Group coordinator: sum one group's member partials, in selection order,
 *  into its 36-byte group partial (u32 group_id || scalar32). Each member
 *  partial is verified first. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_group_partial_aggregate(
    const secp256k1_context *ctx,
    unsigned char *group_partial36,
    const secp256k1_confederation_sign_session *session,
    const secp256k1_confederation_rpd *rpd,
    const secp256k1_confederation_ksd *ksd,
    const unsigned char *d_sign,
    size_t d_sign_len,
    const unsigned char *nonce_transcript,
    size_t nonce_transcript_len,
    const unsigned char *message32,
    const unsigned char *certificate,
    size_t certificate_len,
    uint32_t outer_index,
    const unsigned char *const *partials32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(8) SECP256K1_ARG_NONNULL(10) SECP256K1_ARG_NONNULL(11) SECP256K1_ARG_NONNULL(14);

/** Outer coordinator: verify one group partial; outer_index is the group's
 *  position in the selection. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_group_partial_verify(
    const secp256k1_context *ctx,
    const unsigned char *group_partial36,
    const secp256k1_confederation_sign_session *session,
    const secp256k1_confederation_rpd *rpd,
    const secp256k1_confederation_ksd *ksd,
    const unsigned char *d_sign,
    size_t d_sign_len,
    const unsigned char *nonce_transcript,
    size_t nonce_transcript_len,
    const unsigned char *message32,
    const unsigned char *certificate,
    size_t certificate_len,
    uint32_t outer_index
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(8) SECP256K1_ARG_NONNULL(10) SECP256K1_ARG_NONNULL(11);

/** Outer coordinator: the BIP 340 signature under the tweaked key, from every
 *  group's 36-byte partial concatenated in selection order. It is verified
 *  before it is returned. */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_confederation_outer_aggregate(
    const secp256k1_context *ctx,
    unsigned char *sig64,
    const secp256k1_confederation_sign_session *session,
    const secp256k1_confederation_rpd *rpd,
    const secp256k1_confederation_ksd *ksd,
    const unsigned char *d_sign,
    size_t d_sign_len,
    const unsigned char *nonce_transcript,
    size_t nonce_transcript_len,
    const unsigned char *message32,
    const unsigned char *certificate,
    size_t certificate_len,
    const unsigned char *group_partials36
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(8) SECP256K1_ARG_NONNULL(10) SECP256K1_ARG_NONNULL(11) SECP256K1_ARG_NONNULL(13);

/** Run a complete Option A nested signing attempt in one process, through the
 *  distributed steps above. shares is an array of role-count opaque shares and
 *  hostseckeys32 the corresponding host secrets. group_ids and inner_counts
 *  select outer groups; admin_ids is the flattened, canonically ordered
 *  selection. tweak_sequence is the exact section 8 encoding (four zero bytes
 *  for no tweaks). message32 is exactly 32 bytes. nonce_secrands32 holds one
 *  fresh 32-byte secret per selected signer, in selection order; it MUST NOT be
 *  derived from public data such as the session identifier, and it is wiped.
 *  Network attempt records, timeout handling, and coordinator aggregation are
 *  the application's job. */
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
    const unsigned char *message32,
    unsigned char *nonce_secrands32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(8) SECP256K1_ARG_NONNULL(10) SECP256K1_ARG_NONNULL(11) SECP256K1_ARG_NONNULL(13) SECP256K1_ARG_NONNULL(15) SECP256K1_ARG_NONNULL(16);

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
