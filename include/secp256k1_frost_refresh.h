#ifndef SECP256K1_FROST_REFRESH_H
#define SECP256K1_FROST_REFRESH_H

#include "secp256k1.h"
#include "secp256k1_chilldkg.h"

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>

/** This module implements a proactive share refresh for FROST threshold keys
 *  made by ChillDKG (the chilldkg module): every recipient is given a new
 *  secret share of the SAME threshold key, on a new polynomial, so that
 *  shares from before the refresh no longer combine with shares from after it.
 *
 *  **This module is experimental.** Do not use it in production. It has no BIP
 *  and no independent review. See src/modules/frost_refresh/frost_refresh.md.
 *
 *  The protocol is ChillDKG's EncPedPop and CertEq with the constant term
 *  removed. Every recipient deals a random polynomial delta_i of degree t-1
 *  with delta_i(0) = 0, commits to its t-1 non-constant coefficients, and
 *  encrypts delta_i(x_j) to every recipient j's host public key. Each
 *  recipient adds the sum of what it was dealt to its share; every public
 *  share, including those of participants who are not recipients, moves by
 *  the matching evaluation of the summed commitments. The threshold public key
 *  does not move, because no constant term was dealt.
 *
 *  Participants are identified as in the chilldkg and frost modules: by their
 *  index 0..n-1 in the ChillDKG participant order, participant i sitting at
 *  x = i + 1. The host keys are the ChillDKG host keys, in that order.
 *
 *  A participant that is not a recipient ("withheld") is dealt nothing. Its
 *  public share still moves, so the new public-share table is complete, but it
 *  learns no share of the new polynomial: the share it holds belongs to the
 *  old one. Withholding a participant is how it is removed from signing, and a
 *  later repair (the frost_enrollment module, at its own identifier) is how it
 *  is brought back.
 *
 *  What a refresh does NOT do: make an old share useless on its own. t shares
 *  from before the refresh still reconstruct the key. A refresh protects
 *  against an adversary holding fewer than t shares of any one generation,
 *  which requires every participant to delete its old share. The ChillDKG
 *  share of each participant can also always be recovered from its host
 *  secret key and the ChillDKG recovery data.
 *
 *  Faults are reported with the chilldkg module's secp256k1_chilldkg_fault.
 *  A fault_index is a position in the RECIPIENT list, not a participant
 *  identifier, except where documented otherwise.
 */

/** The maximum number of participants, the same as ChillDKG's. */
#define SECP256K1_FROST_REFRESH_MAX_PARTICIPANTS SECP256K1_CHILLDKG_MAX_PARTICIPANTS

/** Opaque data structure holding validated refresh session parameters.
 *
 *  The exact representation is not guaranteed to be portable between
 *  different platforms or versions. It contains no secrets and can be copied.
 *  Create it with secp256k1_frost_refresh_params_init or
 *  secp256k1_frost_refresh_params_parse.
 */
typedef struct secp256k1_frost_refresh_params {
    unsigned char data[9148];
} secp256k1_frost_refresh_params;

/** Validate and store the parameters of one refresh session.
 *
 *  Every party to a session must call this with identical arguments. All of
 *  them are bound into the session's parameters hash, so a party that
 *  disagrees on any of them gets no refresh rather than a weaker one.
 *
 *  Returns: 1 if the parameters are valid, 0 otherwise
 *  Args:            ctx: pointer to a context object
 *  Out:          params: pointer to the parameters to initialize
 *  In:      thresh_pk33: the threshold public key (33 bytes, compressed)
 *         hostpubkeys33: the n ChillDKG host public keys, in participant
 *                        order (33 bytes each). Must be distinct and valid.
 *           pubshares33: the n public shares of the generation being
 *                        refreshed, in participant order (33 bytes each).
 *                        This table must come from authenticated group
 *                        state: the module cannot check it against anything.
 *        n_participants: n, at most SECP256K1_FROST_REFRESH_MAX_PARTICIPANTS
 *             threshold: t, at least 2 and at most n
 *            generation: the generation being refreshed (0 for ChillDKG's
 *                        output). Bound into the hash, so one session's
 *                        messages cannot be replayed into another generation.
 *         recipient_ids: the identifiers of the recipients, strictly
 *                        ascending, each less than n
 *          n_recipients: how many there are, at least t
 *           refresh_id32: 32 bytes naming exactly one session, chosen fresh by
 *                        whoever proposes it. Need not be secret.
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_frost_refresh_params_init(
    const secp256k1_context *ctx,
    secp256k1_frost_refresh_params *params,
    const unsigned char *thresh_pk33,
    const unsigned char *hostpubkeys33,
    const unsigned char *pubshares33,
    size_t n_participants,
    uint32_t threshold,
    uint32_t generation,
    const uint32_t *recipient_ids,
    size_t n_recipients,
    const unsigned char *refresh_id32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4)
  SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(9) SECP256K1_ARG_NONNULL(11);

/** The 32-byte parameters hash of a session: a tagged hash of the serialized
 *  parameters (see secp256k1_frost_refresh_params_serialize).
 *
 *  Returns: 1 always (0 only on an invalid params object)
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_frost_refresh_params_hash(
    const secp256k1_context *ctx,
    unsigned char *hash32,
    const secp256k1_frost_refresh_params *params
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3);

/** Message and data lengths. n_recipients and threshold must be valid for a
 *  session (as checked by secp256k1_frost_refresh_params_init). */
SECP256K1_API size_t secp256k1_frost_refresh_params_serialized_len(size_t n_participants, size_t n_recipients);
SECP256K1_API size_t secp256k1_frost_refresh_participant_msg1_len(size_t n_recipients, uint32_t threshold);
SECP256K1_API size_t secp256k1_frost_refresh_coordinator_msg1_len(size_t n_recipients, uint32_t threshold);
SECP256K1_API size_t secp256k1_frost_refresh_participant_msg2_len(void);
SECP256K1_API size_t secp256k1_frost_refresh_coordinator_msg2_len(size_t n_recipients);
SECP256K1_API size_t secp256k1_frost_refresh_recovery_data_len(size_t n_participants, size_t n_recipients, uint32_t threshold);

/** Round 1: a recipient deals its zero-constant polynomial.
 *
 *  Produces pmsg1 = commitments (33*(t-1)) || pubnonce (33) || one encrypted
 *  evaluation per recipient (32 * n_recipients). Contains no secrets in the
 *  clear and is sent to the coordinator.
 *
 *  random32 MUST be fresh randomness for every call. Reusing it with the same
 *  parameters reuses the encryption nonce. All-zero randomness is rejected.
 *
 *  Returns: 1 on success, 0 on invalid input
 *  Args:            ctx: pointer to a context object
 *  Out:           pmsg1: participant_msg1_len bytes
 *  In:     hostseckey32: this participant's host secret key
 *                params: the session parameters
 *        participant_id: this participant's identifier, which must be a
 *                        recipient and match the host secret key
 *              random32: 32 bytes of fresh randomness
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_frost_refresh_participant_step1(
    const secp256k1_context *ctx,
    unsigned char *pmsg1,
    const unsigned char *hostseckey32,
    const secp256k1_frost_refresh_params *params,
    uint32_t participant_id,
    const unsigned char *random32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4)
  SECP256K1_ARG_NONNULL(6);

/** The coordinator sums every recipient's round-1 message.
 *
 *  Produces cmsg1 = summed commitments (33*(t-1)) || every pubnonce
 *  (33 * n_recipients) || summed ciphertext per recipient (32 * n_recipients),
 *  broadcast to every recipient.
 *
 *  Returns: SECP256K1_CHILLDKG_OK, SECP256K1_CHILLDKG_FAULTY_PARTICIPANT (with
 *           the recipient position in fault_index) for a malformed message,
 *           or SECP256K1_CHILLDKG_INVALID_INPUT
 *  In:   pmsgs1: n_recipients pointers to round-1 messages, in recipient order
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT secp256k1_chilldkg_fault secp256k1_frost_refresh_coordinator_step1(
    const secp256k1_context *ctx,
    unsigned char *cmsg1,
    uint32_t *fault_index,
    const unsigned char *const *pmsgs1,
    const secp256k1_frost_refresh_params *params
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4)
  SECP256K1_ARG_NONNULL(5);

/** Round 2: a recipient decrypts and checks what it was dealt, computes its new
 *  share and the new public-share table, and confirms the transcript.
 *
 *  The caller MUST store new_secshare32 and new_pubshares33 durably before
 *  sending sig64: the signature tells every other recipient that this one
 *  holds the new generation, and the certificate made of all of them is what
 *  lets the group move to it. It MUST NOT sign with the new share before the
 *  certificate verifies (secp256k1_frost_refresh_participant_finalize).
 *
 *  Returns: SECP256K1_CHILLDKG_OK;
 *           SECP256K1_CHILLDKG_FAULTY_COORDINATOR for a malformed cmsg1;
 *           SECP256K1_CHILLDKG_FAULTY_PARTICIPANT_OR_COORDINATOR (recipient
 *           position in fault_index) for an invalid pubnonce;
 *           SECP256K1_CHILLDKG_UNKNOWN_FAULTY_PARTICIPANT_OR_COORDINATOR when
 *           what was dealt does not match the commitments (this module has no
 *           investigation procedure, so the session must be abandoned);
 *           SECP256K1_CHILLDKG_INVALID_INPUT when the host key, the share or the
 *           identifier does not match the parameters.
 *  Out: new_secshare32: the new secret share (32 bytes)
 *      new_pubshares33: the n new public shares (33*n bytes), every
 *                       participant's, withheld ones included
 *                sig64: this recipient's CertEq signature, sent to the
 *                       coordinator (pmsg2)
 *  In:     secshare32: this participant's share of the generation being
 *                      refreshed, which must match its public share
 *           aux_rand32: 32 bytes of auxiliary randomness for the signature
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT secp256k1_chilldkg_fault secp256k1_frost_refresh_participant_step2(
    const secp256k1_context *ctx,
    unsigned char *new_secshare32,
    unsigned char *new_pubshares33,
    unsigned char *sig64,
    uint32_t *fault_index,
    const unsigned char *hostseckey32,
    const unsigned char *secshare32,
    const secp256k1_frost_refresh_params *params,
    uint32_t participant_id,
    const unsigned char *cmsg1,
    const unsigned char *aux_rand32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4)
  SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(7) SECP256K1_ARG_NONNULL(8)
  SECP256K1_ARG_NONNULL(10) SECP256K1_ARG_NONNULL(11);

/** The coordinator verifies every recipient's confirmation and assembles the
 *  certificate, cmsg2 = the CertEq signatures in recipient order.
 *
 *  Returns: SECP256K1_CHILLDKG_OK, or SECP256K1_CHILLDKG_FAULTY_PARTICIPANT
 *           with the recipient position of an invalid signature
 *  In:   pmsgs2: n_recipients pointers to 64-byte signatures, in recipient order
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT secp256k1_chilldkg_fault secp256k1_frost_refresh_coordinator_finalize(
    const secp256k1_context *ctx,
    unsigned char *cmsg2,
    uint32_t *fault_index,
    const secp256k1_frost_refresh_params *params,
    const unsigned char *cmsg1,
    const unsigned char *const *pmsgs2
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4)
  SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6);

/** Anyone verifies the certificate, and with it that every recipient stored
 *  the new generation. On success writes the recovery data: the serialized
 *  parameters, cmsg1 and cmsg2. It contains no secret in the clear.
 *
 *  Returns: SECP256K1_CHILLDKG_OK, or
 *           SECP256K1_CHILLDKG_FAULTY_PARTICIPANT_OR_COORDINATOR with the
 *           recipient position of the first invalid signature
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT secp256k1_chilldkg_fault secp256k1_frost_refresh_participant_finalize(
    const secp256k1_context *ctx,
    unsigned char *recovery,
    uint32_t *fault_index,
    const secp256k1_frost_refresh_params *params,
    const unsigned char *cmsg1,
    const unsigned char *cmsg2
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4)
  SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6);

/** A recipient recomputes its new share from the recovery data, its host
 *  secret key and its share of the generation that was refreshed.
 *
 *  Chaining this from the ChillDKG share (secp256k1_chilldkg_participant_recover)
 *  through every refresh rebuilds any generation from the host secret key.
 *
 *  Returns: SECP256K1_CHILLDKG_OK, or SECP256K1_CHILLDKG_INVALID_INPUT for
 *           malformed or uncertified recovery data, a host key that is not a
 *           recipient's, or a share that does not match its public share.
 *  Out: participant_id: the identifier the host key holds
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT secp256k1_chilldkg_fault secp256k1_frost_refresh_participant_recover(
    const secp256k1_context *ctx,
    unsigned char *new_secshare32,
    unsigned char *new_pubshares33,
    uint32_t *participant_id,
    const unsigned char *hostseckey32,
    const unsigned char *secshare32,
    const unsigned char *recovery,
    size_t recovery_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4)
  SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6) SECP256K1_ARG_NONNULL(7);

/** Anyone recovers the session parameters and the new public-share table from
 *  recovery data, after verifying its certificate. This is how a withheld
 *  participant, or a device that took no part, learns the new table.
 *
 *  Returns: SECP256K1_CHILLDKG_OK, or SECP256K1_CHILLDKG_INVALID_INPUT for
 *           malformed or uncertified recovery data.
 *  Out:          params: the session parameters (may be NULL)
 *       new_pubshares33: the n new public shares (33*n bytes)
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT secp256k1_chilldkg_fault secp256k1_frost_refresh_public_recover(
    const secp256k1_context *ctx,
    secp256k1_frost_refresh_params *params,
    unsigned char *new_pubshares33,
    const unsigned char *recovery,
    size_t recovery_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4);

/** Serialize parameters: u32be(n) || u32be(t) || u32be(generation) ||
 *  thresh_pk33 || hostpubkeys33 (n) || pubshares33 (n) || u32be(r) ||
 *  recipient ids u32be (r) || refresh_id32.
 *
 *  Returns: 1 on success, 0 on an invalid params object
 *  Out: out: params_serialized_len bytes
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_frost_refresh_params_serialize(
    const secp256k1_context *ctx,
    unsigned char *out,
    const secp256k1_frost_refresh_params *params
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3);

/** Parse parameters serialized by secp256k1_frost_refresh_params_serialize,
 *  validating them exactly as secp256k1_frost_refresh_params_init does.
 *
 *  Returns: 1 if in is exactly one valid serialization, 0 otherwise
 *  Out: params: the parsed parameters
 *  In:      in: the serialization
 *       in_len: its length
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_frost_refresh_params_parse(
    const secp256k1_context *ctx,
    secp256k1_frost_refresh_params *params,
    const unsigned char *in,
    size_t in_len
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3);

#ifdef __cplusplus
}
#endif

#endif /* SECP256K1_FROST_REFRESH_H */
