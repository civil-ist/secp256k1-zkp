Notes on the frost_enrollment module API
========================================

This module adds and repairs FROST participants without rerunning key
generation. Enrollment turns a `(t, n)` group into a `(t, n+1)` group; repair
reproduces the share at an existing participant identifier. Both preserve the
group public key, threshold, joint polynomial and every existing share.

Two explicitly separated protocol versions are available:

- The original entry points implement the full enrollment RTS from Section
  4.1.1 of "A Survey and Refinement of Repairable Threshold Schemes"
  (https://eprint.iacr.org/2017/1155.pdf). Their proof of concept is
  https://github.com/siv2r/frost-enrollment.
- The `reduced_` entry points implement the reduced enrollment RTS from
  Section 4.1.3 of that survey, linked from
  https://gist.github.com/nickfarrow/64c2e65191cde6a1a47bbd4572bf8cf8.
  They use a triangular share matrix, fresh session identifiers, separate hash
  domains and mandatory target-side verification.

The full and reduced protocols MUST NOT be mixed within a run. They have
incompatible message graphs and tagged-hash encodings. The example in
`examples/frost_enrollment.c` uses reduced enrollment.

For optional future distributed-integration lessons from Kyber, see
`src/modules/frost_enrollment/kyber-future.md`. That design note does not change
the current protocol or API.

Unlike the frost module, which tracks BIP 445, these protocols have no BIP.
Their tagged hashes and parameter serializations are this module's own and are
pinned by `src/modules/frost_enrollment/vectors.h`.

**This module is experimental.** Do not use it in production. The API is not
stable. In particular, the generalized `u > t` reduced protocol follows the
same triangular construction as the paper's `u = t` protocol, but its
generalized coalition argument still requires independent review.

Common parameters and modes
===========================

Identifiers follow the frost module: participant `id` is a `uint32` in
`0..n-1` and sits at polynomial x-coordinate `id+1`. The target uses `new_id`:

- enrollment: `new_id == n_participants`, so the resulting group has n+1
  participants and n must be below `SECP256K1_FROST_MAX_PARTICIPANTS`;
- repair: `new_id < n_participants`, so n is unchanged and may equal the
  maximum.

A run has u helpers, with `2 <= threshold <= u`. Helpers are unique existing
participants and the target cannot be a helper. Enrollment permits u <= n;
repair permits at most n-1 helpers. Any helper set of sufficient size produces
the same target share.

Write `f` for the joint polynomial of degree at most t-1 and `s_i = f(i+1)` for
participant i's secret share. For helpers `h_0, ..., h_(u-1)`, numerically
sorted, helper i's public Lagrange coefficient at the target is

    lambda_i = product_{k != i} (new_id-h_k)/(h_i-h_k) mod q

where q is the secp256k1 group order. The +1 in x-coordinates cancels in each
difference. Correctness follows from

    f(new_id+1) = sum_i lambda_i*s_i.

The protocol computes this sum without sending an unmasked `lambda_i*s_i` to
the target, which could otherwise multiply by `lambda_i^-1` and recover helper
i's share.

Arrays of length u are aligned with the caller's own `ids` array. The full
protocol's parameters hash and both reduced hashes sort identifiers before
hashing, so array order does not affect session agreement. Reduced routing is
also based on numeric identifiers, not array positions. This lets every helper
use a different array order as long as the caller maps messages by sender and
recipient identifier.

Reduced enrollment (version 2)
==============================

Round 1.1: generate a triangular row
------------------------------------

Each helper calls `secp256k1_frost_enrollment_reduced_shares_gen`. It computes

    v_i = lambda_i * secshare_i.

For every `j > i`, it derives a random masking scalar `delta_(j,i)`. Entries
with `j < i` are structurally zero and have no message. The helper retains the
diagonal remainder

    delta_(i,i) = v_i - sum_{j=i+1}^{u-1} delta_(j,i) mod q.

It sends `delta_(j,i)` to helper `h_j` only when `j > i`, together with the
parameters hash, sender identifier and recipient identifier. These values are
secret and require a confidential, authenticated channel.

The output buffer remains u*32 bytes aligned with the caller's `ids` order.
Entries for smaller identifiers are zero, the own entry is retained, and
entries for larger identifiers are sent. Zero is NOT a routing marker: numeric
sender and recipient identifiers determine whether a matrix cell has a
message.

Round 1.2: aggregate a column
-----------------------------

Helper `h_j` calls `secp256k1_frost_enrollment_reduced_share_agg` with its own
retained entry and the entries received from helpers `h_i`, `i < j`. It checks
each lower-ranked helper's parameters hash against its own recomputation. The
own and higher-ranked hash slots are ignored; higher-ranked share entries must
be zero. It computes

    sigma_j = sum_{i=0}^{j} delta_(j,i) mod q

and sends `sigma_j`, its identifier and its parameters hash to the target over
a confidential, authenticated channel.

A parameters-hash mismatch, an invalid scalar or a nonzero structurally omitted
entry aborts aggregation and can be attributed to the corresponding helper.

Round 2: reconstruct and verify
-------------------------------

The target collects exactly one sigma and parameters hash from every expected
helper and calls `secp256k1_frost_enrollment_reduced_secshare_gen`. The function
recomputes the session-bound parameters hash, checks EVERY received hash, and
computes

    new_secshare = sum_j sigma_j = f(new_id+1).

It rejects invalid scalar encodings and a zero result. Success additionally
requires

    new_secshare*G == expected_pubshare.

The expected public share is mandatory in the reduced API. Unlike the original
full-enrollment API, there is no successful unchecked target path. The target
must use a signing-capable context, and the output is wiped on failure.

Communication complexity
------------------------

The triangular exchange sends u(u-1)/2 helper-to-helper deltas and u sigmas,
for u(u+1)/2 secret values in total. At u = t this matches Section 4.1.3's
optimal reduced-enrollment communication complexity. The full protocol sends
u(u-1) helper-to-helper values and u sigmas, or u^2 in total.

Session identifiers and message agreement
-----------------------------------------

The target generates a fresh 32-byte `session_id` for each enrollment or repair
request. It is public but must not be reused to identify an unrelated request.
Every helper must authorize and use the exact tuple

    (session_id, threshold public key, n, t, new_id, helper set).

The reduced parameters hash binds all of these values and the reduced protocol
domain. It prevents mixing full and reduced messages, groups, operations,
helper sets and sessions. Fresh session identifiers also provide domain
separation between repeated runs at the same target. They do not replace fresh
per-helper randomness.

Each delta envelope names its sender and recipient; each sigma envelope names
its sender. The caller must reject duplicates, missing contributions, wrong
recipients and messages outside the authorized session. The library operates
on bytes and does not provide networking or a transport state machine.

Full enrollment (version 1)
===========================

The original functions implement the full share-exchange matrix:

1. `secp256k1_frost_enrollment_shares_gen`: helper i splits
   `v_i = lambda_i*secshare_i` into u values `delta_(j,i)`, keeps its own and
   sends one to every other helper.
2. `secp256k1_frost_enrollment_share_agg`: helper j checks every received
   parameters hash and computes `sigma_j = sum_i delta_(j,i)`, including its
   retained entry.
3. `secp256k1_frost_enrollment_secshare_gen`: the target sums all u sigmas.

The full target API retains its historical optional parameters-hash and
public-share checks. They should both be enabled. Passing
`expected_pubshare = NULL` can return a well-formed but incorrect secret share
if a sigma is corrupted. New integrations should use the reduced API, where
this check is mandatory.

In `share_agg`, `all_shares32` reads the caller's own slot, while
`received_params_hashes32` does not. The own hash is always recomputed rather
than copied from an input buffer.

Public-share and commitment verification
========================================

Interpolating authenticated public shares
-----------------------------------------

`secp256k1_frost_enrollment_pubshare_derive` computes

    P_new = sum_i lambda_i*P_i

from the helpers' public shares. It works with both protocol versions and in
both enrollment and repair modes. A repaired participant's derived public share
equals its original public share.

Evaluating an aggregate VSS commitment
--------------------------------------

`secp256k1_frost_enrollment_pubshare_derive_from_commitments` implements the
commitment-polynomial route discussed in the gist. For aggregate commitments
`C[k]` to the coefficient of x^k, it computes

    P_new = sum_{k=0}^{t-1} (new_id+1)^k*C[k]

and checks `C[0] == threshold_public_key`. Input is t*33 bytes in ascending
coefficient order. Ordinary entries use compressed public-key encoding; 33 zero
bytes encode infinity for a zero coefficient. Invalid points, a mismatched
constant commitment and an infinity result are rejected.

The aggregate commitment is the coefficient-wise sum of the original DKG
dealers' commitments. The enrollment module does not require ChillDKG and does
not add a build dependency on it.

Authentication must not be circular
-----------------------------------

Neither public-share interpolation nor commitment evaluation authenticates its
inputs. Colluding helpers can construct a different polynomial with the same
constant-term public key and present internally consistent public shares or
commitments. Therefore the target MUST authenticate the group descriptor
independently of the enrollment messages.

The required public-share flow is:

1. Authenticate the threshold public key and group metadata independently.
2. Validate the public-share table with
   `secp256k1_frost_threshold_info_validate`, or authenticate the aggregate
   commitment polynomial through the group's existing configuration mechanism.
3. Derive the expected target public share.
4. Run target reconstruction with that expected share and the same
   authenticated threshold key.

A corrupted delta or sigma can be detected by the final public-share check, but
it cannot be attributed to a particular helper. The module does not claim
identifiable malicious fault tolerance or robust completion.

Finalizing enrollment and repair
================================

After successful enrollment, every existing participant and the target must:

1. obtain the same derived `new_pubshare` through authenticated group metadata;
2. append it at `new_id`;
3. increment n to n+1; and
4. validate the extended table with
   `secp256k1_frost_threshold_info_validate` before signing.

Non-helper participants need this update too. Participants using different n
or public-share tables cannot reliably sign together. Transport,
authorization, consensus and atomic persistent state updates remain application
responsibilities. The example demonstrates the library-side validation and
bookkeeping.

Repair leaves n and the public-share table unchanged. It recreates the original
secret share byte for byte; it does not rotate or revoke a copied share.
Enrollment and repair are not proactive refresh, signer removal or threshold
change protocols.

Transport, authorization and privacy
====================================

All deltas and sigmas are additive shares of real secret shares and MUST use
confidential, authenticated channels. Parameters hashes, identifiers and public
group metadata are public, but their session and provenance checks are still
required.

Authenticated transport establishes who sent a message, not whether that
request should be approved. Any party that convinces t helpers to participate
receives a valid share. In repair mode this is an existing participant's actual
share. Helpers MUST authorize the exact session, group, helper set, operation
and target out of band before generating shares.

The enrollment RTS privacy argument considers coalitions of fewer than t
participants executing the protocol honestly. The public checks add correctness
detection but do not provide a general malicious-secure complaint or recovery
protocol.

Randomness
==========

Each helper supplies fresh uniform 32-byte session randomness to every full or
reduced `shares_gen` call. Reusing it can leak share information. The function
wipes the seed on success and on every failure path that enters its body.

The derived randomness is masked with the helper's secret share as defense in
depth against a weak random source. The parameters hash is included in every
mask derivation; reduced masks additionally depend on the session identifier
through that hash. Mask derivation uses the recipient identifier rather than
its array position.

Threshold must be at least 2
============================

The frost module accepts threshold 1, but enrollment rejects it. A one-helper
additive split would be degenerate: the target could receive the unsplit
weighted share, which at threshold 1 is the group secret. Requiring t >= 2
forces u >= 2 and avoids that degenerate protocol.

Frozen encodings and vectors
============================

The full protocol uses

    params_hash = TH("FROST enrollment/params_hash",
                     cbytes(thresh_pk) || ser32(n) || ser32(t) ||
                     ser32(new_id) || ser32(u) || ser32(sorted_ids...))

    rand = TH("FROST enrollment/share_split", session_secrand32)
           XOR secshare32

    delta_recipient = Scalar.from_bytes_wrapping(
        TH("FROST enrollment/share_split",
           rand || params_hash || ser32(my_id) || ser32(recipient_id))).

The reduced protocol uses separate domains:

    reduced_hash = TH("FROST enrollment/reduced/params_hash",
                      cbytes(thresh_pk) || ser32(n) || ser32(t) ||
                      ser32(new_id) || ser32(u) || ser32(sorted_ids...) ||
                      session_id32)

    reduced_rand = TH("FROST enrollment/reduced/share_split",
                      session_secrand32) XOR secshare32

    delta_recipient = Scalar.from_bytes_wrapping(
        TH("FROST enrollment/reduced/share_split",
           reduced_rand || reduced_hash || ser32(my_id) ||
           ser32(recipient_id))), only for recipient_id > my_id.

Reduced entries for smaller recipient identifiers are zero and are not derived
or sent. `ser32` is big-endian, `cbytes` is 33-byte compressed public-key
encoding, and wrapping reduces modulo the group order. The statistical distance
from uniform is about 2^-128.

`tools/test_vectors_frost_enrollment_generate.py` independently reimplements
the arithmetic in stdlib-only Python and emits both full and reduced regression
cases. These pin tags, serialization, session binding, matrices and identifier
conventions. They are not published interoperability vectors: the reference
proofs of concept do not provide deterministic MPC transcripts. Algebraic
invariants, signing tests, fault injection and randomized tests in
`tests_impl.h` provide the correctness coverage.

Constant time and failure hygiene
=================================

Secret arithmetic uses constant-time scalar operations. Branches based on
identifiers, counts, public hashes and public validity results do not depend on
secret values. Secret intermediates and consumed randomness are cleared before
return, and secret outputs are zeroed on failure. `src/ctime_tests.c` exercises
both full and reduced rounds under Valgrind.

The variable-length `shares32_out` buffer is the one exception to blanket output
zeroing. If the parameter tuple is rejected before its u*32 extent can be
validated, it is left untouched. Once validation succeeds, later failures zero
that buffer. Fixed-size outputs are zeroed on failure.
