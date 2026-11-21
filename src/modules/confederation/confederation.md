# Confederation module

The confederation module implements nested `T`-of-`N` groups, each with its own
`t_g`-of-`n_g` threshold policy. It is experimental research code. It is not
audited, has no stable API, and must not be used in production or to protect
value. Independent implementation review is required before experimental
release.

The protocol candidate is in `doc/confederation-protocol.md`; the design
rationale is in `doc/nested-dkg.md`. Review status and security limitations are
in `security.md` and `doc/confederation-review.md`.

## Public API

Include `secp256k1_confederation.h`. The public interface has 30 functions in
these groups:

- RPD and KSD parsing, canonical serialization, validation, and hashing;
- transition parsing, validation, hashing, successor checks, and conflict
  detection;
- entity-overlap access analysis;
- opaque-share wrapping, validation, and rebinding;
- authenticated RecoveryPackage issue, open, parse, and serialization;
- `secp256k1_confederation_dkg_work_size` and
  `secp256k1_confederation_dkg`, which run the complete initial nested DKG in
  one process using caller-provided scratch space;
- `secp256k1_confederation_sign`, which runs one complete Option A nested
  signing attempt in one process;
- `secp256k1_confederation_ksd_pubkey_get`, which returns the supergroup key as
  an even-Y x-only public key.

The high-level DKG and signing calls execute the real dealer, coordinator,
recipient, confirmation, partial-signature, certificate, and recovery steps.
They do not provide network transport, timers, persistent attempt ledgers, or
consensus. Applications must implement those concerns and must not treat a
one-process call as a distributed-protocol deployment.

The initial DKG is also exposed step by step, one role per device
(`secp256k1_confederation_dkg_participant_step1` and the functions beside it in
the public header; implementation plan section 3.8). The steps are stateless: a
role recomputes a step from what it stored. Every role derives the KSD and the
genesis transition itself before authorizing, and acknowledges only after
verifying every authorization; the application must durably store what
protocol section 7.6 step 3 lists before that acknowledgment. The one-process
`secp256k1_confederation_dkg` is these steps called in order, and
`examples/confederation_distributed.c` runs them with nothing but bytes between
roles.

Option A signing is exposed the same way
(`secp256k1_confederation_sign_session_init` and the functions after it). The
session is public and recomputable. The signer state carries the secret nonce:
it must not be copied, serialized or restored, confirms at most once, is
consumed before a partial is computed, and is wiped on every failure, so a
restart abandons the attempt. Nonce generation takes fresh caller randomness,
and so does the one-process `secp256k1_confederation_sign`.

The lower-level round-step state machines for enrollment, refresh, masking, and
resharing are internal at present. There is no public lifecycle orchestration
API. The high-level signing API accepts only an already installed RPD/KSD pair
and opaque shares, and requires the selected signers' host secrets for the
confirmation round and one fresh secret per signer for the nonces.

## Implemented protocol behavior

- Initial nested joint-Feldman DKG with host-signed dealer records, summed
  ciphertexts, recipient verification, investigation, genesis certification,
  and RecoveryPackages.
- Option A signing with canonical nested nonce transcripts, mandatory
  confirmation certificates, inner and outer Lagrange products, member and group
  verification, and an ordinary BIP340 signature under the supergroup key.
  Session-scoped tweak accumulators leave base shares and descriptors unchanged.
- Inner-admin enrollment and repair using the reduced FROST enrollment protocol,
  signed requests, consent quorums, and certified target finalization.
- Group-local zero-constant refresh that preserves `y_g` and the outer key while
  incrementing only the relevant group epoch and the configuration sequence.
- Full additive masking, signed delta rows, matrix confirmation, masked dealing,
  and outer-group enrollment with certified new shares.
- General nested resharing with fresh host-rotation evidence, outer and inner
  polynomial replacement, roster changes, group removal, and threshold changes.

The example in `examples/confederation.c` performs a real DKG and then signs
with two admins from group A and two from group B while group C is offline. It
verifies the result as an ordinary BIP340 signature and opens a recovery
package. `examples/confederation_lifecycle.c` is a separate internal-only target
that executes the enrollment and repair, group refresh, full-masked outer
enrollment, and general resharing drivers. It includes the implementation tests
directly because those round steps have no public orchestration API; applications
must not copy that inclusion pattern. Both examples use deterministic sample
secrets that are public and intentionally unsafe for deployment.

## Required application rules

- Persist accepted `(config_seq, RPD hash, KSD hash)` state and reject stale or
  conflicting successors. Certificates do not provide canonical consensus.
- Verify real-world entity attestation and cross-group independence. Unique host
  keys do not establish distinct people.
- Persist required attempt and abandonment records and apply the protocol's
  roster-history rules before authorizing enrollment, rebuild, or resharing.
- Keep secret nonce state volatile. Never serialize, copy, back up, or restore
  it. Start each attempt with a fresh session identifier and fresh nonces, and
  erase live nonce state on timeout, abort, restart, or transition.
- Persist acknowledged shares and recovery data. Do not erase them because of
  timeout or a later genesis. Erase superseded material only as the proactive
  security policy permits.
- Use opaque objects only within the same library build. Do not copy secret
  nonce objects or expose raw leaf shares to stock FROST signing functions.
- Provide fresh cryptographically secure randomness for DKG, signing, and
  recovery. Context separation does not replace fresh randomness.

RecoveryPackage encryption is a non-standard candidate. A host-key compromise
exposes that role's shares in every epoch in which the key was registered.
Host-key rotation does not heal an already exposed key.

## Deferred or excluded behavior

- No independent implementation review is complete. Full masking as changed
  also lacks independent protocol review. Findings F-24, F-25, F-30, F-35,
  F-37, and F-38 remain open as documented in `security.md`.
- Full nested zero-secret refresh (operation 7) is not implemented.
- Triangular masking is not implemented.
- Robust Byzantine dealer exclusion, guaranteed termination, canonical
  consensus, and real-world identity verification are out of scope.
- Standalone signing under a group's `Y_g` is outside the protocol.

## Verification

CMake and Autotools builds cover verified and no-verify tests, the public
example, parser fuzzing, ASan/UBSan, MemorySanitizer, and Valgrind checks. CI
also runs the DKG/signing benchmark. The current implementation has 505 CMake
tests and 13 Autotools test groups passing.

A dedicated configuration with ChillDKG and Prefractal enabled tests three
independent 2-of-3 ChillDKG groups in one MuSig2 session. It produces and
verifies one Prefractal partial per group, then verifies the all-of-three BIP340
signature without a plain cosigner. Confederation remains disabled in that
configuration and does not acquire a dependency on either module.

`tools/test_vectors_confederation_generate.py` provides an independent stdlib
algebraic model and fixed DKG/signing vectors. The C tests compare complete DKG
artifacts and A-and-B signatures byte-for-byte. The masking and resharing tests
use independently constructed C checks rather than the known model limitations
in F-30.

`tools/confederation_coalition_check.py` enumerates all 4,096 role coalitions in
its documented A/B/C/D example. This is an honest-but-curious linear-algebra
regression model, not a security proof.
