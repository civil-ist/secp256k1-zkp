# Confederation security claims and review status

**Status: M0 candidate artifacts and the remediated M1 implementation are
complete, and the M1 remediation has been re-reviewed and accepted with
limitations; M0's independent-review exit gate remains open.** The protocol
candidate in
`doc/confederation-protocol.md` and this claims document are research artifacts.
The C implementation is limited to build scaffolding, descriptors, transitions,
access analysis, opaque shares, and recovery envelopes. It contains no DKG,
signing, enrollment, refresh, or resharing implementation, no audited security
proof, and no production readiness claim.

An implementation review of the M1 code at commit `c0a54e3b` is recorded in
`doc/confederation-review.md` section 8. Its decision was **changes required**.
The re-review at commit `1bc51f05`, in section 10 of that document, closes 14
of its 16 findings and changes the decision to **accepted with limitations**.
The transition validator now enforces the quorum and continuity rules and may
gate installation of a descriptor in experimental use, under the limitations
in section 6.1 below. Finding F-06 is still open, F-14 is closed in part, and
five new Low findings (F-17 to F-21) are recorded. The re-review accepts one M0
scope, transitions and recovery, with limitations. The release owner accepted
that decision on 2026-11-21 (review package section 11.1). The other four M0
scopes are unreviewed, so M0 has not exited.

This document separates expected algebraic properties from security claims that
still require proof and review. Passing tests must not be used to upgrade these
statements.

## 1. Security model and assets

Assets are:

- the supergroup secret `x` and every group secret `y_g`;
- every role's leaf share and host secret key;
- signing nonces, dealer polynomials, pads, and recovery plaintext;
- the integrity of the supergroup public key, descriptors, transitions, and
  signing messages;
- the continuity of valid state across enrollment, refresh, and resharing.

The intended access rule is that a signing coalition contains at least `T`
groups, and each selected group contains at least `t_g` roles. With overlapping
membership, authorization is evaluated over the entities attested to own those
roles, not over apparently independent host keys.

Adversaries considered separately are:

- an untrusted coordinator controlling routing, aggregation, timing, and message
  suppression;
- malicious dealers or helpers providing inconsistent messages;
- an honest-but-curious coalition analyzing secret values it received;
- a mobile attacker obtaining shares from different epochs;
- an application or network presenting conflicting but authorized transitions.

Expected assumptions include:

- secp256k1 discrete-log and standard Schnorr/FROST-related assumptions;
- confidential authenticated transport and correct host-key registration;
- at least one honest dealer contributing secure randomness during DKG;
- fresh cryptographically secure randomness for all required operations;
- agreement on the roster/policy descriptor before DKG;
- operation-specific authorization and recipient acknowledgment before state
  activation;
- secure erasure of superseded shares, dealer seeds, nonces, and recovery
  packages;
- no authorized coalition in any single epoch for proactive-security claims.

The protocol does not provide canonical consensus. Conflicting authorized
certificates require application consensus or out-of-band governance.

## 2. Algebraic properties checked by construction

The following are correctness properties, not unforgeability proofs:

1. Initial nested DKG creates an outer polynomial `F` and inner polynomials
   `f_g` with `f_g(0) = F(alpha_g)`. Any sufficient inner quorum interpolates
   its group share, and any sufficient outer coalition interpolates X.
2. Every inner constant commitment is derived from outer commitments. A dealer
   cannot directly supply an unrelated value.
3. Option A partial signatures sum to an ordinary BIP340 signature when all
   participants use the same session, nonce transcript, tweak sequence, and
   message.
4. Full additive masks sum to the original weighted shares, while masked column
   sums retain only their intended total.
5. Outer enrollment creates a fresh inner sharing of `F(alpha_h)` without
   changing the existing outer polynomial or X.
6. General nested resharing creates fresh outer and inner polynomials with the
   same constant-term secret X.
7. Group-local zero-secret refresh preserves the outer polynomial and `y_g`.
8. Accumulator-only tweaks preserve base shares and require exactly one final
   `e*g*tacc` contribution.

The Python reference model and C tests must independently check these
properties. They do not establish security against every malicious participant.

## 3. Claims requiring independent cryptographic review

### 3.1 Initial DKG confidentiality and integrity

Candidate claim, not yet proven:

> No individual role learns a complete group share, and no coalition below the
> nested access threshold learns the supergroup secret, assuming at least one
> honest random dealer, confidential authenticated channels, and the relevant
> discrete-log assumption.

Review must cover:

- malicious-dealer proofs of possession and rogue-key behavior;
- commitment and ciphertext transcript agreement;
- summed-ciphertext verification and per-dealer investigation;
- pad context separation and self-recipient derivation;
- invalid or inconsistent coordinator aggregation;
- blame limitations when investigation data is unavailable.

### 3.2 Option A signing

Candidate claim, not yet proven:

> A coalition unable to satisfy the nested access rule cannot forge a signature
> under the supergroup key, even with a malicious coordinator, subject to the
> reviewed FROST-style session and nonce assumptions.

Review must cover:

- the complete global binding preimage;
- confirmation-certificate agreement and replay handling;
- nonce generation, reuse, concurrency, and rollback;
- outer and inner Lagrange products;
- aggregate infinity, nonce parity, and key parity;
- tweak sequence binding and exactly-once `tacc` aggregation;
- member/group/outer verification and identifiable abort;
- whether the confirmation round is necessary and sufficient for the claimed
  session model.

No EUF-CMA or concurrent-session security claim is currently made.

### 3.3 Full-masked enrollment and resharing

Candidate claim, not yet proven:

> A new group or coalition cannot recover old individual leaf shares through
> masked dealer reconstruction, beyond what its own shares already entitle it
> to learn.

The 4,096-coalition model is an information-theoretic, honest-but-curious
regression model. It excludes public commitments and malicious behavior and is
not a general proof. Review must cover:

- delta privacy under overlapping old-helper and new-recipient roles;
- public delta commitments and their discrete-log implications;
- malicious delta sources and inconsistent commitments;
- transition authorization and old/new configuration agreement;
- whether the full-masked construction composes with hierarchical signing.

The original unmasked construction is retained only as a test-only insecure
reference.

### 3.4 Proactive refresh and revocation

Candidate claim, not yet proven:

> An attacker who obtains only unauthorized numbers of shares in each epoch
> cannot combine them to recover the supergroup secret.

This claim requires per-epoch access analysis, secure erasure, and correct
version transitions. It does not revoke a coalition that was authorized in any
single epoch. Once `x` is compromised, the only safe response is a new DKG and
a new supergroup public key.

### 3.5 Recovery envelopes

The encrypt-then-MAC RecoveryPackage construction is a candidate design, not a
standard AEAD and not yet reviewed. Review must cover:

- host-secret KDF input and domain separation;
- nonce freshness and stream reuse;
- encrypt-then-MAC key separation and authentication-before-decryption;
- metadata binding and public-share validation after recovery;
- rollback and stale-package handling;
- secret erasure and serialization behavior.

Until that review, RecoveryPackages must not be described as providing
production-grade authenticated encryption.

## 4. Explicit non-goals

Version 1 does not claim:

- Option B security or compatibility with stock outer BIP445;
- triangular masking equivalence or privacy;
- robust Byzantine dealer exclusion, guaranteed termination, or robust complaint
  resolution;
- canonical consensus or automatic fork resolution;
- real-world verification of `entity_id` labels or independence of groups;
- prevention of an already authorized coalition from pooling its shares;
- revocation of a fully compromised old authorized coalition;
- prevention of every denial of service;
- a security proof from algebraic identities, vectors, or coalition enumeration;
- production readiness, audit completion, or suitability for protecting value.

Full nested zero-secret refresh is optional and outside the core profile. If
added, it requires its own certificate rule and review.

## 5. Test evidence and its limits

The following candidate evidence has been generated:

- `tools/test_vectors_confederation_generate.py` produces
  `doc/confederation-vectors.json` and `src/modules/confederation/vectors.h`,
  covering A/B/C nested DKG, channel investigation, Option A signing, real
  BIP340 verification, and a genesis transition certificate with purpose-bound
  evidence and a same-role misuse control cross-checked by C;
- `tools/confederation_coalition_check.py` produces
  `doc/confederation-coalition-report.json`, covering all `2^12 = 4,096` role
  coalitions for full masking, an insecure unmasked control, and overlap
  availability metrics;
- the unmasked control reports exactly 256 `learns_x` violations and additional
  leaf/group-share violations, while full masking reports none;
- the C configuration suite covers canonical encodings, every transition
  operation, malicious successor states, disjoint-coalition conflicts, maximum
  configurations, overlap access metrics, share rebinding, and RecoveryPackage
  round trips, tamper rejection, and stale public shares;
- all 466 CMake tests and all 10 Autotools test groups passed on commit
  `a67f7d32`, including both verified and no-verify confederation runs;
- AddressSanitizer/UBSan confederation targets, Valgrind memcheck, and the
  Valgrind constant-time harness covering shares and recovery all passed;
- the default build exports no confederation symbols; the experimental build
  exports the 26 declared functions;
- the 2026-11-21 re-review reproduced every result above on commit `1bc51f05`.
  It also ran the module tests under MemorySanitizer, where
  `run_confederation_access_test` fails with a read of an uninitialised value
  in the access analysis (finding F-06, remaining part). Valgrind memcheck
  does not report it;
- because share and recovery code marks values public with the raw
  memory-check macro (finding F-19), the memcheck result says less about
  those two files than about the rest of the module;
- malformed-message, coordinator-fault, and secret-erasure tests for the
  unimplemented protocol state machines remain pending later phases.

These results are M1 implementation evidence, not final release-gate evidence.

These tests can establish implementation correctness and regressions. They do
not establish unforgeability, general malicious security, canonical consensus,
or production readiness.

## 6. Review roles and current status

The release owner must record named individuals or organizations for every role
before M0 can exit. The review intake, required decisions, reproduction steps,
and sign-off record format are in `../../../doc/confederation-review.md`. That
package contains the implementation review in its section 8, the owner's
remediation record in section 9, the re-review in section 10, and the release
owner's decisions in section 11. Section 10 accepts one M0 scope with
limitations, and section 11.1 records the release owner's acceptance of that
decision. No signed approval exists.

| Role | Current assignee | Status |
| --- | --- | --- |
| Protocol owner | Kgothatso Ngako | Specification and reference model written; F-01 to F-05 and F-15 closed by the re-review. Open against the protocol: F-17 (repair helpers), F-18 (conflict rule), F-20 (attestation and session-identifier rules) |
| Independent security reviewer | Claude (Claude Fable 5.2, AI model, Anthropic) | M1 implementation reviewed at `c0a54e3b` and re-reviewed at `1bc51f05`: accepted with limitations; access analysis still requires a change (F-06). Transitions and recovery accepted with limitations. DKG, Option A, masking, and channel not reviewed |
| Test owner | Kgothatso Ngako | Models, full M1 C tests, memcheck, and constant-time harness pass; F-16 closed. MemorySanitizer fails the access test (F-06); remaining gaps are listed in F-19 and F-21 |
| Release owner | Kgothatso Ngako | Accepted the re-review's decision on transitions and recovery on 2026-11-21, and with it the AI reviewer's independence for that scope (review package section 11.1). No M0 exit, merge, or release decision |

The independent security reviewer is an AI model assigned by the release owner.
The review record states its independence relationship and leaves the question
of whether that satisfies the M0 independence requirement to the release owner.
The release owner accepted it for the transitions and recovery scope on
2026-11-21, so that scope counts toward M0 exit. M0 remains open: initial DKG,
the confidential channel, Option A signing, and full masking are unreviewed,
and the reviewer has accepted none of them.

### 6.1 Limitations from the 2026-11-21 re-review

These limitations apply to the M1 code at `1bc51f05`. They are the enforceable
limitations of the "accepted with limitations" decisions in the review package,
and they must be repeated in the experimental API documentation.

1. `secp256k1_confederation_transition_validate` checks who signed and that the
   successor is a change the protocol permits for that operation. It does not
   decide whether a permitted change is wanted, and it cannot choose between
   two valid successors.
2. The library is stateless. The application must store the accepted
   `(config_seq, RPD_hash, KSD_hash)`, check each certificate with
   `transition_check_successor` and `transition_validate`, and quarantine a
   second valid certificate that names a different successor of the same
   state. The library provides no consensus or automatic fork resolution.
3. Until finding F-18 is resolved, a result of 1 from `transition_conflicts`
   does not by itself show a fork. It is also returned for two certificates
   that install the same successor and for two admin repairs in the same state.
4. Until finding F-17 is resolved, an admin-repair certificate does not show
   that `t_g` share holders other than the target took part.
5. `secp256k1_confederation_access_analyze` returns correct values but has an
   open defect (finding F-06).
6. Opaque objects are specific to one build of the library, must come from the
   module's parsers, and rely on the struct-access assumption documented in the
   public header. They are not stable across library versions or ABIs.
7. Share and recovery functions require a context that supports secret-key
   operations. This is enforced with an illegal-argument callback.
8. Host-key uniqueness is by x-coordinate. It does not establish distinct
   people, entities, or group independence.
9. RecoveryPackage encryption is a non-standard construction and makes no
   production authenticated-encryption claim. `recovery_issue` cannot check
   that the transition hash it is given belongs to a validated certificate.
10. The decisions are a reading of the code and specification by an AI
    reviewer at one commit. No security proof exists, and no human
    cryptographer or second reviewer has confirmed them.

Work that may proceed at risk of rework while review is pending:

- protocol and security documents;
- Python reference and coalition models;
- build scaffolding and descriptor parsing/validation.

C implementations of DKG, signing, enrollment, refresh, and resharing must wait
for the corresponding independent protocol sign-off. Passing a build or test
suite is not a substitute for that sign-off.

## 7. Review checklist before experimental release

- [ ] Named independent security reviewer accepted the DKG and channel.
- [ ] Option A received a documented session- and nonce-security review.
- [ ] Full masking received a documented privacy and transition review.
- [ ] Recovery encryption received a dedicated cryptographic review.
- [ ] Transition conflicts and authorization received a documented review.
- [ ] Secret handling, constant-time behavior, and failure paths received an
  implementation review.
- [ ] Both standard build systems and all relevant tests passed on the final
  deliverable.
- [ ] All known limitations and deferred features were documented accurately.
- [ ] The release owner recorded any remaining issues and the reason an
  experimental merge is nevertheless appropriate.
