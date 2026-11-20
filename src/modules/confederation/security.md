# Confederation security claims and review status

**Status: M0 candidate artifacts and the M1 implementation are complete;
M0's independent-review exit gate remains open.** The protocol candidate in
`doc/confederation-protocol.md` and this claims document are research artifacts.
The C implementation is limited to build scaffolding, descriptors, transitions,
access analysis, opaque shares, and recovery envelopes. It contains no DKG,
signing, enrollment, refresh, or resharing implementation, no audited security
proof, and no production readiness claim.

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
  covering A/B/C nested DKG, channel investigation, Option A signing, and real
  BIP340 verification;
- `tools/confederation_coalition_check.py` produces
  `doc/confederation-coalition-report.json`, covering all `2^12 = 4,096` role
  coalitions for full masking, an insecure unmasked control, and overlap
  availability metrics;
- the unmasked control reports exactly 256 `learns_x` violations and additional
  leaf/group-share violations, while full masking reports none;
- the C configuration suite covers canonical encodings, invalid transitions,
  conflicting certificates, overlap access metrics, share rebinding, and
  RecoveryPackage round trips, tamper rejection, and stale public shares;
- all 458 CMake tests and all 10 Autotools test groups passed on commit
  `33972444`, including both verified and no-verify confederation runs;
- the default build still excludes the experimental module and exports no
  confederation symbols;
- malformed-message, coordinator-fault, secret-erasure, and Valgrind
  constant-time tests for the protocol state machines remain pending C protocol
  code.

These results are M1 implementation evidence, not final release-gate evidence.

These tests can establish implementation correctness and regressions. They do
not establish unforgeability, general malicious security, canonical consensus,
or production readiness.

## 6. Review roles and current status

The release owner must record named individuals or organizations for every role
before M0 can exit. The review intake, required decisions, reproduction steps,
and sign-off record format are in `../../../doc/confederation-review.md`. That
package currently contains no approvals.

| Role | Current assignee | Status |
| --- | --- | --- |
| Protocol owner | Unassigned | Specification and independent reference model written |
| Independent security reviewer | Unassigned | DKG, Option A, masking, channel, transitions, and recovery not reviewed |
| Test owner | Unassigned | Python models and M1 C tests pass; not independently reviewed |
| Release owner | Unassigned | No merge or release decision |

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
