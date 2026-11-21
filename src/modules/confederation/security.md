# Confederation security claims and review status

**Status: M0 candidate artifacts and the remediated M1 implementation are
complete, and the M1 remediation has been re-reviewed and accepted with
limitations. All five M0 scopes have a review decision; full masking still
requires changes, so M0's independent-review exit gate remains open.** The
protocol candidate in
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
in section 6.1 below. F-06 and the five Low findings from the re-review (F-17
to F-21) were fixed and are confirmed closed in section 13 of that document.
F-14 remains an accepted documented limitation.

Section 13 reviews the four remaining M0 scopes at commit `6c75cf33`, and
section 15 re-reviews the changes made in response at commit `4a73caa6`. The
current decisions are:

- the initial DKG is **accepted with limitations**. Finding F-22 is closed:
  dealer records are signed by the host key and every role checks its own
  record, so the candidate claim in section 3.1 below is no longer contradicted
  by the specified checks;
- the confidential channel, Option A signing, and transitions and recovery
  remain **accepted with limitations**;
- full masking still **requires changes** (review package section 17, commit
  `4b61922a`). A single masked session is now sound: the helper checks of
  protocol section 11.1 fix the dealt total, so finding F-26 is closed. Two
  gaps remain. The record that stops a helper from joining a second masked
  attempt is keyed to the predecessor state, so it lapses when any other
  operation installs, and a disclosed attempt has no exit (F-31). The checks
  that tie a host rotation record to the new RPD are not written (F-34).

The open findings are listed in section 17.4 of the review package. M0 has not
exited.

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
- secure erasure of superseded shares, dealer seeds, nonces, host secrets, and
  recovery packages;
- application serialization of masked proposals before any delta is sent,
  including proposals from disjoint helper coalitions;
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

> With signed proposals and universal matrix confirmation, a coalition learns
> at most the sum of the weighted shares of helpers outside it, plus what its
> own old and new shares already determine. It cannot isolate an outside
> helper's weighted share or leaf share.

The 4,096-coalition model is an information-theoretic, honest-but-curious
regression model. It excludes public commitments and malicious behavior and is
not a general proof. Review must cover:

- delta privacy under overlapping old-helper and new-recipient roles;
- public delta commitments and their discrete-log implications;
- malicious delta sources and inconsistent commitments;
- signed proposal authorization and universal delta-matrix confirmation;
- split-view, substituted-row, unapproved-recipient, and abort-disclosure cases;
- transition authorization and old/new configuration agreement;
- whether the full-masked construction composes with hierarchical signing.

The original unmasked construction is retained only as a test-only insecure
reference.

### 3.4 Proactive refresh, host-key exposure, and revocation

The claim is per `outer_epoch`. During one outer epoch, a group `g` is
**exposed** once an attacker holds at least `t_g` of its leaf shares from any
single `share_epoch_g`. The candidate, unproven claim is:

> If fewer than `T` groups are exposed in an outer epoch, no coalition can
> interpolate the outer polynomial from shares gathered across inner refreshes.

Group-local refresh protects only against gradual compromise below `t_g` in
each inner share epoch. Group refresh, outer enrollment, and outer rebuild keep
the outer polynomial and the relevant `y_g`, so they cannot heal an exposed
group share. Rebuild is for lost access, not revocation of a replaced roster.
Only general resharing replaces the outer polynomial and can remove an exposed
group share.

A host-secret compromise counts as a share compromise in every epoch where that
host key was registered, including recorded transport and retained recovery
data. General resharing therefore requires fresh host keys for every remaining
role; no earlier healing is claimed. Recorded traffic and host-secret exposure
must be included in the compromise model and retention policy.

This claim requires overlap-aware access analysis of every attempted roster in
the current outer epoch, application serialization of masked proposals before
any delta is sent, the abort-disclosure rules, secure erasure after
installation, and correct version transitions. It does not
revoke a coalition that was authorized in any earlier state. Once `x` is
compromised, the only safe response is a new DKG and a new supergroup public
key.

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
  BIP340 verification, a genesis transition certificate with purpose-bound
  evidence and a same-role misuse control, and a RecoveryPackage whose exact
  issuance, opening, and wrong-key/tamper behavior are cross-checked by C;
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
- all 470 CMake tests and all 10 Autotools test groups passed on the current
  section 16 remediation tree, including both verified and no-verify
  confederation runs;
- AddressSanitizer/UBSan, MemorySanitizer, and Valgrind memcheck confederation
  targets passed. The Valgrind constant-time harness covers success and failure
  paths for shares and recovery, with context-gated declassification only;
- the default build exports no confederation symbols; the experimental build
  exports the 26 declared functions;
- the reviewer reproduced these results on commit `6c75cf33` (470 CMake tests
  and 10 Autotools test groups) and confirmed the F-06 and F-17 through F-21
  remediation closed in review-package section 13;
- the coalition model remains honest-but-curious. The Python reference model
  now implements the revised pad context, a recipient-side DKG check from the
  broadcast alone, and the masking and resharing algebra with real weights,
  signed rows, dealing, and rotation records. Sections 11 and 12 are still
  modelled from the sender's side only, and several of its controls are hash
  comparisons or constants (finding F-30);
- the reviewer reproduced the test results on commit `4b61922a` in
  review-package section 17.2;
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
remediation record in section 9, the re-review in section 10, the release
owner's decisions in section 11, the remediation records in sections 12, 14,
and 16, the review of the four remaining M0 scopes in section 13, and its
re-reviews in sections 15 and 17. Section 17 keeps four M0 scopes accepted
with limitations and requires changes to full masking. No signed approval
exists.

| Role | Current assignee | Status |
| --- | --- | --- |
| Protocol owner | Kgothatso Ngako | Specification and models updated for F-26 through F-34. F-26, F-27, F-32, and F-33 are closed. Open against the protocol: the remaining parts of F-31 (High) and F-34 on full masking; F-35 (wording); and F-24 and F-25 on signing |
| Independent security reviewer | Claude (Claude Fable 5.2, AI model, Anthropic) | Re-reviewed the full-masking changes at `4b61922a` (review package section 17). Initial DKG, confidential channel, Option A signing, and transitions and recovery: accepted with limitations. Full masking: changes required. Protocol sections 9 and 10 are in no M0 scope and were not reviewed |
| Test owner | Kgothatso Ngako | Full M1 C tests, MemorySanitizer, memcheck, and the constant-time harness pass. The reference model covers the DKG recipient side and the masking algebra; recipient-side masking, rebuild, and real negative controls are still missing (F-30) |
| Release owner | Kgothatso Ngako | Accepted the re-review's decision on transitions and recovery on 2026-11-21 and assigned the same reviewer to the remaining scopes (review package sections 11.1 and 11.2). No M0 exit, merge, or release decision |

The independent security reviewer is an AI model assigned by the release owner.
The review record states its independence relationship and leaves the question
of whether that satisfies the M0 independence requirement to the release owner.
The release owner accepted it for the transitions and recovery scope on
2026-11-21 and assigned the same reviewer to the other four scopes. M0 remains
open: the reviewer requires changes to full masking before it can be
accepted.

### 6.1 Limitations from the 2026-11-21 full-masking re-review

These are the enforceable limitations of the "accepted with limitations"
decisions in review-package section 17. They apply at commit `4b61922a` and
must be repeated in the experimental API documentation.

1. `secp256k1_confederation_transition_validate` checks who signed and that the
   successor is a change the protocol permits for that operation. It does not
   decide whether a permitted change is wanted, and it cannot choose between
   two valid successors. For a reshare it checks that host keys are fresh, but
   it cannot check rotation records.
2. The library is stateless. The application must store the accepted
   `(config_seq, RPD_hash, KSD_hash)`, check each certificate with
   `transition_check_successor` and `transition_validate`, and quarantine a
   second valid certificate that names a different successor of the same
   state. The library provides no consensus or automatic fork resolution.
3. Opaque objects are specific to one build of the library, must come from the
   module's parsers, and rely on the struct-access assumption documented in the
   public header. They are not stable across library versions or ABIs.
4. Host-key uniqueness is by x-coordinate. It does not establish distinct
   people, entities, or group independence.
5. RecoveryPackage encryption is a non-standard construction and makes no
   production authenticated-encryption claim. `recovery_issue` cannot check
   that the transition hash it is given belongs to a validated certificate.
6. An implementation of the initial DKG must never erase a share or its
   recovery data once the role has acknowledged, and must derive a dealer's
   nonce and coefficients from one single-use seed. The wording in finding
   F-35 that concerns protocol sections 6.2 and 7 must be settled before DKG
   code is written.
7. Outer enrollment, outer rebuild, and general resharing in protocol sections
   11 and 12 must not be implemented or used until findings F-31 and F-34 are
   fixed and re-reviewed.
8. The reference vectors for masking and resharing must not be used to test
   protocol code until the model has recipient-side functions for sections 11
   and 12 (finding F-30).
9. A signing implementation must keep each secret nonce in volatile memory
   only, sign at most one confirmation per nonce state, release a partial only
   under the hash it confirmed, and start every new attempt with a new session
   identifier and new nonces (finding F-24). Each admin must recompute `Q`
   from the installed key and the tweak sequence (finding F-25).
10. Transport pads give confidentiality only. Every protocol that uses them
    must authenticate senders and agree on the public data separately. A role
    whose host secret was exposed is exposed in every epoch in which that key
    was registered, and a rotation signed by an exposed key does not heal it
    (findings F-28 and F-34).
11. Group refresh, outer enrollment, and outer rebuild do not change the outer
    polynomial. A group share that was exposed stays exposed until a general
    reshare, and rebuild does not revoke a replaced roster (finding F-29).
12. Masked proposals must be serialized by a party the helpers trust. The
    protocol does not provide that party (finding F-31).
13. Signing security for the nested access structure has no proof, and no
    unforgeability claim is made.
14. The decisions are a reading of the specification and code by an AI
    reviewer at one commit. No human cryptographer or second reviewer has
    confirmed them.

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
