# Confederation module implementation plan

**Status: core protocol implementation through M7 and the M8 implementation,
hardening, and verification items are complete. M0 was accepted by the release
owner on 2026-11-21. All new protocol code and the high-level orchestration API
require independent implementation review before experimental release. Full
masking as changed has no independent protocol review; lifecycle activation
also requires the focused follow-up reviews in review-package section 7.**
This plan implements
the research design in `doc/nested-dkg.md` as a new experimental module. All
protocol work remains subject to independent cryptographic and implementation
review, and the resulting module must not be presented as production-ready.

## 1. Objective and implementation profile

Implement `doc/nested-dkg.md` as a new experimental module named
**confederation**, providing:

- nested `T`-of-`N` groups with independent `t_g`-of-`n_g` inner policies;
- dealerless nested joint-Feldman key generation;
- hierarchical Schnorr signing with member, group, and outer partial
  verification;
- inner-admin enrollment and repair;
- group-local zero-secret refresh;
- masked outer-group enrollment and whole-group recovery;
- general nested resharing, rotation, removal, and threshold changes;
- authenticated roster and key-state descriptors, entity-aware access analysis,
  certified transitions, epochs, and recovery handling.

The module should be:

- named `confederation`;
- exposed as `include/secp256k1_confederation.h`;
- prefixed `secp256k1_confederation_`;
- compiled as `ENABLE_MODULE_CONFEDERATION`;
- configured by `SECP256K1_ENABLE_MODULE_CONFEDERATION`;
- **OFF by default** and rejected unless experimental mode is enabled;
- explicitly unsuitable for production, consistent with related modules.

### Initial protocol choices

Use these choices to keep the first implementation reviewable:

- Implement **Option A** signing: one global binding value, full nested nonce
  transcript, and mandatory confirmation certificate.
- Use abort-and-restart for DKG and lifecycle failures. Do not attempt robust
  dealer exclusion initially.
- Use contiguous outer and inner coordinates:
  - outer group ID `g` has coordinate `g + 1`;
  - inner admin ID `i` has coordinate `i + 1`.
- Require `T >= 2` and `t_g >= 2`.
- Require one unique host public key per role across the entire configuration.
- Treat `entity_id` as externally attested metadata. The library checks
  coalition arithmetic and host-key signatures, not real-world identity.
- Use ChillDKG-style summed ciphertexts on the DKG happy path, with per-dealer
  decryption only during investigation.
- Use signing-time tweak accumulators only. Leaf shares, enrollment, and
  resharing remain tweak-agnostic.
- Implement full additive masking before considering the triangular variant.
- Use independent Python reference and coalition models to generate
  known-answer vectors and adversarial cases.

Defer these items:

- **Option B** signing and possible stock outer-BIP445 reuse. Its security is
  still unproven.
- Robust Byzantine dealer exclusion and complaint recovery.
- Automatic real-world entity attestation.
- Triangular masking, until full masking is implemented and the equivalence and
  privacy reviews justify the optimization.
- Production deployment or any claim that the implementation is audited.

## 2. Architecture and repository integration

### 2.1 Proposed file layout

```text
include/
  secp256k1_confederation.h

src/modules/confederation/
  main_impl.h
  types.h
  types_impl.h
  config.h
  config_impl.h
  transition.h
  transition_impl.h
  channel.h
  channel_impl.h
  vss.h
  vss_impl.h
  dkg.h
  dkg_impl.h
  sign.h
  sign_impl.h
  mask.h
  mask_impl.h
  enroll.h
  enroll_impl.h
  refresh.h
  refresh_impl.h
  reshare.h
  reshare_impl.h
  tests_impl.h
  vectors.h
  Makefile.am.include
  confederation.md
  security.md

src/
  bench_confederation.c

examples/
  confederation.c

tools/
  test_vectors_confederation_generate.py
  confederation_coalition_check.py

doc/
  nested-dkg.md
  confederation-protocol.md
  confederation-implementation-plan.md
```

Recommended responsibilities:

- `types`: public and internal role, group, share, session, and fault types.
- `config`: roster/policy and key-state descriptors, parsing, validation,
  hashes, sequence numbers, and access analysis.
- `transition`: operation-specific transition certificates and atomic
  descriptor-install rules.
- `channel`: authenticated host-key handling and domain-separated ECDH-based
  scalar encryption.
- `vss`: polynomial evaluation and Feldman commitments.
- `dkg`: initial nested joint-Feldman ceremony, investigation, and recovery.
- `sign`: Option A nonce, confirmation, partial-signature, tweak, and
  final-signature flow.
- `mask`: full additive masking used by outer enrollment and resharing;
  triangular masking is a later optional optimization.
- `enroll`: inner-admin and outer-group enrollment and repair.
- `refresh`: group-local and full zero-secret refresh.
- `reshare`: general nested resharing and epoch transition.
- `confederation.md`: implemented API, security assumptions, and differences
  from the design report.
- `security.md`: threat model, exact security claims, non-goals, review status,
  and known limitations.

Keep ChillDKG, Prefractal, and stock FROST semantics unchanged.

### 2.2 Dependency graph

Use:

```text
confederation
  -> frost-enrollment
       -> frost
            -> schnorrsig
  -> ecdh
```

Do **not** depend on ChillDKG merely for host keys or encryption. The nested DKG
has different messages, commitments, and state machines. Adapt relevant patterns
locally with new protocol domains and independent vectors.

FROST enrollment is directly reusable for inner-group enrollment and repair.
The separate all-of-three Prefractal compatibility test may enable ChillDKG,
MuSig2, and Prefractal in a dedicated CI configuration, but those are not core
confederation dependencies.

### 2.3 Build-system changes

Update both build systems in the same change:

- Root `CMakeLists.txt`:
  - declare `SECP256K1_ENABLE_MODULE_CONFEDERATION` next to the other modules;
  - reject it without `SECP256K1_EXPERIMENTAL`;
  - add it to the configuration summary.
- `src/CMakeLists.txt`:
  - place the confederation dependency block **before** the existing
    `SECP256K1_ENABLE_MODULE_FROST_ENROLLMENT` block;
  - imply FROST enrollment, FROST, Schnorr signatures, and ECDH;
  - propagate required options to the parent scope for an accurate summary;
  - install the public header;
  - add the benchmark target when benchmarks and confederation are enabled.
- `configure.ac`:
  - add `--enable-module-confederation`;
  - place dependency processing before the existing
    `enable_module_frost_enrollment` block;
  - imply the same dependencies;
  - add experimental-mode rejection and the `AM_CONDITIONAL`.
- `Makefile.am`:
  - include `src/modules/confederation/Makefile.am.include`;
  - add the example, benchmark, and test registration;
  - distribute module documentation, the security claims, and the design report.
- `src/secp256k1.c`:
  - include confederation after the existing
    `ENABLE_MODULE_FROST_ENROLLMENT` include if its static helpers are reused.
- `src/tests.c`:
  - include `modules/confederation/tests_impl.h`;
  - add `MAKE_TEST_MODULE(confederation)`.
- `examples/CMakeLists.txt`:
  - add `confederation` when the module is enabled.
- `src/ctime_tests.c`:
  - add secret-input coverage once protocol calls exist.
- `ci/ci.sh` and `.github/workflows/ci.yml`:
  - add an explicit confederation build and test configuration;
  - add a separate all-of-three Prefractal compatibility configuration.
- `README.md` and `CHANGELOG.md`:
  - list the module as experimental and describe its scope and known limits.

The default build must continue to exclude the module.

## 3. Data model and API boundaries

### 3.1 Split roster/policy and key-state descriptors

Do not put DKG inputs and DKG outputs in one descriptor. Use two canonical,
versioned objects with independent hashes.

**RosterPolicyDescriptor (RPD)** exists before key generation and commits to:

- protocol and serialization versions;
- `config_seq`, `outer_epoch`, and every group's `share_epoch_g`;
- previous RPD hash where applicable;
- outer `T`, group count, and ordered group records;
- inner `t_g`, admin counts, and ordered role records;
- each role's `role_id`, `entity_id`, and host public key;
- attestation-reference hash supplied by the application;
- protocol-domain information.

**KeyStateDescriptor (KSD)** is produced by DKG or a later transition and commits
to:

- the exact RPD hash;
- the base supergroup public key and all outer and inner commitments;
- public-share tables or a deterministic way to derive them;
- the DKG or transition session identifier.

The transition certificate is an outer envelope and is deliberately **not**
hashed into the KSD. The certificate binds the new RPD/KSD hashes, so including
its own hash in the KSD would create a circular dependency.

The RPD hash binds DKG inputs. The KSD hash binds DKG outputs and long-lived key
state. DKG messages use the RPD hash and a fresh DKG session identifier, never a
not-yet-existing KSD hash. Signing and later lifecycle operations bind both
hashes, `config_seq`, `outer_epoch`, and the relevant `share_epoch_g`. Signing
additionally binds the session's tweak sequence and its cache hash; tweak state
is not persistent KSD configuration.

Provide separate parse, serialize, validate, and hash helpers for each
descriptor, plus `confederation_access_analyze` for minimum signing and minimum
blocking sets under the attested entity map.

Validation must reject:

- invalid threshold relationships;
- duplicate group or role identifiers;
- duplicate host keys anywhere in the nested session;
- noncanonical order or encoding;
- invalid points or commitments;
- inconsistent inner constant commitments;
- RPD/KSD linkage or sequence mismatches;
- arithmetic overflow in lengths or counts.

The access-analysis result is only as reliable as the external attestation.

### 3.2 Sequence numbers and certified transitions

Start with `config_seq = 1`, `outer_epoch = 1`, and `share_epoch_g = 1` for every
group after the initial DKG. Use three different kinds of version:

- `config_seq` increments on **every** accepted roster, policy, public-share,
  or group-membership transition. It is an expected sequence number, not proof
  of a unique history.
- `outer_epoch` increments when the outer polynomial is replaced, which
  currently means general nested resharing or full nested zero-secret refresh.
- `share_epoch_g` increments only when group `g`'s existing inner shares are
  rotated or replaced. Admin addition and adding a new group do not increment
  existing groups' values. A new group starts at 1; a whole-group rebuild
  increments that group's value.

Repair changes none of these values and does not install a new descriptor. A
per-address tweak sequence is a signing-session input and changes none of them.
Initial DKG has no old descriptors; its transition certificate uses the
canonical absent-old-state encoding and initializes all three version values.

Every descriptor transition requires an operation-specific
**TransitionCertificate**. Its hash binds at least:

- protocol version and operation;
- old and new RPD and KSD hashes;
- old and new `config_seq`, `outer_epoch`, and the complete per-group epoch
  vectors;
- the operation session identifier and full transcript hash;
- ordered helper and recipient role sets;
- the attestation-reference hash.

Required signers and acknowledgments are:

| Operation | Required certificate evidence |
| --- | --- |
| Initial DKG | Every role in the non-robust initial ceremony signs; every role acknowledges recovery |
| Inner admin enrollment | At least `t_g` old helpers sign; the new admin acknowledges |
| Inner admin repair | At least `t_g` old helpers sign; the target acknowledges the operation, without a descriptor transition |
| Group-local refresh | At least `t_g` dealers sign; every admin in the fixed current roster of that group acknowledges the new share |
| Outer-group enrollment or rebuild | Every old helper admin signs; every admin in the new or rebuilt group acknowledges |
| General nested resharing | Every old helper admin signs; every remaining admin in the new configuration acknowledges |
| Full nested zero-secret refresh | An authorized old outer/inner dealer coalition signs; every remaining admin acknowledges |

The old helper admins in outer enrollment and general resharing must satisfy the
old outer and inner thresholds. A non-helper accepts and installs a transition
only after validating the complete certificate, the required signer sets, both
descriptor hashes, and the sequence increments.

A valid certificate proves authorization, not uniqueness. Two authorized sets
can produce different valid certificates from the same old state. Therefore:

- participants store the currently accepted `(config_seq, RPD hash, KSD hash)`;
- a transition is accepted only as a direct successor of that exact state;
- any different certificate for the same `config_seq`, or any different new
  descriptor pair from the same predecessor, is a **conflict**;
- do not resolve conflicts by arrival order, signature count, coordinator
  choice, or lexical hash order. Reject or quarantine the conflict and invoke
  the application's consensus or out-of-band governance mechanism;
- a certificate for an already superseded predecessor is stale and cannot
  silently roll back the accepted state.

If one valid successor has already been installed, a conflicting successor is
rejected and the conflict is surfaced. If two candidates are seen before any is
installed, neither may be installed until the conflict is resolved. The module
detects forks; it does not claim to provide canonical consensus.

"Atomic install" means that the participant validates the certificate and then
persists the new descriptors, share metadata, and any new secret share in one
transaction before marking old state superseded. It does not claim that the
network provides atomic installation on every device. Required recipient
acknowledgments are what prevents premature activation elsewhere.

### 3.3 Opaque shares, recovery packages, and rebinding

Do not return a bare 32-byte leaf share as the module's normal output. Define an
opaque `secp256k1_confederation_share` containing:

- object magic and version;
- the owning `role_id`;
- RPD and KSD hashes;
- `config_seq`, `outer_epoch`, and the owning group's `share_epoch_g`;
- the 32-byte secret scalar.

The object must not be copied except through an explicitly documented secure
backup path, and it must be cleansed on destruction and failed parsing.
Serialization, if provided, is secret data and needs the same metadata and
validation.

Provide an explicit `confederation_share_rebind` operation for valid old
scalars. It authenticates the role's registered host key and checks the scalar
against the expected public share in the target KSD before updating the RPD/KSD
hashes and sequence metadata. A restored backup can therefore be rebound after
an admin addition or another transition that left its polynomial unchanged.
If the scalar does not match the target public share, or the role is absent,
rebinding fails and new recovery material is required; old metadata alone can
never activate a share.

Every operation that creates a new share also returns a versioned
**RecoveryPackage**, not just the initial DKG. This includes admin enrollment,
outer-group enrollment, group-local refresh, whole-group rebuild, and general
resharing. A package binds:

- the role, RPD/KSD hashes, and all three version values;
- the operation and transition session;
- the expected public share and transition-certificate hash;
- a fresh recovery nonce and an authenticated encryption of the opaque share
  under the role's registered host key.

Phase 0 must specify the recovery encryption and authentication scheme in a
separate `Confederation/recovery` domain. Recovery does not reuse transport
pads. On recovery, the package is accepted only if authentication succeeds and
the recovered scalar matches the expected public share in the current KSD.
`outer_epoch` identifies full outer replacements, while `share_epoch_g`
identifies exactly which group's recovery packages have been superseded.
Unchanged scalars may instead be rebound as above.

Confederation wrappers may load the scalar internally to call
`secp256k1_frost_nonce_gen` or the flat enrollment API, but must immediately
re-wrap outputs with the current metadata and issue a RecoveryPackage. Public
confederation signing calls reject stale, wrong-role, wrong-descriptor, and
wrong-epoch shares until a valid rebind has completed. This makes standalone
stock-FROST signing under `Y_g` and old/new share mixing unavailable by
accident rather than merely forbidden in documentation.

### 3.4 Size and memory policy

Start with a total-role target of 128, matching the existing FROST/ChillDKG
ceiling. Since every group has at least two admins, this implies at most 64
groups.

During Phase 1, derive exact caps for:

- total roles;
- groups;
- total coefficients `T + sum(t_g - 1)`;
- helper count in masking;
- old plus new participants during resharing.

Use caller-allocated buffers for variable-size descriptors, messages, nonce
transcripts, investigation data, and `O(K^2)` masking data. Provide `*_len`
helpers with checked arithmetic. Avoid large variable-size stack arrays and
hidden allocation inside the library.

Opaque protocol-state objects should contain only bounded metadata and
fixed-size secrets. Secret state must be consumable exactly once and cleansed
on every exit path.

### 3.5 Roles and faults

Use a flattened `role_index` only for canonical message ordering. Polynomial
coordinates remain the group-local `id + 1` values.

A fault result should distinguish:

- invalid caller input or invalid configuration;
- faulty coordinator;
- faulty role;
- role-or-coordinator ambiguity;
- unknown fault requiring investigation.

Return the flattened role index where useful, with `UINT32_MAX` for no specific
role. Do not use entity IDs as array indices.

### 3.6 Confidential authenticated channel

Phase 0 must specify the complete encryption scheme and every pad domain. Use an
EncPedPop-style ephemeral-static ECDH construction with hashed additive pads,
not an unqualified "ECDH encryption" call.

Each pad derivation must bind:

- a protocol version and separate operation label, such as `dkg`,
  `outer-enroll-delta`, `outer-enroll-deal`, `refresh`, `reshare-delta`, or
  `reshare-deal`;
- the RPD hash and, once it exists, the KSD hash;
- `config_seq`, `outer_epoch`, and the relevant `share_epoch_g`;
- the fresh operation session identifier;
- sender and recipient role IDs and their host public keys;
- the dealer's fresh ephemeral public nonce;
- the recipient and message indices.

Every dealer supplies fresh 32-byte randomness and a fresh ephemeral nonce for
each operation. Reusing an additive pad across two plaintexts would reveal their
difference. The full session and message context is what guarantees different
pads across operations even if randomness is accidentally repeated; the library
cannot reliably detect nonce reuse across all historical sessions. Fresh
randomness remains mandatory, and the implementation rejects reuse within the
state it can actually track. Self-recipient pads use the host secret and the
same full context rather than a special unbound shortcut.

Authentication is provided by host-key signatures and authenticated transport;
the encryption layer provides confidentiality and context binding, not
authorization. Recovery data contains encrypted evaluations and public nonces,
not reusable plaintext pads.

### 3.7 API families

The final public API should have these families without exposing internal
polynomial state:

- **Configuration:** RPD/KSD parsing, validation, hashing, and access analysis.
- **Transitions:** certificate generation, verification, and atomic install.
- **DKG:** participant/coordinator steps, finalization, investigation, recovery,
  and recovery acknowledgments.
- **Signing:** nonce aggregation, confirmation sign/verify, member sign/verify,
  group aggregate/verify, outer aggregate, tweak handling, and final
  verification.

Section 3.8 fixes the DKG and signing families for the initial DKG and Option A.
- **Inner enrollment:** request generation/verification, helper steps, target
  finalization, and certified descriptor update.
- **Outer enrollment:** old-helper masking, masked dealing, new-member
  verification, and certified finalization.
- **Refresh and resharing:** old/new configuration preparation, helper steps,
  new-member finalization, and certified epoch transition.

The signing function must require a valid confirmation certificate and an opaque
share with matching current metadata. Callers must not be able to skip either
check.

### 3.8 Distributed step interface for the initial DKG and Option A

The one-process `secp256k1_confederation_dkg` and `secp256k1_confederation_sign`
are test harnesses. Running one role per device needs the steps they call,
public, with these rules:

- **Stateless DKG steps.** Every DKG step is a deterministic function of its
  explicit inputs; no internal randomness is drawn. No participant-state type
  crosses the API. A role that restarts recomputes a step from what it stored.
- **The recipient derives everything it signs.** The participant's second step
  parses the broadcast, compares its own record (section 7.4 step 3), verifies
  every record, derives the KSD and the genesis transition itself, decrypts and
  checks its own share, discards it, and only then authorizes. It never accepts
  a KSD from the coordinator.
- **Acknowledgment is separate.** It verifies every authorization and is called
  only after the caller has durably stored what section 7.6 step 3 lists.
- **Finalization recomputes the share** from the role's own record, the
  broadcast and the host key, so no public function returns a bare scalar.
- **Faults are values**: `secp256k1_confederation_fault_code` with a flattened
  role index or `UINT32_MAX`.
- **Signing state is volatile and guarded.** `secp256k1_confederation_signer`
  is opaque, carries the issued/confirmed/consumed state of section 8, and must
  not be copied, serialized or restored. Nonce generation takes fresh caller
  randomness and wipes it.
- **Every signer derives `D_sign` itself** and compares the coordinator's bytes
  with it before revealing a nonce.

| function | role | protocol |
|---|---|---|
| `dkg_participant_step1` | every role | 7.1, 7.2 |
| `dkg_coordinator_step1` | coordinator | 7.3 |
| `dkg_derive_ksd`, `dkg_genesis_prepare` | any | 7.3, 7.6 |
| `dkg_participant_step2` | every role | 7.4, 7.6 step 1 |
| `dkg_verify_evidence` | any | 7.6 step 2, 4.2 |
| `dkg_participant_acknowledge` | every role | 7.6 steps 2 to 4 |
| `dkg_coordinator_finalize` | coordinator | 7.6 |
| `dkg_participant_finalize` | every role | 7.6, 13 |
| `dkg_investigation_response`, `dkg_investigate` | coordinator, recipient | 7.5 |
| `sign_session_init`, `sign_session_check` | every signer | 8.1 |
| `signer_nonce_gen`, `nonce_transcript_write` | signer, outer coordinator | 8.2 |
| `signer_confirm`, `confirmation_certificate_write`, `confirmation_verify` | signer, outer coordinator, any | 8.3 |
| `signer_partial`, `member_partial_verify`, `group_partial_aggregate`, `group_partial_verify` | signer, group coordinator, outer coordinator | 8.5 |
| `outer_aggregate` | outer coordinator | 8.6 |

New encodings: an evidence list (`u32 count` and `count` entries of `role_id ||
sig64`, the certificate's own entries, in role order) for authorizations and
acknowledgments, and a 36-byte group partial (`u32 group_id || scalar32`).

The one-process functions are re-expressed over these steps in protocol order,
so the steps carry every existing test and vector. `secp256k1_confederation_sign`
then takes one fresh secret per signer from its caller rather than deriving
nonce randomness from the session identifier.

## 4. Phased implementation

### Phase 0: Freeze the implementable protocol profile and security claims

Before writing C protocol code, produce the normative specification
`doc/confederation-protocol.md` from `doc/nested-dkg.md` and the separate
`security.md` claims document.

Define exactly:

- RPD/KSD encodings and their independent hashes;
- `config_seq`, `outer_epoch`, per-group `share_epoch_g`, and
  operation-specific transition certificates, including conflict handling;
- canonical integer, point, role, group, and message encodings;
- all tagged-hash names and preimages;
- the confidential channel, nonce generation, and every encryption-pad domain;
- participant and coordinator state machines;
- maximum sizes and failure behavior;
- DKG certificate, recovery format, and investigation messages;
- summed-ciphertext happy-path verification and per-dealer investigation;
- Option A confirmation-certificate format;
- nonce and key parity rules and aggregate-nonce infinity behavior;
- accumulator-only tweak behavior as a signing-session input bound into
  `D_sign`, with no share-level or persistent-descriptor tweak mechanism;
- the authenticated recovery-envelope scheme and scalar-validation rebind rules;
- old/new transitions, conflicts, and stale-state rejection;
- abort, blame, and investigation semantics.

Assign ownership explicitly. Use `doc/confederation-review.md` for review
intake, scoped decisions, findings, and authenticated sign-off records:

- the **protocol owner** maintains the specification and reference model;
- an **independent security reviewer** reviews DKG, Option A, masking, the
  channel, and transition rules before their implementation;
- a **test owner** independently checks the vector and coalition models;
- the **release owner** decides whether documented limitations are acceptable
  for an experimental merge.

Before M0 can exit, the release owner must record the named individuals or
organizations filling these roles. Role descriptions without an identified
independent reviewer do not satisfy the gate.

Phase 0 review includes the initial DKG, not just Option A and masking. Later
phases receive focused follow-up reviews before activation.

If review is slow, the specification, Python models, build scaffolding, and
RPD/KSD parsing may proceed **at risk of rework**. C implementations of DKG,
signing, enrollment, refresh, and resharing must wait for the corresponding
Phase 0 protocol sign-off. Experimental release requires the final review; it
cannot be justified solely by passing tests.

Build an independent stdlib-only Python model in
`tools/test_vectors_confederation_generate.py` and an information-theoretic
coalition model in `tools/confederation_coalition_check.py`.

**Exit gate, owned by the independent security reviewer:**

- DKG, Option A, masking, channel, and transition rules are reviewed.
- The specification no longer contains the original unmasked section 9 leak.
- Python vectors exist for initial DKG and 2-of-3 A-and-B signing.
- The security claims, non-goals, review status, and deferred features are
  explicit.

### Phase 1: Build scaffolding and configuration model

Implement:

- the module option and dependency wiring;
- public header and internal file skeleton;
- RPD/KSD parsing, serialization, validation, and hashing;
- transition-certificate parsing and operation-specific validation;
- role/entity records and unique-host-key enforcement;
- minimum signing/blocking-set computation;
- opaque share objects and metadata validation;
- size helpers and fault taxonomy.

Add unit tests for:

- canonical round trips;
- trailing bytes and noncanonical ordering;
- duplicate host keys across different groups;
- invalid thresholds and coordinates;
- commitment consistency;
- `(4,4)`, `(3,3)`, and `(2,2)` overlap examples;
- intentionally incorrect entity maps, demonstrating that the library cannot
  attest them;
- valid and invalid transition signer sets and sequence increments;
- two independently valid but conflicting certificates for the same
  `config_seq`, including disjoint helper sets, proving that conflicts are
  rejected or quarantined rather than resolved by arrival order;
- backup recovery and rebind for unchanged scalars, and rejection for rotated
  or removed roles.

**Exit gate:**

- Default build unchanged.
- Experimental build succeeds with the new module.
- Configuration-only tests pass under CMake and Autotools.
- No protocol symbols are exported when the module is disabled.

### Phase 2: Nested DKG primitives and ceremony

Implement local primitives first:

- polynomial evaluation;
- Feldman commitment generation and evaluation;
- outer-to-inner constant commitment derivation;
- Lagrange coefficients;
- host public-key generation and the specified domain-separated ECDH pads;
- transcript hashing and CertEq-style confirmation.

Then implement the DKG flow:

1. `dkg_participant_step1`
   - generate the dealer's outer polynomial;
   - generate constrained inner polynomials;
   - publish outer and nonconstant inner commitments;
   - publish proof of possession, fresh encryption nonce, and encrypted
     evaluations.
2. `dkg_coordinator_step1`
   - validate and aggregate messages;
   - sum encrypted evaluations per recipient;
   - broadcast only the aggregate ciphertexts, public commitments, nonces, and
     other data needed for happy-path verification and recovery. The full
     per-dealer ciphertext matrix is retained by the coordinator for optional
     investigation, not broadcast or included in recovery data.
3. `dkg_participant_step2`
   - derive inner constant commitments only for the recipient's own group;
   - decrypt the summed ciphertext once using the sum of the dealer pads;
   - verify the resulting leaf share against the aggregated inner public share;
   - sign the transcript.
4. `dkg_coordinator_finalize`
   - collect and verify all participant signatures;
   - issue the certificate and public KSD.
5. `dkg_participant_finalize`
   - verify the certificate;
   - return only the caller's opaque, versioned share and authenticated public
     state.

If aggregate verification fails, the recipient requests an on-demand
investigation message containing only its own per-dealer encrypted evaluations
and partial public shares. Investigation decrypts each dealer evaluation
separately for the recipient's own group and checks it against that dealer's
partial public share. This attributes a bad dealer where possible and
distinguishes dealer faults from inconsistent coordinator aggregation. The
coordinator derives all groups' commitments for public outputs; recipients do
not compute unrelated groups' per-dealer commitments on the happy path.

Recovery reproduces only the recovering role's share and carries `config_seq`,
`outer_epoch`, and `share_epoch_g`. DKG recovery data contains aggregate
commitments, summed ciphertexts, public nonces, and the certificate. It grows
linearly with the role count, not quadratically. Every newly created share is
also wrapped in the generic RecoveryPackage format for later lifecycle use.

**Exit gate:**

- The A/B/C DKG in `doc/nested-dkg.md` completes with matching Python outputs.
- All outer and inner commitment invariants hold.
- The coordinator cannot supply an inner constant commitment.
- Happy-path verification uses the summed ciphertext, not per-dealer plaintext
  verification.
- Investigation reproduces the correct dealer/coordinator fault cases.
- Invalid shares, duplicate messages, inconsistent transcripts, and bad
  certificates abort cleanly.
- Secret dealer material is cleared on success and failure.

### Phase 3: Option A hierarchical signing

Implement:

1. Per-role nonce generation using FROST nonce objects through an internal
   opaque-share loader.
2. Full canonical nested nonce-transcript construction and aggregation.
3. Confirmation signing and complete-certificate verification.
4. Global `b`, effective nonce `E`, `rho`, challenge `e`, and key parity `gamma`.
5. Member partial signing and verification.
6. Group partial aggregation and verification against `Y_g`.
7. Outer aggregation and final BIP340 verification.

Initially accept only an identity tweak state internally. Reject nonzero tweaks
until Phase 4 rather than silently mishandling them.

Add `examples/confederation.c` that runs real DKG and signing calls for:

- A and B, each with two admins;
- C offline;
- final verification under X.

**Exit gate:**

- The A-and-B example verifies as an ordinary BIP340 signature.
- A alone, C alone, and one admin per group cannot produce a valid signature.
- Signing without a complete confirmation certificate fails.
- Missing, duplicate, conflicting, or replayed confirmations fail.
- Invalid member partials are rejected before group aggregation.
- Invalid group partials are rejected before outer aggregation.
- Any signer, nonce, message, configuration, or epoch change prevents
  mixed-session aggregation.
- Secret nonces are consumed on every signing attempt.

### Phase 4: Accumulator-only tweak support

Implement the tweak decision made in Phase 0:

- retain untweaked leaf shares, base commitments, RPD/KSD hashes, and share
  metadata;
- construct a tweak cache independently for each signing session, exactly as
  address derivation may require a different tweak per address;
- bind the complete ordered tweak sequence and resulting cache hash into
  `D_sign` and the confirmation certificate;
- apply `g*gacc` to the secret-share term and add `e*g*tacc` exactly once during
  outer aggregation;
- require every signer to use the same authenticated session tweak sequence;
- cover both key parities and repeated tweak sequences.

Do not add a second share-level tweak mechanism or a persistent tweak-state
descriptor transition. Enrollment, refresh, and resharing continue to operate on
the untweaked base key and shares, and no share rebind is needed merely because
an application derives a new address.

**Exit gate:**

- Tweaked and untweaked signatures verify correctly for both key parities.
- Two signing sessions can use different tweak sequences with the same opaque
  long-lived share without changing its metadata.
- Tweak mismatch and inconsistent tweak-cache attempts fail.
- No tweak is applied twice at member, group, or outer aggregation.

### Phase 5: Inner-admin enrollment, repair, and group-local refresh

Build a confederation driver around the existing reduced FROST enrollment API:

- map the group's `Y_g` to flat `thresh_pk`;
- use contiguous inner IDs and the group's public-share table;
- bind the operation to the RPD/KSD hashes and fresh `session_id32`;
- validate the signed target request and expected helper set;
- derive and verify the expected public share;
- issue and validate the transition certificate before installing the new RPD
  and KSD.

For repair, the library verifies a signature under the role's registered host
key and checks that the request names that same role. The application remains
responsible for real-world entity attestation and authorization. Role transfers
require an explicitly authorized recovery or resharing operation.

Implement group-local zero-secret refresh in the same lifecycle phase:

- require at least `t_g` old dealers;
- add fresh zero-constant inner sharings;
- preserve the outer polynomial, `y_g`, X, and the fixed current roster;
- deliver the update to every admin in that roster;
- increment only that group's `share_epoch_g` and the global `config_seq`, leaving
  `outer_epoch` and other groups' share epochs unchanged;
- require every roster admin's acknowledgment before activation.

Group-local refresh cannot remove an admin: a missing or unacknowledged roster
member aborts activation rather than creating a hole in the contiguous IDs.
Removal is supported only through general resharing, which constructs a new
contiguous roster.

**Exit gate:**

- Enrollment preserves X, F, `y_g`, and all existing shares.
- Repair reproduces the original share and does not create a descriptor
  transition.
- A requester cannot obtain a second role merely by naming an existing admin ID.
- Non-helpers accept enrollment only with the required helper and target
  certificate evidence.
- Group-local refresh needs only the inner `t_g` quorum, not an outer `T`
  coalition.
- Group-local refresh never creates a vacant ID or implicitly removes an admin;
  removal uses general resharing with a new contiguous roster.

### Phase 6: Masked outer-group enrollment and whole-group repair

Implement the full additive masking engine first:

- full delta generation and confidential routing;
- public delta point commitments;
- row verification against weighted old public shares;
- masked column sums and their public commitment derivation.

Do not implement triangular masking in the initial version.

Then implement outer enrollment:

1. Select old outer groups and inner helper sets.
2. Compute combined weights at the new group coordinate.
3. Exchange and verify masked deltas entirely within the old helper set.
4. Deal each masked `sigma_v` into the new group using fresh inner polynomials.
5. Verify dealer constant commitments against delta commitments.
6. Aggregate the new inner polynomial and verify `Y_h = F(alpha_h) * G`.
7. Certify and atomically install the extended RPD/KSD.

Use the same machinery for whole-group repair and membership replacement.
Adding a group increments `config_seq`, leaves `outer_epoch` and every existing
`share_epoch_g` unchanged, and initializes the new group's epoch to 1. A rebuild
or membership replacement increments `config_seq` and that group's
`share_epoch_g`, and every new share receives a RecoveryPackage. Unchanged
scalars in other groups can be rebound to the new descriptors after public-share
validation.

The Phase 0 deliverable `tools/confederation_coalition_check.py` defines the
coalition acceptance test explicitly:

- enumerate all `2^12 = 4,096` role coalitions for nine old A/B/C roles plus
  three new D roles;
- model an information-theoretic, honest-but-curious adversary, excluding public
  commitments and malicious behavior;
- require `learns_x(M) == authorized(M)` for every coalition;
- require that no coalition derive an old leaf or group share beyond what its
  own shares already determine, including mixed old-helper/new-recipient roles;
- run the same model against a test-only unmasked reference and require exactly
  256 `learns_x` violations, plus additional leaf-share violations, to
  demonstrate that the checker has teeth. The 256 figure applies only to the
  `learns_x` criterion, not to the broader leaf-share criterion.

This is a regression model, not a general security proof.

**Exit gate:**

- Adding group D preserves X, F, and every existing group's shares.
- A new group's quorum obtains only `y_D`, not old helper leaf shares.
- All 4,096 coalition cases pass the full-masking criteria above.
- Overlap is accepted only when every mixed-role coalition satisfies those same
  criteria and the recomputed access metrics match the approved configuration.
- Incorrect delta commitments, masked sums, dealer evaluations, and final
  descriptors abort.

### Phase 7: General nested resharing and epoch transitions

Reuse the masking engine for full nested resharing:

- accept separate old and new descriptors and thresholds;
- compute old weighted shares at zero;
- mask them inside the old helper set;
- deal fresh outer and inner polynomials with masked column-sum constants;
- verify X remains unchanged;
- issue fresh shares and RecoveryPackages to every remaining admin;
- increment `outer_epoch`, every affected group's `share_epoch_g`, and
  `config_seq`;
- issue and validate the transition certificate.

Support:

- fixed-configuration proactive rotation;
- group and admin removal;
- membership replacement;
- inner and outer threshold changes;
- group addition when rotating existing shares is acceptable.

Full nested zero-secret refresh is a separate optional optimization, not a
specialization of weighted resharing and not required for the core lifecycle. If
implemented later, its transition certificate uses the full-refresh row in the
certificate table: an authorized old outer/inner dealer coalition signs and every
remaining admin acknowledges. It increments `outer_epoch` and every refreshed
group's `share_epoch_g`. Fixed-configuration rotation remains available through
general resharing even if this optimization is never implemented.

Add explicit old/new state handling:

- no implicit threshold downgrade;
- no partial continuation after helper-set changes;
- no signing across an epoch transition;
- old descriptors and recovery data marked superseded;
- application documentation requiring deletion of old shares and recovery
  material.

**Exit gate:**

- X is preserved across every supported transformation.
- Every remaining admin receives a compatible new share or is explicitly
  removed.
- Old/new shares and partial signatures cannot be mixed.
- New authorized coalitions cannot recover old individual leaf shares through
  dealer reconstruction.
- Threshold changes are explicit and correctly reflected in access analysis.
- Consecutive refresh and resharing epochs work without cross-epoch state reuse.

### Phase 8: Hardening, documentation, and experimental release

Complete:

- independent Python/C known-answer vector comparison;
- parser and coordinator fuzzing;
- constant-time tests under Valgrind;
- secret-cleansing and failure-path review;
- benchmark measurements using `src/bench_confederation.c`;
- caller-buffer overflow and `SIZE_MAX` checks;
- `src/modules/confederation/confederation.md` and updated `security.md`;
- a complete example covering DKG, signing, enrollment, refresh, and resharing;
- README, `CHANGELOG.md`, and `doc/nested-dkg.md` updates describing the exact
  implemented profile.

Add a separate all-of-three Prefractal compatibility test outside the core
module: create three independent ChillDKG groups, aggregate their group public
keys with MuSig2, produce one Prefractal partial per group, and verify the final
BIP340 signature. Enable ChillDKG, MuSig2, and Prefractal only in that dedicated
test configuration.

Run the project's complete standard build and test suite, not just
confederation tests.

**Exit gate:**

- No unresolved security-critical findings.
- Independent cryptographic review of DKG, Option A, masking, channel, and
  lifecycle protocols.
- Independent implementation review of secret handling and state machines.
- Both build systems pass with all relevant dependency combinations.
- All tests and examples pass on the final deliverable.
- Experimental warnings are prominent and accurate.

## 5. Permanent test matrix

The module's tests should cover at least:

- every authorized and unauthorized outer subset;
- every inner threshold boundary;
- odd and even supergroup and group public keys;
- aggregate nonce infinity and zero binding/challenge cases;
- missing, duplicate, malformed, and equivocated messages;
- wrong host keys, roles, configurations, sessions, and epochs;
- complete A/B/C DKG and A-and-B signing;
- summed-ciphertext happy paths and every investigation fault class;
- whole-group loss and repair;
- admin and group addition, removal, and replacement;
- group-local refresh using only the inner quorum;
- inner and outer threshold changes;
- consecutive proactive epochs;
- stale recovery data and rollback attempts;
- full masking under overlapping membership, including all 4,096 coalition
  cases;
- the original unmasked section 9 attack as a test-only regression;
- minimum signing and blocking sets under several entity maps;
- repair attempts aimed at acquiring a second role;
- valid and invalid operation-specific transition certificates, including two
  conflicting valid certificates for the same `config_seq`;
- backup recovery and metadata rebinding for unchanged scalars, plus rejection
  for rotated, replaced, or removed roles;
- invalid member partials, invalid group partials, and invalid final signatures;
- maximum supported configuration sizes and arithmetic-overflow boundaries;
- the separate all-of-three Prefractal multi-group integration.

Keep independent algebraic model checks separate from cryptographic claims.
Passing coalition and vector tests does not constitute a security proof.

## 6. Verification commands

Use both standard toolchains before considering each milestone complete.

```bash
cmake -S . -B build-confederation \
  -DSECP256K1_EXPERIMENTAL=ON \
  -DSECP256K1_ENABLE_MODULE_CONFEDERATION=ON \
  -DSECP256K1_BUILD_TESTS=ON \
  -DSECP256K1_BUILD_EXAMPLES=ON \
  -DSECP256K1_BUILD_CTIME_TESTS=ON

cmake --build build-confederation
ctest --test-dir build-confederation --output-on-failure
```

Starting with the example deliverable in Phase 7, also run:

```bash
./build-confederation/bin/confederation_example
```

Also run the module's test target directly when supported:

```bash
./build-confederation/bin/tests --target=confederation
./build-confederation/bin/noverify_tests --target=confederation
valgrind --error-exitcode=1 --track-origins=yes \
  ./build-confederation/bin/noverify_tests --target=confederation
valgrind --error-exitcode=1 --track-origins=yes \
  ./build-confederation/bin/ctime_tests
```

For MemorySanitizer with clang:

```bash
CC=clang CFLAGS='-O1 -g -fsanitize=memory -fsanitize-recover=memory' \
LDFLAGS='-fsanitize=memory' \
cmake -S . -B build-confed-msan \
  -DSECP256K1_EXPERIMENTAL=ON \
  -DSECP256K1_ENABLE_MODULE_CONFEDERATION=ON \
  -DSECP256K1_BUILD_TESTS=ON \
  -DSECP256K1_BUILD_EXAMPLES=OFF \
  -DSECP256K1_BUILD_CTIME_TESTS=OFF \
  -DSECP256K1_ASM=OFF \
  -DCMAKE_BUILD_TYPE=Debug
cmake --build build-confed-msan --target tests noverify_tests
./build-confed-msan/bin/tests --target=confederation
./build-confed-msan/bin/noverify_tests --target=confederation
```

For Autotools:

```bash
./autogen.sh
./configure \
  --enable-experimental \
  --enable-module-confederation \
  --enable-examples
make -j"$(nproc)"
make check
```

Starting with Phase 7, run `./confederation_example` as well. Before Phase 7,
that binary is intentionally absent.

Additionally verify:

- configuration without experimental mode rejects confederation;
- default configuration excludes it;
- confederation builds with ChillDKG explicitly disabled;
- implied FROST, FROST-enrollment, Schnorr, and ECDH settings appear correctly
  in both configuration summaries;
- the separate Prefractal compatibility configuration succeeds with its
  additional modules enabled;
- symbol and ABI checks show only intended exports;
- test and build artifacts are not committed.

## 7. Recommended milestone boundaries

To avoid an oversized review, land the work in this order:

1. **M0:** normative protocol profile, security claims, and independent review.
2. **M1:** build scaffolding, RPD/KSD model, and transition validation.
3. **M2:** nested DKG, investigation, recovery, and vectors.
4. **M3:** Option A signing and end-to-end example.
5. **M4:** accumulator-only tweak support.
6. **M5:** inner enrollment, repair, and group-local refresh.
7. **M6:** full-masked outer enrollment and coalition regressions.
8. **M7:** general nested resharing and certified epoch transitions.
9. **M8:** hardening, independent review, and experimental release.

M3 is the first useful end-to-end prototype. M7 is the first functionally
complete key-lifecycle prototype. M8 is the earliest point at which the module
should be described as a reviewed experimental implementation rather than a
research sketch.
