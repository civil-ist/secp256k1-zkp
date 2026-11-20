# Confederation module implementation plan

**Status: proposed plan. No confederation implementation exists yet.** This plan
implements the research design in `doc/nested-dkg.md` as a new experimental
module. All protocol work remains subject to independent cryptographic and
implementation review, and the resulting module must not be presented as
production-ready.

## 1. Objective and implementation profile

Implement `doc/nested-dkg.md` as a new experimental module named
**confederation**, providing:

- nested `T`-of-`N` groups with independent `t_g`-of-`n_g` inner policies;
- dealerless nested joint-Feldman key generation;
- hierarchical Schnorr signing with member, group, and outer partial
  verification;
- inner-admin enrollment and repair;
- masked outer-group enrollment and whole-group recovery;
- general nested resharing, rotation, removal, and threshold changes;
- authenticated configuration descriptors, entity-aware access analysis,
  epochs, and recovery handling.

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
  coalition arithmetic, not real-world identity.
- Use one independent Python reference model to generate known-answer vectors
  and adversarial cases.

Defer these items:

- **Option B** signing and possible stock outer-BIP445 reuse. Its security is
  still unproven.
- Robust Byzantine dealer exclusion and complaint recovery.
- Automatic real-world entity attestation.
- Zero-secret refresh as an optimization; general nested resharing already
  provides the required functionality.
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
  vss.h
  vss_impl.h
  channel.h
  channel_impl.h
  dkg.h
  dkg_impl.h
  sign.h
  sign_impl.h
  mask.h
  mask_impl.h
  enroll.h
  enroll_impl.h
  reshare.h
  reshare_impl.h
  tests_impl.h
  vectors.h
  Makefile.am.include
  confederation.md

examples/
  confederation.c

tools/
  test_vectors_confederation_generate.py

doc/
  nested-dkg.md
  confederation-implementation-plan.md
```

Recommended responsibilities:

- `types`: public and internal role, group, share, session, and fault types.
- `config`: canonical descriptors, parsing, validation, hashes, epochs, and
  access analysis.
- `vss`: polynomial evaluation and Feldman commitments.
- `channel`: authenticated host-key handling and ECDH-based scalar encryption.
- `dkg`: initial nested joint-Feldman ceremony and recovery.
- `sign`: Option A nonce, confirmation, partial-signature, and final-signature
  flow.
- `mask`: full and triangular additive masking used by outer enrollment and
  resharing.
- `enroll`: inner-admin and outer-group enrollment and repair.
- `reshare`: general nested resharing and epoch transition.
- `confederation.md`: implemented API, security assumptions, and differences
  from the design report.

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

### 2.3 Build-system changes

Update both build systems in the same change:

- Root `CMakeLists.txt`:
  - declare `SECP256K1_ENABLE_MODULE_CONFEDERATION` next to the other modules;
  - reject it without `SECP256K1_EXPERIMENTAL`;
  - add it to the configuration summary.
- `src/CMakeLists.txt`:
  - place the confederation dependency block **before** the FROST-enrollment
    block at `src/CMakeLists.txt:79`;
  - imply FROST enrollment, FROST, Schnorr signatures, and ECDH;
  - propagate required options to the parent scope for an accurate summary;
  - install the public header.
- `configure.ac`:
  - add `--enable-module-confederation`;
  - place dependency processing before the FROST-enrollment block at
    `configure.ac:541`;
  - imply the same dependencies;
  - add experimental-mode rejection and the `AM_CONDITIONAL`.
- `Makefile.am`:
  - include `src/modules/confederation/Makefile.am.include`;
  - add the example and test registration;
  - distribute the module documentation and design report.
- `src/secp256k1.c`:
  - include confederation after FROST enrollment at `src/secp256k1.c:970` if its
    static helpers are reused.
- `src/tests.c`:
  - include `modules/confederation/tests_impl.h`;
  - add `MAKE_TEST_MODULE(confederation)`.
- `examples/CMakeLists.txt`:
  - add `confederation` when the module is enabled.
- `src/ctime_tests.c`:
  - add secret-input coverage once protocol calls exist.
- `README.md` and release documentation:
  - list the module as experimental and describe its scope.

Add a CI configuration that enables confederation explicitly; the default build
must continue to exclude it.

## 3. Data model and API boundaries

### 3.1 Configuration descriptor

Use a canonical, versioned, serialized descriptor rather than an unstable public
C layout. It should commit to:

- protocol and serialization versions;
- epoch and previous-descriptor hash where applicable;
- outer `T`, group count, and ordered group records;
- inner `t_g`, admin counts, and ordered role records;
- each role's `role_id`, `entity_id`, and host public key;
- attestation-reference hash supplied by the application;
- outer and inner commitments;
- public shares and current supergroup public key;
- tweak state, once implemented.

Provide:

- `confederation_config_len`;
- `confederation_config_parse`;
- `confederation_config_serialize`;
- `confederation_config_validate`;
- `confederation_config_hash`;
- `confederation_access_analyze`.

Validation must reject:

- invalid threshold relationships;
- duplicate group or role identifiers;
- duplicate host keys anywhere in the nested session;
- noncanonical order or encoding;
- invalid points or commitments;
- inconsistent inner constant commitments;
- arithmetic overflow in lengths or counts.

`confederation_access_analyze` should return the minimum signing coalition and
minimum blocking set under the supplied entity map. Documentation must state
that these values are only as reliable as the external attestation.

### 3.2 Size and memory policy

Start with a total-role target of 128, matching the existing FROST/ChillDKG
ceiling. Since every group has at least two admins, this implies at most 64
groups.

During Phase 1, derive exact caps for:

- total roles;
- groups;
- total coefficients `T + sum(t_g - 1)`;
- helper count in masking;
- old plus new participants during resharing.

Use caller-allocated buffers for variable-size configurations, messages, nonce
transcripts, and `O(K^2)` masking data. Provide `*_len` helpers with checked
arithmetic. Avoid large variable-size stack arrays and avoid hidden allocation
inside the library.

Opaque state objects should contain only bounded metadata and fixed-size
secrets. Secret state must be consumable exactly once and cleansed on every exit
path.

### 3.3 Roles and faults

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

### 3.4 API families

The final public API should have these families without exposing internal
polynomial state:

- **Configuration:** parsing, validation, hashing, and access analysis.
- **DKG:** participant/coordinator steps, finalization, investigation, recovery,
  and recovery acknowledgments.
- **Signing:** nonce aggregation, confirmation sign/verify, member sign/verify,
  group aggregate/verify, outer aggregate, and final verification.
- **Inner enrollment:** request generation/verification, helper steps, target
  finalization, and descriptor update.
- **Outer enrollment:** old-helper masking, masked dealing, new-member
  verification, and finalization.
- **Resharing:** old/new configuration preparation, helper steps, new-member
  finalization, and epoch transition.

The signing function must require a valid confirmation certificate. Callers must
not be able to skip the confirmation round simply by omitting an optional
argument.

## 4. Phased implementation

### Phase 0: Freeze the implementable protocol profile

Before writing C protocol code, produce a normative specification from
`doc/nested-dkg.md`.

Define exactly:

- canonical integer, point, role, group, and descriptor encodings;
- all tagged-hash names and preimages;
- participant and coordinator state machines;
- maximum sizes and failure behavior;
- DKG certificate and recovery format;
- Option A confirmation-certificate format;
- nonce and key parity rules;
- aggregate-nonce infinity behavior;
- tweak accumulator behavior and the point at which tweaks are supported;
- old/new epoch transitions and stale-state rejection;
- abort, blame, and investigation semantics.

Build an independent stdlib-only Python model in
`tools/test_vectors_confederation_generate.py`. Include the A/B/C example and
the masked outer-enrollment construction.

**Exit gate:**

- Cryptographic review of Option A and masked enrollment/resharing.
- Independent confirmation that the specification no longer contains the
  original unmasked section 9 leak.
- Python vectors for initial DKG and the 2-of-3 A-and-B signing example.
- Explicit list of deferred features and unsupported configurations.

### Phase 1: Build scaffolding and configuration model

Implement:

- the module option and dependency wiring;
- public header and internal file skeleton;
- descriptor parsing, serialization, validation, and hashing;
- role/entity records and unique-host-key enforcement;
- minimum signing/blocking-set computation;
- size helpers and fault taxonomy.

Add unit tests for:

- canonical round trips;
- trailing bytes and noncanonical ordering;
- duplicate host keys across different groups;
- invalid thresholds and coordinates;
- commitment consistency;
- the `(4,4)`, `(3,3)`, and `(2,2)` overlap examples;
- intentionally incorrect entity maps, demonstrating that the library cannot
  attest them.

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
- host public-key generation and role-pair ECDH pads;
- transcript hashing and CertEq-style confirmation.

Then implement the DKG flow:

1. `dkg_participant_step1`
   - generate the dealer's outer polynomial;
   - generate constrained inner polynomials;
   - publish outer and nonconstant inner commitments;
   - publish proof of possession, encryption nonce, and encrypted evaluations.
2. `dkg_coordinator_step1`
   - validate and aggregate messages;
   - broadcast the full transcript.
3. `dkg_participant_step2`
   - independently derive every inner constant commitment;
   - decrypt and verify every evaluation;
   - compute the leaf share and public outputs;
   - sign the transcript.
4. `dkg_coordinator_finalize`
   - collect and verify all participant signatures;
   - issue the certificate and public descriptor.
5. `dkg_participant_finalize`
   - verify the certificate;
   - return only the caller's leaf share and authenticated public state.

Add investigation and recovery only after the happy path is stable. Recovery
must reproduce only the recovering role's share and must carry an epoch.

**Exit gate:**

- The A/B/C DKG in `doc/nested-dkg.md` completes with matching Python outputs.
- All outer and inner commitment invariants hold.
- The coordinator cannot supply an inner constant commitment.
- Invalid shares, duplicate messages, inconsistent transcripts, and bad
  certificates abort cleanly.
- Secret dealer material is cleared on success and failure.

### Phase 3: Option A hierarchical signing

Implement:

1. Per-role nonce generation using FROST nonce objects where compatible.
2. Full canonical nested nonce-transcript construction and aggregation.
3. Confirmation signing and complete-certificate verification.
4. Global `b`, effective nonce `E`, `rho`, challenge `e`, and key parity `gamma`.
5. Member partial signing and verification.
6. Group partial aggregation and verification against `Y_g`.
7. Outer aggregation and final BIP340 verification.

Initially accept only an identity tweak state internally if the final tweak
specification is not ready. Reject nonzero tweaks rather than silently
mishandling them.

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

### Phase 4: Inner-admin enrollment and repair

Build a confederation driver around the existing reduced FROST enrollment API:

- map the group's `Y_g` to flat `thresh_pk`;
- use contiguous inner IDs and the group's public-share table;
- bind the operation to the full nested descriptor and fresh `session_id32`;
- validate the signed target request and expected helper set;
- derive and verify the expected public share;
- atomically update the inner descriptor.

For repair, require the requester to match the attested entity registered for
that exact role. Role transfers require an explicitly authorized recovery or
resharing operation.

**Exit gate:**

- Enrollment preserves X, F, `y_g`, and all existing shares.
- Repair reproduces the original share and is clearly distinguished from
  rotation.
- A requester cannot obtain a second role merely by naming an existing admin ID.
- Non-helpers and helpers with inconsistent descriptors cannot complete a
  session.
- Signing succeeds after the updated public-share table is installed
  everywhere.

### Phase 5: Masked outer-group enrollment and whole-group repair

Implement the shared masking engine first:

- full and triangular delta generation;
- confidential delta routing;
- public delta point commitments;
- row verification against weighted old public shares;
- masked column sums and their public commitment derivation.

Then implement outer enrollment:

1. Select old outer groups and inner helper sets.
2. Compute combined weights at the new group coordinate.
3. Exchange and verify masked deltas entirely within the old helper set.
4. Deal each masked `sigma_v` into the new group using fresh inner polynomials.
5. Verify dealer constant commitments against delta commitments.
6. Aggregate the new inner polynomial and verify `Y_h = F(alpha_h) * G`.
7. Certify and atomically install the extended outer descriptor.

Use the same machinery for whole-group repair and membership replacement.

**Exit gate:**

- Adding group D preserves X, F, and every existing group's shares.
- A new group's quorum obtains only `y_D`, not old helper leaf shares.
- The exhaustive 4,096-role-coalition model passes for full and triangular
  masking.
- The test-only unmasked reference exhibits the historical leak, proving the
  checker has teeth.
- Overlap between old helpers and new recipients is handled by entity-aware
  coalition analysis.
- Incorrect delta commitments, masked sums, dealer evaluations, and final
  descriptors abort.

### Phase 6: General nested resharing and epoch transitions

Reuse the masking engine for full nested resharing:

- accept separate old and new descriptors and thresholds;
- compute old weighted shares at zero;
- mask them inside the old helper set;
- deal fresh outer and inner polynomials with masked column-sum constants;
- verify X remains unchanged;
- issue fresh shares to every remaining admin;
- increment the epoch and link the new descriptor to the old one.

Support:

- fixed-configuration proactive rotation;
- group and admin removal;
- membership replacement;
- inner and outer threshold changes;
- group addition when rotating existing shares is acceptable.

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

### Phase 7: Tweaks and remaining feature work

Complete the tweak design and implementation:

- constant public tweak application to leaf shares and constant commitments;
- preservation of outer and inner interpolation relations;
- tweak transcript and descriptor state;
- `g`, `gacc`, and `tacc` handling;
- exactly-once final tweak contribution during outer aggregation;
- odd/even key-parity test cases.

If desired, implement zero-secret refresh as a specialization after general
resharing is stable.

Only begin Option B if a separate cryptographic specification and review
establish its security. Do not expose it merely because the algebra matches
Prefractal.

**Exit gate:**

- Tweaked and untweaked signatures verify correctly for both key parities.
- Tweak mismatch and inconsistent tweak-cache attempts fail.
- No tweak is applied twice at group or outer aggregation.
- Unsupported Option B APIs remain absent rather than experimental stubs.

### Phase 8: Hardening, documentation, and experimental release

Complete:

- independent Python/C known-answer vector comparison;
- parser and coordinator fuzzing;
- constant-time tests under Valgrind;
- secret-cleansing and failure-path review;
- benchmark measurements for DKG, signing, enrollment, and resharing;
- caller-buffer overflow and `SIZE_MAX` checks;
- `src/modules/confederation/confederation.md`;
- a complete example covering DKG, signing, enrollment, and resharing;
- README and `doc/nested-dkg.md` updates describing the exact implemented
  profile.

Run the project's complete standard build and test suite, not just
confederation tests.

**Exit gate:**

- No unresolved security-critical findings.
- Independent cryptographic review of DKG, Option A, and masked lifecycle
  protocols.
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
- whole-group loss and repair;
- admin and group addition, removal, and replacement;
- inner and outer threshold changes;
- consecutive proactive epochs;
- stale recovery data and rollback attempts;
- full and triangular masking under overlapping membership;
- the original unmasked section 9 attack as a test-only regression;
- minimum signing and blocking sets under several entity maps;
- repair attempts aimed at acquiring a second role;
- invalid member partials, invalid group partials, and invalid final signatures;
- maximum supported configuration sizes and arithmetic-overflow boundaries.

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
./build-confederation/bin/confederation_example
```

Also run the module's test target directly when supported:

```bash
./build-confederation/bin/tests --target=confederation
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
./confederation_example
```

Additionally verify:

- configuration without experimental mode rejects confederation;
- default configuration excludes it;
- confederation builds with ChillDKG explicitly disabled;
- implied FROST, FROST-enrollment, Schnorr, and ECDH settings appear correctly
  in both configuration summaries;
- symbol and ABI checks show only intended exports;
- test and build artifacts are not committed.

## 7. Recommended milestone boundaries

To avoid an oversized review, land the work in this order:

1. **M1:** protocol profile, build scaffolding, and descriptor model.
2. **M2:** nested DKG and vectors.
3. **M3:** Option A signing and end-to-end example.
4. **M4:** inner enrollment and repair.
5. **M5:** masked outer enrollment and coalition regressions.
6. **M6:** general nested resharing and epochs.
7. **M7:** tweaks and feature completion.
8. **M8:** hardening, independent review, and experimental release.

M3 is the first useful end-to-end prototype. M6 is the first functionally
complete key-lifecycle prototype. M8 is the earliest point at which the module
should be described as a reviewed experimental implementation rather than a
research sketch.
