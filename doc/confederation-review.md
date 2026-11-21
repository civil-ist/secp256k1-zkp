# Confederation independent review package

**Status: the release owner accepted M0 on 2026-11-21 (section 20.6). The
reviewer accepted four scopes with limitations (section 19, commit
`26beb309`): the initial DKG, the confidential channel, Option A signing, and
transitions and recovery. The reviewer's last independent decision on full
masking is "changes required" (F-31, F-36). On the release owner's
instruction the reviewer then wrote the changes that answer those two
findings (section 20), so full masking as changed has no independent review;
its acceptance is the release owner's. F-30, F-35, F-38, F-24, and F-25 are
open. No signed sign-off has been recorded. Section 21 is the intake of the
distributed DKG and signing step interfaces, which await review.**
This document is an intake
and acceptance record
for the gates in `src/modules/confederation/security.md`. Blank, unchecked, or
"unreviewed" records must not be interpreted as approval.

## 1. Review baseline and decision rule

The reviewed baseline is commit `4b61922a` for section 17. Section 15 used
`4a73caa6`, section 13 used
`6c75cf33` and section 10 used
`1bc51f05`. The section 8 review used `c0a54e3b`, which differs from the earlier
candidate baseline `74ab3ad3` only in documentation; the C module is unchanged
between `33972444` and `c0a54e3b`. Reviewers must replace this with the exact
commit they inspect
if it changes. Generated artifacts must be regenerated from that checkout rather
than treated as independent evidence.

M0 cannot exit until the release owner records the protocol owner, independent
security reviewer, test owner, and release owner in `security.md`, and the
independent security reviewer accepts every M0 scope in section 2. A reviewer
must be independent of the design and implementation being reviewed. Authorship
of this package, implementation work, tests, or review preparation by an agent
does not satisfy that requirement.

Decisions are scoped to an exact commit and protocol version. A later protocol
change invalidates the affected decision until the reviewer explicitly extends
or renews it. Tests, coalition enumeration, and successful builds support a
review but cannot substitute for one.

## 2. Required M0 decisions

The reviewer must give a separate decision for every row. "Changes required"
and "rejected" do not unblock implementation. "Accepted with limitations" must
list enforceable limitations in the referenced report and in `security.md`.

| Scope | Normative material | Required decision focus | Decision |
| --- | --- | --- | --- |
| Initial DKG | `confederation-protocol.md` section 7 | Malicious dealers, rogue keys, Feldman relations, transcript agreement, abort and blame | **Accepted with limitations** (section 15, renewed in section 17, 2026-11-21): F-35, F-30 |
| Confidential channel | Protocol section 6 | ECDH context binding, self-pads, domain separation, aggregation and investigation | **Accepted with limitations** (section 13, renewed in section 17, 2026-11-21): F-35, F-28 |
| Option A signing | Protocol section 8 | Global binding transcript, confirmation, nonces, concurrency, parity, Lagrange products and verification | **Accepted with limitations** (section 13, 2026-11-21; unchanged in section 15): F-24, F-25 |
| Full masking | Protocol sections 11 and 12 | Delta privacy, overlap, commitments, malicious helpers and transition composition | **Changes required** by the reviewer (section 19, 2026-11-21): F-31, F-36. Both then addressed by reviewer-written changes and the scope **accepted by the release owner** (section 20); no independent review of the changes |
| Transitions and recovery | Protocol sections 3, 4 and 13 | Authorization, epochs, conflicting certificates, rebind, rollback and RecoveryPackage cryptography | **Accepted with limitations** (section 10, 2026-11-21; renewed in section 17 at `4b61922a`). The release owner accepted the section 10 decision, and the reviewer's independence for it, on 2026-11-21 (section 11.1) |
| Distributed DKG step interface | Implementation plan section 3.8; protocol sections 7.1 to 7.6 | Each role's checks before it authorizes, fault attribution, the acknowledge-after-store order, statelessness and what an application must store | **Pending**: intake in section 21 (`a56e4a57`); no review decision |
| Distributed signing step interface | Implementation plan section 3.8; protocol section 8 | Signer-side `D_sign` check, signer-state copy and reuse, fresh randomness, the re-expressed one-process `sign` | **Pending**: intake in section 21 (`78cf4ebc`); no review decision |

The original unmasked enrollment construction is insecure test-only control
material. Acceptance must explicitly confirm that it is excluded from every
implementable path.

## 3. Artifacts supplied to reviewers

- `doc/confederation-protocol.md`: candidate normative protocol.
- `doc/nested-dkg.md`: design rationale and constructions; subordinate to the
  candidate protocol where they differ.
- `src/modules/confederation/security.md`: claims, assumptions, non-goals,
  current role assignments, and release checklist.
- `tools/test_vectors_confederation_generate.py`: stdlib-only executable
  algebraic model with real secp256k1 arithmetic.
- `doc/confederation-vectors.json` and `src/modules/confederation/vectors.h`:
  generated A/B/C DKG, investigation, Option A, BIP340, genesis transition-
  certificate, signed-dealer-record, masking-agreement, and RecoveryPackage
  vectors. C cross-checks purpose-bound transition evidence, same-role misuse,
  exact recovery issuance, opening, and wrong-key/tamper rejection. Python
  rejects substituted dealer records, split helper sets, altered matrices,
  unapproved rosters, and target-group rebuild helpers.
- `tools/confederation_coalition_check.py`: information-theoretic,
  honest-but-curious regression model for one worked configuration.
- `doc/confederation-coalition-report.json`: generated 4,096-coalition report
  and insecure unmasked control.
- `include/secp256k1_confederation.h` and `src/modules/confederation/`: M1 C
  configuration, transition, access, opaque-share, and recovery implementation.
  These artifacts do not contain the gated protocol state machines.

The coalition model covers public-secret algebra only as documented in
`security.md`; it is not a proof against malicious participants and does not
model every configuration. The Python model shares the candidate design and is
not an independent cryptographic review merely because its implementation is
separate from C.

## 4. Review questions that need explicit answers

1. Does at least one honest, random dealer suffice for the stated DKG secrecy
   and key-integrity claims under the specified coordinator model?
2. Are summed ciphertexts plus on-demand per-dealer investigation sufficient
   for every specified verification and fault-attribution behavior?
3. Does every confidential pad bind the operation, session, descriptors, roles,
   dealer, recipient, and transition context needed to prevent cross-protocol
   and replay reuse?
4. Does the Option A confirmation certificate prevent session disagreement
   without introducing a reusable-nonce or concurrent-session vulnerability?
5. Are nonce generation, consumption, rollback, and erasure requirements
   implementable as stated, including nested coordinator restarts?
6. Does full masking hide old helper leaf shares for overlapping old-helper and
   new-recipient coalitions, including the public delta commitments?
7. Are operation-specific signer and acknowledgment rules sufficient, and is
   every conflicting-certificate case detected or quarantined rather than
   silently resolved?
8. Does recovery authenticate before decryption, bind all relevant metadata,
   and reject valid scalars whose public shares or roles are no longer current?
9. Are the signing and proactive-security claims exactly stated, including the
   unavoidable revocation limits of an already authorized old coalition?
10. Which claims remain unproven even after acceptance, and what limitations
    must appear in the experimental API documentation?

## 5. Reproducing the candidate evidence

Run from the reviewed checkout. These commands verify artifacts and the M1
implementation; they do not exercise unimplemented DKG or signing state
machines.

```bash
python3 tools/test_vectors_confederation_generate.py
python3 tools/confederation_coalition_check.py
git diff --exit-code -- \
  doc/confederation-vectors.json \
  doc/confederation-coalition-report.json \
  src/modules/confederation/vectors.h

cmake -S . -B build-confederation \
  -DSECP256K1_EXPERIMENTAL=ON \
  -DSECP256K1_ENABLE_MODULE_CONFEDERATION=ON \
  -DSECP256K1_BUILD_TESTS=ON \
  -DSECP256K1_BUILD_EXAMPLES=ON \
  -DSECP256K1_BUILD_CTIME_TESTS=ON
cmake --build build-confederation
ctest --test-dir build-confederation --output-on-failure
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

For Autotools, use the standard configuration from section 6 of the
implementation plan, then run:

```bash
make check
./tests --target=confederation
./noverify_tests --target=confederation
```

At the M1 baseline, the expected results are 458 passing CMake tests, 10
passing Autotools test groups, successful BIP340 verification, no full-masking
violations in 4,096 coalitions, and exactly 256 `learns_x` violations in the
insecure unmasked control. Later commits may change these counts only with an
explained test or protocol change. At the remediated baseline `1bc51f05` the
CMake count is 466: the remediation added four confederation tests, and each
runs in both test binaries. At `6c75cf33` it is 470, after two reference-vector
tests were added.

## 6. Finding and sign-off records

Each finding should include a stable identifier, severity, affected commit and
section, attacker capabilities, concrete failure or counterexample, and a
specific remediation. The protocol owner must record the resolving commit and
the reviewer must confirm closure; implementation changes alone do not close a
finding.

Use one record per scope in section 2:

```text
Scope:
Reviewer name and organization:
Independence relationship:
Reviewed commit and protocol version:
Report or finding-record location:
Decision: accepted / accepted with limitations / changes required / rejected
Limitations and required follow-up:
Reviewer signature or authenticated approval reference:
Date:
```

The release owner must link the completed records from this section before
marking M0 complete. Completed records:

- [Section 8](#8-implementation-review-of-the-m1-module-2026-11-20):
  implementation review of the M1 module, 2026-11-20. Decision: changes
  required. It accepts no M0 scope. Superseded by section 10.
- [Section 9](#9-remediation-record): per-finding remediation and verification
  evidence from the protocol owner, with the reviewer's closure column filled
  in on 2026-11-21. This is not a review decision.
- [Section 10](#10-re-review-of-the-m1-remediation-2026-11-21): re-review of
  the remediated M1 module, 2026-11-21. Decision: accepted with limitations,
  with one open correction (F-06). It accepts the transitions and recovery
  scope with limitations, subject to the release owner's ruling on reviewer
  independence, and no other M0 scope.
- [Section 11](#11-release-owner-decisions): the release owner's acceptance of
  the section 10 M0 decision and the instruction to review the remaining
  scopes, 2026-11-21. Neither is an M0 exit.
- [Section 12](#12-re-review-remediation-record): protocol-owner remediation
  for F-06 and F-17 through F-21, with the reviewer's closure column filled in
  on 2026-11-21. This is not a review decision.
- [Section 13](#13-m0-protocol-review-and-closure-of-the-section-10-findings-2026-11-21):
  review of the four remaining M0 scopes and closure of the section 10
  findings, 2026-11-21. Initial DKG and full masking: changes required.
  Confidential channel, Option A signing, and transitions and recovery:
  accepted with limitations. Superseded by sections 15 and 17.
- [Section 14](#14-initial-dkg-and-masking-remediation-record):
  protocol-owner remediation for the two scopes requiring changes and their
  related findings, with the reviewer's closure column filled in on
  2026-11-21. This is not a review decision.
- [Section 15](#15-re-review-of-the-dkg-and-masking-remediation-2026-11-21):
  re-review of that remediation, 2026-11-21. Initial DKG: accepted with
  limitations. Full masking: changes required. The other three scopes stay
  accepted with limitations.
- [Section 16](#16-full-masking-remediation-record): protocol-owner
  remediation for full masking and related findings, with the reviewer's
  closure column filled in on 2026-11-21. This is not a review decision.
- [Section 18](#18-cross-session-masking-remediation-record-reviewer-closure-pending):
  protocol-owner remediation for cross-session disclosure, rotation evidence,
  channel definitions, and recipient-side models, with the reviewer's closure
  column filled in on 2026-11-21. This is not a review decision.
- [Section 17](#17-re-review-of-the-full-masking-remediation-2026-11-21):
  re-review of that remediation, 2026-11-21. Full masking: changes required.
  The other four scopes stay accepted with limitations. M0 has not exited.
  Superseded by section 19.
- [Section 19](#19-re-review-of-the-cross-session-masking-remediation-2026-11-21):
  re-review of the section 18 remediation, 2026-11-21, commit `26beb309`.
  Full masking: changes required (F-31 remaining part, F-36). The other four
  scopes stay accepted with limitations. M0 has not exited.
- [Section 20](#20-remediation-of-f-31-and-f-36-by-the-reviewer-and-m0-acceptance-by-the-release-owner-2026-11-21):
  changes for F-31 and F-36 written by the reviewer on the release owner's
  instruction, and the release owner's acceptance of M0. Not an independent
  review of those changes.

## 7. Later implementation reviews

M0 acceptance only permits the corresponding implementation work to begin; it
is not approval of that implementation. DKG, signing, tweaks, enrollment,
refresh, and resharing require the focused follow-up reviews identified by the
implementation plan. Experimental release additionally requires implementation
review of secret handling, constant-time behavior, malformed inputs, failure
paths, and the final test evidence.

Until those records exist, the module remains experimental, unreviewed, and
unsuitable for protecting value.

### 7.1 Implementation status through M8

The implementation now includes the initial nested DKG, Option A signing and
tweaks, inner enrollment and repair, group-local refresh, full-masked outer
enrollment, general nested resharing, and a high-level DKG/signing orchestration
API with public and internal lifecycle examples, a benchmark, and a parser fuzz
harness. A separate integration
test creates three ChillDKG groups and verifies an all-of-three Prefractal
signature with no plain cosigner. Public DKG artifacts
match the independent Python model byte-for-byte, lifecycle tests exercise
threshold changes and group removal, and all 505 CMake tests and 13 Autotools
test groups pass, together with sanitizer and Valgrind checks.

These are implementation results, not review decisions. No independent
implementation review of this new code has been recorded in this section.
Independent implementation review of secret handling, constant-time behavior,
malformed inputs, failure paths, and the high-level API remains required before
experimental release. The protocol-review limitations above remain in force:
full masking as changed has no independent protocol review, F-24 and F-25 are
not independently closed, and the F-30 model and F-35 wording findings remain
open.

## 8. Implementation review of the M1 module, 2026-11-20

The decisions, answers, and sign-off records in this section are superseded by
section 10. The finding descriptions in 8.4 remain the reference for F-01 to
F-16.

### 8.1 Reviewer, scope, and independence

- **Reviewer:** Claude (Claude Fable 5.2, an AI model made by Anthropic),
  assigned as independent security reviewer by the release owner,
  Kgothatso Ngako.
- **Reviewed commit:** `c0a54e3b`, protocol version 1.
- **Scope:** the C code that exists today: `include/secp256k1_confederation.h`
  and `src/modules/confederation/` (descriptors, transition certificates,
  access analysis, opaque shares, recovery envelopes, and their tests), read in
  full against protocol sections 2 to 5 and 13.
- **Out of scope:** initial DKG, the confidential channel, Option A signing, and
  full masking. No C code exists for them and their protocol sections were read
  only for context. Their rows in section 2 stay unreviewed.

**Independence relationship.** The reviewer is an AI model, not a human
cryptographer or an outside organization. This review was carried out in a
single session that started from the committed repository with no record of how
the design or code was produced. The reviewed commits carry only the owner's
authorship, so the reviewer cannot confirm or exclude that the same model
family assisted with the specification, implementation, or tests. Section 1
says agent-authored work does not satisfy the independence requirement. Whether
an AI reviewer satisfies it is the release owner's decision, and this record
should not be read as settling it. The findings below can be checked by anyone
against the cited lines.

**Method.** Every line of the module was read, then compared with the protocol
text and with the conventions of the sibling modules in this repository. The
section 5 commands were run. Findings F-06 and F-09 were confirmed by tool
output and arithmetic respectively. All other findings were established by
code inspection only; no new test programs were written or run for them, so
each should be confirmed with a regression test when it is fixed. No fuzzing
was performed.

### 8.2 Evidence reproduced

| Check | Result |
| --- | --- |
| Regenerate vectors and coalition report, then `git diff --exit-code` | Pass, no drift; 4,096 coalitions with no full-masking violation; 256 `learns_x` violations in the unmasked control |
| CMake experimental build | Builds |
| `ctest` | 458 of 458 pass |
| `tests --target=confederation`, `noverify_tests --target=confederation` | Pass |
| Autotools `make check` with the implementation-plan flags | 10 of 10 test groups pass, no compiler warnings |
| Default build | Exports 0 confederation symbols; the experimental build exports the 23 declared functions |
| Module enabled without experimental mode | Configuration is rejected, as intended |
| AddressSanitizer and UBSan, confederation target | Pass, no reports |
| Valgrind memcheck, confederation target | **Fails**: read of uninitialised memory in `access_impl.h:79` (finding F-06) |

The existing tests exercise one positive transition path (admin enrollment) and
a small number of negative cases. Passing them says little about the
transition rules, which is where the serious findings are.

### 8.3 Decisions

| Component | Files | Decision |
| --- | --- | --- |
| RPD and KSD descriptors | `config.h`, `config_impl.h` | Accepted with limitations (F-05, F-07, F-13, F-14) |
| Access analysis | `access_impl.h` | Changes required (F-06). The computed values are correct |
| Transition certificates | `transition.h`, `transition_impl.h` | **Changes required** (F-01 to F-05, F-09, F-10) |
| Opaque shares | `share_impl.h` | Accepted with limitations (F-08, F-12, F-13) |
| Recovery envelopes | `recovery.h`, `recovery_impl.h` | Accepted with limitations as an experimental candidate (F-08, F-11, F-12, F-15) |
| Tests | `tests_impl.h` | Changes required (F-16) |

Overall decision for the M1 implementation: **changes required**. The
transition validator must not be relied on to gate installation of a new
descriptor until F-01 and F-02 are fixed and re-reviewed. Nothing in this
review accepts an M0 scope or permits later protocol work to begin.

### 8.4 Findings

Severity reflects the intended role of the code once protocol state machines
depend on it. Nothing depends on it today.

| ID | Severity | Summary |
| --- | --- | --- |
| F-01 | Critical | Helper quorum is not enforced when the target group is absent from the old RPD |
| F-02 | High | The validator never compares the new state with the old state |
| F-03 | Medium | Genesis certificates are not tied to genesis version values |
| F-04 | Medium | Signer and acknowledgment evidence cannot be told apart |
| F-05 | Medium | Host keys are unique by encoding but verified by x-coordinate only |
| F-06 | Medium | Access analysis reads uninitialised memory |
| F-07 | Medium | Serializing a `const` KSD modifies it |
| F-08 | Low | No check that the context can do secret-key multiplication |
| F-09 | Low | Transition hash buffer is too small for the largest certificates |
| F-10 | Low | Array index one past the end for outer enrollment at 64 groups |
| F-11 | Low | Recovery tag comparison is variable-time |
| F-12 | Low | Outputs are not cleared on failure |
| F-13 | Low | Descriptors are used before they are validated |
| F-14 | Low | Opaque types are accessed through struct casts with weak size checks |
| F-15 | Low | Specification and implementation disagree in several places |
| F-16 | Low | Test coverage is well short of the Phase 1 list |

**F-01, Critical. Helper quorum is not enforced when the target group is absent
from the old RPD.** `transition_impl.h:263-264`, `303-305`, `316`. For admin
enrollment, admin repair, and group refresh, the recipient's `group_id` is
range-checked against the *new* RPD and then used to index
`old_rpd->groups[]`. If the group does not exist in the old RPD, the lookup
reads an unpopulated, zero-filled record, so the required helper count and the
old share epoch both evaluate to zero. The helper requirement of protocol
section 4.2 is then vacuous, and acceptance rests only on recipient signatures,
which are verified against host keys named in the new RPD. The same
out-of-range lookup lets outer rebuild (operation 5) stand in for outer
enrollment. *Fix:* reject operations 1, 2, 3, and 5 unless
`group_id < old_rpd->n_groups`, and add negative tests.

**F-02, High. The validator never compares the new state with the old state.**
`transition_impl.h:231-275`, `277-337`, `339-394`. `transition_validate`
checks that each descriptor pair is internally consistent, that hashes and
counters match the certificate, and that the listed roles signed. The
transition code does not read `X`, any commitment, any public share, any
roster, threshold, or host key, or `previous_rpd_hash`
(`config_impl.h:191`, `239` are its only uses). Consequences:

- a group-local operation, authorized by one group's inner quorum, is accepted
  even when the successor differs outside that group, which contradicts the
  nested access rule in `security.md` section 1;
- `X` continuity, required by protocol sections 9 to 12, is not enforced for
  any operation;
- share epochs of unaffected groups are unconstrained for operations 1, 3, 4,
  and 5, and the RPD hash chain is never checked.

Protocol section 4.2 has non-helpers install new descriptors on the strength of
this validation, so the missing rules are a security boundary, not a
convenience. *Fix:* add per-operation continuity rules to both the
specification and the validator. At minimum:

- every non-DKG operation: `new_rpd.previous_rpd_hash` equals the old RPD hash
  and `new_ksd.X` equals `old_ksd.X`;
- admin enrollment: the RPD is unchanged except for one appended role in the
  target group and `config_seq`; outer and inner commitments and all existing
  public shares are unchanged; no epoch changes;
- group refresh: the roster and policy are unchanged; only the target group's
  non-constant inner commitments, public shares, and epoch change;
- outer enrollment: exactly one group is appended; everything existing is
  unchanged;
- outer rebuild: only the target group's roster, non-constant commitments,
  public shares, and epoch change;
- reshare and full refresh: `X` is unchanged; full refresh also keeps the
  roster and policy.

**F-03, Medium. Genesis certificates are not tied to genesis version values.**
`transition_impl.h:233-235`. For operation 0 the function returns after
comparing only the certificate's own `new_config_seq` and `new_outer_epoch`
fields with 1. It does not compare them with the new RPD, does not require
every `share_epoch_g` to be 1, does not require `previous_rpd_hash` to be
absent, and leaves the old counters and old epoch vector unconstrained.
Protocol section 4.1 requires all of these. *Fix:* check the new RPD's values
directly and require the old fields to be zero and empty.

**F-04, Medium. Signer and acknowledgment evidence cannot be told apart.**
`transition_impl.h:282-297`; protocol section 4.2. Helpers and recipients sign
the same `transition_hash` with the same key. A role that is both, which is
every role in a DKG and every dealer in a refresh, has one signature satisfy
both requirements. An acknowledgment therefore does not show that the recipient
verified and stored its new share after authorization. This is a
specification issue that the code inherits. *Fix:* sign distinct tagged
messages for authorization and acknowledgment, or bind the purpose and role
into the signed message.

**F-05, Medium. Host keys are unique by encoding but verified by x-coordinate
only.** `config_impl.h:173-177` compares 33-byte encodings.
`transition_impl.h:212` verifies BIP340 signatures against bytes 1 to 32 only.
Two roles whose keys share an x-coordinate and differ in parity pass the
uniqueness check, yet one secret controls both and one signature verifies for
both. *Fix:* compare x-coordinates in the duplicate check, or require even-Y
host keys, and state the signature scheme in protocol section 6.1.

**F-06, Medium. Access analysis reads uninitialised memory.**
`access_impl.h:66`, `78-82`. The per-coalition `entities` array is never
initialised and slots belonging to roles outside the current coalition are
compared. Valgrind memcheck reports this as an error when it runs
`noverify_tests --target=confederation`. The reviewer checked that the
returned counts are nonetheless correct for any slot contents, because a slot
is only ever written with its own role's entity. *Fix:* compare only against
slots populated in the current coalition, or zero the array. Add memcheck to
the section 5 commands.

**F-07, Medium. Serializing a `const` KSD modifies it.** `config_impl.h:88`,
`recovery_impl.h:124`, `164`. `secp256k1_eckey_pubkey_serialize33` normalizes
its argument in place (`eckey_impl.h:41-42`), and the module casts away
`const` to call it on points stored in the caller's descriptor. Parsed points
can hold a non-normalized y, so the first hash or serialization writes to an
object the API declares read-only. Two threads using one KSD concurrently is a
data race. *Fix:* serialize from a local copy.

**F-08, Low. No check that the context can do secret-key multiplication.**
`share_impl.h:37`, `65`. Every sibling module guards generator multiplication
with `ARG_CHECK(secp256k1_ecmult_gen_context_is_built(...))`. The share and
recovery functions do not, so a context without that capability produces
unspecified results instead of an illegal-argument callback. *Fix:* add the
check to `share_wrap`, `share_validate`, `share_rebind`, `recovery_issue`, and
`recovery_open`.

**F-09, Low. Transition hash buffer is too small for the largest
certificates.** `transition_impl.h:131`. The buffer is 3,840 bytes. The
unsigned envelope is 288 bytes plus 12 per epoch record plus 8 per role, which
reaches 3,872 bytes with two 64-group epoch vectors and two 128-role arrays.
A reshare between maximum-size configurations with 125 or more helpers cannot
be hashed or validated. The writer is bounds-checked, so this is a clean
failure, not memory corruption. *Fix:* size the buffer from both vectors and
both arrays, and assert it at compile time.

**F-10, Low. Array index one past the end for outer enrollment at 64 groups.**
`transition_impl.h:269-270`. When the old RPD already has 64 groups,
`new_epochs[64]` is read before any range check. The read stays inside the
enclosing object but is outside the array. *Fix:* require
`group_id < new_rpd->n_groups` first.

**F-11, Low. Recovery tag comparison is variable-time.** `recovery_impl.h:159`,
`256` compare HMAC tags with `secp256k1_memcmp_var`, and the computed tag is
left on the stack when it does not match. Impact is limited because an opened
scalar must also match the public share. *Fix:* use a constant-time comparison
and clear the computed tag on every path.

**F-12, Low. Outputs are not cleared on failure.** `share_wrap`
(`share_impl.h:117-128`) leaves the secret scalar in `out` if its final
validation fails, and `recovery_open` inherits that. The four parsers leave
partly parsed data with a valid magic value in `out`.
`transition_hash` (`transition_impl.h:136`) checks only the magic and
`transition_check_successor` (`476-489`) checks nothing, so both accept an
object whose parse failed. Implementation plan section 3.3 requires cleansing
on failure. *Fix:* zero outputs on every failure path.

**F-13, Low. Descriptors are used before they are validated.**
`share_impl.h:113-114` and `recovery_impl.h:154-164` index the KSD's public
shares and walk the RPD's roles before either descriptor is validated; every
other entry point validates first. `rpd_validate` sums role counts
(`config_impl.h:153`) before bounding each one. These matter only for objects
not produced by the parsers. *Fix:* validate first, and bound each count before
summing.

**F-14, Low. Opaque types are accessed through struct casts with weak size
checks.** `config_impl.h:122-136`, `transition.h:69-83`, `recovery.h:30-36`.
Sibling modules copy opaque types in and out with load and save helpers. This
module casts the `unsigned char` storage to internal structs, which leans on
aliasing and alignment behaviour the C standard does not guarantee. The size
checks at `config_impl.h:145` and `356` run only in VERIFY builds, and the
transition, share, and recovery types have none. *Fix:* use compile-time size
assertions, and either follow the load/save convention or document the
assumption.

**F-15, Low. Specification and implementation disagree in several places.**

- Protocol section 4.2 item 7 says epoch vectors hold "all affected group
  IDs". The code requires every group in order
  (`transition_impl.h:218-229`).
- `recovery_parse` requires `current_ksd` and `current_rpd` and never reads
  them (`recovery_impl.h:213-258`).
- `recovery_issue` accepts any `operation` value and any transition hash.
- Implementation plan section 6 runs a `confederation_example` binary. No such
  example exists.
- Phase 1 lists "size helpers and fault taxonomy". Neither is implemented.

*Fix:* make each pair agree, in whichever direction the protocol owner
chooses.

**F-16, Low. Test coverage is well short of the Phase 1 list.** Only admin
enrollment has a positive transition test. There are no tests for operations
0 and 2 to 7, for a removed role, for duplicate host keys across groups, or
for maximum-size descriptors. The conflict test shows that a second
certificate is not a successor of the new state. It does not show conflict
detection, which the library does not implement. No constant-time test covers
the functions that take host secret keys and share scalars; `security.md`
defers those tests to later protocol code, but M1 already handles secrets.
*Fix:* add the missing cases, a regression test per finding above, and
constant-time test entries for the share and recovery functions.

Observations that need no change now:

- Every public call revalidates its descriptors two to four times, and each KSD
  validation costs one variable-time multiplication per commitment term, about
  8,000 in the worst case. This is bounded but slow.
- The three large opaque types are 64 KiB each, and the hash functions use 11
  to 15 KiB of stack. Callers that hold old and new state on the stack use
  several hundred KiB.
- `Confederation/recovery/stream` tags both the encryption-key derivation and
  the keystream, as specified. The inputs differ in length, so they cannot
  collide. A separate tag would be cleaner.
- There is no share serialization API. A share persists only through a
  RecoveryPackage.

### 8.5 Answers to the section 4 questions in scope

**Question 7, signer and acknowledgment rules, and conflicts.** No. The rules
check who signed, not what changed (F-01, F-02), and an acknowledgment is not
distinguishable from an authorization (F-04). The library does not detect
conflicting certificates. `transition_check_successor` compares the predecessor
hashes with caller-supplied state and nothing more. Detection and quarantine
are left entirely to the application, which must persist the accepted
`(config_seq, RPD_hash, KSD_hash)` itself.

**Question 8, recovery.** Yes for the envelope as implemented, with the
limitations below. The tag is verified before decryption. The MAC covers every
package field, and the key derivation binds the host secret, nonce, both
descriptor hashes, the role, and the transition hash. A scalar is accepted only
if the package's expected public share equals the current one, the host secret
matches the current host key, and the scalar matches the current public share,
so packages for rotated shares and removed roles are rejected. Because the
plaintext is fully determined by the KSD hash and role, a repeated nonce in the
same context re-encrypts the same value and reveals nothing new. The key
derivation is a secret-prefix tagged hash, not HKDF or HMAC, and it uses the
host signing key directly. Both are acceptable for an experimental candidate
and should be revisited before any stronger claim.

**Question 10, limitations for the experimental API documentation.**

1. `transition_validate` proves that the listed roles signed. It does not prove
   that the successor state is a permitted change to the predecessor.
2. The library is stateless. Rollback and conflict protection depend on state
   the application stores.
3. A descriptor object must not be shared between threads without external
   locking.
4. Share and recovery functions need a context that supports secret-key
   operations, and callers must clear output objects themselves on failure.
5. Host-key uniqueness does not imply distinct signing keys.
6. Descriptor objects must come from the module's parsers.
7. RecoveryPackage encryption is a non-standard construction and makes no
   production authenticated-encryption claim.

Questions 1 to 6 and 9 were not assessed.

### 8.6 Sign-off records

```text
Scope: Transitions and recovery (M0 row 5), as implemented at M1
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: AI reviewer assigned by the release owner; see 8.1
Reviewed commit and protocol version: c0a54e3b, version 1
Report or finding-record location: this document, sections 8.3 to 8.5
Decision: changes required
Limitations and required follow-up: fix F-01 to F-05, then re-review the
  transition rules in both the specification and the code
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-20
```

```text
Scope: M1 implementation review (descriptors, access analysis, shares,
  recovery envelopes, tests)
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: AI reviewer assigned by the release owner; see 8.1
Reviewed commit and protocol version: c0a54e3b, version 1
Report or finding-record location: this document, sections 8.3 to 8.5
Decision: accepted with limitations for descriptors, shares, and recovery
  envelopes; changes required for access analysis and tests
Limitations and required follow-up: the seven limitations in section 8.5, also
  recorded in security.md section 6; fix F-06 to F-16
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-20
```

No record exists for initial DKG, the confidential channel, Option A signing,
or full masking. The protocol owner must record the resolving commit for each
finding, and the reviewer must confirm closure, before any decision above is
revised.


## 9. Remediation record

The protocol owner records the following resolutions. These entries do not
revise any decision in section 8 and do not mark any finding closed. The
reviewer must inspect the cited commits and confirm closure individually.
The reviewer filled in the last column on 2026-11-21; the reasons are in
section 10.3.

| Finding | Resolving commit or commits | Remediation and regression evidence | Reviewer closure |
| --- | --- | --- | --- |
| F-01 | `b4879343` | Old-roster group bounds precede helper thresholds; a validly signed rebuild targeting an absent old group is rejected. | Closed (10.3) |
| F-02 | `b4879343` | Per-operation successor continuity covers RPD links, X, rosters, epochs, commitments, and existing public shares. Validly signed unauthorized role, epoch, predecessor, and X changes are rejected; every operation also has a positive test. | Closed (10.3) |
| F-03 | `b4879343` | Genesis checks old zero counters and empty epochs, new descriptor counters, absent predecessor, and unit share epochs. A non-genesis old counter is rejected. | Closed (10.3) |
| F-04 | `b4879343` | Authorization and acknowledgment use distinct purpose- and role-bound BIP340 messages. Reusing a same-role authorization as an acknowledgment fails. | Closed (10.3) |
| F-05 | `b4879343` | RPD validation enforces x-only host-key uniqueness. Same-x opposite-parity and cross-group duplicates are rejected. | Closed (10.3) |
| F-06 | `89ec7476` | Access analysis compares only slots populated in the current coalition. Valgrind memcheck passes the confederation target. | **Open**, reduced to Low (10.4) |
| F-07 | `89ec7476` | Point serialization uses local copies in descriptors and recovery. A byte-for-byte test proves KSD hashing/serialization does not modify its input. | Closed (10.3) |
| F-08 | `89ec7476` | Share wrap/validate/rebind and recovery issue/open require generator-capable contexts; five illegal-context tests pass. | Closed (10.3) |
| F-09 | `b4879343`, `a67f7d32` | The exact 3,872-byte unsigned maximum is defined and statically checked; maximum-count hashing and a 64-group/128-role configuration pass. | Closed (10.3) |
| F-10 | `b4879343`, `a67f7d32` | Outer enrollment checks the new group bound before epoch indexing; a 64-group boundary regression passes. | Closed (10.3) |
| F-11 | `89ec7476`, `a67f7d32` | Recovery tags use constant-time comparison and computed tags are cleansed. The share/recovery constant-time harness passes under Valgrind. | Closed (10.3); see F-19 |
| F-12 | `89ec7476` | All four parsers return zeroed invalid objects on failure; share/recovery outputs are cleared, and successor checks reject failed parses. | Closed (10.3) |
| F-13 | `89ec7476` | Descriptor validation precedes role/public-share access, and role counts are bounded before summation. Oversized counts fail safely. | Closed (10.3) |
| F-14 | `89ec7476` | Compile-time size assertions cover every opaque internal type. The aligned-union/internal-struct representation assumption and lack of ABI stability are explicitly documented; this remains a limitation rather than a strict-aliasing proof. | Closed in part; the rest is an accepted, documented limitation (10.3) |
| F-15 | `9007e4d9`, `a67f7d32` | Epoch vectors match the specification; recovery parsing needs no unused descriptors; operation/hash contexts are checked; size helpers and fault codes exist; example commands are phase-gated; public non-null annotations compile without these warnings. | Closed (10.3); see F-20 |
| F-16 | `a67f7d32` | Tests cover operations 0 to 7, removed roles, duplicate hosts, maximum descriptors, valid disjoint-coalition conflicts, failure outputs, and share/recovery constant-time behavior. | Closed as written (10.3); see F-21 |

Verification on the remediation code at `a67f7d32`:

- 466 of 466 CMake tests passed, including verified and no-verify module tests.
- All 10 Autotools test groups passed with the implementation-plan flags.
- AddressSanitizer/UBSan confederation targets passed without reports.
- Valgrind memcheck passed `noverify_tests --target=confederation`.
- Valgrind passed `ctime_tests`, including share wrap/validate/rebind and
  recovery issue/serialize/parse/open with secret inputs marked undefined.
- The Python DKG/Option A/BIP340 model and all 4,096 coalition cases passed;
  regenerated vectors and reports had no diff.
- The default build exported zero confederation symbols. The experimental build
  exported the 26 declared API functions.

The reviewer reproduced these checks at `1bc51f05` and recorded the outcome in
section 10.2. Passing these checks is not independent approval and does not
unblock any unreviewed M0 scope.

## 10. Re-review of the M1 remediation, 2026-11-21

### 10.1 Reviewer, scope, and method

- **Reviewer:** Claude (Claude Fable 5.2, an AI model made by Anthropic), the
  same reviewer as section 8, assigned by the release owner, Kgothatso Ngako.
- **Reviewed commit:** `1bc51f05`, protocol version 1. The code changes are in
  `b4879343`, `89ec7476`, `9007e4d9`, and `a67f7d32`. Commit `1bc51f05` changes
  documentation and header comments only.
- **Scope:** every change since `e926c752` to
  `include/secp256k1_confederation.h`, `src/modules/confederation/`,
  `src/ctime_tests.c`, and protocol sections 2, 4, 6.1, 13, and 14. The
  transition validator was re-read in full, not only as a diff.
- **Out of scope:** unchanged from section 8.1.

**Independence relationship.** Unchanged from section 8.1. In addition, this is
the same reviewer checking fixes to its own findings. It is a closure check,
not a second opinion, and no other reviewer has read the code.

**Method.** Each finding was re-checked against the code at the lines cited
below, and the changed protocol text was compared with the validator rule by
rule. The section 5 commands were rerun, and a MemorySanitizer build of the
module tests was added. The reviewer wrote no test programs and changed no file
under review. Closure of F-01 to F-05 therefore rests on reading the validator
and on the project's own regression tests, which have negative cases for one
operation only (F-21). No fuzzing was performed.

### 10.2 Evidence reproduced

| Check | Result |
| --- | --- |
| Regenerate vectors and coalition report, then `git diff --exit-code` | Pass, no drift; 4,096 coalitions with no full-masking violation; 256 `learns_x` violations in the unmasked control |
| CMake experimental build | Builds with no compiler warnings |
| `ctest` | 466 of 466 pass |
| `tests --target=confederation`, `noverify_tests --target=confederation` | Pass |
| Autotools `make check` with the implementation-plan flags | 10 of 10 test groups pass, no compiler warnings |
| Default build | Exports 0 confederation symbols; the experimental build exports the 26 declared functions |
| Module enabled without experimental mode | Configuration is rejected, as intended |
| AddressSanitizer and UBSan, confederation target | Pass, no reports |
| Valgrind memcheck, `noverify_tests --target=confederation` | Pass, 0 errors. F-19 limits what this shows for shares and recovery |
| Valgrind, `ctime_tests` | Pass, 0 errors. The binary contains the new share and recovery block |
| Public header compiled as an API user (`gcc -std=c89 -pedantic -Wall -Wextra`, `g++ -std=c++11`, `clang`) | No diagnostics |
| MemorySanitizer (clang 18, `-O1`, assembly off), each confederation test run on its own | 9 of 10 pass. **`run_confederation_access_test` fails**: use of an uninitialised value at `access_impl.h:80` (F-06) |

The MemorySanitizer run is not part of section 5. It is the only check that
shows the remaining part of F-06.

### 10.3 Closure of the section 8 findings

| ID | Status | Basis |
| --- | --- | --- |
| F-01 | Closed | The old-roster bound is checked before every read of `old_rpd->groups[target]`: `transition_impl.h:300`, `:369`, `:405`, `:506`, `:548`, `:563`, `:578`. Outer enrollment requires the target to be exactly the next group ID (`:337`, `:513`) |
| F-02 | Closed | `transition_continuity_valid` (`:410-451`) and its helpers (`:247-408`) implement each rule of protocol 4.3. See the table below |
| F-03 | Closed | Genesis values are fixed at `:457-471` and `:622-627` |
| F-04 | Closed | Authorization and acknowledgment are separate tagged messages bound to the role (`:214-232`, `:530`, `:538`), as protocol 4.2 now specifies. A role in both lists must sign twice |
| F-05 | Closed | Host keys are unique by x-coordinate (`config_impl.h:185`), which is the key the signature check uses. Protocol 6.1 says so |
| F-06 | **Open**, now Low | The fix covers roles outside the coalition only. See 10.4 |
| F-07 | Closed | Points are copied before serialization (`config_impl.h:86-91`, `recovery_impl.h:140-143`, `:191-194`). No cast that discards `const` on a point remains |
| F-08 | Closed | `share_impl.h:88`, `:118`, `:156`; `recovery_impl.h:121`, `:172` |
| F-09 | Closed | `transition.h:16-17`, `transition_impl.h:131`, `:144`. 288 + 24 x 64 + 16 x 128 = 3,872 |
| F-10 | Closed | The new-roster bound precedes the epoch read (`transition_impl.h:512-516`) |
| F-11 | Closed | Constant-time comparison and tag clearing at `recovery_impl.h:57-67`, `:183-184`, `:291-292`. F-19 explains why the harness does not exercise the comparison |
| F-12 | Closed | Parsers zero their output on every failure path (`config_impl.h:287-289`, `:517-519`; `transition_impl.h:707-709`; `recovery_impl.h:299-301`). Share and recovery outputs are zeroed first (`share_impl.h:119`, `:132`, `:141`; `recovery_impl.h:122`, `:173`). `transition_hash` and `transition_check_successor` reject malformed objects (`transition_impl.h:136-143`, `:802-810`) |
| F-13 | Closed | Validation precedes every descriptor read (`share_impl.h:122`, `recovery_impl.h:175`), and the role count is summed with a bound (`config_impl.h:158-164`) |
| F-14 | Closed in part | The size checks are now compile-time (`config_impl.h:124-139`, `transition.h:72-87`, `recovery.h:30`, `:35`). Objects are still read through a cast struct pointer, not copied in and out as the sibling modules do. The public header documents this (`secp256k1_confederation.h:44-52`). Accepted as a documented limitation of an experimental module. It must be resolved before any non-experimental release |
| F-15 | Closed | Protocol 4.2 now requires full epoch vectors; `recovery_parse` no longer takes descriptors; `recovery_issue` rejects undefined operation codes and a zero hash (`recovery_impl.h:123`); the size helpers and fault codes exist; the example command is deferred to Phase 7. One formatting defect is recorded in F-20 |
| F-16 | Closed as written | Every item listed in F-16 now has a test. Narrower gaps remain and are recorded as F-21 |

**F-01 and F-02 in detail.** For every non-genesis certificate the validator
checks both descriptor pairs, their hashes, counters, and epoch vectors against
the certificate (`transition_impl.h:611-636`, `:472-475`), the base key X, and,
except for repair, the predecessor link (`:416-419`). Helper signatures are
verified under the old roster and recipient signatures under the new roster
(`:526-541`). The rules for each operation are:

| Operation | Sequence and epochs | State continuity | Evidence |
| --- | --- | --- | --- |
| 0 genesis | Old counters 0, new counters 1, empty old epoch vector, every share epoch 1, no predecessor hash (`:457-471`, `:622-627`) | None; there is no predecessor | Every role authorizes and every role acknowledges, under the new roster (`:542-545`) |
| 1 admin enrollment | `config_seq` + 1, `outer_epoch` unchanged (`:482-484`, `:501-503`) | One role appended to the target group; everything else equal, including every share epoch (`:295-331`) | At least `t_g` helpers from the target group in the old roster; the appended role acknowledges (`:546-560`) |
| 2 admin repair | No counter changes (`:479-481`) | Old and new hashes identical (`:637-641`) | As enrollment, for an existing role (`:546-560`). See F-17 |
| 3 group refresh | `config_seq` + 1; target share epoch + 1 (`:505-511`); other share epochs unchanged (`:430-434`) | Roster and policy equal; outer commitments, the target's constant, and every other group's commitments and public shares equal (`:426-435`, `:363-402`) | At least `t_g` helpers from the target group; the whole group acknowledges (`:561-575`) |
| 4 outer enrollment | `config_seq` + 1; new group at share epoch 1 (`:512-517`) | One group appended; everything existing equal (`:333-361`) | An authorized old coalition (`:196-212`); the whole new group acknowledges (`:576-583`) |
| 5 outer rebuild | `config_seq` + 1; target share epoch + 1 (`:505-511`) | Group count and outer policy equal (`:404-408`); only the target group may change; its constant and all outer commitments equal (`:363-402`) | An authorized old coalition; the whole rebuilt group acknowledges (`:576-583`) |
| 6 reshare | `config_seq` + 1, `outer_epoch` + 1, every surviving group's share epoch + 1, new groups at 1 (`:485-500`) | Predecessor link and X only | An authorized old coalition; every role in the new roster acknowledges (`:584-587`) |
| 7 full refresh | As reshare | Roster and policy equal (`:447-449`) | As reshare |

These match protocol 4.2 and 4.3 as written at this commit. No path was found
that reads a group, role, or epoch record before its bound is checked.

### 10.4 Open and new findings

| ID | Severity | Summary |
| --- | --- | --- |
| F-06 | Low (was Medium) | Access analysis still reads an array slot that was not written in the current iteration |
| F-17 | Low | Admin repair accepts the target as one of its own helpers |
| F-18 | Low | The conflict check reports certificates that do not conflict |
| F-19 | Low | Library code marks values public with the raw memory-check macro |
| F-20 | Low | Specification and documentation gaps left by the remediation |
| F-21 | Low | Remaining test gaps |

**F-06, remaining part.** `access_impl.h:66`, `:78-89`. The fix skips slots of
roles outside the coalition. A role inside the coalition whose entity matches
an earlier slot does not write its own slot (`:84-85`), and a later role still
compares against that slot (`:79-80`). Valgrind is silent because the array
keeps its stack position and an earlier loop iteration wrote the slot. In C the
array is a new object on every iteration, so the value is indeterminate.
MemorySanitizer reports the read at `access_impl.h:80`, reached from the
overlapping-entity case at `tests_impl.h:847`. The results are still correct
for any slot content that reads the same way twice, so the severity drops to
Low. *Fix:* compare only against slots written in this iteration, by testing
`entity_mask` in place of `mask` at `:79`, or zero the array at the top of the
loop. Add a MemorySanitizer run to section 5.

**F-17. Admin repair accepts the target as one of its own helpers.**
`transition_impl.h:546-559`. For operation 2 the validator requires one
recipient and at least `t_g` helpers from the recipient's group. It does not
require the helpers to exclude the recipient. The project's positive test for
repair has this shape: helpers (0,0) and (0,1), recipient (0,0)
(`tests_impl.h:539-546`). Protocol 4.2 asks for "at least `t_g` old helpers" and
the target. A role under repair has no share to help with, so such a
certificate shows that only `t_g` - 1 share holders took part. Repair installs
nothing, so the effect is limited to what the certificate proves. *Fix:* reject
a repair whose helper list contains the recipient, say so in protocol 4.2, and
change the test. This is a protocol-owner decision.

**F-18. The conflict check reports certificates that do not conflict.**
Protocol 4.4, `transition_impl.h:749-793`, `secp256k1_confederation.h:201-208`.
`transition_conflicts` returns 1 for any two different encodings with the same
predecessor and new sequence number, including two certificates that install
the same successor. `run_confederation_conflict_test` asserts exactly that
(`tests_impl.h:746-768`). Three consequences follow.

1. Any role listed in a certificate can sign the same message a second time
   and obtain a different valid signature. The two certificates differ only in
   that signature, yet they are reported as a conflict. An application that
   quarantines on this result, as protocol 4.4 requires, can be stalled by one
   signer over a transition nobody disputes.
2. A repair certificate keeps the old `config_seq`. Two repairs for different
   admins in the same state are reported as a conflict although neither
   installs anything.
3. The function serializes both certificates into two 22,304-byte stack
   buffers, about 44.6 KB of stack, where a field comparison would do.

*Fix:* define a conflict as the same predecessor with a different successor
pair, which is the check at `:778-781` alone. Treat certificates for the same
successor as equivalent evidence, exclude repair, and compare without
serializing. This changes protocol 4.4 and is a protocol-owner decision.

**F-19. Library code marks values public with the raw memory-check macro.**
`share_impl.h:33`, `:53`, `:55`, `:64`, `:73`; `recovery_impl.h:181`, `:290`.
Every other module in this repository uses `secp256k1_declassify(ctx, ...)`,
which acts only on a context created with `SECP256K1_CONTEXT_DECLASSIFY`
(`src/secp256k1.c:276-278`). This module calls `SECP256K1_CHECKMEM_DEFINE`
directly, so the marking happens in every build with Valgrind or
MemorySanitizer support, including the ordinary memcheck run. Two consequences
follow. Memcheck and MemorySanitizer can no longer see an uninitialised read in
those values, which weakens the "memcheck passes" evidence for shares and
recovery. And at `recovery_impl.h:181` and `:290` the whole expected tag is
marked public before it is compared, so the constant-time harness does not
exercise the comparison it was added to cover. The comparison is constant-time
by construction. *Fix:* use `secp256k1_declassify`, and declassify the result
of the tag comparison, not the tag.

**F-20. Specification and documentation gaps left by the remediation.**

- `attestation_ref` cannot change in operations 1, 3, 4, 5, and 7
  (`transition_impl.h:257-260`, used at `:265`, `:301`, `:338`, `:407`).
  Protocol 4.3 does not say so. As implemented, enrolling an admin or a group
  with a new entity cannot update the attestation bundle; only a reshare can.
  State the rule in 4.3 or relax it.
- The certificate's `operation_session_id` is never compared with the new
  KSD's (protocol 3.2 item 4 and 4.2 item 8). The tests copy one into the other
  (`tests_impl.h:169`, `:202`), and the enrollment test reuses the genesis
  identifier although protocol section 1 asks for a fresh one per operation.
  Both values are covered by the signatures, so this is a specification gap,
  not an authorization gap. Say whether they must match, and check it.
- `doc/confederation-implementation-plan.md:949-954`: the code fence opened for
  the example command is never closed, so the next paragraph and commands
  render inside it.
- Two status lines predate this re-review and are the owner's to update:
  `include/secp256k1_confederation.h:25-26` and the first paragraph of the
  implementation plan still say the remediation re-review is open.

**F-21. Remaining test gaps.**

- Negative continuity tests exist only for admin enrollment
  (`tests_impl.h:406-455`) and for a rebuild that targets an absent group
  (`:456-488`). No test checks that operations 2 to 7 reject a successor that
  breaks their own rule in protocol 4.3, for example a group refresh that
  changes another group, an outer enrollment that changes an existing role, a
  rebuild that changes a non-target group, a full refresh that changes the
  roster, or a reshare with a wrong epoch. Those rules were confirmed by
  reading. They are not protected against regression.
- The reshare test keeps the roster (`tests_impl.h:640-675`), so the one
  operation allowed to change roster, thresholds, and group count is never
  tested doing so.
- The constant-time harness covers success paths only
  (`src/ctime_tests.c:823-876`).
- No MemorySanitizer run is part of the evidence. It would have caught F-06.

**Observations that need no change now.** `transition_validate` validates and
hashes each descriptor several times, which is slow at the maximum size but
correct. Redundant run-time size checks remain at `config_impl.h:150` and
`:371`. `secp256k1_confederation_fault_code` is declared, but no function
returns it yet.

### 10.5 Decisions

| Component | Section 8 | Now |
| --- | --- | --- |
| RPD and KSD descriptors | Accepted with limitations | Accepted with limitations (F-14, remaining part) |
| Access analysis | Changes required | Changes required (F-06, a one-line fix). The computed values are correct |
| Transition certificates | **Changes required** | **Accepted with limitations** (F-17, F-18, F-20, F-21) |
| Opaque shares | Accepted with limitations | Accepted with limitations (F-14, F-19) |
| Recovery envelopes | Accepted with limitations as an experimental candidate | Accepted with limitations as an experimental candidate (F-19) |
| Tests | Changes required | Accepted with limitations (F-21) |

Overall decision for the M1 implementation: **accepted with limitations**, with
one open correction in the access analysis (F-06). The restriction in section
8.3 is lifted. `transition_validate` now enforces the quorum and continuity
rules of protocol 4.2 and 4.3 and may gate installation of a descriptor in
experimental use, under the limitations in section 10.6.

M0 row 5, transitions and recovery, changes from "changes required" to
**accepted with limitations**. Three conditions apply. Section 1 requires an
independent reviewer, and whether an AI reviewer meets that requirement is the
release owner's decision (sections 8.1 and 10.1); until the owner rules, this
record does not count toward M0 exit. The decision covers protocol sections 3,
4, and 13 and the validator at `1bc51f05` only. It does not cover the
operations in protocol sections 9 to 12 that will produce certificates, none of
which is implemented. The other four rows remain unreviewed, so M0 cannot exit.
The release owner's ruling on the first condition was given later the same day
and is recorded in section 11.1.

### 10.6 Revised answers to the section 4 questions in scope

**Question 7, signer and acknowledgment rules, and conflicts.** The signer and
acknowledgment rules are now sufficient for every operation except the repair
gap in F-17. An acknowledgment can no longer be confused with an
authorization, each quorum is taken from the old roster, and each successor is
limited to the change its operation permits. On conflicts, the library never
resolves one silently, because it never chooses a successor. It also does not
detect conflicts on its own. `transition_conflicts` compares two certificates
that the caller already holds and over-reports (F-18). Detection over time,
quarantine, and resolution remain the application's job.

**Question 8, recovery.** Unchanged from section 8.5, with three improvements:
the tag comparison is constant-time, failed calls leave zeroed outputs, and
`recovery_issue` rejects undefined operation codes and a zero transition hash.
It still cannot check that the hash belongs to a validated certificate.

**Question 10, limitations for the experimental API documentation.** This list
replaces the one in section 8.5.

1. `transition_validate` checks who signed and that the successor is a change
   protocol 4.3 permits for that operation. It does not decide whether a
   permitted change is wanted, and it cannot choose between two valid
   successors.
2. The library is stateless. The application must store the accepted
   `(config_seq, RPD_hash, KSD_hash)`, check each certificate with
   `transition_check_successor` and `transition_validate`, and quarantine a
   second valid certificate that names a different successor of the same state.
3. Until F-18 is resolved, a result of 1 from `transition_conflicts` does not by
   itself show a fork. It is also returned for two certificates that install
   the same successor and for two admin repairs in the same state.
4. Until F-17 is resolved, an admin-repair certificate does not show that `t_g`
   share holders other than the target took part.
5. `access_analyze` returns correct values but has an open defect (F-06).
6. Opaque objects are specific to one build of the library, must come from the
   module's parsers, and rely on the struct-access assumption documented in the
   public header (F-14).
7. Share and recovery functions need a context that supports secret-key
   operations. This is enforced.
8. Host-key uniqueness is by x-coordinate. It says nothing about distinct
   people, entities, or group independence.
9. RecoveryPackage encryption is a non-standard construction with no production
   authenticated-encryption claim. `recovery_issue` cannot check that the
   transition hash it is given belongs to a validated certificate.
10. These decisions are a reading of the code and specification by an AI
    reviewer at one commit. No security proof exists, and no human
    cryptographer or second reviewer has confirmed them.

Questions 1 to 6 and 9 were not assessed.

### 10.7 Sign-off records

These records replace the two in section 8.6.

```text
Scope: Transitions and recovery (M0 row 5): protocol sections 3, 4 and 13 and
  their M1 implementation
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: AI reviewer assigned by the release owner; the same
  reviewer as section 8; see 8.1 and 10.1
Reviewed commit and protocol version: 1bc51f05, version 1
Report or finding-record location: this document, sections 10.2 to 10.6
Decision: accepted with limitations
Limitations and required follow-up: the limitations in section 10.6, also
  recorded in security.md section 6.1; resolve F-17 and F-18; the release
  owner must rule on reviewer independence before this record counts toward
  M0 exit
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-21
```

```text
Scope: M1 implementation review (descriptors, access analysis, transition
  certificates, shares, recovery envelopes, tests)
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: AI reviewer assigned by the release owner; the same
  reviewer as section 8; see 8.1 and 10.1
Reviewed commit and protocol version: 1bc51f05, version 1
Report or finding-record location: this document, sections 10.2 to 10.6
Decision: accepted with limitations; changes required for access analysis
Limitations and required follow-up: the limitations in section 10.6; fix F-06;
  resolve F-17 to F-21; resolve the remaining part of F-14 before any
  non-experimental release
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-21
```

No record exists for initial DKG, the confidential channel, Option A signing,
or full masking. The protocol owner must record the resolving commit for each
open finding, and the reviewer must confirm closure, before any decision above
is revised.

## 11. Release owner decisions

This section holds decisions that belong to the release owner. The reviewer
writes them down when instructed and does not make them.

### 11.1 Acceptance of the section 10 M0 decision, 2026-11-21

- **Decided by:** Kgothatso Ngako, release owner.
- **Instruction as given:** "merge the re-review into the frost branch please
  and accept M0."
- **Recorded by:** the reviewer, on the release owner's instruction.
- **Recorded as:** the release owner accepts the section 10 decision on M0 row
  5, transitions and recovery, which is "accepted with limitations". With it
  the release owner accepts that the assigned AI reviewer meets the section 1
  independence requirement for that scope. The first condition in section 10.5
  is met, and row 5 now counts toward M0 exit. The limitations in section 10.6
  still apply. This wording is the reviewer's reading of the instruction; the
  release owner should correct it if it says more or less than was meant.
- **Not recorded:** an M0 exit. Section 1 requires the reviewer to accept every
  scope in section 2. Initial DKG, the confidential channel, Option A signing,
  and full masking are unreviewed. The reviewer has not accepted them and
  cannot accept them without reviewing them. A waiver of that requirement
  would be a different decision and would need the release owner's own words.

**Facts relevant to the independence ruling.** They are recorded so that the
ruling is an informed one.

- The reviewer is Claude Fable 5.2. Both reviews ran in one session that
  started from the committed repository, and that session is the reviewer's
  only knowledge of the project.
- The repository holds a Claude Code worktree branch,
  `claude/confederation-plan-review-0e0d26`. Its commits `fe8a7f99` and
  `2eed90cc` add a Phase 0 protocol profile and a Phase 1 configuration layer
  for this module and carry a `Co-Authored-By: Claude Opus 5.5` trailer. That
  branch is not in the history of `frost`, and its module files differ
  substantially from the reviewed ones.
- The confederation commits in `frost` carry no AI co-author trailer, apart
  from the reviewer's own commits to this document and to `security.md`. The
  reviewer cannot tell from the repository whether an AI model helped write
  the reviewed specification, code, or tests.

### 11.2 Instruction to review the remaining M0 scopes, 2026-11-21

- **Decided by:** Kgothatso Ngako, release owner.
- **Instruction as given:** "Review and accept the four remaining M0 scopes."
- **Recorded by:** the reviewer, on the release owner's instruction.
- **Recorded as:** the release owner assigns the same reviewer to initial DKG,
  the confidential channel, Option A signing, and full masking, and treats the
  reviewer as meeting the section 1 independence requirement for them, as in
  11.1. This wording is the reviewer's reading of the instruction.
- **Not recorded:** acceptance of those scopes. The reviewer's decisions are in
  section 13. Two scopes are accepted with limitations, and the initial DKG
  and full masking require changes, so M0 has not exited. The reviewer does
  not accept a scope because it was asked to; a decision follows from the
  review.

The facts listed under 11.1 apply here unchanged. In addition, part of this
review used three further read-only passes by separate instances of the same
model (section 13.1). They are not independent of the reviewer in the sense of
section 1.

## 12. Re-review remediation record

The protocol owner records the following resolutions of the open correction and
new findings in section 10.4. These entries do not revise the section 10
acceptance decisions or mark any finding closed. The reviewer must confirm each
resolution before the corresponding limitation is removed permanently.
The reviewer filled in the last column on 2026-11-21; the reasons are in
section 13.3.

| Finding | Resolving commit or commits | Remediation and regression evidence | Reviewer closure |
| --- | --- | --- | --- |
| F-06 | `699dd928` | Access analysis tests `entity_mask`, so only representative slots written in the current coalition iteration are compared. Both verified and no-verify module tests pass under MemorySanitizer with clang 18, `-O1`, and assembly disabled. | Closed (13.3) |
| F-17 | `699dd928` | Admin repair rejects every helper list containing the target. Positive tests use two other share holders; a self-helper certificate is rejected, and two different valid repairs do not conflict. Protocol 4.2 states the rule. | Closed (13.3) |
| F-18 | `699dd928` | Conflicts require the same predecessor and new sequence number but different successor RPD/KSD hashes. Repairs are excluded, equivalent evidence for one successor returns 0, a different successor returns 1, and no 44.6 KB serialization buffers remain. | Closed (13.3) |
| F-19 | `699dd928` | All raw memory-check annotations are replaced with `secp256k1_declassify`. Only public validation results and comparison results are declassified; expected authentication tags are not. Constant-time success and failure paths pass. | Closed (13.3) |
| F-20 | `699dd928` | Protocol 4.3 documents attestation continuity; descriptor-installing operations match fresh new-KSD session IDs while repair uses an independent session; enrollment and lifecycle fixtures use fresh IDs; the example fence and status lines are corrected; all ten malformed block-level CI entries are fixed and the workflow parses as YAML. | Closed (13.3) |
| F-21 | `80b6fbdf` | Operations 2 to 7 each reject a rule-breaking successor. A reshare changes group count, outer and inner thresholds, attestation reference, and commitments. Constant-time tests cover bad scalar, wrong host, and tampered package failures. MemorySanitizer commands are now part of section 5. | Closed (13.3) |

Verification on the remediation code through `80b6fbdf`:

- 468 of 468 CMake tests and all 10 Autotools test groups passed.
- AddressSanitizer/UBSan and MemorySanitizer confederation targets passed.
- Valgrind memcheck and the constant-time binary passed with success and failure
  paths covered.
- Independent transition-certificate vectors, the DKG/Option A/BIP340 model,
  and all 4,096 coalition cases passed without generated-file drift.
- CI workflow YAML parsed successfully.
- The default build exported zero confederation symbols; the experimental build
  exported the same 26 declared functions.

The reviewer reproduced these checks at `6c75cf33` and recorded the outcome in
section 13.2. These checks do not review the initial DKG, confidential channel,
Option A signing, or full masking, and they do not unblock Phase 2.

## 13. M0 protocol review and closure of the section 10 findings, 2026-11-21

### 13.1 Reviewer, scope, and method

- **Reviewer:** Claude (Claude Fable 5.2, an AI model made by Anthropic), the
  same reviewer as sections 8 and 10, assigned by the release owner,
  Kgothatso Ngako.
- **Reviewed commit:** `6c75cf33`, protocol version 1.
- **Scope, part 1:** the four M0 scopes that were unreviewed. These are
  protocol sections 6 (confidential channel), 7 (initial DKG), 8 (Option A
  signing), and 11 and 12 (full masking), read with sections 1, 2, 14, and 15,
  the claims in `security.md` sections 1 to 4, the Python reference model, and
  the coalition model. No C code exists for these sections, so this is a
  review of a specification and two models.
- **Scope, part 2:** the changes since `f485d44a` that answer F-06 and F-17 to
  F-21, and with them the renewal of the M0 row 5 decision, because protocol
  sections 4.2 to 4.4 changed.
- **Out of scope:** protocol sections 9 (inner-admin enrollment and repair)
  and 10 (group-local refresh). No row of section 2 covers them (F-30).

**Independence relationship.** Unchanged from sections 8.1 and 10.1. Section
11.2 records the instruction that started this review.

**Method.** The reviewer read the normative text of each scope in full and
checked it against the decision focus in section 2 and questions 1 to 6 and 9
in section 4. The algebra of signing, masking, and resharing was re-derived by
hand. Privacy of masking was checked by counting what a coalition sees against
what it is entitled to, for coalitions that mix old helpers and new recipients.
Three further read-only passes were made by separate instances of the same
model, one per area, each given only the documents and the questions. Their
reports were treated as leads. Every finding below was re-checked by the
reviewer against the cited text before it was recorded, and severities are the
reviewer's. F-22 was reached by the reviewer and, separately, by the DKG pass.
The split-view consequence in F-26 came from the masking pass and was
re-derived by the reviewer. These passes are not independent human review.

No security proof was attempted. The reviewer wrote no test or demonstration
programs and changed no file under review. Findings on the protocol are
therefore arguments from the text, and each should get a regression vector in
the Python model when it is fixed.

### 13.2 Evidence reproduced

| Check | Result at `6c75cf33` |
| --- | --- |
| Regenerate vectors and coalition report, then `git diff --exit-code` | Pass, no drift; 4,096 coalitions with no full-masking violation; 256 `learns_x` violations in the unmasked control |
| CMake experimental build | Builds with no compiler warnings |
| `ctest` | 470 of 470 pass |
| `tests --target=confederation`, `noverify_tests --target=confederation` | Pass |
| Autotools `make check` with the implementation-plan flags | 10 of 10 test groups pass, no compiler warnings |
| Default build | Exports 0 confederation symbols; the experimental build exports the 26 declared functions |
| AddressSanitizer and UBSan, confederation target | Pass, no reports |
| Valgrind memcheck, `noverify_tests --target=confederation` | Pass, 0 errors |
| Valgrind, `ctime_tests` | Pass, 0 errors, now including failure paths |
| MemorySanitizer (clang 18, `-O1`, assembly off), `noverify_tests --target=confederation` | Pass, all 12 confederation tests |

The rejection of the module without experimental mode was not rerun. No build
file changed since section 10.

These checks exercise the M1 code and the two models. They do not test the
four protocol scopes against a malicious participant, because the models
contain no adversary.

### 13.3 Closure of F-06 and F-17 to F-21

| ID | Status | Basis |
| --- | --- | --- |
| F-06 | Closed | `access_impl.h:79` now tests `entity_mask`, whose bits are exactly the slots written in the current iteration. MemorySanitizer passes the access test |
| F-17 | Closed | `transition_impl.h:556` rejects a repair whose helper list contains the recipient, and protocol 4.2 says so. The test suite rejects a self-helper repair |
| F-18 | Closed | `transition_impl.h:760` excludes repairs and `:776-777` compares the successor pair only. Protocol 4.4 defines a conflict the same way. Tests cover equivalent evidence (0), a different successor (1), and two repairs (0) |
| F-19 | Closed | `share_impl.h:33-73` and `recovery_impl.h:183`, `:291` use `secp256k1_declassify`, and only comparison results are declassified. The constant-time harness now reaches the tag comparison |
| F-20 | Closed | Protocol 4.2 item 8 and `transition_impl.h:615` tie the certificate's session identifier to the new KSD's. Protocol 4.3 states the `attestation_ref` rule. The plan's code fence and the status lines are corrected |
| F-21 | Closed | Operations 2 to 7 each have a test that rejects a rule-breaking successor. A reshare test changes group count, thresholds, and attestation. The constant-time harness covers failure paths. MemorySanitizer is in section 5 |

One observation on F-18: a genesis certificate has no predecessor, so
`transition_conflicts` reports any two genesis certificates with different
successors as a conflict, including two for unrelated confederations. Callers
should compare only candidates for the same intended roster.

The owner also added reference vectors for the transition certificate and the
RecoveryPackage, generated by the Python model and matched by the C tests. This
is the first cross-check of those encodings from outside the C code.

**M0 row 5.** The changes to protocol 4.2 to 4.4 are within the transitions
and recovery scope. They were reviewed here, and the decision is renewed at
`6c75cf33`: accepted with limitations. Limitations 3, 4, and 5 of section 10.6
no longer apply.

### 13.4 Findings on the four protocol scopes

| ID | Severity | Scope | Summary |
| --- | --- | --- | --- |
| F-22 | Critical | Initial DKG | A role never checks its own dealer record, and the proof of possession is not tied to the role's host key |
| F-23 | High | Initial DKG | The agreement step is not defined: transcript, aggregates, and what a role compares before it signs |
| F-24 | Medium | Option A signing | The rules that keep a secret nonce single-use are incomplete in the normative text |
| F-25 | Low | Option A signing | Signer-side validation of `D_sign` is not listed, and several symbols are undefined |
| F-26 | High | Full masking | Helpers have no agreed, authenticated view of the helper set, the target, or each other's rows before they deal |
| F-27 | Low | Full masking, channel | Verification steps in 11.3 and the pad context for operations that span two configurations are incomplete |
| F-28 | Medium | Channel, claims | Exposure of a host secret key exposes that role's shares in earlier and later epochs |
| F-29 | Medium | Claims | The proactive-security claim does not say which epoch it means, and rebuild does not revoke |
| F-30 | Low | All | Gaps in the scope of the gate and in the model evidence |
| F-31 | Medium | Initial DKG, full masking | An abort is treated as a clean failure, but it is not one once shares or signatures have left a role |

Severity reflects the consequence if code were written from the text as it
stands. No such code exists.

**F-22. A role never checks its own dealer record, and the proof of possession
is not tied to the role's host key.** Protocol 7.1 step 4 (lines 432-439), 7.3
(466-478), and 7.5 (495-499).

Each role's outer constant commitment `A_{d,0}` is accepted on a proof of
possession that verifies under `A_{d,0}` itself. The proof names a `role_id`,
but nothing links it to that role's host key, so whoever chooses a constant can
produce a valid proof for any role. Section 7.3 lists what a recipient checks:
its summed share against the aggregate commitments, every proof of possession,
the RPD, and the session. It does not require a role to check that the
commitments, proof, and nonce shown under its own `role_id` are the ones it
sent. The sibling ChillDKG module makes both checks
(`src/modules/chilldkg/simplpedpop_impl.h:166` and `encpedpop_impl.h:276`).

*Consequence.* Recipients receive every per-dealer value through the
coordinator. When the honest roles do not form an authorized set, there are
commitment sets that agree with an honest dealer's real ones at every honest
recipient's evaluation point and differ in the constant term. A coordinator
working with the corrupted roles can put such a set, with a matching proof of
possession, in place of each honest dealer's record. Every honest check in 7.3
still passes, per-dealer investigation passes too, every role signs the same
KSD, and the adversary knows the secret key of the resulting `X`. The corrupted
roles can be an unauthorized set. In a 2-of-2 confederation of 2-of-2 groups,
one corrupted role and the coordinator are enough. This contradicts the
candidate claim in `security.md` 3.1. The assumption of authenticated transport
in `security.md` section 1 does not prevent it, because the coordinator is the
transport for dealer values. Configurations in which the honest roles always
remain an authorized set are not affected. The worked 2-of-3 of 2-of-3 example
is one of them, which is why the models do not show the problem.

*Fix.* Require every role to find exactly one dealer record per RPD role and to
verify, byte for byte, that the outer commitments, the nonconstant inner
commitments, the proof of possession, and the ephemeral nonce shown under its
own `role_id` are those it sent, aborting with a coordinator fault otherwise.
Also bind each dealer record to its role: have the dealer sign a hash of its
complete record with its host key. Put every per-dealer record in the
transcript that all roles sign (F-23). Add a vector to the Python model in
which a substituted dealer record must be rejected.

**F-23. The agreement step is not defined: transcript, aggregates, and what a
role compares before it signs.** Protocol 2.2 (lines 77-78), 7.2 (449-464),
7.3 (477), 7.4 (480-493), 7.5 (497-499), 4.2, and section 1 (23).

- `Confederation/dkg/transcript` is a required domain and 7.3 has each
  recipient sign "the DKG transcript hash", but no preimage is given. The
  certificate signatures of protocol 4.2 cover the transition hash, which
  contains the RPD hash, the KSD hash, the session, and the counters. So the
  per-dealer commitments, proofs, nonces, and summed ciphertexts are signed by
  nobody, and the 7.3 signature has no place in the certificate.
- Section 7 never defines the aggregates. It does not say that `X` is the sum
  of the per-dealer constants or that the other commitments are sums of the
  per-dealer ones. Section 7.2 lets the coordinator aggregate "where the
  protocol permits" without saying where.
- Section 7.5 has the coordinator issue the KSD. Nothing requires a role to
  recompute `X`, the outer commitments, and its own group's commitments from
  the dealer records whose proofs it verified, and to compare them with that
  KSD before it signs. A role that checks only the KSD's internal invariants
  and its own public share can be given a KSD for a different key, with the
  same consequence as F-22.
- Section 7.5 says "one valid host signature from every role". Protocol 4.2
  and the M1 validator require two per role for genesis, an authorization and
  an acknowledgment.
- Section 7.4 says a mismatch "implicates the dealer or the coordinator", but
  no rule maps investigation outcomes to the fault codes of section 14. Dealer
  records are unsigned, so a recipient can never establish that a dealer alone
  was at fault. A mismatch on a role's own record, or a sum that differs from
  the aggregate, is a coordinator fault. Partial public shares must be
  recomputed from commitments, not taken from the investigation message.
  `Confederation/dkg/investigation` is listed and never used.
- Nobody is named as the source of `operation_session_id`, and no role is
  required to reject one it has seen before. With a repeated identifier an
  honest dealer's earlier record remains valid for its slot.
- The types of per-dealer and derived points are not stated, including whether
  a derived inner constant may be the point at infinity.

*Fix.* Define canonical encodings for the dealer record, the coordinator
broadcast, and the investigation message. Define the transcript hash over the
RPD hash, the session, every dealer record, and all summed ciphertexts. Require
each role to derive the KSD values itself and compare before it produces any
certificate signature, and either carry the transcript hash in the signed
envelope or state that ordering. State who generates the session identifier.

**F-24. The rules that keep a secret nonce single-use are incomplete in the
normative text.** Protocol 8.2 (lines 584-593), 8.3 (613-632), 8.5 (667), and
section 14 (996-999).

The text requires fresh randomness and says a member "consumes its secret nonce
exactly once". It leaves the following open.

- Nothing says a secret nonce must stay in volatile memory and must never be
  serialized, copied, backed up, or restored. The design rationale says it
  (`doc/nested-dkg.md` section 6.2); the protocol document does not, and it
  takes precedence. Option A holds a nonce across two round trips, which
  invites persistence.
- `D_sign` does not cover the message. Line 591 says a nonce generator "may"
  use the share and the `D_sign` hash as context. A generator that derived
  nonces from those two inputs alone would repeat a nonce for a second message
  in the same session. Fresh local randomness must be stated as a required
  input here, not only in 6.1.
- Nothing forbids an admin from signing two confirmation hashes for one nonce
  state, for example the same `D_sign` and transcript with two messages. Two
  complete certificates can then exist and honest admins can release under
  different messages. No forgery follows, but the round no longer gives the
  agreement it exists for.
- The text does not say an admin releases its partial only under the hash it
  recomputed and signed itself.
- "Existing consensus may replace this round" (line 632) is an undefined
  exemption from a round called mandatory.
- Timeouts, abort notification, a coordinator that restarts and asks again,
  and what happens to live nonces when a transition is installed are not
  covered.

*Consequence.* A second partial from one nonce pair under a different
challenge reveals the leaf share. An implementation that persists or restores
nonce state, or that recomputes a partial after a restart, does not break any
sentence in section 8 that it could be tested against.

*Fix.* Specify a signer state per `(role_id, D_sign hash)` with the states
issued, confirmed under one hash, and consumed. Require volatile storage only,
at most one confirmation per state, release only under the confirmed hash, and
erasure before the partial leaves the signer and on every failure. A restart
or a new attempt needs a new session identifier and new nonces from every
admin. Retransmitting an identical public output is allowed; recomputing a
partial is not. Define the consensus exemption or delete it.

**F-25. Signer-side validation of `D_sign` is not listed, and several symbols
are undefined.** Protocol 8.1 (lines 512-534), 8.3 (629-630), 8.4 (639-659),
and 8.5 (693).

- Section 8.3 has every admin verify "the identical" `D_sign`, transcript,
  message, and tweak cache. That shows agreement, not correctness. The text
  should list what each admin checks before it reveals a nonce: recompute `Q`
  and the accumulators from the installed `X` and the tweak sequence; match the
  descriptor hashes, counters, and epochs to installed state; check its own
  membership, the set sizes, ordering, and duplicates; check that the outer
  list equals the groups of the inner list; and check that the transcript's
  roles equal the selection. Without the first check an admin can sign under a
  tweaked key that does not match the tweak sequence it was shown.
- `Scalar.from_bytes_checked` is never defined. For the challenge `e`, BIP340
  reduces modulo the group order, as the reference model does. The
  specification should say so, and say what "checked" means for `b` and for
  pads.
- The Lagrange formulas and their evaluation point, `Y_g`, and the message
  length are not given in section 8, and `g` names both a sign and a group
  index in line 703.
- The outer coordinator sees only group partials, and member partials are not
  signed, so a failure can be attributed to a group and no further. This
  matches the fault codes in section 14 and should be stated.

**F-26. Helpers have no agreed, authenticated view of the helper set, the
target, or each other's rows before they deal.** Protocol 11.1 and 11.2 (lines
763-811), 11.3 (813-845), 12 (854-926), 2.2 (82-84), and 6.2 (376-382,
413-414).

Section 9 binds inner enrollment to a signed request that every helper checks
against its own policy. Sections 11 and 12 begin at "select old helper groups"
and never say how a helper learns the helper set, the target coordinate, or the
new roster, or what it must approve. The domains
`Confederation/outer-enroll/params` and `Confederation/reshare/params` are
required by 2.2 and are not defined or used anywhere. Delta commitments are
"published" with no statement that their source signs them. The pad does not
authenticate a sender. The only helper signature the protocol defines is the
certificate signature of 4.2, which covers the new KSD hash and so can exist
only after dealing. The rationale lists what each helper must approve
(`doc/nested-dkg.md` section 11.4); the normative text omits it.

*Consequence 1, split view.* Each helper computes its weight from the helper
set it was told, and a helper can open only its own entry of another helper's
row. If rows reach helpers unsigned through the coordinator, the coordinator
can tell different helpers different helper sets and adjust, for each of them,
the row entries that helper cannot open. Every row check and every constant
check then passes in every helper's view. The recipients receive masked sums
built from mismatched weights. A recipient quorum that works with the
coordinator learns a combination of old leaf shares that it is not entitled
to, and it has that combination before any final check fails. With the
correctly weighted value from an ordinary run, the difference isolates a leaf
share.

Take the 2-of-3 of 2-of-3 example with a new group at coordinate 4, and a
coalition of the new group's quorum, the coordinator, and one old role of
group B that is not among the four helpers. One helper is told the four-helper
set. The others are told a five-helper set that adds the coalition's old role.
The second group-B helper then uses weight -9 where the honest weight is -3.
The run fails its final check, and section 14 tells the helpers to restart.
After the clean run, the two values the quorum holds differ by a multiple of
that helper's leaf share alone. With it and its own old share the coalition
has group B's share, and with the new group's share it has `x`. The coalition
holds one qualified group in the new configuration, so it is not authorized.
The differing views must be built from roles the coalition controls: deltas
sent to an honest role stay hidden and keep the sums masked.

This defeats the privacy that masking exists to give.

*Consequence 2, unapproved recipients.* A helper that deals to a roster it has
not approved hands share material to whoever chose the roster, and the
coordinator that proposes it is untrusted.

General resharing shares the missing approval step. The split view gains less
there, because only a new authorized coalition can recover the masked sums.

*Fix.* Define both parameter hashes over the protocol version, the operation,
the old RPD and KSD hashes, the new RPD hash, the target group and its
coordinate, the ordered helper array, and the session. Require every helper to
verify a signed proposal over that hash against its own policy, and to sign
the hash itself, before it sends any delta. Bind the hash into the delta and
deal pad contexts. Have each helper sign its row of delta commitments. Add a
confirmation round, as in 8.3, over the parameter hash and the hash of the
complete delta matrix, and require a helper to release evaluations only after
it has verified every row and holds every helper's confirmation.

**F-27. Verification steps in 11.3 and the pad context for operations that
span two configurations are incomplete.** Protocol 11.3 (lines 813-848), 12
(920-921), 6.1 (366-369), and 6.2 (376-382, 412).

- Section 11.3 says commitments are published and the constant is checked
  publicly. It does not say that each new admin checks each evaluation against
  the dealing helper's commitments, or its summed share against its new public
  share, before it acknowledges. Section 12 states the final check; 11.3
  should too. A wrong delta or evaluation is seen only by its recipient, so
  such faults cannot be attributed, and the text should say so.
- The pad context names one RPD hash, one KSD hash, "the relevant"
  `share_epoch_g`, a `recipient_index`, and a `message_index`. In
  `outer-enroll-deal` and `reshare-deal` the sender exists only in the old
  configuration and the recipient only in the new one. The context should
  carry both descriptor pairs, the target group, and the helper set, give the
  field order exactly, and define both indices. Enrollment and rebuild share
  one pad operation code.
- The context separates sessions and operations. It does not separate two
  attempts that reuse a session identifier and a nonce with different
  polynomials, in which case the pad repeats. Dealer state should be
  single-use by construction, with coefficients derived after the nonce.
- The type of a delta commitment and whether a zero delta is legal are not
  stated.
- Whether the rebuilt group may itself be among the helper groups is not
  stated. The weights then reduce to that group alone, and the M1 validator
  accepts such a helper list.
- The privacy sentences at lines 847-848 and 920-921 are unconditional. The
  exact property is that a coalition learns only the sum of the weighted
  shares of the helpers outside it.

**F-28. Exposure of a host secret key exposes that role's shares in earlier
and later epochs.** Protocol 6.2 (lines 373-398), 7.5 (501-503), 13
(951-953), and 4.3.

Every transport pad and every RecoveryPackage key is derived from the
recipient's long-term host key and public values. Whoever learns a role's host
secret can decrypt, from recorded traffic or retained recovery data, the shares
that role received before, including shares it has since erased, and every
later message sent to it, including its updates in a group refresh and its
evaluations in a reshare. Operations 3 and 7 require an unchanged roster, so
they cannot replace a host key, and nothing requires a new one at a reshare.
Unauthorized sets from different epochs can then be combined into an
authorized set of one epoch. The proactive claim in `security.md` 3.4 and the
erasure list in its section 1 do not mention host secrets or recorded
transcripts.

*Fix.* State that a host-key compromise counts as a share compromise in every
epoch in which that key was registered. To restore healing, require every
remaining role to register a fresh host key at each reshare and allow it at a
refresh, or have recipients publish a fresh encryption key for each operation,
signed by the host key.

**F-29. The proactive-security claim does not say which epoch it means, and
rebuild does not revoke.** `security.md` 3.4 (lines 163-164); protocol 4.2,
4.3, 10 (753), 11.3 (850-852), and 12 (923-926).

- The claim speaks of "unauthorized numbers of shares in each epoch". The
  protocol has three counters. Group-local refresh, outer enrollment, and
  outer rebuild all leave the outer polynomial and every `y_g` unchanged. An
  attacker who takes `t_A` shares of group A, waits for A to refresh, and then
  takes `t_B` shares of group B holds two outer shares, which is enough when
  `T` is 2, although it never held an authorized set in any one state. The
  rationale says this (`doc/nested-dkg.md` section 8.3); the claims document
  does not.
- An outer rebuild increments the group's share epoch, which suggests
  rotation, but the replaced roster's inner quorum can still reconstruct the
  unchanged `y_h`. The rationale says rebuild does not revoke
  (`doc/nested-dkg.md` section 9.4); the protocol text dropped it.
- "Mark old state superseded" and "cannot be rebound" are software checks. No
  protocol step requires erasing superseded leaf shares, packages, deltas,
  masked sums, or dealer polynomials. `X` does not change, so an old
  authorized coalition that keeps its shares can still sign after a reshare.

*Fix.* State the claim per `outer_epoch`: a group counts as exposed for the
whole outer epoch once `t_g` of its leaf shares from any one `share_epoch_g`
are known, and the claim holds while fewer than `T` groups are exposed. Say
that group refresh protects only against gradual compromise below `t_g`, that
rebuild is for loss and not for removal, and that only a general reshare
removes an exposed group share. Add an erasure step after installation.

**F-30. Gaps in the scope of the gate and in the model evidence.**

- Protocol sections 9 and 10 belong to no row of section 2, so accepting all
  five rows would leave inner enrollment, repair, and group-local refresh
  without an M0 decision.
- Operation 7, full refresh, has a certificate rule that the M1 validator
  accepts, while protocol section 15 excludes full nested refresh from version
  1 until it has "its own certificate and review". Either reject operation 7
  in version 1 or state that only the certificate rule is in scope.
- The coalition model covers outer enrollment in one configuration with one
  helper set. Its leaf and group checks run over the old roles and groups
  only. It does not cover outer rebuild, general resharing, repeated or
  aborted runs, or differing views, and it leaves out public commitments and
  malicious behaviour, as its header says. No executable model of sections 11
  or 12 uses real curve points.
- The reference model has no coordinator and no adversary. It computes every
  pad on the sender's side only, so it never checks that a recipient derives
  the same pad. Its investigation vector names the dealer alone as the faulty
  party, where the text says "dealer or coordinator". It has one signing
  vector, with one x-only tweak and exact-threshold sets, and no rejection
  cases.
- The security of one global binding value over this nested access structure
  rests on analogy with single-binding-factor FROST. No proof exists, and
  `security.md` 3.2 makes no unforgeability claim. It should also say whether
  one role may run sessions in parallel.

**F-31. An abort is treated as a clean failure, but it is not one once shares
or signatures have left a role.** Protocol 14 (lines 996-999), 7.5 (497-499),
11.3 (828-829), and 4.2.

Section 14 has every secret state object cleansed "on success and failure" and
says to "abort and restart with fresh session identifiers and randomness".

- *Initial DKG.* After an honest role has released its signatures, the
  coordinator or the last signer can complete the certificate while telling
  the others that the session failed. A valid genesis certificate can then
  exist for an `X` whose honest holders erased their shares. The text does not
  say what a role must have stored before it acknowledges, or that a signed
  session is pending and not failed. The ChillDKG notes make this point for
  the host key (`src/modules/chilldkg/chilldkg.md`, security notes).
- *Enrollment, rebuild, and resharing.* Evaluations are sent before
  acknowledgment and certification. If a run aborts after a recipient quorum
  has its evaluations, that quorum holds `y_h`, or a new authorized coalition
  holds a full sharing of `x`, and a restart does not change that because the
  outer polynomial is unchanged. With `T` equal to 2, people who received the
  outer share at one coordinate in an aborted run and are later enrolled at
  another coordinate hold two outer shares. The access analysis in section 5
  cannot see such shares. The same applies to the losing candidate of a
  conflict under protocol 4.4.

*Fix.* For the DKG, require a role to store its share, the nonces, and its
summed ciphertext before it acknowledges, never to erase them on a timeout
once it has acknowledged, and to refuse or flag a second genesis for the same
RPD. For the other operations, state that an abort after any evaluation was
sent counts as disclosure to the attempted roster, allow only a retry with the
identical roster and coordinate or a general reshare as the next step, and
have applications record aborted attempts.

**Checked and found sound.**

- *Channel.* A pad is a hash of an ECDH output and a context that includes the
  sender's fresh nonce, both roles, both host keys, the session, and the
  recipient index, so pads do not repeat while nonces are fresh. No raw ECDH
  output is used, and one nonce for many recipients is safe. Ciphertexts can
  be shifted by anyone, by design; in the DKG every use is followed by a check
  against a public commitment, so a shift is detected and attributed to
  "dealer or coordinator". The self-pad is keyed by the host secret.
  Investigation gives the requester nothing it was not already sent. Using the
  host key for signatures, static ECDH, and keyed hashing is separated by
  tags.
- *DKG.* Inner constants are derived from outer commitments and never accepted
  from a dealer. The proof of possession binds the RPD, session, role, and
  constant, so a proof cannot be moved to another role, another session, or
  the negated key. With F-22 and F-23 fixed, one honest dealer's polynomial
  hides `x` from any unauthorized set, and all roles sign one KSD. An
  adversary that moves last can bias `X`, which is acceptable for Schnorr
  signing and should be stated.
- *Option A.* The binding value covers the session, both descriptor hashes,
  the counters, the signer sets, the tweak cache, `Q`, every individual nonce
  pair, and the message. The signing equation, the tweak accumulators, both
  parity corrections, and the member and group verification equations were
  re-derived and yield an ordinary BIP340 signature under `Q`. Replacing an
  infinite aggregate nonce with `G` yields only an invalid signature.
  Unforgeability does not depend on the confirmation round.
- *Full masking, when all helpers hold the same view.* Row sums of the delta
  matrix are fixed in public by the old public shares, and each helper's
  dealing constant is fixed by its column of delta commitments, so no helper
  can change `y_h`, `x`, or `X`, and no proof of possession is needed. For a
  coalition of old helpers and new recipients, everything it sees can be
  computed from its own shares together with `y_h` or `x` when its new roles
  form a quorum, and from its own shares alone otherwise. This holds for
  enrollment and for general resharing and includes the public delta
  commitments, which are uniformly distributed given the values that are
  public anyway. When all helpers but one collude with a new quorum, the last
  helper's leaf share follows, but that coalition is authorized in the new
  configuration.
- *Unmasked construction.* The protocol document does not contain it. It
  appears only in the rationale and as the control in the coalition model, and
  no C code exists. It is excluded from every implementable path. No public
  artifact shows that masking was performed in a given run.

### 13.5 Decisions

A scope is marked "changes required" when an implementation could follow every
rule the text states and still be insecure. It is marked "accepted with
limitations" when the construction holds under the stated assumptions and what
remains are rules to add, limits on claims, or properties without proof. The
limitations are enforceable conditions on any implementation.

| Scope | Decision |
| --- | --- |
| Initial DKG | **Changes required** (F-22, F-23, F-31) |
| Confidential channel | **Accepted with limitations** (F-27, F-28) |
| Option A signing | **Accepted with limitations** (F-24, F-25, F-30) |
| Full masking | **Changes required** (F-26, F-31; also F-27, F-29) |
| Transitions and recovery | **Accepted with limitations**, renewed at `6c75cf33` |

M0 cannot exit. The release owner asked for acceptance of all four scopes. The
reviewer cannot give it for the initial DKG or for full masking as written.
In both, the checks the text specifies can all pass while a malicious
coordinator obtains the supergroup secret. In both, the fix is to add
agreement and authentication steps around a construction that is otherwise
sound, and each scope can be re-reviewed as soon as its sections are changed.

For Option A, acceptance covers the construction. The rules in F-24 must be
written into the protocol and confirmed by the reviewer before signing code is
written, and an implementation must follow them in any case.

The channel is accepted as a confidentiality mechanism only. It authenticates
nobody. F-22 and F-26 are both cases where the sections that use it did not
add the authentication that protocol 6.2 leaves to them.

### 13.6 Answers to the section 4 questions

1. **One honest dealer.** No, as written (F-22, F-23). With the own-record
   check and the KSD comparison added, yes under the usual assumptions, with
   `X` open to bias by an adversary that moves last. No proof covers the
   nested access structure.
2. **Summed ciphertexts and investigation.** Yes for accepting or rejecting a
   share. Attribution stops at "dealer or coordinator", because dealer records
   are not signed; it needs the coordinator's cooperation and cannot be checked
   by a third party. The model's dealer-only blame is not justified.
3. **Pad context.** Yes for the DKG. For operations that span two
   configurations the context is ambiguous (F-27). Pads give confidentiality
   only.
4. **Confirmation certificate.** Yes with conditions. It gives agreement only
   if an admin signs one confirmation per nonce state and releases only under
   it (F-24). It adds no reuse or concurrency weakness of its own.
5. **Nonce requirements.** Generation, single use, and erasure are stated and
   can be implemented. Persistence, rollback, timeouts, and coordinator
   restarts are not addressed (F-24).
6. **Full masking.** Yes when every helper holds the same view of the helper
   set and of every row, including the public delta commitments and
   overlapping old and new roles, by the argument in 13.4. The coalition model
   confirms it for one enrollment configuration. No, as written, against a
   malicious coordinator, because nothing gives the helpers that common view
   (F-26).
7. **Signer and acknowledgment rules, conflicts.** As in section 10.6, with
   the repair gap closed and the conflict rule narrowed (13.3).
8. **Recovery.** Unchanged from section 10.6.
9. **Claims.** No. The proactive claim does not define its epoch (F-29) and
   omits host-key exposure (F-28). The limit on revoking an already authorized
   coalition is stated correctly.
10. **Limitations.** Section 13.7.

### 13.7 Limitations

This list replaces the one in section 10.6.

1. `transition_validate` checks who signed and that the successor is a change
   protocol 4.3 permits for that operation. It does not decide whether a
   permitted change is wanted, and it cannot choose between two valid
   successors.
2. The library is stateless. The application must store the accepted
   `(config_seq, RPD_hash, KSD_hash)`, check each certificate with
   `transition_check_successor` and `transition_validate`, and quarantine a
   second valid certificate that names a different successor of the same state.
3. Opaque objects are specific to one build of the library, must come from the
   module's parsers, and rely on the struct-access assumption documented in the
   public header (F-14).
4. Host-key uniqueness is by x-coordinate. It says nothing about distinct
   people, entities, or group independence.
5. RecoveryPackage encryption is a non-standard construction with no production
   authenticated-encryption claim. `recovery_issue` cannot check that the
   transition hash it is given belongs to a validated certificate.
6. The initial DKG in protocol section 7 must not be implemented or used until
   F-22, F-23, and F-31 are fixed and re-reviewed.
7. Outer enrollment, outer rebuild, and general resharing in protocol sections
   11 and 12 must not be implemented or used until F-26 and F-31 are fixed and
   re-reviewed.
8. A signing implementation must keep each secret nonce in volatile memory
   only, sign at most one confirmation per nonce state, release a partial only
   under the hash it confirmed, and start every new attempt with a new session
   identifier and new nonces (F-24). Each admin must recompute `Q` from the
   installed key and the tweak sequence (F-25).
9. Transport pads give confidentiality only. Every protocol that uses them
   must authenticate senders and agree on the public data separately. Pads
   depend on the recipient's long-term host key, so a role whose host secret
   was exposed is exposed in every epoch in which that key was registered
   (F-28).
10. Group refresh, outer enrollment, and outer rebuild do not change the outer
    polynomial. A group share that was exposed stays exposed until a general
    reshare, and rebuild does not revoke a replaced roster (F-29).
11. Signing security for the nested access structure has no proof, and no
    unforgeability claim is made.
12. These decisions are a reading of the specification and code by an AI
    reviewer at one commit. No human cryptographer or second reviewer has
    confirmed them.

### 13.8 Sign-off records

These records replace those in section 10.7.

```text
Scope: Initial DKG (M0 row 1): protocol section 7
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: AI reviewer assigned by the release owner; see 8.1,
  10.1 and 11.2
Reviewed commit and protocol version: 6c75cf33, version 1
Report or finding-record location: this document, sections 13.4 to 13.6
Decision: changes required
Limitations and required follow-up: fix F-22, F-23 and F-31, then re-review
  section 7
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-21
```

```text
Scope: Confidential channel (M0 row 2): protocol section 6
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: as above
Reviewed commit and protocol version: 6c75cf33, version 1
Report or finding-record location: this document, sections 13.4 to 13.7
Decision: accepted with limitations
Limitations and required follow-up: limitation 9 in section 13.7; resolve
  F-27 and F-28
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-21
```

```text
Scope: Option A signing (M0 row 3): protocol section 8
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: as above
Reviewed commit and protocol version: 6c75cf33, version 1
Report or finding-record location: this document, sections 13.4 to 13.7
Decision: accepted with limitations
Limitations and required follow-up: limitations 8 and 11 in section 13.7;
  write the F-24 rules into section 8 and have them confirmed before signing
  code is written; resolve F-25
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-21
```

```text
Scope: Full masking (M0 row 4): protocol sections 11 and 12
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: as above
Reviewed commit and protocol version: 6c75cf33, version 1
Report or finding-record location: this document, sections 13.4 to 13.6
Decision: changes required
Limitations and required follow-up: fix F-26 and F-31, then re-review
  sections 11 and 12; resolve F-27 and F-29
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-21
```

```text
Scope: Transitions and recovery (M0 row 5): protocol sections 3, 4 and 13 and
  their M1 implementation
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: as above; accepted by the release owner for this
  scope in section 11.1
Reviewed commit and protocol version: 6c75cf33, version 1
Report or finding-record location: this document, sections 13.2, 13.3 and 13.7
Decision: accepted with limitations
Limitations and required follow-up: limitations 1 to 5 in section 13.7;
  resolve the remaining part of F-14 before any non-experimental release
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-21
```


## 14. Initial DKG and masking remediation record

The protocol owner records the following changes to address the two scopes that
require changes, plus their related channel and security-claim findings. These
entries do not revise any section 13 decision. Both scopes must be re-reviewed
before their C protocol implementations begin.

| Finding | Remediation | Reference evidence | Reviewer closure |
| --- | --- | --- | --- |
| F-22 | Protocol 7 now requires host-signed `DealerRecord`s containing role, commitments, proof, nonce, and evaluation digest. Every role compares its complete record byte for byte and verifies every host signature and proof. | The Python model substitutes a constant with a valid self-proof but fails host-record authentication and own-record comparison; the transcript-derived session ID changes. | Closed (15.3) |
| F-23 | Canonical dealer, broadcast, and investigation encodings are defined. `operation_session_id` is the transcript hash over the RPD/session seed, all signed records, and summed ciphertexts. Roles independently derive every aggregate and the KSD, then authorize and acknowledge in that order. Session-seed freshness, point types, aggregates, and investigation faults are specified. | The model derives the KSD from the new broadcast and shows that record substitution changes its session ID. Existing C descriptor and genesis-certificate vectors validate the derived KSD. | Closed (15.3); wording left over is F-33 |
| F-26 | Outer enrollment, rebuild, and resharing now require a signed parameter hash over both old descriptors, new RPD, target, ordered helpers, and session. Helpers collect all proposal signatures before deltas, sign every row, and collect all matrix confirmations before dealing. Signed dealing records bind the next step. | Python rejects split helper sets, altered matrices, and unapproved rosters before evaluation release. | **Closed in part** (15.4) |
| F-27 | Recipients verify every dealing evaluation and their aggregate before acknowledgment. The pad context specifies both descriptor pairs, target, helper set, parameter hash, nonces, and exact indices. Dealer state is single-use; zero deltas use `point_ext33`; rebuild excludes the target group; privacy is limited to the sum of outside helpers' weighted shares. | C rejects a rebuild whose helpers include the target group while accepting an external coalition. Python covers parameter and matrix mismatches. | Closed in part (15.4) |
| F-28 | Host-secret compromise is explicitly a share compromise in every epoch where the key was registered, including recorded traffic. General resharing requires fresh host keys for all remaining roles. | Specification sections 6, 12, and security claim 3.4. | Closed as a stated limit (15.3); see F-32 and F-34 |
| F-29 | The proactive claim is per `outer_epoch`: a group is exposed after `t_g` shares from one inner epoch. Refresh protects only below that threshold; rebuild does not revoke; only general resharing removes an exposed group share. Post-install erasure is mandatory. | Specification sections 10 through 14 and security claim 3.4. | Closed (15.3) |
| F-31 | Acknowledgment now requires durable share, nonce, ciphertext, and recovery storage. Signed sessions are pending rather than failed. Evaluations count as disclosed to the attempted roster; retries must preserve roster and coordinate or use general resharing, including losing conflict candidates. A second genesis is refused or flagged. | Protocol sections 7.6 and 14. No C protocol code was started. | **Closed in part** (15.4) |

Verification after these changes:

- The Python model passes DKG, channel investigation, Option A, transition
  certificates, recovery, and BIP340 checks, plus all new adversarial controls.
- The coalition model still passes all 4,096 honest-but-curious cases and is
  explicitly separated from the new malicious-coordinator controls.
- All 470 CMake tests and all 10 Autotools test groups pass with the regenerated
  descriptors and the rebuild-helper restriction.
- The Valgrind constant-time harness passes.

The reviewer filled in the last column on 2026-11-21; the reasons are in
section 15. These changes do not close F-24, F-25, or F-30 and do not
constitute M0 acceptance.

## 15. Re-review of the DKG and masking remediation, 2026-11-21

### 15.1 Reviewer, scope, and method

- **Reviewer:** Claude (Claude Fable 5.2, an AI model made by Anthropic), the
  same reviewer as sections 8, 10, and 13, assigned by the release owner,
  Kgothatso Ngako.
- **Reviewed commit:** `4a73caa6`, protocol version 1.
- **Scope:** every change since `4444b52b`: protocol sections 2.2, 4.2, 6, 7,
  11, 12, and 14; `security.md` sections 3.3 and 3.4; the rebuild rule added
  to the M1 validator; and the changes to the two Python models. The revised
  sections were read in full, not only as a diff.
- **Not changed and not re-reviewed:** protocol section 8. F-24, F-25, and
  F-30 were not addressed by the owner and stay open.

**Independence relationship.** Unchanged from sections 8.1, 10.1, and 11.2.
This is again the same reviewer checking fixes to its own findings.

**Method.** The reviewer re-read sections 6, 7, 11, 12, and 14, checked that
the two attacks of section 13 no longer go through, and looked for
replacements. Two further read-only passes were made by separate instances of
the same model, one on the DKG and channel and one on masking, each given the
findings, the owner's summary, and the revised text. Their reports were
treated as leads and re-derived before use. The reviewer's own read had judged
F-26 closed. The masking pass found the malformed-helper-array case and the
concurrent-session case recorded below; the reviewer checked both by hand and
agrees. No proof was attempted, no test programs were written, and no file
under review was changed.

### 15.2 Evidence reproduced

| Check | Result at `4a73caa6` |
| --- | --- |
| Regenerate vectors and coalition report, then `git diff --exit-code` | Pass, no drift; 4,096 coalitions with no full-masking violation; 256 `learns_x` violations in the unmasked control |
| CMake experimental build | Builds with no compiler warnings |
| `ctest` | 470 of 470 pass |
| `tests --target=confederation`, `noverify_tests --target=confederation` | Pass |
| Autotools `make check` with the implementation-plan flags | 10 of 10 test groups pass, no compiler warnings |
| Default build | Exports 0 confederation symbols; the experimental build exports the 26 declared functions |
| AddressSanitizer and UBSan, confederation target | Pass, no reports |
| Valgrind memcheck and `ctime_tests` | Pass, 0 errors |
| MemorySanitizer, `noverify_tests --target=confederation` | Pass, all 12 confederation tests |

These checks show that the M1 code and the models still run. They say little
about the revised protocol sections, because the models do not implement them
(F-30).

### 15.3 Closure of the section 13 findings

| ID | Status | Basis |
| --- | --- | --- |
| F-22 | Closed | Dealer records are signed by the role's host key and bound to the RPD and session seed (protocol 7.1, lines 477-506). Every role verifies every signature and proof and compares its own record byte for byte (7.4 steps 2 and 3, lines 568-571). A record for an honest role can no longer be produced or swapped by anyone else |
| F-23 | Closed | The transcript is defined over the whole broadcast and becomes the KSD's session identifier, so the certificate signatures now cover every dealer record and summed ciphertext (7.3, lines 526-540). The aggregates are defined, and each role derives the KSD itself and compares before it signs (lines 546-560, 572-574). Authorization and acknowledgment are separate and ordered (7.6). Investigation outcomes are mapped, and a dealer fault is sound because the dealer signed the digest of its ciphertext vector (7.5). Wording left over is recorded as F-33 |
| F-24 | Open | Not addressed |
| F-25 | Open | Not addressed |
| F-26 | **Closed in part** | The split view is closed: every helper signs one parameter hash and waits for every other helper's signature before sending a delta (11.1, lines 943-960), rows are signed (979-992), and nobody deals before every helper has confirmed the same matrix (1004-1008). The agreed parameters are still not validated before dealing. See 15.4 |
| F-27 | Closed in part | Recipient checks, zero deltas, the rebuild rule, and the attribution limit are stated (11.2, 11.3, 4.2; `transition_impl.h:582-588`). The pad context cannot be computed as written for operations 4 to 6. See 15.4 |
| F-28 | Closed as a stated limit | Protocol 6.2 (lines 415-418) and `security.md` 3.4 now say that a host-key compromise counts as a share compromise in every epoch in which the key was registered. Section 12 requires fresh host keys at a reshare. That rule opened F-34 and is not enforced (F-32) |
| F-29 | Closed | `security.md` 3.4 states the claim per `outer_epoch`, defines an exposed group, and limits what refresh and rebuild can do. Protocol 11.3, 12, and 14 say that rebuild does not revoke and add an erasure step. The quoted claim at `security.md:183` states its condition as a fact and should begin with "if" |
| F-30 | Open, raised to Medium | Not addressed, and the models now lag the text. See 15.4 |
| F-31 | **Closed in part** | The abort rules now depend on what has left the role, acknowledgment follows durable storage, and a signed session is pending (7.6, 14). The pending state has no exit, the rules contradict each other in places, and parallel sessions are not covered. See 15.4 |

### 15.4 Open and new findings

| ID | Severity | Scope | Summary |
| --- | --- | --- | --- |
| F-26, remaining part | High | Full masking | Helpers sign the proposal without checking that the helper array and target are well formed |
| F-31, remaining part | Medium | Initial DKG, full masking | Pending sessions have no exit, the abort rules conflict, and parallel masked sessions are not covered |
| F-34 | Medium | Full masking | The fresh host keys that a reshare now requires are not authenticated |
| F-30 | Medium | All | The models do not implement the revised sections |
| F-27, remaining part | Low | Channel, full masking | The pad context cannot be computed as written for operations 4 to 6 |
| F-32 | Low | Transitions, full masking | The fresh-host-key rule is missing from protocol 4.3, the validator, and the tests |
| F-33 | Low | Initial DKG | Wording left over in sections 6, 7, and 14 |
| F-24, F-25 | Medium, Low | Option A signing | Unchanged from section 13 |

**F-26, remaining part. Helpers sign the proposal without checking that the
helper array and target are well formed.** Protocol 11.1 (lines 923-931,
954-960) and `transition_impl.h:196-212`.

Section 11.1 states the shape of a helper set as an instruction to whoever
selects it: at least `T` groups, each with at least `t_g` roles. The helper's
own duty is to recompute the hash and check the parameters "against its own
policy". Nothing requires a helper to reject an array that breaks the shape,
and the coordinator that proposes it is untrusted. The M1 predicate for an
authorized helper list accepts extra roles from a group that is below its
threshold, so code that reused it would accept such an array.

*Consequence.* If the array holds a group below its threshold, every helper
computes the same weights, every signature, row check, and confirmation
passes, and the weights do not interpolate `y_h`. In the 2-of-3 of 2-of-3
example with a new group at coordinate 4, take the helpers A1, A2, B1, B2, and
C1. The masked total is then `y_h` plus three times the slope of group C's
inner polynomial. A coalition of the new group's quorum and the old role C3,
which is not a helper, subtracts C3's share and obtains the difference of two
outer shares. The run fails its final check, section 14 allows a retry with
the same roster, and the retry gives `y_h`, hence `x`. The coalition is not
authorized in the new configuration. Two related gaps have the same cause. A
helper that takes `target_coordinate` from the proposal, and does not derive
it from the target group, computes weights at any point, including zero. And
no helper checks the proposed successor against protocol 4.3, so helpers can
be made to deal for a successor that can never be certified.

*Fix.* List the checks a helper makes before it signs the parameter hash. The
array is canonical and every role is in the old RPD. Every group in it has at
least `t_g` roles and there are at least `T` groups. The target is the next
group ID for enrollment or an existing group outside the array for rebuild,
and the coordinate is the target group ID plus one. The descriptor pair
satisfies protocol 4.3 and the counter rules. Add one public check before any
delta is sent: the weighted sum of the helpers' public shares equals the
target's group commitment for operations 4 and 5, and `X` for operation 6.
Tighten the C predicate for operations 4 to 6 to reject roles from a group
below its threshold.

**F-31, remaining part. Pending sessions have no exit, the abort rules
conflict, and parallel masked sessions are not covered.** Protocol 7.6 (lines
635-652), 11.1 (924), and 14 (1226-1252).

- *No exit from pending.* Section 7.6 says section 14 defines when pending
  data may be erased. Section 14 has no such rule. It lets a second genesis
  for the same RPD be "explicitly flagged for application resolution" and
  lets an aborted attempt's material be erased by application policy. If
  every honest role has acknowledged and one role withholds, an application
  that resolves the flag with a second genesis and then erases can still be
  left with a valid first certificate for a key no honest role can sign for,
  which is the outcome F-31 described.
- *Conflicting rules for the DKG.* The rule for released evaluations is not
  limited to operations 4 to 6. Read literally, a DKG that aborts after any
  dealer has sent its vector may be retried only with the identical roster, a
  general reshare being impossible before a key exists, so a faulty role can
  never be replaced. After any authorization the same RPD is refused, which
  leaves no compliant retry at all. Section 14 has a role retain its data
  from the authorization on, while 7.6 stores it only after all
  authorizations are verified.
- *Conflict for reshare.* After an aborted reshare, a reshare with another
  roster is both the permitted next step and a forbidden different roster.
- *Parallel masked sessions.* Evaluations leave the helpers before any
  certificate or conflict rule applies, and the disclosure rule begins only
  after an evaluation is released. Nothing stops two masked sessions from one
  predecessor state with different targets, run by the same helpers under two
  session identifiers or by disjoint helper coalitions. With four 2-of-2
  groups and `T` equal to 2, a rebuild of one group by two others and a
  rebuild of a second group by the remaining two, each to a roster the
  coalition controls, give the coalition two outer shares, although each
  helper set approved a successor in which it holds one group. Only one
  certificate can install, but the disclosure has happened. Disjoint
  coalitions cannot detect this themselves, so the application must serialize
  proposals.

*Fix.* Limit the released-evaluation rule to operations 4 to 6, split it by
operation, and define "identical" by the new RPD hash and target. For the
DKG, allow any roster after an abort with no acknowledgment, say that a role
that has acknowledged never erases that share and recovery data, say that
installing one genesis does not supersede another pending one, and require a
retry after any acknowledgment to use a different RPD hash. For masked
operations, have each helper keep a durable record per predecessor state and
refuse to sign, confirm, or deal while another attempt with a different
successor or target is open or disclosed. State in `security.md` that the
application must serialize masked proposals before any delta is sent, and
make the access analysis of section 5 count every attempted roster of the
current outer epoch.

**F-34. The fresh host keys that a reshare now requires are not
authenticated.** Protocol 12 (lines 1066-1070).

Section 12 has every remaining role register a fresh host key and says the old
key still authorizes the transition. No registration message is defined. A
remaining role that is not a helper signs nothing with its old key, and its
acknowledgment verifies under the new key alone. Before this change a helper
could require a continuing role's key to equal the one in the old RPD. Now
every key in the new RPD rests on the helper's policy check and on the
external assumption of correct host-key registration. A coordinator that
substitutes keys for continuing roles receives their new shares, and the
certificate validates. This gap was introduced by the fix for F-28.

*Fix.* Define a rotation record signed by the old host key over the old RPD
hash, the old and new role IDs, the new host key, and the session, with a
proof of possession by the new key. Bind every record into the parameter
hash, and require each helper to verify all of them and its own entry. Define
which new role a remaining role maps to.

**F-30, raised to Medium. The models do not implement the revised sections.**
`tools/test_vectors_confederation_generate.py` and
`tools/confederation_coalition_check.py`.

- The pad context in the model (generator lines 211-224) is the old field
  list. Protocol 6.2 now specifies eleven items. The exported `dkg_broadcast`
  holds summed ciphertexts that an implementation of 6.2 cannot reproduce, and
  the KSD and genesis certificate vectors depend on it.
- The model draws coefficients before the nonce (lines 302-315), against
  protocol 6.2 and 7.2. It has no recipient-side step for 7.4: no own-record
  comparison, no recipient-side pad, and public shares taken from secret
  shares. Section 14 of this document says the model fails an own-record
  comparison; it has none.
- The substitution control (lines 342-357) shows that a changed record fails
  the host signature. It runs only in the 2-of-3 of 2-of-3 example, which
  F-22 did not affect.
- The investigation control (lines 404-428) checks no digest. For the data it
  uses, protocol 7.5 says coordinator fault; the model exports the dealer.
- The masking controls (lines 691-765) show that a signature over one
  parameter hash or matrix hash does not verify for another. They contain no
  weights, no row-sum rule, no pads, no dealing, and no evaluations, and the
  four result flags are constants. Nothing executable exercises sections 11
  or 12, and the coalition model is unchanged in substance.
- `security.md:271` says the model "now includes a malicious coordinator". It
  includes a byte substitution.

The other items of F-30 in section 13 are unchanged. *Fix.* Implement 6.2
exactly, add a recipient that sees only the broadcast and the RPD, add a
configuration that F-22 affected, add one dealer-fault and one
coordinator-fault investigation, and model sections 11 and 12 with real
points and a coordinator, including the malformed helper array and two
parallel sessions. The vectors must not be used to test protocol code before
then.

**F-27, remaining part. The pad context cannot be computed as written for
operations 4 to 6.** Protocol 6.2 (lines 385-413) and 11.3 (1050-1054).

- Item 3 makes the new KSD hash mandatory for a cross-configuration
  operation. The new KSD depends on every helper's dealing commitments, which
  do not exist when deltas and evaluations are encrypted. It should be absent
  for the delta and deal channels.
- `target_share_epoch` has no defined value when there is no single target,
  which is the case for a reshare and for the DKG. For the DKG the text also
  leaves the old counters, the new descriptor pair, and the order of the four
  fields in item 9 to inference, and `role_id` has no encoding in 2.1. Under
  7.5 a disagreement between two implementations would appear as a dealer
  fault.
- Lines 411-412 state the unsafe case as a guarantee. The safe property is
  that a repeated nonce always carries the same polynomial, which needs the
  nonce and the coefficients to be derived from one single-use seed, as the
  ChillDKG module does.
- The privacy sentence in 11.3 is false when exactly one helper is outside
  the coalition. That coalition is authorized in the new configuration, so
  nothing is lost; the sentence needs the condition.
- The dealing record does not bind the matrix hash, the constant, or the
  evaluations, and the recipients' checks do not include the proposal or the
  confirmations. Integrity is kept by the final check against the old
  commitments, so this affects attribution only. A new admin needs an
  authentic old RPD and KSD hash from outside the protocol.

**F-32. The fresh-host-key rule is missing from protocol 4.3, the validator,
and the tests.** Protocol 12 (lines 1066-1070) against 4.3 (316-317);
`transition_impl.h:444-446`.

Section 12 requires fresh host keys at a reshare. The continuity rule for
general resharing in 4.3 does not mention it, the validator accepts any
roster for operation 6, and the module's reshare tests expect a certificate
whose host keys are all unchanged to validate. A certificate that breaks
section 12 therefore installs. Superseded host secrets are also missing from
the erasure lists in protocol 14 and `security.md` section 1. *Fix.* Add to
4.3 and to the validator that, for operation 6, no host key of the new RPD
has the x-coordinate of a host key in the old RPD, and correct the tests. Add
old host secrets to the erasure lists.

**F-33. Wording left over in sections 6, 7, and 14.**

- Section 7.4 step 1 asks for a "fresh session seed" at a point where the
  role has already seen it. The seed should be rejected at session start and
  compared for equality afterwards. When the seed is recorded, and whether a
  role may hold two live DKG sessions for one RPD, are not stated.
- No fault code is given for an invalid record signature, an invalid proof,
  an infinite aggregate, or a non-canonical broadcast. An invalid host
  signature must never count against the dealer. The investigation hash is
  never verified by anyone, and its `role_id` is ambiguous.
- "Transcript hash" names two values: 7.3 uses it for the DKG transcript, and
  certificate field 9 holds the transition hash. Pad-context item 5 calls the
  seed an operation session identifier.
- Section 7.6 step 3 stores a RecoveryPackage before any certificate exists,
  while section 13 takes its hash from a validated certificate. It also stores
  "ephemeral nonces" without saying public ones; a dealer's secret nonce and
  polynomial should be erased once its record is sent.
- A helper is not limited to one parameter hash per session, one row, one
  confirmation, and one dealing record, and section 11 has no counterpart to
  the "seen before" persistence of 7.1. No leak was found from this, but the
  "identical matrix" guarantee assumes it.

### 15.5 Decisions

The rule of section 13.5 is applied unchanged.

| Scope | Section 13 | Now |
| --- | --- | --- |
| Initial DKG | Changes required | **Accepted with limitations** (F-31, F-33, F-30) |
| Confidential channel | Accepted with limitations | Accepted with limitations, renewed (F-27, F-28) |
| Option A signing | Accepted with limitations | Accepted with limitations, unchanged (F-24, F-25) |
| Full masking | Changes required | **Changes required** (F-26, F-31, F-34; also F-27) |
| Transitions and recovery | Accepted with limitations | Accepted with limitations, renewed at `4a73caa6` (F-32) |

The initial DKG is now accepted. No way was found for a coordinator and an
unauthorized set of roles to learn the key, to have two honest roles accept
different key states, or to have an honest dealer blamed, in any configuration
section 1 allows. What remains for the DKG are lifecycle rules and wording.

Full masking is not yet accepted. The fix closed the split view, but a helper
can still follow every rule in section 11 and deal on a helper array that
leaks the supergroup secret, and two parallel sessions can still hand one
coalition two outer shares. M0 therefore cannot exit.

### 15.6 Revised answers to the section 4 questions

1. **One honest dealer.** Yes, under the usual assumptions and with `X` open
   to bias by an adversary that moves last. No proof covers the nested access
   structure.
2. **Summed ciphertexts and investigation.** Yes. A dealer fault is now sound
   for the requester, because the dealer signs the digest of its ciphertext
   vector. It is not transferable to a third party.
3. **Pad context.** Yes for the DKG once the values in F-27 are fixed. Not
   computable as written for operations 4 to 6.
6. **Full masking.** Yes when every helper holds the same view and that view
   is well formed. As written, no, against a coordinator that proposes a
   malformed helper array (F-26).
9. **Claims.** Yes for the proactive claim and the host-key limit, apart from
   the wording noted under F-29.

Answers 4, 5, 7, 8, and 10 are unchanged from section 13.6.

### 15.7 Limitations

This list replaces the one in section 13.7.

1. `transition_validate` checks who signed and that the successor is a change
   protocol 4.3 permits for that operation. It does not decide whether a
   permitted change is wanted, and it cannot choose between two valid
   successors. It does not enforce the fresh-host-key rule of protocol 12
   (F-32).
2. The library is stateless. The application must store the accepted
   `(config_seq, RPD_hash, KSD_hash)`, check each certificate with
   `transition_check_successor` and `transition_validate`, and quarantine a
   second valid certificate that names a different successor of the same state.
3. Opaque objects are specific to one build of the library, must come from the
   module's parsers, and rely on the struct-access assumption documented in the
   public header (F-14).
4. Host-key uniqueness is by x-coordinate. It says nothing about distinct
   people, entities, or group independence.
5. RecoveryPackage encryption is a non-standard construction with no production
   authenticated-encryption claim. `recovery_issue` cannot check that the
   transition hash it is given belongs to a validated certificate.
6. An implementation of the initial DKG must never erase a share or its
   recovery data once the role has acknowledged, must not treat another
   genesis as superseding a pending one, and must derive a dealer's nonce and
   coefficients from one single-use seed (F-31, F-27). The lifecycle rules of
   F-31 and the wording of F-33 must be written into the protocol and
   confirmed before DKG code is written.
7. Outer enrollment, outer rebuild, and general resharing in protocol sections
   11 and 12 must not be implemented or used until F-26, F-31, and F-34 are
   fixed and re-reviewed.
8. The reference vectors must not be used to test DKG, masking, or resharing
   code until the models implement the revised sections (F-30).
9. A signing implementation must keep each secret nonce in volatile memory
   only, sign at most one confirmation per nonce state, release a partial only
   under the hash it confirmed, and start every new attempt with a new session
   identifier and new nonces (F-24). Each admin must recompute `Q` from the
   installed key and the tweak sequence (F-25).
10. Transport pads give confidentiality only. Every protocol that uses them
    must authenticate senders and agree on the public data separately. A role
    whose host secret was exposed is exposed in every epoch in which that key
    was registered (F-28).
11. Group refresh, outer enrollment, and outer rebuild do not change the outer
    polynomial. A group share that was exposed stays exposed until a general
    reshare, and rebuild does not revoke a replaced roster (F-29).
12. Signing security for the nested access structure has no proof, and no
    unforgeability claim is made.
13. These decisions are a reading of the specification and code by an AI
    reviewer at one commit. No human cryptographer or second reviewer has
    confirmed them.

### 15.8 Sign-off records

These records replace those in section 13.8.

```text
Scope: Initial DKG (M0 row 1): protocol section 7
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: AI reviewer assigned by the release owner; see 8.1,
  10.1 and 11.2
Reviewed commit and protocol version: 4a73caa6, version 1
Report or finding-record location: this document, sections 15.3 to 15.7
Decision: accepted with limitations
Limitations and required follow-up: limitations 6 and 8 in section 15.7;
  resolve the remaining part of F-31, F-33 and F-30 before DKG code is written
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-21
```

```text
Scope: Confidential channel (M0 row 2): protocol section 6
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: as above
Reviewed commit and protocol version: 4a73caa6, version 1
Report or finding-record location: this document, sections 15.3 to 15.7
Decision: accepted with limitations
Limitations and required follow-up: limitation 10 in section 15.7; resolve
  the remaining part of F-27
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-21
```

```text
Scope: Option A signing (M0 row 3): protocol section 8
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: as above
Reviewed commit and protocol version: 4a73caa6, version 1 (section 8 is
  unchanged since 6c75cf33)
Report or finding-record location: this document, sections 13.4 to 13.6 and
  15.7
Decision: accepted with limitations
Limitations and required follow-up: limitations 9 and 12 in section 15.7;
  write the F-24 rules into section 8 and have them confirmed before signing
  code is written; resolve F-25
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-21
```

```text
Scope: Full masking (M0 row 4): protocol sections 11 and 12
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: as above
Reviewed commit and protocol version: 4a73caa6, version 1
Report or finding-record location: this document, sections 15.3 to 15.6
Decision: changes required
Limitations and required follow-up: fix the remaining parts of F-26 and F-31
  and fix F-34, then re-review sections 11 and 12; resolve F-27 and F-32
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-21
```

```text
Scope: Transitions and recovery (M0 row 5): protocol sections 3, 4 and 13 and
  their M1 implementation
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: as above; accepted by the release owner for this
  scope in section 11.1
Reviewed commit and protocol version: 4a73caa6, version 1
Report or finding-record location: this document, sections 15.2, 15.4 and 15.7
Decision: accepted with limitations
Limitations and required follow-up: limitations 1 to 5 in section 15.7;
  resolve F-32; resolve the remaining part of F-14 before any
  non-experimental release
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-21
```


## 16. Full-masking remediation record

The protocol owner records the following changes for the remaining full-masking
scope and its related channel, transition, lifecycle, and model findings. These
entries do not revise the section 15 decisions. Full masking must be re-reviewed
before its C protocol implementation begins.

| Finding | Remediation | Executable evidence | Reviewer closure |
| --- | --- | --- | --- |
| F-26 | Helpers now reject noncanonical or unknown roles, any included group below threshold, too few groups, invalid targets or coordinates, and successors that violate continuity. Public interpolation must match the target group commitment or X before any delta. The C helper predicate rejects partial extra groups for operations 4 to 6. | Python performs real weighted interpolation and rejects the A1/A2/B1/B2/C1 attack array. C rejects the corresponding malformed helper certificate. | Closed (17.3) |
| F-27 | Delta/deal contexts explicitly use an absent new-KSD hash, zero no-target epochs, exact role/key order, and single-use-seed nonce and coefficient derivation. Dealing records bind the matrix, nonconstant commitments, and evaluation hashes. Privacy is conditioned on an unauthorized coalition when one helper is outside it. | Python uses the exact context for real encrypted enrollment and reshare evaluations and verifies dealing hashes and signatures. | Closed (17.3); wording left over is F-35 |
| F-30 | The reference model now implements the revised DKG and masking sections, including recipient-only broadcast verification, an affected 2-of-2 by 2-of-2 configuration, dealer/coordinator investigation faults, actual weighted rows, encrypted dealing, fresh host rotation, and reshare polynomials. | DKG substitution is rejected in both configurations; coordinator and dealer investigation cases are distinguished; enrollment, reshare, malformed-helper, and parallel-session controls pass. | Closed in part (17.4) |
| F-31 | DKG aborts are separated from operations 4 to 6. Acknowledged DKG shares are never erased because of timeout or another genesis, and post-acknowledgment retries require a different RPD. Masked retries preserve the new RPD/target, while helpers durably refuse competing open or disclosed attempts. Applications serialize proposals and analyze every attempted roster. | The executable proposal ledger accepts an identical attempt and rejects a different successor before dealing. | **Closed in part** (17.4) |
| F-32 | Protocol 4.3 and the C validator require every new reshare host x-coordinate to differ from every old-RPD host key. Old host secrets are included in erasure requirements. | Reshare fixtures use fresh keys with old-helper/new-recipient signatures; an unchanged-host certificate is rejected. | Closed (17.3) |
| F-33 | Session-seed checks occur at session start, one live DKG per RPD is allowed before acknowledgment, fault codes are assigned, investigation hashes are verified, RecoveryPackages wait for a validated transition hash, dealer secrets are erased after record submission, and each helper is limited to one record per parameter hash. | Recipient parsing, own-record comparison, investigation, and constant-time tests pass. | Closed (17.3); wording left over is F-35 |
| F-34 | Every continuing role has an old-key-signed/new-key-proven HostRotationRecord bound to the old RPD, old/new roles, new host key, and session. Records are included in the reshare parameter hash and checked against the entity map and each helper's own entry. | Python verifies all rotation records and rejects a substituted new host key. C enforces fresh host x-coordinates. | Closed in part (17.4) |

Verification after these changes:

- 470 of 470 CMake tests and all 10 Autotools test groups pass.
- MemorySanitizer and the Valgrind constant-time harness pass.
- The revised reference model passes DKG, masking, reshare, Option A,
  transition, recovery, and BIP340 checks, with deterministic output.
- All 4,096 honest-but-curious coalition cases still pass.

The reviewer filled in the last column on 2026-11-21; the reasons are in
section 17. These changes do not constitute M0 acceptance and do not authorize
Phase 2 protocol code.

## 17. Re-review of the full-masking remediation, 2026-11-21

### 17.1 Reviewer, scope, and method

- **Reviewer:** Claude (Claude Fable 5.2, an AI model made by Anthropic), the
  same reviewer as sections 8, 10, 13, and 15, assigned by the release owner,
  Kgothatso Ngako.
- **Reviewed commit:** `4b61922a`, protocol version 1.
- **Scope:** every change since `a2e6443d`: protocol sections 1, 2.2, 4.3, 5,
  6.2, 7, 11, 12, and 14; `security.md` sections 1 and 3.4; the two changes to
  the M1 validator and their tests; and the rewritten reference model.
- **Not changed and not re-reviewed:** protocol section 8. F-24 and F-25 stay
  open.

**Independence relationship.** Unchanged from sections 8.1, 10.1, and 11.2.

**Method.** The reviewer re-read the changed sections in full and read the
validator diff line by line. Two further read-only passes were made by
separate instances of the same model before any decision was taken: one on
sections 11, 12, and 14 and the validator, and one comparing the reference
model with the text rule by rule. Their reports were treated as leads and
re-derived before use. The reviewer's own read had found the missing reshare
exit in 17.4. The cross-session case under F-31 came from the masking pass and
was checked by hand. No proof was attempted, no test programs were written,
and no file under review was changed.

### 17.2 Evidence reproduced

| Check | Result at `4b61922a` |
| --- | --- |
| Regenerate vectors and coalition report, then `git diff --exit-code` | Pass, no drift; 4,096 coalitions with no full-masking violation; 256 `learns_x` violations in the unmasked control |
| CMake experimental build | Builds with no compiler warnings |
| `ctest` | 470 of 470 pass |
| `tests --target=confederation`, `noverify_tests --target=confederation` | Pass |
| Autotools `make check` with the implementation-plan flags | 10 of 10 test groups pass, no compiler warnings |
| Default build | Exports 0 confederation symbols; the experimental build exports the 26 declared functions |
| AddressSanitizer and UBSan, confederation target | Pass, no reports |
| Valgrind memcheck and `ctime_tests` | Pass, 0 errors |
| MemorySanitizer, `noverify_tests --target=confederation` | Pass, all 12 confederation tests |

### 17.3 Closure of the section 15 findings

| ID | Status | Basis |
| --- | --- | --- |
| F-26 | Closed | Protocol 11.1 (lines 978-997) lists what a helper checks before it signs: the array's shape, with a group below its threshold "forbidden, not merely ignored"; the target and its coordinate; continuity of the successor; and the public interpolation of the helpers' public shares against `Y_h` or `X`. The last check fixes the dealt total, so no array that passes can make the masked sum differ from `y_h` or `x`. The validator rejects partial groups for operations 4 to 6 (`transition_impl.h:196-215`, `:606`, `:610`), with a negative test |
| F-27 | Closed | The new KSD hash is absent for delta and deal channels, counters are zero where there is no single target, field order and `role_id` encoding are fixed, nonce and coefficients come from one single-use seed (6.2), the dealing record binds the matrix and the evaluation hashes, recipients verify the proposal and confirmations (11.3), and the privacy sentence has its condition. Wording left over is in F-35 |
| F-30 | Closed in part | The model now implements the revised pad context, a recipient that works from the broadcast alone with recipient-side pads and the own-record comparison, and the masking algebra with real weights, rows, the public interpolation check, dealing, and rotation records. What it still lacks is in 17.4 |
| F-31 | **Closed in part** | The DKG part is closed: rules are split by operation, an acknowledged share is never erased, and one genesis does not supersede another (7.6, 14). For masked operations a single session is covered, but the record that blocks a second attempt is keyed to the wrong thing, and there is no exit. See 17.4 |
| F-32 | Closed | Protocol 4.3 states the fresh-host-key rule, the validator enforces it for operation 6 (`transition_impl.h:413-425`, `:461-463`), an unchanged-key certificate is rejected by test, and old host secrets are in the erasure lists. The rotation-record half of the rule cannot be checked from a certificate (F-35) |
| F-33 | Closed | The seed is checked at session start with one live DKG per RPD (7.1), failures in 7.4 have fault codes and never blame the dealer for a bad signature, the investigation hash is verified and names the dealer (7.5), the RecoveryPackage waits for a validated transition hash, and dealer secrets are erased once the record is sent. Wording left over is in F-35 |
| F-34 | Closed in part | A rotation record signed by the old key and proven by the new key is defined and bound into the reshare parameter hash (12, lines 1148-1186). The checks that tie it to the new RPD are not written. See 17.4 |
| F-24, F-25 | Open | Not addressed |

### 17.4 Open and new findings

| ID | Severity | Scope | Summary |
| --- | --- | --- | --- |
| F-31, remaining part | High | Full masking | The record that blocks a second masked attempt lapses when any other operation installs, and there is no exit from a disclosed attempt |
| F-34, remaining part | Medium | Full masking | The checks that tie a rotation record to the new RPD are not written |
| F-30, remaining part | Medium | All | Sections 11 and 12 are modelled from the sender's side only, and several controls do not test what section 16 says |
| F-35 | Low | All | Wording and definitions left over in sections 4, 6.2, 7, 11, 12, and 14 |
| F-24, F-25 | Medium, Low | Option A signing | Unchanged from section 13 |

**F-31, remaining part. The record that blocks a second masked attempt lapses
when any other operation installs, and there is no exit from a disclosed
attempt.** Protocol 14 (lines 1349-1374), 11.1 (1018-1023), and 5 (370-373).

- *The record is keyed to the predecessor pair.* Section 14 has each helper
  record open or disclosed attempts "per predecessor RPD/KSD pair". A
  disclosed outer share stays valid for the whole outer epoch, as section 5
  says. An admin enrollment or a group refresh installs a new RPD/KSD pair and
  leaves the outer polynomial unchanged, and nothing forbids one while a
  masked attempt is open or disclosed. After it, the helpers' records no
  longer match and they sign a rebuild with a different target. Take five
  groups with `T` equal to 3 and a coalition that holds group 1. It has group
  4 rebuilt to its own roster by groups 2, 3, and 5 and withholds one
  acknowledgment. Its own quorum then enrolls an admin in group 1, which needs
  only that group. From the new state it has group 5 rebuilt to its roster by
  groups 2, 3, and 4. It now holds three outer shares and the secret. Each
  proposed successor gave it two groups, which is not authorized, and the
  helpers in groups 2 and 3 took part both times with every mandatory check
  passing. The access analysis of section 5 would count the first roster, but
  it is not one of the helper's checks.
- *Disjoint helper sets.* Two rebuilds by helper sets that share no member are
  stopped only by "the application serializes all masked proposals". That is
  now a stated assumption in `security.md` section 1. The text names no
  party, other than the untrusted coordinator, that does the serializing, and
  nothing a helper can verify shows that a proposal was serialized.
- *No exit, and the remedy is forbidden.* After any evaluation is released,
  only a retry with the identical new RPD hash is allowed, and helpers refuse
  any other successor while an attempt is open or disclosed. A general reshare
  is such a successor, yet sections 11 and 12 and `security.md` 3.4 name it as
  the only remedy for a disclosed outer share. A certificate needs every new
  admin's acknowledgment, so one admin who never acknowledges freezes every
  later enrollment, rebuild, and reshare. "Open" has no end: a helper that
  signed one proposal the coordinator then dropped is locked as well. The
  restriction on repeated reshares protects nothing, because each attempt
  deals `x` on fresh, independent polynomials.

*Fix.* Key the helper's record to the outer polynomial, by `outer_epoch` and
`X` or the hash of the outer commitments, and keep it until a reshare
installs. State that operations 1 to 3 never clear it. Give a helper explicit
states: signed, confirmed, dealt, abandoned. A helper may abandon before it
deals, which is safe because every other helper's masked sum is then still
hidden by a delta only that helper knows. Once it has dealt, the attempt is
disclosed for the outer epoch. After a disclosed enrollment or rebuild, allow
a retry with the same target and roster, or a general reshare. After a
disclosed reshare, allow any reshare. Make the section 5 analysis over
attempted rosters a mandatory helper check, not only an application duty. For
disjoint helper sets, either name a serializer that is distinct from the
coordinator and bind its signed slot into the parameter hash, or require
proposal countersignatures from enough groups and roles that any two
countersigning sets share an authorized set.

**F-34, remaining part. The checks that tie a rotation record to the new RPD
are not written.** Protocol 12 (lines 1145-1186).

- No sentence requires a record's `new_host_pubkey` to equal the host key of
  `new_role_id` in the new RPD. Helpers verify the two signatures and their
  own entry. The reference model makes the comparison; the text does not.
- No rule says that a new role whose `entity_id` occurs in the old RPD must
  have a record. A coordinator can leave out a continuing role's record and
  add a role with that entity's label and its own key, and only the helper's
  policy stands in the way.
- "Continuing" and "remaining" are not defined, and "remaining" means two
  different sets in sections 4.2 and 12. Distinct role IDs across records, an
  entity with several roles, and comparison of the record's RPD hash and
  session with the proposal's are not stated.
- A rotation signed by the old key cannot help a role whose old key is the
  exposed one: whoever holds that secret can sign a record for a key of its
  own. Healing holds for keys that were not exposed, or with re-attestation
  outside the protocol. `security.md` 3.4 should say so.

*Fix.* List the helper's checks: the record's old RPD hash and session equal
the proposal's; the old role exists; each old and each new role appears at
most once; the two entity IDs are equal; the new key equals the new RPD's
entry; every new role without a record has an entity ID absent from the old
RPD; and every old role without a record is absent from the new RPD by
entity.

**F-30, remaining part. Sections 11 and 12 are modelled from the sender's side
only, and several controls do not test what section 16 says.**
`tools/test_vectors_confederation_generate.py`.

- Deltas are plain scalars: the delta channels are never used. There is no
  helper or new-admin function that works from public messages and its own
  secrets, decryption reuses the sender's pad, and the per-dealer checks of
  11.3 are absent. Rebuild is one predicate.
- The altered-matrix, split-helper, and unapproved-roster controls show that a
  signature over one hash does not verify for another, on a matrix of random
  scalars. No protocol check is involved.
- The parallel-session control is a dictionary lookup whose result is never
  asserted and which neither masking flow consults. Section 16 says an
  identical attempt is accepted and a different successor rejected before
  dealing; neither is exercised.
- The rotation control alters the record only. It is rejected by the equality
  test against the new RPD before any signature is checked, so removing either
  signature check changes nothing.
- The substituted DKG broadcast is hashed and never given to the recipient
  function, so the own-record comparison has no negative test. The second
  configuration runs the same control; its outcome does not depend on the
  configuration.
- The investigation hash of 7.5 is never computed. The exported fault names a
  dealer index together with the type "coordinator".
- All result flags but one are constants, and all checks are `assert`
  statements.
- `security.md:277` and `:350` disagree on whether the model implements the
  revised sections.

The other items of F-30 in section 13 are unchanged, including that protocol
sections 9 and 10 belong to no M0 scope.

**F-35. Wording and definitions left over.**

- Protocol 6.2: item 2 makes both old hashes absent for the DKG, and the
  paragraph below makes `old_rpd_hash` the current RPD hash. The model follows
  the paragraph. "Both descriptor pairs ... mandatory" contradicts item 3.
  The dealer-seed rule gives no labels or layout and does not cover delta
  plaintexts or the delta-channel nonce, and the seed itself is in no erasure
  list. The sender's nonce for the delta and deal channels is under no
  signature. "Self-recipient" is undefined across two configurations.
- Protocol 4.2 and 4.3: the certificate has no field for rotation records or
  the parameter hash, so the rotation rule in 4.3 cannot be checked by anyone
  who validates a certificate. Sections 11 and 12 do not say what a helper
  checks before its authorization signature, and the new KSD's session
  identifier for operations 4 to 6 is not defined. Certificate field 9 is
  still called `transcript_hash`.
- Protocol 7: "recovery pre-commitment data" is undefined, the list of what a
  pending role stores does not include the broadcast it needs to recompute the
  KSD, and section 14 gives a pending genesis no disposition when another is
  installed first. Section 7.2 still says "choose random" with no reference to
  the dealer seed.
- Protocol 11 and 12: section 12 does not restate that the 11.1 checks, the
  one-record rule, the 11.3 recipient checks, and the privacy condition apply
  to a reshare. A newly enrolled admin has no "installed state" from which to
  take the old RPD and KSD. The encodings of rows, matrices, and hash arrays
  have no stated count rule, and the reshare dealing hash has no formula.
- `transition_impl.h:606` passes `t->operation != 7` in a branch where the
  operation is 4 or 5. It is always true and should be a literal.

### 17.5 Decisions

The rule of section 13.5 is applied unchanged.

| Scope | Section 15 | Now |
| --- | --- | --- |
| Initial DKG | Accepted with limitations | Accepted with limitations, renewed (F-35, F-30) |
| Confidential channel | Accepted with limitations | Accepted with limitations, renewed (F-35, F-28) |
| Option A signing | Accepted with limitations | Accepted with limitations, unchanged (F-24, F-25) |
| Full masking | Changes required | **Changes required** (F-31, F-34) |
| Transitions and recovery | Accepted with limitations | Accepted with limitations, renewed at `4b61922a` |

A single masked session is now sound. No proposal that passes the checks of
11.1 can make the dealt total differ from `y_h` or `x`, and no leak was found
within one session for a coalition that is unauthorized in both
configurations. Full masking is still not accepted because of what happens
across sessions: a helper can follow every mandatory rule and still take part
in two rebuilds that give one coalition the supergroup secret, and a disclosed
attempt can be neither completed nor remedied if one new admin stays silent.
M0 therefore cannot exit.

### 17.6 Revised answers to the section 4 questions

3. **Pad context.** Yes for every channel, apart from the contradiction on the
   DKG fields recorded in F-35.
6. **Full masking.** Yes within one session, against a malicious coordinator
   as well, by the argument in 13.4 together with the 11.1 checks. No across
   sessions, as written (F-31).

The other answers are unchanged from sections 13.6 and 15.6.

### 17.7 Limitations

This list replaces the one in section 15.7.

1. `transition_validate` checks who signed and that the successor is a change
   protocol 4.3 permits for that operation. It does not decide whether a
   permitted change is wanted, and it cannot choose between two valid
   successors. For a reshare it checks that host keys are fresh, but it cannot
   check rotation records.
2. The library is stateless. The application must store the accepted
   `(config_seq, RPD_hash, KSD_hash)`, check each certificate with
   `transition_check_successor` and `transition_validate`, and quarantine a
   second valid certificate that names a different successor of the same state.
3. Opaque objects are specific to one build of the library, must come from the
   module's parsers, and rely on the struct-access assumption documented in the
   public header (F-14).
4. Host-key uniqueness is by x-coordinate. It says nothing about distinct
   people, entities, or group independence.
5. RecoveryPackage encryption is a non-standard construction with no production
   authenticated-encryption claim. `recovery_issue` cannot check that the
   transition hash it is given belongs to a validated certificate.
6. An implementation of the initial DKG must never erase a share or its
   recovery data once the role has acknowledged, and must derive a dealer's
   nonce and coefficients from one single-use seed. The wording in F-35 that
   concerns sections 6.2 and 7 must be settled before DKG code is written.
7. Outer enrollment, outer rebuild, and general resharing in protocol sections
   11 and 12 must not be implemented or used until F-31 and F-34 are fixed and
   re-reviewed.
8. The reference vectors for masking and resharing must not be used to test
   protocol code until the model has recipient-side functions for sections 11
   and 12 (F-30).
9. A signing implementation must keep each secret nonce in volatile memory
   only, sign at most one confirmation per nonce state, release a partial only
   under the hash it confirmed, and start every new attempt with a new session
   identifier and new nonces (F-24). Each admin must recompute `Q` from the
   installed key and the tweak sequence (F-25).
10. Transport pads give confidentiality only. Every protocol that uses them
    must authenticate senders and agree on the public data separately. A role
    whose host secret was exposed is exposed in every epoch in which that key
    was registered, and a rotation signed by an exposed key does not heal it
    (F-28, F-34).
11. Group refresh, outer enrollment, and outer rebuild do not change the outer
    polynomial. A group share that was exposed stays exposed until a general
    reshare, and rebuild does not revoke a replaced roster (F-29).
12. Masked proposals must be serialized by a party the helpers trust. The
    protocol does not provide that party (F-31).
13. Signing security for the nested access structure has no proof, and no
    unforgeability claim is made.
14. These decisions are a reading of the specification and code by an AI
    reviewer at one commit. No human cryptographer or second reviewer has
    confirmed them.

### 17.8 Sign-off records

The records in section 15.8 stand with these changes. Every record now refers
to commit `4b61922a` and to the limitations in section 17.7.

```text
Scope: Full masking (M0 row 4): protocol sections 11 and 12
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: AI reviewer assigned by the release owner; see 8.1,
  10.1 and 11.2
Reviewed commit and protocol version: 4b61922a, version 1
Report or finding-record location: this document, sections 17.3 to 17.6
Decision: changes required
Limitations and required follow-up: fix the remaining parts of F-31 and F-34,
  then re-review sections 11, 12 and 14
Reviewer signature or authenticated approval reference: none; unsigned
Date: 2026-11-21
```

The initial DKG, the confidential channel, Option A signing, and transitions
and recovery remain accepted with limitations. Their required follow-up is
F-35 and F-30 for the DKG and the channel, F-24 and F-25 for signing, and the
remaining part of F-14 for the M1 code.


## 18. Cross-session masking remediation record (reviewer closure pending)

The protocol owner records the following changes for the remaining cross-session
masking scope and its related rotation, channel, and model findings. These
entries do not revise the section 17 decisions. Full masking must be re-reviewed
before its C protocol implementation begins.

| Finding | Remediation | Executable evidence | Reviewer closure |
| --- | --- | --- | --- |
| F-31 | Attempts are keyed by outer epoch and outer commitments, with `signed`, `confirmed`, `dealt`, and `abandoned` states. Operations 1 to 3 never clear the record; only reshare installation advances the epoch. Before dealing, a helper performs mandatory attempted-roster access analysis. Disclosed enrollment/rebuild permits the same roster or a general reshare; disclosed resharing permits any reshare. Full-roster proposal countersignatures make disjoint evidence sets share every old role. | The proposal ledger accepts an identical attempt and rejects a different successor before dealing. All old roles sign the proposal evidence. | Closed in part (19.3). The epoch key and the exits are in the text. The refusal rule binds helpers only, and the access analysis is undefined and misses replaced rosters (19.4). The model ledger is keyed by the RPD and KSD hashes and its rejection is not asserted |
| F-34 | Rotation checks now require matching old-RPD hash and proposal session, existing old roles, unique old/new roles, equal entity IDs, new-RPD host equality, and completeness in both directions. Certificates carry proposal sessions, all rotation records, and all old-role proposal signatures. Exposed old keys do not heal without external re-attestation. | Python accepts complete records and rejects substituted keys and each bad signature. C rejects mismapped hosts, bad rotation signatures, and incomplete proposal evidence. | Closed for the protocol (19.3). The validator and the model also require a record for every old role, which blocks removal (F-37). The two C rotation tests fail at the session comparison, not in the rotation check (F-38) |
| F-30 | The model now uses real encrypted delta channels and independent recipient pads, signed channel nonces, per-dealer constant commitments, evaluation hashes, and recipient-side enrollment/reshare checks. Substituted broadcasts are passed to the actual recipient function, and investigation hashes are computed. Result flags are derived from executed checks. | Recipient-only broadcast verification rejects altered and validly resigned records. Enrollment and reshare controls pass with real ciphertexts and negative signature cases. | Closed in part (19.3). No recipient-side function exists for 11.3 or 12; proposal signatures, matrix encoding, and ledger do not follow the text (19.4) |
| F-35 | DKG old-RPD fields no longer contradict the cross-configuration rule. Dealer-seed labels, delta nonces, erasure, self-recipient semantics, row/matrix counts, reshare dealing formulas, new-KSD session IDs, and helper checks before transition authorization are defined. The M1 strict-helper call uses a literal. | Exact encodings round-trip through C and Python, including a 1,804-byte genesis certificate and maximum-size writer checks. | Closed in part (19.3). Remaining wording is in 19.4 |

Verification after these changes:

- 470 of 470 CMake tests and all 10 Autotools test groups pass.
- MemorySanitizer and the Valgrind constant-time harness pass.
- The revised model passes DKG, encrypted enrollment and reshare, Option A,
  transition, recovery, and BIP340 checks with deterministic output.
- All 4,096 honest-but-curious coalition cases still pass.

Reviewer confirmation is pending for every row. These changes do not constitute
M0 acceptance and do not authorize Phase 2 protocol code.

*Reviewer note, 2026-11-21.* The closure column was filled in by the reviewer
after the re-review in section 19. The 4,096-coalition result covers one
honest enrollment only.


## 19. Re-review of the cross-session masking remediation, 2026-11-21

### 19.1 Reviewer, scope, and method

- **Reviewer:** Claude (Claude Fable 5.2, an AI model made by Anthropic), the
  same reviewer as sections 8, 10, 13, 15, and 17, assigned by the release
  owner, Kgothatso Ngako.
- **Reviewed commit:** `26beb309`, protocol version 1.
- **Scope:** every change since `4b61922a`: protocol sections 2.2, 4.2, 6.2,
  7.2, 7.6, 11, 12, and 14; the new certificate fields and the masked-evidence
  and rotation-record checks in the M1 validator, with their tests; and the
  revised reference model.
- **Not changed and not re-reviewed:** protocol section 8. F-24 and F-25 stay
  open.

**Independence relationship.** Unchanged from sections 8.1, 10.1, and 11.2.

**Method.** The reviewer re-read the changed sections in full and read the
validator diff line by line. Three further read-only passes were made by
separate instances of the same model before any decision was taken: one on
protocol sections 11, 12, and 14 with the parts of 4.2 and 6.2 they use, one
comparing the reference model with the text rule by rule, and one on the
validator change and its tests. Their reports were treated as leads and
re-derived before use. The reviewer's own read had found the cost of the
full-roster countersignature (F-36), the conflict between the access analysis
and the stated exits, the validator's rotation-count rule (F-37), and the
short parameter buffer. The gap for replaced rosters and the reading under
which the attempt record binds helpers only came from the masking pass and
were checked by hand. No proof was attempted, no test programs were written,
and no file under review was changed.

### 19.2 Evidence reproduced

| Check | Result at `26beb309` |
| --- | --- |
| Regenerate vectors and coalition report, then `git diff --exit-code` | Pass, no drift; 4,096 coalitions with no full-masking violation; 256 `learns_x` violations in the unmasked control |
| CMake experimental build | Builds with no compiler warnings |
| `ctest` | 470 of 470 pass |
| `tests --target=confederation`, `noverify_tests --target=confederation` | Pass |
| Autotools `make check` with the implementation-plan flags | 10 of 10 test groups pass, no compiler warnings |
| Default build | Exports 0 confederation symbols; the experimental build exports the 26 declared functions |
| AddressSanitizer and UBSan, confederation target | Pass, no reports |
| Valgrind memcheck and `ctime_tests` | Pass, 0 errors |
| MemorySanitizer, confederation target | Pass, no reports |

Passing tests say less this round than the owner's section 18 suggests. The
two new rotation tests do not reach the rotation code (F-38), and the model's
controls for the proposal round and the attempt ledger do not test the rules
in the text (F-30).

### 19.3 Closure of the section 17 findings

| ID | Status | Basis |
| --- | --- | --- |
| F-31 | **Closed in part** | The attempt record is now keyed to the outer epoch and operations 1 to 3 never clear it (14), so the five-group case in 17.4 is stopped. A disclosed attempt has stated exits. Every old role countersigns each proposal (11.1, 12), so two proposals with disjoint helper sets share signers. What remains: the rule that makes a signer refuse is written for helpers only, the mandatory access analysis is not defined well enough to implement and misses replaced rosters, and it conflicts with the exits. See 19.4 |
| F-34 | Closed | Protocol 12 now lists the checks: the record's old RPD hash and session, each old and new role at most once, equal entity, `new_host_pubkey` equal to the new RPD entry, and both "role without a record" rules. "Continuing entity" and "remaining role" are defined, and the text states that a rotation signed by an exposed key does not heal it. Certificates carry the records and the validator checks them (`transition_impl.h:635-704`). The validator's extra count rule is F-37, and leftover wording is in F-35 |
| F-30 | Closed in part | The delta and deal ciphertexts are real and the recipient's pad is derived from the recipient's secret and the public nonce. Three rotation-record controls are genuine. The rest of what section 18 claims is not in the model. See 19.4 |
| F-35 | Closed in part | Closed: the DKG `old_rpd_hash` contradiction in 6.2; dealer-seed labels for deltas and dealing; certificate fields for the proposal session, rotation records, and proposal signatures; the KSD session identifier for operations 4 to 6; the definition of recovery pre-commitment data; section 12 restating the 11.1 and 11.3 checks; how a new admin authenticates the old descriptors; and the literal at `transition_impl.h:808`. New and remaining wording is in 19.4 |
| F-24, F-25 | Open | Not addressed |

### 19.4 Open and new findings

| ID | Severity | Scope | Summary |
| --- | --- | --- | --- |
| F-31, remaining part | High | Full masking | The refusal rule binds "helpers" only, and the mandatory access analysis is undefined, misses replaced rosters, and conflicts with the exits |
| F-36 | Medium | Full masking | Requiring every old role's signature lets one lost or unwilling role block every enrollment, rebuild, and reshare, including its own removal |
| F-37 | Medium | Transitions and recovery, model | The validator and the model require a rotation record for every old role, so a reshare cannot remove or replace anyone |
| F-30, remaining part | Medium | All | The model has no recipient side for sections 11 and 12, no proposal round as specified, and a ledger keyed the old way |
| F-38 | Low | Transitions and recovery | Parameter buffer four bytes short, record order unchecked, new tests miss their target, wire format changed without a version change |
| F-35, remaining part | Low | All | Wording and definitions in sections 4.2, 6.2, 11, 12, 14, and 15 |
| F-24, F-25 | Medium, Low | Option A signing | Unchanged from section 13 |

**F-31, remaining part. The refusal rule binds helpers only, and the mandatory
access analysis is undefined, incomplete, and in conflict with the exits.**
Protocol 11.1 (lines 1013-1070), 14 (1452-1476), and 5 (391-394).

- *Who refuses.* The fix for disjoint helper sets rests on one sentence: any
  two proposals "share every old role" (14). Sharing a signer helps only if
  that signer refuses the second proposal. Every rule that makes a role
  refuse is written for a helper: "each helper records", "helpers do not sign
  competing parameter hashes", "a helper refuses a second or different
  proposal", and "every helper performs the section 5 access analysis". A
  role that only countersigns has no stated check and keeps no stated record.
  The text does not say whether a role that helped attempt A is bound when it
  countersigns attempt B, for which it is not a helper. If it is bound, the
  construction holds: an honest helper that dealt in A refuses B. If "helper"
  is read as "helper of the proposal in hand", the helpers of A sign B
  unconstrained and the helpers of B have no record of A, and two rebuilds
  with disjoint helper sets again give one coalition two outer shares that
  no single approved configuration gave it. The reference model cannot
  settle the reading, because its ledger is not consulted by either protocol
  routine (F-30).
- *Replaced rosters are outside the analysis.* Rebuild leaves `y_h`
  unchanged, so a quorum of the replaced roster keeps a valid outer share
  for the rest of the outer epoch (11.3, and limitation 11). The analysis
  lists "open, disclosed, and proposed" rosters; section 5 lists "open,
  aborted, pending, and conflicting". Neither includes a roster that was
  installed and later replaced. Take a coalition with quorums in `T-1`
  groups, one of them group 1. Group 1 is rebuilt to an honest roster and
  installed. A later enrollment whose new group the coalition controls
  passes the analysis, because the coalition holds `T-1` quorums in the
  proposed configuration. It holds `T` outer shares.
- *The analysis is not defined.* The rule is one sentence: reject if any
  coalition "could assemble an authorized outer set from those attempted
  rosters without being authorized in the proposed configuration". It does
  not say what each kind of attempt discloses. By hand: a dealt enrollment
  or rebuild gives `y_h` to any `t_h` roles of the attempted roster, at the
  attempted threshold; a fully dealt reshare gives `x` to every coalition
  authorized in the attempted configuration, permanently, because `X` does
  not change; holdings below the threshold in different reshare attempts do
  not combine, since each attempt deals on independent polynomials. None of
  this is in the text, and "same target and roster" does not fix the
  threshold.
- *Conflict with the exits.* "A disclosed reshare may be replaced by any
  reshare" cannot stand beside the analysis, which would reject any
  replacement in which some coalition authorized in the dealt configuration
  is not authorized. The same holds for the exit from a disclosed enrollment
  whose silent new admin is left out of the replacement: a quorum that
  includes that admin holds `y_h` and is not authorized in the replacement.
  Read literally the helper must refuse, and the freeze of 17.4 remains.
  Read as scoped to "the current outer epoch", the check does nothing for a
  reshare. An implementer has to pick.
- *States.* "The first evaluation" is known only to the helper that dealt
  it. Per-helper abandonment is safe by the reviewer's algebra: a helper
  that has not dealt keeps its masked sum hidden, and a helper that has
  dealt still refuses a different successor. The text does not say that
  `abandoned` is final, what "resolved" means, or what happens to the record
  when a role is restored by admin repair or from a RecoveryPackage, neither
  of which carries it. Operation 7 replaces the outer polynomial under 4.3,
  while 14 says only a reshare starts a new outer epoch.

*What is closed.* With the stricter reading, no sequence of operations 1 to
6, aborts, and retries was found that gives an unauthorized coalition more
than the configurations the helpers approved. Retrying with a different
helper set adds nothing, because every valid helper set yields the same
`y_h`.

*Fix.* State that every old role that signs a proposal, helper or not,
validates it, keeps the per-epoch attempt record, and refuses under the same
rules. Define the analysis as a rule per operation over records of
(operation, target, roster, thresholds, dealt or not), include every roster
that held a group share in the outer epoch, keep dealt reshare
configurations past the epoch, and reword the exits as subject to it. Give
the state table, make abandonment final, define resolution, and say that a
restored role must recover its attempt record before it signs. Remove
operation 7 from version 1 or give it an epoch rule.

**F-36. One lost or unwilling role blocks every masked operation.** Protocol
11.1 (1053-1062), 12 (1267-1270), 4.2 (298-305), 14 (1471-1476);
`transition_impl.h:717`, `:725-733`.

- *Defect.* Every old RPD role must sign each proposal with its old host
  key, and the certificate is invalid without all of them.
- *Consequence.* A group that lost its devices cannot sign its own rebuild,
  which is the case rebuild exists for. A role cannot be removed by reshare
  unless it signs its own removal, so an unresponsive or hostile role stays.
  Any one role can veto every enrollment, rebuild, and reshare. Admin repair
  needs the registered host key (9), and host keys change only by reshare,
  so a lost host key is permanent. After a disclosed attempt, the retry and
  the replacement reshare both need every old role again, so the exit added
  for F-31 fails when one old role is unavailable. Signing and operations 1
  to 3 still work, and no secret is exposed. `security.md` limitation 12
  records full-roster availability but not that it removes rebuild after
  loss and removal without consent.
- *Fix.* Accept countersignatures from a set large enough that any two such
  sets share an authorized set, for example `t_g` roles in each of
  `N-T+1` groups, or exempt the target group of a rebuild and the roles a
  reshare removes, with the exemption bound into the parameter hash. Until
  then, state in protocol 11 and 12 and in `security.md` 3 that rebuild
  after loss of host keys and removal without the role's consent are not
  provided.

**F-37. The validator and the model require a rotation record for every old
role.** `transition_impl.h:639`, `:718`, `:648-660`;
`tools/test_vectors_confederation_generate.py:1117`; protocol 12
(1227-1244), 4.2 item 12.

- *Defect.* The validator rejects a reshare unless `rotation_count` equals
  the old role count. Each record needs a distinct old role and a new role
  with the same entity. The records are therefore a one-to-one map from
  every old role to a new role of the same entity.
- *Consequence.* A reshare that removes a role, replaces an entity, or
  shrinks a group is rejected. Only rotation and added entities validate.
  The text says resharing "supports rotation, removal, replacement" and
  gives records to continuing entities only. The loop at
  `transition_impl.h:669-685` can never reject. The failure is closed: no
  invalid reshare is accepted. Separately, the text's two "without a
  record" rules mean an entity can neither drop nor gain a role in a
  reshare.
- *Fix.* Allow fewer records than old roles and let the two completeness
  loops decide. Add tests for a removed role, a replaced entity, and a new
  entity. Say in the text whether an entity may change its number of roles.

**F-30, remaining part. The model does not do what section 18 says.**
`tools/test_vectors_confederation_generate.py`.

- No recipient function exists for 11.3 or 12. `masked_enrollment_model`
  (981) and `run_reshare_model` (1141) are single routines with global
  knowledge. Decrypted values are compared with the sender's own plaintext,
  the constant commitment is computed from the helper's secret sum, and no
  recipient compares an evaluation hash or the channel nonce.
- Only the four helpers sign the proposal, over the bare `params_hash`
  (1330-1333). The `proposal` domains and the full-roster signature are not
  in the model. The validator follows the text, so the model and the C code
  disagree.
- The ledger (`begin_masked_attempt`, 1300) is keyed by the RPD and KSD
  hashes, which protocol 14 now forbids. An identical attempt is never
  submitted, the rejection flag is not asserted (1384), and neither protocol
  routine consults the ledger. States, abandonment, exits, and the access
  analysis are not modelled.
- The matrix hash omits the count prefixes that 11.2 defines, so the
  exported `masking_matrix_hash` and `confederation_vec_masking_matrix_hash`
  are not the hash in the text. The dealing hashes omit counts, and the
  enrollment hash array covers only the target group. Dealer-seed labels
  differ from 6.2, and deltas are drawn at random, not from the seed.
- The reshare run uses the self-pad for a helper sending to its own new
  role (284-287), which 6.2 forbids across configurations, and encrypts
  deltas to new-RPD keys.
- The investigation hash is still compared with an identical recomputation
  (645-650), the two fault flags are constants (655, 672), and the export
  still names a dealer with fault type "coordinator".
- Rebuild is never run. The reshare keeps the same roster, thresholds, and
  entities. `confederation_coalition_check.py` models one honest enrollment
  and no reshare, rebuild, abort, or second session.
- No vector exists for a proposal signature, a rotation record, or a
  certificate of operations 4 to 6, and
  `confederation_vec_masking_params_hash` is not used by any C test.

*Fix.* Write party-side functions that take only that party's secret, the
broadcast, and its installed descriptors. Implement the proposal round and
the ledger as the text has them, assert every flag, correct the encodings,
and emit vectors for operations 4 and 6 that the C tests consume.

**F-38. Validator and test defects in the new code.** All fail closed. No
memory-safety defect was found, and the sanitizer runs are clean.

- `SECP256K1_CONFEDERATION_PARAMS_MAX_SIZE` is 32,020 (`transition.h:17`).
  The largest reshare preimage is 32,024 bytes: 104 for the fixed fields, 4
  for the record count, 128 records of 241, 8 for the target, 1,028 for the
  helper array, and 32 for the session. The writer is bounds-checked, so a
  128-role reshare in which every role helps is rejected, not overrun.
- Record order is not enforced, although 4.2 and 12 require old flattened
  role order. Permuted records give a different `params_hash`, which every
  role signs, so this is a non-canonical encoding and not a forgery.
- The rotation tests at `tests_impl.h:965-976` change a record without
  recomputing `params_hash`, so they fail at the session comparison
  (`transition_impl.h:721`). No rejection branch of
  `rotation_records_valid` is tested, nor a bad proposal signature, a
  misordered proposal role, non-empty new fields on operations 0 to 3 and
  7, counts above the maximum, or a parse round trip with non-empty records.
- Every certificate grew by at least 40 bytes with the version still 1, so
  certificates serialized before this commit no longer parse.
- `transition_hash` now holds a 43,976-byte buffer on the stack and
  `params_hash` a 32,020-byte one. Hashing incrementally would remove both.
- For operations 4 to 6 a different helper set now gives a different KSD,
  so the "equivalent evidence" case of protocol 4.4 no longer exists there.
  The text should say so.

**F-35, remaining part.**

- Three names for one value: 11.1 opens with a fresh `operation_session_id`
  (993), hashes `proposal_session_id`, and 4.2 sets `operation_session_id`
  to `params_hash`. The rotation record's field is `operation_session_id`
  but must equal the proposal session (1212, 1232), and the pad's
  `session_context` is "the fresh operation session identifier" (6.2 item
  5). A helper that signed its rotation record has also "seen" the proposal
  session before the proposal arrives.
- 11.2 sizes every evaluation-hash array by the new-RPD role count and 11.3
  says "each new-RPD recipient", but only the target group receives
  evaluations in enrollment and rebuild. Say so. An implementation that
  dealt to every new-RPD role would give `y_h` to roles outside the group.
- The dealer-seed tag depends on `<operation>`, yet one nonce serves the
  delta and deal channels; say which tag. Say which labels a reshare uses.
  "Erased after record submission" (6.2) would erase before dealing.
- 4.2 does not tell a helper to derive the new KSD from the signed dealing
  records before it authorizes, as 7.4 does for the DKG. "Sums only verified
  evaluations" (11.3, 12) should say that any failure aborts.
- "A role may hold several distinct role IDs" (12) means an entity. "The
  new key acknowledges receipt" describes a proof of possession. "The stored
  transcript hash" (4.2) is the transition hash. The hash of the outer
  commitments used as the attempt key has no encoding.
- Operation 7 is certified in 4.2 and 4.3 and is a non-goal in 15.

### 19.5 Decisions

The rule of section 13.5 is applied unchanged.

| Scope | Section 17 | Now |
| --- | --- | --- |
| Initial DKG | Accepted with limitations | Accepted with limitations, renewed (F-35, F-30) |
| Confidential channel | Accepted with limitations | Accepted with limitations, renewed (F-35, F-28) |
| Option A signing | Accepted with limitations | Accepted with limitations, unchanged (F-24, F-25) |
| Full masking | Changes required | **Changes required** (F-31, F-36) |
| Transitions and recovery | Accepted with limitations | Accepted with limitations, renewed at `26beb309` (F-37, F-38) |

Full masking is closer than at section 17. The record now outlives
operations 1 to 3, and the case that broke it then is stopped. It is still
not accepted, for two reasons. First, the rules that stop a second
disclosure are either written for the wrong set of roles or not defined: a
helper can pass the mandatory analysis and approve an enrollment that gives
a coalition its `T`-th outer share, and under one reading of "helper" two
disjoint rebuilds still go through. Second, the countersignature that
replaced the trusted serializer makes rebuild after loss and removal without
consent impossible, while the text still offers both. M0 therefore cannot
exit.

Transitions and recovery stays accepted with limitations. The new validator
code rejects more than the text allows and accepts nothing the text
forbids.

### 19.6 Revised answers to the section 4 questions

6. **Full masking.** Yes within one session, as in 17.6. Across sessions:
   yes if every signer of a proposal keeps and applies the attempt record
   and the analysis counts every roster that held a share; the text does
   not yet say either (F-31).

The other answers are unchanged from sections 13.6, 15.6, and 17.6.

### 19.7 Limitations

This list replaces the one in section 17.7. Items 1, 7, 8, and 12 changed and
item 15 is new.

1. `transition_validate` checks who signed and that the successor is a change
   protocol 4.3 permits for that operation. It does not decide whether a
   permitted change is wanted, and it cannot choose between two valid
   successors. For operations 4 to 6 it checks the proposal signatures and
   rotation records, but it rejects any reshare that removes or replaces a
   role (F-37).
2. The library is stateless. The application must store the accepted
   `(config_seq, RPD_hash, KSD_hash)`, check each certificate with
   `transition_check_successor` and `transition_validate`, and quarantine a
   second valid certificate that names a different successor of the same state.
3. Opaque objects are specific to one build of the library, must come from the
   module's parsers, and rely on the struct-access assumption documented in the
   public header (F-14).
4. Host-key uniqueness is by x-coordinate. It says nothing about distinct
   people, entities, or group independence.
5. RecoveryPackage encryption is a non-standard construction with no production
   authenticated-encryption claim. `recovery_issue` cannot check that the
   transition hash it is given belongs to a validated certificate.
6. An implementation of the initial DKG must never erase a share or its
   recovery data once the role has acknowledged, and must derive a dealer's
   nonce and coefficients from one single-use seed. The wording in F-35 that
   concerns section 6.2 must be settled before DKG code is written.
7. Outer enrollment, outer rebuild, and general resharing in protocol sections
   11 and 12 must not be implemented or used until F-31 and F-36 are fixed and
   re-reviewed.
8. The reference vectors for masking and resharing must not be used to test
   protocol code. The matrix hash does not follow the text, and the model has
   no recipient side and no proposal round as specified (F-30).
9. A signing implementation must keep each secret nonce in volatile memory
   only, sign at most one confirmation per nonce state, release a partial only
   under the hash it confirmed, and start every new attempt with a new session
   identifier and new nonces (F-24). Each admin must recompute `Q` from the
   installed key and the tweak sequence (F-25).
10. Transport pads give confidentiality only. Every protocol that uses them
    must authenticate senders and agree on the public data separately. A role
    whose host secret was exposed is exposed in every epoch in which that key
    was registered, and a rotation signed by an exposed key does not heal it
    (F-28, F-34).
11. Group refresh, outer enrollment, and outer rebuild do not change the outer
    polynomial. A group share that was exposed stays exposed until a general
    reshare, and rebuild does not revoke a replaced roster (F-29).
12. As written, every masked operation needs a signature from every old role.
    Rebuild after a group loses its host keys, and removal of a role that does
    not sign, are not available (F-36).
13. Signing security for the nested access structure has no proof, and no
    unforgeability claim is made.
14. These decisions are a reading of the specification and code by an AI
    reviewer at one commit. No human cryptographer or second reviewer has
    confirmed them.
15. Certificates serialized before `26beb309` do not parse, and the version
    field did not change (F-38).

### 19.8 Sign-off records

The records in section 17.8 stand with these changes. Every record now refers
to commit `26beb309` and to the limitations in section 19.7.

```text
Scope: Full masking (M0 row 4): protocol sections 11 and 12
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: AI reviewer assigned by the release owner; see 8.1,
  10.1 and 11.2
Reviewed commit and protocol version: 26beb309, version 1
Report or finding-record location: this document, sections 19.3 to 19.6
Decision: changes required
Limitations and required follow-up: fix the remaining part of F-31 and F-36,
  then re-review; F-30 and F-35 before any protocol code
Date: 2026-11-21
Signature or signed-review reference: none; unsigned record written by the
  reviewer into the review package
```

```text
Scope: Transitions and recovery (M0 row 5) and the M1 code
Reviewer name and organization: Claude (Claude Fable 5.2), AI model, Anthropic
Independence relationship: AI reviewer assigned by the release owner; see 8.1,
  10.1 and 11.2
Reviewed commit and protocol version: 26beb309, version 1
Report or finding-record location: this document, sections 19.3 to 19.5
Decision: accepted with limitations
Limitations and required follow-up: section 19.7; F-37, F-38, and the
  remaining part of F-14
Date: 2026-11-21
Signature or signed-review reference: none; unsigned record written by the
  reviewer into the review package
```

The initial DKG, the confidential channel, and Option A signing remain
accepted with limitations. Their required follow-up is F-35 and F-30 for the
DKG and the channel, and F-24 and F-25 for signing.


## 20. Remediation of F-31 and F-36 by the reviewer, and M0 acceptance by the release owner, 2026-11-21

### 20.1 What this section is

- **Instruction as given** by Kgothatso Ngako, release owner and protocol
  owner, after the reviewer asked who should write the fixes and said that it
  could not independently review its own changes: "Fix the blocking finding
  F-31, and F-36 only and record and accept M0." For F-36 the release owner
  chose the countersigning-quorum design.
- **Written by:** Claude (Claude Fable 5.2), the reviewer of sections 8 to 19.
- **Consequence for independence.** The changes in 20.2 were written by the
  reviewer. Nothing in this section is an independent review of them. Two
  read-only passes by separate instances of the same model checked drafts and
  are reported in 20.4, but the author and the checker are the same model in
  the same session. Any later reviewer should treat sections 11.1, 12, and 14
  of the protocol, and the two validator changes, as unreviewed work by a
  different author.
- **Base commit:** `26beb309`. The changes are in the commit that adds this
  section.

### 20.2 Changes made

| Finding | Change |
| --- | --- |
| F-31, who refuses | Protocol 11.1 and 14: every proposal signer, helper or not, performs the checks, writes a durable attempt record before it signs, and applies the refusal rule and the access analysis. A signer treats every attempt it recorded as disclosed, because only a dealer knows whether it dealt |
| F-31, analysis | Protocol 14 defines the analysis in three steps over the set of (group, roster, threshold) triples that have held a share in the outer epoch, including rosters replaced by a rebuild. A proposal is rejected if it makes a coalition able to hold `T` groups that could not before and that the proposed configuration does not authorize. Section 5 now uses the same set |
| F-31, exits | Enrollment or rebuild: retry with the same target, roster, and threshold; or a void attempt; or a general reshare. A reshare is never refused by a record and is not analysed, and the text states what a dealt but uninstalled reshare leaves behind |
| F-31, states | Abandonment is final, erases the helper's secrets, and is proved by a signed message. An attempt is void only with that message from every helper. A record ends when any certificate with the same operation, target, roster, and threshold installs. A role restored without its records signs no proposal or consent except a reshare. No role acts for a predecessor it has not installed. Operation 7 is reserved and no role signs one |
| F-36 | Protocol 11.1, 12, and 4.2: a proposal needs a countersigning quorum, not every old role. The quorum is every helper plus at least `ceil((n_g + t_g) / 2)` roles in each of at least `ceil((N + T) / 2)` groups. Any two quorums share `t_g` roles in each of `T` groups, so they share an honest role against any unauthorized coalition. For enrollment and rebuild the same must hold against each earlier RPD since the last installed enrollment or rebuild |
| F-36, validator | `secp256k1_confederation_proposal_signers_valid` checks ascending order, every helper present, and the two bounds against the predecessor RPD (`transition_impl.h`). It replaces the rule that every old role signs |
| F-37, in part | The validator's `rotation_count` equality is relaxed to an upper bound, because removal by reshare could not validate otherwise. The model still has the equality |
| Tests | `run_confederation_proposal_quorum_test` and `run_confederation_rotation_removal_test` call the two checks directly and reach each rejection branch, including a removed role, an entity that reappears, and an entity that gains a role |

**Found while fixing, and closed in the text.** The first pass on the draft
found that admin enrollment (operation 1) was outside the analysis: after an
outer enrollment that was dealt and never installed, one admin enrollment
could give the same coalition a second group share. The second pass found
that two admin enrollments opened from one state, or a consent collected
before a masked proposal, had the same effect. Protocol 14 now treats an
admin-enrollment request as a recorded attempt that needs epoch-consent
signatures from a countersigning quorum, and section 9 points to it. This is
a change to section 9's operation, which is in no M0 scope. The validator
does not check it, because an operation 1 certificate has no field for the
consent signatures.

**A correction to the option the release owner chose.** The reviewer offered
the quorum as "`t_g` roles in each of `N-T+1` groups, so any two signing sets
share an authorized set". That arithmetic was wrong: two such sets can be
disjoint. The bounds above are the correct ones, and they are larger. With
`n_g - t_g < 2` in every group and `N - T < 2`, for example two-of-three
groups of two-of-three admins, the quorum is every old role and F-36 is not
relieved at all. Rebuilding a group that cannot sign needs `N - T >= 2`.
Protocol 11.1 states this. The release owner chose the option on the wrong
description. Shown the corrected bounds and asked whether they were
acceptable, the release owner answered "Accept and merge" on 2026-11-21.

### 20.3 Evidence on the changed tree

| Check | Result |
| --- | --- |
| CMake experimental build, `ctest` | No compiler warnings; 474 of 474 pass |
| `tests --target=confederation` | Pass, including the two new tests |
| Autotools `make check` | 10 of 10 test groups pass. Run before the last test and text edits, which changed one test case and no library code |
| AddressSanitizer and UBSan, MemorySanitizer, confederation target | Pass, no reports |
| Valgrind memcheck and `ctime_tests` | Pass, 0 errors |
| Regenerate vectors and coalition report | No drift. The models were not changed and do not implement any rule in 20.2 |

No test exercises the attempt record, the refusal rule, the access analysis,
abandonment, or epoch-consent. None of them has code.

### 20.4 What the two passes found

- **First pass, on the first draft.** Confirmed the intersection arithmetic,
  the void rule, and the validator function. Found the admin-enrollment gap
  (High), the record that never ended after a retry installed, an overclaim
  that reshare is "always available", an undefined role identity in the
  earlier-RPD clause, and a test that failed at a different branch from the
  one it named. All were addressed.
- **Second pass, on the admin-enrollment rule.** Found the two concurrent
  cases above (Critical and High), the restored-role wording, the missing
  earlier-RPD clause for consent, and the missing stale-predecessor sentence.
  All were addressed in the text.
- **Not passed again.** The final wording of the admin-enrollment record and
  the reworded consequence paragraph in protocol 14 were written after the
  second pass and have been read only by their author. Each pass found a
  break in what the previous draft added, which is a reason to expect that
  another reader would find more.

### 20.5 Status of the findings

| ID | Status |
| --- | --- |
| F-31 | Addressed in the text by the reviewer. Not independently reviewed |
| F-36 | Addressed in the text and the validator by the reviewer, with the limits in 20.2. Not independently reviewed |
| F-37 | Validator part fixed. Model part open |
| F-30, F-35, F-38, F-24, F-25 | Open, unchanged from section 19, by the release owner's instruction. F-38's test item is met for the rotation check only |

New points for the owner, from the passes: rotation records are checked by
proposal signers, but recipients are not told to check the earlier-RPD
clause; the admin-enrollment target is told to run the analysis but holds no
certificate chain; and the analysis is exponential in the number of entities
as written.

### 20.6 M0 acceptance by the release owner

- **Decided by:** Kgothatso Ngako, release owner.
- **Instruction as given:** "Fix the blocking finding F-31, and F-36 only and
  record and accept M0."
- **Recorded as:** the release owner accepts M0 on 2026-11-21, on this basis:
  four scopes accepted with limitations by the reviewer (section 19.5), and
  full masking accepted by the release owner after the changes in 20.2. This
  wording is the reviewer's reading of the instruction; the release owner
  should correct it if it says more or less than was meant.
- **Not recorded:** an independent reviewer's acceptance of full masking.
  Section 19.5 is the reviewer's last independent decision on that scope and
  it is "changes required". The reviewer wrote the changes that answer it and
  so gives no decision on them. Section 1 of this document requires the
  reviewer to accept every scope; the release owner's acceptance stands in
  place of that for row 4, and that substitution is the release owner's.
- **What the reviewer can say.** The two blocking findings, as recorded in
  19.4, are answered by the text in 20.2. The reviewer does not know of an
  open break in the changed sections. That is weaker than a review.

**Limitations.** Section 19.7 stands with these changes.

- Item 1: the validator checks the countersigning quorum against the
  predecessor RPD only, and accepts a reshare that removes a role. It does
  not check the earlier-RPD clause, attempt records, or epoch-consent.
- Item 7: sections 11, 12, and 14 of the protocol, as changed, should have an
  independent review before protocol code for operations 4 to 6, or for admin
  enrollment under the new rule, is written or used. The release owner's M0
  acceptance permits that work to begin; this item is the reviewer's advice.
- Item 12: a masked proposal and an admin enrollment each need a
  countersigning quorum. With no slack in a group and in the group count,
  that is every old role. Rebuild after a group loses its host keys needs
  `N - T >= 2`.
- Item 16, new: after a rebuild installs, and while any enrollment, rebuild,
  or admin-enrollment attempt is unresolved, most further roster changes in
  the same outer epoch are refused until a general reshare.

### 20.7 Sign-off record

```text
Scope: M0, all five rows
Decided by: Kgothatso Ngako, release owner
Decision: M0 accepted, 2026-11-21
Basis: reviewer decisions of section 19.5 for rows 1, 2, 3, and 5; release
  owner's acceptance of row 4 after the reviewer-written changes of 20.2
Independent review of row 4 as changed: none
Limitations and required follow-up: sections 19.7 and 20.6; F-30, F-35,
  F-37 (model), F-38, F-24, F-25
Signature or signed-review reference: none; unsigned record written by the
  reviewer on the release owner's instruction
```

## 21. Intake: the distributed step interface, 2026-11-21

### 21.1 What this section is

An intake record, not a review. It describes the public DKG and Option A
signing steps added for applications that run one role per device, gives the
evidence, proposes answers to the open findings they touch, and asks for the
independent implementation review that section 7.1 already requires before an
experimental release. Nothing below is a reviewer's decision, and the two scope
rows added to section 2 stay **pending** until a reviewer records one.

Commits, on the `frost` line: `965fe8ac` (protocol text), `5078a22e` (per-step
vectors), `a56e4a57` (DKG steps), `78cf4ebc` (signing steps).

### 21.2 What is new, and what is not

- **No new cryptography.** The 27 new functions wrap the internal steps the
  one-process `secp256k1_confederation_dkg` and `secp256k1_confederation_sign`
  already called. Section 3.8 of the implementation plan lists them.
- **Three behaviours of the one-process paths were wrong for separate roles,
  and changed.** `secp256k1_confederation_dkg` derived the KSD once and handed
  it to every role, and signed every acknowledgment in the same loop as the
  authorizations; each role now derives the KSD and the genesis itself before
  it authorizes (section 7.4 step 4), and acknowledges only after verifying
  every authorization (section 7.6). `secp256k1_confederation_sign` derived each
  signer's nonce randomness from `SHA256(session_id)` with the role index
  XORed in; it now takes one fresh secret per signer (section 8.2). The DKG's
  outputs for the fixed seeds are unchanged.
- **Faults are attributed.** The coordinator's step names the dealer it
  refuses; a role's second step reports `COORDINATOR`, `UNKNOWN` with an index,
  `INVALID_CONFIGURATION` or `ROLE_OR_COORDINATOR` as section 7.4 assigns them.
- **The DKG steps are stateless**: every output is a deterministic function of
  explicit inputs, so a role recomputes rather than persisting protocol state.
  Section 6.2 now says when the dealer seed is erased; section 7.6 step 3 allows
  a role to store the record and broadcast that recompute its share.
- **The signer state is a public opaque type** carrying the secret nonce, with
  the same "must not be copied" rule as `secp256k1_frost_secnonce`.
- The transition and params hashes now stream their preimages (F-38).

### 21.3 Evidence

- `run_confederation_dkg_api_test`: every step against the fixed-seed vectors
  of `5078a22e`, a restart that reproduces steps 1 and 2 byte for byte, every
  fault code a step assigns, both rejection broadcasts the model produces, and
  investigation of a substituted summed ciphertext.
- `run_confederation_sign_api_test`: every party driven separately through
  byte buffers under three x-only tweaks, and the misuse cases: a transcript
  missing the signer's nonce, a second confirmation, a partial before
  confirmation, under a certificate for another message, and after the state
  was consumed.
- `examples/confederation_distributed.c` runs the DKG and a signature with
  nothing but byte strings between parties, using the public header only.
- Every existing confederation test passes through the re-expressed one-process
  functions, including `run_confederation_api_test`'s fixed vectors.
- CMake and Autotools builds; AddressSanitizer and UBSan; Valgrind memcheck on
  both new tests and the example; the constant-time harness reports no error in
  confederation code (its reports are in other modules' tests and predate this
  work); the parser fuzz covers the step-2 broadcast and the evidence list.

### 21.4 Proposed answers to the open findings

Each is a proposal for the reviewer to accept or reject.

- **F-24** (nonce single-use rules). Section 8.2 to 8.5 already state the
  issued/confirmed/consumed machine; `78cf4ebc` makes it the API. The signer state
  is opaque and wiped on every failure, confirms once, is consumed before a
  partial is computed, and nonce randomness is a required caller input that is
  wiped. The one-process path's derived randomness, the one place the code
  contradicted section 8.2, is gone. Proposed: close, subject to review of
  `sign_api_impl.h`.
- **F-25** (signer-side validation). `secp256k1_confederation_sign_session_check`
  is the signer-side comparison of the coordinator's `D_sign` with one the
  signer derives from its installed state. Proposed: close the API half; the
  notation half is the protocol owner's.
- **F-30** (model). The model's DKG already performs the recipient-side checks
  of section 7.4 (own-record comparison, recipient pads, its own KSD) and the
  investigation's digest check; `5078a22e` adds per-step and rejection vectors that
  the new tests use. Still open: masking models (sections 11 and 12) and more
  signing rejection vectors.
- **F-35** (wording). `965fe8ac` states the initial DKG's dealer-seed labels as the
  code spells them, when the dealer seed is erased, and what a role may store
  instead of its share. Still open: the remaining items of section 20.5.
- **F-38** (stack and sizes). The transition and params hashes stream; the
  params buffer that was 4 bytes short is gone. Still open: rotation record
  order, the rotation tests' target, and the certificate version.

### 21.5 Questions for the reviewer

1. Is `ROLE_OR_COORDINATOR` the right attribution for an evidence-list
   signature that fails at a participant, given that the coordinator chose the
   list but the signature binds the role?
2. Should `dkg_participant_acknowledge` take the transition rather than its hash,
   so it cannot be called with a hash the role never derived?
3. Is streaming the transition hash through the writer acceptable as written, or
   should the hashing writer be a separate type?
4. Two signing sessions for one role at once are not refused (security.md
   section 3.1 claims nothing about them). Should the API refuse them, or is the
   header's rule enough?

### 21.6 Sign-off record

```text
Scope: distributed DKG and signing step interfaces
Decided by: none
Decision: pending independent implementation review
Signature or signed-review reference: none
```

