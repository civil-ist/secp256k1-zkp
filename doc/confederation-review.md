# Confederation independent review package

**Status: a reviewer is assigned. The section 10 re-review accepts M1 and one
M0 scope with limitations. Remediation for its open F-06 correction and new
F-17 through F-21 findings is recorded in section 12 and awaits reviewer
confirmation; the section 10 decisions are unchanged. The other four M0 scopes
are unreviewed, M0 has not exited, and no signed sign-off has been recorded.**
This document is an intake
and acceptance record
for the gates in `src/modules/confederation/security.md`. Blank, unchecked, or
"unreviewed" records must not be interpreted as approval.

## 1. Review baseline and decision rule

The reviewed baseline is commit `1bc51f05` for the section 10 re-review. The
section 8 review used `c0a54e3b`, which differs from the earlier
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
| Initial DKG | `confederation-protocol.md` section 7 | Malicious dealers, rogue keys, Feldman relations, transcript agreement, abort and blame | Unreviewed (outside the section 8 and 10 reviews) |
| Confidential channel | Protocol section 6 | ECDH context binding, self-pads, domain separation, aggregation and investigation | Unreviewed (outside the section 8 and 10 reviews) |
| Option A signing | Protocol section 8 | Global binding transcript, confirmation, nonces, concurrency, parity, Lagrange products and verification | Unreviewed (outside the section 8 and 10 reviews) |
| Full masking | Protocol sections 11 and 12 | Delta privacy, overlap, commitments, malicious helpers and transition composition | Unreviewed (outside the section 8 and 10 reviews) |
| Transitions and recovery | Protocol sections 3, 4 and 13 | Authorization, epochs, conflicting certificates, rebind, rollback and RecoveryPackage cryptography | **Accepted with limitations** (section 10, 2026-11-21). The release owner accepted this decision, and the reviewer's independence for it, on 2026-11-21 (section 11.1). Was "changes required" in section 8 |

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
  certificate, and RecoveryPackage vectors. C cross-checks purpose-bound
  transition evidence, same-role misuse, exact recovery issuance, opening, and
  wrong-key/tamper rejection.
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
runs in both test binaries.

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
  the section 10 M0 decision, 2026-11-21. It is not an M0 exit.
- [Section 12](#12-re-review-remediation-record-reviewer-closure-pending):
  protocol-owner remediation for F-06 and F-17 through F-21. This is not a
  revised review decision.

## 7. Later implementation reviews

M0 acceptance only permits the corresponding implementation work to begin; it
is not approval of that implementation. DKG, signing, tweaks, enrollment,
refresh, and resharing require the focused follow-up reviews identified by the
implementation plan. Experimental release additionally requires implementation
review of secret handling, constant-time behavior, malformed inputs, failure
paths, and the final test evidence.

Until those records exist, the module remains experimental, unreviewed, and
unsuitable for protecting value.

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


## 12. Re-review remediation record (reviewer closure pending)

The protocol owner records the following resolutions of the open correction and
new findings in section 10.4. These entries do not revise the section 10
acceptance decisions or mark any finding closed. The reviewer must confirm each
resolution before the corresponding limitation is removed permanently.

| Finding | Resolving commit or commits | Remediation and regression evidence | Reviewer closure |
| --- | --- | --- | --- |
| F-06 | `699dd928` | Access analysis tests `entity_mask`, so only representative slots written in the current coalition iteration are compared. Both verified and no-verify module tests pass under MemorySanitizer with clang 18, `-O1`, and assembly disabled. | Pending |
| F-17 | `699dd928` | Admin repair rejects every helper list containing the target. Positive tests use two other share holders; a self-helper certificate is rejected, and two different valid repairs do not conflict. Protocol 4.2 states the rule. | Pending |
| F-18 | `699dd928` | Conflicts require the same predecessor and new sequence number but different successor RPD/KSD hashes. Repairs are excluded, equivalent evidence for one successor returns 0, a different successor returns 1, and no 44.6 KB serialization buffers remain. | Pending |
| F-19 | `699dd928` | All raw memory-check annotations are replaced with `secp256k1_declassify`. Only public validation results and comparison results are declassified; expected authentication tags are not. Constant-time success and failure paths pass. | Pending |
| F-20 | `699dd928` | Protocol 4.3 documents attestation continuity; descriptor-installing operations match fresh new-KSD session IDs while repair uses an independent session; enrollment and lifecycle fixtures use fresh IDs; the example fence and status lines are corrected; all ten malformed block-level CI entries are fixed and the workflow parses as YAML. | Pending |
| F-21 | `80b6fbdf` | Operations 2 to 7 each reject a rule-breaking successor. A reshare changes group count, outer and inner thresholds, attestation reference, and commitments. Constant-time tests cover bad scalar, wrong host, and tampered package failures. MemorySanitizer commands are now part of section 5. | Pending |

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

Reviewer confirmation is pending for every row. These checks do not review the
initial DKG, confidential channel, Option A signing, or full masking, and they
do not unblock Phase 2.
