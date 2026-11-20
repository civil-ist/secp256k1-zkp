# Confederation independent review package

**Status: a reviewer is assigned. The section 8 implementation review requires
changes; remediation is recorded in section 9 but has not been re-reviewed. No
M0 scope has been accepted and no sign-off has been recorded.** This document is an intake and acceptance record
for the gates in `src/modules/confederation/security.md`. Blank, unchecked, or
"unreviewed" records must not be interpreted as approval.

## 1. Review baseline and decision rule

The reviewed baseline is commit `c0a54e3b`. It differs from the earlier
candidate baseline `74ab3ad3` only in documentation; the C module is unchanged
since `33972444`. Reviewers must replace this with the exact commit they inspect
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
| Initial DKG | `confederation-protocol.md` section 7 | Malicious dealers, rogue keys, Feldman relations, transcript agreement, abort and blame | Unreviewed (outside the section 8 review) |
| Confidential channel | Protocol section 6 | ECDH context binding, self-pads, domain separation, aggregation and investigation | Unreviewed (outside the section 8 review) |
| Option A signing | Protocol section 8 | Global binding transcript, confirmation, nonces, concurrency, parity, Lagrange products and verification | Unreviewed (outside the section 8 review) |
| Full masking | Protocol sections 11 and 12 | Delta privacy, overlap, commitments, malicious helpers and transition composition | Unreviewed (outside the section 8 review) |
| Transitions and recovery | Protocol sections 3, 4 and 13 | Authorization, epochs, conflicting certificates, rebind, rollback and RecoveryPackage cryptography | **Changes required** (section 8, 2026-11-20) |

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
  generated A/B/C DKG, investigation, Option A, and BIP340 vectors.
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
explained test or protocol change.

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
  required. It accepts no M0 scope.
- [Section 9](#9-remediation-record-reviewer-closure-pending): per-finding
  remediation and verification evidence. This is not a revised review decision.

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


## 9. Remediation record (reviewer closure pending)

The protocol owner records the following resolutions. These entries do not
revise any decision in section 8 and do not mark any finding closed. The
reviewer must inspect the cited commits and confirm closure individually.

| Finding | Resolving commit or commits | Remediation and regression evidence | Reviewer closure |
| --- | --- | --- | --- |
| F-01 | `b4879343` | Old-roster group bounds precede helper thresholds; a validly signed rebuild targeting an absent old group is rejected. | Pending |
| F-02 | `b4879343` | Per-operation successor continuity covers RPD links, X, rosters, epochs, commitments, and existing public shares. Validly signed unauthorized role, epoch, predecessor, and X changes are rejected; every operation also has a positive test. | Pending |
| F-03 | `b4879343` | Genesis checks old zero counters and empty epochs, new descriptor counters, absent predecessor, and unit share epochs. A non-genesis old counter is rejected. | Pending |
| F-04 | `b4879343` | Authorization and acknowledgment use distinct purpose- and role-bound BIP340 messages. Reusing a same-role authorization as an acknowledgment fails. | Pending |
| F-05 | `b4879343` | RPD validation enforces x-only host-key uniqueness. Same-x opposite-parity and cross-group duplicates are rejected. | Pending |
| F-06 | `89ec7476` | Access analysis compares only slots populated in the current coalition. Valgrind memcheck passes the confederation target. | Pending |
| F-07 | `89ec7476` | Point serialization uses local copies in descriptors and recovery. A byte-for-byte test proves KSD hashing/serialization does not modify its input. | Pending |
| F-08 | `89ec7476` | Share wrap/validate/rebind and recovery issue/open require generator-capable contexts; five illegal-context tests pass. | Pending |
| F-09 | `b4879343`, `a67f7d32` | The exact 3,872-byte unsigned maximum is defined and statically checked; maximum-count hashing and a 64-group/128-role configuration pass. | Pending |
| F-10 | `b4879343`, `a67f7d32` | Outer enrollment checks the new group bound before epoch indexing; a 64-group boundary regression passes. | Pending |
| F-11 | `89ec7476`, `a67f7d32` | Recovery tags use constant-time comparison and computed tags are cleansed. The share/recovery constant-time harness passes under Valgrind. | Pending |
| F-12 | `89ec7476` | All four parsers return zeroed invalid objects on failure; share/recovery outputs are cleared, and successor checks reject failed parses. | Pending |
| F-13 | `89ec7476` | Descriptor validation precedes role/public-share access, and role counts are bounded before summation. Oversized counts fail safely. | Pending |
| F-14 | `89ec7476` | Compile-time size assertions cover every opaque internal type. The aligned-union/internal-struct representation assumption and lack of ABI stability are explicitly documented; this remains a limitation rather than a strict-aliasing proof. | Pending |
| F-15 | `9007e4d9`, `a67f7d32` | Epoch vectors match the specification; recovery parsing needs no unused descriptors; operation/hash contexts are checked; size helpers and fault codes exist; example commands are phase-gated; public non-null annotations compile without these warnings. | Pending |
| F-16 | `a67f7d32` | Tests cover operations 0 to 7, removed roles, duplicate hosts, maximum descriptors, valid disjoint-coalition conflicts, failure outputs, and share/recovery constant-time behavior. | Pending |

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

The reviewer's confirmation is pending for every row. Passing these checks is
not independent approval and does not unblock any unreviewed M0 scope.
