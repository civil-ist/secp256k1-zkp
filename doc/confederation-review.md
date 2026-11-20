# Confederation independent review package

**Status: review requested; no reviewer is assigned and no sign-off has been
recorded.** This document is an intake and acceptance record for the gates in
`src/modules/confederation/security.md`. It is not a security review, and blank
or unchecked records must not be interpreted as approval.

## 1. Review baseline and decision rule

The candidate protocol baseline is commit `74ab3ad3`. Reviewers must replace
this with the exact commit they inspect if it changes. Generated artifacts must
be regenerated from that checkout rather than treated as independent evidence.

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
| Initial DKG | `confederation-protocol.md` section 7 | Malicious dealers, rogue keys, Feldman relations, transcript agreement, abort and blame | Unreviewed |
| Confidential channel | Protocol section 6 | ECDH context binding, self-pads, domain separation, aggregation and investigation | Unreviewed |
| Option A signing | Protocol section 8 | Global binding transcript, confirmation, nonces, concurrency, parity, Lagrange products and verification | Unreviewed |
| Full masking | Protocol sections 11 and 12 | Delta privacy, overlap, commitments, malicious helpers and transition composition | Unreviewed |
| Transitions and recovery | Protocol sections 3, 4 and 13 | Authorization, epochs, conflicting certificates, rebind, rollback and RecoveryPackage cryptography | Unreviewed |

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
marking M0 complete. No completed records currently exist.

## 7. Later implementation reviews

M0 acceptance only permits the corresponding implementation work to begin; it
is not approval of that implementation. DKG, signing, tweaks, enrollment,
refresh, and resharing require the focused follow-up reviews identified by the
implementation plan. Experimental release additionally requires implementation
review of secret handling, constant-time behavior, malformed inputs, failure
paths, and the final test evidence.

Until those records exist, the module remains experimental, unreviewed, and
unsuitable for protecting value.
