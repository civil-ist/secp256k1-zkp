Notes on the frost_enrollment module API
========================================

This module implements FROST enrollment, the full enrollment RTS of Section
4.1.1 of "A Survey and Refinement of Repairable Threshold Schemes"
(https://eprint.iacr.org/2017/1155.pdf). It turns a (t, n) FROST group into a
(t, n+1) group without re-running key generation and without any participant
revealing its secret share, and it repairs a lost share by running the same
protocol at the identifier of an existing participant.

Unlike the frost module, which tracks BIP 445, this protocol has no BIP. It is
specified by the paper and by the reference proof of concept at
https://github.com/siv2r/frost-enrollment. The tagged hash strings and the
parameter serialization used here are this module's own.

The following sections contain additional notes on the API of the
frost_enrollment module (`include/secp256k1_frost_enrollment.h`). A usage
example can be found in `examples/frost_enrollment.c`.

**This module is experimental.** Do not use it in production. The API should
not be considered stable.

"Not stable" and "frozen" apply to different things, and the distinction
matters if you are writing an interoperating implementation. The C API — the
function signatures, the argument order, the buffer conventions — may change.
The wire-visible encodings — the two tagged hashes below, the parameters hash
serialization and the share-splitting derivation — are frozen by the
regression vectors, so changing one is a deliberate, vector-breaking change
rather than a silent one.

Reduced enrollment version 2 specification
==========================================

This is the normative specification for the reduced-enrollment revision being
implemented. Until the versioned API lands, the sections below describe the
existing version 1 full-enrollment implementation. The target protocol is the
reduced enrollment RTS from Section 4.1.3 of Laing and Stinson's survey, linked
from https://gist.github.com/nickfarrow/64c2e65191cde6a1a47bbd4572bf8cf8.

Scope and security model
------------------------

Version 2 has two operations. Enrollment turns a `(t, n)` group into a `(t,
n+1)` group at `new_id = n`; repair recreates the existing share at `new_id <
n`. Both retain the original group public key, threshold, polynomial and
existing shares. Neither operation refreshes the polynomial or revokes a copied
share. Signer removal, threshold changes, proactive refresh and fragment-based
enrollment are outside this protocol.

Participants are identified by `uint32` identifiers `0..n-1`, and identifier
`i` corresponds to polynomial x-coordinate `i+1`. The helper set contains `u`
unique existing participant identifiers, sorted numerically for protocol
purposes, with `2 <= t <= u`. The target cannot be a helper. Enrollment allows
`u <= n`; repair allows at most `n-1` helpers. The paper specifies `u = t`.
Support for `u > t` uses the same triangular-matrix construction and requires
the generalized coalition argument to be reviewed before the experimental
warning can be removed.

The privacy goal is the enrollment RTS goal against coalitions of fewer than t
participants executing the protocol honestly. Every helper-to-helper and
helper-to-target secret value MUST use a confidential and authenticated channel.
Public-share verification detects a bad result but does not identify a helper
that supplied a bad sigma; identifiable malicious fault tolerance is not
claimed. Authorization is separate from authentication and remains a caller
precondition: a helper must run only after approving the exact session, group,
helper set, operation and target.

Triangular share exchange
-------------------------

Write `h_0, ..., h_(u-1)` for the sorted helpers, `x_new = new_id+1`, and `q`
for the secp256k1 group order. Helper `h_i` computes

    lambda_i = product_{k != i} (new_id-h_k)/(h_i-h_k) mod q
    v_i = lambda_i * secshare_i.

For every `j > i`, it generates a random masking scalar `delta_(j,i)`. Entries
`delta_(j,i)` with `j < i` are structurally zero and are not transmitted. The
helper keeps the diagonal remainder

    delta_(i,i) = v_i - sum_{j=i+1}^{u-1} delta_(j,i) mod q

and sends `delta_(j,i)` to helper `h_j` only when `j > i`. Helper `h_j` then
computes and sends to the target

    sigma_j = sum_{i=0}^{j} delta_(j,i) mod q.

The target sums all u sigma values. The result is `f(x_new)` because every row
sums to `v_i`, every column sums to `sigma_j`, and the sum of the weighted
shares is the Lagrange interpolation of `f` at `x_new`.

The triangular exchange sends `u(u-1)/2` helper-to-helper values and u
helper-to-target values, for `u(u+1)/2` values in total. For `u = t`, this is
the communication complexity proven optimal for the reduced enrollment RTS.
Buffers may retain a square `u*32` representation for API alignment, but zero
cells are not routing markers: canonical sender and recipient identifiers
determine which cells have messages.

Session and message contract
----------------------------

A target starts a run with a fresh 32-byte session identifier. A version 2
parameters hash binds the reduced-protocol domain, threshold public key, n, t,
new_id, sorted helper identifiers and session identifier. The share-splitting
hash has a separate reduced-protocol domain and binds the same parameters hash
as well as the sender and recipient identifiers. These version 2 tags and
encodings are exposed through explicit `reduced_` entry points alongside the
frozen version 1 API; there is no implicit wire compatibility between the full
and reduced protocols.

Every transmitted delta or sigma is accompanied by its parameters hash and
sender identifier; a delta also names its recipient. A recipient accepts only
the exact expected sender/recipient pairs and one contribution per sender. The
target checks every helper's parameters hash, not merely a representative one.
The checked target API requires an expected public share and returns a secret
share only after `secshare*G` equals it.

The expected public share may be interpolated from authenticated public shares
or evaluated from an authenticated aggregate VSS commitment polynomial. Neither
construction authenticates its own inputs. In particular, matching the constant
commitment or interpolated group key does not stop colluding helpers from
supplying a different polynomial with the same constant term. The target MUST
authenticate the group descriptor independently of the enrollment messages.

After enrollment, all existing participants and the target must update n and
append the derived public share only after verification. Repair leaves group
metadata unchanged. The library supplies deterministic derivation and
verification; transport, authorization, consensus and atomic persistent state
updates remain application responsibilities.

Version 1 full-enrollment protocol
==================================

The protocol
------------

Write `f` for the group's secret sharing polynomial of degree t-1, `s_i =
f(x_i)` for the secret share of participant `i` at x-coordinate `x_i = i + 1`,
and `L_i(x)` for the Lagrange basis polynomial of participant `i` over the set
of the u participating helpers. For any u >= t helpers,

    f(x_new) = sum_i L_i(x_new) * s_i

so the target share is a fixed public linear combination of the helpers'
shares. The protocol computes that sum without any helper learning another's
term.

1. **Round 1.1** (`secp256k1_frost_enrollment_shares_gen`, each helper). Helper
   `i` computes `v_i = L_i(x_new) * s_i` and splits it into u additive shares
   `d_{j,i}` with `sum_j d_{j,i} = v_i`, one per helper. It keeps `d_{i,i}` and
   sends `d_{j,i}` to helper `j`.

   The random split is the security step. Without it, helper `i` would send
   `v_i` itself to the target, who could multiply by `L_i(x_new)^-1` and
   recover `s_i`.

2. **Round 1.2** (`secp256k1_frost_enrollment_share_agg`, each helper). Helper
   `j` sums the share it kept and the u-1 shares it received:
   `sigma_j = sum_i d_{j,i}`, and sends `sigma_j` to the target.

3. **Round 2** (`secp256k1_frost_enrollment_secshare_gen`, target). The target
   sums the u values it received:

       sum_j sigma_j = sum_j sum_i d_{j,i} = sum_i v_i = f(x_new)

   which is a valid share at `x_new`.

No individual helper ever sees more than one additive share of any `v_i`, and
the target sees only `u` sums, each of which is masked by every helper's
randomness.

Who sends what to whom, for u = 3 helpers A, B, C and target N:

```
round 1.1   A computes v_A and splits it:   d_AA  d_BA  d_CA
            B computes v_B and splits it:   d_AB  d_BB  d_CB
            C computes v_C and splits it:   d_AC  d_BC  d_CC
            each helper KEEPS its own column entry (d_AA, d_BB, d_CC)
            and sends the other two, with its params hash, to their owners
                        A --d_BA--> B     A --d_CA--> C
                        B --d_AB--> A     B --d_CB--> C
                        C --d_AC--> A     C --d_BC--> B

round 1.2   A: checks the hashes from B and C against its own recomputation,
               then sigma_A = d_AA + d_AB + d_AC
            B: sigma_B = d_BA + d_BB + d_BC
            C: sigma_C = d_CA + d_CB + d_CC
                        A --sigma_A--> N
                        B --sigma_B--> N
                        C --sigma_C--> N

round 2     N: checks the hash against its own recomputation, then
               s_N = sigma_A + sigma_B + sigma_C = f(x_N),
               and verifies s_N*G against the expected public share
```

Everything on an arrow except the parameters hash is secret.

The API, in the same order
-------------------------

| function | who runs it | when |
|----------|-------------|------|
| `secp256k1_frost_enrollment_params_hash` | anyone | any time; pure, public data |
| `secp256k1_frost_enrollment_shares_gen` | each helper | round 1.1 |
| `secp256k1_frost_enrollment_share_agg` | each helper | round 1.2 |
| `secp256k1_frost_enrollment_pubshare_derive` | anyone | before round 2; pure, public data |
| `secp256k1_frost_enrollment_secshare_gen` | the target | round 2 |

Two conventions run through the whole API and are worth stating once:

- Arrays of length u — the round 1.1 output, the round 1.2 inputs, the sigma
  values, the helper public shares — are aligned with the caller's own `ids`
  array, in whatever order the caller wrote it. The parameters hash is the one
  thing that does not depend on that order: it sorts a local copy of the
  identifiers before hashing, so helpers holding the same set in different
  orders still agree.
- The two u*32 buffers of `share_agg` take OPPOSITE conventions at the
  caller's own position: `all_shares32` reads it (that is the share
  `shares_gen` kept), and `received_params_hashes32` never reads it. The
  second half is what makes the check a recomputation rather than a
  comparison between two strings the caller supplied.

Enrollment mode and repair mode
-------------------------------

`new_id` selects the mode, and the bounds differ:

| mode       | condition                  | bound on n                                    |
|------------|----------------------------|-----------------------------------------------|
| enrollment | `new_id == n_participants` | `n < SECP256K1_FROST_MAX_PARTICIPANTS`        |
| repair     | `new_id < n_participants`  | `n <= SECP256K1_FROST_MAX_PARTICIPANTS`       |

Enrollment needs the stricter bound because the resulting group has n+1
participants, and a 129-participant group is rejected by the frost module
everywhere. Repair does not change n, so the full range is allowed.

In both modes `new_id` must not be one of the helper identifiers: a helper
cannot be the target of its own run.

After a successful enrollment, every participant must update its record of n to
n+1 and append the output of `secp256k1_frost_enrollment_pubshare_derive` to
its table of public shares. Nothing in the library enforces this bookkeeping;
participants that disagree about n will compute different Lagrange
coefficients in later signing sessions.

Repair mode reproduces the lost share exactly, byte for byte, because the
target x-coordinate determines the value: the share is `f(x_j)`, not a fresh
random value. A repaired participant therefore keeps its old public share.

Transport
---------

The `d` values of round 1.1 and the `sigma` values of round 1.2 are additive
shares of real secret shares. They MUST be transmitted over confidential and
authenticated channels, both helper to helper and helper to target. Like the
chilldkg module, this module handles bytes only; the caller owns transport.

Authorization
-------------

The protocol has no authorization step. Any party that convinces t helpers to
run it at `x_new` walks away with a valid share at `x_new`. In repair mode this
is acute: an attacker who impersonates participant `j` and reaches t helpers
obtains participant `j`'s actual share.

Authenticated channels are necessary but not sufficient — they establish who is
speaking, not that the helpers agreed this party is entitled to a share. The
library cannot enforce the missing step; it is a caller-side precondition, to
be met by the group's existing approval policy out of band. This is the same
gap that motivated ChillDKG's certification round.

Verification, and what it is worth
----------------------------------

`secp256k1_frost_enrollment_secshare_gen` checks the derived share against the
expected public share `sum_i L_i(x_new) * P_i`, where `P_i` is helper `i`'s
public share. This catches any helper that contributed a wrong value, using
public data only.

The check is only as strong as the provenance of its inputs. If the target
obtains both the helpers' public shares and the threshold public key from those
same helpers, then t colluding helpers can hand it a consistent fabricated
polynomial, and the check passes on a worthless share. The required flow is:

1. Obtain `thresh_pk` from a source authenticated independently of the helpers.
2. Validate the helpers' public shares against it with
   `secp256k1_frost_threshold_info_validate`.
3. Derive `expected_pubshare` from the validated public shares with
   `secp256k1_frost_enrollment_pubshare_derive`.
4. Only then run `secp256k1_frost_enrollment_secshare_gen`, passing the same
   authenticated `thresh_pk`.

`examples/frost_enrollment.c` demonstrates exactly this sequence, and the
tests exercise the failure it prevents: a flipped bit in one `sigma` makes
`secp256k1_frost_enrollment_secshare_gen` fail and wipe its output, while the
same call with `expected_pubshare = NULL` succeeds and hands back a wrong
share.

The parameter is therefore load-bearing. Pass NULL only if something else
validates the resulting share — for instance, a subsequent
`secp256k1_frost_threshold_info_validate` over the extended public share
table, which catches the same fault one step later.

Parameter agreement and domain separation
-----------------------------------------

Three distinct mechanisms, which should not be conflated:

1. *Helper against helper.* All u helpers must use byte-identical
   `(thresh_pk, ids, new_id, n_participants, threshold)`. The `d` values cannot
   cross-check this because they are per-helper private randomness, so
   `secp256k1_frost_enrollment_share_agg` recomputes its own parameters hash
   from the group key and the tuple, and compares every received hash against
   the recomputed value. It never compares two caller-supplied strings, and it
   never reads a hash out of its own slot — otherwise a caller could copy a
   received hash into that slot and launder a mismatch into a pass. A
   disagreement aborts round 1 and reports the disagreeing helper's identifier.

2. *Helper against target.* The round-1.2 check says nothing about the target's
   view. `secp256k1_frost_enrollment_secshare_gen` therefore recomputes the
   hash from the authenticated `thresh_pk` and the tuple the target believes,
   and compares it against the helpers' hash. This catches "every helper agreed
   on new_id = 7 while the target expected 5", and it catches a target being
   fed a run from an entirely different group, before any secret arithmetic
   happens.

3. *Domain separation.* The share-splitting randomness binds the parameters
   hash, and therefore the group key and the whole tuple. Two runs that share a
   `session_secrand32` but differ in group or parameters would otherwise produce
   identical `d` sets, and differencing the `sigma` values would leak share
   information.

Because the hash commits to `thresh_pk` and not only to the integers, agreement
covers group identity: two unrelated groups with the same `(t, n, ids, new_id)`
produce different hashes.

What none of this covers: once the parameter gates pass, a *corrupted* `sigma`
value is still only detectable, by the public-share check in round 2, and not
attributable to a particular helper.

Threshold must be at least 2
----------------------------

The frost module accepts `threshold >= 1`. This module refuses `threshold < 2`.

The reason is not that t = 1 is a weak threshold — a lone member of a 1-of-n
group can already sign anything. It is that this API permits any
`threshold <= n_ids`, so t = 1 would permit u = 1, and at u = 1 the additive
split degenerates to a single share: the lone helper sends the unsplit `v_1`,
which at t = 1 is the entire group secret. The protocol's security property
would be vacuous rather than merely weak. Requiring `threshold >= 2` forces
`n_ids >= 2`, which is what actually guarantees the split is non-degenerate.

Randomness
----------

`secp256k1_frost_enrollment_shares_gen` requires fresh uniform randomness for
every run. Reusing `session_secrand32` across runs leaks share information; the
domain-separation binding above mitigates this for runs that differ in their
parameters, but does not excuse it. The function wipes the seed before
returning and masks the derived randomness with the secret share, so that a
weak random number generator alone does not reveal the split.

No key refresh
--------------

Enrollment does not change the polynomial and does not change any existing
share. The group's long-term security assumptions are unchanged: an adversary
who had collected shares before an enrollment still holds valid shares
afterwards. This protocol adds a participant; it is not a proactive refresh.

Test vectors
------------

`src/modules/frost_enrollment/vectors.h` is generated by
`tools/test_vectors_frost_enrollment_generate.py`. These are REGRESSION
vectors, not cross-validation vectors, and the distinction matters.

This protocol has no BIP and no published vectors, and the reference proof of
concept draws its randomness from `secrets.randbits`, which is not seedable —
so there is nothing to check the implementation against. The generator instead
re-implements the same math in stdlib-only Python, writing the group
arithmetic out from the secp256k1 parameters rather than borrowing it, and
freezes the result.

What that pins: the two tag strings, the parameters hash serialization, the
share-splitting derivation and the identifier conventions. Changing any of
them is a vector-breaking change, and that is the point. What it does not
establish is protocol correctness — the algebraic invariants in
`src/modules/frost_enrollment/tests_impl.h` carry that: reconstruction from
every threshold-sized subset, a real BIP340 signature from a set including the
new participant, byte equality in repair mode, and
`secp256k1_frost_threshold_info_validate` accepting the extended public share
table.

Frozen encodings
----------------

Two tagged hashes, both using SHA256 with the BIP340-style tag prefix:

    params_hash = TH("FROST enrollment/params_hash",
                     cbytes(thresh_pk) || ser32(n) || ser32(t) ||
                     ser32(new_id) || ser32(u) ||
                     ser32(sorted_ids[0]) || ... || ser32(sorted_ids[u-1]))

    rand        = TH("FROST enrollment/share_split", session_secrand32)
                  XOR secshare32
    d_recipient = Scalar.from_bytes_wrapping(
                     TH("FROST enrollment/share_split",
                        rand || params_hash || ser32(my_id) ||
                        ser32(recipient_id)))

where `cbytes` is the 33-byte compressed point serialization, `ser32` is the
32-bit big-endian encoding, and `from_bytes_wrapping` reduces modulo the group
order rather than rejecting (the statistical distance is about 2^-128, and
rejection sampling would add a variable-time loop for nothing).

The masking share is indexed by the recipient's IDENTIFIER rather than by its
position in the caller's array, so the split does not depend on the order the
helper set was written in. Identifiers are unique, so this is injective.

Constant time
-------------

All arithmetic on secret data uses the constant-time `secp256k1_scalar`
operations. Every branch driven by identifiers, counts or hash comparisons
operates on public values. Secret intermediates are cleansed with
`secp256k1_memclear_explicit` before the functions return, and outputs are
zeroed on every failure path.

The one exception is `shares32_out` in
`secp256k1_frost_enrollment_shares_gen`, the only output in this module whose
size is caller-supplied. When the parameter tuple is rejected, that buffer is
left untouched rather than zeroed: its extent is only known to be `u*32` once
`n_ids` has been validated against the rest of the tuple, so zeroing first
would write past a buffer whose length the caller got wrong. Failures
detected after validation — an unusable `thresh_pk`, `my_id` not among the
helpers, an invalid secret share — do zero it. Callers that inspect an output
buffer after a failed call must therefore treat a rejected tuple as leaving it
unmodified, not as leaving it zeroed.
