Notes on the frost_refresh module API
=====================================

This module rotates the secret shares of a FROST threshold key made by ChillDKG
(the chilldkg module) without changing the key. After a refresh, every recipient
holds a new share of the same threshold public key, on a new polynomial, so a
share from before the refresh no longer combines with a share from after it.

**This module is experimental.** Do not use it in production. It has no BIP, no
reference implementation other than the vector generator in this repository,
and no independent review. The API should not be considered stable.

The module depends on the chilldkg module, whose internals it reuses in place,
and its tests depend on the frost module, with which they sign using refreshed
shares. Enabling it enables both.

Why enrollment is not a refresh
-------------------------------

The frost_enrollment module enrolls a participant at a new identifier, or
repairs one at an existing identifier, by evaluating the group's existing
polynomial there. Every existing share is unchanged by it. Enrolling every
participant again, even at fresh identifiers, hands out new points on the old
polynomial, and every old share is still one of its points. A refresh needs a
different polynomial, which is what this module provides. The two compose: a
participant withheld from a refresh is brought back by a repair at its own
identifier under the new generation (see "Withheld participants").

Protocol
--------

The protocol is ChillDKG's EncPedPop and CertEq with the constant term removed.
It is the proactive secret sharing of Herzberg, Jarecki, Krawczyk and Yung
(CRYPTO 1995) in the shape of ChillDKG's messages.

Participants are identified as in the chilldkg and frost modules: by their index
0..n-1 in the ChillDKG participant order, participant i at x = i + 1. A session
names a set R of recipients, at least t of them, in ascending order. Every
recipient also deals. The parameters -- n, t, the generation being refreshed,
the threshold public key, the host public keys, the current public-share table,
R and a 32-byte refresh_id -- are serialized and hashed into params_hash, which
binds every message.

| Step | Function | Message | Size |
|---|---|---|---|
| recipient round 1 | `secp256k1_frost_refresh_participant_step1` | pmsg1 | 33(t-1) + 33 + 32r |
| coordinator round 1 | `secp256k1_frost_refresh_coordinator_step1` | cmsg1 | 33(t-1) + 65r |
| recipient round 2 | `secp256k1_frost_refresh_participant_step2` | pmsg2 | 64 |
| coordinator finalize | `secp256k1_frost_refresh_coordinator_finalize` | cmsg2 | 64r |
| anyone | `secp256k1_frost_refresh_participant_finalize` | recovery data | params + cmsg1 + cmsg2 |

Round 1. Recipient i derives seed = H("FROST refresh/seed", hostseckey ||
random32 || params_hash), coefficients a_m = H("FROST refresh/coeffs", seed ||
u32be(m)) for m = 1..t-1, and an encryption nonce from the same seed. Its
polynomial is delta_i(x) = sum a_m x^m: no constant term. It sends the
commitments a_m*G, the pubnonce, and delta_i(x_j) for every recipient j,
encrypted with chilldkg's multi-recipient KEM to j's host key, with params_hash
as the encryption context.

Coordinator. Sums the commitments and, per recipient, the ciphertexts; forwards
every pubnonce. Untrusted, as in ChillDKG: it cannot decrypt a share, and a
substituted commitment or ciphertext is caught in round 2.

Round 2. Recipient j decrypts d_j = sum_i delta_i(x_j), checks d_j*G against the
summed commitments at x_j (Feldman), and computes:

- its new share s'_j = s_j + d_j;
- every participant's new public share, P'_k = P_k + sum_m A_m x_k^m, for every
  k including the withheld -- public data only;

then signs, with its host key, CertEq over eq_input = pad33("FROST
refresh/eq_input") || params_hash || cmsg1. **The caller must store the new
share and table before sending the signature**: a signature says "I hold the
new generation".

Finalize. The certificate is the r signatures. Verifying it shows that every
recipient stored the same new generation. The group moves to it only then.

Withheld participants
---------------------

A participant not in R is dealt nothing. Its public share moves with everyone
else's, so the new table is complete, but it learns no share of the new
polynomial; the share it holds is of the old one and combines with nothing of
the new generation. This is how a participant is removed from signing. A repair
with the frost_enrollment module at its identifier, run by t recipients of the
new generation and checked against the new table's entry for it, gives it the
share it was not dealt -- which its old device never had. The roundtrip tests
check that the new table's entry for a withheld participant is exactly the point
such a repair produces.

Recovery
--------

`secp256k1_frost_refresh_participant_finalize` writes recovery data:
the serialized parameters, cmsg1 and cmsg2. It holds no secret in the clear and
is self-authenticating. With its host secret key and its share of the generation
that was refreshed, a recipient rebuilds its new share
(`secp256k1_frost_refresh_participant_recover`). Chaining this from ChillDKG's
own recovery through every refresh rebuilds any generation from the host secret
key alone. Anyone can rebuild the new public-share table from the recovery data
(`secp256k1_frost_refresh_public_recover`).

Faults
------

Faults use `secp256k1_chilldkg_fault`. A fault_index is a position in the
recipient list.

- A malformed round-1 message: `FAULTY_PARTICIPANT`, from the coordinator.
- A malformed cmsg1: `FAULTY_COORDINATOR`.
- An invalid pubnonce in cmsg1: `FAULTY_PARTICIPANT_OR_COORDINATOR`.
- What was dealt does not match the commitments:
  `UNKNOWN_FAULTY_PARTICIPANT_OR_COORDINATOR`. **This module has no
  investigation procedure**, unlike ChillDKG, so the session cannot say whom to
  blame and must be abandoned. Adding one is future work.
- An invalid confirmation: `FAULTY_PARTICIPANT` from the coordinator,
  `FAULTY_PARTICIPANT_OR_COORDINATOR` from anyone verifying a certificate.
- A host key, share or identifier that does not match the parameters:
  `INVALID_INPUT`. That is the caller's error, never a participant's.

Security notes
--------------

- **A refresh is only as good as the deletion of the old shares.** t shares of
  the same generation reconstruct the key, whatever generation that is. A
  refresh protects against an adversary who holds fewer than t shares of any one
  generation, so every participant has to delete its old share once the new
  generation is in use. The tests check, on purpose, that t old shares still
  reconstruct the key after a refresh.
- **A refresh does not survive a leaked host secret key.** The ChillDKG share is
  recoverable from the host secret key and ChillDKG's recovery data, and every
  later generation from those and the refresh recovery data. A participant whose
  host key leaked has to be withheld and re-enrolled under a new one.
- **The public-share table is an input, and it must be authenticated.** The
  module cannot check that the table passed to
  `secp256k1_frost_refresh_params_init` is the group's: a table every party
  agrees on but which is wrong produces a consistent refresh of the wrong key
  material. Take it from authenticated group state.
- **Concurrent refreshes can fork a group.** Two sessions from the same
  generation with disjoint recipient sets can both complete, each producing a
  different next generation. The module cannot prevent that; the application
  must (for example, by having each participant confirm at most one refresh per
  generation, and requiring recipient sets that any two intersect).
- `random32` must be fresh for every round-1 call. All-zero randomness is
  rejected.
- The params object contains no secret and can be copied. Nothing else here has
  state.

Test vectors
------------

`tools/test_vectors_frost_refresh_generate.py` re-implements the protocol in
plain Python from the secp256k1 parameters up, including ECDH, the EncPedPop
pads and BIP 340, and freezes every message and output of two runs: a 2-of-3
with everyone a recipient, and a 3-of-4 at generation 1 with participant 2
withheld. They are regression vectors. They pin every tag, serialization and
derivation, and a mismatch in a share, table or signature is a disagreement
between two implementations. They are not evidence of security.
