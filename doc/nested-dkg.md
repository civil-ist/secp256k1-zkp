# Nested DKG for hierarchical FROST groups

**Status: design report, not a protocol specification.** The nested key-generation,
outer-enrollment, hierarchical-signing, and nested-resharing constructions below
are research designs. Their algebraic correctness does not by itself establish
malicious security, robustness, or security under concurrent signing sessions.
They require independent cryptographic review before implementation or use. The
ChillDKG, FROST, Prefractal, Iceberg, and FROST enrollment modules in this
repository are themselves experimental.

## 1. Executive summary

The objective is for groups `A, B, C, ...` to form a supergroup `X` with a
`T`-of-`N` outer policy. Each group `g` has its own `t_g`-of-`n_g` admin policy.
A signature for `X` is authorized only when at least `T` groups participate and
each participating group supplies at least `t_g` admins.

Each group must hold its outer secret share only indirectly: no individual admin
may learn its group's share without collaboration from the other admins. During
signing, each group produces one aggregate partial signature, and those group
partials are aggregated into one ordinary Schnorr signature for `X`.

A nested Shamir sharing can express exactly this access structure. A
joint-Feldman protocol can generate it without a trusted dealer, and related
protocols can provide:

- admin enrollment and repair within one group;
- proactive share rotation while preserving the supergroup public key;
- enrollment or reconstruction of an entire group;
- group removal and changes to inner or outer thresholds;
- rotation to a new supergroup key when the old secret is compromised.

These operations are not interchangeable:

| Operation | Supergroup key X | What changes | Required old participation |
| --- | --- | --- | --- |
| Add an admin to group `g` | Unchanged | Group `g`'s membership and public-share table | `t_g` existing admins |
| Repair an admin's lost share | Unchanged | Nothing; the same share is recreated | `t_g` existing admins |
| Rotate shares inside group `g` | Unchanged | Fresh inner polynomial for `g` | `t_g` existing admins |
| Add a new group | Unchanged | New group and inner polynomial; outer polynomial unchanged | `T` groups with their inner quorums |
| Rebuild a lost group's shares | Unchanged | Fresh inner polynomial for that group | `T` groups with their inner quorums |
| Full proactive rotation | Unchanged | Fresh outer and inner polynomials | An authorized old outer/inner coalition |
| Remove groups or change thresholds | Unchanged | Fresh polynomials and configuration | An authorized old outer/inner coalition |
| Rotate the actual key | **Changes** | Entirely new nested DKG | No cryptographic requirement; migration may need old signatures |

The repository's existing FROST enrollment module can be reused for admin
enrollment and repair inside one group. Outer enrollment, hierarchical signing,
and general nested resharing require new protocols.

## 2. Requirements and threat model

For each group `g`, assign:

- a unique nonzero outer coordinate `alpha_g`;
- a unique nonzero inner coordinate `beta_{g,i}` to every admin;
- an internal threshold `t_g`, normally at least 2.

The desired access rule is:

> An authorized signing set contains at least `T` groups, and for every group
> `g` in that set, at least `t_g` members of that group.

It is important to distinguish secret scalars from their public counterparts.
A group's secret share `y_g` must not be learned by an individual admin, but its
public share `Y_g = y_g * G` can be published.

If `t_g = 1`, the non-knowledge requirement cannot generally be satisfied: in a
1-of-n Shamir/FROST setup, each admin's share is effectively the group secret.
The constructions below therefore assume `t_g >= 2` wherever individual
non-knowledge is required.

No protocol can prevent an already authorized coalition from pooling its shares
and reconstructing the corresponding secret. The realistic guarantees are that
an unauthorized coalition cannot reconstruct or sign, and that honest signing
never requires reconstruction.

The intended protocol assumptions include:

- authenticated long-term identities for all participants;
- confidential and authenticated channels for secret evaluations;
- at least one honest dealer contributing secure randomness during DKG;
- agreement on the complete configuration, transcript, and qualified dealer set;
- explicit authorization of enrollment and resharing requests;
- for proactive security, no authorized coalition in any single epoch and secure
  erasure of old shares and recovery material.

Overlapping membership between groups must be modeled explicitly. One person or
device holding roles in several groups can reduce the independence that the
policy is intended to provide.

## 3. Why ChillDKG cannot simply be nested

ChillDKG is a flat Pedersen-style DKG with encrypted share delivery, proofs of
possession, transcript certification, blame, and recovery. Every participant
creates a polynomial, and each recipient sums evaluations from all dealers to
obtain one FROST secret share. See `src/modules/chilldkg/chilldkg.md` and
`src/modules/chilldkg/simplpedpop_impl.h`.

A ChillDKG participant is not an abstract threshold identity:

- participant step 1 accepts an individual `hostseckey32`;
- that secret participates in share encryption and protocol authentication;
- finalization returns an individual `secshare32` to that participant.

Consequently, an outer ChillDKG session cannot simply use group A's threshold
public key as its host public key. There is no single group host secret available
to the implementation. Replacing only the CertEq signature with a threshold
signature would leave the encryption, decryption, polynomial generation, proof
of possession, and final share-delivery problems unsolved.

An outer ChillDKG run with one representative per group also fails the stated
requirement: each representative would receive its group's outer secret share
directly. Re-sharing it afterward would not undo that exposure.

ChillDKG can still be used at the leaves when an all-groups policy is sufficient.
Independent ChillDKG groups can aggregate their public keys with MuSig2 and use
Prefractal for nested signing. That construction is attractive for an `N`-of-`N`
policy, but MuSig2 does not provide a general `T`-of-`N` outer threshold. The
remainder of this report addresses the general threshold case.

The [ChillDKG BIP draft](https://github.com/BlockstreamResearch/bip-frost-dkg)
also scopes ChillDKG specifically to FROST. Its security should not be assumed
to carry over automatically to a different hierarchical signing protocol.

## 4. Nested key representation

The outer polynomial `F` has degree at most `T-1`:

```
F(z) = a_0 + a_1*z + ... + a_(T-1)*z^(T-1)
```

The supergroup secret and public key are:

```
x = F(0)
X = x * G
```

Each group has an outer secret share:

```
y_g = F(alpha_g)
Y_g = y_g * G
```

That share is itself shared inside the group using an inner polynomial `f_g` of
degree at most `t_g-1`:

```
f_g(0) = y_g = F(alpha_g)
```

Admin `i` holds:

```
s_{g,i} = f_g(beta_{g,i})
P_{g,i} = s_{g,i} * G
```

For an outer signer set `S` of at least `T` groups and inner signer sets `C_g`
of at least `t_g` admins:

```
x = sum_(g in S) Lambda_g * y_g
```

and:

```
y_g = sum_(i in C_g) lambda_{g,i} * s_{g,i}
```

Therefore:

```
x = sum_(g in S) sum_(i in C_g)
        Lambda_g * lambda_{g,i} * s_{g,i}
```

Here `Lambda_g` is the outer Lagrange coefficient at zero and `lambda_{g,i}` is
the inner Lagrange coefficient at zero. This product of public weights is the
basis for both hierarchical signing and nested resharing.

### 4.1 Public commitments and configuration descriptor

Maintain authenticated outer commitments:

```
A_k = a_k * G
```

and inner commitments:

```
B_{g,l} = b_{g,l} * G
```

for every coefficient of every inner polynomial:

```
f_g(u) = sum_l b_{g,l} * u^l
```

The central public invariants are:

```
A_0 = X

B_{g,0}
  = y_g * G
  = sum_k (alpha_g)^k * A_k

P_{g,i}
  = sum_l (beta_{g,i})^l * B_{g,l}
```

A versioned configuration descriptor should authenticate at least:

- protocol and serialization versions;
- the supergroup public key and outer threshold;
- the groups, their outer coordinates, and their inner thresholds;
- participant identifiers, coordinates, and long-term host public keys;
- outer and inner aggregate commitments;
- public-share tables or a deterministic way to derive them;
- an epoch or configuration sequence number;
- any Taproot tweak state and protocol-domain information.

Authentication of this descriptor must not depend circularly on the enrollment
or resharing messages that it is intended to validate.

## 5. Initial nested joint-Feldman DKG

A trusted dealer could generate `F` and every `f_g`, but would learn the
supergroup secret and every group share. A natural dealerless alternative is for
every admin across all groups to act as a dealer. This is an algebraic design
sketch, not a reviewed wire protocol.

Each admin `d` performs the following steps:

1. Choose a random outer polynomial `F_d` of degree at most `T-1`.

2. For every group `g`, choose an inner polynomial `f_{d,g}` of degree at most
   `t_g-1`, subject to:

   ```
   f_{d,g}(0) = F_d(alpha_g)
   ```

3. Publish Feldman commitments to the outer and inner coefficients. If the
   outer coefficients are `a_{d,k}` and inner coefficients are `b_{d,g,l}`,
   publish:

   ```
   A_{d,k}   = a_{d,k} * G
   B_{d,g,l} = b_{d,g,l} * G
   ```

4. Prove possession of the outer constant coefficient and bind the proof to the
   session, dealer identity, and complete configuration.

5. Verify the relationship between outer and inner commitments:

   ```
   B_{d,g,0} = sum_k (alpha_g)^k * A_{d,k}
   ```

6. Privately send each admin its evaluation:

   ```
   s_{d,g,i} = f_{d,g}(beta_{g,i})
   ```

7. Each recipient verifies:

   ```
   s_{d,g,i} * G = sum_l (beta_{g,i})^l * B_{d,g,l}
   ```

After accepting all dealer contributions, define:

```
F(z)   = sum_d F_d(z)
f_g(z) = sum_d f_{d,g}(z)
```

Each admin keeps only the sum of its received evaluations:

```
s_{g,i} = sum_d s_{d,g,i}
```

Then:

```
f_g(0) = F(alpha_g)
y_g    = f_g(0)
x      = F(0)
```

and:

```
s_{g,i} = f_g(beta_{g,i})
```

The public outputs are derived by summing commitments coefficient-wise. No
single dealer knows the summed outer polynomial or another dealer's
contributions. Under the usual honest-random-contribution assumption, no
individual admin learns a complete group share.

With `N_total` admins acting as dealers, the simple construction sends
`O(N_total^2)` confidential scalar evaluations and publishes outer and inner
commitments from every dealer. Committee-based optimizations are possible but
change the security and robustness analysis.

### 5.1 Transcript and finalization

A complete protocol needs more than valid Feldman shares. It must define:

- canonical message encodings and protocol-domain separation;
- fresh session identifiers and randomness;
- agreement on dealer and recipient identities;
- complaint, blame, timeout, and abort behavior;
- agreement on the qualified dealer set;
- a final certificate or external consensus over the transcript;
- recovery data and acknowledgments before the key is used.

Abort-and-restart is substantially simpler than robust dealer exclusion and is
consistent with ChillDKG's non-robust design. Excluding a dealer after weighted
contributions have been generated generally requires restarting with a new
helper set and new weights.

Taproot tweaking and key-parity handling must also be specified for the nested
construction. ChillDKG's built-in tweak cannot simply be copied without showing
that it preserves both the outer and inner polynomial relations.

## 6. Hierarchical signing

The nested signing equation follows from the same interpolation identity.
Schematically, each admin computes:

```
z_{g,i} =
    r_{g,i}
  + e * gamma * Lambda_g * lambda_{g,i} * s_{g,i}
```

where:

- `r_{g,i}` is the admin's effective nonce after global nonce binding and final
  nonce parity handling;
- `e = H(R, X, message)` is the common outer challenge;
- `gamma` is the final key-parity normalization factor.

The group coordinator sums its admins' partials:

```
z_g = sum_i z_{g,i}
    = r_g + e * gamma * Lambda_g * y_g
```

The outer coordinator sums the group partials:

```
z = sum_g z_g
  = r + e * gamma * x
```

The resulting `(R, z)` is a Schnorr signature under `X`. A group partial is an
outer-signing contribution, not a standalone signature under `Y_g`.

A production design should retain FROST3-style two-nonce binding, signer-set
commitment, partial verification, and concurrent-session protections. Every
participant must use the same global aggregate nonce, challenge, message, signer
sets, configuration descriptor, and epoch.

Running FROST twice does not work: a completed inner FROST signature has an
inner nonce and inner challenge, whereas the outer signature needs the outer
nonce, outer challenge, and outer interpolation weights. Aggregating completed
64-byte inner signatures does not produce a valid outer signature.

## 7. Admin enrollment and repair inside one group

Admin enrollment is the simplest lifecycle operation because it changes neither
polynomial.

Suppose group `g` adds an admin at coordinate `beta_new`. For a helper set `C_g`
of at least `t_g` existing admins:

```
f_g(beta_new)
  = sum_(i in C_g) lambda_{g,i}(beta_new) * s_{g,i}
```

The Lagrange coefficients are evaluated at `beta_new`, not at zero. Each helper
computes:

```
v_i = lambda_{g,i}(beta_new) * s_{g,i}
```

An enrollment protocol additively masks and exchanges these values so the target
obtains only:

```
s_new = sum_i v_i = f_g(beta_new)
```

The target does not learn the helpers' shares or `y_g`.

### 7.1 Reusing the existing enrollment module

The repository's reduced FROST enrollment protocol implements this flat
operation. To use it for an inner group:

- treat `Y_g = y_g * G` as the enrollment API's `thresh_pk`;
- use the group's local admin IDs and public-share table;
- use the inner threshold `t_g`;
- run enrollment with `new_id == n_g`, or repair with an existing ID.

See `include/secp256k1_frost_enrollment.h`. The expected public share can be
derived from authenticated public shares with
`secp256k1_frost_enrollment_pubshare_derive`, or from authenticated inner
commitments with
`secp256k1_frost_enrollment_pubshare_derive_from_commitments`.

The underlying techniques are surveyed in [Laing and Stinson, "A Survey and
Refinement of Repairable Threshold
Schemes"](https://eprint.iacr.org/2017/1155).

After successful enrollment:

```
F               unchanged
f_g             unchanged
y_g             unchanged
X               unchanged
existing shares unchanged
n_g             increases by one
```

All participants must atomically accept the extended inner public-share table
and the new value of `n_g` before signing.

The enrollment session should additionally be bound to the full nested
configuration, including `X`, the outer group identity, and the epoch. The
existing flat parameters hash knows only the inner group supplied to it.

### 7.2 Repair is not rotation or revocation

Repair evaluates the same polynomial at an existing coordinate and reproduces
the original secret share byte for byte. The repository explicitly states this
at `src/modules/frost_enrollment/frost_enrollment.md`.

Therefore:

- repair is appropriate for accidental loss;
- repair does not revoke a copied or stolen share;
- enrollment does not remove admins or change `t_g`;
- a fresh replacement share requires inner resharing.

## 8. Proactive share rotation while preserving X

There are two useful approaches:

1. zero-secret refresh when the configuration remains fixed;
2. general nested resharing when membership or thresholds may also change.

### 8.1 Inner-only zero-secret refresh

To rotate shares inside group `g` while preserving `y_g`, each participating
dealer `d` generates a random polynomial `Delta_f_{d,g}` of degree at most
`t_g-1` with:

```
Delta_f_{d,g}(0) = 0
```

After distributing and verifying evaluations, define:

```
Delta_f_g = sum_d Delta_f_{d,g}
f'_g      = f_g + Delta_f_g
```

Because `Delta_f_g(0) = 0`:

```
f'_g(0) = f_g(0) = y_g
```

Every admin updates to:

```
s'_{g,i} = s_{g,i} + Delta_f_g(beta_{g,i})
```

The outer polynomial, outer group share, and `X` remain unchanged. Only the
inner coefficients and admin shares change.

### 8.2 Full nested zero-secret refresh

To refresh both levels, each dealer generates:

```
Delta_F_d(z)      with Delta_F_d(0) = 0
Delta_f_{d,g}(u)  with Delta_f_{d,g}(0) = Delta_F_d(alpha_g)
```

After summing all dealer contributions:

```
F'   = F + Delta_F
f'_g = f_g + Delta_f_g
```

The important properties are:

```
F'(0) = F(0) = x

f'_g(0)
  = f_g(0) + Delta_f_g(0)
  = F(alpha_g) + Delta_F(alpha_g)
  = F'(alpha_g)
```

Thus `X` is preserved while the outer group shares and all admin shares can
change. The usual Feldman relationship checks apply to the delta commitments.

### 8.3 Limits of proactive rotation

Proactive rotation protects against an attacker who gradually collects
unauthorized numbers of shares in different epochs. Old and new shares lie on
different polynomials and cannot simply be combined.

It does not protect against a coalition that was authorized in any single epoch:

- `t_g` old admins could always have reconstructed `y_g`;
- an authorized outer coalition could always have reconstructed `x`;
- once `x` is known, preserving `X` offers no further protection.

Consequently:

- inner-only refresh is useful against gradual compromise below `t_g`;
- after a complete inner quorum is compromised, use full outer resharing so the
  old `y_g` no longer matches the new outer polynomial;
- if `x` itself is compromised, rotate to a new `X`.

Related hierarchical proactive-secret-sharing research exists, including
["Secret Sharing and Proactive Renewal of Shares in Hierarchical
Groups"](https://arxiv.org/abs/1006.1192), but the exact nested protocol and its
composition with hierarchical FROST require their own proof.

## 9. Adding or rebuilding an entire group without changing existing shares

A new group can be enrolled at a new outer coordinate `alpha_h` without changing
`F`, `X`, or any existing group's shares. The new group needs:

```
y_h = F(alpha_h)
```

split across its own admins, with no individual learning `y_h`.

### 9.1 Select old helpers

Choose outer helper groups `H` with at least `T` groups, and an inner helper set
`C_g` in each group with at least `t_g` admins.

Define:

- `Lambda_g(alpha_h)` as the outer Lagrange coefficient evaluated at `alpha_h`;
- `lambda_{g,i}(0)` as the inner coefficient used to reconstruct `y_g` at zero.

Every old helper admin computes:

```
w_{g,i} = Lambda_g(alpha_h) * lambda_{g,i}(0) * s_{g,i}
```

Summing across all old helper admins gives:

```
sum_(g in H) sum_(i in C_g) w_{g,i}
  = sum_(g in H) Lambda_g(alpha_h) * y_g
  = F(alpha_h)
  = y_h
```

No old admin has to reveal `s_{g,i}` or reconstruct its group's `y_g`.

### 9.2 Re-share weighted contributions into the new group

Each old helper admin `(g,i)` creates a fresh inner dealer polynomial
`Q_{g,i,h}` of degree at most `t_h-1` with:

```
Q_{g,i,h}(0) = w_{g,i}
```

It publishes Feldman commitments and privately sends each new admin `j`:

```
q_{g,i,h,j} = Q_{g,i,h}(beta_{h,j})
```

The new group's joint inner polynomial is:

```
f_h(u) = sum_(g,i) Q_{g,i,h}(u)
```

and each new admin keeps:

```
s_{h,j} = sum_(g,i) q_{g,i,h,j}
```

Correctness follows directly:

```
f_h(0)
  = sum_(g,i) w_{g,i}
  = y_h
  = F(alpha_h)
```

and:

```
s_{h,j} = f_h(beta_{h,j})
```

The new admins now hold a normal `t_h`-of-`n_h` sharing of the new group's outer
share.

### 9.3 Verification and resulting operations

Each old dealer's constant commitment should equal its weighted authenticated
old public share:

```
Q_{g,i,h}(0) * G
  = Lambda_g(alpha_h) * lambda_{g,i}(0) * P_{g,i}
```

The new group's aggregated constant commitment must equal:

```
Y_h = sum_k (alpha_h)^k * A_k = F(alpha_h) * G
```

Every new admin verifies received evaluations against the dealer commitments
and its final share against the aggregated inner commitments.

This one construction provides:

- **group enrollment:** `N -> N+1`, with `T` and `F` unchanged;
- **whole-group repair:** recreate a fresh inner sharing for a group whose
  admins lost their shares;
- **membership replacement:** create a fresh inner polynomial rather than
  reproducing old admin shares.

Existing groups do not rotate their shares. They only accept the updated
authenticated outer configuration and public-share table.

Rebuilding a group recreates the same `y_h`; it does not revoke a previously
compromised `y_h`. That requires full outer resharing.

This is a new nested outer-enrollment protocol, not something the current flat
enrollment API can perform directly.

## 10. General nested resharing

For full rotation or configuration changes, use fresh outer and inner
polynomials with the same supergroup secret. This is the hierarchical analogue
of the Kyber-style fresh-polynomial resharing described in
`src/modules/frost_enrollment/kyber-future.md`. That document explicitly
distinguishes resharing from the current enrollment implementation.

### 10.1 Old authorized coalition

Choose old helper groups `H` and inner helper sets `C_g` sufficient to
reconstruct the old supergroup secret:

```
|H| >= T
|C_g| >= t_g
```

This time all interpolation is at zero. Each old helper admin computes:

```
w_{g,i} = Lambda_g(0) * lambda_{g,i}(0) * s_{g,i}
```

Therefore:

```
sum_(g,i) w_{g,i} = x
```

No individual admin learns `x`; each knows only its own weighted old share.

### 10.2 New configuration

Define a completely new configuration:

- new outer threshold `T'`;
- new outer groups and coordinates `alpha'_h`;
- new inner thresholds `t'_h`;
- new admin sets and coordinates `beta'_{h,j}`.

The old and new configurations may be identical for routine proactive rotation,
or completely different for membership and threshold changes.

### 10.3 Fresh nested dealer polynomials

Every old helper admin `(g,i)` generates:

1. A fresh outer dealer polynomial `F_{g,i}` of degree at most `T'-1`:

   ```
   F_{g,i}(0) = w_{g,i}
   ```

2. For every new group `h`, a fresh inner dealer polynomial `f_{g,i,h}` of
   degree at most `t'_h-1`:

   ```
   f_{g,i,h}(0) = F_{g,i}(alpha'_h)
   ```

It publishes commitments, proves possession of the constant term where
required, and privately distributes evaluations to the new admins.

The new aggregate polynomials are:

```
F'(z) = sum_(g,i) F_{g,i}(z)

f'_h(u) = sum_(g,i) f_{g,i,h}(u)
```

Each new admin sums its received evaluations:

```
s'_{h,j} = sum_(g,i) f_{g,i,h}(beta'_{h,j})
```

### 10.4 Why X is preserved

At zero:

```
F'(0)
  = sum_(g,i) F_{g,i}(0)
  = sum_(g,i) w_{g,i}
  = x
```

For every new group:

```
f'_h(0)
  = sum_(g,i) f_{g,i,h}(0)
  = sum_(g,i) F_{g,i}(alpha'_h)
  = F'(alpha'_h)
```

And for every new admin:

```
s'_{h,j} = f'_h(beta'_{h,j})
```

The new configuration therefore has:

- the same secret `x` and public key `X`;
- fresh outer coefficients and group shares;
- fresh inner coefficients and admin shares;
- potentially different groups, admins, and thresholds.

### 10.5 Required public checks and complexity

Finalization should verify at least:

```
A'_0 = X

B'_{h,0} = sum_k (alpha'_h)^k * A'_k

s'_{h,j} * G = sum_l (beta'_{h,j})^l * B'_{h,l}
```

These checks respectively establish that the supergroup key did not change,
that each new inner polynomial has the correct outer evaluation, and that every
new admin has the correct leaf share.

Each old dealer's constant commitment can additionally be checked against its
weighted old authenticated public share, preventing it from silently
substituting an unrelated constant.

If there are `K` old helper admins and `M` new admins, the simple construction
sends `O(K*M)` confidential scalar evaluations. Commitment storage before
aggregation is approximately `O(K*(T' + sum_h t'_h))`.

General nested resharing can serve as one unified mechanism for routine
rotation, group removal, membership replacement, and threshold changes. Outer
enrollment in section 9 remains useful when existing groups' shares must stay
untouched.

## 11. Security and operational requirements

### 11.1 Revocation has a hard limit

Resharing cannot revoke knowledge that an authorized coalition already obtained.
Deleting accounts or configuration entries does not erase old shares.

The security assumption for removal or proactive refresh is:

> No attacker possesses an authorized set of shares from any single epoch, and
> old shares are securely erased before epochs are combined.

If the supergroup secret itself may be known, the only safe response is a new
DKG and a new `X`.

### 11.2 Old backups and recovery data matter

Secure erasure must include:

- old encrypted share backups;
- old dealer seeds and retained polynomials;
- old recovery data;
- snapshots containing old signing state;
- any deterministic material that can recreate old shares.

ChillDKG recovery data plus a host secret can recreate the original DKG share;
see `src/modules/chilldkg/chilldkg.md`. A nested protocol with similar recovery
must define what happens to old recovery data at rotation. Indefinitely usable
old recovery paths can undermine the intended proactive-security model.

### 11.3 Configuration changes need atomic epochs

Every participant should move atomically from:

```
old descriptor hash + old epoch + old shares
```

to:

```
new descriptor hash + new epoch + new shares
```

Only after the new result is certified should old shares be erased. Signing
sessions must not span the transition. Restart with fresh nonces if the epoch
changes, and bind the descriptor hash and epoch into every signing session.

### 11.4 Authorization is separate from cryptography

Anyone who can persuade an authorized old coalition to reshare can influence the
next configuration. Every helper therefore needs to approve:

- the old and new descriptors;
- old and new thresholds;
- added and removed identities;
- the exact helper set;
- a fresh session identifier;
- the operation type: enrollment, repair, refresh, removal, or full resharing.

Threshold downgrades must be explicit, never inferred from missing participants.
Authentication of a request is not authorization to perform it.

### 11.5 Fault handling must be specified

Feldman checks detect incorrect shares, but a deployable protocol also needs
rules for:

- equivocating dealers or coordinators;
- missing participants and timeouts;
- complaints and blame;
- aborting versus excluding a dealer;
- agreement on the qualified dealer set;
- final certificates and acknowledgments.

Robust exclusion requires consensus and must not silently change the effective
policy. The existing enrollment module does not claim general malicious-secure
complaint handling or robust completion.

### 11.6 Nonce and message safety

Nested signing inherits all ordinary FROST nonce hazards and adds hierarchy and
epoch state that must be bound into the session:

- never reuse a secret nonce;
- do not restore old nonce state into a concurrent signer;
- ensure all admins authorize the same message and configuration;
- keep signer sets fixed for the duration required by the selected protocol;
- never aggregate partials from different polynomials or epochs;
- restart when participants, thresholds, or descriptors change.

## 12. Implementation assessment and recommended protocol suite

A practical design can be divided into three lifecycle mechanisms:

1. **Inner enrollment and repair.** Reuse the existing reduced FROST enrollment
   protocol for adding or repairing an admin within one group. Treat the
   group's outer public share `Y_g` as the flat enrollment group key, and bind
   the operation externally to the full nested descriptor.

2. **Outer enrollment for non-disruptive group additions and rebuilds.** Use
   weighted old admin contributions to create a fresh inner sharing of
   `F(alpha_h)`. This adds or rebuilds a whole group while leaving every
   existing group's shares untouched.

3. **General nested resharing for everything else.** Use fresh nested
   polynomials for scheduled rotation, group removal, membership replacement,
   and inner or outer threshold changes. This preserves `X` while making old
   and new epochs cryptographically incompatible.

A zero-secret refresh is an optional optimization for a fixed configuration. A
new nested DKG is required only when the actual supergroup key must change,
most importantly if `x` may be compromised.

Before implementation, the following should be specified and reviewed together:

- initial nested DKG;
- hierarchical signing and its concurrent-session security;
- outer enrollment and whole-group repair;
- general nested resharing and proactive-security assumptions;
- configuration descriptors, transcript certification, and authorization;
- Taproot tweaking, recovery, and epoch-transition behavior.

The minimum test matrix should cover every authorized and unauthorized outer
subset, every inner threshold boundary, whole-group loss, admin and group
addition, removal, threshold changes, consecutive epochs, stale recovery data,
mixed-epoch signing attempts, malicious dealers, coordinator equivocation, and
invalid final signatures. These tests establish implementation correctness;
they do not replace independent cryptographic review.
