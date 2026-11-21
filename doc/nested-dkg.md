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

This report assumes `T >= 2`. Its worked example is a 2-of-3 supergroup in which
A and B sign while C is offline; every group has a 2-of-3 inner policy.

**If A, B, and C are all required to sign, do not start with the new design.**
Run an independent ChillDKG ceremony in each group, aggregate the three group
public keys with MuSig2, and use the existing Prefractal nested signer. That
path needs no new DKG. Its limitation is that the repository's Prefractal tests
cover one FROST group plus one plain MuSig2 cosigner, not several FROST groups
in one session, so a three-group integration still needs new end-to-end tests.
The new nested DKG and hierarchical signing design is for a genuine outer
threshold such as 2-of-3, or for applications that specifically require one
related family of outer and inner Shamir shares.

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
| Rotate shares inside group `g` | Unchanged | Fresh inner polynomial for `g` | `t_g` dealers; every remaining admin must receive the update or be cut out |
| Add a new group | Unchanged | New group and inner polynomial; outer polynomial unchanged | `T` groups with their inner quorums |
| Rebuild a lost group's shares | Unchanged | Fresh inner polynomial for that group | `T` groups with their inner quorums |
| Full proactive rotation | Unchanged | Fresh outer and inner polynomials | An authorized old coalition; every remaining admin must receive a new share |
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

The desired access rule, with `T >= 2`, is:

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

### 2.1 Overlapping membership between groups

It is algebraically valid for one individual to hold roles in several groups,
but thresholds count **shares and roles**, whereas real-world security usually
depends on **distinct individuals or organizations**. Every admin role therefore
needs two identifiers:

```
role_id   = (group, admin index)
entity_id = person, device, or organization owning that role
```

For a coalition of entities `M`, define:

```
R_M(g) = the set of admin roles in group g controlled by members of M
```

The coalition can produce a supergroup signature when:

```
At least T groups g satisfy |R_M(g)| >= t_g
```

That condition, rather than the raw number of shares or host keys, determines
whether a coalition is authorized. Unique host keys alone do not establish
distinct individuals: one person can own several keys, and one person can also
reuse a key across several roles.

`entity_id` is **attested metadata, not something the cryptographic protocol can
verify**. A role owner can sign a statement binding `entity_id`, `role_id`, and
the role's host public key, but the real-world identity claim still needs an
external check. The applicable governance process—such as an out-of-band
identity check, an existing PKI, or a federation-level attestation—must certify
that mapping in the configuration descriptor.

Every guarantee in this subsection is relative to that attested mapping. For a
cross-group independence claim, group A must either verify group B's entity
labels itself or trust an attester accepted for that purpose; B's unverified
assertion is not enough. If participants accept different mappings, they can
obtain different effective security policies and must not treat the resulting
entity-level guarantee as a common configuration fact. Without an accepted
mapping, only the original role-based access structure is assured.

For example, with a 2-of-3 outer policy and a 2-of-3 inner policy in each group:

- If person P has one share in A and one in B, P can participate in both groups'
  signing sessions but cannot sign alone. P still needs another admin in each
  group, and the **same second person can fill both of those roles**.
- If P has two shares in A and one in B, P satisfies A's inner threshold alone
  and can reconstruct `y_A`, violating A's individual non-knowledge requirement.
  P still needs another B admin to reconstruct `x`.
- If P has two shares in A and two in B, P satisfies both inner thresholds and
  the outer threshold. P can reconstruct `y_A`, `y_B`, and `x`, and can sign
  alone.

Configuration approval must compute both of these values from the attested
entity map:

- **minimum signing coalition:** the fewest distinct entities that together can
  satisfy the nested access rule;
- **minimum blocking set:** the fewest distinct entities whose absence leaves
  no authorized signing coalition.

For the three-group example, the values are:

| Overlap | Fewest people who can sign | Fewest whose absence blocks signing |
| --- | --- | --- |
| None | 4 | 4 |
| P in A and B | 3 | 3 |
| P and Q each in A and B | 2 | 2 |

The values must be recomputed after every enrollment, removal, resharing, or
threshold change. They are configuration-specific security and availability
metrics, not formulas that generalize to other topologies.

Holding several roles does not create an algebraic relationship between the
corresponding shares. The issue is that the individual can pool all their roles
when reconstructing or signing.

Overlapping membership affects every protocol phase:

- **DKG dealer assumptions:** one entity acting as several dealers is not
  several independent sources of honesty or randomness. Dealer and helper
  quorums must count independent entities, not just roles.
- **Enrollment and resharing masks:** masking analysis must include collusion
  between every role belonging to one entity and the target group. Deltas
  received through two roles of one entity must be treated as known to one
  coalition member. In the worked example, the coalition condition above is the
  complete information-theoretic, honest-but-curious criterion: a coalition
  learns no leaf or group share beyond what its own shares determine exactly
  when that condition says it is unauthorized. This is stronger and more precise
  than an "at least one independent mask holder" heuristic, but it remains a
  configuration-specific check, not a general malicious-security proof.
- **Signing:** the individual creates a separate partial signature for every
  role. Each role needs its own secret nonce, nonce state, randomness, and
  signer identity. A nonce must never be reused across roles, groups, or
  sessions.
- **Host keys and recovery:** reusing one host key across roles links those
  roles and increases compromise impact. Anyone obtaining that host key and the
  corresponding recovery data may recover shares in every associated group.
  Distinct role keys reduce correlation but do not solve entity collusion.
- **Availability:** one entity going offline can take several groups below
  their thresholds simultaneously. An outer threshold may therefore provide
  much less fault tolerance than a role-counting analysis suggests.
- **Rotation and revocation:** if an entity is compromised, every role it holds
  must be included in the response. Rotating only one group may leave enough
  old shares in other groups to preserve the attacker's authority.

The recommended policy is to:

1. Encode the attested `role_id` and `entity_id` mapping in the authenticated
   configuration descriptor and in every enrollment and resharing authorization
   decision. For repair, every helper must verify that the requester is the
   entity registered for that exact `role_id`; a request naming an existing ID
   is not sufficient, because successful repair returns that role's real share.
2. Normally forbid one entity from holding multiple roles within the same
   group. If an entity holds `t_g` shares, the inner non-knowledge property is
   lost.
3. Explicitly limit cross-group overlap and compute both the minimum signing
   coalition and minimum blocking set when approving a configuration. Include
   overlap between old helpers and new recipients during enrollment and
   resharing, and recompute after every change.
4. Require entity diversity among DKG dealers, enrollment helpers, and masking
   participants, subject to the attestation limits above.
5. Require a **distinct host public key for every role across the entire nested
   DKG session**, including roles in different groups. The nested DKG is one
   session, so role keys must not be duplicated. Use independent nonce stores
   and randomness as well, and assess availability against correlated loss of
   all roles belonging to one entity. Unique role keys are necessary for the
   protocol but still do not prove distinct entities.

Overlap is not inherently invalid, and may be intentional when one operator is
trusted with several roles. It must then be treated as correlated trust and
correlated failure, not as independent redundancy.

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
Prefractal for nested signing. That construction is the recommended starting
point for an `N`-of-`N` policy, but MuSig2 does not provide a general `T`-of-`N`
outer threshold. The current Prefractal tests instantiate one FROST group and
one plain cosigner (`src/modules/prefractal/tests_impl.h`), so composing several
FROST groups remains an integration and testing task rather than a demonstrated
feature of this tree. The remainder of this report addresses the general
threshold case.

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

Use two versioned descriptors with independent hashes. A **roster/policy
descriptor** exists before DKG and authenticates:

- protocol and serialization versions;
- outer and inner thresholds, groups, coordinates, and participant roles;
- participant `role_id` and externally attested `entity_id` values;
- long-term host public keys and the attestation-reference hash;
- `config_seq`, `outer_epoch`, every group's `share_epoch_g`, and
  protocol-domain information.

A **key-state descriptor** is produced by DKG or a later transition and
authenticates:

- the exact roster/policy descriptor hash;
- the supergroup public key and outer and inner aggregate commitments;
- public-share tables or a deterministic way to derive them;
- the DKG or transition session identifier.

The transition certificate is an outer envelope and is not hashed into the
key-state descriptor. Tweak state is a per-signing-session input, not persistent
key-state configuration.

DKG messages bind the roster/policy hash, which exists before any key output.
Signing and lifecycle operations bind both hashes. `config_seq` increments on
every accepted descriptor transition, `outer_epoch` increments when the outer
polynomial is replaced, and `share_epoch_g` increments only when group `g`'s
existing inner shares are rotated or replaced. Operation-specific transition
certificates define which old helpers and new recipients must sign and
acknowledge a transition before a non-helper accepts it. A certificate proves
authorization, not uniqueness: conflicting certificates for the same
`config_seq` or from the same predecessor must be rejected or quarantined for
external consensus rather than selected by arrival order. Authentication of
these descriptors must not depend circularly on the enrollment or resharing
messages that they are intended to validate.

## 5. Initial nested joint-Feldman DKG

A trusted dealer could generate `F` and every `f_g`, but would learn the
supergroup secret and every group share. A natural dealerless alternative is for
every admin across all groups to act as a dealer. This is an algebraic design
sketch, not a reviewed wire protocol.

Each admin `d` performs the following dealer steps:

1. Choose a random outer polynomial `F_d` of degree at most `T-1`.

2. For every group `g`, choose the nonconstant coefficients of an inner
   polynomial `f_{d,g}` of degree at most `t_g-1`, and set its constant term to:

   ```
   f_{d,g}(0) = F_d(alpha_g)
   ```

3. Publish commitments to every outer coefficient and every **nonconstant**
   inner coefficient:

   ```
   A_{d,k}   = a_{d,k} * G
   B_{d,g,l} = b_{d,g,l} * G, for l >= 1
   ```

   The inner constant commitment is not transmitted.

4. Prove possession of the outer constant coefficient and bind the proof to the
   session, dealer identity, and complete configuration.

5. Privately send each admin its evaluation:

   ```
   s_{d,g,i} = f_{d,g}(beta_{g,i})
   ```

For **every dealer `d` and every group `g`**, the coordinator derives the inner
constant commitment from the outer commitments:

```
B_{d,g,0} = sum_k (alpha_g)^k * A_{d,k}
```

This is not a check performed only by the dealer, and no dealer-supplied inner
constant commitment needs to be trusted. Each recipient independently derives
both the per-dealer and aggregate commitments for its own group, and does not
compute unrelated groups' commitments. The coordinator derives all groups'
commitments for the public outputs.

On the happy path, the coordinator sums encrypted evaluations per recipient.
The recipient decrypts the sum once and verifies the resulting leaf share
against the aggregate inner public share. If that check fails, investigation
decrypts each dealer evaluation separately for the recipient's own group and
verifies it against the corresponding derived commitment vector:

```
s_{d,g,i} * G = sum_l (beta_{g,i})^l * B_{d,g,l}
```

Thus per-dealer plaintext evaluation checks belong to investigation, not the
ordinary verification path.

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

The implementation profile uses **only a signing-session tweak accumulator**.
Leaf shares and the base outer and inner commitments remain untweaked, so DKG,
enrollment, refresh, and resharing do not need a share-level tweak mechanism.
Each signing session supplies its own tweak cache and binds the ordered tweak
sequence and cache hash into `D_sign` and the confirmation certificate. Signing
multiplies the secret-share term by `g*gacc` and adds `e*g*tacc` exactly once
during outer aggregation. Every participant must use the same authenticated
session tweak cache and sequence. Different addresses may therefore use
different tweaks without a descriptor transition or share-metadata rewrite.

### 5.2 Worked A/B/C nested DKG

Use `T = 2`, outer coordinates `alpha_A = 1`, `alpha_B = 2`, and `alpha_C = 3`.
Each group has three admins with `t_g = 2`. Admin indices `0,1,2` use inner
coordinates `1,2,3`, matching the existing enrollment module's `id + 1`
convention. There are nine role-specific host key pairs, and the configuration
descriptor records the attested entity mapping and the minimum signing and
blocking sets.

The untrusted coordinator and all nine admins first agree on the complete
configuration and its hash. The DKG then proceeds as follows:

1. **Every admin deals.** For dealer `d`, choose a degree-one outer polynomial:

   ```
   F_d(z) = a_{d,0} + a_{d,1}*z
   ```

   For each `g in {A,B,C}`, choose a random scalar `b_{d,g,1}` and define:

   ```
   f_{d,g}(u) = F_d(alpha_g) + b_{d,g,1}*u
   ```

   Dealer `d` publishes `A_{d,0}`, `A_{d,1}`, and the three nonconstant inner
   commitments `B_{d,g,1}`, proves possession of `a_{d,0}`, and publishes the
   encryption nonce and encrypted evaluations for all nine recipients,
   including itself. Each recipient's evaluation is encrypted to that role's
   unique host public key.

2. **The coordinator aggregates and broadcasts.** It checks message formats,
   collects the dealer commitments and encryption nonces, sums encrypted shares
   per recipient, and broadcasts only the aggregate ciphertexts, public
   commitments, nonces, and recovery data required on the happy path. The
   coordinator retains the per-dealer ciphertext matrix for optional on-demand
   investigation; it is not broadcast or included in ordinary recovery data.
   The coordinator derives, for every dealer and group:

   ```
   B_{d,g,0} = A_{d,0} + alpha_g * A_{d,1}
   ```

   The coordinator sees commitments and ciphertexts, not plaintext leaf shares.

3. **Every recipient verifies the aggregate.** Admin `(g,i)` derives the nine
   dealers' inner constant commitments only for its own group, decrypts the
   summed ciphertext once using the sum of the dealer pads, and checks the
   resulting share against its aggregated public share:

   ```
   s_{g,i} * G = B_{g,0} + beta_{g,i} * B_{g,1}
   ```

   It keeps the decrypted `s_{g,i}`. If that aggregate check fails, the
   recipient requests an on-demand investigation message containing only its
   own per-dealer encrypted evaluations and partial public shares, then checks:

   ```
   s_{d,g,i} * G
     = B_{d,g,0} + beta_{g,i} * B_{d,g,1}
   ```

   Any invalid evaluation causes the non-robust ceremony to abort and restart
   rather than silently dropping a dealer.

4. **Everyone derives the public outputs.** For `k in {0,1}` and each group,
   compute:

   ```
   A_k     = sum_d A_{d,k}
   B_{g,1} = sum_d B_{d,g,1}
   B_{g,0} = A_0 + alpha_g * A_1
   ```

   The resulting keys and admin public shares are:

   ```
   X       = A_0
   Y_g     = B_{g,0}
   P_{g,i} = B_{g,0} + beta_{g,i} * B_{g,1}
   ```

   Each admin checks `P_{g,i} == s_{g,i} * G` and confirms that the complete
   configuration, role map, commitments, and public shares match its own view.

5. **Certify before use.** All nine admins sign the final transcript hash with
   their role-specific host keys. Everyone verifies the complete certificate
   and any required recovery acknowledgments before using `X`. Dealer
   polynomials and temporary dealing randomness are erased; each admin retains
   only its own leaf share and authorized recovery material.

At this point, each dealer knows only its own `F_d` and inner dealer
polynomials, not the aggregate `F` or any other dealer's contributions. For
example, A1 and A2 can jointly reconstruct `y_A` from their leaf shares, and A
and B can then reconstruct `x` using:

```
Lambda_A = alpha_B / (alpha_B - alpha_A)
Lambda_B = alpha_A / (alpha_A - alpha_B)

x = Lambda_A*y_A + Lambda_B*y_B
```

No single role needs to perform either reconstruction during ordinary signing.
The signing example in section 6.4 starts from exactly these DKG outputs.

## 6. Hierarchical signing

The nested signing equation is Prefractal's equation with the outer MuSig2
key-aggregation coefficient `a` replaced by the outer FROST interpolation
coefficient `Lambda_g`. Compare `doc/prefractal.md`:

```
z_{g,i} =
    r_{g,i}
  + e * gamma * Lambda_g * lambda_{g,i} * s_{g,i}
```

This similarity supplies a useful design precedent, not a security proof for a
FROST-in-FROST construction.

`Y_g` and the inner shares also form a valid standalone stock FROST key.
Standalone signing under `Y_g` is **forbidden as part of this protocol**. It
produces a signature with an inner nonce and challenge, not an outer partial.
The nested key material must not be reused for independent group signatures
unless the application explicitly authorizes that separate policy and accepts
the additional security and lifecycle implications.

The following subsections offer two nonce-binding choices. Option A is specified
in more detail because it gives a straightforward global design with explicit
transcript agreement. Option B is a Prefractal-style alternative that can hide
inner signer sets from other groups, but its proposed reuse of stock outer
FROST is currently only an untested and unproven inference.

### 6.1 Common session state

For either option, select:

- an outer signer set `S` with at least `T` groups;
- an inner signer set `C_g` in every selected group with at least `t_g` admins;
- one 32-byte message and one fresh signing-session identifier;
- one authenticated configuration descriptor and epoch.

The canonical signer descriptor `D_sign` commits to the protocol version,
session identifier, `X`, RPD and KSD hashes, `config_seq`, `outer_epoch`, the
complete per-group `share_epoch_g` vector, `S`, every `C_g`, every signer's
identifiers and coordinates, and the ordered session tweak sequence and cache
hash. Before revealing a nonce, every admin independently recomputes the final
session key `Q`, tweak accumulators, and cache hash from the installed `X` and
tweak sequence, and validates every descriptor hash, counter, epoch, role, and
signer-set ordering rule against its installed state. The same outer and inner
signer sets must be used in the nonce round and the signing round. If anyone
leaves or any parameter changes, abort and restart with fresh nonces; do not
sign with a proper subset of the nonce set.

The formulas below assume no unapplied public tweak. `X` is the full current
threshold point and `xonly(X)` is its BIP340 encoding. Define:

```
gamma = 1  if X has even Y
gamma = -1 if X has odd Y
```

There is no separate parity normalization of `Y_g`: it is an inner public share,
not the final BIP340 key.

### 6.2 Option A: one global binding value

Every admin generates two fresh secret nonce scalars and their public points:

```
(k^1_{g,i}, k^2_{g,i})
(R^1_{g,i}, R^2_{g,i}) = (k^1_{g,i}*G, k^2_{g,i}*G)
```

Secret nonces must never be reused, copied into a concurrent signer, or restored
from an old snapshot.

#### Round 1: publish and aggregate nonces

1. Every selected admin sends its identity and public nonce pair to its group
   coordinator over an authenticated channel.

2. Each group coordinator rejects duplicate or out-of-set identities and
   malformed or infinity individual nonce components. It computes, for
   `c in {1,2}`:

   ```
   R^c_g = sum_(i in C_g) R^c_{g,i}
   ```

3. The outer coordinator checks the outer signer set and computes:

   ```
   R^c = sum_(g in S) R^c_g
   ```

4. Every admin receives the complete canonical nonce transcript, not merely a
   coordinator-supplied aggregate. It contains every selected `(g,i)` and its
   public nonce pair. Each admin verifies that its own contribution is present
   and unchanged, then independently recomputes every `R^c_g` and `R^c`.
   Publishing full inner signer sets to all groups is an explicit privacy cost
   of option A.

Aggregate nonce components may be infinity and must use an extended encoding
that represents it. Individual components may not be infinity.

#### Confirmation round: certify the transcript

Before any admin reveals a partial signature, every selected admin computes:

```
confirmation_hash = H_"NestedFROST/session_confirmation"(
                        ser(D_sign)
                      || H(canonical_nonce_transcript)
                      || H(message)
                    )
```

Each admin signs `confirmation_hash` with its long-term host key. Each group
coordinator collects exactly one confirmation from every expected member of
`C_g` and forwards the signatures to the outer coordinator. The outer
coordinator requires confirmations from every selected admin in every `C_g`,
then broadcasts the complete certificate.

Every admin independently verifies the complete certificate against the
expected host public keys and its own `D_sign`, nonce transcript, and message.
A missing, duplicate, invalid, replayed, or different confirmation causes an
abort; all nonces for that attempt are discarded. Version 1 makes this explicit
communication round mandatory between the nonce-contribution round and the
partial-signature round; there is no consensus exemption.

Secret nonce state is volatile and is never serialized, copied, backed up, or
restored. A state produces at most one confirmation, and a partial is released
only under the hash the admin recomputed and signed itself after validating the
complete certificate. Timeouts, aborts, restarts, installed transitions, and
retry requests erase the state. A new attempt needs a new session identifier
and fresh nonces from every admin. Identical public nonces, confirmations, and
partials may be retransmitted, but a partial may never be recomputed.

#### Contribution round 2: bind, challenge, and sign

Every admin and both coordinator levels independently compute the same binding
value. One concrete preimage is:

```
b = H_"NestedFROST/noncecoef"(
        ser(D_sign)
      || ser(canonical_nonce_transcript)
      || xonly(X)
      || message
    )
```

Thus `b` covers the full nested signer set, configuration, epoch, session,
individual public nonces, supergroup key, and message. It is not accepted from a
coordinator. The message may arrive only in round 2, but no signer may reuse the
nonce transcript with another message.

Compute the effective aggregate nonce:

```
E = R^1 + b * R^2
```

If `E` is infinity, replace it with `G`, following the BIP445 aggregate-nonce
rule. Define:

```
rho = 1  if E has even Y
rho = -1 if E has odd Y
```

and the BIP340 challenge:

```
e = H_"BIP0340/challenge"(xonly(E) || xonly(X) || message)
```

Abort and restart if `b == 0` or `e == 0`.

The outer coordinator publishes the canonical outer signer set; every group
independently derives its outer coefficient `Lambda_g` over `S`. Every member
independently derives its inner coefficient `lambda_{g,i}` over `C_g`. Each
member's effective secret nonce is:

```
r_{g,i} = rho * (k^1_{g,i} + b * k^2_{g,i})
```

The member then computes:

```
z_{g,i} =
    r_{g,i}
  + e * gamma * Lambda_g * lambda_{g,i} * s_{g,i}
```

Each secret nonce is consumed exactly once, including on a failed signing
attempt, and is erased before the partial leaves the signer.

#### Group verification and aggregation

Before aggregation, the group coordinator verifies every member partial against
that member's authenticated public share and public nonce:

```
z_{g,i} * G
  = rho * (R^1_{g,i} + b * R^2_{g,i})
  + e * gamma * Lambda_g * lambda_{g,i} * P_{g,i}
```

It rejects an invalid partial rather than trying to aggregate it. It then
computes:

```
z_g = sum_(i in C_g) z_{g,i}
```

The resulting group partial and group public nonce satisfy:

```
z_g * G
  = rho * (R^1_g + b * R^2_g)
  + e * gamma * Lambda_g * Y_g
```

The outer coordinator runs this group-level verification for every `g in S`.
It does not need to learn any inner secret share.

#### Outer aggregation and final verification

With no unapplied tweak, the outer coordinator computes:

```
z = sum_(g in S) z_g
```

The scalar equation is:

```
z = rho * (sum_(g,i) (k^1_{g,i} + b*k^2_{g,i}))
  + e * gamma * x
```

and the corresponding public equation is:

```
z * G = rho * E + e * gamma * X
```

The final signature is:

```
(R_x, z) = (xonly(E), z)
```

The outer coordinator must verify it as an ordinary BIP340 signature against
`xonly(X)` before accepting it. A successful sum of partials is not itself proof
that the final signature is valid.

### 6.3 Option B: per-group Prefractal-style binding

To avoid revealing each group's inner signer set to the other groups, group `g`
uses a group-local descriptor containing the protocol version, signing-session
identifier, RPD and KSD hashes, `config_seq`, `outer_epoch`, its own
`share_epoch_g`, the ordered session tweak sequence and cache hash, outer signer
set `S`, its own `C_g`, and `Y_g`. Unlike `D_sign`, it does not contain other
groups' inner signer sets. The group derives:

```
b_g = H_"NestedFROST/groupcoef"(
          ser(D_group,g) || ser(R^1_g || R^2_g)
      )
```

The epochs, descriptors, and session tweak state are therefore bound into `b_g`,
not merely the inner signer set and nonce. The group exports the
ordinary-looking public nonce pair:

```
(R^1_g, b_g * R^2_g)
```

The outer layer computes its coefficient over a similarly bound transcript:

```
b_outer = H_"NestedFROST/outercoef"(
              protocol_version || signing_session_id
            || RPD_hash || KSD_hash || config_seq || outer_epoch
            || per_group_share_epochs || session_tweak_cache_hash
            || ser(S) || ser(exported_aggregate_nonce)
            || xonly(X) || message
          )
```

A member signs with:

```
z_{g,i} =
    rho * (k^1_{g,i} + b_g*b_outer*k^2_{g,i})
  + e * gamma * Lambda_g * lambda_{g,i} * s_{g,i}
```

This is the Prefractal construction with `b_frost`, `b_musig`, and `a` replaced
by `b_g`, `b_outer`, and `Lambda_g`, respectively. The outer binding coefficient
commits to the message even if the inner coefficient does not.

Because the exported group nonce already contains `b_g`, the group partial has
the shape of an outer FROST partial under public share `Y_g`. This suggests that
stock BIP445 outer nonce aggregation, session setup, partial verification, and
final aggregation **might** be reusable with virtual group participants.
That inference is untested and unproven. This repository's Prefractal module
implements a MuSig2 outer layer, not this FROST-in-FROST variant. An unmodified
BIP445 binding preimage also does not include the extra session, configuration,
and epoch fields above, so those must either be bound by an analyzed outer
protocol or added in a specified variant. Infinity handling, full-point group
shares, signer-set agreement, concurrent sessions, and the unforgeability proof
all require separate analysis.

### 6.4 Worked A/B/C example: 2-of-3 groups, 2-of-3 admins

Assume outer coordinates `alpha_A`, `alpha_B`, and `alpha_C`, with `T = 2`, and
three admins per group with `t_A = t_B = t_C = 2`. After the nested DKG, every
admin has only its own `s_{g,i}`, while everyone has authenticated `X`, `Y_g`,
`P_{g,i}`, and the commitment polynomials.

For this session, choose:

```
S   = {A, B}                  C is offline
C_A = {A1, A2}
C_B = {B1, B3}
```

The outer coefficients at zero are:

```
Lambda_A = alpha_B / (alpha_B - alpha_A)
Lambda_B = alpha_A / (alpha_A - alpha_B)
```

The signing flow using option A is:

1. A1 and A2 generate nonce pairs; B1 and B3 generate independent nonce pairs.
   C and the third admins in A and B do not contribute.

2. A's coordinator forms `R^1_A` and `R^2_A`; B's coordinator forms `R^1_B` and
   `R^2_B`. The outer coordinator forms `R^1 = R^1_A + R^1_B` and
   `R^2 = R^2_A + R^2_B`.

3. All four admins receive and verify the full nonce transcript. Each signs the
   same `confirmation_hash`, and each verifies the complete four-signer
   confirmation certificate before continuing.

4. All four admins compute the same `b`, `E`, `rho`, and `e`. A's admins compute
   `Lambda_A` and their inner coefficients over `{A1,A2}`; B's admins compute
   `Lambda_B` and their inner coefficients over `{B1,B3}`.

5. Each admin signs with its own leaf share. A's coordinator verifies A1's and
   A2's partials and sums them into `z_A`; B's coordinator does the same to get
   `z_B`.

6. The outer coordinator verifies:

   ```
   z_A * G = rho*(R^1_A + b*R^2_A) + e*gamma*Lambda_A*Y_A
   z_B * G = rho*(R^1_B + b*R^2_B) + e*gamma*Lambda_B*Y_B
   ```

7. It computes `z = z_A + z_B`, forms `(xonly(E), z)`, and performs ordinary
   BIP340 verification against `xonly(X)`.

Only A and B are needed because `Lambda_A*y_A + Lambda_B*y_B = x`. A alone
cannot produce the signature. One admin from either group cannot produce that
group's partial. C cannot join later by adding a partial to this session: the
outer signer set, coefficients, nonce transcript, binding value, and challenge
would all change, so a new session is required.

### 6.5 Tweaks and why completed inner signatures do not aggregate

For the selected accumulator-only tweak mechanism, replace `gamma` with the
session cache's `g*gacc` and add `e*g*tacc` exactly once during final
aggregation. Every participant must use the same authenticated session cache and
tweak sequence, bound into `D_sign` and the confirmation certificate. No
share-level tweak or persistent descriptor transition is applied during DKG,
enrollment, refresh, or resharing. This is a design requirement, not an
implemented nested tweak API.

A completed inner FROST signature uses `Y_g`, an inner challenge, and no outer
`Lambda_g`. It cannot be fed into outer aggregation as a group partial. The
custom nested signer must instead create scalar partials with the common outer
challenge and the product of outer and inner interpolation weights.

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

The existing API fixes inner coordinates to `id + 1` and expects contiguous IDs
`0..n_g-1`. Direct reuse therefore requires the nested configuration to adopt
that convention for its inner `beta_{g,i}` coordinates. Arbitrary coordinates
from section 2 require new enrollment arithmetic rather than just a new driver.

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
existing flat parameters hash knows only the inner group supplied to it. The
external hook is `session_id32`: the target generates a fresh value for exactly
one request, and every helper authenticates that value together with a signed
request containing the full nested descriptor, target host key, operation, and
helper set. Reusing a session identifier or treating the identifier itself as
authorization is not sufficient.

### 7.2 Repair is not rotation or revocation

Repair evaluates the same polynomial at an existing coordinate and reproduces
the original secret share byte for byte. The repository explicitly states this
at `src/modules/frost_enrollment/frost_enrollment.md`.

Therefore:

- repair is appropriate for accidental loss;
- repair does not revoke a copied or stolen share;
- enrollment does not remove admins or change `t_g`;
- a fresh replacement share requires inner resharing.

Repair is also a direct way to acquire a second role if authorization is weak:
any requester who convinces `t_g` helpers to repair an existing ID receives that
admin's real secret share. Every helper must therefore verify both the signed
request and that the requester is the attested entity registered for that
`role_id`. A role transfer or replacement device needs an explicitly authorized
recovery or resharing operation, not an unexamined repair request.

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

Every admin in the fixed current roster must receive and apply the update:

```
s'_{g,i} = s_{g,i} + Delta_f_g(beta_{g,i})
```

The `t_g` dealers are the refresh quorum, not the complete set of resulting
shareholders. A missing or unacknowledged roster admin aborts activation rather
than creating a hole in the contiguous IDs. Group-local refresh therefore cannot
remove an admin; removal requires general resharing with a new contiguous
roster. The outer polynomial, outer group share, and `X` remain unchanged. Only
the inner coefficients and admin shares change.

### 8.2 Full nested zero-secret refresh

Full nested zero-refresh is a separate optional optimization, not a
specialization of weighted general resharing. Its transition certificate
requires an authorized old outer/inner dealer coalition and acknowledgment from
every remaining admin.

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
Every remaining admin in every refreshed group must receive the update; an
admin left with only its pre-refresh share is not part of the new epoch.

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

The old helpers must mask their weighted contributions **before** dealing them
to the new group. Dealing every helper's weighted share directly would let any
`t_h` new admins interpolate each dealer polynomial separately, recover every
helper's old leaf share, and use those old shares to reconstruct `x`. The
masking step below prevents that privilege escalation.

### 9.1 Select old helpers and compute weighted shares

Choose outer helper groups `H` with at least `T` groups, and an inner helper set
`C_g` in each group with at least `t_g` admins. Let `U` be the set of all old
helper admins across those groups.

For each helper `u = (g,i) in U`, define its public combined weight and private
weighted share:

```
W_u = Lambda_g(alpha_h) * lambda_{g,i}(0)
w_u = W_u * s_{g,i}
```

Here `Lambda_g(alpha_h)` is evaluated at the new group coordinate, while
`lambda_{g,i}(0)` reconstructs the old group share at zero. Then:

```
sum_(u in U) w_u
  = sum_(g in H) Lambda_g(alpha_h) * y_g
  = F(alpha_h)
  = y_h
```

No old admin has to reveal `s_{g,i}` or reconstruct its group's `y_g`.

### 9.2 Mask weighted shares inside the old helper set

Each old helper `u` additively splits `w_u` into contributions destined for the
old helpers, using the same confidential authenticated delta exchange as the
reduced enrollment protocol in section 7:

```
w_u = sum_(v in U) delta_{v,u}
```

Helper `u` privately sends `delta_{v,u}` to helper `v` and publishes the point
commitment:

```
D_{v,u} = delta_{v,u} * G
```

The recipient verifies that the received scalar matches this commitment. The
reduced triangular exchange has structurally omitted entries, but the same
equation holds over the entries that exist.

For every source helper `u`, everyone publicly verifies:

```
sum_(v in U) D_{v,u} = W_u * P_{g,i}
```

This binds the additive row to the helper's authenticated old public share
without revealing `w_u`.

Each old helper `v` then computes only its masked column sum:

```
sigma_v = sum_(u in U) delta_{v,u}
```

Consequently:

```
sum_(v in U) sigma_v = sum_(u in U) w_u = y_h
```

The deltas never leave the old helper set. In particular, they are not sent to
any member of the new group.

### 9.3 Deal masked sums, not original weighted shares

Each old helper `v` creates a fresh inner dealer polynomial `Q_{v,h}` of degree
at most `t_h-1`, where `t_h >= 2`, with:

```
Q_{v,h}(0) = sigma_v
```

It publishes the polynomial commitments and privately sends each new admin `j`:

```
q_{v,h,j} = Q_{v,h}(beta_{h,j})
```

The constant commitment must satisfy the publicly computable relation:

```
Q_{v,h}(0) * G = sum_(u in U) D_{v,u}
```

This replaces the incorrect direct check against `W_u * P_{g,i}`: the dealer's
constant is now a masked column sum, not one helper's original weighted share.

The new group's joint inner polynomial is:

```
f_h(u) = sum_(v in U) Q_{v,h}(u)
```

and each new admin keeps:

```
s_{h,j} = sum_(v in U) q_{v,h,j}
```

Correctness follows directly:

```
f_h(0)
  = sum_(v in U) sigma_v
  = y_h
  = F(alpha_h)
```

and:

```
s_{h,j} = f_h(beta_{h,j})
```

The new group's aggregated constant commitment must also equal:

```
Y_h = sum_k (alpha_h)^k * A_k = F(alpha_h) * G
```

Every new admin verifies received evaluations against the dealer commitments
and its final share against the aggregated inner commitments.

### 9.4 Why the new group cannot recover old leaf shares

Any `t_h` admins of the new group can interpolate every `Q_{v,h}` and recover
each `sigma_v`. This is acceptable: those values sum to `y_h`, which is exactly
the group share they are authorized to obtain jointly.

They still cannot separate any `sigma_v` into the deltas `delta_{v,u}`, and
therefore cannot recover an individual `w_u` or old leaf share `s_{g,i}`. The
public delta commitments reveal only curve points, not their discrete logs.
The new group obtains `y_h` without obtaining the old helpers' shares or `x`.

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
enrollment API can perform directly. Its masking privacy, malicious-dealer
handling, and final transcript agreement require independent review.

## 10. General nested resharing

For full rotation or configuration changes, use fresh outer and inner
polynomials with the same supergroup secret. This is the hierarchical analogue
of the Kyber-style fresh-polynomial resharing described in
`src/modules/frost_enrollment/kyber-future.md`. That document explicitly
distinguishes resharing from the current enrollment implementation.

The old helpers again mask their weighted shares before dealing. Without that
step, any authorized **new** coalition could recover every old dealer's
weighted old share. For `T' >= 2`, that coalition is already authorized to
recover `x`, so this is not an outer-threshold privilege escalation. It can
nevertheless expose old leaf shares and any authority attached to them. Masking
avoids that unnecessary disclosure and keeps the protocol suitable for the
standalone-group-signing restriction in section 6.

### 10.1 Old authorized coalition

Choose old helper groups `H` and inner helper sets `C_g` sufficient to
reconstruct the old supergroup secret:

```
|H| >= T
|C_g| >= t_g
```

Let `U` be the set of all old helper admins. All interpolation is at zero. For
each `u = (g,i) in U`, define:

```
W_u = Lambda_g(0) * lambda_{g,i}(0)
w_u = W_u * s_{g,i}
```

Therefore:

```
sum_(u in U) w_u = x
```

No individual admin learns `x`; each knows only its own weighted old share.

### 10.2 Mask the old weighted shares

Exactly as in section 9.2, every old helper `u` splits:

```
w_u = sum_(v in U) delta_{v,u}
```

and privately distributes the deltas within `U`, with public point commitments:

```
D_{v,u} = delta_{v,u} * G
```

Everyone verifies each received scalar against its commitment and verifies each
row against the authenticated old public share:

```
sum_(v in U) D_{v,u} = W_u * P_{g,i}
```

Each old helper `v` computes:

```
sigma_v = sum_(u in U) delta_{v,u}
```

so:

```
sum_(v in U) sigma_v = x
```

The new participants receive no deltas.

### 10.3 New configuration

Define a completely new configuration:

- new outer threshold `T' >= 2`;
- new outer groups and coordinates `alpha'_h`;
- new inner thresholds `t'_h >= 2`;
- new admin sets and coordinates `beta'_{h,j}`.

The old and new configurations may be identical for routine proactive rotation,
or completely different for membership and threshold changes.

### 10.4 Fresh nested dealer polynomials

Every old helper `v` generates:

1. A fresh outer dealer polynomial `F_v` of degree at most `T'-1`:

   ```
   F_v(0) = sigma_v
   ```

2. For every new group `h`, a fresh inner dealer polynomial `f_{v,h}` of degree
   at most `t'_h-1`:

   ```
   f_{v,h}(0) = F_v(alpha'_h)
   ```

It publishes commitments and privately distributes evaluations to the new
admins. Its outer constant commitment is checked against the public delta
commitments:

```
F_v(0) * G = sum_(u in U) D_{v,u}
```

The new aggregate polynomials are:

```
F'(z) = sum_(v in U) F_v(z)

f'_h(u) = sum_(v in U) f_{v,h}(u)
```

Each new admin sums its received evaluations:

```
s'_{h,j} = sum_(v in U) f_{v,h}(beta'_{h,j})
```

### 10.5 Why X is preserved and old shares stay hidden

At zero:

```
F'(0)
  = sum_(v in U) F_v(0)
  = sum_(v in U) sigma_v
  = x
```

For every new group:

```
f'_h(0)
  = sum_(v in U) f_{v,h}(0)
  = sum_(v in U) F_v(alpha'_h)
  = F'(alpha'_h)
```

And for every new admin:

```
s'_{h,j} = f'_h(beta'_{h,j})
```

A new authorized coalition can recover each `sigma_v` and their sum `x`, which
it is already authorized to recover. It cannot isolate an original `w_u` or old
leaf share without the deltas held by the old helper set.

The new configuration therefore has:

- the same secret `x` and public key `X`;
- fresh outer coefficients and group shares;
- fresh inner coefficients and admin shares;
- potentially different groups, admins, and thresholds;
- no unnecessary disclosure of the old helpers' individual leaf shares.

### 10.6 Required public checks and complexity

Finalization should verify at least:

```
A'_0 = X

B'_{h,0} = sum_k (alpha'_h)^k * A'_k

s'_{h,j} * G = sum_l (beta'_{h,j})^l * B'_{h,l}
```

These checks respectively establish that the supergroup key did not change,
that each new inner polynomial has the correct outer evaluation, and that every
new admin has the correct leaf share.

If there are `K` old helper admins and `M` new admins, the simple construction
sends `O(K*M)` confidential scalar evaluations. The old-helper masking adds
`O(K^2)` confidential deltas and point commitments; a triangular exchange
reduces the message count by roughly half. Commitment storage for the fresh
nested polynomials is approximately `O(K*(T' + sum_h t'_h))` before aggregation.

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

Opaque shares therefore carry RPD/KSD hashes, `config_seq`, `outer_epoch`, and
the owning group's `share_epoch_g`. A restored scalar may be rebound to current
metadata only after authenticating the registered host key and verifying the
scalar against the expected public share in the current key-state descriptor.
If it no longer matches, rebinding fails and new recovery material is required.
Every share-creating operation—not just initial DKG—must issue an authenticated
RecoveryPackage containing the encrypted opaque share, expected public share,
role, descriptor hashes, operation, and version metadata. Per-group epochs
identify which group's packages are stale, while `outer_epoch` identifies full
outer replacements.

### 11.3 Configuration changes need atomic epochs

Every participant should move atomically from:

```
old RPD/KSD hashes + old version metadata + old shares
```

to:

```
new RPD/KSD hashes + new version metadata + new or rebound shares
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

The experimental `confederation` module implements the nested joint-Feldman DKG,
Option A signing, inner enrollment and repair, group-local refresh, full-masked
outer enrollment, and general nested resharing described here. Its public
one-process API covers DKG and signing; lifecycle round steps remain internal
and have a separate internal example target. Operation 7 full nested zero-secret
refresh and triangular masking remain unimplemented. The exact API, examples,
verification coverage, and release-blocking review limitations are documented
in `src/modules/confederation/confederation.md` and
`src/modules/confederation/security.md`.

A practical design can be divided into three lifecycle mechanisms:

1. **Inner enrollment and repair.** Reuse the existing reduced FROST enrollment
   protocol for adding or repairing an admin within one group. Treat the
   group's outer public share `Y_g` as the flat enrollment group key, and bind
   the operation externally to the full nested descriptor.

2. **Outer enrollment for non-disruptive group additions and rebuilds.** Mask
   weighted old admin contributions inside the old helper set, then deal the
   masked column sums into a fresh inner sharing of `F(alpha_h)`. This adds or
   rebuilds a whole group while leaving every existing group's shares untouched
   and without exposing old leaf shares to the new group.

3. **General nested resharing for everything else.** Use fresh nested
   polynomials for scheduled rotation, group removal, membership replacement,
   and inner or outer threshold changes. This preserves `X` while making old
   and new epochs cryptographically incompatible.

Group-local zero-secret refresh is part of the core lifecycle and operates on a
fixed roster. Full nested zero-secret refresh is a separately certified optional
optimization; general nested resharing already provides fixed-configuration
rotation. A new nested DKG is required only when the actual supergroup key must
change, most importantly if `x` may be compromised.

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
invalid final signatures. It should include explicit regressions proving that:

- a new group's inner quorum cannot recover any old helper's leaf share during
  outer enrollment or full resharing, including cases where one entity owns
  several old-helper or new-recipient roles;
- overlapping-membership tests enumerate role coalitions under the attested
  entity map and verify the minimum signing and blocking sets. These tests check
  coalition arithmetic; they cannot prove that the real-world entity labels are
  accurate;
- group and outer coordinators reject invalid member and group partials;
- changing any nonce, signer, message, or epoch changes the session and prevents
  mixed-session aggregation;
- a 2-of-3 A-and-B session verifies while A alone, C alone, or one admin per
  group cannot produce a valid supergroup signature;
- an all-of-three reference integration works with several Prefractal groups,
  rather than only one group plus a plain cosigner.

These tests establish implementation correctness; they do not replace
independent cryptographic review.
