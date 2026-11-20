# Confederation protocol, version 1 candidate

**Status: M0 candidate specification. NOT INDEPENDENTLY REVIEWED.** This document
is the implementable profile of `doc/nested-dkg.md`. It is not a security proof,
a production specification, or a claim of audit. Version 1 is limited to Option
A signing, full additive masking, and abort-and-restart setup. Option B,
triangular masking, robust dealer exclusion, and full nested zero-secret refresh
are outside the core version 1 profile.

## 1. Scope and conventions

A confederation has `N` groups and an outer `T`-of-`N` policy, with `T >= 2`.
Group `g` has `n_g` roles and a `t_g`-of-`n_g` inner policy, with `t_g >= 2`.
An authorized signing set contains at least `T` groups, each contributing at
least `t_g` roles.

The implementation limits are:

- at most 128 roles across the confederation;
- at most 64 groups;
- `2 <= T <= N` and `2 <= t_g <= n_g` for every group;
- at most `T + sum_g(t_g - 1)` aggregate coefficient commitments;
- a fresh 32-byte session identifier for every protocol operation.

Group IDs are contiguous `0..N-1`, with outer coordinate `alpha_g = group_id + 1`.
Admin IDs are contiguous `0..n_g-1`, with inner coordinate `beta_{g,i} = i + 1`.
A `role_id` is the pair `(group_id, admin_id)`. A flattened `role_index` is used
only for canonical array ordering and is computed by concatenating roles in
ascending group and admin order.

All scalar arithmetic is modulo the secp256k1 order `q`. `G` is the secp256k1
generator. The point at infinity is serialized as 33 zero bytes only where an
extended point encoding is explicitly allowed. Compressed nonzero public keys
use the normal 33-byte encoding. All integers are unsigned big-endian.

## 2. Canonical encodings and hash domains

### 2.1 Primitive encodings

- `u8`: one byte.
- `u32`: four bytes.
- `u64`: eight bytes.
- `scalar32`: 32 bytes, required to be in `[1, q-1]` for secret scalars and
  allowed to be zero only where explicitly stated.
- `hash32`: 32 bytes.
- `point33`: 33-byte compressed non-infinity curve point.
- `point_ext33`: `point33` or 33 zero bytes for infinity.
- `bytes32`: 32 bytes, interpretation determined by the field.
- `absent_hash32`: 32 zero bytes, used only for an absent predecessor.

Variable arrays are encoded as `u32 count` followed by exactly `count` elements.
No implicit terminator, padding, duplicate record, or trailing byte is allowed.
Every parser must check length arithmetic before allocating or reading.

`ser(X)` means the canonical encoding of `X`. `TH(tag, msg)` is SHA256 with the
BIP340 tagged-hash construction:

```
TH(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)
```

Every protocol tag begins with `Confederation/`. Tags are protocol-versioned by
the descriptor version fields; no tag from ChillDKG, BIP445, Prefractal, or
FROST enrollment is reused for confederation messages.

### 2.2 Required hash domains

Version 1 uses these domains:

```text
Confederation/rpd
Confederation/ksd
Confederation/transition
Confederation/transition/authorize
Confederation/transition/acknowledge
Confederation/dkg/pop
Confederation/dkg/transcript
Confederation/dkg/investigation
Confederation/sign/noncecoef
Confederation/sign/confirmation
Confederation/sign/tweak_cache
Confederation/enroll/params
Confederation/outer-enroll/params
Confederation/reshare/params
Confederation/<operation>/pad
Confederation/<operation>/self_pad
Confederation/recovery/kdf
Confederation/recovery/stream
Confederation/recovery/mac
```

`<operation>` is one of `dkg`, `outer-enroll-delta`, `outer-enroll-deal`,
`refresh`, `reshare-delta`, or `reshare-deal`.

Transition operation codes are: `dkg = 0`, `admin-enroll = 1`,
`admin-repair = 2`, `group-refresh = 3`, `outer-enroll = 4`,
`outer-rebuild = 5`, `reshare = 6`, and `full-refresh = 7`. Pad operation codes
are: `dkg = 0`, `outer-enroll-delta = 10`, `outer-enroll-deal = 11`,
`refresh = 12`, `reshare-delta = 13`, and `reshare-deal = 14`. All are encoded
with `u32`.

## 3. Roster and key state

### 3.1 RosterPolicyDescriptor

An RPD contains, in this order:

1. four ASCII bytes `CRPD`;
2. `u32 descriptor_version`;
3. `u64 config_seq`;
4. `u64 outer_epoch`;
5. `absent_hash32 previous_rpd_hash`, or the previous RPD hash;
6. `u32 outer_threshold T`;
7. `u32 group_count N`;
8. `hash32 attestation_ref`;
9. `N` group records in ascending `group_id` order.

A group record contains:

1. `u32 group_id`;
2. `u64 share_epoch_g`;
3. `u32 inner_threshold t_g`;
4. `u32 role_count n_g`;
5. `n_g` role records in ascending `admin_id` order.

A role record contains:

1. `u32 admin_id`;
2. `bytes32 entity_id`;
3. `point33 host_pubkey`.

`entity_id` is externally attested metadata. It is not a cryptographic proof of
personhood or independence. `attestation_ref` identifies the application policy
or attestation bundle used to interpret it.

The RPD hash is:

```
RPD_hash = TH("Confederation/rpd", ser(RPD))
```

RPD validation rejects duplicate host public keys anywhere in the RPD, duplicate
IDs, noncanonical order, invalid thresholds, invalid points, missing roles, or
arithmetic overflow.

### 3.2 KeyStateDescriptor

A KSD contains:

1. four ASCII bytes `CKSD`;
2. `u32 descriptor_version`;
3. `hash32 rpd_hash`;
4. `hash32 operation_session_id`;
5. `point33 base_supergroup_pubkey X`;
6. `u32 outer_coefficient_count T`, followed by `T` outer commitments `A_k`;
7. `N` inner commitment vectors, in RPD group order;
8. one public share `P_{g,i}` for every role in flattened role order.

Each inner commitment vector contains `t_g` points `B_{g,l}`. It satisfies:

```
B_{g,0} = sum_(k=0..T-1) (alpha_g)^k * A_k
P_{g,i} = sum_(l=0..t_g-1) (beta_{g,i})^l * B_{g,l}
```

The KSD hash is:

```
KSD_hash = TH("Confederation/ksd", ser(KSD))
```

A KSD contains no transition-certificate hash and no tweak state. The
transition certificate is an outer envelope. A per-session tweak cache is not
long-lived key state.

## 4. Versions and transition certificates

### 4.1 Version semantics

Initial DKG starts with:

```
config_seq = 1
outer_epoch = 1
share_epoch_g = 1 for every group
```

The values have different meanings:

- `config_seq` increments on every accepted roster, policy, public-share, or
  group-membership transition.
- `outer_epoch` increments when the outer polynomial is replaced.
- `share_epoch_g` increments when group `g`'s existing inner shares are rotated
  or replaced. Adding a group initializes its value to 1 and does not increment
  other groups' values. Rebuilding a group increments its value.

A genesis certificate has zero old counters and old hashes, an empty old epoch
vector, and new counters equal to 1. Its new RPD has an absent predecessor hash
and every group share epoch equal to 1.

Admin repair does not install a descriptor and changes no version. A signing
session tweak changes no version.

### 4.2 TransitionCertificate

A transition certificate contains:

1. four ASCII bytes `CTRN`;
2. `u32 protocol_version`;
3. `u32 operation`;
4. old RPD and KSD hashes, or `absent_hash32` for initial DKG;
5. new RPD and KSD hashes;
6. old and new `config_seq` and `outer_epoch`;
7. old and new per-group epoch vectors, each containing every group ID in its
   corresponding RPD in ascending order and its `share_epoch_g` value;
8. `hash32 operation_session_id`, fresh for this operation and, for every
   operation that installs a successor, equal to the new KSD's operation
   session identifier. Admin repair installs no KSD, so its independent repair
   session identifier need not match the unchanged KSD;
9. `hash32 transcript_hash`;
10. `hash32 attestation_ref`;
11. ordered helper and recipient role arrays;
12. one host signature per required signer and acknowledgment.

The operation code is one of `dkg`, `admin-enroll`, `admin-repair`,
`group-refresh`, `outer-enroll`, `outer-rebuild`, `reshare`, or `full-refresh`.

The certificate hash is computed over the **unsigned certificate envelope**:
the complete certificate with `signature_count = 0`, no signature records, and
`transcript_hash = absent_hash32`. The zero transcript-hash field prevents a
self-reference when the computed hash is later stored in the certificate:

```
transition_hash = TH("Confederation/transition", ser(unsigned_certificate))
```

Helper and recipient evidence use distinct purpose- and role-bound messages:

```
authorization_hash = TH("Confederation/transition/authorize",
                        transition_hash || role_id)
acknowledgment_hash = TH("Confederation/transition/acknowledge",
                         transition_hash || role_id)
```

Helpers sign `authorization_hash`; recipients sign `acknowledgment_hash` with
BIP340 Schnorr signatures. A role appearing in both arrays must provide both
signatures, so its authorization cannot double as proof that it verified and
stored its new share. Signature records and the stored transcript hash are
verified as part of the outer envelope and are not included in their own hash.
The transition hash may be referenced by a RecoveryPackage, but never embedded
in a KSD.

Required evidence is:

- initial DKG: every role signs and acknowledges recovery;
- admin enrollment: at least `t_g` old helpers sign and the target acknowledges;
- admin repair: at least `t_g` old helpers other than the target sign and the
  target acknowledges;
- group-local refresh: at least `t_g` dealers sign and every current roster
  admin in that group acknowledges;
- outer enrollment/rebuild: every old helper admin signs and every new or
  rebuilt group admin acknowledges;
- general resharing: every old helper admin signs and every remaining admin in
  the new configuration acknowledges;
- optional full refresh: an authorized old outer/inner dealer coalition signs
  and every remaining admin acknowledges.

A non-helper validates the same certificate and sequence rules before installing
the new descriptors. Installation is a local transaction: validate, persist new
metadata and any new share, then mark old state superseded.

### 4.3 Successor-state continuity

Certificate validation checks both evidence and the exact permitted state
change. For every non-genesis operation that installs a successor, the new
RPD's `previous_rpd_hash` must equal the old RPD hash. Admin repair installs no
successor and is exempt. For every non-genesis operation, the new KSD's base
supergroup key must equal the old KSD's key. The new KSD must also satisfy every
outer, inner, and public-share commitment invariant.

The `attestation_ref` is part of roster/policy continuity: operations 1, 3, 4,
5, and 7 cannot change it. Admin repair keeps it unchanged, and only general
resharing may install a new attestation bundle.

The operation-specific rules are:

- **Admin enrollment:** exactly one role is appended to the target group. Every
  existing role, group policy, share epoch, outer and inner commitment, and
  existing public share is unchanged. The new public share is the existing inner
  polynomial evaluated at the new role's coordinate.
- **Admin repair:** the old and new RPD/KSD pairs are identical.
- **Group-local refresh:** roster and policy are unchanged. Only the target
  group's share epoch, non-constant inner commitments, and public shares may
  change. Its constant inner commitment, all other groups' commitments and
  public shares, and all outer commitments are unchanged.
- **Outer enrollment:** exactly one group is appended with share epoch 1. Every
  existing group, role, epoch, outer and inner commitment, and public share is
  unchanged.
- **Outer rebuild:** only the target existing group's roster, inner threshold,
  share epoch, non-constant inner commitments, and public shares may change. Its
  constant inner commitment and every other group's roster, policy, epoch,
  commitments, and public shares are unchanged. All outer commitments are
  unchanged.
- **General resharing:** roster, thresholds, and non-constant commitments may
  change, subject to the epoch rules. The base supergroup key is unchanged.
- **Full refresh:** roster and policy are unchanged; outer and inner
  non-constant commitments and every public share may change. The base
  supergroup key is unchanged.

The RPD/KSD operation session identifier and descriptor hashes change as their
canonical contents require; these are not independent authorization decisions.
No group-local certificate can modify another group, and no certificate can
replace the base supergroup key. Replacing X requires a new genesis DKG.

### 4.4 Conflicts and stale transitions

A valid certificate proves authorization, not uniqueness. A participant stores
its accepted `(config_seq, RPD_hash, KSD_hash)` and accepts only a direct
successor of that state.

For a non-repair transition, a conflict is a different new RPD/KSD pair from
the same predecessor and `config_seq`. Different helper sets, signatures, or
other evidence for the same successor are equivalent, not conflicts. Admin
repairs install no successor and never conflict under this rule. Conflicts must
be rejected or quarantined for application consensus. Arrival order, signature
count, coordinator choice, and lexical hash order are not resolution rules.
Two candidates seen before either is installed must both remain uninstalled
pending resolution. `transition_conflicts` performs this successor-pair
comparison without serializing the certificates; it does not replace full
validation of either certificate. A certificate for a superseded predecessor is
stale and cannot silently roll back state.

## 5. Access analysis and entity overlap

For a coalition `M`, let `R_M(g)` be the roles in group `g` owned by entities in
`M`. The coalition is authorized exactly when:

```
at least T groups g satisfy |R_M(g)| >= t_g
```

Configuration approval must compute:

- the minimum number of distinct entities that can sign;
- the minimum number whose absence leaves no authorized coalition.

These values are conditional on the external entity attestation. A party making
a cross-group independence claim must verify the other groups' entity labels or
trust a common attester. The library performs coalition arithmetic only.

Every masking and enrollment analysis must union roles owned by the same entity,
including old-helper and new-recipient roles. The protocol does not infer real
world identity from unique host keys.

## 6. Host keys and confidential channel

### 6.1 Host keys and freshness

Each role has a unique secp256k1 host key pair. Host signatures are BIP340
Schnorr signatures under the key's x-only public key. Consequently, no two roles
in an RPD may have host public keys with the same x-coordinate, even if their
compressed encodings differ in parity. Host signatures use the role's registered
key and the operation- and purpose-specific transcript hash.

Every DKG dealer and every signing nonce generator must provide fresh 32-byte
cryptographically secure randomness. The library cannot detect all historical
randomness or nonce reuse; context separation is mandatory in addition to fresh
randomness.

### 6.2 Transport pad derivation

For an ephemeral-static sender/recipient pair, derive an ECDH shared point and
serialize its x-coordinate as `ecdh_x32`. The pad context contains:

1. `u32 protocol_version` and `u32 operation`;
2. RPD hash and, if it exists, KSD hash, otherwise `absent_hash32`;
3. `config_seq`, `outer_epoch`, and the relevant `share_epoch_g`;
4. `hash32 operation_session_id`;
5. sender and recipient role IDs and host public keys;
6. sender's fresh `point33 ephemeral_pubnonce`;
7. `u32 recipient_index` and `u32 message_index`.

The pad is:

```
pad = Scalar.from_bytes_checked(
    TH("Confederation/<operation>/pad", ecdh_x32 || ser(context))
)
```

For a self-recipient, replace the pad derivation with:

```
pad = Scalar.from_bytes_checked(
    TH("Confederation/<operation>/self_pad", hostseckey || ser(context))
)
```

No unbound ECDH output is used directly as a pad.

An encrypted scalar is:

```
ciphertext = plaintext + pad mod q
```

Ciphertexts add homomorphically. A recipient computes the sum of the relevant
pads and subtracts it from the summed ciphertext. Any scalar overflow or zero
ephemeral secret nonce is rejected.

The context, not a global reuse detector, separates pads across operations.
Fresh randomness is still mandatory. Authentication and authorization are
separate requirements supplied by host signatures and application policy.

## 7. Initial nested DKG

### 7.1 Dealer message

Every role `d` performs these steps:

1. Choose a random outer polynomial `F_d` of degree at most `T-1`.
2. For every group `g`, choose random nonconstant inner coefficients and set:

   ```
   f_{d,g}(0) = F_d(alpha_g)
   ```

3. Publish every outer coefficient commitment `A_{d,k}` and every nonconstant
   inner coefficient commitment `B_{d,g,l}`, `l >= 1`. The inner constant
   commitment is never transmitted.
4. Prove possession of `a_{d,0}` by signing:

   ```
   TH("Confederation/dkg/pop",
      RPD_hash || operation_session_id || role_id || A_{d,0})
   ```

   The proof verifies under `A_{d,0}`.
5. Publish a fresh ephemeral encryption nonce and one encrypted evaluation for
   every recipient, including the dealer itself:

   ```
   s_{d,g,i} = f_{d,g}(beta_{g,i})
   ```

   Evaluations use the channel in section 6 and bind sender and recipient roles.

### 7.2 Coordinator aggregation

The coordinator validates encodings and then:

- sums encrypted evaluations per recipient;
- aggregates public commitments where the protocol permits;
- broadcasts only aggregate ciphertexts, public commitments, nonces, proofs,
  and recovery data required on the happy path;
- retains per-dealer ciphertexts for on-demand investigation.

For every dealer and group, the inner constant commitment is derived, never
accepted from the dealer:

```
B_{d,g,0} = sum_k (alpha_g)^k * A_{d,k}
```

### 7.3 Recipient verification

For its own group only, each recipient independently derives the per-dealer and
aggregate inner commitments. It decrypts the summed ciphertext once using the
sum of the dealer pads and checks:

```
s_{g,i} * G = sum_l (beta_{g,i})^l * B_{g,l}
```

It also verifies every dealer's proof of possession and the common RPD and
session. The recipient then signs the DKG transcript hash with its host key.
The coordinator does not see plaintext leaf shares.

### 7.4 Investigation

If aggregate verification fails, the recipient requests an investigation message
containing only its own per-dealer encrypted evaluations and partial public
shares. Each evaluation is decrypted and checked separately:

```
s_{d,g,i} * G = sum_l (beta_{g,i})^l * B_{d,g,l}
```

A mismatch implicates the dealer or the coordinator. A mismatch between the sum
of valid partial shares and the previously supplied aggregate implicates the
coordinator. Lack of investigation data prevents reliable blame but does not
make an invalid share usable.

### 7.5 Finalization

The coordinator collects one valid host signature from every role and issues the
transition certificate and new KSD. Each participant independently verifies the
complete certificate before accepting the same KSD and its own opaque share.

The DKG recovery data contains aggregate commitments, summed ciphertexts,
public nonces, and the certificate. It grows linearly with role count. A
RecoveryPackage is also issued as specified in section 13.

## 8. Option A hierarchical signing

### 8.1 Session descriptor and tweak cache

Select outer groups `S` with at least `T` groups and inner sets `C_g` with at
least `t_g` roles. These sets remain fixed for the entire signing attempt.

`D_sign` commits to:

- protocol version and a fresh signing-session identifier;
- RPD and KSD hashes;
- `config_seq`, `outer_epoch`, and the complete per-group epoch vector;
- the final session public key `Q`;
- `S` and every `C_g` in canonical order;
- the ordered session tweak sequence and its cache hash.

Its exact encoding is:

1. four ASCII bytes `CSGN`;
2. `u32 protocol_version`;
3. `hash32 signing_session_id`;
4. `hash32 rpd_hash` and `hash32 ksd_hash`;
5. `u64 config_seq` and `u64 outer_epoch`;
6. a `u32 count` followed by `(u32 group_id, u64 share_epoch_g)` for every RPD
   group in canonical order;
7. `hash32 tweak_cache_hash`;
8. `point33 Q`;
9. a `u32 outer_count` followed by `outer_count` group IDs;
10. a `u32 inner_count` followed by `(u32 group_id, u32 role_count, role_count
    admin IDs)` for every selected group.

A tweak sequence is encoded as `u32 count`, followed by `count` records of
`scalar32 tweak` and `u8 is_xonly`.

The canonical nonce transcript contains four ASCII bytes `CNON`, `u32
protocol_version`, `u32 role_count`, and for every selected role in canonical
order: `u32 group_id`, `u32 admin_id`, `point33 R1`, and `point33 R2`.

The confirmation certificate contains four ASCII bytes `CCFM`, `u32
protocol_version`, `hash32 confirmation_hash`, `u32 signature_count`, and for
every selected role in canonical order: `u32 group_id`, `u32 admin_id`, and a
64-byte BIP340 signature.

The base key is the KSD's untweaked `X`. Start with:

```
Q = X
gacc = 1
tacc = 0
```

For every tweak `(tweak32, is_xonly)` in the ordered sequence, compute:

```
g = -1 if is_xonly and Q has odd Y, otherwise 1
Q = g * Q
tacc = tweak + g * tacc
gacc = g * gacc
Q = Q + tweak * G
```

Reject an invalid tweak or infinity result. The tweak cache hash is:

```
TH("Confederation/sign/tweak_cache", ser(X) || ser(tweak_sequence))
```

With no tweaks, `gacc = 1` and `tacc = 0`. Define:

```
g = -1 if Q has odd Y, otherwise 1
gamma = g * gacc
```

Different signing sessions may use different tweaks without changing the RPD,
KSD, or share metadata.

### 8.2 Nonce round

Every selected admin generates two fresh nonzero nonce scalars and points:

```
(k^1_{g,i}, k^2_{g,i})
(R^1_{g,i}, R^2_{g,i}) = (k^1_{g,i}*G, k^2_{g,i}*G)
```

A nonce generator may use `secp256k1_frost_nonce_gen` internally with the share
and `D_sign` hash as additional context. Public confederation code never exposes
the raw leaf scalar.

Each group coordinator validates membership and computes, for `c in {1,2}`:

```
R^c_g = sum_(i in C_g) R^c_{g,i}
```

The outer coordinator computes:

```
R^c = sum_(g in S) R^c_g
```

Every admin receives the complete canonical nonce transcript containing every
selected role and both public nonce points. Each verifies its own contribution
and independently recomputes every group and outer aggregate. Individual nonce
components must be non-infinity; aggregate components use extended encoding and
may be infinity.

### 8.3 Mandatory confirmation round

Before any partial signature is revealed, every selected admin computes:

```
confirmation_hash = TH("Confederation/sign/confirmation",
    ser(D_sign)
    || SHA256(canonical_nonce_transcript)
    || SHA256(message)
)
```

Each admin signs this hash with its registered host key. The outer coordinator
collects exactly one signature from every selected admin and broadcasts the
complete certificate.

Every admin verifies every expected signature and the identical `D_sign`, nonce
transcript, message, and tweak cache. A missing, duplicate, invalid, or
conflicting confirmation aborts the attempt and discards all nonces. Existing
consensus may replace this round only if it proves the same agreement.

### 8.4 Binding and challenge

All participants independently compute:

```
b = Scalar.from_bytes_checked(
    TH("Confederation/sign/noncecoef",
       ser(D_sign) || ser(canonical_nonce_transcript)
       || xonly(Q) || message)
)
E = R^1 + b * R^2
```

If `E` is infinity, replace it with `G`. Define:

```
rho = 1 if E has even Y, otherwise -1
e = Scalar.from_bytes_checked(
    TH("BIP0340/challenge", xonly(E) || xonly(Q) || message)
)
```

Abort if `b == 0` or `e == 0`.

The outer coefficient for group `g` is computed over `S`, and the inner
coefficient for admin `i` over `C_g`. The member's effective secret nonce is:

```
r_{g,i} = rho * (k^1_{g,i} + b * k^2_{g,i})
```

### 8.5 Member and group partials

Each member consumes its secret nonce exactly once and computes:

```
z_{g,i} = r_{g,i}
        + e * gamma * Lambda_g * lambda_{g,i} * s_{g,i}
```

The member partial verification equation is:

```
z_{g,i} * G
  = rho * (R^1_{g,i} + b * R^2_{g,i})
  + e * gamma * Lambda_g * lambda_{g,i} * P_{g,i}
```

The group coordinator verifies every member partial before computing:

```
z_g = sum_(i in C_g) z_{g,i}
```

The group partial satisfies:

```
z_g * G
  = rho * (R^1_g + b * R^2_g)
  + e * gamma * Lambda_g * Y_g
```

The outer coordinator verifies this equation for every group.

### 8.6 Final aggregation

The outer coordinator computes:

```
z = e * g * tacc + sum_(g in S) z_g
```

The final signature is `(xonly(E), z)` and must be verified as an ordinary
BIP340 signature against `xonly(Q)`. With no tweaks, `g * tacc = 0`.

A group partial is not a standalone signature under `Y_g`. Standalone signing
with nested key material is outside this protocol.

## 9. Inner-admin enrollment and repair

Inner enrollment evaluates the existing inner polynomial at `beta_new`:

```
s_new = f_g(beta_new)
```

The confederation wrapper calls the existing reduced FROST enrollment API with
`Y_g` as the flat `thresh_pk`, local contiguous admin IDs, and the group's
public-share table. The fresh `session_id32` is bound to a signed request that
also commits to the RPD/KSD hashes, operation, target, helper set, and entity
attestation.

Every helper checks the request and its own authorization policy. The target
must match the registered host key for enrollment or repair. Repair reproduces
the original share and does not rotate or revoke it. Repair is not a descriptor
transition; enrollment increments `config_seq` but does not change either epoch.

All participants install the extended public-share table only after the required
helper signatures and target acknowledgment. A new or recovered scalar is wrapped
in the current opaque-share metadata and receives a RecoveryPackage.

## 10. Group-local zero-secret refresh

Group-local refresh operates only on a fixed roster. It cannot remove an admin.

At least `t_g` dealers generate inner polynomials with zero constant term. After
evaluation and verification:

```
Delta_f_g = sum_d Delta_f_{d,g}
f'_g = f_g + Delta_f_g
```

Since `Delta_f_g(0) = 0`, `f'_g(0) = y_g`. Every current roster admin updates:

```
s'_{g,i} = s_{g,i} + Delta_f_g(beta_{g,i})
```

Only `share_epoch_g` and `config_seq` increment. `outer_epoch` and other groups'
share epochs do not change. Activation requires every roster admin's
acknowledgment; a missing admin aborts rather than creating a vacant ID. Removal
uses general resharing with a new contiguous roster.

Every refreshed share receives a new RecoveryPackage. Other groups' unchanged
scalars may be rebound after public-share validation.

## 11. Full-masked outer-group enrollment and rebuild

### 11.1 Weighted old contributions

Select old helper groups `H` with at least `T` groups and inner helper sets `C_g`
with at least `t_g` roles. Let `U` be all old helper admins in canonical order.
For each `u = (g,i)` define:

```
W_u = Lambda_g(alpha_h) * lambda_{g,i}(0)
w_u = W_u * s_{g,i}
```

Then:

```
sum_(u in U) w_u = F(alpha_h) = y_h
```

No helper reveals its leaf share or reconstructs its group share.

### 11.2 Full additive masking

Each source helper `u` chooses fresh random deltas for every other old helper
`v` and sets its own remainder so that:

```
w_u = sum_(v in U) delta_{v,u}
```

It privately sends each `delta_{v,u}` to `v` using the `outer-enroll-delta`
channel and publishes:

```
D_{v,u} = delta_{v,u} * G
```

The recipient verifies the scalar against the commitment. Everyone verifies each
row against the authenticated old public share:

```
sum_(v in U) D_{v,u} = W_u * P_{g,i}
```

Each old helper `v` computes only:

```
sigma_v = sum_(u in U) delta_{v,u}
```

so `sum_v sigma_v = y_h`. No delta is sent to the new group.

### 11.3 Masked dealing

Each old helper `v` creates a fresh inner polynomial `Q_{v,h}` of degree at most
`t_h-1` with:

```
Q_{v,h}(0) = sigma_v
```

It publishes commitments and verifies publicly that:

```
Q_{v,h}(0) * G = sum_(u in U) D_{v,u}
```

Each new admin `j` privately receives `q_{v,h,j} = Q_{v,h}(beta_{h,j})` through
the `outer-enroll-deal` channel. The new group's joint polynomial is:

```
f_h(u) = sum_(v in U) Q_{v,h}(u)
```

Each new admin keeps:

```
s_{h,j} = sum_(v in U) q_{v,h,j}
```

Therefore `f_h(0) = y_h` and `s_{h,j} = f_h(beta_{h,j})`. Everyone verifies:

```
f_h(0) * G = sum_k (alpha_h)^k * A_k = Y_h
```

A new inner quorum can recover each `sigma_v` and `y_h`, but cannot isolate an
old `w_u` or old leaf share without the deltas held by the old helper set.

Adding a group increments `config_seq`, initializes its epoch to 1, and leaves
other epochs unchanged. Rebuilding or replacing a group increments its
`share_epoch_g`. Every new share receives a RecoveryPackage.

## 12. General nested resharing

General resharing replaces the outer and inner polynomials while preserving X.
It supports rotation, removal, replacement, and threshold changes.

Choose an old authorized coalition and define, for every old helper `u = (g,i)`:

```
W_u = Lambda_g(0) * lambda_{g,i}(0)
w_u = W_u * s_{g,i}
```

so `sum_u w_u = x`. Mask these values using the full additive exchange in
section 11.2, with the `reshare-delta` channel. Each old helper obtains only a
masked `sigma_v`, with `sum_v sigma_v = x`.

Define the new configuration with `T' >= 2`, new contiguous groups and roles,
and new thresholds `t'_h >= 2`. Every old helper `v` generates:

1. a fresh outer polynomial `F_v` of degree at most `T'-1` with:

   ```
   F_v(0) = sigma_v
   ```

2. for every new group `h`, a fresh inner polynomial `f_{v,h}` of degree at most
   `t'_h-1` with:

   ```
   f_{v,h}(0) = F_v(alpha'_h)
   ```

The outer constant commitment is checked against the delta commitments:

```
F_v(0) * G = sum_(u in U) D_{v,u}
```

As in initial DKG, inner constant commitments are derived from the outer
commitments rather than accepted from the dealer:

```
B_{v,h,0} = sum_k (alpha'_h)^k * A_{v,k}
```

The new aggregate polynomials are:

```
F'(z) = sum_v F_v(z)
f'_h(u) = sum_v f_{v,h}(u)
```

Each new admin sums only its received evaluations:

```
s'_{h,j} = sum_v f_{v,h}(beta'_{h,j})
```

Finalization verifies:

```
A'_0 = X
B'_{h,0} = sum_k (alpha'_h)^k * A'_k
s'_{h,j} * G = sum_l (beta'_{h,j})^l * B'_{h,l}
```

A new authorized coalition can recover the masked column sums and X but not the
old helpers' individual weighted shares.

General resharing increments `outer_epoch`, every affected group's
`share_epoch_g`, and `config_seq`. Every remaining admin receives a new share
and RecoveryPackage. Removed roles are absent from the new contiguous roster and
cannot be rebound.

## 13. Opaque shares, recovery, and rebinding

An opaque share contains the role, RPD/KSD hashes, `config_seq`, `outer_epoch`,
`share_epoch_g`, and secret scalar. Public signing rejects mismatches until a
valid rebind completes.

`confederation_share_rebind` authenticates the role's registered host key and
checks the scalar against the expected public share in the target KSD. If they
match, it updates metadata without changing the scalar. If they do not match,
or the role is absent, rebinding fails.

Every share-creating operation issues a RecoveryPackage containing:

- the role and RPD/KSD hashes;
- `config_seq`, `outer_epoch`, and `share_epoch_g`;
- operation and transition-certificate hash;
- expected public share;
- fresh 32-byte recovery nonce;
- encrypted opaque-share bytes and authentication tag.

Recovery uses encrypt-then-MAC with independent keys:

```
master = TH("Confederation/recovery/kdf",
            hostseckey || recovery_nonce || RPD_hash || KSD_hash
            || role_id || transition_hash)
enc_key = TH("Confederation/recovery/stream", master || "encryption")
mac_key = TH("Confederation/recovery/mac", master || "authentication")
```

For block counter `j` starting at zero, generate:

```
stream_j = TH("Confederation/recovery/stream",
              enc_key || recovery_nonce || u32(j))
ciphertext = plaintext XOR stream
```

XOR each 32-byte plaintext block with its stream block. The tag is HMAC-SHA256
under `mac_key` over all public package metadata and the ciphertext. This
construction is an M0 candidate and requires specific cryptographic review; it
is not claimed to be an AEAD standard.

Recovery issuance accepts only defined transition operation codes and a nonzero
transition-certificate hash. The caller must obtain that hash from the validated
certificate associated with share creation. Parsing authenticates the package
but does not require or validate current descriptors. `recovery_open` then
validates current state, validates the tag before decryption, and validates the
recovered scalar against the current expected public share. Recovery from a
superseded polynomial or removed role fails. Old recovery packages remain
historical artifacts and must be securely erased according to the proactive-
security policy.

## 14. Faults and resource policy

`secp256k1_confederation_fault_code` distinguishes invalid input, invalid
configuration, faulty coordinator, faulty role, role-or-coordinator ambiguity,
and unknown fault requiring investigation. Fault indices use flattened role
indices, with `SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE` (`UINT32_MAX`) for no
specific role. These codes classify failures; they do not replace the
operation-specific validation result or authorize automatic blame.

Variable-size descriptors, messages, nonce transcripts, investigation messages,
and full-masking matrices use caller-allocated buffers and checked `*_len`
helpers. The initial DKG's ordinary per-participant recovery is linear in role
count. Full-masking state is quadratic in old-helper count and is included in
resource limits.

Every secret state object is single-use unless explicitly documented otherwise
and is cleansed on success and failure. Protocol faults never result in silent
dealer exclusion or a reduced helper set. Abort and restart with fresh session
identifiers and randomness.

## 15. Explicit non-goals for version 1

Version 1 does not provide:

- Option B or stock outer-BIP445 reuse;
- triangular masking;
- robust Byzantine dealer exclusion or guaranteed termination;
- canonical consensus or fork resolution;
- real-world entity attestation;
- production-ready cryptography or an audit claim;
- full nested zero-secret refresh, which may later be added only with its own
  certificate and review;
- an assumption that passing vectors constitutes a security proof.
