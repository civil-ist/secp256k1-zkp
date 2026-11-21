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
use the normal 33-byte encoding. All integers are unsigned big-endian. A
`role_id` is encoded as `u32 group_id || u32 admin_id`.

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
Confederation/dkg/record
Confederation/dkg/evaluations
Confederation/dkg/transcript
Confederation/dkg/investigation
Confederation/sign/noncecoef
Confederation/sign/confirmation
Confederation/sign/tweak_cache
Confederation/enroll/params
Confederation/outer-enroll/params
Confederation/outer-enroll/proposal
Confederation/outer-enroll/row
Confederation/outer-enroll/matrix
Confederation/outer-enroll/confirm
Confederation/outer-enroll/dealing
Confederation/outer-enroll/evaluation
Confederation/reshare/params
Confederation/reshare/proposal
Confederation/reshare/row
Confederation/reshare/matrix
Confederation/reshare/confirm
Confederation/reshare/dealing
Confederation/reshare/evaluation
Confederation/reshare/host-rotation
Confederation/reshare/host-proof
Confederation/<operation>/pad
Confederation/<operation>/self_pad
Confederation/<operation>/dealer_seed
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
   session identifier. For operations 4 to 6 this is `params_hash`. Admin
   repair installs no KSD, so its independent repair session identifier need
   not match the unchanged KSD;
9. `hash32 transition_hash`;
10. `hash32 attestation_ref`;
11. `hash32 proposal_session_id`, or `absent_hash32` when no masked proposal
    exists;
12. `u32 rotation_count` followed by every `HostRotationRecord` in old flattened
    role order for a reshare, or zero for other operations;
13. `u32 proposal_signature_count` followed by `(role_id, signature64)` records
    in old flattened role order for operations 4 to 6, or zero otherwise;
14. ordered helper and recipient role arrays;
15. one host signature per required helper authorization and recipient
    acknowledgment.

The operation code is one of `dkg`, `admin-enroll`, `admin-repair`,
`group-refresh`, `outer-enroll`, `outer-rebuild`, `reshare`, or `full-refresh`.

The certificate hash is computed over the **unsigned certificate envelope**:
the complete certificate with helper/recipient `signature_count = 0`, no
helper/recipient signature records, and the transition-hash field set to
`absent_hash32`. Proposal signatures and rotation records remain present and
are covered by the hash. The zero transition-hash field prevents a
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
  rebuilt group admin acknowledges. For rebuild, no helper may belong to the
  target group;
- general resharing: every old helper admin signs and every remaining admin in
  the new configuration acknowledges;
- optional full refresh: an authorized old outer/inner dealer coalition signs
  and every remaining admin acknowledges.

For operations 4 to 6, `proposal_signature_count` equals the old RPD role count
and every old role has exactly one proposal signature. Before any transition
authorization is signed, every helper and new admin recomputes `params_hash`
from the operation, old descriptors, new RPD, target, helper array, proposal
session, and rotation records. It verifies that the new KSD uses that hash as
its operation session identifier, verifies every proposal signature, and
performs every rotation-record check in section 12. A reshare with missing,
duplicated, mismapped, or incorrectly signed evidence is invalid.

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
  Every new host public key must have an x-coordinate different from every host
  public key in the old RPD, and every continuing role must have the
  old-key-signed/new-key-proven rotation record defined in section 12.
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
trust a common attester. The library performs coalition arithmetic only. Access
analysis for the current outer epoch includes every attempted roster disclosed
by open, aborted, pending, and conflicting masked proposals, not only the
installed roster.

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
serialize its x-coordinate as `ecdh_x32`. The pad context contains, in this exact order:

1. `u32 protocol_version` and `u32 operation`;
2. `hash32 old_rpd_hash`, equal to the current RPD hash for initial DKG, and
   `hash32 old_ksd_hash`, or `absent_hash32` for initial DKG;
3. `hash32 new_rpd_hash` and `hash32 new_ksd_hash`. The new KSD hash is always
   `absent_hash32` for delta and deal channels because those messages precede
   every dealing commitment;
4. `u64 old_config_seq`, `u64 old_outer_epoch`, and `u64 target_share_epoch`,
   with zero for the DKG and for operations without a single target;
5. `hash32 session_context`, which is the DKG session seed for initial DKG and
   the fresh operation session identifier for masked operations;
6. `hash32 params_hash`, or `absent_hash32` for initial DKG;
7. `u32 target_group_id` and `u32 target_coordinate`, or `UINT32_MAX` and zero
   when there is no single target;
8. the canonical ordered helper array as `u32 count` followed by `role_id`
   records, or an empty array for initial DKG;
9. `role_id sender`, `role_id recipient`, `point33 sender_host_pubkey`, and
   `point33 recipient_host_pubkey`, in that order;
10. sender's fresh `point33 ephemeral_pubnonce`;
11. `u32 recipient_index` and `u32 message_index`.

For a cross-configuration operation, the old descriptor pair, the new RPD,
the target, the helper array, and `params_hash` are mandatory; the new KSD hash
is absent for delta and deal channels as specified above. `target_share_epoch` comes from
the new RPD when a single target exists and is zero otherwise. For initial DKG,
`old_rpd_hash` is the current RPD hash, the other descriptor hashes are absent,
all counters and target fields are zero or their sentinel values, and the helper
array is empty. `recipient_index` is the recipient's flattened role index in its
RPD. `message_index` is the zero-based index of this message in the ordered
messages from that sender to that recipient for this operation.

Every dealer generates one single-use 32-byte dealer seed and derives its
ephemeral secret nonce and every polynomial coefficient from that seed using
`Confederation/<operation>/dealer_seed`. The layout is `seed || label`, where
`label` is `"nonce"`, `"outer/" || u32(k)`, `"inner/" || u32(group_id) ||
u32(coefficient_index)`, `"delta/" || role_id(source) || role_id(destination)`,
or `"deal/" || u32(group_id) || u32(coefficient_index)`. The same nonce is used
for the delta and deal channels and is included in the signed row and dealing
records. Reusing a seed therefore always produces the same polynomial, never a
different polynomial under the same context. Dealer seeds are erased after
record submission and are included in the post-install and abandoned-attempt
erasure lists. Transport pads provide confidentiality only; they do not
authenticate the sender or approve the public parameters.

A self-recipient exists only within one RPD when sender and recipient have the
same `role_id` and host key. Across two configurations, every delivery uses
ECDH, even when old and new roles have the same `entity_id`.

Because pads depend on long-term host keys, a host-secret compromise exposes
that role's recorded traffic in every epoch where the key was registered.
General resharing requires fresh host keys for every remaining role; refresh
alone does not restore confidentiality after host-key exposure.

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

### 7.1 Session setup and canonical records

The RPD is fixed before the ceremony. At session start, the coordinator
generates a fresh random 32-byte `session_seed`; each role rejects a seed it has
seen before and records the new seed and RPD hash. A role permits only one live
DKG session per RPD before acknowledgment and compares the seed for equality
throughout that session. After acknowledgment, a new genesis requires a
different RPD hash. Dealer state and all random polynomials are single-use.
Pads and proofs use `session_seed`; the KSD's `operation_session_id` is derived
only after the transcript is complete.

A `ciphertext32` is 32 bytes encoding a scalar modulo `q`, with zero allowed.
Dealer-transmitted coefficient commitments are `point33`. Every derived or
aggregate coefficient commitment, inner constant, and public share must also be
non-infinity. If any is infinity, abort and restart with fresh randomness rather
than silently dropping a dealer.

The evaluation vector for dealer `d` contains one `ciphertext32` for every RPD
role in flattened role order, including `d` itself. Its digest is:

```
evaluation_digest = TH("Confederation/dkg/evaluations",
                       RPD_hash || session_seed || role_id
                       || u32(recipient_count) || ciphertext_vector)
```

A `DealerRecord` contains, in this order:

1. `role_id`;
2. `u32 outer_coefficient_count T`, followed by `T` outer commitments
   `A_{d,k}`;
3. one record per RPD group, in group order, containing `u32(t_g - 1)` followed
   by the nonconstant inner commitments `B_{d,g,l}`, `l >= 1`;
4. `pop64`, a BIP340 proof under the x-only key `A_{d,0}` of:

   ```
   TH("Confederation/dkg/pop",
      RPD_hash || session_seed || role_id || A_{d,0})
   ```

5. `point33 ephemeral_pubnonce`;
6. `hash32 evaluation_digest`;
7. `record_signature64`.

The record signature is a BIP340 signature by the role's registered host key:

```
record_hash = TH("Confederation/dkg/record",
                 RPD_hash || session_seed || ser(DealerRecord without record_signature))
record_signature = Sign_host(record_hash)
```

Thus the host key, role, polynomial commitments, proof, nonce, and complete
ciphertext vector digest are bound to one session and cannot be substituted as
a unit. The happy path sends only the digest, not the full per-dealer
ciphertext matrix.

### 7.2 Dealer computation

Every role `d` performs these steps after choosing its ephemeral nonce and
fresh polynomial randomness:

1. Derive an outer polynomial `F_d` of degree at most `T-1` from the single-use
   dealer seed in section 6.2.
2. For every group `g`, derive nonconstant inner coefficients from the same
   seed and set `f_{d,g}(0) = F_d(alpha_g)`.
3. Compute every outer coefficient commitment `A_{d,k}` and every nonconstant
   inner coefficient commitment `B_{d,g,l}`, `l >= 1`. The inner constant
   commitment is never transmitted.
4. Compute `pop64`, the evaluation vector, its digest, and `record_signature`.
5. Send the complete `DealerRecord` and evaluation vector to the coordinator.
   Evaluations use the channel in section 6 with `session_seed` and bind sender
   and recipient roles. Then erase the dealer's secret polynomial coefficients
   and ephemeral secret nonce. Recipients retain only public ephemeral nonces.

### 7.3 Coordinator broadcast, transcript, and aggregates

The `CoordinatorBroadcast` contains, in order:

1. `hash32 RPD_hash` and `hash32 session_seed`;
2. `u32 dealer_count`, equal to the RPD role count, followed by exactly one
   `DealerRecord` per RPD role in flattened role order;
3. `u32 recipient_count`, equal to the RPD role count, followed by one summed
   `ciphertext32` per recipient in flattened role order.

The coordinator retains every per-dealer evaluation vector for investigation.
The final operation session identifier and transcript hash are the same value:

```
operation_session_id = TH("Confederation/dkg/transcript",
                          ser(CoordinatorBroadcast))
```

This binds the RPD, fresh seed, every signed dealer record, every evaluation
digest, and every summed ciphertext. The coordinator does not invent aggregate
commitments. Each role derives them from the records:

```
A_k = sum_d A_{d,k}
B_{d,g,0} = sum_k (alpha_g)^k * A_{d,k}
B_{g,l} = sum_d B_{d,g,l} for l >= 1
B_{g,0} = sum_d B_{d,g,0} = sum_k (alpha_g)^k * A_k
X = A_0
Y_g = B_{g,0}
P_{g,i} = sum_l (beta_{g,i})^l * B_{g,l}
C_{g,i} = sum_d C_{d,g,i} (mod q)
```

The role constructs the KSD from `X`, the aggregate outer and inner
commitments, the public shares, the RPD hash, and `operation_session_id`.
Every value is `point33` as required by the canonical KSD encoding; infinity is
handled by the abort rule in section 7.1.

### 7.4 Recipient verification and own-record check

Before signing, every recipient independently performs all of these checks:

1. Validate the canonical broadcast, RPD hash, the session seed already accepted
   at session start, role count, and canonical role ordering. There is exactly
   one record per RPD role.
2. Verify every proof of possession and every dealer-record host signature.
3. Find its own `role_id` and compare the complete record byte for byte with
   what it sent: outer and nonconstant inner commitments, proof, ephemeral
   nonce, evaluation digest, and signature. A mismatch is a coordinator fault.
4. Recompute every aggregate commitment, inner constant, public share, the
   transcript hash, and the KSD from the dealer records. If the coordinator
   supplies a KSD, compare it byte for byte; otherwise use the derived KSD.
5. Decrypt the summed ciphertext for its own role with the sum of the dealer
   pads and verify:

   ```
   s_{g,i} * G = sum_l (beta_{g,i})^l * B_{g,l} = P_{g,i}
   ```

6. Verify that the stored public share was recomputed from commitments, not
   accepted from the coordinator or an investigation response.

The recipient does not authorize until every check succeeds. A noncanonical
broadcast is a coordinator fault (or invalid local input). An invalid host
signature or proof is an unknown fault requiring investigation and must never
be blamed on the dealer. An infinite aggregate is an invalid configuration and
causes abort without dealer blame. A mismatch on the role's own record is a
coordinator fault. The coordinator does not see plaintext leaf shares. A
different record set, aggregate, or KSD is never signed merely because its
internal Feldman relations happen to hold.

### 7.5 Investigation and fault attribution

A request contains the RPD hash, session seed, dealer `role_id`, and requester
`role_id`. For dealer `d`, the response contains the complete ciphertext vector
in flattened RPD role order and:

```
investigation_hash = TH("Confederation/dkg/investigation",
                        RPD_hash || session_seed || role_id
                        || ser(ciphertext_vector))
```

The vector is encrypted to the respective recipients, so sending it to the
requester does not reveal their plaintexts. The requester:

1. requires the response to contain `investigation_hash` and verifies that it
   equals the value recomputed over the RPD hash, session seed, and dealer
   `role_id` (not the requester's role);
2. verifies the vector's `evaluation_digest` against the signed `DealerRecord`;
3. decrypts only its own evaluation and checks it against recomputed per-dealer
   commitments:

   ```
   s_{d,g,i} * G = sum_l (beta_{g,i})^l * B_{d,g,l}
   ```

   No public share supplied by the response is accepted; it is always derived
   from those commitments.

Attribution is:

- a vector digest mismatch: coordinator fault;
- a matching digest but invalid decrypted evaluation: dealer fault, because the
  dealer signed that vector's digest;
- valid individual evaluations whose sum differs from the broadcast aggregate:
  coordinator fault;
- missing or inconsistent investigation data: unknown fault requiring further
  investigation, and the session remains invalid.

A recipient may investigate multiple dealers, but ordinary recovery remains
linear per participant: the happy path has one digest per dealer and one summed
ciphertext per recipient, and one investigation response has one vector.

### 7.6 Finalization and durable acknowledgment

Every role constructs the same genesis `TransitionCertificate` from the derived
RPD/KSD pair and the transcript-derived operation session identifier. It then:

1. Computes the transition hash and produces its **authorization** signature as
   defined in section 4.2. The coordinator broadcasts every authorization.
2. Verifies every role's authorization for the identical transition hash.
3. Stores its own opaque share, the public ephemeral nonces needed to reproduce
   its pads, the summed ciphertext, the complete CoordinatorBroadcast and
   investigation messages needed to recompute the KSD, their hashes, and the
   recovery pre-commitment data. That pre-commitment data is the RPD, session
   seed, signed dealer records, aggregate commitments, and public nonces. No
   RecoveryPackage is issued before a validated transition hash exists.
4. Marks the signed session **pending**, then produces its **acknowledgment**
   signature. Acknowledgment therefore means that the share and recovery data
   are durably stored, not merely that the public key looked valid. Once a role
   acknowledges, it never erases that share or its recovery data merely because
   of timeout or a later genesis.

The coordinator collects both an authorization and an acknowledgment from every
role, in that order, and issues the complete certificate. Every participant
recomputes the transcript and KSD, validates the complete certificate, issues
its RecoveryPackage using that validated transition hash, and atomically
installs the new state. Installing one genesis does not supersede another
pending genesis. After acknowledgment, a retry requires a different RPD hash;
before acknowledgment, an aborted DKG may use any roster. Section 14 defines
pending-session exits and proposal serialization.

An adversary that moves last can bias `X`, but cannot choose it while remaining
undetected or learn it without an authorized coalition. This bias is acceptable
for Schnorr signing and is not a claim of an unbiased key.

The ordinary DKG recovery data contains the RPD, session seed, signed dealer
records and their aggregate commitments, summed ciphertexts, public nonces, and
certificate. It does not require broadcasting the full per-dealer ciphertext
matrix.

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

### 11.1 Signed proposal and weighted old contributions

The coordinator proposes a fresh `operation_session_id`, the new RPD, a target
group `h`, and an old helper set. Every role rejects a reused session identifier.
Select old helper groups `H` with at least `T` groups and inner helper sets
`C_g` with at least `t_g` roles. Let `U` be all old helper admins in canonical
order. For outer enrollment, `h` is the appended group. For rebuild, `h` is an
existing group and **must not occur in `H`**; if no authorized coalition exists
without `h`, rebuild is unavailable and general resharing is required. This
prevents a rebuilt group's new quorum from recovering the old helpers' weighted
leaf shares directly.

For each `u = (g,i)` define:

```
W_u = Lambda_g(alpha_h) * lambda_{g,i}(0)
w_u = W_u * s_{g,i}
```

so `sum_(u in U) w_u = F(alpha_h) = y_h`. No helper reveals its leaf share or
reconstructs its group share.

Before signing `params_hash`, every helper independently rejects the proposal
unless all of these checks pass:

- the helper array is canonical in flattened old-RPD role order, contains no
  duplicate or unknown role, has at least `t_g` roles from every group it
  includes, and represents at least `T` groups. An additional group with fewer
  than `t_g` roles is forbidden, not merely ignored;
- enrollment's target is exactly the next group ID; rebuild's target is an
  existing group outside the helper array; `target_coordinate` is always the
  target group ID plus one, never a coordinator-supplied evaluation point;
- the new RPD satisfies the roster, threshold, counter, predecessor, and
  operation-specific continuity rules of sections 4.1 through 4.3 that can be
  checked before a KSD exists. A successor that cannot be certified is rejected;
- for enrollment and rebuild, `sum_(u in U) W_u * P_{g,i} = Y_h`; for resharing,
  the analogous sum at zero equals `X`. Every helper performs this public
  interpolation check before sending any delta.

The last check binds the helper array and weights to the old public shares. A
partial extra group therefore cannot pass even when every signature and row
commitment is otherwise well formed.

The parameter hash is:

```
params_hash = TH("Confederation/outer-enroll/params",
                 u32(version) || u32(operation)
                 || old_RPD_hash || old_KSD_hash || new_RPD_hash
                 || u32(target_group_id) || u32(target_coordinate)
                 || ser(ordered helper array U)
                 || proposal_session_id)
```

`target_coordinate` is `alpha_h`. `proposal_session_id` is fresh randomness and
is rejected if seen before. Every helper independently recomputes this hash
from the old descriptors, complete new RPD, helper array, and proposal session.
It checks the operation, target, roster, thresholds, host keys, entity
attestation, helper set, public interpolation, and attempted-roster access
analysis against its own policy. The new KSD's `operation_session_id` is
`params_hash`.

Every old RPD role then signs, with its old host key:

```
TH("Confederation/outer-enroll/proposal", params_hash || role_id)
```

Proposal signatures are not included in `params_hash`, so there is no circular
preimage. A helper sends no delta until it has verified a proposal signature
from every old RPD role on the same `params_hash`. This provides a global
countersignature set even when the dealing helpers are disjoint. A signed
proposal is approval of those parameters, not approval of a later KSD.

Each helper records the outer-epoch key and permits exactly one proposal
signature, one delta row, one matrix confirmation, and one dealing record for
that parameter hash. It rejects a second or different record for the same hash
and rejects a reused proposal session identifier across restarts. Helpers do
not sign competing parameter hashes for one outer epoch unless the first
attempt has been abandoned or resolved as specified in section 14.

### 11.2 Signed delta rows and matrix confirmation

After the signed-proposal round, each source helper `u` chooses fresh random
deltas for every other old helper `v` and sets its own remainder so that:

```
w_u = sum_(v in U) delta_{v,u}
```

It privately sends each `delta_{v,u}` to `v` using the `outer-enroll-delta`
channel with `params_hash`. A zero delta is legal. Delta commitments use
`point_ext33`, so the point at infinity is represented by 33 zero bytes:

```
D_{v,u} = delta_{v,u} * G
```

For each source row `u`, the source signs:

```
row_hash = TH("Confederation/outer-enroll/row",
              params_hash || source_role_id || ephemeral_pubnonce
              || ser(D_{0,u} || ... || D_{m-1,u}))
```

with its host key, where `m = |U|`. Each recipient verifies its decrypted scalar
against `D_{v,u}`. Every helper verifies every row signature and checks every
row against the authenticated old public share:

```
sum_(v in U) D_{v,u} = W_u * P_{g,i}
```

The complete matrix is canonical in source-row then destination-column order.
It is encoded as `u32 source_count` followed by that many rows, each encoded as
`u32 destination_count` followed by exactly `source_count` `point_ext33`
commitments. Every evaluation-hash array is encoded as `u32 count` followed by
exactly the new-RPD role count of 32-byte hashes in flattened role order.

Its hash and each helper's confirmation are:

```
matrix_hash = TH("Confederation/outer-enroll/matrix",
                 params_hash || ser(complete delta commitment matrix))
confirmation = Sign_host(
    TH("Confederation/outer-enroll/confirm", params_hash || matrix_hash))
```

Each old helper `v` computes only `sigma_v = sum_(u in U) delta_{v,u}`, so
`sum_v sigma_v = y_h`. No delta is sent to the new group. A helper releases no
masked dealing evaluation until it has verified every row and holds every
helper's confirmation for the identical matrix hash. This prevents split helper
sets, substituted rows, and unapproved recipients from passing local checks.

### 11.3 Signed dealing and recipient verification

Only after the matrix-confirmation barrier, each old helper `v` creates a fresh
inner polynomial `Q_{v,h}` of degree at most `t_h-1` with
`Q_{v,h}(0) = sigma_v`. For each new-RPD recipient `j`, its evaluation hash is:

```
evaluation_hash = TH("Confederation/outer-enroll/evaluation",
                     params_hash || role_id || recipient_role_id || ciphertext)
```

Its dealing record contains `role_id`, `matrix_hash`, every nonconstant
commitment of `Q_{v,h}`, the flattened new-RPD evaluation-hash array, and a
host signature on:

```
TH("Confederation/outer-enroll/dealing",
   params_hash || matrix_hash || role_id || ephemeral_pubnonce
   || ser(Q_{v,h} nonconstant commitments)
   || ser(evaluation_hash array))
```

Everyone derives the constant commitment and verifies publicly that:

```
Q_{v,h}(0) * G = sum_(u in U) D_{v,u}
```

Each new admin `j` privately receives `q_{v,h,j} = Q_{v,h}(beta_{h,j})` through
the `outer-enroll-deal` channel with `params_hash`. Before using an evaluation,
the recipient verifies the signed proposal and every matrix confirmation, the
dealing-record signature, its own evaluation hash, and the derived constant
commitment. The channel's `ephemeral_pubnonce` must equal the signed row or
dealing record's nonce. Existing admins use their installed old RPD and KSD.
A newly enrolled admin authenticates the old descriptors from the complete
signed proposal evidence plus an independently trusted source, never from the
coordinator alone. It then checks:

```
q_{v,h,j} * G = sum_l (beta_{h,j})^l * Q_{v,h,l}
```

The new group's joint polynomial is `f_h(u) = sum_(v in U) Q_{v,h}(u)`. Each new
admin sums only its verified evaluations to obtain `s_{h,j}` and checks:

```
s_{h,j} * G = sum_l (beta_{h,j})^l * B_{h,l} = P_{h,j}
f_h(0) * G = sum_k (alpha_h)^k * A_k = Y_h
```

before acknowledging the derived new KSD. A wrong delta or evaluation is visible
only to its recipient; unless the signed record or digest distinguishes the
sender from the coordinator, the fault is role-or-coordinator ambiguity and does
not justify automatic blame.

A new inner quorum can recover each `sigma_v` and `y_h`. More generally, any
coalition learns at most the sum of the weighted shares of helpers outside that
coalition, together with what its own old and new shares already determine. It
does not learn an outside helper's individual weighted share or leaf share.
When exactly one helper is outside the coalition, this statement applies only
if the coalition is not authorized in the new configuration; an authorized
coalition is entitled to the resulting secret anyway. These statements depend
on the signed-proposal and matrix-confirmation rounds.

Adding a group increments `config_seq`, initializes its epoch to 1, and leaves
other epochs unchanged. Rebuilding or replacing a group increments its
`share_epoch_g` but does not revoke the replaced roster or change `y_h`; see
section 12 and the security claims. Every new share receives a RecoveryPackage.

## 12. General nested resharing

General resharing replaces the outer and inner polynomials while preserving X.
It supports rotation, removal, replacement, and threshold changes. The helper
checks of section 11.1, the one-record-per-parameter-hash rule, and the
recipient checks and privacy condition of section 11.3 apply to resharing as
well as to outer enrollment and rebuild.

Define the new configuration with `T' >= 2`, new contiguous groups and roles,
and new thresholds `t'_h >= 2`. Every remaining role generates a fresh host key
whose public x-coordinate differs from every host public key in the old RPD.

For each continuing role, a `HostRotationRecord` contains, in order:

1. old and new `role_id` values;
2. `hash32 old_RPD_hash`;
3. `point33 new_host_pubkey`;
4. `hash32 operation_session_id`;
5. `old_host_signature64` and `new_host_signature64`.

The role maps by `entity_id`: the old and new role must have the same attested
entity, and every remaining old role has exactly one record. The hashes are:

```
rotation_hash = TH("Confederation/reshare/host-rotation",
                   old_RPD_hash || old_role_id || new_role_id
                   || new_host_pubkey || operation_session_id)
old_host_signature = Sign_old_host(rotation_hash)
new_host_signature = Sign_new_host(
    TH("Confederation/reshare/host-proof", rotation_hash))
```

A **continuing entity** is one whose `entity_id` occurs in both RPDs. A
**remaining role** is a role in the new RPD; helpers are old-RPD roles selected
by the proposal, whether or not they remain. For every rotation record, every
helper checks all of the following:

- `old_RPD_hash` and `operation_session_id` equal the proposal's old RPD hash
  and `proposal_session_id`;
- the old role exists in the old RPD, and each old and new role appears at most
  once across all records;
- old and new `entity_id` values are equal;
- `new_host_pubkey` equals the host key of `new_role_id` in the new RPD;
- every new role without a record has an `entity_id` absent from the old RPD;
- every old role without a record has an `entity_id` absent from the new RPD.

Thus every continuing entity has exactly one record and cannot be removed or
replaced by omission. Every new role without a record is genuinely new to the
configuration. A role may hold several distinct role IDs, each with its own
record.

Every helper verifies both signatures for every record, checks the entity map
and the old/new role assignment against its own policy, and verifies that its
own entry contains the fresh key it generated. A continuing non-helper's key
therefore has the same old-key authorization as a helper's key. The old host key
authorizes the transition; the new key acknowledges receipt. Rotation signed by
an exposed old key does not heal that exposure: healing is limited to
unexposed old keys unless the entity is re-attested outside the protocol.

The reshare parameter hash is:

```
params_hash = TH("Confederation/reshare/params",
                 u32(version) || u32(operation)
                 || old_RPD_hash || old_KSD_hash || new_RPD_hash
                 || ser(all HostRotationRecords in old flattened role order)
                 || u32(UINT32_MAX) || u32(0)
                 || ser(ordered helper array U)
                 || proposal_session_id)
```

No rotation record is valid for another predecessor or session. The new KSD's
`operation_session_id` is `params_hash`. Every old RPD role signs
`TH("Confederation/reshare/proposal", params_hash || role_id)` with its old
host key, and no delta is sent until every old role's proposal signature has
been verified.

Choose an old authorized coalition and define, for every old helper `u = (g,i)`:

```
W_u = Lambda_g(0) * lambda_{g,i}(0)
w_u = W_u * s_{g,i}
```

so `sum_u w_u = x`. The reshare parameter hash uses
`Confederation/reshare/params`, operation `reshare`, `target_group_id =
UINT32_MAX`, and `target_coordinate = 0`; the new RPD commits to every target
group and threshold. Every old RPD role countersigns that hash before any
delta is sent.

Mask the weighted values using the signed rows and matrix confirmation in
section 11.2, replacing the domains with `Confederation/reshare/row`,
`Confederation/reshare/matrix`, and `Confederation/reshare/confirm`, and using
the `reshare-delta` channel with `params_hash`. Each old helper obtains only a
masked `sigma_v`, with `sum_v sigma_v = x`. No helper releases evaluations until
every helper has confirmed the same matrix.

Every old helper `v` then generates:

1. a fresh outer polynomial `F_v` of degree at most `T'-1` with:

   ```
   F_v(0) = sigma_v
   ```

2. for every new group `h`, a fresh inner polynomial `f_{v,h}` of degree at most
   `t'_h-1` with:

   ```
   f_{v,h}(0) = F_v(alpha'_h)
   ```

The dealing record contains `v`'s outer commitments, every group's nonconstant
inner commitments, `matrix_hash`, `ephemeral_pubnonce`, and the flattened new-RPD
evaluation-hash array. Each evaluation hash uses
`Confederation/reshare/evaluation` over `params_hash`, the dealer and recipient
roles, and the ciphertext. The host signature is computed over:

```
TH("Confederation/reshare/dealing",
   params_hash || matrix_hash || role_id || ephemeral_pubnonce
   || ser(outer nonconstant commitments)
   || ser(every group's inner nonconstant commitments)
   || ser(evaluation_hash array))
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

Before using an evaluation, each new admin verifies the dealing-record
signature and checks that evaluation against `v`'s commitments for group `h`.
It then sums only verified evaluations:

```
s'_{h,j} = sum_v f_{v,h}(beta'_{h,j})
```

Finalization verifies:

```
A'_0 = X
B'_{h,0} = sum_k (alpha'_h)^k * A'_k
s'_{h,j} * G = sum_l (beta'_{h,j})^l * B'_{h,l}
```

A new authorized coalition can recover the masked column sums and X. Any
coalition learns at most the sum of the weighted shares of helpers outside it,
plus what its own old and new shares already determine, not an outside helper's
individual weighted share.

General resharing increments `outer_epoch`, every affected group's
`share_epoch_g`, and `config_seq`. Every remaining admin receives a new share
and RecoveryPackage. Removed roles are absent from the new contiguous roster and
cannot be rebound. Only general resharing replaces the outer polynomial and can
remove an exposed group share; an old authorized coalition that retains its old
shares remains authorized for the old epoch regardless of software labels.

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

Every secret state object is single-use unless explicitly documented otherwise.
Protocol faults never result in silent dealer exclusion or a reduced helper set.
Abort behavior depends on what has already left the role:

Before any evaluation or protocol signature is released, abort discards the
attempt and permits a fresh session identifier and fresh randomness. The
operation-specific rules then differ:

- **Initial DKG:** after evaluations but before acknowledgment, abort allows a
  retry with any RPD; no reshare is possible before a key exists. After
  acknowledgment, the role never erases that share or recovery data merely due
  to timeout, a new attempt, or another installed genesis. Installing one
  genesis does not close or supersede another pending genesis. A retry after
  acknowledgment requires a different RPD hash, and the application must retain
  every pending certificate candidate.
- **Outer enrollment, rebuild, and general resharing (operations 4 to 6):**
  attempts are keyed by `outer_epoch` and the hash of the outer commitments,
  never merely by an RPD/KSD pair. Admin enrollment, repair, and group refresh
  (operations 1 to 3) never clear that record; only a reshare installation
  starts a new outer epoch, and even then disclosure history is retained.
  Helpers use explicit states: `signed`, `confirmed`, `dealt`, and `abandoned`.
  Before any evaluation is dealt, a helper may mark an attempt abandoned,
  because its own delta still hides its masked sum. After the first evaluation,
  the attempt is disclosed for the outer epoch and cannot be abandoned.
  A disclosed enrollment or rebuild may be retried with the same target and
  roster or replaced by a general reshare. A disclosed reshare may be replaced
  by any reshare. This provides an exit even when a new admin never
  acknowledges.
- Before signing a proposal, every helper performs the section 5 access
  analysis over every open, disclosed, and proposed roster in the current
  outer epoch. It rejects the proposal if any coalition could assemble an
  authorized outer set from those attempted rosters without being authorized
  in the proposed configuration. This is a mandatory helper check, not only an
  application duty.
- Every old RPD role must countersign the proposal before any delta is sent.
  Thus any two valid proposal-evidence sets share every old role, including
  proposals from otherwise disjoint helper coalitions. A helper refuses a
  second or different proposal while the first is not abandoned or resolved.
  Version 1 deliberately requires full-roster availability for masked
  proposals rather than depending on a serializer trusted by the coordinator.

Installation closes an attempt only after its certificate is validated and its
disclosure is recorded; application resolution must preserve the pending-
certificate and disclosure history rather than authorize erasure of a possibly
completable genesis.

After a verified final state is installed, each role erases superseded leaf
shares, RecoveryPackages, deltas, masked sums, dealer polynomials, secret
nonces, superseded host secrets, and investigation plaintext. An aborted attempt's disclosed material is
retained or erased only according to the application's recorded-disclosure
policy; erasure does not undo disclosure or revoke a coalition that was
authorized in any earlier state.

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
