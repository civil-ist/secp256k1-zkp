#!/usr/bin/env python3
"""Generate independent confederation M0 vectors and a future C test header.

This is a stdlib-only algebraic reference model, not a security proof and not a
claim that the protocol is reviewed. It implements secp256k1 arithmetic directly
and checks DKG, summed-ciphertext verification, investigation, Option A signing,
transition-certificate evidence, recovery envelopes, and BIP340 verification
before writing:

  src/modules/confederation/vectors.h
  doc/confederation-vectors.json
"""

import copy
import hashlib
import hmac
import itertools
import json
import random
from pathlib import Path

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)
ZERO32 = bytes(32)
RNG = random.Random(0xC0FFEE)


def rnd():
    value = RNG.randrange(1, Q)
    assert value != 0
    return value


def rnd32():
    return rnd().to_bytes(32, "big")


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return (x, (lam * (a[0] - x) - a[1]) % P)


def point_mul(a, scalar):
    result = None
    scalar %= Q
    while scalar:
        if scalar & 1:
            result = point_add(result, a)
        a = point_add(a, a)
        scalar >>= 1
    return result


def point_sum(points):
    result = None
    for point in points:
        result = point_add(result, point)
    return result


def cbytes(point):
    assert point is not None
    return bytes([2 + (point[1] & 1)]) + point[0].to_bytes(32, "big")


def cbytes_ext(point):
    return bytes(33) if point is None else cbytes(point)


def xonly(point):
    return point[0].to_bytes(32, "big")


def ser32(value):
    return value.to_bytes(4, "big")


def ser64(value):
    return value.to_bytes(8, "big")


def th(tag, message):
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + message).digest()


def poly(coeffs, x):
    return sum(coeff * pow(x, k, Q) for k, coeff in enumerate(coeffs)) % Q


def commit(coeffs):
    return [point_mul(G, coeff) for coeff in coeffs]


def lagrange(ids, role, at=0):
    num = 1
    den = 1
    for other in ids:
        if other == role:
            continue
        num = num * (at - other) % Q
        den = den * (role - other) % Q
    return num * pow(den, -1, Q) % Q


def bip340_sign(seckey, message, aux):
    pub = point_mul(G, seckey)
    if pub[1] & 1:
        seckey = Q - seckey
    px = xonly(pub)
    masked = bytes(a ^ b for a, b in zip(seckey.to_bytes(32, "big"), th("BIP0340/aux", aux)))
    nonce = int.from_bytes(th("BIP0340/nonce", masked + px + message), "big") % Q
    assert nonce != 0
    r_point = point_mul(G, nonce)
    if r_point[1] & 1:
        nonce = Q - nonce
    e = int.from_bytes(th("BIP0340/challenge", xonly(r_point) + px + message), "big") % Q
    return xonly(r_point) + ((nonce + e * seckey) % Q).to_bytes(32, "big")


def bip340_verify(pubkey, signature, message):
    if len(signature) != 64:
        return False
    r_x = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if r_x >= P or s >= Q:
        return False
    if pubkey[1] & 1:
        pubkey = (pubkey[0], P - pubkey[1])
    e = int.from_bytes(th("BIP0340/challenge", signature[:32] + xonly(pubkey) + message), "big") % Q
    r = point_add(point_mul(G, s), point_mul(pubkey, Q - e))
    return r is not None and not (r[1] & 1) and r[0] == r_x


def roles(rpd):
    return [(group["group_id"], role["admin_id"])
            for group in rpd["groups"] for role in group["roles"]]


def role_record(rpd, role):
    group_id, admin_id = role
    return rpd["groups"][group_id]["roles"][admin_id]


def encode_rpd(rpd):
    out = b"CRPD" + ser32(1) + ser64(rpd["config_seq"]) + ser64(rpd["outer_epoch"])
    out += rpd["previous_rpd_hash"] + ser32(rpd["threshold"])
    out += ser32(len(rpd["groups"])) + rpd["attestation_ref"]
    for group in rpd["groups"]:
        out += ser32(group["group_id"]) + ser64(group["share_epoch"])
        out += ser32(group["threshold"]) + ser32(len(group["roles"]))
        for role in group["roles"]:
            out += ser32(role["admin_id"]) + role["entity_id"] + role["host_pubkey"]
    return out


def encode_ksd(ksd):
    out = b"CKSD" + ser32(1) + ksd["rpd_hash"] + ksd["session_id"]
    out += cbytes(ksd["X"]) + ser32(len(ksd["outer_commitments"]))
    for point in ksd["outer_commitments"]:
        out += cbytes(point)
    for vector in ksd["inner_commitments"]:
        out += ser32(len(vector))
        for point in vector:
            out += cbytes(point)
    out += ser32(len(ksd["pubshares"]))
    for point in ksd["pubshares"]:
        out += cbytes(point)
    return out


def make_rpd():
    rpd = {
        "config_seq": 1,
        "outer_epoch": 1,
        "previous_rpd_hash": ZERO32,
        "threshold": 2,
        "attestation_ref": hashlib.sha256(b"confederation-example-attestation").digest(),
        "groups": [],
    }
    flattened = 0
    for group_id in range(3):
        group = {"group_id": group_id, "share_epoch": 1, "threshold": 2, "roles": []}
        for admin_id in range(3):
            hostsec = 0x1000 + flattened + 1
            hostpub = point_mul(G, hostsec)
            group["roles"].append({
                "admin_id": admin_id,
                "entity_id": hashlib.sha256(f"entity-{flattened}".encode()).digest(),
                "host_pubkey": cbytes(hostpub),
                "hostsec": hostsec,
            })
            flattened += 1
        rpd["groups"].append(group)
    rpd["hash"] = th("Confederation/rpd", encode_rpd(rpd))
    return rpd


def make_small_rpd():
    rpd = copy.deepcopy(make_rpd())
    rpd["groups"] = rpd["groups"][:2]
    for group in rpd["groups"]:
        group["roles"] = group["roles"][:2]
    rpd["hash"] = th("Confederation/rpd", encode_rpd(rpd))
    return rpd


def pad_context(rpd, session_context, sender, recipient, ephemeral_pub, message_index=0,
                operation=0, old_ksd=None, new_rpd=None, params_hash=ZERO32,
                helpers=None, target_group=None, target_share_epoch=0):
    sender_record = role_record(rpd, sender)
    recipient_rpd = rpd if new_rpd is None else new_rpd
    recipient_record = role_record(recipient_rpd, recipient)
    recipient_index = roles(recipient_rpd).index(recipient)
    is_dkg = operation == 0
    out = ser32(1) + ser32(operation) + rpd["hash"]
    out += old_ksd["hash"] if old_ksd is not None else ZERO32
    out += recipient_rpd["hash"] if new_rpd is not None else ZERO32
    out += ZERO32
    out += ser64(0 if is_dkg else rpd["config_seq"])
    out += ser64(0 if is_dkg else rpd["outer_epoch"])
    out += ser64(target_share_epoch) + session_context + params_hash
    if target_group is None:
        out += ser32(0xFFFFFFFF) + ser32(0)
    else:
        out += ser32(target_group) + ser32(target_group + 1)
    out += encode_roles([] if helpers is None else helpers)
    out += encode_role(sender) + encode_role(recipient)
    out += sender_record["host_pubkey"] + recipient_record["host_pubkey"]
    out += cbytes(ephemeral_pub) + ser32(recipient_index) + ser32(message_index)
    return out


def decompress(pubkey):
    x = int.from_bytes(pubkey[1:], "big")
    y_squared = (pow(x, 3, P) + 7) % P
    y = pow(y_squared, (P + 1) // 4, P)
    if (y & 1) != (pubkey[0] & 1):
        y = P - y
    return (x, y)


def channel_pad(rpd, session_id, sender, recipient, ephemeral_sec, ephemeral_pub):
    context = pad_context(rpd, session_id, sender, recipient, ephemeral_pub)
    if sender == recipient:
        secret = role_record(rpd, sender)["hostsec"]
        return int.from_bytes(th("Confederation/dkg/self_pad", secret.to_bytes(32, "big") + context), "big") % Q
    recipient_pub = role_record(rpd, recipient)["host_pubkey"]
    shared = point_mul(decompress(recipient_pub), ephemeral_sec)
    return int.from_bytes(th("Confederation/dkg/pad", xonly(shared) + context), "big") % Q


def recipient_channel_pad(rpd, session_seed, sender, recipient, ephemeral_pub, recipient_sec):
    context = pad_context(rpd, session_seed, sender, recipient, ephemeral_pub)
    if sender == recipient:
        return int.from_bytes(th("Confederation/dkg/self_pad", recipient_sec.to_bytes(32, "big") + context), "big") % Q
    shared = point_mul(ephemeral_pub, recipient_sec)
    return int.from_bytes(th("Confederation/dkg/pad", xonly(shared) + context), "big") % Q


def masked_channel_pad(rpd, old_ksd, new_rpd, operation, params_hash, target_group,
                       helpers, session_id, sender, recipient, ephemeral_sec, ephemeral_pub,
                       message_index=0):
    names = {10: "outer-enroll-delta", 11: "outer-enroll-deal",
             13: "reshare-delta", 14: "reshare-deal"}
    name = names[operation]
    target_epoch = 0 if target_group is None else new_rpd["groups"][target_group]["share_epoch"]
    context = pad_context(rpd, session_id, sender, recipient, ephemeral_pub, message_index,
                          operation, old_ksd, new_rpd, params_hash, helpers,
                          target_group, target_epoch)
    if sender == recipient:
        secret = role_record(new_rpd, recipient)["hostsec"]
        return int.from_bytes(th(f"Confederation/{name}/self_pad",
                                 secret.to_bytes(32, "big") + context), "big") % Q
    recipient_pub = role_record(new_rpd, recipient)["host_pubkey"]
    shared = point_mul(decompress(recipient_pub), ephemeral_sec)
    return int.from_bytes(th(f"Confederation/{name}/pad", xonly(shared) + context), "big") % Q


def encode_dealer_record(rpd, dealer, include_signature=True):
    out = encode_role(dealer["role"]) + ser32(len(dealer["outer_commitments"]))
    for point in dealer["outer_commitments"]:
        out += cbytes(point)
    for group in rpd["groups"]:
        vector = dealer["inner_commitments"][group["group_id"]]
        out += ser32(len(vector) - 1)
        for point in vector[1:]:
            out += cbytes(point)
    out += dealer["pop"] + cbytes(dealer["ephemeral_pub"]) + dealer["evaluation_digest"]
    if include_signature:
        out += dealer["record_signature"]
    return out


def dealer_evaluation_digest(rpd, session_seed, dealer):
    vector = [dealer["evaluations"][role][2].to_bytes(32, "big") for role in roles(rpd)]
    return th("Confederation/dkg/evaluations",
              rpd["hash"] + session_seed + encode_role(dealer["role"])
              + ser32(len(vector)) + b"".join(vector))


def verify_dealer_record(rpd, session_seed, dealer):
    role = dealer["role"]
    if dealer_evaluation_digest(rpd, session_seed, dealer) != dealer["evaluation_digest"]:
        return False
    unsigned = encode_dealer_record(rpd, dealer, False)
    if unsigned + dealer["record_signature"] != dealer["record"]:
        return False
    record_hash = th("Confederation/dkg/record", rpd["hash"] + session_seed + unsigned)
    hostpub = point_mul(G, role_record(rpd, role)["hostsec"])
    if not bip340_verify(hostpub, dealer["record_signature"], record_hash):
        return False
    pop_message = th("Confederation/dkg/pop",
                     rpd["hash"] + session_seed + encode_role(role)
                     + cbytes(dealer["outer_commitments"][0]))
    return bip340_verify(dealer["outer_commitments"][0], dealer["pop"], pop_message)


def encode_coordinator_broadcast(rpd, session_seed, dealers, ciphertexts):
    all_roles = roles(rpd)
    out = rpd["hash"] + session_seed + ser32(len(dealers))
    for dealer in dealers:
        out += dealer["record"]
    out += ser32(len(all_roles))
    for role in all_roles:
        out += (sum(ciphertexts[role]) % Q).to_bytes(32, "big")
    return out


def dealer_scalar(seed, label, operation="dkg"):
    value = int.from_bytes(th(f"Confederation/{operation}/dealer_seed", seed + label), "big") % Q
    assert value != 0
    return value


def read_u32(data, offset):
    return int.from_bytes(data[offset:offset + 4], "big"), offset + 4


def parse_dealer_record(rpd, data, offset):
    start = offset
    group_id, offset = read_u32(data, offset)
    admin_id, offset = read_u32(data, offset)
    outer_count, offset = read_u32(data, offset)
    outer = []
    for _ in range(outer_count):
        outer.append(data[offset:offset + 33])
        offset += 33
    inners = {}
    for group in rpd["groups"]:
        count, offset = read_u32(data, offset)
        vector = []
        for _ in range(count):
            vector.append(data[offset:offset + 33])
            offset += 33
        inners[group["group_id"]] = vector
    pop = data[offset:offset + 64]
    offset += 64
    ephemeral_pub = data[offset:offset + 33]
    offset += 33
    evaluation_digest = data[offset:offset + 32]
    offset += 32
    signature = data[offset:offset + 64]
    offset += 64
    return {
        "role": (group_id, admin_id),
        "outer_commitments": outer,
        "inner_commitments": inners,
        "pop": pop,
        "ephemeral_pub": ephemeral_pub,
        "evaluation_digest": evaluation_digest,
        "record_signature": signature,
        "unsigned": data[start:offset - 64],
        "record": data[start:offset],
    }, offset


def parse_coordinator_broadcast(rpd, broadcast):
    rpd_hash = broadcast[:32]
    assert rpd_hash == rpd["hash"]
    session_seed = broadcast[32:64]
    count, offset = read_u32(broadcast, 64)
    assert count == len(roles(rpd))
    records = []
    for _ in range(count):
        record, offset = parse_dealer_record(rpd, broadcast, offset)
        records.append(record)
    recipient_count, offset = read_u32(broadcast, offset)
    assert recipient_count == len(roles(rpd))
    summed = []
    for _ in range(recipient_count):
        summed.append(int.from_bytes(broadcast[offset:offset + 32], "big"))
        offset += 32
    assert offset == len(broadcast)
    assert [record["role"] for record in records] == roles(rpd)
    return session_seed, records, summed


def recipient_verify_from_broadcast(rpd, broadcast, recipient, own_record):
    session_seed, records, summed = parse_coordinator_broadcast(rpd, broadcast)
    for record in records:
        record_hash = th("Confederation/dkg/record", rpd["hash"] + session_seed + record["unsigned"])
        hostpub = point_mul(G, role_record(rpd, record["role"])["hostsec"])
        assert bip340_verify(hostpub, record["record_signature"], record_hash)
        pop_message = th("Confederation/dkg/pop", rpd["hash"] + session_seed
                         + encode_role(record["role"]) + record["outer_commitments"][0])
        assert bip340_verify(decompress(record["outer_commitments"][0]), record["pop"], pop_message)
    own = next(record for record in records if record["role"] == recipient)
    assert own["record"] == own_record

    outer = [point_sum([decompress(record["outer_commitments"][k]) for record in records])
             for k in range(rpd["threshold"])]
    inner = []
    pubshares = []
    for group in rpd["groups"]:
        group_id = group["group_id"]
        constant = point_sum([point_add(decompress(record["outer_commitments"][0]),
                                       point_mul(decompress(record["outer_commitments"][1]), group_id + 1))
                              for record in records])
        nonconstant = point_sum([decompress(record["inner_commitments"][group_id][0])
                                 for record in records])
        inner.append([constant, nonconstant])
        for role in group["roles"]:
            pubshares.append(point_add(constant, point_mul(nonconstant, role["admin_id"] + 1)))
    operation_session_id = th("Confederation/dkg/transcript", broadcast)
    ksd = {"rpd_hash": rpd["hash"], "session_id": operation_session_id,
           "X": outer[0], "outer_commitments": outer,
           "inner_commitments": inner, "pubshares": pubshares}
    ksd["hash"] = th("Confederation/ksd", encode_ksd(ksd))

    hostsec = role_record(rpd, recipient)["hostsec"]
    pad_sum = 0
    for record in records:
        pad_sum = (pad_sum + recipient_channel_pad(rpd, session_seed, record["role"], recipient,
                                                  decompress(record["ephemeral_pub"]), hostsec)) % Q
    recipient_index = roles(rpd).index(recipient)
    share = (summed[recipient_index] - pad_sum) % Q
    assert point_mul(G, share) == pubshares[recipient_index]
    return share, ksd


def masked_recipient_pad(rpd, old_ksd, new_rpd, operation, params_hash, target_group,
                         helpers, session_id, sender, recipient, ephemeral_pub, recipient_sec,
                         message_index=0):
    names = {10: "outer-enroll-delta", 11: "outer-enroll-deal",
             13: "reshare-delta", 14: "reshare-deal"}
    name = names[operation]
    target_epoch = 0 if target_group is None else new_rpd["groups"][target_group]["share_epoch"]
    context = pad_context(rpd, session_id, sender, recipient, ephemeral_pub, message_index,
                          operation, old_ksd, new_rpd, params_hash, helpers,
                          target_group, target_epoch)
    if sender == recipient:
        return int.from_bytes(th(f"Confederation/{name}/self_pad",
                                 recipient_sec.to_bytes(32, "big") + context), "big") % Q
    shared = point_mul(ephemeral_pub, recipient_sec)
    return int.from_bytes(th(f"Confederation/{name}/pad", xonly(shared) + context), "big") % Q


def run_dkg(rpd, dealer_seeds=None, deterministic_signatures=False):
    session_id = hashlib.sha256(b"confederation-dkg-session").digest()
    all_roles = roles(rpd)
    dealers = []
    ciphertexts = {role: [] for role in all_roles}
    plaintext_sums = {role: 0 for role in all_roles}
    pad_sums = {role: 0 for role in all_roles}
    for sender in all_roles:
        dealer_seed = rnd32() if dealer_seeds is None else dealer_seeds[sender]
        ephemeral_sec = dealer_scalar(dealer_seed, b"nonce")
        outer = [dealer_scalar(dealer_seed, f"outer-{k}".encode()) for k in range(2)]
        inners = {}
        for group in rpd["groups"]:
            group_id = group["group_id"]
            inners[group_id] = [poly(outer, group_id + 1),
                                dealer_scalar(dealer_seed, f"inner-{group_id}-1".encode())]
        dealer = {"role": sender, "outer": outer, "inners": inners,
                  "outer_commitments": commit(outer),
                  "inner_commitments": {g: commit(c) for g, c in inners.items()}}
        pop_message = th("Confederation/dkg/pop",
                         rpd["hash"] + session_id + ser32(sender[0]) + ser32(sender[1])
                         + cbytes(dealer["outer_commitments"][0]))
        dealer["pop"] = bip340_sign(outer[0], pop_message, ZERO32 if deterministic_signatures else rnd32())
        ephemeral_pub = point_mul(G, ephemeral_sec)
        dealer["ephemeral_sec"] = ephemeral_sec
        dealer["ephemeral_pub"] = ephemeral_pub
        dealer["evaluations"] = {}
        for recipient in all_roles:
            group_id, admin_id = recipient
            plaintext = poly(inners[group_id], admin_id + 1)
            pad = channel_pad(rpd, session_id, sender, recipient, ephemeral_sec, ephemeral_pub)
            ciphertext = (plaintext + pad) % Q
            dealer["evaluations"][recipient] = (plaintext, pad, ciphertext)
            ciphertexts[recipient].append(ciphertext)
            plaintext_sums[recipient] = (plaintext_sums[recipient] + plaintext) % Q
            pad_sums[recipient] = (pad_sums[recipient] + pad) % Q
        dealers.append(dealer)

    session_seed = session_id
    for dealer in dealers:
        dealer["evaluation_digest"] = dealer_evaluation_digest(rpd, session_seed, dealer)
        unsigned = encode_dealer_record(rpd, dealer, False)
        record_hash = th("Confederation/dkg/record", rpd["hash"] + session_seed + unsigned)
        hostsec = role_record(rpd, dealer["role"])["hostsec"]
        dealer["record_signature"] = bip340_sign(hostsec, record_hash, ZERO32 if deterministic_signatures else rnd32())
        dealer["record"] = encode_dealer_record(rpd, dealer)
        assert verify_dealer_record(rpd, session_seed, dealer)

    broadcast = encode_coordinator_broadcast(rpd, session_seed, dealers, ciphertexts)
    session_id = th("Confederation/dkg/transcript", broadcast)
    victim = dealers[0]
    substituted = dict(victim)
    substituted["outer_commitments"] = list(victim["outer_commitments"])
    substituted_constant = rnd()
    substituted["outer_commitments"][0] = point_mul(G, substituted_constant)
    substituted_pop_message = th("Confederation/dkg/pop",
                                 rpd["hash"] + session_seed + encode_role(victim["role"])
                                 + cbytes(substituted["outer_commitments"][0]))
    substituted["pop"] = bip340_sign(substituted_constant, substituted_pop_message, rnd32())
    substituted["record"] = encode_dealer_record(rpd, substituted)
    assert bip340_verify(substituted["outer_commitments"][0], substituted["pop"], substituted_pop_message)
    substitution_rejected = not verify_dealer_record(rpd, session_seed, substituted)
    assert substitution_rejected
    assert substituted["record"] != victim["record"]
    substituted_broadcast = bytearray(broadcast)
    record_start = len(rpd["hash"]) + len(session_seed) + 4
    substituted_broadcast[record_start:record_start + len(victim["record"])] = substituted["record"]
    assert th("Confederation/dkg/transcript", bytes(substituted_broadcast)) != session_id
    rejected = False
    try:
        recipient_verify_from_broadcast(rpd, bytes(substituted_broadcast), victim["role"], victim["record"])
    except AssertionError:
        rejected = True
    assert rejected
    resigned = dict(substituted)
    unsigned = encode_dealer_record(rpd, resigned, False)
    record_hash = th("Confederation/dkg/record", rpd["hash"] + session_seed + unsigned)
    resigned["record_signature"] = bip340_sign(role_record(rpd, victim["role"])["hostsec"], record_hash, rnd32())
    resigned["record"] = encode_dealer_record(rpd, resigned)
    resigned_broadcast = bytearray(broadcast)
    resigned_broadcast[record_start:record_start + len(victim["record"])] = resigned["record"]
    rejected = False
    try:
        recipient_verify_from_broadcast(rpd, bytes(resigned_broadcast), victim["role"], victim["record"])
    except AssertionError:
        rejected = True
    assert rejected

    shares = {}
    pubshares = []
    for recipient in all_roles:
        group_id, admin_id = recipient
        aggregate = sum(ciphertexts[recipient]) % Q
        share = (aggregate - pad_sums[recipient]) % Q
        assert share == plaintext_sums[recipient]
        shares[recipient] = share
        pubshares.append(point_mul(G, share))

    outer_commitments = [point_sum([dealer["outer_commitments"][k] for dealer in dealers])
                         for k in range(2)]
    inner_commitments = []
    for group in rpd["groups"]:
        group_id = group["group_id"]
        constant = point_sum([dealer["outer_commitments"][0] for dealer in dealers])
        constant = point_add(constant, point_mul(outer_commitments[1], group_id + 1))
        nonconstant = point_sum([dealer["inner_commitments"][group_id][1] for dealer in dealers])
        inner_commitments.append([constant, nonconstant])

    pubshares = []
    for group in rpd["groups"]:
        vector = inner_commitments[group["group_id"]]
        for role in group["roles"]:
            pubshares.append(point_add(vector[0], point_mul(vector[1], role["admin_id"] + 1)))

    ksd = {
        "rpd_hash": rpd["hash"],
        "session_id": session_id,
        "X": outer_commitments[0],
        "outer_commitments": outer_commitments,
        "inner_commitments": inner_commitments,
        "pubshares": pubshares,
    }
    ksd["hash"] = th("Confederation/ksd", encode_ksd(ksd))

    for recipient in all_roles:
        own_record = next(dealer["record"] for dealer in dealers if dealer["role"] == recipient)
        recipient_share, recipient_ksd = recipient_verify_from_broadcast(rpd, broadcast, recipient, own_record)
        assert recipient_share == shares[recipient]
        assert encode_ksd(recipient_ksd) == encode_ksd(ksd)

    for group in rpd["groups"]:
        group_id = group["group_id"]
        for subset in itertools.combinations(range(len(group["roles"])), group["threshold"]):
            coords = [i + 1 for i in subset]
            recovered = sum(lagrange(coords, i + 1) * shares[group_id, i] for i in subset) % Q
            assert point_mul(G, recovered) == inner_commitments[group_id][0]
    for left, right in itertools.combinations([group["group_id"] for group in rpd["groups"]], rpd["threshold"]):
        y_left = sum(lagrange([1, 2], i + 1) * shares[left, i] for i in (0, 1)) % Q
        y_right = sum(lagrange([1, 2], i + 1) * shares[right, i] for i in (0, 1)) % Q
        coords = [left + 1, right + 1]
        x = (lagrange(coords, left + 1) * y_left + lagrange(coords, right + 1) * y_right) % Q
        assert point_mul(G, x) == ksd["X"]
    for recipient, share in shares.items():
        assert point_mul(G, share) == ksd["pubshares"][roles(rpd).index(recipient)]

    # A corrupted dealer evaluation is invisible to the coordinator but is found
    # by the recipient's on-demand investigation.
    investigation_recipient = (0, 0)
    investigation_dealer = dealers[3]
    bad_plaintext, pad, bad_ciphertext = investigation_dealer["evaluations"][investigation_recipient]
    bad_ciphertext = (bad_ciphertext + 1) % Q
    aggregate = sum(ciphertexts[investigation_recipient]) % Q + 1
    bad_share = (aggregate - pad_sums[investigation_recipient]) % Q
    expected_pubshare = ksd["pubshares"][0]
    assert point_mul(G, bad_share) != expected_pubshare
    fault_found = None
    for dealer in dealers:
        plaintext, pad, ciphertext = dealer["evaluations"][investigation_recipient]
        if dealer is investigation_dealer:
            ciphertext = bad_ciphertext
        recovered = (ciphertext - pad) % Q
        group_id, admin_id = investigation_recipient
        constant = point_add(dealer["outer_commitments"][0],
                             point_mul(dealer["outer_commitments"][1], group_id + 1))
        expected = point_add(constant,
                             point_mul(dealer["inner_commitments"][group_id][1], admin_id + 1))
        if point_mul(G, recovered) != expected:
            fault_found = dealer["role"]
            break
    assert fault_found == investigation_dealer["role"]

    investigation_vector = b"".join(investigation_dealer["evaluations"][role][2].to_bytes(32, "big")
                                   for role in all_roles)
    investigation_hash = th("Confederation/dkg/investigation",
                            rpd["hash"] + session_seed + encode_role(investigation_dealer["role"])
                            + ser32(len(dealers)) + investigation_vector)
    assert investigation_hash == th("Confederation/dkg/investigation",
                                    rpd["hash"] + session_seed + encode_role(investigation_dealer["role"])
                                    + ser32(len(dealers)) + investigation_vector)

    coordinator_dealer = copy.deepcopy(investigation_dealer)
    coordinator_dealer["evaluations"][investigation_recipient] = (bad_plaintext, pad, bad_ciphertext)
    assert dealer_evaluation_digest(rpd, session_seed, coordinator_dealer) != investigation_dealer["evaluation_digest"]
    coordinator_fault = True

    dealer_fault_record = copy.deepcopy(investigation_dealer)
    dealer_fault_record["evaluations"][investigation_recipient] = (bad_plaintext + 1, pad, bad_ciphertext)
    dealer_fault_record["evaluation_digest"] = dealer_evaluation_digest(rpd, session_seed, dealer_fault_record)
    unsigned = encode_dealer_record(rpd, dealer_fault_record, False)
    record_hash = th("Confederation/dkg/record", rpd["hash"] + session_seed + unsigned)
    dealer_fault_record["record_signature"] = bip340_sign(role_record(rpd, dealer_fault_record["role"])["hostsec"], record_hash, rnd32())
    dealer_fault_record["record"] = encode_dealer_record(rpd, dealer_fault_record)
    assert verify_dealer_record(rpd, session_seed, dealer_fault_record)
    recovered = (bad_ciphertext - pad) % Q
    group_id, admin_id = investigation_recipient
    constant = point_add(dealer_fault_record["outer_commitments"][0],
                         point_mul(dealer_fault_record["outer_commitments"][1], group_id + 1))
    expected = point_add(constant,
                         point_mul(dealer_fault_record["inner_commitments"][group_id][1], admin_id + 1))
    assert point_mul(G, recovered) != expected
    dealer_fault = True

    for dealer in dealers:
        pop_message = th("Confederation/dkg/pop",
                         rpd["hash"] + session_seed + ser32(dealer["role"][0]) + ser32(dealer["role"][1])
                         + cbytes(dealer["outer_commitments"][0]))
        assert bip340_verify(dealer["outer_commitments"][0], dealer["pop"], pop_message)

    return {"dealers": dealers, "shares": shares, "ksd": ksd,
            "session_seed": session_seed, "broadcast": broadcast,
            # Rejection inputs for the distributed step API: the victim's record replaced with
            # one whose signature no longer verifies, and with one validly signed by the victim's
            # host key but different from what the victim sent (section 7.4 steps 2 and 3).
            "victim_role": victim["role"],
            "substituted_broadcast": bytes(substituted_broadcast),
            "resigned_broadcast": bytes(resigned_broadcast),
            "substitution_rejected": substitution_rejected,
            "investigation_fault_role": fault_found,
            "investigation_response": investigation_hash + investigation_vector,
            "investigation_fault_type": "coordinator",
            "coordinator_fault": coordinator_fault,
            "dealer_fault": dealer_fault}


def tweak_cache(base_x, tweaks):
    current = base_x
    gacc = 1
    tacc = 0
    for tweak, is_xonly in tweaks:
        sign = Q - 1 if is_xonly and (current[1] & 1) else 1
        current = point_mul(current, sign)
        tacc = (tweak + sign * tacc) % Q
        gacc = (sign * gacc) % Q
        current = point_add(current, point_mul(G, tweak))
        assert current is not None
    final_sign = Q - 1 if current[1] & 1 else 1
    gamma = final_sign * gacc % Q
    encoded = b"".join(tweak.to_bytes(32, "big") + bytes([is_xonly]) for tweak, is_xonly in tweaks)
    encoded = ser32(len(tweaks)) + encoded
    cache_hash = th("Confederation/sign/tweak_cache", cbytes(base_x) + encoded)
    return {"Q": current, "g": final_sign, "gamma": gamma, "tacc": tacc,
            "cache_hash": cache_hash, "sequence": encoded}


def encode_d_sign(rpd, ksd, session_id, signer_groups, inner_signers, cache):
    out = b"CSGN" + ser32(1) + session_id + rpd["hash"] + ksd["hash"]
    out += ser64(rpd["config_seq"]) + ser64(rpd["outer_epoch"])
    out += ser32(len(rpd["groups"]))
    for group in rpd["groups"]:
        out += ser32(group["group_id"]) + ser64(group["share_epoch"])
    out += cache["cache_hash"] + cbytes(cache["Q"])
    out += ser32(len(signer_groups))
    for group_id in signer_groups:
        out += ser32(group_id)
    out += ser32(len(inner_signers))
    for group_id, admin_ids in inner_signers:
        out += ser32(group_id) + ser32(len(admin_ids))
        for admin_id in admin_ids:
            out += ser32(admin_id)
    return out


def encode_nonce_transcript(nonces):
    out = b"CNON" + ser32(1) + ser32(len(nonces))
    for (group_id, admin_id), pair in nonces.items():
        out += ser32(group_id) + ser32(admin_id) + cbytes(pair[0]) + cbytes(pair[1])
    return out


def encode_confirmation_certificate(confirmation_hash, confirmations):
    out = b"CCFM" + ser32(1) + confirmation_hash + ser32(len(confirmations))
    for (group_id, admin_id), signature in confirmations.items():
        out += ser32(group_id) + ser32(admin_id) + signature
    return out


def run_signing(rpd, ksd, shares):
    session_id = hashlib.sha256(b"confederation-signing-session").digest()
    signer_groups = [0, 1]
    inner_signers = [(0, [0, 1]), (1, [0, 2])]
    tweak = int.from_bytes(hashlib.sha256(b"confederation-xonly-tweak").digest(), "big") % Q
    cache = tweak_cache(ksd["X"], [(tweak, 1)])
    d_sign = encode_d_sign(rpd, ksd, session_id, signer_groups, inner_signers, cache)
    selected = [(0, 0), (0, 1), (1, 0), (1, 2)]
    message = hashlib.sha256(b"confederation-test-message").digest()
    nonces = {}
    nonce_scalars = {}
    for role in selected:
        pair_scalars = (rnd(), rnd())
        nonce_scalars[role] = pair_scalars
        nonces[role] = (point_mul(G, pair_scalars[0]), point_mul(G, pair_scalars[1]))
    nonce_transcript = encode_nonce_transcript(nonces)
    confirmation_hash = th("Confederation/sign/confirmation",
                           d_sign + hashlib.sha256(nonce_transcript).digest()
                           + hashlib.sha256(message).digest())
    confirmations = {role: bip340_sign(role_record(rpd, role)["hostsec"], confirmation_hash, rnd32())
                     for role in selected}
    for role in selected:
        assert bip340_verify(point_mul(G, role_record(rpd, role)["hostsec"]), confirmations[role], confirmation_hash)

    b = int.from_bytes(th("Confederation/sign/noncecoef",
                          d_sign + nonce_transcript + xonly(cache["Q"]) + message), "big") % Q
    assert b != 0
    r1 = point_sum([pair[0] for pair in nonces.values()])
    r2 = point_sum([pair[1] for pair in nonces.values()])
    effective = point_add(r1, point_mul(r2, b))
    if effective is None:
        effective = G
    rho = -1 if effective[1] & 1 else 1
    e = int.from_bytes(th("BIP0340/challenge", xonly(effective) + xonly(cache["Q"]) + message), "big") % Q
    assert e != 0

    partials = {}
    group_nonces = {}
    for group_id, admin_ids in inner_signers:
        group_nonces[group_id] = (
            point_sum([nonces[group_id, admin][0] for admin in admin_ids]),
            point_sum([nonces[group_id, admin][1] for admin in admin_ids]),
        )
    for role in selected:
        group_id, admin_id = role
        outer_lambda = lagrange([group_id + 1 for group_id in signer_groups], group_id + 1)
        inner_ids = [admin_id for admin_id in dict(inner_signers)[group_id]]
        inner_lambda = lagrange([admin + 1 for admin in inner_ids], admin_id + 1)
        k1, k2 = nonce_scalars[role]
        z = (rho * (k1 + b * k2)
             + e * cache["gamma"] * outer_lambda * inner_lambda * shares[role]) % Q
        partials[role] = z
        expected = point_add(point_mul(point_add(nonces[role][0], point_mul(nonces[role][1], b)), rho),
                             point_mul(ksd["pubshares"][roles(rpd).index(role)],
                                       e * cache["gamma"] * outer_lambda * inner_lambda % Q))
        assert point_mul(G, z) == expected

    group_partials = {}
    for group_id, admin_ids in inner_signers:
        group_partials[group_id] = sum(partials[group_id, admin] for admin in admin_ids) % Q
        outer_lambda = lagrange([group_id + 1 for group_id in signer_groups], group_id + 1)
        expected = point_add(point_mul(point_add(group_nonces[group_id][0],
                                                 point_mul(group_nonces[group_id][1], b)), rho),
                             point_mul(ksd["inner_commitments"][group_id][0],
                                       e * cache["gamma"] * outer_lambda % Q))
        assert point_mul(G, group_partials[group_id]) == expected

    z = (e * cache["g"] * cache["tacc"] + sum(group_partials.values())) % Q
    signature = xonly(effective) + z.to_bytes(32, "big")
    assert bip340_verify(cache["Q"], signature, message)
    return {"session_id": session_id, "tweak": tweak, "cache": cache,
            "d_sign": d_sign, "message": message, "nonces": nonces,
            "nonce_scalars": nonce_scalars,
            "nonce_transcript": nonce_transcript, "confirmation_hash": confirmation_hash,
            "confirmations": confirmations, "b": b, "effective": effective, "rho": rho,
            "e": e, "partials": partials, "group_partials": group_partials,
            "signature": signature}


def encode_role(role):
    group_id, admin_id = role
    return ser32(group_id) + ser32(admin_id)


def encode_epochs(epochs):
    return ser32(len(epochs)) + b"".join(ser32(group_id) + ser64(epoch)
                                        for group_id, epoch in epochs)


def encode_roles(roles_value):
    return ser32(len(roles_value)) + b"".join(encode_role(role) for role in roles_value)


def encode_transition(cert, include_signatures):
    out = b"CTRN" + ser32(1) + ser32(cert["operation"])
    out += cert["old_rpd_hash"] + cert["old_ksd_hash"]
    out += cert["new_rpd_hash"] + cert["new_ksd_hash"]
    out += ser64(cert["old_config_seq"]) + ser64(cert["new_config_seq"])
    out += ser64(cert["old_outer_epoch"]) + ser64(cert["new_outer_epoch"])
    out += encode_epochs(cert["old_epochs"]) + encode_epochs(cert["new_epochs"])
    out += cert["session_id"]
    out += cert["transcript_hash"] if include_signatures else ZERO32
    out += cert["attestation_ref"]
    out += cert.get("proposal_session_id", ZERO32)
    rotations = cert.get("rotations", [])
    out += ser32(len(rotations))
    for rotation in rotations:
        out += encode_rotation_record(rotation)
    proposal_signatures = cert.get("proposal_signatures", [])
    out += ser32(len(proposal_signatures))
    for role, signature in proposal_signatures:
        out += encode_role(role) + signature
    out += encode_roles(cert["helpers"]) + encode_roles(cert["recipients"])
    if not include_signatures:
        return out + ser32(0)
    out += ser32(len(cert["signatures"]))
    for role, signature in cert["signatures"]:
        out += encode_role(role) + signature
    return out


def transition_evidence_hash(purpose, transition_hash, role):
    assert purpose in ("authorize", "acknowledge")
    return th(f"Confederation/transition/{purpose}", transition_hash + encode_role(role))


def encode_evidence_list(signatures):
    """The distributed step API's authorization or acknowledgment list: u32 count, then
    role_id || sig64 per role in RPD order -- the certificate's own entries."""
    return ser32(len(signatures)) + b"".join(encode_role(role) + sig for role, sig in signatures)


def run_genesis_transition(rpd, ksd, deterministic_signatures=False):
    all_roles = roles(rpd)
    cert = {
        "operation": 0,
        "old_rpd_hash": ZERO32,
        "old_ksd_hash": ZERO32,
        "new_rpd_hash": rpd["hash"],
        "new_ksd_hash": ksd["hash"],
        "old_config_seq": 0,
        "new_config_seq": 1,
        "old_outer_epoch": 0,
        "new_outer_epoch": 1,
        "old_epochs": [],
        "new_epochs": [(group["group_id"], group["share_epoch"]) for group in rpd["groups"]],
        "session_id": ksd["session_id"],
        "transcript_hash": ZERO32,
        "attestation_ref": rpd["attestation_ref"],
        "helpers": all_roles,
        "recipients": all_roles,
        "signatures": [],
    }
    unsigned = encode_transition(cert, False)
    assert len(unsigned) == 508
    transition_hash = th("Confederation/transition", unsigned)
    cert["transcript_hash"] = transition_hash
    for purpose, role_list in (("authorize", cert["helpers"]), ("acknowledge", cert["recipients"])):
        for role in role_list:
            evidence_hash = transition_evidence_hash(purpose, transition_hash, role)
            hostsec = role_record(rpd, role)["hostsec"]
            signature = bip340_sign(hostsec, evidence_hash, ZERO32 if deterministic_signatures else rnd32())
            assert bip340_verify(point_mul(G, hostsec), signature, evidence_hash)
            cert["signatures"].append((role, signature))
    encoded = encode_transition(cert, True)
    assert len(encoded) == 1804
    assert th("Confederation/transition", encode_transition(cert, False)) == transition_hash
    role0 = all_roles[0]
    authorization_hash = transition_evidence_hash("authorize", transition_hash, role0)
    acknowledgment_hash = transition_evidence_hash("acknowledge", transition_hash, role0)
    assert authorization_hash != acknowledgment_hash
    authorization = cert["signatures"][0][1]
    acknowledgment = cert["signatures"][len(all_roles)][1]
    hostpub = point_mul(G, role_record(rpd, role0)["hostsec"])
    assert bip340_verify(hostpub, authorization, authorization_hash)
    assert bip340_verify(hostpub, acknowledgment, acknowledgment_hash)
    assert not bip340_verify(hostpub, authorization, acknowledgment_hash)
    return {
        "certificate": encoded,
        "signatures": list(cert["signatures"]),
        "transition_hash": transition_hash,
        "role0_authorization_hash": authorization_hash,
        "role0_acknowledgment_hash": acknowledgment_hash,
        "role0_authorization": authorization,
        "role0_acknowledgment": acknowledgment,
    }


def recovery_keys(hostsec, package):
    master = th("Confederation/recovery/kdf",
                hostsec + package["nonce"] + package["rpd_hash"] + package["ksd_hash"]
                + encode_role(package["role"]) + package["transition_hash"])
    enc_key = th("Confederation/recovery/stream", master + b"encryption")
    mac_key = th("Confederation/recovery/mac", master + b"authentication")
    return enc_key, mac_key


def encode_recovery(package, include_tag):
    out = b"CREC" + ser32(1) + encode_role(package["role"])
    out += package["rpd_hash"] + package["ksd_hash"]
    out += ser64(package["config_seq"]) + ser64(package["outer_epoch"])
    out += ser64(package["share_epoch"]) + ser32(package["operation"])
    out += package["transition_hash"] + package["expected_pubshare"]
    out += package["nonce"] + package["ciphertext"]
    out += package["tag"] if include_tag else ZERO32
    return out


def point_eval(points, x):
    return point_sum([point_mul(point, pow(x, k, Q)) for k, point in enumerate(points)])


def helper_weights(rpd, operation, target_group, helpers):
    group_coordinates = sorted({role[0] + 1 for role in helpers})
    at = 0 if operation == 6 else target_group + 1
    weights = {}
    for group_id in sorted({role[0] for role in helpers}):
        admins = [admin_id for group, admin_id in helpers if group == group_id]
        coordinates = [admin_id + 1 for admin_id in admins]
        for admin_id in admins:
            outer = lagrange(group_coordinates, group_id + 1, at)
            inner = lagrange(coordinates, admin_id + 1)
            weights[group_id, admin_id] = outer * inner % Q
    return weights


def public_interpolation_check(rpd, ksd, operation, target_group, helpers):
    weights = helper_weights(rpd, operation, target_group, helpers)
    combined = None
    for role, weight in weights.items():
        combined = point_add(combined, point_mul(ksd["pubshares"][roles(rpd).index(role)], weight))
    expected = ksd["X"] if operation == 6 else point_eval(ksd["outer_commitments"], target_group + 1)
    return combined == expected


def validate_helper_set(rpd, ksd, operation, target_group, helpers):
    indices = [roles(rpd).index(role) for role in helpers]
    if indices != sorted(indices) or len(set(indices)) != len(indices):
        return False
    counts = {group["group_id"]: 0 for group in rpd["groups"]}
    for group_id, _ in helpers:
        counts[group_id] += 1
    if any(count > 0 and count < rpd["groups"][group_id]["threshold"] for group_id, count in counts.items()):
        return False
    if sum(count >= rpd["groups"][group_id]["threshold"] for group_id, count in counts.items()) < rpd["threshold"]:
        return False
    if operation == 4 and target_group != len(rpd["groups"]):
        return False
    if operation == 5 and (target_group >= len(rpd["groups"]) or any(role[0] == target_group for role in helpers)):
        return False
    if operation in (4, 5) and target_group is None:
        return False
    return public_interpolation_check(rpd, ksd, operation, target_group, helpers)


def masked_enrollment_model(rpd, ksd, shares, new_rpd, helpers, session_id):
    target_group = len(rpd["groups"])
    assert validate_helper_set(rpd, ksd, 4, target_group, helpers)
    params_hash = masking_params_hash(rpd, ksd, new_rpd, 4, target_group, helpers, session_id)
    weights = helper_weights(rpd, 4, target_group, helpers)
    weighted = {role: weights[role] * shares[role] % Q for role in helpers}
    channels = {}
    for helper in helpers:
        seed = rnd32()
        nonce = dealer_scalar(seed, b"nonce", "outer-enroll-deal")
        channels[helper] = {"seed": seed, "nonce": nonce, "pubnonce": point_mul(G, nonce)}
    matrix = {}
    delta_ciphertexts = {}
    for source in helpers:
        total = 0
        for destination in helpers:
            if source == destination:
                continue
            delta = rnd()
            pad = masked_channel_pad(rpd, ksd, new_rpd, 10, params_hash, target_group,
                                     helpers, session_id, source, destination,
                                     channels[source]["nonce"], channels[source]["pubnonce"])
            ciphertext = (delta + pad) % Q
            recipient_sec = role_record(new_rpd, destination)["hostsec"]
            recipient_pad = masked_recipient_pad(rpd, ksd, new_rpd, 10, params_hash, target_group,
                                                 helpers, session_id, source, destination,
                                                 channels[source]["pubnonce"], recipient_sec)
            assert pad == recipient_pad
            assert (ciphertext - recipient_pad) % Q == delta
            delta_ciphertexts[source, destination] = ciphertext
            matrix[source, destination] = (delta, point_mul(G, delta))
            total = (total + delta) % Q
        remainder = (weighted[source] - total) % Q
        matrix[source, source] = (remainder, point_mul(G, remainder))
    for source in helpers:
        row_sum = point_sum([matrix[source, destination][1] for destination in helpers])
        assert row_sum == point_mul(ksd["pubshares"][roles(rpd).index(source)], weights[source])
    encoded_matrix = b"".join(cbytes_ext(matrix[source, destination][1])
                              for source in helpers for destination in helpers)
    matrix_hash = th("Confederation/outer-enroll/matrix", params_hash + encoded_matrix)
    for source in helpers:
        encoded_row = b"".join(cbytes_ext(matrix[source, destination][1]) for destination in helpers)
        row_hash = th("Confederation/outer-enroll/row", params_hash + encode_role(source)
                      + cbytes(channels[source]["pubnonce"]) + encoded_row)
        hostsec = role_record(rpd, source)["hostsec"]
        signature = bip340_sign(hostsec, row_hash, rnd32())
        assert bip340_verify(point_mul(G, hostsec), signature, row_hash)
    for helper in helpers:
        confirmation_hash = th("Confederation/outer-enroll/confirm", params_hash + matrix_hash)
        hostsec = role_record(rpd, helper)["hostsec"]
        signature = bip340_sign(hostsec, confirmation_hash, rnd32())
        assert bip340_verify(point_mul(G, hostsec), signature, confirmation_hash)
    sigma = {destination: sum(matrix[source, destination][0] for source in helpers) % Q
             for destination in helpers}
    assert point_mul(G, sum(sigma.values()) % Q) == point_eval(ksd["outer_commitments"], target_group + 1)

    polynomials = {}
    for helper in helpers:
        polynomials[helper] = {
            "coeffs": [sigma[helper], dealer_scalar(channels[helper]["seed"], b"q-nonconstant", "outer-enroll-deal")],
            "nonce": channels[helper]["nonce"],
            "pubnonce": channels[helper]["pubnonce"],
        }
        assert point_mul(G, sigma[helper]) == point_sum([matrix[source, helper][1] for source in helpers])
    nonconstant = point_sum([point_mul(G, polynomials[helper]["coeffs"][1]) for helper in helpers])
    constant = point_eval(ksd["outer_commitments"], target_group + 1)
    new_shares = {}
    evaluation_hashes = {}
    for helper in helpers:
        coeffs = polynomials[helper]["coeffs"]
        for recipient in new_rpd["groups"][target_group]["roles"]:
            role = (target_group, recipient["admin_id"])
            plaintext = poly(coeffs, recipient["admin_id"] + 1)
            pad = masked_channel_pad(rpd, ksd, new_rpd, 11, params_hash, target_group,
                                     helpers, session_id, helper, role,
                                     polynomials[helper]["nonce"], polynomials[helper]["pubnonce"])
            ciphertext = (plaintext + pad) % Q
            recipient_sec = role_record(new_rpd, role)["hostsec"]
            recipient_pad = masked_recipient_pad(rpd, ksd, new_rpd, 11, params_hash, target_group,
                                                 helpers, session_id, helper, role,
                                                 polynomials[helper]["pubnonce"], recipient_sec)
            assert pad == recipient_pad
            recovered = (ciphertext - recipient_pad) % Q
            assert recovered == plaintext
            evaluation_hashes[helper, role] = th("Confederation/outer-enroll/evaluation",
                                                 params_hash + encode_role(helper) + encode_role(role)
                                                 + ciphertext.to_bytes(32, "big"))
            new_shares[role] = (new_shares.get(role, 0) + recovered) % Q
        encoded_nonconstant = cbytes(point_mul(G, polynomials[helper]["coeffs"][1]))
        encoded_hashes = b"".join(evaluation_hashes[helper, role]
                                  for role in sorted((r for r in new_shares if r[0] == target_group),
                                                     key=lambda r: r[1]))
        dealing_hash = th("Confederation/outer-enroll/dealing",
                          params_hash + matrix_hash + encode_role(helper)
                          + cbytes(polynomials[helper]["pubnonce"])
                          + encoded_nonconstant + encoded_hashes)
        hostsec = role_record(rpd, helper)["hostsec"]
        signature = bip340_sign(hostsec, dealing_hash, rnd32())
        assert bip340_verify(point_mul(G, hostsec), signature, dealing_hash)
    for role, share in new_shares.items():
        expected = point_add(constant, point_mul(nonconstant, role[1] + 1))
        assert point_mul(G, share) == expected
    return {"params_hash": params_hash, "matrix_hash": matrix_hash,
            "new_shares": new_shares, "constant": constant,
            "evaluation_hashes": evaluation_hashes}


def encode_rotation_record(record):
    return (encode_role(record["old_role"]) + encode_role(record["new_role"])
            + record["old_rpd_hash"] + record["new_host_pubkey"] + record["session_id"]
            + record["old_signature"] + record["new_signature"])


def make_host_rotation_records(old_rpd, new_rpd, session_id):
    records = []
    for role in roles(old_rpd):
        old_hostsec = role_record(old_rpd, role)["hostsec"]
        new_hostsec = role_record(new_rpd, role)["hostsec"]
        new_host = role_record(new_rpd, role)["host_pubkey"]
        rotation_hash = th("Confederation/reshare/host-rotation",
                           old_rpd["hash"] + encode_role(role) + encode_role(role)
                           + new_host + session_id)
        records.append({
            "old_role": role,
            "new_role": role,
            "old_rpd_hash": old_rpd["hash"],
            "new_host_pubkey": new_host,
            "session_id": session_id,
            "old_signature": bip340_sign(old_hostsec, rotation_hash, rnd32()),
            "new_signature": bip340_sign(new_hostsec,
                                         th("Confederation/reshare/host-proof", rotation_hash), rnd32()),
        })
    return records


def verify_host_rotation_records(old_rpd, new_rpd, records):
    if len(records) != len(roles(old_rpd)):
        return False
    old_x = {role_record(old_rpd, role)["host_pubkey"][1:] for role in roles(old_rpd)}
    for record in records:
        old_role = record["old_role"]
        new_role = record["new_role"]
        if role_record(old_rpd, old_role)["entity_id"] != role_record(new_rpd, new_role)["entity_id"]:
            return False
        new_host = role_record(new_rpd, new_role)["host_pubkey"]
        if new_host != record["new_host_pubkey"] or new_host[1:] in old_x:
            return False
        rotation_hash = th("Confederation/reshare/host-rotation",
                           old_rpd["hash"] + encode_role(old_role) + encode_role(new_role)
                           + new_host + record["session_id"])
        if not bip340_verify(point_mul(G, role_record(old_rpd, old_role)["hostsec"]),
                             record["old_signature"], rotation_hash):
            return False
        if not bip340_verify(point_mul(G, role_record(new_rpd, new_role)["hostsec"]),
                             record["new_signature"],
                             th("Confederation/reshare/host-proof", rotation_hash)):
            return False
    return True


def run_reshare_model(rpd, ksd, shares, helpers):
    new_rpd = copy.deepcopy(rpd)
    new_rpd["config_seq"] += 1
    new_rpd["outer_epoch"] += 1
    new_rpd["previous_rpd_hash"] = rpd["hash"]
    for group in new_rpd["groups"]:
        group["share_epoch"] += 1
        for role in group["roles"]:
            flattened = roles(new_rpd).index((group["group_id"], role["admin_id"]))
            role["hostsec"] = 0x3000 + flattened
            role["host_pubkey"] = cbytes(point_mul(G, role["hostsec"]))
    new_rpd["hash"] = th("Confederation/rpd", encode_rpd(new_rpd))
    session_id = hashlib.sha256(b"confederation-reshare-session").digest()
    rotation_records = make_host_rotation_records(rpd, new_rpd, session_id)
    assert verify_host_rotation_records(rpd, new_rpd, rotation_records)
    assert validate_helper_set(rpd, ksd, 6, None, helpers)
    params_hash = masking_params_hash(rpd, ksd, new_rpd, 6, None, helpers, session_id, rotation_records)
    weights = helper_weights(rpd, 6, None, helpers)
    weighted = {role: weights[role] * shares[role] % Q for role in helpers}
    channels = {}
    for helper in helpers:
        seed = rnd32()
        nonce = dealer_scalar(seed, b"nonce", "reshare-deal")
        channels[helper] = {"seed": seed, "nonce": nonce, "pubnonce": point_mul(G, nonce)}
    matrix = {}
    delta_ciphertexts = {}
    for source in helpers:
        total = 0
        for destination in helpers:
            if source == destination:
                continue
            delta = rnd()
            pad = masked_channel_pad(rpd, ksd, new_rpd, 13, params_hash, None,
                                     helpers, session_id, source, destination,
                                     channels[source]["nonce"], channels[source]["pubnonce"])
            ciphertext = (delta + pad) % Q
            recipient_sec = role_record(new_rpd, destination)["hostsec"]
            recipient_pad = masked_recipient_pad(rpd, ksd, new_rpd, 13, params_hash, None,
                                                 helpers, session_id, source, destination,
                                                 channels[source]["pubnonce"], recipient_sec)
            assert pad == recipient_pad
            assert (ciphertext - recipient_pad) % Q == delta
            delta_ciphertexts[source, destination] = ciphertext
            matrix[source, destination] = (delta, point_mul(G, delta))
            total = (total + delta) % Q
        remainder = (weighted[source] - total) % Q
        matrix[source, source] = (remainder, point_mul(G, remainder))
    for source in helpers:
        assert point_sum([matrix[source, destination][1] for destination in helpers]) == point_mul(
            ksd["pubshares"][roles(rpd).index(source)], weights[source])
    encoded_matrix = b"".join(cbytes_ext(matrix[source, destination][1])
                              for source in helpers for destination in helpers)
    matrix_hash = th("Confederation/reshare/matrix", params_hash + encoded_matrix)
    for source in helpers:
        encoded_row = b"".join(cbytes_ext(matrix[source, destination][1]) for destination in helpers)
        row_hash = th("Confederation/reshare/row", params_hash + encode_role(source)
                      + cbytes(channels[source]["pubnonce"]) + encoded_row)
        hostsec = role_record(rpd, source)["hostsec"]
        signature = bip340_sign(hostsec, row_hash, rnd32())
        assert bip340_verify(point_mul(G, hostsec), signature, row_hash)
    for helper in helpers:
        confirmation_hash = th("Confederation/reshare/confirm", params_hash + matrix_hash)
        hostsec = role_record(rpd, helper)["hostsec"]
        signature = bip340_sign(hostsec, confirmation_hash, rnd32())
        assert bip340_verify(point_mul(G, hostsec), signature, confirmation_hash)
    sigma = {destination: sum(matrix[source, destination][0] for source in helpers) % Q
             for destination in helpers}
    assert point_mul(G, sum(sigma.values()) % Q) == ksd["X"]

    outer_polys = {}
    inner_polys = {}
    for helper in helpers:
        outer_polys[helper] = [sigma[helper], dealer_scalar(channels[helper]["seed"], b"outer-1", "reshare-deal")]
        for group in new_rpd["groups"]:
            group_id = group["group_id"]
            inner_polys[helper, group_id] = {
                "coeffs": [poly(outer_polys[helper], group_id + 1),
                           dealer_scalar(channels[helper]["seed"], f"inner-{group_id}-1".encode(), "reshare-deal")],
                "nonce": channels[helper]["nonce"],
                "pubnonce": channels[helper]["pubnonce"],
            }
        assert point_mul(G, sigma[helper]) == point_sum([matrix[source, helper][1] for source in helpers])
    new_outer = [point_sum([point_mul(G, outer_polys[helper][k]) for helper in helpers]) for k in range(2)]
    new_shares = {}
    evaluation_hashes = {}
    for helper in helpers:
        encoded_nonconstant = cbytes(point_mul(G, outer_polys[helper][1]))
        for group in new_rpd["groups"]:
            group_id = group["group_id"]
            encoded_nonconstant += cbytes(point_mul(G, inner_polys[helper, group_id]["coeffs"][1]))
        encoded_hashes = b""
        for recipient in roles(new_rpd):
            group_id, admin_id = recipient
            plaintext = poly(inner_polys[helper, group_id]["coeffs"], admin_id + 1)
            pad = masked_channel_pad(rpd, ksd, new_rpd, 14, params_hash, None, helpers,
                                     session_id, helper, recipient,
                                     inner_polys[helper, group_id]["nonce"],
                                     inner_polys[helper, group_id]["pubnonce"])
            ciphertext = (plaintext + pad) % Q
            recipient_sec = role_record(new_rpd, recipient)["hostsec"]
            recipient_pad = masked_recipient_pad(rpd, ksd, new_rpd, 14, params_hash, None,
                                                 helpers, session_id, helper, recipient,
                                                 inner_polys[helper, group_id]["pubnonce"], recipient_sec)
            assert pad == recipient_pad
            recovered = (ciphertext - recipient_pad) % Q
            assert recovered == plaintext
            evaluation_hashes[helper, recipient] = th("Confederation/reshare/evaluation",
                                                      params_hash + encode_role(helper) + encode_role(recipient)
                                                      + ciphertext.to_bytes(32, "big"))
            encoded_hashes += evaluation_hashes[helper, recipient]
            new_shares[recipient] = (new_shares.get(recipient, 0) + recovered) % Q
        dealing_hash = th("Confederation/reshare/dealing",
                          params_hash + matrix_hash + encode_role(helper)
                          + cbytes(inner_polys[helper, group_id]["pubnonce"])
                          + encoded_nonconstant + encoded_hashes)
        hostsec = role_record(rpd, helper)["hostsec"]
        signature = bip340_sign(hostsec, dealing_hash, rnd32())
        assert bip340_verify(point_mul(G, hostsec), signature, dealing_hash)
    for recipient, share in new_shares.items():
        group_id, admin_id = recipient
        constant = point_eval(new_outer, group_id + 1)
        nonconstant = point_sum([point_mul(G, inner_polys[helper, group_id]["coeffs"][1]) for helper in helpers])
        assert point_mul(G, share) == point_add(constant, point_mul(nonconstant, admin_id + 1))
    assert new_outer[0] == ksd["X"]
    substituted = copy.deepcopy(rotation_records)
    substituted[0]["new_host_pubkey"] = cbytes(point_mul(G, 0x4000))
    assert not verify_host_rotation_records(rpd, new_rpd, substituted)
    bad_old_signature = copy.deepcopy(rotation_records)
    bad_old_signature[0]["old_signature"] = bytearray(bad_old_signature[0]["old_signature"])
    bad_old_signature[0]["old_signature"][0] ^= 1
    assert not verify_host_rotation_records(rpd, new_rpd, bad_old_signature)
    bad_new_signature = copy.deepcopy(rotation_records)
    bad_new_signature[0]["new_signature"] = bytearray(bad_new_signature[0]["new_signature"])
    bad_new_signature[0]["new_signature"][0] ^= 1
    assert not verify_host_rotation_records(rpd, new_rpd, bad_new_signature)
    return {"params_hash": params_hash, "matrix_hash": matrix_hash,
            "new_shares": new_shares, "rotation_records": rotation_records,
            "rotation_substitution_rejected": not verify_host_rotation_records(rpd, new_rpd, substituted)}


def masking_params_hash(rpd, ksd, new_rpd, operation, target_group, helpers, session_id, rotation_records=None):
    assert operation in (4, 5, 6)
    tag = "Confederation/reshare/params" if operation == 6 else "Confederation/outer-enroll/params"
    coordinate = 0 if operation == 6 else target_group + 1
    target = 0xFFFFFFFF if operation == 6 else target_group
    encoded_rotations = b""
    if operation == 6:
        assert rotation_records is not None
        encoded_rotations = ser32(len(rotation_records))
        encoded_rotations += b"".join(encode_rotation_record(record) for record in rotation_records)
    return th(tag, ser32(1) + ser32(operation) + rpd["hash"] + ksd["hash"] + new_rpd["hash"]
              + encoded_rotations + ser32(target) + ser32(coordinate)
              + encode_roles(helpers) + session_id)


def masking_helper_set_allowed(operation, target_group, helpers):
    return operation != 5 or all(role[0] != target_group for role in helpers)


def begin_masked_attempt(ledger, rpd, ksd, new_rpd, target_group):
    predecessor = (rpd["hash"], ksd["hash"])
    attempt = (new_rpd["hash"], target_group)
    if predecessor in ledger and ledger[predecessor] != attempt:
        return False
    ledger[predecessor] = attempt
    return True


def run_masking_controls(rpd, ksd, shares):
    new_rpd = copy.deepcopy(rpd)
    new_rpd["config_seq"] += 1
    new_rpd["previous_rpd_hash"] = rpd["hash"]
    new_group = {"group_id": 3, "share_epoch": 1, "threshold": 2, "roles": []}
    for admin_id in range(2):
        hostsec = 0x2000 + admin_id
        new_group["roles"].append({
            "admin_id": admin_id,
            "entity_id": hashlib.sha256(f"entity-new-{admin_id}".encode()).digest(),
            "host_pubkey": cbytes(point_mul(G, hostsec)),
            "hostsec": hostsec,
        })
    new_rpd["groups"].append(new_group)
    new_rpd["hash"] = th("Confederation/rpd", encode_rpd(new_rpd))
    helpers = [(0, 0), (0, 1), (1, 0), (1, 1)]
    session_id = hashlib.sha256(b"confederation-masking-session").digest()
    params_hash = masking_params_hash(rpd, ksd, new_rpd, 4, 3, helpers, session_id)
    assert masking_helper_set_allowed(4, 3, helpers)
    assert not masking_helper_set_allowed(5, 1, helpers)
    proposal = {}
    for role in helpers:
        hostsec = role_record(rpd, role)["hostsec"]
        proposal[role] = bip340_sign(hostsec, params_hash, rnd32())
        assert bip340_verify(point_mul(G, hostsec), proposal[role], params_hash)

    matrix = {}
    for source in helpers:
        for destination in helpers:
            delta = rnd()
            matrix[source, destination] = (delta, point_mul(G, delta))
    encoded_matrix = b"".join(cbytes_ext(matrix[source, destination][1])
                              for source in helpers for destination in helpers)
    matrix_hash = th("Confederation/outer-enroll/matrix", params_hash + encoded_matrix)
    confirmations = {}
    row_signatures = {}
    for source in helpers:
        encoded_row = b"".join(cbytes_ext(matrix[source, destination][1]) for destination in helpers)
        row_hash = th("Confederation/outer-enroll/row", params_hash + encode_role(source) + encoded_row)
        hostsec = role_record(rpd, source)["hostsec"]
        row_signatures[source] = bip340_sign(hostsec, row_hash, rnd32())
        assert bip340_verify(point_mul(G, hostsec), row_signatures[source], row_hash)
    for role in helpers:
        hostsec = role_record(rpd, role)["hostsec"]
        confirmation_hash = th("Confederation/outer-enroll/confirm", params_hash + matrix_hash)
        confirmations[role] = bip340_sign(hostsec, confirmation_hash, rnd32())
        assert bip340_verify(point_mul(G, hostsec), confirmations[role], confirmation_hash)

    split_helpers = helpers + [(1, 2)]
    split_params = masking_params_hash(rpd, ksd, new_rpd, 4, 3, split_helpers, session_id)
    assert split_params != params_hash
    split_rejected = not bip340_verify(point_mul(G, role_record(rpd, helpers[0])["hostsec"]),
                                       proposal[helpers[0]], split_params)
    assert split_rejected
    malformed_helpers = helpers + [(2, 0)]
    assert not validate_helper_set(rpd, ksd, 4, 3, malformed_helpers)
    assert not public_interpolation_check(rpd, ksd, 4, 3, malformed_helpers)
    altered_matrix = bytearray(encoded_matrix)
    altered_matrix[0] ^= 1
    altered_hash = th("Confederation/outer-enroll/matrix", params_hash + bytes(altered_matrix))
    assert altered_hash != matrix_hash
    matrix_rejected = not bip340_verify(point_mul(G, role_record(rpd, helpers[0])["hostsec"]),
                                        confirmations[helpers[0]],
                                        th("Confederation/outer-enroll/confirm", params_hash + altered_hash))
    assert matrix_rejected
    unapproved_rpd = copy.deepcopy(new_rpd)
    unapproved_rpd["groups"][3]["roles"][0]["entity_id"] = hashlib.sha256(b"unapproved").digest()
    unapproved_rpd["hash"] = th("Confederation/rpd", encode_rpd(unapproved_rpd))
    unapproved_params = masking_params_hash(rpd, ksd, unapproved_rpd, 4, 3, helpers, session_id)
    assert unapproved_params != params_hash
    unapproved_rejected = not bip340_verify(point_mul(G, role_record(rpd, helpers[0])["hostsec"]),
                                            proposal[helpers[0]], unapproved_params)
    assert unapproved_rejected
    ledger = {}
    assert begin_masked_attempt(ledger, rpd, ksd, new_rpd, 3)
    parallel_rejected = not begin_masked_attempt(ledger, rpd, ksd, new_rpd, 2)

    actual = masked_enrollment_model(rpd, ksd, shares, new_rpd, helpers, session_id)
    reshare = run_reshare_model(rpd, ksd, shares, helpers)
    return {
        "params_hash": actual["params_hash"],
        "matrix_hash": actual["matrix_hash"],
        "actual": actual,
        "reshare": reshare,
        "parallel_session_rejected": parallel_rejected,
        "malformed_helpers_rejected": not validate_helper_set(rpd, ksd, 4, 3, malformed_helpers),
        "split_view_rejected": split_rejected,
        "matrix_substitution_rejected": matrix_rejected,
        "unapproved_roster_rejected": unapproved_rejected,
        "rebuild_target_rejected": not masking_helper_set_allowed(5, 1, helpers),
    }


def run_recovery(rpd, ksd, shares, transition_hash, nonce32=None):
    role = (0, 0)
    nonce = rnd32() if nonce32 is None else nonce32
    package = {
        "role": role,
        "rpd_hash": rpd["hash"],
        "ksd_hash": ksd["hash"],
        "config_seq": rpd["config_seq"],
        "outer_epoch": rpd["outer_epoch"],
        "share_epoch": rpd["groups"][0]["share_epoch"],
        "operation": 0,
        "transition_hash": transition_hash,
        "expected_pubshare": cbytes(ksd["pubshares"][0]),
        "nonce": nonce,
        "ciphertext": ZERO32,
        "tag": ZERO32,
    }
    hostsec = role_record(rpd, role)["hostsec"].to_bytes(32, "big")
    plaintext = shares[role].to_bytes(32, "big")
    assert point_mul(G, shares[role]) == ksd["pubshares"][0]
    enc_key, mac_key = recovery_keys(hostsec, package)
    stream = th("Confederation/recovery/stream", enc_key + nonce + ser32(0))
    package["ciphertext"] = bytes(a ^ b for a, b in zip(plaintext, stream))
    package["tag"] = hmac.new(mac_key, encode_recovery(package, False), hashlib.sha256).digest()
    encoded = encode_recovery(package, True)
    assert len(encoded) == 269
    _, check_mac_key = recovery_keys(hostsec, package)
    expected_tag = hmac.new(check_mac_key, encode_recovery(package, False), hashlib.sha256).digest()
    assert hmac.compare_digest(expected_tag, package["tag"])
    check_enc_key, _ = recovery_keys(hostsec, package)
    check_stream = th("Confederation/recovery/stream", check_enc_key + nonce + ser32(0))
    assert bytes(a ^ b for a, b in zip(package["ciphertext"], check_stream)) == plaintext
    wrong_host = (role_record(rpd, role)["hostsec"] + 1).to_bytes(32, "big")
    _, wrong_mac_key = recovery_keys(wrong_host, package)
    wrong_tag = hmac.new(wrong_mac_key, encode_recovery(package, False), hashlib.sha256).digest()
    assert not hmac.compare_digest(wrong_tag, package["tag"])
    tampered = dict(package)
    tampered["ciphertext"] = package["ciphertext"][:-1] + bytes([package["ciphertext"][-1] ^ 1])
    tampered_tag = hmac.new(mac_key, encode_recovery(tampered, False), hashlib.sha256).digest()
    assert not hmac.compare_digest(tampered_tag, package["tag"])
    return {"package": encoded, "nonce": nonce, "tag": package["tag"]}


def hexify(value):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, tuple) and value is not G and len(value) == 2 and all(isinstance(v, int) for v in value):
        return cbytes(value).hex()
    if isinstance(value, dict):
        return {str(key): hexify(item) for key, item in value.items()}
    if isinstance(value, list):
        return [hexify(item) for item in value]
    return value


def c_array(name, data, ctype="unsigned char"):
    values = ", ".join(f"0x{byte:02X}" for byte in data)
    return f"static const {ctype} {name}[{len(data)}] = {{ {values} }};\n"


def main():
    rpd = make_rpd()
    dkg = run_dkg(rpd)
    small_dkg = run_dkg(make_small_rpd())
    assert small_dkg["substitution_rejected"]
    signing = run_signing(rpd, dkg["ksd"], dkg["shares"])
    transition = run_genesis_transition(rpd, dkg["ksd"])
    masking = run_masking_controls(rpd, dkg["ksd"], dkg["shares"])
    recovery = run_recovery(rpd, dkg["ksd"], dkg["shares"], transition["transition_hash"])
    output = {
        "rpd": encode_rpd(rpd).hex(),
        "rpd_hash": rpd["hash"].hex(),
        "ksd": encode_ksd(dkg["ksd"]).hex(),
        "ksd_hash": dkg["ksd"]["hash"].hex(),
        "X": cbytes(dkg["ksd"]["X"]).hex(),
        "Y": [cbytes(vector[0]).hex() for vector in dkg["ksd"]["inner_commitments"]],
        "pubshares": [cbytes(point).hex() for point in dkg["ksd"]["pubshares"]],
        "shares": {str(role): share.to_bytes(32, "big").hex() for role, share in dkg["shares"].items()},
        "investigation_fault_role": dkg["investigation_fault_role"],
        "investigation_fault_index": roles(rpd).index(dkg["investigation_fault_role"]),
        "signing_session_id": signing["session_id"].hex(),
        "message": signing["message"].hex(),
        "tweak": signing["tweak"].to_bytes(32, "big").hex(),
        "tweaked_Q": cbytes(signing["cache"]["Q"]).hex(),
        "d_sign": signing["d_sign"].hex(),
        "nonce_transcript": signing["nonce_transcript"].hex(),
        "signing_nonce_scalars": b"".join(k.to_bytes(32, "big") for pair in signing["nonce_scalars"].values() for k in pair).hex(),
        "signing_tweak_sequence": signing["cache"]["sequence"].hex(),
        "confirmation_certificate": encode_confirmation_certificate(signing["confirmation_hash"], signing["confirmations"]).hex(),
        "confirmation_hash": signing["confirmation_hash"].hex(),
        "b": signing["b"].to_bytes(32, "big").hex(),
        "effective_nonce": cbytes(signing["effective"]).hex(),
        "rho": signing["rho"],
        "e": signing["e"].to_bytes(32, "big").hex(),
        "partials": {str(role): value.to_bytes(32, "big").hex() for role, value in signing["partials"].items()},
        "group_partials": {str(group): value.to_bytes(32, "big").hex() for group, value in signing["group_partials"].items()},
        "signature": signing["signature"].hex(),
        "confirmations": {str(role): value.hex() for role, value in signing["confirmations"].items()},
        "genesis_transition": transition["certificate"].hex(),
        "transition_hash": transition["transition_hash"].hex(),
        "transition_role0_authorization_hash": transition["role0_authorization_hash"].hex(),
        "transition_role0_acknowledgment_hash": transition["role0_acknowledgment_hash"].hex(),
        "transition_role0_authorization": transition["role0_authorization"].hex(),
        "transition_role0_acknowledgment": transition["role0_acknowledgment"].hex(),
        "recovery_package": recovery["package"].hex(),
        "recovery_nonce": recovery["nonce"].hex(),
        "recovery_tag": recovery["tag"].hex(),
        "dkg_session_seed": dkg["session_seed"].hex(),
        "dkg_broadcast": dkg["broadcast"].hex(),
        "dkg_ciphertexts": b"".join(dealer["evaluations"][role][2].to_bytes(32, "big")
                                    for dealer in dkg["dealers"] for role in roles(rpd)).hex(),
        "dkg_substitution_rejected": dkg["substitution_rejected"],
        "small_dkg_substitution_rejected": small_dkg["substitution_rejected"],
        "investigation_fault_type": dkg["investigation_fault_type"],
        "investigation_coordinator_fault": dkg["coordinator_fault"],
        "investigation_dealer_fault": dkg["dealer_fault"],
        "masking_params_hash": masking["params_hash"].hex(),
        "masking_matrix_hash": masking["matrix_hash"].hex(),
        "masking_split_view_rejected": masking["split_view_rejected"],
        "masking_substitution_rejected": masking["matrix_substitution_rejected"],
        "masking_unapproved_roster_rejected": masking["unapproved_roster_rejected"],
        "masking_rebuild_target_rejected": masking["rebuild_target_rejected"],
        "masking_parallel_session_rejected": masking["parallel_session_rejected"],
        "masking_malformed_helpers_rejected": masking["malformed_helpers_rejected"],
        "reshare_rotation_substitution_rejected": masking["reshare"]["rotation_substitution_rejected"],
        "masked_enrollment_shares": {str(role): share.to_bytes(32, "big").hex()
                                     for role, share in masking["actual"]["new_shares"].items()},
        "reshare_shares": {str(role): share.to_bytes(32, "big").hex()
                           for role, share in masking["reshare"]["new_shares"].items()},
    }
    fixed_seeds = {role: bytes([0xD0]) + bytes(30) + bytes([index + 1])
                   for index, role in enumerate(roles(rpd))}
    fixed_dkg = run_dkg(rpd, fixed_seeds, True)
    output["dkg_fixed_broadcast"] = fixed_dkg["broadcast"].hex()
    output["dkg_fixed_ciphertexts"] = b"".join(
        dealer["evaluations"][role][2].to_bytes(32, "big")
        for dealer in fixed_dkg["dealers"] for role in roles(rpd)).hex()
    output["dkg_fixed_ksd"] = encode_ksd(fixed_dkg["ksd"]).hex()
    output["dkg_fixed_shares"] = b"".join(
        fixed_dkg["shares"][role].to_bytes(32, "big") for role in roles(rpd)).hex()
    output["dkg_investigation_response"] = dkg["investigation_response"].hex()
    fixed_transition = run_genesis_transition(rpd, fixed_dkg["ksd"], True)
    output["dkg_fixed_transition"] = fixed_transition["certificate"].hex()
    output["dkg_fixed_transition_hash"] = fixed_transition["transition_hash"].hex()
    fixed_recovery = run_recovery(rpd, fixed_dkg["ksd"], fixed_dkg["shares"],
                                  fixed_transition["transition_hash"], bytes([0x42]) + bytes(30) + bytes([1]))
    output["dkg_fixed_recovery"] = fixed_recovery["package"].hex()
    output["dkg_fixed_recovery_nonce"] = fixed_recovery["nonce"].hex()
    # Per-step vectors for the distributed step API (implementation plan 3.8). Appended after
    # every other output and drawn from values already computed, so no vector above moves.
    role_count = len(roles(rpd))
    output["dkg_fixed_record_0"] = fixed_dkg["dealers"][0]["record"].hex()
    output["dkg_fixed_authorizations"] = encode_evidence_list(
        fixed_transition["signatures"][:role_count]).hex()
    output["dkg_fixed_acknowledgments"] = encode_evidence_list(
        fixed_transition["signatures"][role_count:]).hex()
    assert fixed_dkg["victim_role"] == roles(rpd)[0]
    output["dkg_fixed_broadcast_bad_record"] = fixed_dkg["substituted_broadcast"].hex()
    output["dkg_fixed_broadcast_replaced_own_record"] = fixed_dkg["resigned_broadcast"].hex()
    root = Path(__file__).resolve().parents[1]
    (root / "doc/confederation-vectors.json").write_text(json.dumps(output, indent=2) + "\n")

    header = ["/* Generated by tools/test_vectors_confederation_generate.py. Do not edit. */",
              "#ifndef SECP256K1_CONFEDERATION_VECTORS_H",
              "#define SECP256K1_CONFEDERATION_VECTORS_H", ""]
    for name, hex_value in (("rpd", output["rpd"]), ("rpd_hash", output["rpd_hash"]),
                            ("ksd", output["ksd"]), ("ksd_hash", output["ksd_hash"]),
                            ("x", output["X"]), ("signing_session_id", output["signing_session_id"]),
                            ("message", output["message"]), ("tweak", output["tweak"]),
                            ("tweaked_q", output["tweaked_Q"]), ("d_sign", output["d_sign"]),
                            ("nonce_transcript", output["nonce_transcript"]),
                            ("signing_nonce_scalars", output["signing_nonce_scalars"]),
                            ("signing_tweak_sequence", output["signing_tweak_sequence"]),
                            ("confirmation_certificate", output["confirmation_certificate"]),
                            ("confirmation_hash", output["confirmation_hash"]),
                            ("b", output["b"]), ("effective_nonce", output["effective_nonce"]),
                            ("e", output["e"]), ("signature", output["signature"]),
                            ("genesis_transition", output["genesis_transition"]),
                            ("transition_hash", output["transition_hash"]),
                            ("transition_role0_authorization_hash", output["transition_role0_authorization_hash"]),
                            ("transition_role0_acknowledgment_hash", output["transition_role0_acknowledgment_hash"]),
                            ("transition_role0_authorization", output["transition_role0_authorization"]),
                            ("transition_role0_acknowledgment", output["transition_role0_acknowledgment"]),
                            ("recovery_package", output["recovery_package"]),
                            ("recovery_nonce", output["recovery_nonce"]),
                            ("recovery_tag", output["recovery_tag"]),
                            ("dkg_session_seed", output["dkg_session_seed"]),
                            ("dkg_broadcast", output["dkg_broadcast"]),
                            ("dkg_ciphertexts", output["dkg_ciphertexts"]),
                            ("dkg_fixed_broadcast", output["dkg_fixed_broadcast"]),
                            ("dkg_fixed_ciphertexts", output["dkg_fixed_ciphertexts"]),
                            ("dkg_fixed_ksd", output["dkg_fixed_ksd"]),
                            ("dkg_fixed_shares", output["dkg_fixed_shares"]),
                            ("dkg_investigation_response", output["dkg_investigation_response"]),
                            ("dkg_fixed_transition", output["dkg_fixed_transition"]),
                            ("dkg_fixed_transition_hash", output["dkg_fixed_transition_hash"]),
                            ("dkg_fixed_recovery", output["dkg_fixed_recovery"]),
                            ("dkg_fixed_recovery_nonce", output["dkg_fixed_recovery_nonce"]),
                            ("dkg_fixed_record_0", output["dkg_fixed_record_0"]),
                            ("dkg_fixed_authorizations", output["dkg_fixed_authorizations"]),
                            ("dkg_fixed_acknowledgments", output["dkg_fixed_acknowledgments"]),
                            ("dkg_fixed_broadcast_bad_record", output["dkg_fixed_broadcast_bad_record"]),
                            ("dkg_fixed_broadcast_replaced_own_record", output["dkg_fixed_broadcast_replaced_own_record"]),
                            ("masking_params_hash", output["masking_params_hash"]),
                            ("masking_matrix_hash", output["masking_matrix_hash"])):
        header.append(c_array(f"confederation_vec_{name}", bytes.fromhex(hex_value)))
    for index, value in enumerate(output["Y"]):
        header.append(c_array(f"confederation_vec_y_{index}", bytes.fromhex(value)))
    for index, value in enumerate(output["pubshares"]):
        header.append(c_array(f"confederation_vec_pubshare_{index}", bytes.fromhex(value)))
    for role, value in output["shares"].items():
        name = f"confederation_vec_share_{role.replace(', ', '_').replace('(', '').replace(')', '')}"
        header.append(c_array(name, bytes.fromhex(value)))
    for role, value in output["partials"].items():
        name = f"confederation_vec_partial_{role.replace(', ', '_').replace('(', '').replace(')', '')}"
        header.append(c_array(name, bytes.fromhex(value)))
    for group, value in output["group_partials"].items():
        header.append(c_array(f"confederation_vec_group_partial_{group}", bytes.fromhex(value)))
    for role, value in output["confirmations"].items():
        name = f"confederation_vec_confirmation_{role.replace(', ', '_').replace('(', '').replace(')', '')}"
        header.append(c_array(name, bytes.fromhex(value)))
    header.append(f"static const unsigned int confederation_vec_investigation_fault_index = {output['investigation_fault_index']};\n")
    header.append(f"static const int confederation_vec_rho = {output['rho']};\n")
    header.append("#endif")
    (root / "src/modules/confederation/vectors.h").write_text("\n".join(header) + "\n")
    print("PASS: DKG, masking controls, Option A, transition certificate, recovery, and BIP340 verification")
    print(f"Wrote {root / 'doc/confederation-vectors.json'}")
    print(f"Wrote {root / 'src/modules/confederation/vectors.h'}")


if __name__ == "__main__":
    main()
