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


def pad_context(rpd, session_id, sender, recipient, ephemeral_pub, message_index=0):
    sender_group, sender_admin = sender
    recipient_group, recipient_admin = recipient
    sender_record = role_record(rpd, sender)
    recipient_record = role_record(rpd, recipient)
    recipient_index = roles(rpd).index(recipient)
    out = ser32(1) + ser32(0) + rpd["hash"] + ZERO32
    out += ser64(rpd["config_seq"]) + ser64(rpd["outer_epoch"])
    out += ser64(rpd["groups"][recipient_group]["share_epoch"]) + session_id
    out += ser32(sender_group) + ser32(sender_admin)
    out += ser32(recipient_group) + ser32(recipient_admin)
    out += sender_record["host_pubkey"] + recipient_record["host_pubkey"]
    out += cbytes(ephemeral_pub) + ser32(recipient_index) + ser32(message_index)
    return out


def channel_pad(rpd, session_id, sender, recipient, ephemeral_sec, ephemeral_pub):
    context = pad_context(rpd, session_id, sender, recipient, ephemeral_pub)
    if sender == recipient:
        secret = role_record(rpd, sender)["hostsec"]
        return int.from_bytes(th("Confederation/dkg/self_pad", secret.to_bytes(32, "big") + context), "big") % Q
    recipient_pub = role_record(rpd, recipient)["host_pubkey"]
    recipient_point = (int.from_bytes(recipient_pub[1:], "big"), None)
    x = int.from_bytes(recipient_pub[1:], "big")
    y_squared = (pow(x, 3, P) + 7) % P
    y = pow(y_squared, (P + 1) // 4, P)
    if (y & 1) != (recipient_pub[0] & 1):
        y = P - y
    recipient_point = (x, y)
    shared = point_mul(recipient_point, ephemeral_sec)
    return int.from_bytes(th("Confederation/dkg/pad", xonly(shared) + context), "big") % Q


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


def run_dkg(rpd):
    session_id = hashlib.sha256(b"confederation-dkg-session").digest()
    all_roles = roles(rpd)
    dealers = []
    ciphertexts = {role: [] for role in all_roles}
    plaintext_sums = {role: 0 for role in all_roles}
    pad_sums = {role: 0 for role in all_roles}
    for sender in all_roles:
        outer = [rnd(), rnd()]
        inners = {}
        for group in rpd["groups"]:
            group_id = group["group_id"]
            inners[group_id] = [poly(outer, group_id + 1), rnd()]
        dealer = {"role": sender, "outer": outer, "inners": inners,
                  "outer_commitments": commit(outer),
                  "inner_commitments": {g: commit(c) for g, c in inners.items()}}
        pop_message = th("Confederation/dkg/pop",
                         rpd["hash"] + session_id + ser32(sender[0]) + ser32(sender[1])
                         + cbytes(dealer["outer_commitments"][0]))
        dealer["pop"] = bip340_sign(outer[0], pop_message, rnd32())
        ephemeral_sec = rnd()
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
        dealer["record_signature"] = bip340_sign(hostsec, record_hash, rnd32())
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
    assert not verify_dealer_record(rpd, session_seed, substituted)
    substituted_broadcast = bytearray(broadcast)
    record_start = len(rpd["hash"]) + len(session_seed) + 4
    substituted_broadcast[record_start:record_start + len(victim["record"])] = substituted["record"]
    assert th("Confederation/dkg/transcript", bytes(substituted_broadcast)) != session_id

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

    ksd = {
        "rpd_hash": rpd["hash"],
        "session_id": session_id,
        "X": outer_commitments[0],
        "outer_commitments": outer_commitments,
        "inner_commitments": inner_commitments,
        "pubshares": pubshares,
    }
    ksd["hash"] = th("Confederation/ksd", encode_ksd(ksd))

    for group in rpd["groups"]:
        group_id = group["group_id"]
        for subset in ((0, 1), (0, 2), (1, 2)):
            coords = [i + 1 for i in subset]
            recovered = sum(lagrange(coords, i + 1) * shares[group_id, i] for i in subset) % Q
            assert point_mul(G, recovered) == inner_commitments[group_id][0]
    for left, right in ((0, 1), (0, 2), (1, 2)):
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

    for dealer in dealers:
        pop_message = th("Confederation/dkg/pop",
                         rpd["hash"] + session_seed + ser32(dealer["role"][0]) + ser32(dealer["role"][1])
                         + cbytes(dealer["outer_commitments"][0]))
        assert bip340_verify(dealer["outer_commitments"][0], dealer["pop"], pop_message)

    return {"dealers": dealers, "shares": shares, "ksd": ksd,
            "session_seed": session_seed, "broadcast": broadcast,
            "substitution_rejected": True,
            "investigation_fault_role": fault_found}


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


def run_genesis_transition(rpd, ksd):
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
    assert len(unsigned) == 468
    transition_hash = th("Confederation/transition", unsigned)
    cert["transcript_hash"] = transition_hash
    for purpose, role_list in (("authorize", cert["helpers"]), ("acknowledge", cert["recipients"])):
        for role in role_list:
            evidence_hash = transition_evidence_hash(purpose, transition_hash, role)
            hostsec = role_record(rpd, role)["hostsec"]
            signature = bip340_sign(hostsec, evidence_hash, rnd32())
            assert bip340_verify(point_mul(G, hostsec), signature, evidence_hash)
            cert["signatures"].append((role, signature))
    encoded = encode_transition(cert, True)
    assert len(encoded) == 1764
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


def masking_params_hash(rpd, ksd, new_rpd, operation, target_group, helpers, session_id):
    assert operation in (4, 5, 6)
    tag = "Confederation/reshare/params" if operation == 6 else "Confederation/outer-enroll/params"
    coordinate = 0 if operation == 6 else target_group + 1
    target = 0xFFFFFFFF if operation == 6 else target_group
    return th(tag, ser32(1) + ser32(operation) + rpd["hash"] + ksd["hash"] + new_rpd["hash"]
              + ser32(target) + ser32(coordinate) + encode_roles(helpers) + session_id)


def masking_helper_set_allowed(operation, target_group, helpers):
    return operation != 5 or all(role[0] != target_group for role in helpers)


def run_masking_controls(rpd, ksd):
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
    assert not bip340_verify(point_mul(G, role_record(rpd, helpers[0])["hostsec"]),
                             proposal[helpers[0]], split_params)
    altered_matrix = bytearray(encoded_matrix)
    altered_matrix[0] ^= 1
    altered_hash = th("Confederation/outer-enroll/matrix", params_hash + bytes(altered_matrix))
    assert altered_hash != matrix_hash
    assert not bip340_verify(point_mul(G, role_record(rpd, helpers[0])["hostsec"]),
                             confirmations[helpers[0]],
                             th("Confederation/outer-enroll/confirm", params_hash + altered_hash))
    unapproved_rpd = copy.deepcopy(new_rpd)
    unapproved_rpd["groups"][3]["roles"][0]["entity_id"] = hashlib.sha256(b"unapproved").digest()
    unapproved_rpd["hash"] = th("Confederation/rpd", encode_rpd(unapproved_rpd))
    unapproved_params = masking_params_hash(rpd, ksd, unapproved_rpd, 4, 3, helpers, session_id)
    assert unapproved_params != params_hash
    assert not bip340_verify(point_mul(G, role_record(rpd, helpers[0])["hostsec"]),
                             proposal[helpers[0]], unapproved_params)
    return {
        "params_hash": params_hash,
        "matrix_hash": matrix_hash,
        "split_view_rejected": True,
        "matrix_substitution_rejected": True,
        "unapproved_roster_rejected": True,
        "rebuild_target_rejected": True,
    }


def run_recovery(rpd, ksd, shares, transition_hash):
    role = (0, 0)
    nonce = rnd32()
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
    signing = run_signing(rpd, dkg["ksd"], dkg["shares"])
    transition = run_genesis_transition(rpd, dkg["ksd"])
    masking = run_masking_controls(rpd, dkg["ksd"])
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
        "dkg_substitution_rejected": dkg["substitution_rejected"],
        "masking_params_hash": masking["params_hash"].hex(),
        "masking_matrix_hash": masking["matrix_hash"].hex(),
        "masking_split_view_rejected": masking["split_view_rejected"],
        "masking_substitution_rejected": masking["matrix_substitution_rejected"],
        "masking_unapproved_roster_rejected": masking["unapproved_roster_rejected"],
        "masking_rebuild_target_rejected": masking["rebuild_target_rejected"],
    }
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
