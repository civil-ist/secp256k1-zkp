#!/usr/bin/env python3

"""Generates src/modules/frost_refresh/vectors.h.

These are REGRESSION vectors, not cross-validation vectors. FROST share refresh
has no BIP and no published test vectors. This script re-implements the
protocol independently, in plain Python from the secp256k1 parameters up, and
freezes every message and output of two runs from fixed inputs.

What that buys: the tag strings, the parameters serialization, the coefficient
and nonce derivations, the EncPedPop pads as the refresh uses them, the
public-share update, the eq_input and the CertEq signatures are pinned, so any
change to them is a loud, vector-breaking change. And because the curve
arithmetic, the ECDH and BIP 340 below are written here rather than borrowed
from the library, a mismatch in a derived share, table or signature really is a
disagreement between two implementations. What these do NOT establish is the
protocol's security: the properties in src/modules/frost_refresh/tests_impl.h,
and review, carry that.

Usage: %s > src/modules/frost_refresh/vectors.h
"""

import hashlib
import sys

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


# --- group arithmetic (points are (x, y), or None for infinity) ---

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


def point_mul(point, scalar):
    result = None
    scalar %= ORDER
    while scalar:
        if scalar & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        scalar >>= 1
    return result


def cbytes(point):
    """33-byte compressed serialization; infinity is 33 zero bytes (chilldkg's convention)."""
    if point is None:
        return bytes(33)
    return bytes([2 + (point[1] & 1)]) + point[0].to_bytes(32, "big")


def lift_x(x):
    y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
    assert y * y % P == (pow(x, 3, P) + 7) % P
    return (x, y if y % 2 == 0 else P - y)


# --- hashing ---

def tagged_hash(tag, msg):
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def ser32(x):
    return x.to_bytes(4, "big")


def pad33(s):
    b = s.encode()
    assert len(b) <= 33
    return b + bytes(33 - len(b))


def int_wrapping(b):
    return int.from_bytes(b, "big") % ORDER


def int_checked(b):
    v = int.from_bytes(b, "big")
    assert 0 < v < ORDER
    return v


# --- BIP 340, as chilldkg's CertEq uses it ---

def schnorr_sign(msg, seckey, aux_rand):
    d0 = int_checked(seckey)
    pk = point_mul(G, d0)
    d = d0 if pk[1] % 2 == 0 else ORDER - d0
    t = bytes(a ^ b for a, b in zip(d.to_bytes(32, "big"), tagged_hash("BIP0340/aux", aux_rand)))
    k0 = int_wrapping(tagged_hash("BIP0340/nonce", t + pk[0].to_bytes(32, "big") + msg))
    assert k0 != 0
    r = point_mul(G, k0)
    k = k0 if r[1] % 2 == 0 else ORDER - k0
    e = int_wrapping(tagged_hash("BIP0340/challenge", r[0].to_bytes(32, "big") + pk[0].to_bytes(32, "big") + msg))
    return r[0].to_bytes(32, "big") + ((k + e * d) % ORDER).to_bytes(32, "big")


def schnorr_verify(msg, pubkey_x, sig):
    pk = lift_x(pubkey_x)
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    e = int_wrapping(tagged_hash("BIP0340/challenge", sig[:32] + pubkey_x.to_bytes(32, "big") + msg))
    R = point_add(point_mul(G, s), point_mul(pk, ORDER - e))
    return R is not None and R[1] % 2 == 0 and R[0] == r


# --- the EncPedPop pads, as chilldkg computes them ---

def ecdh_shared(seckey, point):
    """libsecp256k1's default ECDH hash: SHA256(parity byte || x)."""
    s = point_mul(point, seckey)
    return hashlib.sha256(bytes([2 | (s[1] & 1)]) + s[0].to_bytes(32, "big")).digest()


def pad_ecdh(shared, pubnonce33, enckey33, context):
    return int_wrapping(tagged_hash("BIP DKG/encpedpop ecdh", shared + pubnonce33 + enckey33 + context))


def pad_self(hostseckey32, pubnonce33, context):
    return int_wrapping(tagged_hash("BIP DKG/encaps_multi self_pad", hostseckey32 + pubnonce33 + context))


# --- the refresh ---

def x_of(identifier):
    return identifier + 1


def poly_eval(coeffs, x):
    return sum(c * pow(x, m, ORDER) for m, c in enumerate(coeffs)) % ORDER


def commitment_eval(coms, x):
    """sum_m coms[m] * x^m, coms[0] the constant term's commitment."""
    out = None
    for m, c in enumerate(coms):
        out = point_add(out, point_mul(c, pow(x, m, ORDER))) if c is not None else out
    return out


def params_ser(p):
    out = ser32(p["n"]) + ser32(p["t"]) + ser32(p["generation"]) + p["thresh_pk33"]
    out += b"".join(p["hostpubkeys33"]) + b"".join(p["pubshares33"])
    out += ser32(len(p["ids"])) + b"".join(ser32(i) for i in p["ids"]) + p["refresh_id"]
    return out


def params_hash(p):
    return tagged_hash("FROST refresh/params", params_ser(p))


def step1(p, ph, hostseckey32, my_id, random32):
    pos = p["ids"].index(my_id)
    t = p["t"]
    seed = tagged_hash("FROST refresh/seed", hostseckey32 + random32 + ph)
    coeffs = [0] + [int_checked(tagged_hash("FROST refresh/coeffs", seed + ser32(m))) for m in range(1, t)]
    secnonce = int_checked(tagged_hash("FROST refresh/secnonce", seed))
    pubnonce33 = cbytes(point_mul(G, secnonce))
    coms = b"".join(cbytes(point_mul(G, c)) for c in coeffs[1:])
    cts = b""
    for j, rid in enumerate(p["ids"]):
        context = ser32(j) + ph
        enckey33 = p["hostpubkeys33"][rid]
        if j == pos:
            pad = pad_self(hostseckey32, pubnonce33, context)
        else:
            pad = pad_ecdh(ecdh_shared(secnonce, parse33(enckey33)), pubnonce33, enckey33, context)
        cts += ((poly_eval(coeffs, x_of(rid)) + pad) % ORDER).to_bytes(32, "big")
    return coms + pubnonce33 + cts


def parse33(b):
    if b == bytes(33):
        return None
    pt = lift_x(int.from_bytes(b[1:], "big"))
    return pt if (pt[1] & 1) == (b[0] - 2) else (pt[0], P - pt[1])


def coordinate(p, pmsgs1):
    t, r = p["t"], len(p["ids"])
    sum_coms = [None] * (t - 1)
    sum_cts = [0] * r
    pubnonces = b""
    for pm in pmsgs1:
        for m in range(t - 1):
            sum_coms[m] = point_add(sum_coms[m], parse33(pm[33 * m:33 * m + 33]))
        pubnonces += pm[33 * (t - 1):33 * t]
        for j in range(r):
            sum_cts[j] = (sum_cts[j] + int.from_bytes(pm[33 * t + 32 * j:33 * t + 32 * j + 32], "big")) % ORDER
    return b"".join(cbytes(c) for c in sum_coms) + pubnonces + b"".join(c.to_bytes(32, "big") for c in sum_cts)


def step2(p, ph, hostseckey32, secshare, my_id, cmsg1, aux_rand):
    t, r, n = p["t"], len(p["ids"]), p["n"]
    pos = p["ids"].index(my_id)
    coms = [None] + [parse33(cmsg1[33 * m:33 * m + 33]) for m in range(t - 1)]
    pubnonces = [cmsg1[33 * (t - 1) + 33 * i:33 * (t - 1) + 33 * i + 33] for i in range(r)]
    sum_ct = int.from_bytes(cmsg1[33 * (t - 1) + 33 * r + 32 * pos:33 * (t - 1) + 33 * r + 32 * pos + 32], "big")
    context = ser32(pos) + ph
    myenckey33 = p["hostpubkeys33"][my_id]
    sk = int_checked(hostseckey32)
    pads = 0
    for i, pn in enumerate(pubnonces):
        if i == pos:
            pads += pad_self(hostseckey32, pn, context)
        else:
            pads += pad_ecdh(ecdh_shared(sk, parse33(pn)), pn, myenckey33, context)
    d = (sum_ct - pads) % ORDER
    assert point_mul(G, d) == commitment_eval(coms, x_of(my_id)), "Feldman check failed"
    new_share = (secshare + d) % ORDER
    table = [point_add(parse33(p["pubshares33"][k]), commitment_eval(coms, x_of(k))) for k in range(n)]
    assert point_mul(G, new_share) == table[my_id]
    eq_input = pad33("FROST refresh/eq_input") + ph + cmsg1
    msg = pad33("BIP DKG/certeq message") + ser32(pos) + eq_input
    sig = schnorr_sign(msg, hostseckey32, aux_rand)
    assert schnorr_verify(msg, point_mul(G, sk)[0], sig)
    return new_share, b"".join(cbytes(pt) for pt in table), sig


def det(label, i, j=0):
    """Fixed 32-byte inputs, from a label so that no two coincide."""
    return hashlib.sha256(f"frost_refresh vectors/{label}/{i}/{j}".encode()).digest()


def run_case(n, t, generation, ids):
    # A dealt group, as ChillDKG's output would look.
    poly = [int_checked(det("poly", n * 10 + t, m)) for m in range(t)]
    secshares = [poly_eval(poly, x_of(i)) for i in range(n)]
    hostseckeys = [det("hostseckey", n * 10 + t, i) for i in range(n)]
    p = {
        "n": n,
        "t": t,
        "generation": generation,
        "thresh_pk33": cbytes(point_mul(G, poly[0])),
        "hostpubkeys33": [cbytes(point_mul(G, int_checked(sk))) for sk in hostseckeys],
        "pubshares33": [cbytes(point_mul(G, s)) for s in secshares],
        "ids": ids,
        "refresh_id": det("refresh_id", n * 10 + t),
    }
    ph = params_hash(p)
    randoms = [det("random", n * 10 + t, i) for i in range(len(ids))]
    aux_rands = [det("aux", n * 10 + t, i) for i in range(len(ids))]
    pmsgs1 = [step1(p, ph, hostseckeys[rid], rid, randoms[i]) for i, rid in enumerate(ids)]
    cmsg1 = coordinate(p, pmsgs1)
    new_secshares = [0] * n
    table = None
    sigs = []
    for i, rid in enumerate(ids):
        share, tbl, sig = step2(p, ph, hostseckeys[rid], secshares[rid], rid, cmsg1, aux_rands[i])
        new_secshares[rid] = share
        assert table is None or table == tbl
        table = tbl
        sigs.append(sig)

    # The refresh keeps the key: any t recipients' new shares interpolate to it.
    sample = ids[:t]
    secret = 0
    for i in sample:
        lam = 1
        for j in sample:
            if j != i:
                lam = lam * x_of(j) * pow(x_of(j) - x_of(i), ORDER - 2, ORDER) % ORDER
        secret = (secret + lam * new_secshares[i]) % ORDER
    assert secret == poly[0]

    return {
        "p": p, "ph": ph, "hostseckeys": hostseckeys, "secshares": secshares, "randoms": randoms,
        "aux_rands": aux_rands, "pmsgs1": pmsgs1, "cmsg1": cmsg1, "new_secshares": new_secshares,
        "table": table, "sigs": sigs,
    }


MAX_N = 4
PMSG1_MAX = 33 * (MAX_N - 1) + 33 + 32 * MAX_N
CMSG1_MAX = 33 * (MAX_N - 1) + 65 * MAX_N


def c_bytes(b, indent):
    lines = []
    for i in range(0, len(b), 16):
        lines.append(indent + ", ".join(f"0x{x:02x}" for x in b[i:i + 16]))
    return "{\n" + ",\n".join(lines) + "\n" + indent[:-4] + "}"


def c_array(items, indent):
    return "{\n" + ",\n".join(indent + c_bytes(i, indent + "    ") for i in items) + "\n" + indent[:-4] + "}"


def emit(cases):
    out = []
    out.append("/**\n * Automatically generated by tools/test_vectors_frost_refresh_generate.py.\n *")
    out.append(" * REGRESSION vectors, not cross-validation vectors: FROST share refresh has")
    out.append(" * no BIP. The generator re-implements the protocol independently, from the")
    out.append(" * curve up, and freezes every message and output of each run.\n *")
    out.append(" * Used by the tests in src/modules/frost_refresh/tests_impl.h. */\n")
    out.append("#ifndef SECP256K1_MODULE_FROST_REFRESH_VECTORS_H")
    out.append("#define SECP256K1_MODULE_FROST_REFRESH_VECTORS_H\n")
    out.append(f"#define FROST_REFRESH_VEC_MAX_N {MAX_N}\n")
    out.append("struct frost_refresh_vec_case {")
    out.append("    size_t n;\n    uint32_t threshold;\n    uint32_t generation;\n    size_t n_recipients;")
    out.append("    uint32_t recipient_ids[FROST_REFRESH_VEC_MAX_N];")
    out.append("    unsigned char hostseckeys[FROST_REFRESH_VEC_MAX_N][32];")
    out.append("    unsigned char thresh_pk[33];")
    out.append("    unsigned char secshares[FROST_REFRESH_VEC_MAX_N][32];")
    out.append("    unsigned char pubshares[33 * FROST_REFRESH_VEC_MAX_N];")
    out.append("    unsigned char refresh_id[32];")
    out.append("    unsigned char randoms[FROST_REFRESH_VEC_MAX_N][32];")
    out.append("    unsigned char aux_rands[FROST_REFRESH_VEC_MAX_N][32];")
    out.append("    /* Expected. */")
    out.append("    unsigned char params_hash[32];")
    out.append(f"    unsigned char pmsgs1[FROST_REFRESH_VEC_MAX_N][{PMSG1_MAX}];")
    out.append(f"    unsigned char cmsg1[{CMSG1_MAX}];")
    out.append("    unsigned char new_secshares[FROST_REFRESH_VEC_MAX_N][32];")
    out.append("    unsigned char new_pubshares[33 * FROST_REFRESH_VEC_MAX_N];")
    out.append("    unsigned char sigs[FROST_REFRESH_VEC_MAX_N][64];")
    out.append("};\n")
    out.append("static const struct frost_refresh_vec_case frost_refresh_vectors[] = {")
    ind = "        "
    for c in cases:
        p = c["p"]
        out.append("    {")
        out.append(f"        {p['n']}, {p['t']}, {p['generation']}, {len(p['ids'])},")
        out.append("        { " + ", ".join(str(i) for i in p["ids"]) + " },")
        out.append(ind + c_array(c["hostseckeys"], ind + "    ") + ",")
        out.append(ind + c_bytes(p["thresh_pk33"], ind + "    ") + ",")
        out.append(ind + c_array([s.to_bytes(32, "big") for s in c["secshares"]], ind + "    ") + ",")
        out.append(ind + c_bytes(b"".join(p["pubshares33"]), ind + "    ") + ",")
        out.append(ind + c_bytes(p["refresh_id"], ind + "    ") + ",")
        out.append(ind + c_array(c["randoms"], ind + "    ") + ",")
        out.append(ind + c_array(c["aux_rands"], ind + "    ") + ",")
        out.append(ind + c_bytes(c["ph"], ind + "    ") + ",")
        out.append(ind + c_array(c["pmsgs1"], ind + "    ") + ",")
        out.append(ind + c_bytes(c["cmsg1"], ind + "    ") + ",")
        out.append(ind + c_array([s.to_bytes(32, "big") for s in c["new_secshares"]], ind + "    ") + ",")
        out.append(ind + c_bytes(c["table"], ind + "    ") + ",")
        out.append(ind + c_array(c["sigs"], ind + "    "))
        out.append("    },")
    out.append("};\n")
    out.append("#endif /* SECP256K1_MODULE_FROST_REFRESH_VECTORS_H */")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    if len(sys.argv) > 1:
        print(__doc__ % sys.argv[0], file=sys.stderr)
        sys.exit(1)
    cases = [
        # Everyone a recipient: the plain rotation.
        run_case(3, 2, 0, [0, 1, 2]),
        # A 3-of-4 at its second generation, participant 2 withheld.
        run_case(4, 3, 1, [0, 1, 3]),
    ]
    sys.stdout.write(emit(cases))
