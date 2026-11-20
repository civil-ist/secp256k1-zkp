#!/usr/bin/env python3
"""Exhaustively check masked outer enrollment for the A/B/C/D example.

Model: 2-of-3 outer groups A/B/C with 2-of-3 inner policies, followed by
2-of-3 group D enrollment. The 12 roles produce 2^12 = 4096 coalitions,
covering every overlap between old-helper and new-recipient roles.

This is an information-theoretic, honest-but-curious linear-algebra model. It
ignores public commitments and malicious behavior and is not a general proof.
The separate reference generator contains the coordinator-adversary and
signed-agreement controls. This script writes the coalition report and exits
nonzero on failure.
"""

import itertools
import json
from pathlib import Path

PRIME = 2**61 - 1
HELPERS = [("A", 1), ("A", 2), ("B", 1), ("B", 2)]
OLD_ROLES = [(group, admin) for group in "ABC" for admin in (1, 2, 3)]
NEW_ROLES = [("D", admin) for admin in (1, 2, 3)]
ROLES = OLD_ROLES + NEW_ROLES


def inverse(value):
    return pow(value, -1, PRIME)


def lagrange(xs, role, at=0):
    numerator = 1
    denominator = 1
    for other in xs:
        if other != role:
            numerator = numerator * (at - other) % PRIME
            denominator = denominator * (role - other) % PRIME
    return numerator * inverse(denominator) % PRIME


def add(*vectors):
    return tuple(sum(values) % PRIME for values in zip(*vectors))


def scale(scalar, vector):
    return tuple(scalar * value % PRIME for value in vector)


def basis(rows):
    result = []
    for original in rows:
        row = list(original)
        for pivot, existing in result:
            if row[pivot]:
                factor = row[pivot]
                row = [(value - factor * other) % PRIME
                       for value, other in zip(row, existing)]
        pivot = next((index for index, value in enumerate(row) if value), None)
        if pivot is not None:
            factor = inverse(row[pivot])
            result.append((pivot, [factor * value % PRIME for value in row]))
    return result


def in_span(reduced, vector):
    row = list(vector)
    for pivot, existing in reduced:
        if row[pivot]:
            factor = row[pivot]
            row = [(value - factor * other) % PRIME
                   for value, other in zip(row, existing)]
    return not any(row)


def group_coordinate(role):
    return ord(role[0]) - ord("A") + 1


def build(masked):
    names = ["a0", "a1", "bA", "bB", "bC"]
    pairs = [(recipient, source) for source in HELPERS for recipient in HELPERS
             if recipient != source]
    if masked:
        names += [("delta", recipient, source) for recipient, source in pairs]
    names += [("nonce", helper) for helper in HELPERS]
    index = {name: position for position, name in enumerate(names)}

    def unit(name):
        vector = [0] * len(names)
        vector[index[name]] = 1
        return tuple(vector)

    zero = tuple(0 for _ in names)
    shares = {role: add(unit("a0"), scale(group_coordinate(role), unit("a1")),
                        scale(role[1], unit("b" + role[0])))
            for role in OLD_ROLES}
    group_shares = {group: add(unit("a0"), scale(index, unit("a1")))
                    for index, group in enumerate("ABC", 1)}
    group_shares["D"] = add(unit("a0"), scale(4, unit("a1")))
    super_secret = unit("a0")

    weights = {role: lagrange([1, 2], group_coordinate(role), at=4)
               * lagrange([1, 2], role[1]) % PRIME for role in HELPERS}
    weighted = {role: scale(weights[role], shares[role]) for role in HELPERS}
    deltas = {}
    if masked:
        for source in HELPERS:
            remainder = weighted[source]
            for recipient, other_source in pairs:
                if other_source == source:
                    delta = unit(("delta", recipient, source))
                    deltas[recipient, source] = delta
                    remainder = add(remainder, scale(PRIME - 1, delta))
            deltas[source, source] = remainder
        sigma = {recipient: add(zero, *[delta for (v, _), delta in deltas.items() if v == recipient])
                 for recipient in HELPERS}
    else:
        sigma = dict(weighted)

    evaluations = {(helper, admin): add(sigma[helper], scale(admin, unit(("nonce", helper))))
                   for helper in HELPERS for admin in (1, 2, 3)}
    for admin in NEW_ROLES:
        shares[admin] = add(zero, *[evaluations[helper, admin[1]] for helper in HELPERS])

    def view(coalition):
        rows = []
        for role in coalition:
            rows.append(shares[role])
            if role in HELPERS:
                rows += [delta for (recipient, source), delta in deltas.items()
                         if recipient == role or source == role]
                rows += [sigma[role], unit(("nonce", role))]
            if role[0] == "D":
                rows += [evaluations[helper, role[1]] for helper in HELPERS]
        return rows

    return shares, group_shares, super_secret, view


def authorized(coalition):
    return sum(any(role[0] == group for role in coalition)
               for group in "ABCD" if sum(role[0] == group for role in coalition) >= 2) >= 2


def run_model(masked):
    shares, group_shares, super_secret, view = build(masked)
    bad_x = extra_leaf = extra_group = 0
    smallest = None
    for size in range(len(ROLES) + 1):
        for coalition_tuple in itertools.combinations(ROLES, size):
            coalition = set(coalition_tuple)
            full_view = basis(view(coalition))
            entitled = basis([shares[role] for role in coalition])
            if in_span(full_view, super_secret) != authorized(coalition):
                bad_x += 1
                smallest = smallest or sorted(coalition)
            for role in OLD_ROLES:
                if role not in coalition and in_span(full_view, shares[role]) and not in_span(entitled, shares[role]):
                    extra_leaf += 1
                    smallest = smallest or sorted(coalition)
            for group in "ABC":
                if in_span(full_view, group_shares[group]) and not in_span(entitled, group_shares[group]):
                    extra_group += 1
                    smallest = smallest or sorted(coalition)
    return {"learns_x_violations": bad_x,
            "extra_leaf_share_violations": extra_leaf,
            "extra_group_share_violations": extra_group,
            "smallest_example": smallest}


def access_metrics(owner):
    entities = sorted(set(owner.values()))
    minimum_sign = minimum_block = None
    for size in range(1, len(entities) + 1):
        for subset in itertools.combinations(entities, size):
            chosen = set(subset)
            if minimum_sign is None:
                coalition = {role for role in OLD_ROLES if owner[role] in chosen}
                if authorized(coalition):
                    minimum_sign = size
            remaining = {role for role in OLD_ROLES if owner[role] not in chosen}
            if minimum_block is None and not authorized(remaining):
                minimum_block = size
    return minimum_sign, minimum_block


def main():
    masked = run_model(masked=True)
    unmasked = run_model(masked=False)
    assert masked == {"learns_x_violations": 0,
                      "extra_leaf_share_violations": 0,
                      "extra_group_share_violations": 0,
                      "smallest_example": None}, masked
    assert unmasked["learns_x_violations"] == 256, unmasked
    assert unmasked["extra_leaf_share_violations"] > 0, unmasked
    assert unmasked["extra_group_share_violations"] > 0, unmasked

    no_overlap = {role: role for role in OLD_ROLES}
    one_overlap = dict(no_overlap)
    one_overlap["B", 1] = one_overlap["A", 1]
    two_overlap = dict(one_overlap)
    two_overlap["B", 2] = two_overlap["A", 2]
    metrics = {
        "none": access_metrics(no_overlap),
        "P in A and B": access_metrics(one_overlap),
        "P and Q each in A and B": access_metrics(two_overlap),
    }
    assert metrics == {"none": (4, 4), "P in A and B": (3, 3),
                       "P and Q each in A and B": (2, 2)}, metrics

    report = {
        "scope": {
            "outer_threshold": 2,
            "inner_threshold": 2,
            "old_groups": ["A", "B", "C"],
            "new_group": "D",
            "role_count": len(ROLES),
            "coalition_count": len(ROLES) and 2**len(ROLES),
            "model": "information-theoretic honest-but-curious linear algebra; public commitments and malicious behavior excluded",
        },
        "full_masking": masked,
        "unmasked_control": unmasked,
        "learns_x_control_explanation": "256 = 4 D-quorums * 4^3 old-role subsets; this count is only for learns_x",
        "availability_metrics": metrics,
    }
    root = Path(__file__).resolve().parents[1]
    destination = root / "doc/confederation-coalition-report.json"
    destination.write_text(json.dumps(report, indent=2) + "\n")
    print("PASS: all 4096 coalitions satisfy full-masking access and confidentiality criteria")
    print("CONTROL: unmasked construction has 256 learns_x violations and additional leaf/group-share violations")
    print(f"METRICS: {metrics}")
    print(f"Wrote {destination}")


if __name__ == "__main__":
    main()
