"""Exhaust synthetic register completions at their original private face values."""

import json
import random
from collections import defaultdict
from copy import deepcopy
from itertools import product

import pytest

from lurescope.payment_burden import payment_burden

DECISIONS = ("referred", "not_referred")
STATES = (*DECISIONS, "unknown")
LABELS = ("fraud", "benign")
TRIPLES = tuple(product(STATES, STATES, (*LABELS, "unresolved")))
MAX_CENTS = 100_000_000_000


def _completions(row):
    # Resolve each decision independently, but use one label for both policies.
    for baseline, candidate, label in product(
        DECISIONS if row["baseline"] == "unknown" else (row["baseline"],),
        DECISIONS if row["candidate"] == "unknown" else (row["candidate"],),
        LABELS if row["label"] == "unresolved" else (row["label"],),
    ):
        yield dict(row, baseline=baseline, candidate=candidate, label=label)


def _totals(world, policy):
    misses = sum(row["label"] == "fraud" and row[policy] == "not_referred" for row in world)
    benign = [
        row["usd_cents"] for row in world if row["label"] == "benign" and row[policy] == "referred"
    ]
    return misses, len(benign), sum(benign)


def _check_all_changes(rows):
    register = {
        "schema": "lurescope-payment-register-v1",
        "payments": [
            {"id": f"{i:032x}", "baseline": b, "candidate": c, "label": label, "usd_cents": cents}
            for i, (b, c, label, cents) in enumerate(rows)
        ],
    }
    original = deepcopy(register)
    outcomes = defaultdict(set)
    for world in product(*map(_completions, register["payments"])):
        old_misses, old_count, old_cents = _totals(world, "baseline")
        new_misses, new_count, new_cents = _totals(world, "candidate")
        outcomes[new_misses - old_misses].add((new_count - old_count, new_cents - old_cents))

    # Check the full [-n, n] range and infeasible targets on both sides.
    n = len(rows)
    for target in (-10_000, *range(-n - 1, n + 2), 10_000):
        pairs = outcomes.get(target)
        burden = None
        if pairs:
            counts, cents = zip(*pairs, strict=True)
            burden = {
                "payments": {"low": min(counts), "high": max(counts)},
                "usd_cents": {"low": min(cents), "high": max(cents)},
            }
        expected = {
            "schema": "lure-payment-burden-v1",
            "basis": "register",
            "missed_change": target,
            "feasible": bool(pairs),
            "benign_referred": burden,
        }
        actual = payment_burden(register, target)
        assert register == original
        # JSON distinguishes booleans, integers and floats even at zero and one.
        assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True), (
            rows,
            target,
        )


@pytest.mark.parametrize("triple", TRIPLES)
def test_every_single_payment_state(triple):
    _check_all_changes([(*triple, 17)])


def test_every_pair_of_states_with_unequal_values():
    for small, large in product(TRIPLES, repeat=2):
        _check_all_changes([(*small, 1), (*large, MAX_CENTS)])


def test_opposite_referral_changes_share_labels_with_misses():
    # At K=+1 only the 97-cent payment is benign; at K=-1 only the 3-cent one is.
    # At zero both are fraud or both benign: count is fixed at zero, cents at 0 or 94.
    _check_all_changes(
        [
            ("referred", "not_referred", "unresolved", 3),
            ("not_referred", "referred", "unresolved", 97),
        ]
    )


@pytest.mark.parametrize("amounts", [(9, 9), (1, 17)])
def test_same_cell_total_different_private_amounts(amounts):
    # At either K=+1 or K=-1 at most one payment can still be benign.
    # Its largest possible face value is 9 or 17, despite identical cell totals.
    _check_all_changes([("unknown", "unknown", "unresolved", cents) for cents in amounts])


def test_forced_changes_and_competing_one_and_two_sided_unknowns():
    rows = [
        ("referred", "not_referred", "fraud", 5),
        ("not_referred", "referred", "benign", 11),
        ("unknown", "referred", "unresolved", MAX_CENTS),
        ("unknown", "not_referred", "unresolved", 13),
        ("unknown", "unknown", "unresolved", 1),
        ("not_referred", "unknown", "fraud", 13),
    ]
    _check_all_changes(rows)
    _check_all_changes([(c, b, label, cents) for b, c, label, cents in rows])


def test_seeded_small_registers_with_tied_and_skewed_values():
    rng = random.Random(46371)
    for _ in range(80):
        amounts = (1, 7, MAX_CENTS, rng.randint(2, MAX_CENTS - 1))
        _check_all_changes(
            [(*rng.choice(TRIPLES), rng.choice(amounts)) for _ in range(rng.randint(3, 6))]
        )
