"""Joint missed-fraud count and face-value changes on synthetic private registers."""

import json
from copy import deepcopy
from itertools import product

import pytest

from lurescope.payment_tradeoff import payment_tradeoff

SCHEMA = "lurescope-payment-register-v1"
MAX_CENTS = 100_000_000_000
DECISIONS = ("referred", "not_referred")
LABELS = ("fraud", "benign")


def _payment(i, cents=1, baseline="unknown", candidate="unknown", label="fraud"):
    return {
        "id": f"{i:032x}", "usd_cents": cents,
        "baseline": baseline, "candidate": candidate, "label": label,
    }


def _register(*payments):
    return {"schema": SCHEMA, "payments": list(payments)}


def _completions(row):
    # One label for both policies, independent decisions, original face value.
    return product(
        DECISIONS if row["baseline"] == "unknown" else (row["baseline"],),
        DECISIONS if row["candidate"] == "unknown" else (row["candidate"],),
        LABELS if row["label"] == "unresolved" else (row["label"],),
        (row["usd_cents"],),
    )


def _outcomes(register):
    outcomes = set()
    for world in product(*map(_completions, register["payments"])):
        old = [v for b, _, label, v in world if label == "fraud" and b == "not_referred"]
        new = [v for _, c, label, v in world if label == "fraud" and c == "not_referred"]
        outcomes.add((len(new) - len(old), sum(new) - sum(old)))
    return outcomes


def _check_all_changes(register):
    original = deepcopy(register)
    outcomes = _outcomes(register)
    flags = {
        "fewer_misses_more_value_possible": any(k < 0 and v > 0 for k, v in outcomes),
        "more_misses_less_value_possible": any(k > 0 and v < 0 for k, v in outcomes),
        "same_misses_different_value_possible": any(k == 0 and v != 0 for k, v in outcomes),
    }
    # Include infeasible targets on either side: the global flags still apply.
    n = len(register["payments"])
    for target in range(-n - 1, n + 2):
        values = [v for k, v in outcomes if k == target]
        expected = {
            "schema": "lure-payment-tradeoff-v1",
            "basis": "register",
            "missed_change": target,
            "feasible": bool(values),
            "usd_cents": {"low": min(values), "high": max(values)} if values else None,
            **flags,
        }
        actual = payment_tradeoff(register, target)
        assert register == original
        assert type(actual) is dict
        # Distinguish integer cents and counts from floats and booleans.
        assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


@pytest.mark.parametrize("baseline,candidate,label", tuple(product(
    (*DECISIONS, "unknown"), (*DECISIONS, "unknown"), (*LABELS, "unresolved"),
)))
def test_every_single_payment_state(baseline, candidate, label):
    _check_all_changes(_register(_payment(1, 1, baseline, candidate, label)))


def test_opposite_marginal_signs_need_not_be_possible_together():
    # Both signs occur for each marginal, but at -1 miss only -7 or -3 cents
    # are possible, and at +1 only +3 or +7. At zero the two misses can swap.
    _check_all_changes(_register(_payment(1, 7), _payment(2, 3)))
    # Same cell total as above, but now every zero-count change is worth zero.
    _check_all_changes(_register(_payment(1, 5), _payment(2, 5)))


@pytest.mark.parametrize("large", [4, 5])
def test_duplicate_amounts_and_strict_signs_at_zero(large):
    # At 4 cents a single large miss exactly offsets two small ones in value.
    # At 5 all three tradeoffs are possible, each in a different completion.
    _check_all_changes(_register(
        _payment(1, 2), _payment(2, large, label="unresolved"), _payment(3, 2),
    ))


def test_equal_counts_can_replace_one_miss_with_another():
    _check_all_changes(_register(
        _payment(1, 1, "not_referred", "referred"),
        _payment(2, MAX_CENTS, "referred", "not_referred"),
    ))


def test_two_way_unknowns_compete_with_one_sided_changes_at_fixed_count():
    _check_all_changes(_register(
        _payment(1, 12, "unknown", "referred", "unresolved"),
        _payment(2, 5),
        _payment(3, 8, "referred", "unknown"),
        _payment(4, 17, label="unresolved"),
        _payment(5, 2, "referred", "not_referred"),
    ))


def test_forced_and_optional_misses_with_shared_labels():
    register = _register(
        _payment(1, 4, "not_referred", "referred"),
        _payment(2, 6, "not_referred", "unknown"),
        _payment(3, 11, "referred", "not_referred", "unresolved"),
        _payment(4, 3, "unknown", "not_referred"),
        _payment(5, MAX_CENTS, "not_referred", "not_referred", "unresolved"),
        _payment(6, MAX_CENTS, label="benign"),
    )
    _check_all_changes(register)
    for row in register["payments"]:
        row["baseline"], row["candidate"] = row["candidate"], row["baseline"]
    _check_all_changes(register)


def test_maximum_register_and_both_target_limits():
    register = _register(*(_payment(i, MAX_CENTS, label="unresolved") for i in range(10_000)))
    for target in (-10_000, 0, 10_000):
        cents = target * MAX_CENTS
        assert payment_tradeoff(register, target) == {
            "schema": "lure-payment-tradeoff-v1",
            "basis": "register",
            "missed_change": target,
            "feasible": True,
            "usd_cents": {"low": cents, "high": cents},
            "fewer_misses_more_value_possible": False,
            "more_misses_less_value_possible": False,
            "same_misses_different_value_possible": False,
        }


class Integer(int):
    pass


class Text(str):
    pass


@pytest.mark.parametrize("target", [
    -10_001, 10_001, True, False, 0.0, -1.5, "0", None, [], Integer(1),
])
def test_requires_plain_bounded_integer_target(target):
    with pytest.raises(ValueError):
        payment_tradeoff(_register(_payment(1)), target)


@pytest.mark.parametrize("register", [
    None, {}, {"schema": "lure-payment-cells-v1", "cells": [{
        "baseline": "unknown", "candidate": "unknown", "label": "fraud",
        "payments": 1, "usd_cents": 1,
    }]},
    dict(_register(_payment(1)), schema=Text(SCHEMA)),
    dict(_register(_payment(1)), schema="lurescope-payment-register-v2"),
    dict(_register(_payment(1)), extra=None),
    {"schema": SCHEMA, "payments": (_payment(1),)},
    _register(), _register(None), _register(_payment(1), _payment(1, 2)),
    _register(dict(_payment(1), extra=None)),
    _register({k: v for k, v in _payment(1).items() if k != "id"}),
    _register(dict(_payment(1), id="A" * 32)),
    _register(_payment(1, 0)), _register(_payment(1, MAX_CENTS + 1)),
    _register(_payment(1, True)), _register(_payment(1, 1.0)), _register(_payment(1, Integer(1))),
    _register(_payment(1, baseline="unresolved")),
    _register(_payment(1, candidate=Text("unknown"))),
    _register(_payment(1, label="unknown")),
])
def test_validates_private_register_even_when_target_is_infeasible(register):
    with pytest.raises(ValueError):
        payment_tradeoff(register, -10_000)


def test_rejects_oversized_register():
    register = _register(*(_payment(i) for i in range(10_001)))
    with pytest.raises(ValueError):
        payment_tradeoff(register, 0)
