"""Conditional benign referral bounds on synthetic private payment registers."""

from copy import deepcopy

import pytest

from lurescope.payment_burden import payment_burden

MAX_CENTS = 100_000_000_000
SCHEMA = "lurescope-payment-register-v1"


def _payment(i=1, cents=1, baseline="unknown", candidate="unknown", label="unresolved"):
    return {
        "id": f"{i:032x}", "usd_cents": cents,
        "baseline": baseline, "candidate": candidate, "label": label,
    }


def _register(*payments):
    return {"schema": SCHEMA, "payments": list(payments)}


def _assert_exact(actual, expected):
    # Equality alone would accept True for 1 or float-valued cents.
    assert type(actual) is type(expected)
    assert actual == expected
    if type(expected) is dict:
        for key, value in actual.items():
            assert type(key) is str
            _assert_exact(value, expected[key])


def _report(target, counts=None, cents=None):
    return {
        "schema": "lure-payment-burden-v1",
        "basis": "register",
        "missed_change": target,
        "feasible": counts is not None,
        "benign_referred": None if counts is None else {
            "payments": {"low": counts[0], "high": counts[1]},
            "usd_cents": {"low": cents[0], "high": cents[1]},
        },
    }


@pytest.mark.parametrize("target", [-10_000, -9_999, 0, 4_321, 9_999, 10_000])
def test_maximum_cohort_at_full_face_value(target):
    data = _register(*(_payment(i, MAX_CENTS) for i in range(10_000)))
    # Exactly |target| fraud switches suffice; all remaining rows can be benign.
    n = 10_000 - abs(target)
    value = n * MAX_CENTS
    _assert_exact(payment_burden(data, target), _report(target, (-n, n), (-value, value)))


@pytest.mark.parametrize("target", [-10_000, 0, 10_000])
def test_infeasible_is_not_zero_burden(target):
    data = _register(_payment(baseline="referred", candidate="not_referred", label="fraud"))
    _assert_exact(payment_burden(data, target), _report(target))


def test_fixed_amounts_are_order_independent_and_calls_are_isolated():
    data = _register(
        _payment(3, 7, "referred", "not_referred"),
        _payment(1, 1, "not_referred", "referred", "benign"),
        _payment(2, MAX_CENTS - 2, "referred", "not_referred"),
    )
    # One removal is fraud. The other offsets the one-cent benign addition.
    expected = _report(1, (0, 0), (3 - MAX_CENTS, -6))
    original = deepcopy(data)
    result = payment_burden(data, missed_change=1)
    _assert_exact(result, expected)
    assert data == original
    result["benign_referred"]["usd_cents"]["low"] = 0
    _assert_exact(payment_burden(data, 1), expected)
    _assert_exact(payment_burden(_register(*reversed(data["payments"])), 1), expected)
    assert data == original


class _Integer(int):
    pass


class _Text(str):
    pass


@pytest.mark.parametrize("bad", [
    -10_001, 10_001, True, False, 0.0, -1.5, "0", None, [], _Integer(1),
])
def test_requires_plain_bounded_missed_change(bad):
    with pytest.raises(ValueError):
        payment_burden(_register(_payment()), bad)


@pytest.mark.parametrize("bad", [
    None, {}, _register(), _register(None),
    {"schema": "lure-payment-cells-v1", "cells": []},
    dict(_register(_payment()), schema="lurescope-payment-register-v2"),
    dict(_register(_payment()), schema=_Text(SCHEMA)),
    {_Text("schema"): SCHEMA, "payments": [_payment()]},
    dict(_register(_payment()), payments=(_payment(),)),
    dict(_register(_payment()), extra=True),
    _register(dict(_payment(), extra=None)),
    _register({k: v for k, v in _payment().items() if k != "id"}),
    _register({_Text(k): v for k, v in _payment().items()}),
    _register(dict(_payment(), id=_Text("a" * 32))),
    _register(dict(_payment(), id="A" * 32)),
    _register(_payment(), _payment(2), _payment(1, 2, label="benign")),
    _register(_payment(baseline="unresolved")),
    _register(_payment(candidate=_Text("unknown"))),
    _register(_payment(label="unknown")),
    _register(_payment(cents=True)), _register(_payment(cents=1.0)),
    _register(_payment(cents=_Integer(1))), _register(_payment(cents=MAX_CENTS + 1)),
    _register(_payment(), _payment(2, 0, label="benign")),
])
def test_revalidates_entire_register_even_when_infeasible(bad):
    original = deepcopy(bad)
    with pytest.raises(ValueError):
        payment_burden(bad, -10_000)
    assert bad == original


def test_rejects_oversized_register():
    data = _register(*(_payment(i) for i in range(10_001)))
    with pytest.raises(ValueError):
        payment_burden(data, 0)
