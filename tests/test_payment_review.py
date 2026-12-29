"""Public review summaries and private worklists for synthetic payment registers."""

from copy import deepcopy

import pytest

from lurescope.payment_review import payment_review, review_list

MAX_CENTS = 100_000_000_000
SCHEMA = "lurescope-payment-register-v1"
PIN = "0123456789abcdef" * 4


def _payment(i, cents=1, baseline="unknown", candidate="unknown", label="unresolved"):
    return {
        "id": f"{i:032x}",
        "usd_cents": cents,
        "baseline": baseline,
        "candidate": candidate,
        "label": label,
    }


def _register(*payments):
    return {"schema": SCHEMA, "payments": list(payments)}


def _bounds(count, cents):
    return {
        "payments": {"low": count, "high": count},
        "usd_cents": {"low": cents, "high": cents},
    }


def _assert_exact(actual, expected):
    # Equality alone accepts booleans, floats and subclasses as integers.
    assert type(actual) is type(expected)
    assert actual == expected
    if type(expected) is dict:
        for key, value in actual.items():
            assert type(key) is str
            _assert_exact(value, expected[key])
    elif type(expected) is list:
        assert all(type(token) is str for token in actual)


def _worklist(budget, ids, pin=PIN):
    return {
        "schema": "lurescope-payment-review-list-v1",
        "register_sha256": pin,
        "budget": budget,
        "ids": [f"{i:032x}" for i in ids],
    }


def test_incomplete_payments_and_a_known_change_can_all_be_uninformative():
    data = _register(
        _payment(1, label="benign"),
        _payment(2, baseline="not_referred", candidate="not_referred"),
        _payment(3, baseline="referred", candidate="not_referred", label="fraud"),
    )
    _assert_exact(payment_review(data, 10_000), {
        "schema": "lure-payment-review-v1",
        "basis": "register",
        "budget": 10_000,
        "informative": 0,
        "selected": 0,
        "initial_width": {"payments": 0, "usd_cents": 0},
        "best_reduction": _bounds(0, 0),
        "remaining_width": _bounds(0, 0),
    })
    _assert_exact(review_list(data, 10_000, PIN), _worklist(10_000, []))


@pytest.mark.parametrize("budget,count_gain,cent_gain", [
    (0, 0, 0), (1, 2, 11), (2, 4, 21), (3, 6, 31), (4, 7, 41), (10_000, 8, 43),
])
def test_private_order_is_by_value_then_width_then_id_independent_of_count_optimum(
    budget, count_gain, cent_gain,
):
    data = _register(
        _payment(1, 10, baseline="referred"),
        _payment(15, 5, label="fraud"),
        _payment(2, MAX_CENTS, label="benign"),
        _payment(5, 1),
        _payment(10, 5),
        _payment(6, 11, "not_referred", "referred"),
    )
    # ID 6 wins on cents alone. At 10 cents of gain, both width-two
    # payments precede ID 1, and a budget of two cuts the tie by ID.
    ids = [6, 10, 15, 1, 5][:budget]
    expected = {
        "schema": "lure-payment-review-v1",
        "basis": "register",
        "budget": budget,
        "informative": 5,
        "selected": len(ids),
        "initial_width": {"payments": 8, "usd_cents": 43},
        "best_reduction": _bounds(count_gain, cent_gain),
        "remaining_width": _bounds(8 - count_gain, 43 - cent_gain),
    }
    original = deepcopy(data)
    report = payment_review(data, budget)
    _assert_exact(report, expected)
    assert data == original
    private = review_list(data, budget, PIN)
    _assert_exact(private, _worklist(budget, ids))
    assert data == original

    reverse = _register(*reversed(data["payments"]))
    _assert_exact(payment_review(reverse, budget), expected)
    _assert_exact(review_list(reverse, budget, PIN[::-1]), _worklist(budget, ids, PIN[::-1]))
    private["ids"].append("f" * 32)
    report["initial_width"]["payments"] = 0
    _assert_exact(review_list(data, budget, PIN), _worklist(budget, ids))
    _assert_exact(payment_review(data, budget), expected)
    assert data == original


@pytest.mark.parametrize("budget", [5_001, 10_000])
def test_maximum_register_and_face_value_with_all_ids_tied(budget):
    data = _register(*(_payment(i, MAX_CENTS) for i in reversed(range(10_000))))
    gain = 2 * budget
    left = 20_000 - gain
    _assert_exact(payment_review(data, budget), {
        "schema": "lure-payment-review-v1",
        "basis": "register",
        "budget": budget,
        "informative": 10_000,
        "selected": budget,
        "initial_width": {"payments": 20_000, "usd_cents": 20_000 * MAX_CENTS},
        "best_reduction": _bounds(gain, gain * MAX_CENTS),
        "remaining_width": _bounds(left, left * MAX_CENTS),
    })
    _assert_exact(review_list(data, budget, PIN), _worklist(budget, range(budget)))


class _Integer(int):
    pass


class _Text(str):
    pass


@pytest.mark.parametrize("bad", [-1, 10_001, False, True, 0.0, 1.5, "1", None, [], _Integer(1)])
def test_budget_must_be_a_plain_bounded_integer(bad):
    data = _register(_payment(1))
    with pytest.raises(ValueError):
        payment_review(data, bad)
    with pytest.raises(ValueError):
        review_list(data, bad, PIN)


@pytest.mark.parametrize("bad", [
    None, False, 0, [], PIN.encode(), _Text(PIN), PIN.upper(), "g" * 64,
    "", PIN[:-1], PIN + "0", " " + PIN, PIN + "\n", "０" * 64,
])
def test_list_requires_a_plain_lowercase_sha256_even_at_zero_budget(bad):
    with pytest.raises(ValueError):
        review_list(_register(_payment(1)), 0, bad)


def _assert_invalid_register(data):
    original = deepcopy(data)
    with pytest.raises(ValueError):
        payment_review(data, 0)
    assert data == original
    with pytest.raises(ValueError):
        review_list(data, 0, PIN)
    assert data == original


@pytest.mark.parametrize("bad", [
    None, {}, _register(), _register(None),
    {"schema": "lure-payment-cells-v1", "cells": []},
    dict(_register(_payment(1)), schema=_Text(SCHEMA)),
    dict(_register(_payment(1)), payments=(_payment(1),)),
    dict(_register(_payment(1)), extra=True),
    _register(dict(_payment(1), extra=None)),
    _register({k: v for k, v in _payment(1).items() if k != "id"}),
    _register(dict(_payment(1), id=_Text("a" * 32))),
    _register(dict(_payment(1), id="A" * 32)),
    _register(_payment(1), _payment(2), _payment(1, 2, label="benign")),
    _register(_payment(1, baseline="unresolved")),
    _register(_payment(1, candidate=_Text("unknown"))),
    _register(_payment(1, label="unknown")),
    _register(_payment(1, True)), _register(_payment(1, 1.0)), _register(_payment(1, _Integer(1))),
    _register(_payment(1, 0)), _register(_payment(1, MAX_CENTS + 1)),
    _register(_payment(1), _payment(2, 0, label="benign")),
])
def test_both_apis_revalidate_entire_register_even_at_zero_budget(bad):
    _assert_invalid_register(bad)


def test_both_apis_reject_oversized_register():
    _assert_invalid_register(_register(*(_payment(i) for i in range(10_001))))
