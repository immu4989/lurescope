"""Hand-worked comparisons on synthetic payment registers, in integer cents."""

import json
from copy import deepcopy
from itertools import product

import pytest

from lurescope.payment_exposure import payment_exposure

SCHEMA = "lurescope-payment-register-v1"
MAX_CENTS = 100_000_000_000


def _payment(i=0, cents=1, baseline="referred", candidate="not_referred", label="fraud"):
    return {
        "id": f"{i:032x}", "usd_cents": cents,
        "baseline": baseline, "candidate": candidate, "label": label,
    }


def _register(*payments):
    return {"schema": SCHEMA, "payments": list(payments)}


def _amount(payments, cents):
    return {"payments": payments, "usd_cents": cents}


def _bounds(low, high, low_cents, high_cents):
    return {
        "payments": {"low": low, "high": high},
        "usd_cents": {"low": low_cents, "high": high_cents},
    }


def _fixed(payments, cents):
    return _bounds(payments, payments, cents, cents)


def _metrics(referred, missed_fraud, benign_referred):
    return {
        "referred": referred, "missed_fraud": missed_fraud, "benign_referred": benign_referred,
    }


def test_fewer_missed_fraud_payments_but_greater_missed_face_value():
    register = _register(
        _payment(1, 100, "not_referred", "referred", "fraud"),
        _payment(2, 900, "referred", "not_referred", "fraud"),
        _payment(3, 40, "referred", "not_referred", "benign"),
        _payment(4, 200, "not_referred", "referred", "fraud"),
        _payment(5, 60, "not_referred", "referred", "benign"),
        _payment(6, 5, "not_referred", "not_referred", "fraud"),
    )
    _, report = payment_exposure(register)
    # The five-cent payment is missed by both policies, neither new nor removed.
    expected = {
        "schema": "lure-payment-exposure-v1",
        "total": _amount(6, 1305),
        "incomplete": _amount(0, 0),
        "unresolved": _amount(0, 0),
        "baseline_unknown": _amount(0, 0),
        "candidate_unknown": _amount(0, 0),
        "baseline": _metrics(_fixed(2, 940), _fixed(3, 305), _fixed(1, 40)),
        "candidate": _metrics(_fixed(3, 360), _fixed(2, 905), _fixed(1, 60)),
        "change": _metrics(_fixed(1, -580), _fixed(-1, 600), _fixed(0, 20)),
        "new_misses": _fixed(1, 900),
        "removed_misses": _fixed(2, 300),
    }
    # Exact JSON distinguishes integer endpoints from floats and booleans.
    assert json.dumps(report, sort_keys=True) == json.dumps(expected, sort_keys=True)


def test_shared_unresolved_labels_cancel_on_unchanged_decisions():
    _, report = payment_exposure(_register(
        _payment(1, 700, "not_referred", "not_referred", "unresolved"),
        _payment(2, 500, "referred", "referred", "unresolved"),
        _payment(3, 37, "referred", "not_referred", "unresolved"),
        _payment(4, 11, "not_referred", "referred", "unresolved"),
    ))
    assert report["unresolved"] == _amount(4, 1248)
    assert report["baseline"] == _metrics(
        _fixed(2, 537), _bounds(0, 2, 0, 711), _bounds(0, 2, 0, 537),
    )
    assert report["candidate"] == _metrics(
        _fixed(2, 511), _bounds(0, 2, 0, 737), _bounds(0, 2, 0, 511),
    )
    # Only the 37- and 11-cent payments can contribute to either change.
    assert report["change"] == _metrics(
        _fixed(0, -26), _bounds(-1, 1, -11, 37), _bounds(-1, 1, -37, 11),
    )
    assert report["new_misses"] == _bounds(0, 1, 0, 37)
    assert report["removed_misses"] == _bounds(0, 1, 0, 11)


def test_both_unknown_decisions_are_independent_on_one_unresolved_payment():
    _, report = payment_exposure(_register(_payment(0, 1, "unknown", "unknown", "unresolved")))
    for status in ("total", "incomplete", "unresolved", "baseline_unknown", "candidate_unknown"):
        assert report[status] == _amount(1, 1)
    possible = _bounds(0, 1, 0, 1)
    either_way = _bounds(-1, 1, -1, 1)
    assert report["baseline"] == report["candidate"] == _metrics(possible, possible, possible)
    assert report["change"] == _metrics(either_way, either_way, either_way)
    # Each direction is possible separately, not simultaneously.
    assert report["new_misses"] == report["removed_misses"] == possible


def test_one_sided_unknowns_preserve_known_labels_and_forced_changes():
    _, report = payment_exposure(_register(
        _payment(1, 17, "unknown", "not_referred", "fraud"),
        _payment(2, 41, "referred", "unknown", "benign"),
        _payment(3, 9, "not_referred", "referred", "fraud"),
        _payment(4, 5, "unknown", "referred", "benign"),
    ))
    assert report["unresolved"] == _amount(0, 0)
    assert report["baseline_unknown"] == _amount(2, 22)
    assert report["candidate_unknown"] == _amount(1, 41)
    assert report["incomplete"] == _amount(3, 63)
    assert report["baseline"] == _metrics(
        _bounds(1, 3, 41, 63), _bounds(1, 2, 9, 26), _bounds(1, 2, 41, 46),
    )
    assert report["candidate"] == _metrics(
        _bounds(2, 3, 14, 55), _fixed(1, 17), _bounds(1, 2, 5, 46),
    )
    assert report["change"] == _metrics(
        _bounds(-1, 2, -49, 14), _bounds(-1, 0, -9, 8), _bounds(-1, 1, -41, 5),
    )
    assert report["new_misses"] == _bounds(0, 1, 0, 17)
    assert report["removed_misses"] == _fixed(1, 9)


def test_grouping_is_sorted_and_independent_of_order_and_private_ids(capsys):
    decisions = ("not_referred", "referred", "unknown")
    triples = list(product(decisions, decisions, ("benign", "fraud", "unresolved")))
    first = [_payment(i, i + 1, *triple) for i, triple in enumerate(triples)]
    second = [_payment(i + 100, 100, *triple) for i, triple in enumerate(triples)]
    register = _register(*reversed(first), *second)
    original = deepcopy(register)
    result = payment_exposure(register)
    assert register == original
    assert type(result) is tuple
    cells, report = result
    expected = {
        "schema": "lure-payment-cells-v1",
        "cells": [
            {
                "baseline": baseline, "candidate": candidate, "label": label,
                "payments": 2, "usd_cents": 101 + i,
            }
            for i, (baseline, candidate, label) in enumerate(triples)
        ],
    }
    assert type(cells["cells"]) is list
    assert json.dumps(cells, sort_keys=True) == json.dumps(expected, sort_keys=True)
    encoded = json.dumps(report)
    assert all(row["id"] not in encoded for row in register["payments"])
    renamed = [dict(row, id=f"{i + 1000:032x}") for i, row in enumerate(register["payments"])]
    assert payment_exposure(_register(*reversed(renamed))) == result
    captured = capsys.readouterr()
    assert not captured.out and not captured.err


def test_maximum_register_emits_only_one_nonempty_cell_and_exact_signed_totals():
    payments = [_payment(i, MAX_CENTS) for i in range(10_000)]
    cells, report = payment_exposure(_register(*payments))
    cents = 1_000_000_000_000_000
    assert cells == {
        "schema": "lure-payment-cells-v1",
        "cells": [{
            "baseline": "referred", "candidate": "not_referred", "label": "fraud",
            "payments": 10_000, "usd_cents": cents,
        }],
    }
    assert report["total"] == _amount(10_000, cents)
    assert report["change"] == _metrics(
        _fixed(-10_000, -cents), _fixed(10_000, cents), _fixed(0, 0),
    )
    assert report["new_misses"] == _fixed(10_000, cents)
    assert report["removed_misses"] == _fixed(0, 0)


def test_rejects_one_payment_over_limit_even_with_unique_ids():
    with pytest.raises(ValueError):
        payment_exposure(_register(*(_payment(i) for i in range(10_001))))


def test_rejects_duplicate_id_across_different_cells():
    with pytest.raises(ValueError):
        payment_exposure(_register(
            _payment(1), _payment(2), _payment(1, 90, "unknown", "referred", "benign"),
        ))


class Mapping(dict):
    pass


class Payments(list):
    pass


class Text(str):
    pass


class Cents(int):
    pass


@pytest.mark.parametrize("register", [
    None, [], {}, {"payments": [_payment()]}, {"schema": SCHEMA},
    dict(_register(_payment()), schema="lurescope-payment-register-v2"),
    dict(_register(_payment()), schema=Text(SCHEMA)),
    dict(_register(_payment()), extra=None),
    Mapping(_register(_payment())),
    _register(), _register(None), _register([]), _register(Mapping(_payment())),
    _register(dict(_payment(), extra=None)),
    {"schema": SCHEMA, "payments": None},
    {"schema": SCHEMA, "payments": (_payment(),)},
    {"schema": SCHEMA, "payments": Payments([_payment()])},
    {Text("schema"): SCHEMA, "payments": [_payment()]},
    _register({Text(k): v for k, v in _payment().items()}),
])
def test_requires_exact_register_and_payment_objects(register):
    with pytest.raises(ValueError):
        payment_exposure(register)


@pytest.mark.parametrize("field", ["id", "usd_cents", "baseline", "candidate", "label"])
def test_rejects_missing_payment_field(field):
    row = _payment(1)
    del row[field]
    with pytest.raises(ValueError):
        payment_exposure(_register(_payment(), row))


@pytest.mark.parametrize("bad", [
    None, 0, [], "a" * 31, "a" * 33, "A" * 32, "g" * 32, "０" * 32, "a" * 32 + "\n",
    Text("a" * 32),
])
def test_requires_exact_lowercase_hex_id(bad):
    with pytest.raises(ValueError):
        payment_exposure(_register(dict(_payment(), id=bad)))


@pytest.mark.parametrize("bad", [
    -1, 0, MAX_CENTS + 1, True, False, 1.0, 1.5, "1", None, Cents(1),
])
def test_requires_positive_bounded_plain_integer_cents(bad):
    with pytest.raises(ValueError):
        payment_exposure(_register(_payment(1, bad)))


@pytest.mark.parametrize("field", ["baseline", "candidate"])
@pytest.mark.parametrize("bad", [
    None, True, [], "", "Referred", "not_referred ", "unresolved", Text("unknown"),
])
def test_rejects_invalid_decision(field, bad):
    with pytest.raises(ValueError):
        payment_exposure(_register({**_payment(), field: bad}))


@pytest.mark.parametrize("bad", [
    None, False, {}, "", "Fraud", "benign ", "unknown", Text("unresolved"),
])
def test_rejects_invalid_label(bad):
    with pytest.raises(ValueError):
        payment_exposure(_register(_payment(label=bad)))
