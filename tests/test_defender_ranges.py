"""Offline checks for marginal Defender impact counts on synthetic cohorts."""

import json
from itertools import combinations_with_replacement, product

import pytest

from lurescope.defender_ranges import project

STATES = (False, True, None)
PATTERNS = tuple(product(STATES, repeat=3))


def _completions(row):
    for full in product((False, True), repeat=3):
        if all(known is None or known is bit for known, bit in zip(row, full, strict=True)):
            yield full


def _counts(completed):
    # Count whole sets of message IDs under each policy, including unchanged cases.
    native = {i for i, (n, _, _) in enumerate(completed) if n}
    scope = {i for i, (_, s, _) in enumerate(completed) if s}
    fraud = {i for i, (_, _, f) in enumerate(completed) if f}
    return {
        "referrals": len(scope) - len(native),
        "fraud_referred": len(scope & fraud) - len(native & fraud),
        "legitimate_referred": len(scope - fraud) - len(native - fraud),
        "missed_fraud": len(fraud - scope) - len(fraud - native),
        "changed": len(native ^ scope),
    }


def _oracle(rows):
    # Enumerate completions jointly, then take extrema separately for each metric.
    outcomes = [_counts(cases) for cases in product(*map(_completions, rows))]
    bounds = {}
    for key in outcomes[0]:
        values = [outcome[key] for outcome in outcomes]
        bounds[key] = {"low": min(values), "high": max(values)}
    native, scope, fraud = zip(*rows, strict=True)
    return {
        "schema": "lurescope-defender-impact-v1",
        "scope": "all_unique_imported_messages",
        "baseline": "defender_attention_v1",
        "candidate": "lurescope_high_or_review",
        "cohort": {
            "total": len(rows),
            "unmatched": native.count(None),
            "failed": scope.count(None),
            "unresolved": fraud.count(None),
            "fully_observed": sum(None not in row for row in rows),
        },
        "changed": bounds.pop("changed"),
        "delta": bounds,
    }


def _check(rows):
    expected = _oracle(rows)
    result = project(rows)
    # JSON distinguishes integer counts from equal-valued floats and booleans.
    assert json.dumps(result, sort_keys=True) == json.dumps(expected, sort_keys=True), rows


@pytest.mark.parametrize("row", PATTERNS)
def test_every_single_message_pattern(row):
    _check([row])


def test_every_pair_against_joint_completions():
    for pair in product(PATTERNS, repeat=2):
        _check(list(pair))


def test_swapping_policies_reverses_deltas_and_conserves_fraud():
    rows = [
        (False, True, True),
        (False, True, None),
        (True, False, False),
        (None, True, False),
        (None, None, True),
        (True, True, None),
    ]
    _check(rows)
    forward = project(rows)
    reverse = project([(scope, native, fraud) for native, scope, fraud in rows])
    assert reverse["changed"] == forward["changed"]
    assert reverse["cohort"]["unmatched"] == forward["cohort"]["failed"]
    assert reverse["cohort"]["failed"] == forward["cohort"]["unmatched"]
    for key, interval in forward["delta"].items():
        assert reverse["delta"][key] == {"low": -interval["high"], "high": -interval["low"]}
    for result in (forward, reverse):
        fraud = result["delta"]["fraud_referred"]
        assert result["delta"]["missed_fraud"] == {"low": -fraud["high"], "high": -fraud["low"]}


def test_fixed_decisions_conserve_referrals_at_opposite_label_extremes():
    result = project([(False, True, None), (False, True, True), (True, False, None)])
    delta = result["delta"]
    assert delta["referrals"] == {"low": 1, "high": 1}
    assert delta["fraud_referred"]["low"] + delta["legitimate_referred"]["high"] == 1
    assert delta["fraud_referred"]["high"] + delta["legitimate_referred"]["low"] == 1


def test_maximum_cohort_keeps_every_unknown_message():
    result = project([(None, None, None)] * 1000)
    assert result["cohort"] == {
        "total": 1000,
        "unmatched": 1000,
        "failed": 1000,
        "unresolved": 1000,
        "fully_observed": 0,
    }
    assert result["changed"] == {"low": 0, "high": 1000}
    for interval in result["delta"].values():
        assert interval == {"low": -1000, "high": 1000}


@pytest.mark.parametrize(
    "rows",
    [
        None,
        [],
        [(True, False, None)] * 1001,
        ((True, False, None),),
        [[True, False, None]],
        [None],
        [(True, False)],
        [(True, False, None, True)],
    ],
)
def test_rejects_invalid_cohorts_and_row_shapes(rows):
    with pytest.raises(ValueError):
        project(rows)


@pytest.mark.parametrize("index", range(3))
@pytest.mark.parametrize("bad", [0, 1, 0.0, 1.0, "false", [], {}])
def test_rejects_non_boolean_flags_even_after_a_valid_row(index, bad):
    row = [None, False, True]
    row[index] = bad
    with pytest.raises(ValueError):
        project([(False, True, None), tuple(row)])


def _census(labels):
    return {
        "population": len(labels),
        "sample": len(labels),
        "confirmed": labels.count(True),
        "unresolved": labels.count(None),
    }


def test_known_decisions_match_optional_lurebench_censuses():
    bench = pytest.importorskip("lurebench.referral_shift")
    groups = [labels for size in range(4) for labels in combinations_with_replacement(STATES, size)]
    for added, removed in product(groups, repeat=2):
        rows = [(True, True, None), (False, False, True)]
        rows.extend((False, True, label) for label in added)
        rows.extend((True, False, label) for label in removed)
        expected = bench.referral_shift(_census(added), _census(removed), both=1, neither=1)
        result = project(rows)
        assert result["cohort"]["total"] == expected["processed"]
        assert result["changed"] == {"low": expected["changed"], "high": expected["changed"]}
        for key, value in expected["delta"].items():
            if key == "referrals":
                value = {"low": value, "high": value}
            assert result["delta"][key] == value, (added, removed, key)
