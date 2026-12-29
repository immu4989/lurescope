"""Private follow-up on synthetic registers, with independently encoded cell pins."""

import hashlib
import json
from copy import deepcopy
from itertools import product

import pytest

from lurescope.payment_exposure import payment_exposure
from lurescope.payment_followup import payment_followup
from lurescope.payment_review import review_list

PIN = "0123456789abcdef" * 4
DECISIONS = ("not_referred", "referred", "unknown")
STATES = tuple(product(DECISIONS, DECISIONS, ("benign", "fraud", "unresolved")))


def _state(baseline="unknown", candidate="unknown", label="unresolved"):
    return {"baseline": baseline, "candidate": candidate, "label": label}


def _payment(i, cents=1, *state):
    return {"id": f"{i:032x}", "usd_cents": cents, **_state(*state)}


def _register(*payments):
    return {"schema": "lurescope-payment-register-v1", "payments": list(payments)}


def _encode(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _cells_pin(register):
    cells, _ = payment_exposure(register)
    return hashlib.sha256(_encode(cells)).hexdigest()


def _change(before, after, selected, count, cents):
    return {
        "before": before, "after": after, "selected": selected,
        "payments": count, "usd_cents": cents,
    }


def test_join_by_id_exports_sorted_groups_and_measures_the_actual_list(capsys):
    before = _register(
        _payment(6, 17), _payment(2, 21), _payment(5, 17),
        _payment(7, 100, "referred", "not_referred", "fraud"),
        _payment(3, 20), _payment(4, 18), _payment(1, 51, "not_referred", "referred"),
    )
    after = _register(
        _payment(1, 51, "not_referred", "referred", "fraud"), _payment(5, 17),
        _payment(3, 20, "unknown", "unknown", "benign"), _payment(4, 18, "referred"),
        _payment(6, 17), _payment(7, 100, "referred", "not_referred", "fraud"),
        _payment(2, 21, "unknown", "unknown", "benign"),
    )
    # ID 1 beats a width-two payment on cents. ID 5 wins the tie with ID 6.
    pin = hashlib.sha256(json.dumps(before, indent=2).encode()).hexdigest()
    worklist = review_list(before, 5, pin)
    assert worklist["ids"] == [f"{i:032x}" for i in (1, 2, 3, 4, 5)]
    original = deepcopy((before, worklist, after))
    result = payment_followup(before, worklist, after, pin)
    assert (before, worklist, after) == original
    assert type(result) is tuple
    changes, report = result
    fixed = _state("referred", "not_referred", "fraud")
    gain = _state("not_referred", "referred")
    assert type(changes["changes"]) is list
    assert _encode(changes) == _encode({
        "schema": "lure-payment-changes-v1",
        "budget": 5,
        "changes": [
            _change(gain, dict(gain, label="fraud"), True, 1, 51),
            _change(fixed, fixed, False, 1, 100),
            _change(_state(), _state("referred"), True, 1, 18),
            _change(_state(), _state(label="benign"), True, 2, 41),
            _change(_state(), _state(), False, 1, 17),
            _change(_state(), _state(), True, 1, 17),
        ],
    })
    # The count optimum would be 10, not 9. The two benign labels remove
    # four steps despite missing referrals; ID 4 removes only one of two.
    assert _encode(report) == _encode({
        "schema": "lure-payment-followup-v1",
        "budget": 5, "total": 7, "selected": 5, "completed": 1, "partial": 3, "unchanged": 1,
        "before_cells_sha256": _cells_pin(before),
        "after_cells_sha256": _cells_pin(after),
        "before": {"payments": {"low": -5, "high": 6}, "usd_cents": {"low": -44, "high": 193}},
        "after": {"payments": {"low": -2, "high": 3}, "usd_cents": {"low": 15, "high": 101}},
        "planned_reduction": {"payments": 9, "usd_cents": 203},
        "observed_reduction": {"payments": 6, "usd_cents": 151},
    })

    # Preserve the tie-break, but change both row orders, private IDs and pin.
    for register in (before, after):
        register["payments"].reverse()
        for row in register["payments"]:
            row["id"] = "a" + row["id"][1:]
    other_pin = hashlib.sha256(_encode(before)).hexdigest()
    other = review_list(before, 5, other_pin)
    assert payment_followup(before, dict(reversed(other.items())), after, other_pin) == result
    captured = capsys.readouterr()
    assert not captured.out and not captured.err


def _width(register):
    _, exposure = payment_exposure(register)
    bounds = exposure["change"]["missed_fraud"]["payments"]
    return bounds["high"] - bounds["low"]


@pytest.mark.parametrize("start", STATES)
def test_only_selected_missing_facts_may_be_filled(start):
    before = _register(_payment(1, 7, *start))
    worklist = review_list(before, 10_000, PIN)
    width = _width(before)
    selected = width > 0
    for end in STATES:
        after = _register(_payment(1, 7, *end))
        # Even a change that leaves the bounds alone must preserve known facts.
        preserves = all(old in ("unknown", "unresolved") or old == new
                        for old, new in zip(start, end, strict=True))
        if not preserves or (not selected and end != start):
            with pytest.raises(ValueError):
                payment_followup(before, worklist, after, PIN)
            continue
        changes, report = payment_followup(before, worklist, after, PIN)
        assert changes["changes"] == [_change(_state(*start), _state(*end), selected, 1, 7)]
        incomplete = "unknown" in end or "unresolved" in end
        assert report["selected"] == int(selected)
        assert report["completed"] == int(start != end and not incomplete)
        assert report["partial"] == int(start != end and incomplete)
        assert report["unchanged"] == int(selected and start == end)
        removed = width - _width(after)
        assert report["planned_reduction"] == {"payments": width, "usd_cents": 7 * width}
        assert report["observed_reduction"] == {"payments": removed, "usd_cents": 7 * removed}


@pytest.mark.parametrize("budget", [0, 1])
def test_filling_an_unselected_informative_row_is_not_allowed(budget):
    before = _register(_payment(2), _payment(1))
    after = _register(_payment(1), _payment(2, 1, "referred"))
    with pytest.raises(ValueError):
        payment_followup(before, review_list(before, budget, PIN), after, PIN)


@pytest.mark.parametrize("budget", [0, 10_000])
def test_identical_maximum_registers_are_valid_even_with_no_followup(budget):
    before = _register(*(_payment(i, 100_000_000_000) for i in range(10_000)))
    worklist = review_list(before, budget, PIN)
    changes, report = payment_followup(before, worklist, deepcopy(before), PIN)
    assert changes["changes"] == [_change(_state(), _state(), bool(budget), 10_000, 10**15)]
    assert report["before_cells_sha256"] == report["after_cells_sha256"] == _cells_pin(before)
    assert report["selected"] == report["unchanged"] == budget
    assert report["partial"] == report["completed"] == 0
    assert report["planned_reduction"] == {"payments": 2 * budget, "usd_cents": 2 * budget * 10**11}
    assert report["observed_reduction"] == {"payments": 0, "usd_cents": 0}


@pytest.mark.parametrize("after", [
    _register(_payment(1, 2)),
    _register(_payment(1, 2), _payment(2), _payment(3)),
    _register(_payment(1, 2), _payment(3)),
    _register(_payment(1, 2), _payment(1)),
    _register(_payment(1), _payment(2, 2)),  # Same amounts and cells, reassigned IDs.
    _register(_payment(1, 3), _payment(2)),
    _register(_payment(1, 2), _payment(2, 3)),
])
def test_selection_does_not_allow_changes_to_identity_or_face_value(after):
    before = _register(_payment(1, 2), _payment(2))
    with pytest.raises(ValueError):
        payment_followup(before, review_list(before, 1, PIN), after, PIN)


@pytest.mark.parametrize("ids", [
    [4, 7], [7, 7], [7], [7, 4, 5], [7, 1], [7, 5], [7, 6], [7, 9],
])
def test_requires_exact_cents_then_width_then_id_order_even_without_edits(ids):
    before = _register(
        _payment(1, 12, "referred"), _payment(5, 6), _payment(4, 6),
        _payment(7, 13, "referred"), _payment(6, 99, "unknown", "unknown", "benign"),
    )
    worklist = review_list(before, 2, PIN)
    # IDs 1, 4 and 5 all offer 12 cents. Width excludes 1, then ID excludes 5.
    assert worklist["ids"] == [f"{i:032x}" for i in (7, 4)]
    _, report = payment_followup(before, worklist, deepcopy(before), PIN)
    assert report["unchanged"] == 2
    worklist["ids"] = [f"{i:032x}" for i in ids]
    with pytest.raises(ValueError):
        payment_followup(before, worklist, deepcopy(before), PIN)


class Text(str):
    pass


class Integer(int):
    pass


class Worklist(dict):
    pass


class Ids(list):
    pass


def test_worklist_requires_exact_fields_and_plain_types_not_just_equality():
    before = _register(_payment(1), _payment(2))
    valid = review_list(before, 1, PIN)
    token = valid["ids"][0]
    for bad in (
        None, [], Worklist(valid), dict(valid, extra=None),
        {Text(k): v for k, v in valid.items()},
        dict(valid, schema="lurescope-payment-review-list-v2"),
        dict(valid, schema=Text(valid["schema"])), dict(valid, register_sha256=Text(PIN)),
        dict(valid, ids=None), dict(valid, ids=(token,)), dict(valid, ids=Ids([token])),
        dict(valid, ids=[Text(token)]), dict(valid, ids=[[]]),
    ):
        with pytest.raises(ValueError):
            payment_followup(before, bad, before, PIN)
    for field in valid:
        with pytest.raises(ValueError):
            payment_followup(before, {k: v for k, v in valid.items() if k != field}, before, PIN)


@pytest.mark.parametrize("bad", [True, Integer(1), 1.0, "1", -1, 10_001, None, [], 0])
def test_budget_must_be_valid_and_reproduce_list_membership(bad):
    before = _register(_payment(1))
    invalid = dict(review_list(before, 1, PIN), budget=bad)
    with pytest.raises(ValueError):
        payment_followup(before, invalid, before, PIN)


def test_empty_list_still_binds_the_supplied_before_pin():
    before = _register(_payment(1))
    worklist = review_list(before, 0, PIN)
    with pytest.raises(ValueError):
        payment_followup(before, worklist, before, PIN[::-1])
    for bad in (None, PIN.upper(), PIN + "\n", Text(PIN), PIN.encode()):
        with pytest.raises(ValueError):
            payment_followup(before, dict(worklist, register_sha256=bad), before, bad)


@pytest.mark.parametrize("budget", [0, 1])
@pytest.mark.parametrize("bad", [
    None, {}, _register(), _register(_payment(1), _payment(1)),
    dict(_register(_payment(1)), extra=None), _register(dict(_payment(1), extra=None)),
    _register(_payment(1, True)), _register(_payment(1, 1.0)), _register(_payment(1, Integer(1))),
    _register(_payment(1, 1, Text("unknown"))), _register(dict(_payment(1), label="unknown")),
    _register(dict(_payment(1), id=Text(f"{1:032x}"))),
])
def test_both_registers_are_strict_even_with_no_selection(bad, budget):
    valid = _register(_payment(1))
    worklist = review_list(valid, budget, PIN)
    for before, after in ((valid, bad), (bad, valid)):
        with pytest.raises(ValueError):
            payment_followup(before, worklist, after, PIN)
