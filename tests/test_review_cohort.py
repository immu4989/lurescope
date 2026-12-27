"""Direct checks of the private cohort calculation with synthetic case IDs."""

from copy import deepcopy

import pytest

from lurescope.review_cohort import analyze_cohort


def _cohort(*events, periods=3, within=1, target=7500):
    return {
        "schema": "lurescope-review-cohort-v1",
        "periods": periods,
        "within": within,
        "target_bps": target,
        "cases": [
            {"id": f"{index:032x}", "arrived": arrived, "closed": closed}
            for index, (arrived, closed) in enumerate(events)
        ],
    }


@pytest.mark.parametrize("events,on_time,late,status", [
    ([(0, 2), (1, 1), (0, 2), (1, None)], 1, 2, "missed"),
    ([(1, 2), (0, None), (1, 2), (0, 1)], 3, 0, "met"),
])
def test_same_counts_can_have_different_exact_outcomes(events, on_time, late, status):
    data = _cohort(*events)
    original = deepcopy(data)
    counts, summary = analyze_cohort(data)
    assert data == original
    assert counts == {
        "schema": "lure-review-counts-v1",
        "within": 1,
        "target_bps": 7500,
        "periods": [
            {"arrived": 2, "closed": 0},
            {"arrived": 2, "closed": 1},
            {"arrived": 0, "closed": 2},
        ],
    }
    assert summary == {
        "schema": "lurescope-review-delay-v1",
        "periods": 3,
        "within": 1,
        "target_bps": 7500,
        "arrived": 4,
        "closed": 3,
        "open": 1,
        "matured": 4,
        "not_yet_due": 0,
        "on_time": on_time,
        "missed": 4 - on_time,
        "closed_late": late,
        "overdue_open": 1,
        "required_on_time": 3,
        "target_status": status,
    }


def test_recent_cases_only_contribute_to_totals_and_period_counts():
    data = _cohort((1, 1), (1, None), (3, 3), (3, None), periods=4, within=2, target=5001)
    counts, summary = analyze_cohort(data)
    assert counts["periods"] == [
        {"arrived": 0, "closed": 0},
        {"arrived": 2, "closed": 1},
        {"arrived": 0, "closed": 0},
        {"arrived": 2, "closed": 1},
    ]
    assert summary == {
        "schema": "lurescope-review-delay-v1",
        "periods": 4,
        "within": 2,
        "target_bps": 5001,
        "arrived": 4,
        "closed": 2,
        "open": 2,
        "matured": 2,
        "not_yet_due": 2,
        "on_time": 1,
        "missed": 1,
        "closed_late": 0,
        "overdue_open": 1,
        "required_on_time": 2,
        "target_status": "missed",
    }


def test_no_matured_even_if_already_closed():
    counts, summary = analyze_cohort(_cohort((0, 0), periods=1, target=1))
    assert counts["periods"] == [{"arrived": 1, "closed": 1}]
    assert summary == {
        "schema": "lurescope-review-delay-v1",
        "periods": 1,
        "within": 1,
        "target_bps": 1,
        "arrived": 1,
        "closed": 1,
        "open": 0,
        "matured": 0,
        "not_yet_due": 1,
        "on_time": 0,
        "missed": 0,
        "closed_late": 0,
        "overdue_open": 0,
        "required_on_time": None,
        "target_status": "no_matured",
    }


def test_zero_window_requires_same_period_closure():
    counts, summary = analyze_cohort(_cohort((0, 0), (0, 1), (1, None), within=0, target=1))
    assert counts["periods"][-1] == {"arrived": 0, "closed": 0}
    assert summary["matured"] == 3
    assert summary["on_time"] == summary["closed_late"] == summary["overdue_open"] == 1
    assert summary["required_on_time"] == 1
    assert summary["target_status"] == "met"


def test_inclusive_upper_limits_and_last_period_deadline():
    data = _cohort(*([(0, 3659)] * 10_000), periods=3660, within=3659, target=10_000)
    counts, summary = analyze_cohort(data)
    assert len(counts["periods"]) == 3660
    assert counts["periods"][0] == {"arrived": 10_000, "closed": 0}
    assert counts["periods"][-1] == {"arrived": 0, "closed": 10_000}
    assert summary["on_time"] == summary["required_on_time"] == 10_000
    assert summary["target_status"] == "met"
    data["cases"].append({"id": "f" * 32, "arrived": 0, "closed": None})
    with pytest.raises(ValueError):
        analyze_cohort(data)


@pytest.mark.parametrize("data", [None, [], {}, "cohort"])
def test_requires_object(data):
    with pytest.raises(ValueError):
        analyze_cohort(data)


@pytest.mark.parametrize("field", ["schema", "within", "target_bps", "periods", "cases"])
def test_required_cohort_fields(field):
    data = _cohort((0, 0))
    del data[field]
    with pytest.raises(ValueError):
        analyze_cohort(data)


@pytest.mark.parametrize("field,value", [
    ("extra", None), ("schema", "lurescope-review-cohort-v2"), ("schema", None),
    ("within", -1), ("within", 3660), ("within", True), ("within", 1.0), ("within", "1"),
    ("target_bps", 0), ("target_bps", 10_001), ("target_bps", True), ("target_bps", 1.0),
    ("periods", 0), ("periods", 3661), ("periods", True), ("periods", 1.0),
    ("cases", None), ("cases", []), ("cases", tuple(_cohort((0, 0))["cases"])),
    ("cases", [None]), ("cases", [[]]),
])
def test_invalid_cohort_fields(field, value):
    data = _cohort((0, 0))
    data[field] = value
    with pytest.raises(ValueError):
        analyze_cohort(data)


@pytest.mark.parametrize("field", ["id", "arrived", "closed"])
def test_required_case_fields(field):
    data = _cohort((0, None))
    del data["cases"][0][field]
    with pytest.raises(ValueError):
        analyze_cohort(data)


@pytest.mark.parametrize("field,value", [
    ("extra", None), ("id", None), ("id", []), ("id", 1),
    ("id", "a" * 31), ("id", "a" * 33), ("id", "A" * 32), ("id", "g" * 32),
    ("id", "a" * 32 + "\n"), ("id", "１" * 32),
    ("arrived", -1), ("arrived", 3), ("arrived", False), ("arrived", 0.0),
    ("arrived", "0"), ("arrived", None), ("closed", -1), ("closed", 3),
    ("closed", True), ("closed", 1.0), ("closed", "1"),
])
def test_invalid_case_fields(field, value):
    data = _cohort((0, None))
    data["cases"][0][field] = value
    with pytest.raises(ValueError):
        analyze_cohort(data)


def test_case_cannot_close_before_arrival_even_when_period_totals_allow_it():
    with pytest.raises(ValueError):
        analyze_cohort(_cohort((0, None), (2, 1)))


def test_repeated_id_rejected_without_echoing_private_token():
    data = _cohort((0, 1), (2, None))
    token = "ab" * 16
    for case in data["cases"]:
        case["id"] = token
    with pytest.raises(ValueError) as exc:
        analyze_cohort(data)
    assert token not in str(exc.value)
