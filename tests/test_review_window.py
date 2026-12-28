"""Linked review-window outcomes from synthetic cases, without the CLI or Bench."""

from copy import deepcopy

import pytest

from lurescope.review_cohort import analyze_cohort


def _window(*events, periods=2, within=1, target=7500):
    return {
        "schema": "lurescope-review-window-v1",
        "periods": periods,
        "within": within,
        "target_bps": target,
        "cases": [
            {"id": f"{index:032x}", "arrived": start, "closed": end}
            for index, (start, end) in enumerate(events)
        ],
    }


def test_window_example_and_private_register_order_independence():
    data = _window((-2, 1), (-1, 0), (0, None), (1, None))
    original = deepcopy(data)
    counts, summary = analyze_cohort(data)
    assert data == original
    assert counts == {
        "schema": "lure-review-window-counts-v1",
        "within": 1,
        "target_bps": 7500,
        "opening_overdue": 1,
        "opening_due": [1],
        "periods": [{"arrived": 1, "closed": 1}, {"arrived": 1, "closed": 1}],
    }
    assert type(counts["opening_overdue"]) is int
    assert all(type(n) is int for n in counts["opening_due"])
    assert all(type(n) is int for row in counts["periods"] for n in row.values())
    assert summary == {
        "schema": "lurescope-review-window-delay-v1",
        "periods": 2,
        "within": 1,
        "target_bps": 7500,
        "opening": 2,
        "opening_overdue": 1,
        "opening_overdue_remaining": 0,
        "arrived": 2,
        "closed": 2,
        "open": 2,
        "matured": 2,
        "not_yet_due": 1,
        "on_time": 1,
        "missed": 1,
        "closed_late": 0,
        "overdue_open": 1,
        "overdue_at_end": 1,
        "required_on_time": 2,
        "target_status": "missed",
    }
    data["cases"].reverse()
    for i, case in enumerate(data["cases"]):
        case["id"] = f"{i + 10:032x}"
    assert analyze_cohort(data) == (counts, summary)


def test_overdue_at_end_counts_both_unresolved_groups_but_not_future_deadlines():
    data = _window(
        (-4, None), (-3, None), (-3, 1),  # Two of three already overdue remain open.
        (-2, None), (-1, None), (0, None),  # Three mature in the window.
        (1, None), (2, None),  # Two are due later.
        periods=3, within=2,
    )
    counts, summary = analyze_cohort(data)
    assert counts["opening_overdue"] == 3
    assert summary["opening_overdue_remaining"] == 2
    assert summary["overdue_open"] == summary["missed"] == 3
    assert summary["overdue_at_end"] == 5
    assert summary["open"] == 7


@pytest.mark.parametrize("ends,timely,late,unclosed,remaining,overdue,status", [
    ((0, 1, None, None), 0, 1, 1, 0, 1, "missed"),
    ((None, 0, 1, None), 2, 0, 0, 1, 1, "met"),
    ((None, None, 0, 1), 1, 0, 1, 1, 2, "missed"),
])
def test_same_counts_different_linked_outcomes(
    ends, timely, late, unclosed, remaining, overdue, status,
):
    data = _window(*zip((-2, -1, 0, 1), ends, strict=True))
    counts, summary = analyze_cohort(data)
    assert counts["periods"] == [{"arrived": 1, "closed": 1}] * 2
    assert counts["opening_overdue"] == 1
    assert counts["opening_due"] == [1]
    assert summary["on_time"] == timely
    assert summary["missed"] == 2 - timely
    assert summary["closed_late"] == late
    assert summary["overdue_open"] == unclosed
    assert summary["opening_overdue_remaining"] == remaining
    assert summary["overdue_at_end"] == overdue
    assert summary["target_status"] == status


def test_zero_delay_all_opening_cases_are_already_overdue():
    data = _window((-1, 0), (-2, None), (0, 0), (0, 1), (1, None), within=0, target=1)
    counts, summary = analyze_cohort(data)
    assert counts["opening_due"] == []
    assert counts["opening_overdue"] == summary["opening_overdue"] == summary["opening"] == 2
    assert counts["periods"] == [{"arrived": 2, "closed": 2}, {"arrived": 1, "closed": 1}]
    assert summary["arrived"] == summary["matured"] == summary["closed"] == 3
    assert summary["not_yet_due"] == 0
    assert summary["on_time"] == summary["closed_late"] == summary["overdue_open"] == 1
    assert summary["opening_overdue_remaining"] == 1
    assert summary["overdue_at_end"] == summary["open"] == summary["missed"] == 2
    assert summary["required_on_time"] == 1
    assert summary["target_status"] == "met"


def test_no_matured_preserves_opening_deadlines_beyond_the_observation_window():
    data = _window((-5, None), (-4, 0), (-2, 0), (-1, None), (0, 0), periods=1, within=3)
    counts, summary = analyze_cohort(data)
    assert counts["opening_overdue"] == 2
    assert counts["opening_due"] == [0, 1, 1]
    assert counts["periods"] == [{"arrived": 1, "closed": 3}]
    assert summary["opening"] == 4
    assert summary["closed"] == summary["not_yet_due"] == 3
    assert summary["open"] == 2
    assert summary["opening_overdue_remaining"] == summary["overdue_at_end"] == 1
    assert summary["matured"] == summary["on_time"] == summary["missed"] == 0
    assert summary["closed_late"] == summary["overdue_open"] == 0
    assert summary["required_on_time"] is None
    assert summary["target_status"] == "no_matured"


def test_one_opening_case_due_after_the_window_is_sufficient():
    counts, summary = analyze_cohort(_window((-1, None), periods=1, within=2))
    assert counts["opening_due"] == [0, 1]
    assert counts["periods"] == [{"arrived": 0, "closed": 0}]
    assert summary["opening"] == summary["not_yet_due"] == summary["open"] == 1
    assert summary["opening_overdue"] == summary["overdue_at_end"] == 0
    assert summary["required_on_time"] is None
    assert summary["target_status"] == "no_matured"


@pytest.mark.parametrize("target,required,status", [(3333, 1, "met"), (3334, 2, "missed")])
def test_opening_only_target_rounds_up_on_in_window_deadlines(target, required, status):
    data = _window((-5, None), (-4, 1), (-3, 1), (-3, None), (-2, 0), within=4, target=target)
    counts, summary = analyze_cohort(data)
    assert counts["opening_due"] == [1, 2, 1, 0]
    assert counts["periods"] == [{"arrived": 0, "closed": 1}, {"arrived": 0, "closed": 2}]
    assert summary["arrived"] == 0
    assert summary["opening"] == 5
    assert summary["matured"] == 3
    assert summary["not_yet_due"] == 1
    assert summary["on_time"] == summary["closed_late"] == summary["overdue_open"] == 1
    assert summary["overdue_at_end"] == 2
    assert summary["required_on_time"] == required
    assert summary["target_status"] == status


def test_inclusive_limits_and_combined_register_cap():
    data = _window(
        (-1_000_000_000, 0), (-3659, 0), (-1, 3658), (3659, 3659),
        *([(0, 3659)] * 9996), periods=3660, within=3659, target=10_000,
    )
    counts, summary = analyze_cohort(data)
    assert counts["opening_overdue"] == 1
    assert counts["opening_due"] == [1] + [0] * 3657 + [1]
    assert len(counts["periods"]) == 3660
    assert counts["periods"][0] == {"arrived": 9996, "closed": 2}
    assert counts["periods"][-2] == {"arrived": 0, "closed": 1}
    assert counts["periods"][-1] == {"arrived": 1, "closed": 9997}
    assert summary["opening"] == 3
    assert summary["arrived"] == 9997
    assert summary["closed"] == 10_000
    assert summary["matured"] == summary["on_time"] == summary["required_on_time"] == 9998
    assert summary["not_yet_due"] == 1
    assert summary["target_status"] == "met"
    data["cases"].append({"id": "f" * 32, "arrived": -1, "closed": None})
    with pytest.raises(ValueError):
        analyze_cohort(data)


def test_original_and_window_schemas_require_disjoint_arrival_histories():
    with pytest.raises(ValueError):
        analyze_cohort(_window((0, 0), (1, None)))
    data = _window((0, 0), (-1, None))
    data["schema"] = "lurescope-review-cohort-v1"
    with pytest.raises(ValueError):
        analyze_cohort(data)


@pytest.mark.parametrize("field", ["schema", "periods", "within", "target_bps", "cases"])
def test_missing_window_field(field):
    data = _window((-1, 0))
    del data[field]
    with pytest.raises(ValueError):
        analyze_cohort(data)


@pytest.mark.parametrize("field,value", [
    ("schema", "lurescope-review-window-v2"), ("schema", "lure-review-window-counts-v1"),
    ("opening_due", [1]), ("opening_overdue", 0),
    ("periods", 0), ("periods", 3661), ("periods", True), ("periods", 1.0),
    ("within", -1), ("within", 3660), ("within", False), ("within", 1.0),
    ("target_bps", 0), ("target_bps", 10_001), ("target_bps", True), ("target_bps", 1.0),
    ("cases", []), ("cases", None), ("cases", tuple(_window((-1, 0))["cases"])),
    ("cases", [None]),
])
def test_invalid_window_field(field, value):
    data = _window((-1, 0))
    data[field] = value
    with pytest.raises(ValueError):
        analyze_cohort(data)


@pytest.mark.parametrize("field", ["id", "arrived", "closed"])
def test_missing_opening_case_field(field):
    data = _window((-1, None), (-2, 0))
    del data["cases"][1][field]
    with pytest.raises(ValueError):
        analyze_cohort(data)


@pytest.mark.parametrize("field,value", [
    ("extra", None), ("id", None), ("id", 1), ("id", "a" * 31), ("id", "b" * 33),
    ("id", "A" * 32), ("id", "g" * 32), ("id", "a" * 32 + "\n"), ("id", "１" * 32),
    ("arrived", -1_000_000_001), ("arrived", 2), ("arrived", False),
    ("arrived", -1.0), ("arrived", "-1"), ("arrived", None),
    ("closed", -1), ("closed", 2), ("closed", False), ("closed", 0.0), ("closed", "0"),
])
def test_invalid_case_even_with_another_valid_opening(field, value):
    data = _window((-1, 0), (-2, None))
    data["cases"][1][field] = value
    with pytest.raises(ValueError) as exc:
        analyze_cohort(data)
    if field == "id" and isinstance(value, str):
        assert value.strip() not in str(exc.value)


def test_opening_capacity_cannot_cover_a_new_case_closed_before_arrival():
    with pytest.raises(ValueError):
        analyze_cohort(_window((-1, None), (1, 0)))


@pytest.mark.parametrize("start", [-1, 0])
def test_ids_unique_across_opening_and_new_cases_without_echoing_token(start):
    data = _window((-2, None), (start, 0))
    token = "deadbeef" * 4
    for case in data["cases"]:
        case["id"] = token
    with pytest.raises(ValueError) as exc:
        analyze_cohort(data)
    assert token not in str(exc.value)
