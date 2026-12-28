"""Direct reconciliation of adjacent synthetic review registers."""

from copy import deepcopy

import pytest

from lurescope.review_cohort import analyze_cohort
from lurescope.review_rollover import reconcile_windows


def _register(*events, periods=1, within=1, target=10_000):
    opening = any(start < 0 for _, start, _ in events)
    return {
        "schema": "lurescope-review-window-v1" if opening else "lurescope-review-cohort-v1",
        "periods": periods,
        "within": within,
        "target_bps": target,
        "cases": [
            {"id": f"{token:032x}", "arrived": start, "closed": end}
            for token, start, end in events
        ],
    }


def test_preclosed_and_carried_cases_both_mature_on_first_right_period():
    left = _register((1, 0, 0), (2, 0, None))
    right = _register((2, -1, 0))
    counts, summary = reconcile_windows(left, right)
    assert counts == {
        "schema": "lure-review-rollover-counts-v1",
        "left": {
            "schema": "lure-review-counts-v1",
            "within": 1,
            "target_bps": 10_000,
            "periods": [{"arrived": 2, "closed": 1}],
        },
        "right": {
            "schema": "lure-review-window-counts-v1",
            "within": 1,
            "target_bps": 10_000,
            "opening_overdue": 0,
            "opening_due": [1],
            "periods": [{"arrived": 0, "closed": 1}],
        },
    }
    assert summary == {
        "schema": "lurescope-review-rollover-v1",
        "left_periods": 1,
        "right_periods": 1,
        "within": 1,
        "target_bps": 10_000,
        "opening": 0,
        "arrived": 2,
        "closed": 2,
        "open": 0,
        "carried": 1,
        "carried_overdue": 0,
        "closed_ahead": 1,
        "matured": 2,
        "on_time": 2,
        "missed": 0,
        "required_on_time": 2,
        "target_status": "met",
        "overdue_at_end": 0,
    }


@pytest.mark.parametrize("target,required,status", [(5714, 4, "met"), (5715, 5, "missed")])
def test_continuing_windows_preserve_original_deadlines_and_round_once(target, required, status):
    left = _register(
        (1, -4, None),  # Already overdue before either register.
        (2, -3, 0), (3, -2, None),  # Due at the first and last left periods.
        (4, -1, 1), (6, 1, 1),  # Preclosed, due at the first and last right periods.
        (5, 0, None), (7, 1, None), (8, 0, None),
        periods=2, within=3, target=target,
    )
    right = _register(
        (7, -1, None), (5, -2, 1), (3, -4, 0), (1, -6, None), (8, -2, 2),
        (9, 0, 0), (10, 1, None),  # Neither new arrival matures.
        periods=3, within=3, target=target,
    )
    original = deepcopy((left, right))
    counts, summary = reconcile_windows(left, right)
    assert (left, right) == original
    assert counts == {
        "schema": "lure-review-rollover-counts-v1",
        "left": analyze_cohort(left)[0],
        "right": analyze_cohort(right)[0],
    }
    assert summary == {
        "schema": "lurescope-review-rollover-v1",
        "left_periods": 2,
        "right_periods": 3,
        "within": 3,
        "target_bps": target,
        "opening": 4,
        "arrived": 6,
        "closed": 7,
        "open": 3,
        "carried": 5,
        "carried_overdue": 2,
        "closed_ahead": 2,
        "matured": 7,
        "on_time": 4,
        "missed": 3,
        "required_on_time": required,
        "target_status": status,
        "overdue_at_end": 2,
    }
    right["cases"].reverse()
    assert reconcile_windows(left, right) == (counts, summary)


def test_identical_counts_can_close_either_the_due_or_the_future_carry():
    left = _register((1, 0, None), (2, 1, None), periods=2, within=2)
    due = _register((1, -2, 0), (2, -1, None), within=2)
    future = _register((1, -2, None), (2, -1, 0), within=2)
    counts, hit = reconcile_windows(left, due)
    other_counts, miss = reconcile_windows(left, future)
    assert counts == other_counts
    assert hit["matured"] == miss["matured"] == 1
    assert hit["on_time"] == miss["missed"] == miss["overdue_at_end"] == 1
    assert hit["missed"] == hit["overdue_at_end"] == miss["on_time"] == 0
    assert hit["target_status"] == "met"
    assert miss["target_status"] == "missed"


def test_zero_delay_carry_closed_at_boundary_is_late_but_no_longer_open():
    left = _register((1, -1, None), (2, 0, None), within=0)
    right = _register((1, -2, 0), (2, -1, 0), (3, 0, 0), (4, 0, None), within=0)
    counts, summary = reconcile_windows(left, right)
    assert counts["right"]["opening_due"] == []
    assert summary["carried"] == summary["carried_overdue"] == 2
    assert summary["closed_ahead"] == 0
    assert summary["matured"] == 3
    assert summary["on_time"] == summary["overdue_at_end"] == 1
    assert summary["missed"] == 2


def test_no_carry_only_preclosed_deadline_inside_right_counts():
    left = _register((1, -1, 0), (2, 0, 0), within=2)
    right = _register((3, 0, None), within=2)
    counts, summary = reconcile_windows(left, right)
    assert counts["right"]["schema"] == "lure-review-counts-v1"
    assert summary["carried"] == summary["carried_overdue"] == 0
    assert summary["matured"] == summary["closed_ahead"] == summary["on_time"] == 1
    assert summary["open"] == 1
    assert summary["overdue_at_end"] == 0


def test_ordinary_arrivals_use_each_windows_local_clock_for_both_timestamps():
    left = _register((1, 0, 2), (2, 1, 1), periods=3)
    right = _register((3, 0, 1), (4, 0, 2), (5, 1, None), (6, 2, None), periods=3)
    _, summary = reconcile_windows(left, right)
    assert summary["carried"] == summary["closed_ahead"] == 0
    assert summary["matured"] == 5
    assert summary["on_time"] == 2
    assert summary["missed"] == 3
    assert summary["open"] == 2
    assert summary["overdue_at_end"] == 1


def test_no_matured_excludes_inherited_overdue_and_deadlines_past_the_end():
    left = _register((1, -3, None), (2, 0, 0), (3, 0, None), within=2)
    right = _register((1, -4, None), (3, -1, None), within=2)
    _, summary = reconcile_windows(left, right)
    assert summary["open"] == summary["carried"] == 2
    assert summary["carried_overdue"] == summary["overdue_at_end"] == 1
    assert summary["closed_ahead"] == summary["matured"] == 0
    assert summary["on_time"] == summary["missed"] == 0
    assert summary["required_on_time"] is None
    assert summary["target_status"] == "no_matured"


def test_two_ordinary_cohorts_can_each_reach_the_case_limit_at_max_joint_horizon():
    left = _register(*((i, 0, 0) for i in range(10_000)), periods=3659, within=3659)
    right = _register(*((i, 0, 0) for i in range(10_000, 20_000)), within=3659)
    _, summary = reconcile_windows(left, right)
    assert summary["opening"] == summary["carried"] == summary["open"] == 0
    assert summary["arrived"] == summary["closed"] == 20_000
    assert summary["closed_ahead"] == summary["matured"] == summary["on_time"] == 10_000
    for side in (0, 1):
        pair = [left, right]
        extra = {"id": "f" * 32, "arrived": 0, "closed": 0}
        pair[side] = {**pair[side], "cases": [*pair[side]["cases"], extra]}
        with pytest.raises(ValueError):
            reconcile_windows(*pair)


@pytest.mark.parametrize("changes", [{"within": 2}, {"target_bps": 9999}, {"periods": 3660}])
def test_incompatible_policy_or_combined_period_limit(changes):
    left = _register((1, 0, None))
    right = _register((1, -1, 0))
    right.update(changes)
    with pytest.raises(ValueError):
        reconcile_windows(left, right)


@pytest.mark.parametrize("side", [0, 1], ids=["left", "right"])
@pytest.mark.parametrize("changes", [
    {"schema": "lure-review-counts-v1"}, {"schema": "lurescope-review-window-v1"},
    {"extra": None}, {"periods": True}, {"within": 1.0}, {"target_bps": 10_000.0},
    {"cases": []}, {"cases": [None]},
])
def test_validates_each_register_before_reconciliation(side, changes):
    pair = [_register((1, 0, 0)), _register((2, 0, 0))]
    pair[side].update(changes)
    with pytest.raises(ValueError):
        reconcile_windows(*pair)


@pytest.mark.parametrize("field,value", [
    ("closed", -1), ("closed", False), ("arrived", -1.0), ("id", "A" * 32),
])
def test_invalid_opening_record(field, value):
    left = _register((1, 0, None))
    right = _register((1, -1, 0))
    right["cases"][0][field] = value
    with pytest.raises(ValueError):
        reconcile_windows(left, right)


@pytest.mark.parametrize("prior,current", [
    pytest.param([(1, 0, None)], [(2, 0, 0)], id="missing-all-carry"),
    pytest.param([(1, 0, None), (2, 1, None)], [(1, -2, 0)], id="missing-one-carry"),
    pytest.param([(1, 0, None)], [(1, -2, 0), (2, -1, 0)], id="extra-opening"),
    pytest.param([(1, 0, None)], [(2, -2, 0)], id="substituted-id"),
    pytest.param([(1, 0, None)], [(1, 0, 0)], id="carry-as-new"),
    pytest.param([(1, 0, 0)], [(1, 0, None)], id="closed-as-new"),
    pytest.param([(1, 0, 0)], [(1, -2, None)], id="closed-as-opening"),
    pytest.param([(1, 0, 0), (2, 0, None)], [(1, -2, 0)], id="closed-replaces-open"),
    pytest.param(
        [(1, 0, 0), (2, 0, None)], [(2, -2, 0), (1, 0, None)],
        id="valid-carry-plus-reused-closed-id",
    ),
    pytest.param([(1, 1, None)], [(1, -2, 0)], id="wrong-offset"),
    pytest.param([(1, -4, None)], [(1, -5, 0)], id="changed-age-still-overdue"),
    pytest.param(
        [(1, -1, None), (2, 0, None)], [(1, -2, None), (2, -3, 0)],
        id="same-ages-swapped-ids",
    ),
])
def test_individually_valid_registers_must_link_exactly_without_echoing_ids(prior, current):
    left = _register(*prior, periods=2)
    right = _register(*current)
    analyze_cohort(left)
    analyze_cohort(right)
    with pytest.raises(ValueError) as exc:
        reconcile_windows(left, right)
    for case in left["cases"] + right["cases"]:
        assert case["id"] not in str(exc.value)
