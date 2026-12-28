"""Synthetic checks of surprise demand against an approved review schedule."""

from copy import deepcopy

import pytest

from lurescope.review_burst import review_burst

LIMIT = 10_000_000_000_000


def _case(within, periods, schedule):
    data = {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in periods],
    }
    plan = {
        "schema": "lure-review-plan-v1",
        "within": within,
        "periods": len(periods),
        "arrived": sum(a for a, _, _ in periods),
        "feasible": True,
        "minimum_added": sum(x for x, _, _ in schedule),
        "schedule": [{"added": x, "closed": c, "open": o} for x, c, o in schedule],
        "bottleneck": None,
    }
    return data, plan


def _reference():
    return _case(1, [(2, 2, 0), (2, 2, 0), (0, 1, 2)], [(0, 2, 0), (0, 2, 0), (0, 0, 0)])


def _burst(counts):
    return {"schema": "lure-review-burst-v1", "extra": counts}


def _result(miss, shortfall, peak, remaining):
    return {
        "met": miss is None,
        "first_miss": miss,
        "due_shortfall": shortfall,
        "peak_open": peak,
        "open_at_end": remaining,
    }


@pytest.mark.parametrize(
    "counts,first,committed,surge",
    [
        ([1, 1], 0, _result(2, 1, 2, 1), _result(None, 0, 2, 0)),
        ([1, 0], 0, _result(None, 0, 1, 0), _result(None, 0, 1, 0)),
        ([2, 0], 0, _result(2, 1, 2, 1), _result(None, 0, 2, 0)),
        ([3, 0], 0, _result(1, 1, 3, 2), _result(1, 1, 3, 0)),
        ([0, 1], 1, _result(None, 0, 1, 0), _result(None, 0, 1, 0)),
        ([0, 3], 1, _result(2, 2, 3, 2), _result(None, 0, 3, 0)),
        ([0, 4], 1, _result(2, 3, 4, 3), _result(2, 1, 4, 1)),
    ],
)
def test_reference_single_and_distributed_bursts(counts, first, committed, surge):
    inputs = (*_reference(), _burst(counts))
    original = deepcopy(inputs)
    report = review_burst(*inputs)
    assert inputs == original
    expected = {
        "schema": "lurescope-review-burst-v1",
        "periods": 3,
        "within": 1,
        "arrived": 4,
        "extra": sum(counts),
        "first_extra": first,
        "committed": committed,
        "surge": surge,
    }
    assert report == expected
    for record, target in [
        (report, expected),
        (report["committed"], committed),
        (report["surge"], surge),
    ]:
        for key, value in target.items():
            assert type(record[key]) is type(value)


@pytest.mark.parametrize(
    "schedule,surge",
    [
        ([(0, 2, 4), (2, 4, 4), (0, 4, 0)], _result(2, 2, 6, 2)),
        ([(2, 4, 2), (0, 2, 4), (0, 4, 0)], _result(None, 0, 4, 0)),
    ],
)
def test_specific_approved_prefix_then_immediate_activation(schedule, surge):
    # Only the second optimum has already used two standby slots before detection.
    data, plan = _case(1, [(6, 2, 4), (4, 2, 2), (0, 4, 0)], schedule)
    report = review_burst(data, plan, _burst([0, 2]))
    assert report["committed"] == _result(2, 2, 6, 2)
    assert report["surge"] == surge


def test_peak_includes_backlog_before_first_extra():
    data, plan = _case(1, [(8, 2, 6), (1, 7, 1), (0, 1, 0)], [(0, 2, 6), (0, 7, 0), (0, 0, 0)])
    report = review_burst(data, plan, _burst([0, 1]))
    assert report["committed"] == report["surge"] == _result(None, 0, 6, 0)


def test_same_period_expiry_no_banking_or_double_counting_and_recovery_after_miss():
    data, plan = _case(
        0,
        [(1, 1, 10), (3, 1, 3), (0, 0, 0), (0, 20, 0)],
        [(0, 1, 0), (2, 3, 0), (0, 0, 0), (0, 0, 0)],
    )
    report = review_burst(data, plan, _burst([1, 2, 4, 0]))
    # Surge leaves unused slots at 0. At 1 it can close four, not six.
    assert report["committed"] == _result(0, 1, 7, 0)
    assert report["surge"] == _result(1, 1, 5, 0)


def test_service_continues_between_bursts_and_only_due_cases_count_as_shortfall():
    data, plan = _case(
        2,
        [(1, 1, 0), (0, 1, 2), (0, 0, 0), (0, 0, 0), (0, 5, 0)],
        [(0, 1, 0)] + [(0, 0, 0)] * 4,
    )
    report = review_burst(data, plan, _burst([3, 0, 5]))
    assert report["committed"] == _result(2, 2, 7, 2)
    assert report["surge"] == _result(None, 0, 5, 0)


def test_maximum_extra_is_independent_of_baseline_limits_and_uses_full_horizon():
    n = 1_000_000_000
    data, plan = _case(3659, [(n, n, n)] + [(0, n, n)] * 3659, [(0, n, 0)] + [(0, 0, 0)] * 3659)
    report = review_burst(data, plan, _burst([LIMIT]))
    assert report["arrived"] == n
    assert report["extra"] == LIMIT
    committed = LIMIT - 3659 * n
    surge = LIMIT - 7319 * n
    assert report["committed"] == _result(3659, committed, LIMIT, committed)
    assert report["surge"] == _result(3659, surge, LIMIT - n, surge)


@pytest.mark.parametrize(
    "extra",
    [
        None,
        [1, 0],
        {},
        {"extra": [1, 0]},
        {"schema": "lure-review-burst-v1"},
        dict(_burst([1, 0]), schema="lure-review-burst-v2"),
        dict(_burst([1, 0]), schema=None),
        dict(_burst([1, 0]), scenario_sha256="a" * 64),
        _burst(None),
        _burst("10"),
        _burst((1, 0)),
        _burst([]),
        _burst([1]),
        _burst([1, 0, 0]),
        _burst([0, 0]),
        _burst([2, -1]),
        _burst([True, 0]),
        _burst([1, False]),
        _burst([1, 0.0]),
        _burst([1, "0"]),
        _burst([1, None]),
        _burst([1, []]),
        _burst([LIMIT + 1, 0]),
        _burst([LIMIT, 1]),
    ],
)
def test_rejects_invalid_burst_without_changing_inputs(extra):
    inputs = (*_reference(), extra)
    original = deepcopy(inputs)
    with pytest.raises(ValueError):
        review_burst(*inputs)
    assert inputs == original


def test_verifies_original_scenario_and_entire_core_plan_before_replay():
    data, plan = _reference()
    extra = _burst([1, 0])
    with pytest.raises(ValueError):
        review_burst(data, dict(plan, scenario_sha256="a" * 64), extra)
    with pytest.raises(ValueError):
        review_burst(dict(data, within=True), plan, extra)
    plan["schedule"][-1]["open"] = 1
    with pytest.raises(ValueError):
        review_burst(data, plan, extra)


def test_rejects_valid_infeasibility_witness():
    data, plan = _case(0, [(3, 1, 1)], [])
    plan.update(
        feasible=False,
        schedule=None,
        minimum_added=None,
        bottleneck={"start": 0, "end": 0, "required": 3, "available": 2, "shortfall": 1},
    )
    with pytest.raises(ValueError):
        review_burst(data, plan, _burst([1]))
