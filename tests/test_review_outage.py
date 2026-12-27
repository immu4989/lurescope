"""Synthetic forward replays of unannounced review outages."""

from copy import deepcopy

import pytest

from lurescope.review_outage import review_outage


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
    return _case(1, [(2, 2, 0), (2, 2, 0), (0, 0, 2)], [(0, 2, 0), (0, 2, 0), (0, 0, 0)])


def _result(miss, shortfall, peak, remaining):
    return {
        "met": miss is None,
        "first_miss": miss,
        "due_shortfall": shortfall,
        "peak_open": peak,
        "open_at_end": remaining,
    }


@pytest.mark.parametrize("start,length,committed,surge", [
    (0, 1, _result(2, 2, 2, 2), _result(None, 0, 2, 0)),
    (0, 2, _result(1, 2, 4, 4), _result(1, 2, 4, 2)),
    (0, 3, _result(1, 2, 4, 4), _result(1, 2, 4, 4)),
    (1, 1, _result(2, 2, 2, 2), _result(None, 0, 2, 0)),
    (1, 2, _result(2, 2, 2, 2), _result(2, 2, 2, 2)),
    (2, 1, _result(None, 0, 0, 0), _result(None, 0, 0, 0)),
])
def test_every_reference_outage(start, length, committed, surge):
    data, plan = _reference()
    original = deepcopy((data, plan))
    report = review_outage(data, plan, start=start, length=length)
    assert (data, plan) == original
    expected = {
        "schema": "lurescope-review-outage-v1",
        "start": start,
        "length": length,
        "periods": 3,
        "within": 1,
        "arrived": 4,
        "committed": committed,
        "surge": surge,
    }
    assert report == expected
    for record, target in [(report, expected), (report["committed"], committed),
                           (report["surge"], surge)]:
        for key, value in target.items():
            assert type(record[key]) is type(value)


@pytest.mark.parametrize("schedule,expected", [
    ([(0, 2, 4), (2, 4, 4), (0, 4, 0)], _result(1, 4, 8, 4)),
    ([(2, 4, 2), (0, 2, 4), (0, 4, 0)], _result(1, 2, 6, 2)),
])
def test_surprise_outage_preserves_the_specific_verified_prefix(schedule, expected):
    # Both plans use two added slots. Neither mode can activate extra slots at 0.
    data, plan = _case(1, [(6, 2, 4), (4, 2, 2), (0, 4, 0)], schedule)
    report = review_outage(data, plan, start=1, length=1)
    assert report["committed"] == report["surge"] == expected


def test_surge_includes_added_once_and_can_clear_late_cases_after_a_miss():
    data, plan = _case(
        1, [(7, 5, 0), (3, 2, 4), (0, 2, 5)], [(0, 5, 2), (1, 3, 2), (0, 2, 0)]
    )
    report = review_outage(data, plan, start=0, length=1)
    # At 1 only seven are due. Committed closes three and surge closes six.
    assert report["committed"] == _result(1, 4, 7, 5)
    assert report["surge"] == _result(1, 1, 7, 0)


def test_peak_can_be_in_the_first_period_before_the_outage():
    data, plan = _case(
        1, [(8, 2, 6), (1, 7, 0), (0, 0, 0)], [(0, 2, 6), (0, 7, 0), (0, 0, 0)]
    )
    report = review_outage(data, plan, start=2, length=1)
    assert report["committed"] == report["surge"] == _result(None, 0, 6, 0)


def test_idle_slots_cannot_be_banked_for_a_later_arrival():
    data, plan = _case(
        2,
        [(0, 12, 12), (5, 5, 0), (0, 2, 0), (0, 0, 2)],
        [(0, 0, 0), (0, 5, 0), (0, 0, 0), (0, 0, 0)],
    )
    report = review_outage(data, plan, start=1, length=1)
    assert report["committed"] == _result(3, 3, 5, 3)
    assert report["surge"] == _result(3, 1, 5, 1)


def test_same_period_deadline_keeps_first_miss_and_tracks_later_peak_and_spare_base():
    data, plan = _case(
        0, [(3, 3, 0), (8, 5, 3), (1, 12, 0)], [(0, 3, 0), (3, 8, 0), (0, 1, 0)]
    )
    report = review_outage(data, plan, start=0, length=2)
    assert report["committed"] == report["surge"] == _result(0, 3, 11, 0)


@pytest.mark.parametrize("start,length", [
    (-1, 1), (3, 1), (0, 0), (1, -1), (1, 3),
    (False, 1), (True, 1), (0, True), (1.0, 1), (1, 1.0),
    ("1", 1), (0, "1"), (None, 1), (0, None),
])
def test_rejects_invalid_block(start, length):
    with pytest.raises(ValueError):
        review_outage(*_reference(), start=start, length=length)


def test_verifies_even_rows_lost_to_outage_and_requires_core_plan():
    data, plan = _reference()
    with pytest.raises(ValueError):
        review_outage(data, dict(plan, scenario_sha256="a" * 64), start=0, length=3)
    with pytest.raises(ValueError):
        review_outage(dict(data, within=True), plan, start=0, length=3)
    plan["schedule"][1]["open"] = 1
    with pytest.raises(ValueError):
        review_outage(data, plan, start=0, length=3)


def test_valid_infeasibility_witness_is_not_a_schedule():
    data, plan = _case(0, [(3, 1, 1)], [])
    plan.update(
        feasible=False, schedule=None, minimum_added=None,
        bottleneck={"start": 0, "end": 0, "required": 3, "available": 2, "shortfall": 1},
    )
    with pytest.raises(ValueError):
        review_outage(data, plan, start=0, length=1)
