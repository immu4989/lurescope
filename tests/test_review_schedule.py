"""Direct, synthetic checks of review schedules and infeasibility certificates."""

from itertools import product

import pytest

from lurescope.review_schedule import verify_plan

LIMIT = 1_000_000_000


def _scenario(within, *rows):
    return {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [
            {"arrived": a, "base": b, "standby": s} for a, b, s in rows
        ],
    }


def _plan(data, rows=None, *, witness=None):
    return {
        "schema": "lure-review-plan-v1",
        "within": data["within"],
        "periods": len(data["periods"]),
        "arrived": sum(p["arrived"] for p in data["periods"]),
        "feasible": rows is not None,
        "minimum_added": None if rows is None else sum(row[0] for row in rows),
        "schedule": None if rows is None else [
            {"added": x, "closed": c, "open": o} for x, c, o in rows
        ],
        "bottleneck": witness,
    }


def _witness(start, end, required, available, shortfall):
    return dict(start=start, end=end, required=required, available=available, shortfall=shortfall)


def _verified(data, plan):
    expected = {
        "schema": "lurescope-review-plan-check-v1",
        "verified": True,
        "feasible": plan["feasible"],
        "arrived": plan["arrived"],
        "periods": plan["periods"],
        "within": plan["within"],
        "minimum_added": plan["minimum_added"],
        "shortfall": None if plan["feasible"] else plan["bottleneck"]["shortfall"],
    }
    result = verify_plan(data, plan)
    assert result == expected
    # Python considers True, 1 and 1.0 equal; the JSON contract does not.
    for key in expected:
        assert type(result[key]) is type(expected[key])


def test_standby_can_be_essential_before_any_deadline():
    data = _scenario(1, (2, 0, 2), (2, 2, 0), (0, 0, 0))
    _verified(data, _plan(data, [(2, 2, 0), (0, 2, 0), (0, 0, 0)]))


def test_feasible_and_fully_used_standby_can_still_be_suboptimal():
    # Three free slots in total, but only one is early enough for the first two cases.
    data = _scenario(1, (2, 0, 2), (1, 1, 0), (0, 2, 0))
    _verified(data, _plan(data, [(1, 1, 1), (0, 1, 1), (0, 1, 0)]))
    costly = _plan(data, [(2, 2, 0), (0, 1, 0), (0, 0, 0)])
    with pytest.raises(ValueError):
        verify_plan(data, costly)
    # Claiming the true minimum cannot redeem a more expensive schedule.
    with pytest.raises(ValueError):
        verify_plan(data, dict(costly, minimum_added=1))


def test_disjoint_deficits_add_even_when_total_free_capacity_matches_arrivals():
    data = _scenario(1, (2, 0, 2), (0, 1, 0), (0, 2, 0), (2, 0, 2), (0, 1, 0))
    rows = [(1, 1, 1), (0, 1, 0), (0, 0, 0), (1, 1, 1), (0, 1, 0)]
    _verified(data, _plan(data, rows))
    with pytest.raises(ValueError):
        verify_plan(data, _plan(data, rows[:3] + [(2, 2, 0), (0, 0, 0)]))


def _on_time_schedules(data):
    """Brute-force individual closure dates in FIFO order for tiny scenarios."""
    periods = data["periods"]
    choices = [
        range(i, i + data["within"] + 1)
        for i, p in enumerate(periods) for _ in range(p["arrived"])
    ]
    for dates in product(*choices):
        if dates != tuple(sorted(dates)):
            continue
        pending = 0
        rows = []
        for i, p in enumerate(periods):
            pending += p["arrived"]
            closed = dates.count(i)
            added = closed - min(pending, p["base"])
            if not 0 <= added <= p["standby"]:
                break  # Skipped free work or exceeded the paid capacity.
            pending -= closed
            rows.append((added, closed, pending))
        else:
            yield tuple(rows)


@pytest.mark.parametrize("within", [0, 1, 2])
def test_accepts_every_optimum_and_rejects_every_costlier_on_time_schedule(within):
    # Exhaust three-period scenarios with 0–2 arrivals per period and binary capacities.
    for arrivals in product(range(3), repeat=3 - within):
        if not any(arrivals):
            continue
        for capacities in product(range(2), repeat=6):
            rows = zip(arrivals + (0,) * within, capacities[:3], capacities[3:], strict=True)
            data = _scenario(within, *rows)
            schedules = set(_on_time_schedules(data))
            if not schedules:
                continue
            optimum = min(sum(row[0] for row in schedule) for schedule in schedules)
            for schedule in schedules:
                plan = _plan(data, schedule)
                if plan["minimum_added"] == optimum:
                    _verified(data, plan)
                else:
                    with pytest.raises(ValueError):
                        verify_plan(data, plan)


def test_same_cost_and_empty_final_queue_do_not_excuse_a_missed_deadline():
    data = _scenario(1, (1, 0, 1), (1, 0, 1), (0, 0, 2))
    _verified(data, _plan(data, [(1, 1, 0), (0, 0, 1), (1, 1, 0)]))
    _verified(data, _plan(data, [(0, 0, 1), (1, 1, 1), (1, 1, 0)]))
    with pytest.raises(ValueError):
        verify_plan(data, _plan(data, [(0, 0, 1), (0, 0, 2), (2, 2, 0)]))


def test_zero_window_forbids_even_a_single_period_delay():
    data = _scenario(0, (1, 0, 1), (0, 0, 1))
    with pytest.raises(ValueError):
        verify_plan(data, _plan(data, [(0, 0, 1), (1, 1, 0)]))


@pytest.mark.parametrize("periods,rows", [
    ([(1, 1, 0), (0, 1, 0)], [(0, 0, 1), (0, 1, 0)]),  # idle base
    ([(1, 0, 0), (0, 0, 1)], [(1, 1, 0), (0, 0, 0)]),  # standby in wrong period
    ([(1, 1, 1), (0, 0, 0)], [(1, 1, 0), (0, 0, 0)]),  # paid despite free base
    ([(1, 0, 1), (0, 0, 1)], [(1, 1, 0), (1, 0, 0)]),  # paid while empty
    ([(1, 0, 0), (0, 1, 0)], [(0, 1, 0), (0, 0, 0)]),  # no capacity
    ([(1, 0, 0), (0, 1, 0)], [(0, 0, 0), (0, 1, 0)]),  # wrong intermediate open
    ([(1, 0, 1), (0, 0, 0)], [(0, 0, 1), (0, 0, 1)]),  # unfinished
    ([(0, 1, 0), (1, 0, 0), (0, 1, 0)], [(0, 1, 0), (0, 0, 0), (0, 0, 0)]),
])
def test_rejects_impossible_queue_replays(periods, rows):
    data = _scenario(1, *periods)
    with pytest.raises(ValueError):
        verify_plan(data, _plan(data, rows))


def test_earlier_unused_capacity_cannot_cover_a_later_shortfall():
    data = _scenario(1, (0, 3, 0), (3, 1, 1), (0, 0, 0))
    _verified(data, _plan(data, witness=_witness(1, 2, 3, 2, 1)))


def test_any_true_window_works_even_if_it_omits_a_larger_deficit():
    data = _scenario(1, (0, 3, 0), (3, 1, 1), (4, 0, 0), (0, 0, 1))
    # Cases arriving at 2 need not finish by 2, but count in the longer window.
    for witness in [_witness(1, 2, 3, 2, 1), _witness(1, 3, 7, 3, 4), _witness(0, 3, 7, 6, 1)]:
        _verified(data, _plan(data, witness=witness))


@pytest.mark.parametrize("window", [
    (-1, 2, 3, 2, 1), (1, 4, 7, 3, 4), (2, 1, 3, 2, 1),  # invalid bounds
    (1, 1, 3, 2, 1),  # no complete service window
    (1, 2, 7, 2, 5),  # counts arrivals not due yet
    (2, 3, 7, 1, 6),  # counts arrivals before the start
    (1, 2, 3, 1, 2),  # ignores standby
    (1, 3, 7, 2, 5),  # ignores capacity at the inclusive end
    (1, 2, 3, 2, 2), (1, 2, 4, 3, 1),  # wrong difference or invented totals
    (0, 2, 3, 5, -2), (2, 2, 0, 0, 0),  # exact sums without a deficit
])
def test_infeasible_scenario_does_not_validate_a_false_witness(window):
    data = _scenario(1, (0, 3, 0), (3, 1, 1), (4, 0, 0), (0, 0, 1))
    with pytest.raises(ValueError):
        verify_plan(data, _plan(data, witness=_witness(*window)))


def test_cannot_declare_infeasibility_when_standby_exactly_covers_demand():
    data = _scenario(0, (2, 1, 1))
    _verified(data, _plan(data, [(1, 2, 0)]))
    for witness in [_witness(0, 0, 2, 1, 1), _witness(0, 0, 2, 2, 0)]:
        with pytest.raises(ValueError):
            verify_plan(data, _plan(data, witness=witness))


def test_inclusive_limits_and_full_horizon():
    data = _scenario(3659, (LIMIT, 0, 0), *[(0, 0, 0)] * 3658, (0, LIMIT, LIMIT))
    _verified(data, _plan(data, [(0, 0, LIMIT)] * 3659 + [(0, LIMIT, 0)]))
    data = _scenario(0, (LIMIT, 0, LIMIT))
    _verified(data, _plan(data, [(LIMIT, LIMIT, 0)]))
    data = _scenario(0, (LIMIT, 0, 0))
    _verified(data, _plan(data, witness=_witness(0, 0, LIMIT, 0, LIMIT)))


@pytest.mark.parametrize("within,periods", [
    (0, []), (0, [(0, 0, 0)]), (-1, [(1, 1, 0)]), (3660, [(1, 1, 0)]),
    (1, [(1, 1, 0), (1, 1, 0)]),  # closed immediately but missing its deadline period
    (0, [(LIMIT, LIMIT, 0), (1, 1, 0)]),
    (0, [(LIMIT + 1, LIMIT, 1)]),
    (0, [(1, LIMIT + 1, 0)]), (0, [(1, 1, LIMIT + 1)]),
    (0, [(1, 1, 0), (0, 0, -1)]),
])
def test_invalid_scenarios_even_with_matching_totals(within, periods):
    data = _scenario(within, *periods)
    rows = [(max(0, a - b), a, 0) for a, b, _ in periods]
    with pytest.raises(ValueError):
        verify_plan(data, _plan(data, rows))


def test_too_many_periods():
    data = _scenario(0, (1, 1, 0), *[(0, 0, 0)] * 3660)
    with pytest.raises(ValueError):
        verify_plan(data, _plan(data, [(0, 1, 0)] + [(0, 0, 0)] * 3660))


def _unit(feasible):
    # Every integer is 0 or 1 so a bool can compare equal in every numeric field.
    data = _scenario(0, (1, 0, int(feasible)))
    if feasible:
        return data, _plan(data, [(1, 1, 0)])
    return data, _plan(data, witness=_witness(0, 0, 1, 0, 1))


@pytest.fixture(params=["scenario", "period", "feasible", "row", "infeasible", "witness"])
def record(request):
    data, plan = _unit(request.param not in ("infeasible", "witness"))
    target = {
        "scenario": data,
        "period": data["periods"][0],
        "feasible": plan,
        "row": plan["schedule"][0] if plan["feasible"] else None,
        "infeasible": plan,
        "witness": plan["bottleneck"],
    }[request.param]
    return data, plan, target


def test_exact_field_sets_including_required_nulls(record):
    data, plan, target = record
    _verified(data, plan)
    for key in list(target):
        original = target.pop(key)
        with pytest.raises(ValueError):
            verify_plan(data, plan)
        target[key] = original
    target["scenario_sha256"] = "a" * 64  # only the CLI handles this field
    with pytest.raises(ValueError):
        verify_plan(data, plan)


def test_integer_fields_require_exact_nonnegative_ints(record):
    data, plan, target = record
    for key, value in target.items():
        if type(value) is not int:
            continue
        for invalid in (bool(value), float(value), str(value), None, [], {}, -1, LIMIT + 1):
            target[key] = invalid
            with pytest.raises(ValueError):
                verify_plan(data, plan)
        target[key] = value


@pytest.mark.parametrize("bad", [None, True, 1, 1.0, "v2", [], {}])
def test_objects_and_schema_tags_are_required(bad):
    data, plan = _unit(True)
    with pytest.raises(ValueError):
        verify_plan(bad, plan)
    with pytest.raises(ValueError):
        verify_plan(data, bad)
    with pytest.raises(ValueError):
        verify_plan(dict(data, schema=bad), plan)
    with pytest.raises(ValueError):
        verify_plan(data, dict(plan, schema=bad))


@pytest.mark.parametrize("bad", [None, False, 1, 1.0, "1", {}, [], [None], [[]], [{}]])
def test_periods_and_schedule_require_lists_of_objects(bad):
    data, plan = _unit(True)
    with pytest.raises(ValueError):
        verify_plan(dict(data, periods=bad), plan)
    with pytest.raises(ValueError):
        verify_plan(data, dict(plan, schedule=bad))


def test_no_tuple_substitutes_or_surplus_schedule_rows():
    data, plan = _unit(True)
    with pytest.raises(ValueError):
        verify_plan(dict(data, periods=tuple(data["periods"])), plan)
    with pytest.raises(ValueError):
        verify_plan(data, dict(plan, schedule=tuple(plan["schedule"])))
    plan["schedule"].append({"added": 0, "closed": 0, "open": 0})
    with pytest.raises(ValueError):
        verify_plan(data, plan)


@pytest.mark.parametrize("feasible", [True, False])
@pytest.mark.parametrize("field,value", [
    ("feasible", 0), ("feasible", 1), ("feasible", 1.0), ("feasible", "false"),
    ("feasible", None), ("feasible", []), ("feasible", {}),
    ("periods", 2), ("within", 1), ("arrived", 2),
])
def test_plan_metadata_matches_the_scenario_and_requires_a_boolean(feasible, field, value):
    data, plan = _unit(feasible)
    plan[field] = value
    with pytest.raises(ValueError):
        verify_plan(data, plan)


@pytest.mark.parametrize("feasible,field,value", [
    (True, "minimum_added", 0), (True, "minimum_added", 2),
    (True, "bottleneck", {}), (True, "bottleneck", False),
    (True, "bottleneck", _witness(0, 0, 1, 0, 1)),
    (False, "minimum_added", 0), (False, "minimum_added", False),
    (False, "schedule", []), (False, "schedule", [{"added": 0, "closed": 0, "open": 1}]),
    (False, "bottleneck", None), (False, "bottleneck", []), (False, "bottleneck", "1"),
    (False, "bottleneck", 1), (False, "bottleneck", 1.0), (False, "bottleneck", True),
])
def test_plan_branches_require_the_exact_cost_schedule_and_witness(feasible, field, value):
    data, plan = _unit(feasible)
    plan[field] = value
    with pytest.raises(ValueError):
        verify_plan(data, plan)
