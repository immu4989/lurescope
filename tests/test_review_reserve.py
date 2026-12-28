"""Direct, synthetic checks of fixed advance reservation certificates."""

from copy import deepcopy
from itertools import combinations_with_replacement

import pytest

from lurescope.review_reserve import verify_reserve

COUNT = 1_000_000_000
MAX_EXTRA = 10_000_000_000_000


def _scenario(within, *rows):
    return {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in rows],
    }


def _plan(data, extra, reserved=None, proof=None, *, witness=None):
    return {
        "schema": "lure-review-reserve-v1",
        "periods": len(data["periods"]),
        "within": data["within"],
        "arrived": sum(p["arrived"] for p in data["periods"]),
        "extra": extra,
        "feasible": reserved is not None,
        "minimum_reserved": None if reserved is None else sum(reserved),
        "reserved": reserved,
        "lower_bound": proof,
        "bottleneck": witness,
    }


def _witness(start, end, required, available):
    return {
        "start": start,
        "end": end,
        "required": required,
        "available": available,
        "shortfall": required - available,
    }


def _verified(data, plan, *, guaranteed=None, deadline=None, shortfall=0):
    original = deepcopy((data, plan))
    receipt = verify_reserve(data, plan)
    assert (data, plan) == original
    expected = {
        "schema": "lurescope-review-reserve-check-v1",
        "verified": True,
        "periods": plan["periods"],
        "within": plan["within"],
        "arrived": plan["arrived"],
        "extra": plan["extra"],
        "feasible": plan["feasible"],
        "minimum_reserved": plan["minimum_reserved"],
        "guaranteed_extra": guaranteed,
        "first_binding_deadline": deadline,
        "shortfall": shortfall,
    }
    assert receipt == expected
    for key, value in expected.items():
        assert type(receipt[key]) is type(value)


def test_reference_accepts_alternative_proofs_and_witnesses():
    data = _scenario(1, (2, 2, 0), (2, 2, 2), (0, 0, 0))
    # Slack at deadlines 1 and 2 is respectively 4 and 2.
    for proof in ([[0, 1, 2]], [[0, 2, 2]], [[1, 1, 2]]):
        _verified(data, _plan(data, 2, [0, 2, 0], proof), guaranteed=2, deadline=2)
    for witness in (_witness(0, 2, 7, 6), _witness(1, 2, 5, 4)):
        _verified(data, _plan(data, 3, witness=witness), shortfall=1)


def _first_miss(data, reserved, releases):
    """Tiny independent oracle: queue one deadline per case and expire unused slots."""
    queue = []
    for i, (period, paid) in enumerate(zip(data["periods"], reserved, strict=True)):
        queue.extend([i + data["within"]] * (period["arrived"] + releases.count(i)))
        del queue[:period["base"] + paid]
        if queue and queue[0] <= i:
            return i
    return None


def test_every_minimum_cost_placement_against_all_small_extra_distributions():
    data = _scenario(2, (2, 1, 4), (1, 1, 4), (1, 0, 4), (0, 0, 4), (0, 0, 4))
    # Four baseline cases plus two extras minus two free slots force four purchases.
    # Every placement meets the same lower bound; not every placement covers demand.
    for purchases in combinations_with_replacement(range(5), 4):
        reserved = [purchases.count(i) for i in range(5)]
        plan = _plan(data, 2, reserved, [[0, 4, 4]])
        for size in range(4):
            misses = [
                miss for releases in combinations_with_replacement(range(3), size)
                if (miss := _first_miss(data, reserved, releases)) is not None
            ]
            if misses:
                break
        # Three extras always exceed total capacity, so the loop must find a miss.
        assert misses
        if size <= 2:
            with pytest.raises(ValueError):
                verify_reserve(data, plan)
        else:
            _verified(data, plan, guaranteed=2, deadline=min(misses))


def test_advance_service_is_needed_before_a_later_extra_arrival():
    data = _scenario(1, (3, 1, 1), (3, 3, 0), (0, 2, 0), (0, 2, 0))
    _verified(data, _plan(data, 1, [1, 0, 0, 0], [[0, 0, 2]]), guaranteed=1, deadline=2)
    # Each two-period window alone fits its new cases plus one. Without the early
    # reservation two older cases still compete for service at period 1.
    with pytest.raises(ValueError):
        verify_reserve(data, _plan(data, 1, [0, 0, 0, 0], []))


def test_empty_periods_require_paid_slots_even_when_never_used_together():
    data = _scenario(0, (1, 1, 2), (0, 0, 2), (0, 0, 2))
    proof = [[0, 0, 0], [1, 1, 1], [2, 2, 2]]
    _verified(data, _plan(data, 2, [2, 2, 2], proof), guaranteed=2, deadline=0)
    # Cannot bank unused reservations or activate the remaining standby on demand.
    with pytest.raises(ValueError):
        verify_reserve(data, _plan(data, 2, [2, 2, 0], proof[:2]))


@pytest.mark.parametrize("extra", [0, 1, 4])
def test_free_capacity_reports_exact_guarantee_and_earliest_tied_deadline(extra):
    data = _scenario(2, (1, 10, 0), (0, 2, 0), (0, 1, 0), (0, 1, 7), (0, 2, 0))
    # Slacks 12, 4, 4 include empty eligible periods and exclude unreserved standby.
    _verified(data, _plan(data, extra, [0] * 5, []), guaranteed=4, deadline=3)


def test_overlapping_full_windows_with_disjoint_paid_intervals():
    data = _scenario(1, (1, 1, 1), (0, 0, 1), (0, 0, 1))
    # [0,1] forces one purchase at 0 even granting all standby at 1.
    # [1,2] independently forces two more. The paid intervals are [0,0] and [1,2].
    proof = [[0, 0, 1], [1, 2, 2]]
    _verified(data, _plan(data, 2, [1, 1, 1], proof), guaranteed=2, deadline=1)
    with pytest.raises(ValueError):
        verify_reserve(data, _plan(data, 2, [1, 1, 1], proof[::-1]))


@pytest.mark.parametrize("proof", [
    [[0, 1, 1], [1, 2, 2]],  # counted period 1 twice
    [[0, 1, 1], [0, 1, 1]],  # repeated contribution
    [[0, 0, 1], [1, 2, 2]],  # subtract all tail standby, not just what was reserved
    [[0, 1, 1]],  # true lower bound smaller than the amount paid
])
def test_costlier_covered_schedule_cannot_be_certified(proof):
    data = _scenario(1, (1, 1, 1), (0, 0, 1), (0, 0, 1))
    _verified(data, _plan(data, 1, [0, 1, 0], [[0, 1, 1]]), guaranteed=1, deadline=1)
    with pytest.raises(ValueError):
        verify_reserve(data, _plan(data, 1, [1, 0, 1], proof))


def test_later_arrivals_cannot_justify_an_extra_purchase_before_their_deadline():
    data = _scenario(1, (1, 1, 2), (1, 0, 0), (0, 2, 0))
    # The second baseline case is not due by 1, so [0,1] forces only one purchase.
    proof = [[0, 0, 1]]
    _verified(data, _plan(data, 1, [1, 0, 0], proof), guaranteed=1, deadline=1)
    costly = _plan(data, 1, [2, 0, 0], proof)
    with pytest.raises(ValueError):
        verify_reserve(data, costly)
    with pytest.raises(ValueError):
        verify_reserve(data, dict(costly, minimum_reserved=1))


def test_zero_extra_still_requires_baseline_coverage_and_positive_contributions():
    data = _scenario(0, (1, 0, 1), (0, 0, 0))
    _verified(data, _plan(data, 0, [1, 0], [[0, 0, 0]]), guaranteed=0, deadline=0)
    with pytest.raises(ValueError):
        verify_reserve(data, _plan(data, 0, [0, 0], []))
    with pytest.raises(ValueError):
        verify_reserve(data, _plan(data, 0, [1, 0], [[0, 0, 0], [1, 1, 1]]))


def test_infeasibility_accepts_any_true_deficit_including_an_empty_release():
    data = _scenario(1, (0, 6, 0), (3, 1, 1), (4, 0, 0), (0, 0, 1))
    _verified(data, _plan(data, 2, witness=_witness(1, 2, 5, 2)), shortfall=3)
    _verified(data, _plan(data, 2, witness=_witness(1, 3, 9, 3)), shortfall=6)
    data = _scenario(1, (1, 8, 0), (0, 0, 0), (0, 0, 1))
    _verified(data, _plan(data, 2, witness=_witness(1, 2, 2, 1)), shortfall=1)


@pytest.mark.parametrize("witness", [
    _witness(-1, 2, 5, 2), _witness(1, 4, 9, 3), _witness(3, 1, 2, 0),
    _witness(2, 2, 2, 0),  # too short to force an extra case
    _witness(1, 2, 3, 2),  # omits extra
    _witness(1, 3, 11, 3),  # adds extra twice
    _witness(1, 2, 9, 2),  # counts cases not yet due
    _witness(2, 3, 9, 1),  # counts earlier arrivals
    _witness(1, 2, 5, 1),  # omits standby
    _witness(1, 3, 9, 2),  # excludes capacity at the deadline
    _witness(0, 3, 9, 9), _witness(0, 2, 5, 8),  # exact sums but no shortfall
    dict(_witness(1, 2, 5, 2), shortfall=2),
])
def test_infeasibility_does_not_excuse_a_false_witness(witness):
    data = _scenario(1, (0, 6, 0), (3, 1, 1), (4, 0, 0), (0, 0, 1))
    with pytest.raises(ValueError):
        verify_reserve(data, _plan(data, 2, witness=witness))


def test_maximum_horizon_and_large_totals_do_not_use_per_case_limits():
    data = _scenario(3659, (COUNT, COUNT, COUNT), *[(0, COUNT, COUNT)] * 3659)
    available = 2 * 3660 * COUNT
    extra = available - COUNT
    plan = _plan(data, extra, [COUNT] * 3660, [[0, 3659, 3659]])
    _verified(data, plan, guaranteed=extra, deadline=3659)

    required = MAX_EXTRA + COUNT
    plan = _plan(data, MAX_EXTRA, witness=_witness(0, 3659, required, available))
    _verified(data, plan, shortfall=required - available)
    # The arithmetic still agrees; only the independent limit on K is violated.
    witness = _witness(0, 3659, required + 1, available)
    with pytest.raises(ValueError):
        verify_reserve(data, _plan(data, MAX_EXTRA + 1, witness=witness))


def test_maximum_number_of_disjoint_charges_can_far_exceed_demand():
    data = _scenario(0, (COUNT, COUNT, COUNT), *[(0, 0, COUNT)] * 3659)
    proof = [[i, i, i] for i in range(3660)]
    _verified(data, _plan(data, COUNT, [COUNT] * 3660, proof), guaranteed=COUNT, deadline=0)


@pytest.mark.parametrize("extra", [True, False, 1.0, "1", -1, None, [], {}])
def test_extra_requires_an_exact_nonnegative_integer(extra):
    data = _scenario(0, (1, 2, 0))
    with pytest.raises(ValueError):
        verify_reserve(data, _plan(data, extra, [0], []))


@pytest.mark.parametrize("proof", [
    None, {}, "011", [], ((0, 1, 1),), [(0, 1, 1)], [None], [{}], [0, 1, 1],
    [[0, 1]], [[0, 1, 1, 1]], [[-1, 1, 1]], [[1, 0, 2]], [[0, 2, 1]], [[0, 1, 3]],
    [[1, 1, 1]],  # L would equal the price but the window is shorter than D+1
    [[False, 1, 1]], [[0, True, 1]], [[0, 1, True]], [[0, 1.0, 1]], [[0, 1, "1"]],
])
def test_optimal_schedule_requires_a_well_formed_proof(proof):
    data = _scenario(1, (1, 1, 1), (0, 0, 1), (0, 0, 1))
    with pytest.raises(ValueError):
        verify_reserve(data, _plan(data, 1, [0, 1, 0], proof))


@pytest.mark.parametrize("reserved", [
    None, {}, "10", (1, 0), [], [1], [1, 0, 0], [True, False], [1, 0.0], ["1", 0],
    [None, 0], [[1], 0], [0, 1],  # correct total but no standby in the last period
])
def test_reservations_require_exact_counts_within_each_period_limit(reserved):
    data = _scenario(1, (1, 1, 1), (0, 0, 0))
    plan = _plan(data, 1, [1, 0], [[0, 1, 1]])
    with pytest.raises(ValueError):
        verify_reserve(data, dict(plan, reserved=reserved))


def test_negative_reservation_cannot_offset_another_purchase():
    data = _scenario(1, (1, 1, 1), (0, 0, 2))
    with pytest.raises(ValueError):
        verify_reserve(data, _plan(data, 1, [-1, 2], [[0, 1, 1]]))


def _unit(feasible):
    # All numeric fields are 0 or 1, so booleans could pass equality checks.
    data = _scenario(0, (1, 0, int(feasible)))
    if feasible:
        return data, _plan(data, 0, [1], [[0, 0, 0]])
    return data, _plan(data, 0, witness=_witness(0, 0, 1, 0))


@pytest.mark.parametrize("feasible", [True, False])
def test_exact_record_fields_required_nulls_and_integer_types(feasible):
    data, plan = _unit(feasible)
    if feasible:
        _verified(data, plan, guaranteed=0, deadline=0)
    else:
        _verified(data, plan, shortfall=1)
    records = [data, data["periods"][0], plan]
    if not feasible:
        records.append(plan["bottleneck"])
    for record in records:
        for key, value in list(record.items()):
            del record[key]
            with pytest.raises(ValueError):
                verify_reserve(data, plan)
            if type(value) is int:
                for bad in (bool(value), float(value), str(value), None, [], {}):
                    record[key] = bad
                    with pytest.raises(ValueError):
                        verify_reserve(data, plan)
            record[key] = value
        record["scenario_sha256"] = "a" * 64
        with pytest.raises(ValueError):
            verify_reserve(data, plan)
        del record["scenario_sha256"]


@pytest.mark.parametrize("bad", [None, True, 1, "v2", [], {}])
def test_objects_and_schema_tags_are_required(bad):
    data, plan = _unit(True)
    for scenario, candidate in [
        (bad, plan), (data, bad), (dict(data, schema=bad), plan), (data, dict(plan, schema=bad)),
        (dict(data, periods=[bad]), plan), (dict(data, periods=bad), plan),
    ]:
        with pytest.raises(ValueError):
            verify_reserve(scenario, candidate)


@pytest.mark.parametrize("feasible", [True, False])
@pytest.mark.parametrize("field,value", [
    ("periods", 2), ("arrived", 2), ("within", 1),
    ("feasible", 0), ("feasible", 1), ("feasible", None), ("feasible", "false"),
])
def test_plan_metadata_is_bound_to_scenario_and_feasibility_is_boolean(feasible, field, value):
    data, plan = _unit(feasible)
    plan[field] = value
    with pytest.raises(ValueError):
        verify_reserve(data, plan)


@pytest.mark.parametrize("feasible,field,value", [
    (True, "minimum_reserved", 0), (True, "minimum_reserved", 2),
    (True, "bottleneck", {}), (True, "bottleneck", _witness(0, 0, 1, 0)),
    (False, "minimum_reserved", 0), (False, "reserved", []), (False, "reserved", [0]),
    (False, "lower_bound", []), (False, "lower_bound", [[0, 0, 0]]),
    (False, "bottleneck", None), (False, "bottleneck", []), (False, "bottleneck", True),
])
def test_certificate_branches_are_exclusive_and_cost_is_exact(feasible, field, value):
    data, plan = _unit(feasible)
    plan[field] = value
    with pytest.raises(ValueError):
        verify_reserve(data, plan)


@pytest.mark.parametrize("data", [
    _scenario(0), _scenario(0, (0, 2, 0)), _scenario(-1, (1, 1, 0)),
    _scenario(1, (1, 1, 0), (1, 1, 0)),  # immediate service but deadline outside horizon
    _scenario(0, (COUNT, COUNT, 0), (1, 1, 0)),
    _scenario(0, (1, COUNT + 1, 0)), _scenario(0, (1, 1, COUNT + 1)),
    _scenario(0, (1, 1, 0), *[(0, 0, 0)] * 3660),
])
def test_scenario_limits_apply_even_with_consistent_plan_metadata(data):
    with pytest.raises(ValueError):
        verify_reserve(data, _plan(data, 0, [0] * len(data["periods"]), []))
