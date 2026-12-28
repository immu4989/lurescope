"""Independently verify fixed advance review reservations or a capacity shortfall."""

from collections.abc import Iterator
from itertools import accumulate

from .review_schedule import _check_counts, _fields, _integer, _scenario

_MAX_EXTRA = 10_000_000_000_000


def _deadline_slacks(
    periods: list[dict], within: int, capacity: list[int]
) -> Iterator[tuple[int, int]]:
    """Yield (extra cases covered, deadline) under fixed capacity from period zero."""
    backlog = 0
    window = sum(capacity[:within])
    for deadline in range(within, len(periods)):
        i = deadline - within
        window += capacity[deadline]
        pending = backlog + periods[i]["arrived"]
        # Earlier extras can increase the FIFO backlog by at most their count.
        # All extras arriving at i attain that worst case for this deadline.
        yield window - pending, deadline
        backlog = max(0, pending - capacity[i])
        window -= capacity[i]


def _lower_bound(periods: list[dict], within: int, extra: int, proof: object) -> int:
    if type(proof) is not list or len(proof) > len(periods):
        raise ValueError("invalid review reservation proof")
    arrived = list(accumulate((p["arrived"] for p in periods), initial=0))
    base = list(accumulate((p["base"] for p in periods), initial=0))
    standby = list(accumulate((p["standby"] for p in periods), initial=0))
    bound = 0
    previous_paid_end = -1
    for interval in proof:
        if type(interval) is not list or len(interval) != 3:
            raise ValueError("invalid review reservation interval")
        start = _integer(interval[0], previous_paid_end + 1, len(periods) - 1)
        end = _integer(interval[2], start + within, len(periods) - 1)
        paid_end = _integer(interval[1], start, end)
        # Even granting all standby after paid_end, this many slots must be
        # bought in [start, paid_end]. Only those paid intervals must be disjoint.
        required = arrived[end + 1 - within] - arrived[start] + extra
        free = base[end + 1] - base[start]
        tail = standby[end + 1] - standby[paid_end + 1]
        contribution = required - free - tail
        if contribution <= 0:
            raise ValueError("nonpositive review reservation bound")
        bound += contribution
        previous_paid_end = paid_end
    return bound


def _check_bottleneck(periods: list[dict], within: int, extra: int, witness: dict) -> int:
    _fields(witness, "start", "end", "required", "available", "shortfall")
    start = _integer(witness["start"], 0, len(periods) - 1)
    end = _integer(witness["end"], start + within, len(periods) - 1)
    required = extra + sum(periods[i]["arrived"] for i in range(start, end + 1 - within))
    available = sum(periods[i]["base"] + periods[i]["standby"] for i in range(start, end + 1))
    shortfall = required - available
    if shortfall <= 0:
        raise ValueError("no review reservation shortfall in window")
    _check_counts(witness, required=required, available=available, shortfall=shortfall)
    return shortfall


def verify_reserve(data: dict, plan: dict) -> dict:
    """Verify a core reservation plan without file digests; raise ValueError if invalid."""
    periods, within, total = _scenario(data)
    _fields(plan, "schema", "periods", "within", "arrived", "extra", "feasible",
            "minimum_reserved", "reserved", "lower_bound", "bottleneck")
    if type(plan["schema"]) is not str or plan["schema"] != "lure-review-reserve-v1":
        raise ValueError("invalid review reservation schema")
    _check_counts(plan, periods=len(periods), within=within, arrived=total)
    extra = _integer(plan["extra"], 0, _MAX_EXTRA)
    feasible = plan["feasible"]
    if type(feasible) is not bool:
        raise ValueError("invalid review reservation feasibility")

    if feasible:
        if plan["bottleneck"] is not None:
            raise ValueError("unexpected review reservation bottleneck")
        reserved = plan["reserved"]
        if type(reserved) is not list or len(reserved) != len(periods):
            raise ValueError("invalid review reservation horizon")
        capacity = [
            period["base"] + _integer(count, 0, period["standby"])
            for period, count in zip(periods, reserved, strict=True)
        ]
        # Pair ordering breaks ties at the earliest binding deadline.
        guaranteed, first = min(_deadline_slacks(periods, within, capacity))
        if guaranteed < extra:
            raise ValueError("insufficient review reservation coverage")
        minimum = sum(reserved)
        _check_counts(plan, minimum_reserved=minimum)
        if _lower_bound(periods, within, extra, plan["lower_bound"]) != minimum:
            raise ValueError("unproven review reservation minimum")
        shortfall = 0
    else:
        if any(plan[key] is not None for key in ("minimum_reserved", "reserved", "lower_bound")):
            raise ValueError("unexpected reservations for infeasible review plan")
        minimum = guaranteed = first = None
        shortfall = _check_bottleneck(periods, within, extra, plan["bottleneck"])

    return {
        "schema": "lurescope-review-reserve-check-v1",
        "verified": True,
        "periods": len(periods),
        "within": within,
        "arrived": total,
        "extra": extra,
        "feasible": feasible,
        "minimum_reserved": minimum,
        "guaranteed_extra": guaranteed,
        "first_binding_deadline": first,
        "shortfall": shortfall,
    }
