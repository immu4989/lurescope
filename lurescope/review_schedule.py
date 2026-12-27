"""Independently check a review schedule or an infeasibility witness offline."""

_MAX_PERIODS = 3660
_MAX_COUNT = 1_000_000_000


def _fields(value: object, *keys: str) -> None:
    if (type(value) is not dict or any(type(key) is not str for key in value)
            or value.keys() != set(keys)):
        raise ValueError("invalid review fields")


def _integer(value: object, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid review integer")
    return value


def _check_counts(record: dict, **expected: int) -> None:
    for key, count in expected.items():
        if type(record[key]) is not int or record[key] != count:
            raise ValueError(f"incorrect review {key}")


def _scenario(data: dict) -> tuple[list[dict], int, int]:
    _fields(data, "schema", "within", "periods")
    if type(data["schema"]) is not str or data["schema"] != "lure-review-capacity-v1":
        raise ValueError("invalid review capacity schema")
    within = _integer(data["within"], 0, _MAX_PERIODS - 1)
    periods = data["periods"]
    if type(periods) is not list or not 1 <= len(periods) <= _MAX_PERIODS:
        raise ValueError("invalid review horizon")
    total = 0
    for i, period in enumerate(periods):
        _fields(period, "arrived", "base", "standby")
        arrived = _integer(period["arrived"], 0, _MAX_COUNT)
        _integer(period["base"], 0, _MAX_COUNT)
        _integer(period["standby"], 0, _MAX_COUNT)
        if arrived and i + within >= len(periods):
            raise ValueError("review deadline outside horizon")
        total += arrived
    if not 1 <= total <= _MAX_COUNT:
        raise ValueError("invalid review arrival total")
    return periods, within, total


def _maximum_base_matches(periods: list[dict], within: int) -> int:
    """Match only free slots to the oldest eligible arrivals, independently of the plan.

    Filling a slot with the oldest case cannot reduce the maximum: if it was
    matched later, the displaced younger case can take that later slot (its
    deadline is no earlier). Otherwise replace the occupant or fill an idle slot.
    """
    released = past_deadline = removed = matched = 0
    for i, period in enumerate(periods):
        released += period["arrived"]
        # Number cases in FIFO order. Both previously removed cases and cases
        # past deadline form prefixes. Discard expired cases ONLY in this bound.
        if i > within:
            past_deadline += periods[i - within - 1]["arrived"]
            removed = max(removed, past_deadline)
        used = min(period["base"], released - removed)
        removed += used
        matched += used
    return matched


def _check_schedule(periods: list[dict], within: int, schedule: object) -> int:
    if type(schedule) is not list or len(schedule) != len(periods):
        raise ValueError("invalid review schedule length")
    backlog = closed_total = due = paid = 0
    for i, row in enumerate(schedule):
        _fields(row, "added", "closed", "open")
        period = periods[i]
        backlog += period["arrived"]
        base = min(backlog, period["base"])
        added = _integer(row["added"], 0, min(period["standby"], backlog - base))
        closed = base + added
        backlog -= closed
        _check_counts(row, closed=closed, open=backlog)
        paid += added
        closed_total += closed
        # With FIFO, closures must cover the entire prefix due by the end of i.
        if i >= within:
            due += periods[i - within]["arrived"]
            if closed_total < due:
                raise ValueError("missed review deadline")
    if backlog:
        raise ValueError("unfinished review schedule")
    return paid


def _check_bottleneck(periods: list[dict], within: int, witness: dict) -> int:
    _fields(witness, "start", "end", "required", "available", "shortfall")
    start = _integer(witness["start"], 0, len(periods) - 1)
    end = _integer(witness["end"], start, len(periods) - 1)
    # Only cases with their entire service window inside [start, end] are forced here.
    required = sum(periods[i]["arrived"] for i in range(start, end - within + 1))
    available = sum(periods[i]["base"] + periods[i]["standby"] for i in range(start, end + 1))
    shortfall = required - available
    if shortfall <= 0:
        raise ValueError("no review capacity shortfall in window")
    _check_counts(witness, required=required, available=available, shortfall=shortfall)
    return shortfall


def verify_plan(data: dict, plan: dict) -> dict:
    """Verify the mathematical plan without file digests; raise ValueError on invalid input."""
    periods, within, total = _scenario(data)
    _fields(plan, "schema", "within", "periods", "arrived", "feasible",
            "minimum_added", "schedule", "bottleneck")
    if type(plan["schema"]) is not str or plan["schema"] != "lure-review-plan-v1":
        raise ValueError("invalid review plan schema")
    _check_counts(plan, within=within, periods=len(periods), arrived=total)
    feasible = plan["feasible"]
    if type(feasible) is not bool:
        raise ValueError("invalid review feasibility")

    if feasible:
        if plan["bottleneck"] is not None:
            raise ValueError("unexpected review bottleneck")
        paid = _check_schedule(periods, within, plan["schedule"])
        # The free closures in any feasible schedule are a base-only matching.
        # Attaining the resulting lower bound proves this schedule is optimal.
        minimum = total - _maximum_base_matches(periods, within)
        if paid != minimum:
            raise ValueError("nonminimal review schedule")
        _check_counts(plan, minimum_added=minimum)
        shortfall = None
    else:
        if plan["minimum_added"] is not None or plan["schedule"] is not None:
            raise ValueError("unexpected schedule or cost for infeasible review plan")
        minimum = None
        shortfall = _check_bottleneck(periods, within, plan["bottleneck"])

    return {
        "schema": "lurescope-review-plan-check-v1",
        "verified": True,
        "feasible": feasible,
        "arrived": total,
        "periods": len(periods),
        "within": within,
        "minimum_added": minimum,
        "shortfall": shortfall,
    }
