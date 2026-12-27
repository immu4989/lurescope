"""Measure observed review deadlines from a private, complete case register.

Operators must supply random opaque IDs; only their format and uniqueness can
be checked here. Neither aggregate contains the IDs.
"""

import re


def _integer(value: object, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid review cohort integer")
    return value


def analyze_cohort(data: dict) -> tuple[dict, dict]:
    """Return period counts and the exact outcome for cases whose deadline has passed."""
    if (type(data) is not dict
            or data.keys() != {"schema", "within", "target_bps", "periods", "cases"}
            or type(data["schema"]) is not str
            or data["schema"] != "lurescope-review-cohort-v1"):
        raise ValueError("invalid review cohort")
    within = _integer(data["within"], 0, 3659)
    target = _integer(data["target_bps"], 1, 10_000)
    periods = _integer(data["periods"], 1, 3660)
    cases = data["cases"]
    if type(cases) is not list or not 1 <= len(cases) <= 10_000:
        raise ValueError("invalid review cohort size")

    counts = [{"arrived": 0, "closed": 0} for _ in range(periods)]
    seen = set()
    closed = on_time = closed_late = overdue_open = 0
    for case in cases:
        if type(case) is not dict or case.keys() != {"id", "arrived", "closed"}:
            raise ValueError("invalid review case")
        token = case["id"]
        if type(token) is not str or not re.fullmatch("[0-9a-f]{32}", token) or token in seen:
            raise ValueError("invalid or repeated review case ID")
        seen.add(token)
        start = _integer(case["arrived"], 0, periods - 1)
        counts[start]["arrived"] += 1
        end = case["closed"]
        if end is not None:
            end = _integer(end, start, periods - 1)
            counts[end]["closed"] += 1
            closed += 1

        # Recent closures count in the period totals, but not in the deadline cohort.
        deadline = start + within
        if deadline >= periods:
            continue
        if end is None:
            overdue_open += 1
        elif end <= deadline:
            on_time += 1
        else:
            closed_late += 1

    missed = closed_late + overdue_open
    matured = on_time + missed
    required = None
    status = "no_matured"
    if matured:
        required = (matured * target + 9999) // 10_000
        status = "met" if on_time >= required else "missed"

    return {
        "schema": "lure-review-counts-v1",
        "within": within,
        "target_bps": target,
        "periods": counts,
    }, {
        "schema": "lurescope-review-delay-v1",
        "periods": periods,
        "within": within,
        "target_bps": target,
        "arrived": len(cases),
        "closed": closed,
        "open": len(cases) - closed,
        "matured": matured,
        "not_yet_due": len(cases) - matured,
        "on_time": on_time,
        "missed": missed,
        "closed_late": closed_late,
        "overdue_open": overdue_open,
        "required_on_time": required,
        "target_status": status,
    }
