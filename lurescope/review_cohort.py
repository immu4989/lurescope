"""Measure observed review deadlines from a private, complete case register.

Operators must supply random opaque IDs; only their format and uniqueness can
be checked here. Neither aggregate contains the IDs.
"""

import re


def _integer(value: object, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid review cohort integer")
    return value


def _target(matured: int, target: int, on_time: int) -> tuple[int | None, str]:
    if not matured:
        return None, "no_matured"
    required = (matured * target + 9999) // 10_000
    return required, "met" if on_time >= required else "missed"


def analyze_cohort(data: dict) -> tuple[dict, dict]:
    """Return period counts and exact outcomes for deadlines in the observed window."""
    if (type(data) is not dict
            or data.keys() != {"schema", "within", "target_bps", "periods", "cases"}
            or type(data["schema"]) is not str
            or data["schema"] not in ("lurescope-review-cohort-v1", "lurescope-review-window-v1")):
        raise ValueError("invalid review cohort")
    is_window = data["schema"] == "lurescope-review-window-v1"
    earliest = -1_000_000_000 if is_window else 0
    within = _integer(data["within"], 0, 3659)
    target = _integer(data["target_bps"], 1, 10_000)
    periods = _integer(data["periods"], 1, 3660)
    cases = data["cases"]
    if type(cases) is not list or not 1 <= len(cases) <= 10_000:
        raise ValueError("invalid review cohort size")

    counts = [{"arrived": 0, "closed": 0} for _ in range(periods)]
    opening_due = [0] * within if is_window else []
    opening_overdue = opening_overdue_remaining = 0
    seen = set()
    closed = on_time = closed_late = overdue_open = 0
    for case in cases:
        if type(case) is not dict or case.keys() != {"id", "arrived", "closed"}:
            raise ValueError("invalid review case")
        token = case["id"]
        if type(token) is not str or not re.fullmatch("[0-9a-f]{32}", token) or token in seen:
            raise ValueError("invalid or repeated review case ID")
        seen.add(token)
        start = _integer(case["arrived"], earliest, periods - 1)
        end = case["closed"]
        if end is not None:
            end = _integer(end, max(0, start), periods - 1)
            counts[end]["closed"] += 1
            closed += 1

        deadline = start + within
        if start >= 0:
            counts[start]["arrived"] += 1
        elif deadline < 0:
            opening_overdue += 1
            if end is None:
                opening_overdue_remaining += 1
            continue
        else:
            # Preserve opening deadlines even when they fall beyond the last period.
            opening_due[deadline] += 1

        if deadline >= periods:
            continue
        if end is None:
            overdue_open += 1
        elif end <= deadline:
            on_time += 1
        else:
            closed_late += 1

    opening = opening_overdue + sum(opening_due)
    if is_window and not opening:
        raise ValueError("review window requires cases open at the start")

    missed = closed_late + overdue_open
    matured = on_time + missed
    required, status = _target(matured, target, on_time)

    aggregate = {
        "schema": "lure-review-window-counts-v1" if is_window else "lure-review-counts-v1",
        "within": within,
        "target_bps": target,
        "periods": counts,
    }
    summary = {
        "schema": "lurescope-review-window-delay-v1" if is_window else "lurescope-review-delay-v1",
        "periods": periods,
        "within": within,
        "target_bps": target,
        "arrived": len(cases) - opening,
        "closed": closed,
        "open": len(cases) - closed,
        "matured": matured,
        "not_yet_due": len(cases) - opening_overdue - matured,
        "on_time": on_time,
        "missed": missed,
        "closed_late": closed_late,
        "overdue_open": overdue_open,
        "required_on_time": required,
        "target_status": status,
    }
    if is_window:
        aggregate.update(opening_overdue=opening_overdue, opening_due=opening_due)
        summary.update(
            opening=opening,
            opening_overdue=opening_overdue,
            opening_overdue_remaining=opening_overdue_remaining,
            overdue_at_end=opening_overdue_remaining + overdue_open,
        )
    return aggregate, summary
