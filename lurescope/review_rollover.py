"""Reconcile adjacent private review registers without exporting case IDs."""

from .review_cohort import _target, analyze_cohort


def _joint_cases(left: dict, right: dict, carried: int) -> dict[str, tuple[int, int | None]]:
    """Link each case once, with both timestamps relative to the start of the left."""
    boundary = left["periods"]
    cases = {c["id"]: (c["arrived"], c["closed"]) for c in left["cases"]}
    matched = 0
    for case in right["cases"]:
        token = case["id"]
        arrived = boundary + case["arrived"]
        if case["arrived"] < 0:
            # Match original ages even for cases already overdue in both windows.
            if cases.get(token) != (arrived, None):
                raise ValueError("review opening case does not match the prior window")
            matched += 1
        elif token in cases:
            raise ValueError("repeated review case ID across windows")
        closed = case["closed"]
        cases[token] = (arrived, None if closed is None else boundary + closed)

    # Each input has unique IDs, so matching this many covers every left open case.
    if matched != carried:
        raise ValueError("missing carried review cases")
    return cases


def reconcile_windows(left: dict, right: dict) -> tuple[dict, dict]:
    """Return unlinked window counts and exact joint outcomes for adjacent windows."""
    left_counts, left_summary = analyze_cohort(left)
    right_counts, right_summary = analyze_cohort(right)
    within = left["within"]
    target = left["target_bps"]
    boundary = left["periods"]
    periods = boundary + right["periods"]
    if within != right["within"] or target != right["target_bps"] or periods > 3660:
        raise ValueError("incompatible review windows")

    carried = left_summary["open"]
    cases = _joint_cases(left, right, carried)
    carried_overdue = closed_ahead = matured = on_time = overdue_at_end = 0
    for arrived, closed in cases.values():
        deadline = arrived + within
        if deadline < boundary and (closed is None or closed >= boundary):
            carried_overdue += 1
        if closed is None and deadline < periods:
            overdue_at_end += 1
        if not 0 <= deadline < periods:
            continue
        matured += 1
        if closed is not None and closed <= deadline:
            on_time += 1
            # A left closure due in the right is absent from both local denominators.
            if closed < boundary <= deadline:
                closed_ahead += 1

    required, status = _target(matured, target, on_time)

    counts = {
        "schema": "lure-review-rollover-counts-v1",
        "left": left_counts,
        "right": right_counts,
    }
    summary = {
        "schema": "lurescope-review-rollover-v1",
        "left_periods": boundary,
        "right_periods": right["periods"],
        "within": within,
        "target_bps": target,
        "opening": left_summary.get("opening", 0),
        "arrived": left_summary["arrived"] + right_summary["arrived"],
        "closed": left_summary["closed"] + right_summary["closed"],
        "open": right_summary["open"],
        "carried": carried,
        "carried_overdue": carried_overdue,
        "closed_ahead": closed_ahead,
        "matured": matured,
        "on_time": on_time,
        "missed": matured - on_time,
        "required_on_time": required,
        "target_status": status,
        "overdue_at_end": overdue_at_end,
    }
    return counts, summary
