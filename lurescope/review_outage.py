"""Replay one unannounced, full review outage against a verified core plan."""

from .review_schedule import _integer, verify_plan


def _replay(data: dict, plan: dict, start: int, stop: int, *, surge: bool) -> dict:
    periods = data["periods"]
    within = data["within"]
    arrived = closed = due = 0
    peak_open = due_shortfall = 0
    first_miss = None

    for i, period in enumerate(periods):
        arrived += period["arrived"]
        row = plan["schedule"][i]
        if i < start:
            closed += row["closed"]
        elif i >= stop:
            # The standby limit already includes the plan's added slots.
            extra = period["standby"] if surge else row["added"]
            closed += min(arrived - closed, period["base"] + extra)

        peak_open = max(peak_open, arrived - closed)
        # FIFO closures and cases due by the end of i are both arrival prefixes.
        # Record the first deficit, keeping overdue cases in the queue.
        if i >= within:
            due += periods[i - within]["arrived"]
            if first_miss is None and closed < due:
                first_miss = i
                due_shortfall = due - closed

    return {
        "met": first_miss is None,
        "first_miss": first_miss,
        "due_shortfall": due_shortfall,
        "peak_open": peak_open,
        "open_at_end": arrived - closed,
    }


def review_outage(data: dict, plan: dict, *, start: int, length: int) -> dict:
    """Compare committed and surge recovery after losing [start, start + length)."""
    receipt = verify_plan(data, plan)
    if not receipt["feasible"]:
        raise ValueError("review outage requires a feasible plan")
    periods = receipt["periods"]
    _integer(start, 0, periods - 1)
    _integer(length, 1, periods - start)
    stop = start + length
    return {
        "schema": "lurescope-review-outage-v1",
        "start": start,
        "length": length,
        "periods": periods,
        "within": receipt["within"],
        "arrived": receipt["arrived"],
        "committed": _replay(data, plan, start, stop, surge=False),
        "surge": _replay(data, plan, start, stop, surge=True),
    }
