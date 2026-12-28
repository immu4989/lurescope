"""Replay unannounced extra review arrivals against a verified core plan."""

from .review_outage import _replay
from .review_schedule import _fields, _integer, verify_plan

_MAX_EXTRA = 10_000_000_000_000


def review_burst(data: dict, plan: dict, extra: dict) -> dict:
    """Activate committed or surge capacity before service at the first extra arrival."""
    receipt = verify_plan(data, plan)
    if not receipt["feasible"]:
        raise ValueError("review burst requires a feasible plan")

    _fields(extra, "schema", "extra")
    if type(extra["schema"]) is not str or extra["schema"] != "lure-review-burst-v1":
        raise ValueError("invalid review burst schema")
    counts = extra["extra"]
    if type(counts) is not list or len(counts) != receipt["periods"] - receipt["within"]:
        raise ValueError("invalid review burst horizon")

    # Only the original scenario is subject to the baseline arrival limits.
    periods = [row.copy() for row in data["periods"]]
    total = 0
    first = None
    for i, count in enumerate(counts):
        total += _integer(count, 0, _MAX_EXTRA - total)
        if count and first is None:
            first = i
        periods[i]["arrived"] += count
    if first is None:
        raise ValueError("review burst requires extra arrivals")

    # An empty outage preserves the approved prefix and loses no service at activation.
    combined = dict(data, periods=periods)
    return {
        "schema": "lurescope-review-burst-v1",
        "periods": receipt["periods"],
        "within": receipt["within"],
        "arrived": receipt["arrived"],
        "extra": total,
        "first_extra": first,
        "committed": _replay(combined, plan, first, first, surge=False),
        "surge": _replay(combined, plan, first, first, surge=True),
    }
