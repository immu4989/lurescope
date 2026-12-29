"""Plan equal-cost evidence reviews, not payment decisions or fraud predictions."""

from .audit_io import _pin
from .payment_exposure import _miss_interval, _validate


def _rank(register: dict, budget: int) -> list[tuple[int, int, str]]:
    if type(budget) is not int or not 0 <= budget <= 10_000:
        raise ValueError("invalid payment review budget")
    _validate(register)
    gains = []
    for row in register["payments"]:
        low, high = _miss_interval(row)
        width = high - low
        if width:
            # Fixing the contribution removes its entire range regardless
            # of which completion is learned. One review buys both steps.
            gains.append((width * row["usd_cents"], width, row["id"]))
    return sorted(gains, key=lambda x: (-x[0], -x[1], x[2]))


def _exact(value: int) -> dict:
    return {"low": value, "high": value}


def payment_review(data: dict, budget: int) -> dict:
    """Return two independently optimal width reductions, never private IDs."""
    gains = _rank(data, budget)
    widths = sorted((count for _, count, _ in gains), reverse=True)
    payments = sum(widths)
    cents = sum(amount for amount, _, _ in gains)
    count_gain = sum(widths[:budget])
    cent_gain = sum(amount for amount, _, _ in gains[:budget])
    return {
        "schema": "lure-payment-review-v1",
        "basis": "register",
        "budget": budget,
        "informative": len(gains),
        "selected": min(budget, len(gains)),
        "initial_width": {"payments": payments, "usd_cents": cents},
        "best_reduction": {"payments": _exact(count_gain), "usd_cents": _exact(cent_gain)},
        "remaining_width": {
            "payments": _exact(payments - count_gain),
            "usd_cents": _exact(cents - cent_gain),
        },
    }


def review_list(register: dict, budget: int, register_sha256: str) -> dict:
    """Private, cents-first list. Caller must check the pin against the raw bytes."""
    _pin(register_sha256)
    ranked = _rank(register, budget)
    return {
        "schema": "lurescope-payment-review-list-v1",
        "register_sha256": register_sha256,
        "budget": budget,
        "ids": [token for _, _, token in ranked[:budget]],
    }
