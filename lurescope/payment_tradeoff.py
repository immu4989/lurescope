"""Private joint sensitivity of missed payment counts and associated face value."""

from itertools import accumulate

from .payment_exposure import _REFERRAL, _if_label, _validate


def payment_tradeoff(data: dict, missed_change: int) -> dict:
    """Condition on the net change in missed fraud, using each actual payment.

    A payment permits an interval of integer changes between -1 and 1.
    Each step within that interval adds one to the count and the payment's
    amount to the face value. A payment with two steps has equal prices;
    choosing just one means a net change of zero, always possible there.
    """
    if type(missed_change) is not int or not -10_000 <= missed_change <= 10_000:
        raise ValueError("invalid missed payment change")
    _validate(data)
    first = initial = 0
    prices = []
    for row in data["payments"]:
        before = _REFERRAL[row["baseline"]]
        after = _REFERRAL[row["candidate"]]
        low, high = _if_label((before[0] - after[1], before[1] - after[0]), row["label"], "fraud")
        first += low
        initial += low * row["usd_cents"]
        prices.extend([row["usd_cents"]] * (high - low))

    # Prefix sums of the k cheapest steps and complements of the n-k cheapest
    # give the exact endpoints for each reachable count, without linked outputs.
    last = first + len(prices)
    prefix = list(accumulate(sorted(prices), initial=0))

    def bounds(count: int) -> dict:
        return {
            "low": initial + prefix[count - first],
            "high": initial + prefix[-1] - prefix[last - count],
        }

    # Check every reachable count independently of the one requested.
    # A marginal improvement in count alone does not establish a reversal.
    feasible = first <= missed_change <= last
    return {
        "schema": "lure-payment-tradeoff-v1",
        "basis": "register",
        "missed_change": missed_change,
        "feasible": feasible,
        "usd_cents": bounds(missed_change) if feasible else None,
        "fewer_misses_more_value_possible": any(
            bounds(k)["high"] > 0 for k in range(first, min(0, last + 1))
        ),
        "more_misses_less_value_possible": any(
            bounds(k)["low"] < 0 for k in range(max(first, 1), last + 1)
        ),
        "same_misses_different_value_possible": first <= 0 <= last and any(bounds(0).values()),
    }
