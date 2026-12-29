"""Changes in benign referrals at a fixed change in missed fraud, in a private register."""

from .payment_exposure import _REFERRAL, _miss_interval, _validate


def _cost(row: dict, missed: int, upper: bool) -> int:
    # A nonzero miss change forces fraud. At zero, a benign completion is
    # possible unless the known label is fraud. An unresolved label can
    # also give a zero change via fraud if the decisions can agree; in that
    # case the benign interval already contains zero.
    if missed != 0 or row["label"] == "fraud":
        return 0
    before = _REFERRAL[row["baseline"]]
    after = _REFERRAL[row["candidate"]]
    return after[1] - before[0] if upper else after[0] - before[1]


def _endpoint(payments: list[dict], steps: int, upper: bool) -> tuple[int, int]:
    count = value = 0
    moves = []
    for row in payments:
        low, high = _miss_interval(row)
        amount = row["usd_cents"]
        current = _cost(row, low, upper)
        count += current
        value += current * amount
        for missed in range(low + 1, high + 1):
            following = _cost(row, missed, upper)
            delta = following - current
            moves.append((delta * amount, delta))
            current = following

    # Two steps on one row require both decisions unknown. Its three
    # endpoints are (0,-1,0) below and (0,1,0) above for unresolved labels,
    # or all zero for fraud. Sorting thus respects precedence (stable ties).
    # Since every step is -1, 0 or +1 in count and amounts are positive,
    # ordering by value also optimizes count in the same direction.
    moves.sort(reverse=upper)
    for price, delta in moves[:steps]:
        count += delta
        value += price
    return count, value


def payment_burden(data: dict, missed_change: int) -> dict:
    """Sharp benign referral change endpoints given exactly K more misses."""
    if type(missed_change) is not int or not -10_000 <= missed_change <= 10_000:
        raise ValueError("invalid missed payment change")
    _validate(data)
    rows = data["payments"]
    first = last = 0
    for row in rows:
        low, high = _miss_interval(row)
        first += low
        last += high

    feasible = first <= missed_change <= last
    bounds = None
    if feasible:
        steps = missed_change - first
        low_n, low_cents = _endpoint(rows, steps, False)
        high_n, high_cents = _endpoint(rows, steps, True)
        bounds = {
            "payments": {"low": low_n, "high": high_n},
            "usd_cents": {"low": low_cents, "high": high_cents},
        }
    return {
        "schema": "lure-payment-burden-v1",
        "basis": "register",
        "missed_change": missed_change,
        "feasible": feasible,
        "benign_referred": bounds,
    }
