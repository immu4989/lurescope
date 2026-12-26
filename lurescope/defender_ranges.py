"""Sharp marginal count ranges for the full Defender import cohort."""

from itertools import product


def _add(bounds: dict[str, int], values: list[int]) -> None:
    bounds["low"] += min(values)
    bounds["high"] += max(values)


def project(rows: list[tuple[bool | None, bool | None, bool | None]]) -> dict:
    """Complete unknown native, scope and fraud flags independently per message."""
    if type(rows) is not list or not 1 <= len(rows) <= 1000:
        raise ValueError("expected a list of 1 to 1000 Defender impact rows")

    cohort = {"total": len(rows), "unmatched": 0, "failed": 0, "unresolved": 0, "fully_observed": 0}
    delta = {
        name: {"low": 0, "high": 0}
        for name in ("referrals", "fraud_referred", "legitimate_referred", "missed_fraud")
    }
    changed = {"low": 0, "high": 0}
    for row in rows:
        if type(row) is not tuple or len(row) != 3:
            raise ValueError("expected a three-item Defender impact tuple")
        if any(value is not None and type(value) is not bool for value in row):
            raise ValueError("Defender impact flags must be bool or None")

        native, scope, fraud = row
        cohort["unmatched"] += native is None
        cohort["failed"] += scope is None
        cohort["unresolved"] += fraud is None
        cohort["fully_observed"] += None not in row

        # Each metric can attain its row extrema independently across messages.
        choices = [(False, True) if value is None else (value,) for value in row]
        outcomes = [(s - n, f) for n, s, f in product(*choices)]
        _add(delta["referrals"], [d for d, f in outcomes])
        _add(delta["fraud_referred"], [d * f for d, f in outcomes])
        _add(delta["legitimate_referred"], [d * (1 - f) for d, f in outcomes])
        _add(delta["missed_fraud"], [-d * f for d, f in outcomes])
        _add(changed, [abs(d) for d, f in outcomes])

    return {
        "schema": "lurescope-defender-impact-v1",
        "scope": "all_unique_imported_messages",
        "baseline": "defender_attention_v1",
        "candidate": "lurescope_high_or_review",
        "cohort": cohort,
        "delta": delta,
        "changed": changed,
    }
