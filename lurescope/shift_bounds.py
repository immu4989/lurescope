"""Paired referral changes on one frozen cohort of unique cases with stable status."""

from .unrouted_inspection import _counts, _endpoint


def _check_group(group: dict) -> None:
    _counts(group, {"population", "sample", "confirmed", "unresolved"}, 1000)
    if not group["confirmed"] + group["unresolved"] <= group["sample"] <= group["population"]:
        raise ValueError("inconsistent referral sample counts")


def _fraud(group: dict, tail_bps: int) -> dict:
    population, sample = group["population"], group["sample"]
    if not sample:
        return {"low": 0, "high": population}

    # Missing and disputed cases can be benign for the lower bound or fraud
    # for the upper bound. Each possible count is itself a retained total.
    benign = sample - group["confirmed"]
    fraud = group["confirmed"] + group["unresolved"]
    return {
        "low": population - _endpoint(population, sample, benign, tail_bps, benign),
        "high": _endpoint(population, sample, fraud, tail_bps, fraud),
    }


def referral_shift(added: dict, removed: dict, *, both: int, neither: int,
                   confidence_bps: int = 9500) -> dict:
    """Bound candidate-minus-baseline changes for two fixed binary policies.

    Added referrals are candidate-only and removed referrals are baseline-only.
    Each direction assumes a pre-fixed size simple random sample without
    replacement. The four Bonferroni tails require no independence between draws.
    """
    _check_group(added)
    _check_group(removed)
    if any(type(n) is not int or not 0 <= n <= 1_000_000 for n in (both, neither)):
        raise ValueError("invalid unchanged referral counts")
    changed = added["population"] + removed["population"]
    processed = changed + both + neither
    if not 1 <= processed <= 1_000_000:
        raise ValueError("invalid cohort size")
    if type(confidence_bps) is not int or not 1 <= confidence_bps <= 9996:
        raise ValueError("confidence_bps must be an integer from 1 to 9996")

    spend = (10_000 - confidence_bps) // 4
    tail_bps = 10_000 - spend
    added_fraud = _fraud(added, tail_bps)
    removed_fraud = _fraud(removed, tail_bps)
    referrals = added["population"] - removed["population"]
    low = added_fraud["low"] - removed_fraud["high"]
    high = added_fraud["high"] - removed_fraud["low"]
    return {
        "schema": "lurebench-referral-shift-v1",
        "confidence_bps": confidence_bps,
        "tail_confidence_bps": tail_bps,
        "coverage_floor_bps": 10_000 - 4 * spend,
        "both": both,
        "neither": neither,
        "processed": processed,
        "changed": changed,
        "added": {**added, "fraud": added_fraud},
        "removed": {**removed, "fraud": removed_fraud},
        "delta": {
            "referrals": referrals,
            "fraud_referred": {"low": low, "high": high},
            "legitimate_referred": {"low": referrals - high, "high": referrals - low},
            "missed_fraud": {"low": -high, "high": -low},
        },
    }
