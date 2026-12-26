"""Project independently checked Shadow counts; no producer or detector import."""

from math import gcd


def _fraction(numerator, denominator):
    if not denominator:
        return None
    common = gcd(numerator, denominator)
    return {"numerator": numerator // common, "denominator": denominator // common}


def _conditional(first, second):
    # x / (x+y) increases with x and decreases with y. If one extreme
    # lands at (0,0), the entire defined portion lies on the other axis:
    # use the opposite extreme for both. Both null means no defined value.
    low = _fraction(first["low"], first["low"] + second["high"])
    high = _fraction(first["high"], first["high"] + second["low"])
    return {"low": low or high, "high": high or low,
            "undefined_possible": not (first["low"] + second["low"])}


def project(bound, reviews):
    """Use only validated site counts, including every unresolved referral."""
    fraud = reviews["fraud"]
    benign = reviews["benign"]
    pending = reviews["uncertain"] + reviews["missing"]
    routed = fraud + benign + pending
    n = bound["population"]
    tp = {"low": fraud, "high": fraud + pending}
    fp = {"low": benign, "high": benign + pending}
    fn = {"low": bound["confirmed"], "high": bound["upper_total"]}
    tn = {"low": n - fn["high"], "high": n - fn["low"]}
    return {
        "schema": "lurebench-routing-bounds-v1",
        "bound": bound, "processed": routed + n,
        "routed": {"fraud": fraud, "benign": benign, "unresolved": pending},
        "counts": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "rates": {
            "recall": _conditional(tp, fn),
            "false_positive_rate": _conditional(fp, tn),
            "precision": {
                "low": _fraction(fraud, routed), "high": _fraction(fraud + pending, routed),
                "undefined_possible": routed == 0,
            },
        },
    }
