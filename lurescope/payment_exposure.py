"""Paired referral bounds for a private register of unique payments.

Dollar amounts are face values of associated payments, not losses, savings,
delays or blocked funds. Neither aggregate contains payment IDs.
"""

import re
from collections import defaultdict

_REFERRAL = {"referred": (1, 1), "not_referred": (0, 0), "unknown": (0, 1)}
_Interval = tuple[int, int]


def _check_fields(value: object, fields: set[str]) -> None:
    if (type(value) is not dict or any(type(key) is not str for key in value)
            or value.keys() != fields):
        raise ValueError("invalid payment register fields")


def _validate(register: dict) -> None:
    _check_fields(register, {"schema", "payments"})
    schema = register["schema"]
    if type(schema) is not str or schema != "lurescope-payment-register-v1":
        raise ValueError("invalid payment register schema")
    payments = register["payments"]
    if type(payments) is not list or not 1 <= len(payments) <= 10_000:
        raise ValueError("invalid payment register size")

    seen = set()
    for row in payments:
        _check_fields(row, {"id", "usd_cents", "baseline", "candidate", "label"})
        token = row["id"]
        if type(token) is not str or not re.fullmatch("[0-9a-f]{32}", token) or token in seen:
            raise ValueError("invalid or repeated payment ID")
        seen.add(token)
        cents = row["usd_cents"]
        if type(cents) is not int or not 1 <= cents <= 100_000_000_000:
            raise ValueError("invalid payment face value")
        for decision in (row["baseline"], row["candidate"]):
            if type(decision) is not str or decision not in _REFERRAL:
                raise ValueError("invalid payment referral decision")
        label = row["label"]
        if type(label) is not str or label not in ("fraud", "benign", "unresolved"):
            raise ValueError("invalid payment label")


def _amount() -> dict:
    return {"payments": 0, "usd_cents": 0}


def _add_amount(amount: dict, cents: int) -> None:
    amount["payments"] += 1
    amount["usd_cents"] += cents


def _bounds() -> dict:
    return {"payments": {"low": 0, "high": 0}, "usd_cents": {"low": 0, "high": 0}}


def _metrics() -> dict:
    return {name: _bounds() for name in ("referred", "missed_fraud", "benign_referred")}


def _add_range(bounds: dict, interval: _Interval, cents: int) -> None:
    low, high = interval
    bounds["payments"]["low"] += low
    bounds["payments"]["high"] += high
    bounds["usd_cents"]["low"] += low * cents
    bounds["usd_cents"]["high"] += high * cents


def _if_label(interval: _Interval, label: str, required: str) -> _Interval:
    # An unresolved label permits both the original contribution and zero.
    if label == "unresolved":
        low, high = interval
        return min(low, 0), max(high, 0)
    return interval if label == required else (0, 0)


def _miss_interval(row: dict) -> _Interval:
    old, new = _REFERRAL[row["baseline"]], _REFERRAL[row["candidate"]]
    return _if_label((old[0] - new[1], old[1] - new[0]), row["label"], "fraud")


def _add_pair(report: dict, baseline: str, candidate: str, label: str, cents: int) -> None:
    old = _REFERRAL[baseline]
    new = _REFERRAL[candidate]
    for policy, referred in ((report["baseline"], old), (report["candidate"], new)):
        low, high = referred
        missed = _if_label((1 - high, 1 - low), label, "fraud")
        _add_range(policy["referred"], referred, cents)
        _add_range(policy["missed_fraud"], missed, cents)
        _add_range(policy["benign_referred"], _if_label(referred, label, "benign"), cents)

    # Decisions vary independently, but the label is shared. Apply it once
    # to the signed change: for fraud, a referral gain is a miss reduction.
    low, high = new[0] - old[1], new[1] - old[0]
    miss_change = _if_label((-high, -low), label, "fraud")
    change = report["change"]
    _add_range(change["referred"], (low, high), cents)
    _add_range(change["missed_fraud"], miss_change, cents)
    _add_range(change["benign_referred"], _if_label((low, high), label, "benign"), cents)

    # Split the positive and negative parts before summing across payments.
    low, high = miss_change
    _add_range(report["new_misses"], (max(0, low), max(0, high)), cents)
    _add_range(report["removed_misses"], (max(0, -high), max(0, -low)), cents)


def payment_exposure(register: dict) -> tuple[dict, dict]:
    """Return a compact cell table and sharp, separately attainable bounds.

    Completions are independent across payments and all face values are
    positive, so each endpoint sums exactly. Different metrics need not
    attain their endpoints under the same completion.
    """
    _validate(register)
    groups = defaultdict(_amount)
    report = {
        "schema": "lure-payment-exposure-v1",
        "total": _amount(),
        "incomplete": _amount(),
        "unresolved": _amount(),
        "baseline_unknown": _amount(),
        "candidate_unknown": _amount(),
        "baseline": _metrics(),
        "candidate": _metrics(),
        "change": _metrics(),
        "new_misses": _bounds(),
        "removed_misses": _bounds(),
    }
    for row in register["payments"]:
        baseline, candidate, label = row["baseline"], row["candidate"], row["label"]
        cents = row["usd_cents"]
        _add_amount(groups[baseline, candidate, label], cents)
        _add_amount(report["total"], cents)
        if baseline == "unknown" or candidate == "unknown" or label == "unresolved":
            _add_amount(report["incomplete"], cents)
        if label == "unresolved":
            _add_amount(report["unresolved"], cents)
        if baseline == "unknown":
            _add_amount(report["baseline_unknown"], cents)
        if candidate == "unknown":
            _add_amount(report["candidate_unknown"], cents)
        _add_pair(report, baseline, candidate, label, cents)

    cells = [
        {"baseline": baseline, "candidate": candidate, "label": label, **amount}
        for (baseline, candidate, label), amount in sorted(groups.items())
    ]
    return {"schema": "lure-payment-cells-v1", "cells": cells}, report
