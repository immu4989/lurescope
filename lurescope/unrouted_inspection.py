"""Inspect an aggregate audit without LureBench, a case list or a label log.

Count placements of events in a fixed sample, independently of the producer's
binary search over totals and recurrence over sample outcomes. The check is
not source replay or evidence that the sampling assumptions hold.
"""

from __future__ import annotations

import hashlib
import re
from math import comb
from pathlib import Path

from .json_limits import strict_json_loads
from .local_io import read_regular_file

REPORT_FIELDS = {
    "schema": "lurescope-unrouted-report-v1",
    "scope": "processed_low_tier_unique_cases_in_this_frozen_run_only",
    "unresolved_policy": "count_all_missing_and_uncertain_as_possible_fraud",
    "assumptions": [
        "single_fixed_simple_random_sample_without_replacement",
        "honest_draw_and_complete_frame_not_verified",
        "cleared_cases_really_benign_not_verified",
        "not_recall_future_risk_or_authorization",
    ],
}


def _exact(value, names):
    if not isinstance(value, dict) or value.keys() != set(names):
        raise ValueError("unexpected audit fields")


def _counts(value, names, maximum):
    _exact(value, names)
    if any(type(v) is not int or not 0 <= v <= maximum for v in value.values()):
        raise ValueError("invalid audit counts")


def _pin(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError("invalid audit digest")


def _retained(population, sample, possible, confidence_bps, k):
    # Of C(N,k) possible locations for k events, count those with no more
    # than 'possible' inside the fixed sample positions.
    outside = population - sample
    ways = sum(comb(sample, j) * comb(outside, k - j)
               for j in range(max(0, k - outside), min(k, possible) + 1))
    return 10_000 * ways > (10_000 - confidence_bps) * comb(population, k)


def check_endpoint(population, sample, possible, confidence_bps, upper):
    """Check both sides of the proposed discrete limit with exact integers."""
    if (any(type(v) is not int for v in (population, sample, possible, confidence_bps, upper))
            or not 0 <= possible <= sample <= population <= 1000 or not sample
            or not 1 <= confidence_bps <= 9999
            or not possible <= upper <= population - sample + possible):
        raise ValueError("unsupported finite-audit arguments")

    args = population, sample, possible, confidence_bps
    if not _retained(*args, upper) or (upper < population and _retained(*args, upper + 1)):
        raise ValueError("reported total is not the exact upper endpoint")


def _endpoint(population, sample, possible, confidence, low):
    """Find a discrete endpoint starting at a known retained total."""
    high = population - sample + possible
    while low < high:
        mid = (low + high + 1) // 2
        if _retained(population, sample, possible, confidence, mid):
            low = mid
        else:
            high = mid - 1
    check_endpoint(population, sample, possible, confidence, low)
    return low


def _margin(bound, cap):
    """Independently find the first over-cap scenario for a validated bound."""
    population, sample = bound["population"], bound["sample"]
    if type(cap) is not int or not 0 <= cap <= population:
        raise ValueError("target must be an integer count within the population")
    first = at_first = None
    last = bound["cleared"]
    if cap < population:
        # Accumulate placements for K = cap + 1 until the tail first exceeds
        # alpha. All unresolved cases are already on the possible-event side.
        k = cap + 1
        confidence = bound["confidence_bps"]
        threshold = (10_000 - confidence) * comb(population, k)
        outside = population - sample
        ways = 0
        for j in range(max(0, k - outside), min(sample, k) + 1):
            ways += comb(sample, j) * comb(outside, k - j)
            if 10_000 * ways > threshold:
                break
        first = max(0, j - bound["possible"])
        last = first - 1 if first else None
        possible = bound["possible"] + first
        at_first = _endpoint(population, sample, possible, confidence, k)
    return {
        "max_total": cap, "last_within": last, "first_exceeding": first,
        "upper_at_first_exceeding": at_first,
    }


def _inspect(document):
    digests = {"protocol_sha256", "plan_sha256", "draw_sha256", "labels_sha256"}
    _exact(document, {"bound", "reviews", "frame", *digests, *REPORT_FIELDS})
    if any(document[key] != value for key, value in REPORT_FIELDS.items()):
        raise ValueError("unsupported audit scope or assumptions")
    for key in digests:
        _pin(document[key])
    frame, reviews, bound = document["frame"], document["reviews"], document["bound"]
    _counts(frame, {"candidates", "duplicates", "failed", "routed", "unrouted"}, 1000)
    if frame["candidates"] != sum(frame[key] for key in frame if key != "candidates"):
        raise ValueError("unreconciled frame counts")
    _counts(reviews, {"fraud", "benign", "uncertain", "missing", "events", "revisions"}, 10_000)
    recorded = reviews["fraud"] + reviews["benign"] + reviews["uncertain"]
    if (reviews["events"] != recorded + reviews["revisions"]
            or (not recorded and reviews["events"])):
        raise ValueError("unreconciled log counts")
    sample = recorded + reviews["missing"]
    population = frame["unrouted"]
    unresolved = reviews["uncertain"] + reviews["missing"]
    possible = reviews["fraud"] + unresolved
    expected = {
        "schema": "lurebench-finite-audit-v1", "population": population, "sample": sample,
        "confirmed": reviews["fraud"], "unresolved": unresolved, "possible": possible,
        "cleared": reviews["benign"],
    }
    _exact(bound, {*expected, "confidence_bps", "upper_total", "upper_fraction"})
    for key, value in expected.items():
        if type(bound[key]) is not type(value) or bound[key] != value:
            raise ValueError("bound does not reconcile with reviews")
    upper = bound["upper_total"]
    fraction = bound["upper_fraction"]
    _counts(fraction, {"numerator", "denominator"}, 1000)
    if fraction["numerator"] != upper or fraction["denominator"] != population:
        raise ValueError("wrong population denominator or upper count")
    check_endpoint(population, sample, possible, bound["confidence_bps"], upper)
    return {
        "status": "aggregate_arithmetic_only",
        "sources_verified": False,
        "randomness_verified": False,
        "bound": bound,
    }


def inspect_report(path: Path, *, expected_report_sha256: str,
                   max_total: int | None = None) -> dict:
    """Check only the pinned report bytes and the arithmetic of the reported counts."""
    _pin(expected_report_sha256)
    raw = read_regular_file(path, maximum=128 * 1024, private=True)
    if hashlib.sha256(raw).hexdigest() != expected_report_sha256:
        raise ValueError("audit report does not match its registered digest")
    result = _inspect(strict_json_loads(raw))
    if max_total is not None:
        result["margin"] = _margin(result["bound"], max_total)
    return result
