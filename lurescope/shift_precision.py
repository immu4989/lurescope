"""Check worst-case count widths for the fixed quotas of a private referral frame."""

from __future__ import annotations

from math import comb
from pathlib import Path

from .referral_shift import _MAX_FRAME, _frame, _private


def _limits(population: int, sample: int, tail_bps: int) -> list[int]:
    """Invert the exact sample CDF for all possible event counts in one pass."""
    cdf = comb(population, sample)
    cutoff = cdf * (10_000 - tail_bps) // 10_000
    limits = []
    x = 0
    for total in range(population):
        if x == sample:
            break
        # x is the least count with CDF strictly above the cutoff. Turning
        # one more case into an event loses only samples containing that
        # case and exactly x of the previous events.
        remaining = population - total - 1
        cdf -= comb(total, x) * comb(remaining, sample - x - 1)
        if cdf <= cutoff:
            limits.append(total)
            # Each sample gained at most one event, so one step suffices.
            x += 1
            cdf += comb(total + 1, x) * comb(remaining, sample - x)
    limits.append(population)  # U(sample), including the zero-quota case.
    return limits


def _direction(population: int, sample: int, reserve: int, tail_bps: int) -> dict:
    if type(reserve) is not int or not 0 <= reserve <= population:
        raise ValueError("reserve must be an integer count within the direction population")

    upper = _limits(population, sample, tail_bps)
    # Making a label unresolved can only widen the interval. Count those
    # cases as possible events on both the fraud and benign sides.
    unresolved = min(reserve, sample)
    width = max(
        upper[fraud + unresolved] + upper[sample - fraud] - population
        for fraud in range(sample - unresolved + 1)
    )
    return {
        "population": population,
        "reserve": reserve,
        "sample": sample,
        "worst_width": width,
    }


def assess(frame: Path, *, expected_frame_sha256: str, reserve_added: int,
           reserve_removed: int, max_width: int) -> dict:
    """Check the pre-draw width target for all three signed changes without choosing quotas."""
    if type(max_width) is not int or not 0 <= max_width <= 2000:
        raise ValueError("max_width must be an integer from 0 to 2000")
    data = _frame(_private(frame, expected_frame_sha256, _MAX_FRAME))
    tail_bps = 10_000 - (10_000 - data.confidence) // 4
    added = _direction(len(data.members["added"]), data.quota["added"], reserve_added, tail_bps)
    removed = _direction(
        len(data.members["removed"]), data.quota["removed"], reserve_removed, tail_bps
    )
    width = added["worst_width"] + removed["worst_width"]
    _private(frame, expected_frame_sha256, _MAX_FRAME)
    return {
        "schema": "lurescope-referral-shift-precision-v1",
        "confidence_bps": data.confidence,
        "tail_confidence_bps": tail_bps,
        "max_width": max_width,
        "meets_target": width <= max_width,
        "total_sample": added["sample"] + removed["sample"],
        "worst_width": width,
        "added": added,
        "removed": removed,
    }
