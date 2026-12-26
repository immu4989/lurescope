"""Paired changes on one frozen cohort; only the parity test needs LureBench."""

import json
import subprocess
import sys
from itertools import combinations_with_replacement, product
from pathlib import Path

import pytest

from lurescope.shift_bounds import referral_shift


def _group(population, sample=0, confirmed=0, unresolved=0):
    return {
        "population": population, "sample": sample,
        "confirmed": confirmed, "unresolved": unresolved,
    }


def test_equal_referral_counts_can_hide_a_shift_in_fraud():
    result = referral_shift(_group(10, 10, 7, 1), _group(10, 10, 2, 1), both=25, neither=955)
    expected = {
        "schema": "lurebench-referral-shift-v1",
        "confidence_bps": 9500, "tail_confidence_bps": 9875, "coverage_floor_bps": 9500,
        "both": 25, "neither": 955, "processed": 1000, "changed": 20,
        "added": {**_group(10, 10, 7, 1), "fraud": {"low": 7, "high": 8}},
        "removed": {**_group(10, 10, 2, 1), "fraud": {"low": 2, "high": 3}},
        "delta": {
            "referrals": 0,
            "fraud_referred": {"low": 4, "high": 6},
            "legitimate_referred": {"low": -6, "high": -4},
            "missed_fraud": {"low": -6, "high": -4},
        },
    }
    # Distinguish integer counts from booleans and floats.
    assert json.dumps(result, sort_keys=True) == json.dumps(expected, sort_keys=True)


def test_swapping_policies_reverses_every_interval():
    added, removed = _group(18, 9, 7, 1), _group(12, 7, 1, 1)
    forward = referral_shift(added, removed, both=0, neither=0)
    reverse = referral_shift(removed, added, both=0, neither=0)
    # Enumerating the possible size-9 and size-7 draws gives these limits.
    assert forward["added"]["fraud"] == {"low": 9, "high": 17}
    assert forward["removed"]["fraud"] == {"low": 1, "high": 7}
    assert forward["delta"] == {
        "referrals": 6,
        "fraud_referred": {"low": 2, "high": 16},
        "legitimate_referred": {"low": -10, "high": 4},
        "missed_fraud": {"low": -16, "high": -2},
    }
    assert reverse["delta"]["referrals"] == -6
    for key in ("fraud_referred", "legitimate_referred", "missed_fraud"):
        interval = forward["delta"][key]
        assert reverse["delta"][key] == {"low": -interval["high"], "high": -interval["low"]}


@pytest.mark.parametrize("added,removed", [(0, 0), (0, 7), (5, 0), (1000, 7)])
def test_empty_and_unsampled_directions_keep_all_four_tails(added, removed):
    result = referral_shift(_group(added), _group(removed), both=0,
                            neither=1_000_000 - added - removed, confidence_bps=1)
    assert result["processed"] == 1_000_000
    assert result["changed"] == added + removed
    assert result["tail_confidence_bps"] == 7501
    assert result["coverage_floor_bps"] == 4
    assert result["added"]["fraud"] == {"low": 0, "high": added}
    assert result["removed"]["fraud"] == {"low": 0, "high": removed}
    assert result["delta"] == {
        "referrals": added - removed,
        "fraud_referred": {"low": -removed, "high": added},
        "legitimate_referred": {"low": -removed, "high": added},
        "missed_fraud": {"low": -added, "high": removed},
    }


@pytest.mark.parametrize("confidence,tail,floor,limit", [
    (8000, 9500, 8000, 2), (8001, 9501, 8004, 3), (9996, 9999, 9996, 3),
])
def test_tail_spend_and_exact_cutoff_in_both_directions(confidence, tail, floor, limit):
    # At three frauds in six, exactly 1/20 draws are all fraud and 1/20 all benign.
    result = referral_shift(_group(6, 3, 3), _group(6, 3), both=0, neither=0,
                            confidence_bps=confidence)
    assert result["tail_confidence_bps"] == tail
    assert result["coverage_floor_bps"] == floor
    assert result["added"]["fraud"] == {"low": 6 - limit, "high": 6}
    assert result["removed"]["fraud"] == {"low": 0, "high": limit}


@pytest.mark.parametrize("direction", ["added", "removed"])
@pytest.mark.parametrize("bad", [
    None, {"population": 2, "sample": 1, "confirmed": 0}, {**_group(1), "extra": 0},
    _group(-1), _group(1001), _group(1, -1), _group(1, 2), _group(2, 1, -1),
    _group(2, 1, 0, -1), _group(2, 1, 1, 1), _group(1, 0, 0, 1),
    _group(True), _group(1, False), _group(1, 1, True), _group(1, 1, 0, False),
    _group(1.0), _group(1, 1.0), _group(1, 1, 0.0), _group(1, 1, 0, 1.0),
])
def test_rejects_invalid_group_in_either_direction(direction, bad):
    groups = {"added": _group(0), "removed": _group(0)}
    groups[direction] = bad
    with pytest.raises(ValueError):
        referral_shift(**groups, both=1, neither=1)


@pytest.mark.parametrize("both,neither,confidence", [
    (-1, 1, 9500), (1, -1, 9500), (True, 0, 9500), (0, False, 9500),
    (1.0, 0, 9500), (0, 1.0, 9500), (500_000, 499_999, 9500),
    (0, 0, 0), (0, 0, 9997), (0, 0, True), (0, 0, 9500.0),
])
def test_rejects_invalid_cohort_or_confidence(both, neither, confidence):
    with pytest.raises(ValueError):
        referral_shift(_group(1), _group(1), both=both, neither=neither, confidence_bps=confidence)


def test_rejects_empty_cohort():
    with pytest.raises(ValueError):
        referral_shift(_group(0), _group(0), both=0, neither=0)


def test_sampled_shift_works_without_site_packages():
    script = """
import sys
sys.path.insert(0, sys.argv[1])
from lurescope.shift_bounds import referral_shift
added = dict(population=6, sample=3, confirmed=0, unresolved=0)
removed = dict(population=0, sample=0, confirmed=0, unresolved=0)
result = referral_shift(added, removed, both=0, neither=0, confidence_bps=8000)
assert result["delta"]["fraud_referred"] == {"low": 0, "high": 2}
assert "lurebench" not in sys.modules
"""
    root = Path(__file__).resolve().parents[1]
    subprocess.run([sys.executable, "-I", "-S", "-B", "-c", script, str(root)], check=True)


def test_matches_optional_lurebench_on_paired_partitions():
    producer = pytest.importorskip("lurebench.referral_shift")
    # Every partition of each small population, paired in both orders.
    groups = [_group(n, s, f, possible - f)
              for f, possible, s, n in combinations_with_replacement(range(4), 4)]
    groups.extend([_group(6, 3), _group(6, 3, 3), _group(51, 19, 4, 3), _group(1000, 999, 877, 5)])
    for added, removed, confidence in product(groups, groups, (1, 8000, 8001, 9500, 9996)):
        kwargs = {"both": 17, "neither": 201, "confidence_bps": confidence}
        expected = producer.referral_shift(added, removed, **kwargs)
        actual = referral_shift(added, removed, **kwargs)
        assert actual == expected, (added, removed, confidence)
