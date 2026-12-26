"""Pre-draw checks on synthetic paired frames. Only planner parity needs LureBench."""

import hashlib
import json
import os
from itertools import product

import pytest

from lurescope.shift_bounds import referral_shift
from lurescope.shift_precision import assess


def _frame(added=4, removed=3, **changes):
    decisions = [(False, True)] * added + [(True, False)] * removed + [(True, True), (False, False)]
    return {
        "schema": "lurescope-referral-frame-v1",
        "protocol_sha256": "a" * 64,
        "confidence_bps": 9500,
        "sample_added": 2,
        "sample_removed": 1,
        "cases": [
            {"id": f"{i:032x}", "baseline": old, "candidate": new}
            for i, (old, new) in enumerate(decisions)
        ],
        **changes,
    }


def _save(path, doc):
    raw = doc if isinstance(doc, bytes) else json.dumps(doc, indent=1).encode()
    path.touch(mode=0o600)
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def _project(tmp_path, added, removed, confidence, target):
    frame = tmp_path / "private-frame.json"
    doc = _frame(added[0], removed[0], sample_added=added[1], sample_removed=removed[1],
                 confidence_bps=confidence)
    pin = _save(frame, doc)
    before = frame.stat()
    result = assess(frame, expected_frame_sha256=pin, reserve_added=added[2],
                    reserve_removed=removed[2], max_width=target)
    assert list(tmp_path.iterdir()) == [frame]
    assert hashlib.sha256(frame.read_bytes()).hexdigest() == pin
    assert frame.stat().st_mtime_ns == before.st_mtime_ns
    return result


def _outcomes(population, sample, reserve):
    # Include every allowed missing count, not just the presumed worst one.
    for unresolved in range(sample + 1):
        if unresolved <= reserve:
            for confirmed in range(sample - unresolved + 1):
                yield {"population": population, "sample": sample,
                       "confirmed": confirmed, "unresolved": unresolved}


def _width(interval):
    return interval["high"] - interval["low"]


@pytest.mark.parametrize("added,removed,confidence,target", [
    # (population, fixed sample, reserve); both agreement rows always remain in the frame.
    ((0, 0, 0), (0, 0, 0), 9500, 0),
    ((1000, 0, 1000), (1000, 0, 0), 9996, 2000),
    ((0, 0, 0), (7, 0, 4), 9501, 6),
    ((3, 3, 0), (4, 4, 0), 9500, 0),
    ((5, 5, 2), (3, 3, 1), 9996, 3),
    ((7, 2, 6), (9, 5, 0), 9501, 10),
    ((24, 9, 1), (12, 5, 0), 9500, 22),  # Off-center maximum: 15 + 7.
    ((16, 8, 2), (8, 6, 1), 6000, 12),  # Strict tail cutoff: 9 + 3.
    ((16, 8, 2), (8, 6, 1), 6001, 12),  # One more bp gives 10 + 3.
    ((23, 7, 0), (0, 0, 0), 1, 6),
    ((23, 8, 0), (0, 0, 0), 1, 6),  # Width rises to 7; don't optimize the frame.
])
def test_exact_projection_over_all_label_counts(tmp_path, added, removed, confidence, target):
    reports = [
        referral_shift(a, r, both=1, neither=1, confidence_bps=confidence)
        for a, r in product(_outcomes(*added), _outcomes(*removed))
    ]

    def direction(name, design):
        population, sample, reserve = design
        return {
            "population": population, "sample": sample, "reserve": reserve,
            "worst_width": max(_width(report[name]["fraud"]) for report in reports),
        }

    left = direction("added", added)
    right = direction("removed", removed)
    worst = left["worst_width"] + right["worst_width"]
    for effect in ("fraud_referred", "legitimate_referred", "missed_fraud"):
        assert max(_width(report["delta"][effect]) for report in reports) == worst
    expected = {
        "schema": "lurescope-referral-shift-precision-v1",
        "confidence_bps": confidence,
        "tail_confidence_bps": 10_000 - (10_000 - confidence) // 4,
        "max_width": target, "meets_target": worst <= target,
        "total_sample": added[1] + removed[1], "worst_width": worst,
        "added": left, "removed": right,
    }
    actual = _project(tmp_path, added, removed, confidence, target)
    # Check the entire aggregate-only schema, distinguishing booleans and integer counts.
    assert type(actual) is dict
    assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


@pytest.mark.parametrize("added,removed,confidence,target,quotas", [
    ((12, 10, 2), (9, 8, 1), 9500, 9, (7, 8)),
    ((14, 13, 1), (8, 7, 0), 4001, 15, (5, 1)),
    ((7, 3, 5), (11, 10, 2), 9996, 9, (0, 10)),  # Unattainable even at capacity.
    ((23, 8, 0), (0, 0, 0), 1, 5, (7, 0)),  # Best effort below capacity.
])
def test_optional_planner_parity(tmp_path, added, removed, confidence, target, quotas):
    planner = pytest.importorskip("lurebench.shift_plan")

    def group(population, capacity, reserve):
        return {"population": population, "capacity": capacity, "reserve": reserve}

    plan = planner.plan_shift(group(*added), group(*removed), confidence_bps=confidence,
                              max_width=target)
    assert (plan["added"]["sample"], plan["removed"]["sample"]) == quotas
    actual = _project(tmp_path, (added[0], quotas[0], added[2]),
                      (removed[0], quotas[1], removed[2]), confidence, target)
    assert actual["meets_target"] is plan["feasible"]
    for key in ("confidence_bps", "tail_confidence_bps", "max_width",
                "total_sample", "worst_width"):
        assert actual[key] == plan[key]
    for name in ("added", "removed"):
        assert actual[name] == {k: v for k, v in plan[name].items() if k != "capacity"}


class Count(int):
    pass


@pytest.mark.parametrize("field,maximum", [
    ("reserve_added", 4), ("reserve_removed", 3), ("max_width", 2000),
])
def test_requires_plain_counts_within_each_limit(tmp_path, field, maximum):
    frame = tmp_path / "frame"
    pin = _save(frame, _frame())
    kwargs = {"reserve_added": 0, "reserve_removed": 0, "max_width": 1}
    for value in (-1, maximum + 1, True, False, 1.0, "1", Count(1), None):
        with pytest.raises(ValueError):
            assess(frame, expected_frame_sha256=pin, **{**kwargs, field: value})


@pytest.mark.parametrize("changes", [
    {"schema": "other"}, {"labels": {}}, {"protocol_sha256": "A" * 64},
    {"confidence_bps": True}, {"confidence_bps": 0}, {"confidence_bps": 9997},
    {"sample_added": False}, {"sample_removed": 1.0}, {"sample_added": -1},
    {"sample_removed": 4}, {"added": 1001}, {"removed": 1001}, {"cases": []},
])
def test_rejects_invalid_frame_even_with_matching_pin(tmp_path, changes):
    frame = tmp_path / "frame"
    pin = _save(frame, _frame(**changes))
    with pytest.raises(ValueError):
        assess(frame, expected_frame_sha256=pin, reserve_added=0, reserve_removed=0, max_width=2000)


def test_rejects_duplicate_token_in_unchanged_row(tmp_path):
    frame = tmp_path / "frame"
    doc = _frame()
    doc["cases"][-1]["id"] = doc["cases"][0]["id"]
    pin = _save(frame, doc)
    with pytest.raises(ValueError):
        assess(frame, expected_frame_sha256=pin, reserve_added=0, reserve_removed=0, max_width=2000)


@pytest.mark.parametrize("fault", [
    "changed", "uppercase", "missing-pin", "oversized",
    pytest.param("public", marks=pytest.mark.skipif(os.name != "posix", reason="POSIX modes")),
    pytest.param("symlink", marks=pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")),
])
def test_requires_exact_pin_and_bounded_private_frame(tmp_path, fault):
    frame = tmp_path / "frame"
    pin = _save(frame, _frame())
    if fault == "changed":
        frame.write_bytes(frame.read_bytes() + b"\n")
    elif fault == "uppercase":
        pin = pin.upper()
    elif fault == "missing-pin":
        pin = None
    elif fault == "oversized":
        pin = _save(frame, frame.read_bytes().ljust(2 * 1024 * 1024 + 1))
    elif fault == "public":
        frame.chmod(0o640)
    else:
        original = frame.rename(tmp_path / "original")
        frame.symlink_to(original)
    with pytest.raises((ValueError, OSError)):
        assess(frame, expected_frame_sha256=pin, reserve_added=0, reserve_removed=0, max_width=2000)
