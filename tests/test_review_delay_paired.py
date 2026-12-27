"""Compare linked synthetic review histories with their unlinked LureBench bounds."""

import json
import random
from hashlib import sha256
from itertools import permutations
from math import ceil

import pytest

from lurescope import cli
from lurescope.review_cohort import analyze_cohort


@pytest.fixture(scope="module")
def bench():
    return pytest.importorskip("lurebench.review_delay")


def _register(events, periods, within, target):
    ids = random.Random(731)
    return {
        "schema": "lurescope-review-cohort-v1",
        "periods": periods,
        "within": within,
        "target_bps": target,
        "cases": [
            {"id": ids.randbytes(16).hex(), "arrived": start, "closed": end}
            for start, end in events
        ],
    }


@pytest.mark.parametrize("events,timely,status", [
    ([(0, 2), (0, 2), (1, 1), (1, None)], 1, "missed"),
    ([(0, 1), (0, None), (1, 2), (1, 2)], 3, "met"),
])
def test_pinned_counts_link_both_clis(bench, tmp_path, capsys, events, timely, status):
    from lurebench import cli as bench_cli

    source = tmp_path / "cohort.json"
    output = tmp_path / "counts.json"
    register = _register(events, periods=3, within=1, target=7500)
    raw = json.dumps(register).encode()
    source.touch(mode=0o600)
    source.write_bytes(raw)
    assert cli.main([
        "review-delay", str(source), "--expected-sha256", sha256(raw).hexdigest(),
        "--counts-out", str(output),
    ]) == 0
    out, err = capsys.readouterr()
    assert not err
    receipt = json.loads(out)
    payload = output.read_bytes()
    counts, exact = analyze_cohort(register)
    assert payload == (json.dumps(counts, sort_keys=True, separators=(",", ":")) + "\n").encode()
    assert receipt == {**exact, "counts_sha256": sha256(payload).hexdigest()}
    assert (receipt["on_time"], receipt["target_status"]) == (timely, status)

    # Both linked histories attain endpoints of the same indeterminate envelope.
    assert bench_cli.main([
        "review-delay", str(output), "--expected-sha256", receipt["counts_sha256"],
    ]) == 0
    out, err = capsys.readouterr()
    assert not err
    bounds = json.loads(out)
    assert bounds == bench.review_delay(counts)
    assert bounds["on_time"] == {"low": 1, "high": 3}
    assert bounds["required_on_time"] == 3
    assert bounds["target_status"] == "indeterminate"


def _timely(starts, slots, due, within):
    return sum(slots[i] is not None and slots[i] - starts[i] <= within for i in due)


def test_random_linked_histories_fit_sharp_bounds(bench):
    rng = random.Random(40217)
    for _ in range(200):
        periods = rng.randint(1, 8)
        within = rng.randint(0, periods)
        target = rng.choice([1, 5000, 10_000, rng.randint(1, 10_000)])
        starts = [rng.randrange(periods) for _ in range(rng.randint(1, 6))]
        ends = [rng.choice([None, *range(start, periods)]) for start in starts]
        register = _register(zip(starts, ends, strict=True), periods, within, target)
        counts, exact = analyze_cohort(register)
        assert counts == {
            "schema": "lure-review-counts-v1", "within": within, "target_bps": target,
            "periods": [
                {"arrived": starts.count(t), "closed": ends.count(t)} for t in range(periods)
            ],
        }
        bounds = bench.review_delay(counts)
        due = [i for i, start in enumerate(starts) if start < periods - within]
        matured = len(due)
        required = ceil(matured * target / 10_000) if matured else None
        shared = {
            "periods": periods, "within": within, "target_bps": target,
            "arrived": len(starts), "closed": len(starts) - ends.count(None),
            "open": ends.count(None), "matured": matured, "not_yet_due": len(starts) - matured,
            "required_on_time": required,
        }
        for key, value in shared.items():
            assert exact[key] == bounds[key] == value

        # Reassign all closure slots (including open cases) without a queue discipline.
        observed = _timely(starts, ends, due, within)
        feasible = [
            _timely(starts, slots, due, within) for slots in permutations(ends)
            if all(end is None or end >= start for start, end in zip(starts, slots, strict=True))
        ]
        low, high = min(feasible), max(feasible)
        assert bounds["on_time"] == {"low": low, "high": high}
        assert bounds["missed"] == {"low": matured - high, "high": matured - low}
        assert low <= exact["on_time"] == observed <= high
        assert exact["overdue_open"] == sum(ends[i] is None for i in due)
        assert exact["closed_late"] + exact["overdue_open"] == exact["missed"]
        assert matured - high <= exact["missed"] == matured - observed <= matured - low
        if not matured:
            assert exact["target_status"] == bounds["target_status"] == "no_matured"
        else:
            assert exact["target_status"] == ("met" if observed >= required else "missed")
            if low < required <= high:
                assert bounds["target_status"] == "indeterminate"
            else:
                assert bounds["target_status"] == exact["target_status"]
