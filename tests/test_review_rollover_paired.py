"""Split synthetic case histories and check the joint audit before and after unlinking."""

import json
import random
from hashlib import sha256
from itertools import permutations
from math import ceil

import pytest

from lurescope import cli
from lurescope.review_cohort import analyze_cohort
from lurescope.review_rollover import reconcile_windows


@pytest.fixture(scope="module")
def bench():
    return pytest.importorskip("lurebench.review_rollover")


def _window(history, start, stop, within, target):
    # Keep the original case index across slices, even when earlier cases disappear.
    cases = [
        {
            "id": f"{i:032x}",
            "arrived": arrived - start,
            "closed": closed - start if closed is not None and closed < stop else None,
        }
        for i, (arrived, closed) in enumerate(history)
        if arrived < stop and (closed is None or closed >= start)
    ]
    opening = any(case["arrived"] < 0 for case in cases)
    return {
        "schema": "lurescope-review-window-v1" if opening else "lurescope-review-cohort-v1",
        "periods": stop - start, "within": within, "target_bps": target, "cases": cases,
    }


def _handoff(history, boundary, within):
    # Right counts distinguish future due periods, but pool all overdue ages.
    return sorted(
        max(-1, arrived + within - boundary)
        for arrived, closed in history
        if arrived < boundary and (closed is None or closed >= boundary)
    )


def _score(history, periods, within, required):
    deadlines = [(arrived + within, closed) for arrived, closed in history]
    due = [(d, c) for d, c in deadlines if 0 <= d < periods]
    timely = sum(c is not None and c <= d for d, c in due)
    return {
        "on_time": timely,
        "missed": len(due) - timely,
        "overdue_at_end": sum(c is None and d < periods for d, c in deadlines),
        "target_status": "no_matured" if not due else "met" if timely >= required else "missed",
    }


def test_random_split_histories_and_sharp_joint_bounds(bench):
    rng = random.Random(73419)
    for _ in range(200):
        boundary = rng.randint(1, 4)
        periods = boundary + rng.randint(1, 4)
        within = rng.randint(0, periods + 2)
        target = rng.choice([1, 5001, 7500, 10_000])
        # Ensure each register is nonempty, even if nothing crosses the boundary.
        starts = [rng.randrange(boundary), rng.randrange(boundary, periods)]
        starts.extend(rng.randrange(-within - 2, periods) for _ in range(rng.randrange(5)))
        ends = [rng.choice([None, *range(max(0, a), periods)]) for a in starts]
        history = list(zip(starts, ends, strict=True))
        left = _window(history, 0, boundary, within, target)
        right = _window(history, boundary, periods, within, target)
        rng.shuffle(right["cases"])
        counts, exact = reconcile_windows(left, right)
        assert counts == {
            "schema": "lure-review-rollover-counts-v1",
            "left": analyze_cohort(left)[0],
            "right": analyze_cohort(right)[0],
        }

        handoff = _handoff(history, boundary, within)
        matured = sum(0 <= a + within < periods for a in starts)
        required = ceil(matured * target / 10_000) if matured else None
        shared = {
            "left_periods": boundary, "right_periods": periods - boundary,
            "within": within, "target_bps": target,
            "opening": sum(a < 0 for a in starts), "arrived": sum(a >= 0 for a in starts),
            "closed": len(ends) - ends.count(None), "open": ends.count(None),
            "carried": len(handoff), "carried_overdue": handoff.count(-1),
            "closed_ahead": sum(
                c is not None and c < boundary <= a + within < periods for a, c in history
            ),
            "matured": matured, "required_on_time": required,
        }
        assert exact == {
            **shared, **_score(history, periods, within, required),
            "schema": "lurescope-review-rollover-v1",
        }, history

        # Permuting all slots preserves both closure histograms. Also require the
        # same boundary inventory, not the same identities of surviving cases.
        scores = []
        for slots in set(permutations(ends)):
            candidate = list(zip(starts, slots, strict=True))
            if any(c is not None and c < a for a, c in candidate):
                continue
            if _handoff(candidate, boundary, within) == handoff:
                scores.append(_score(candidate, periods, within, required))
        statuses = {score["target_status"] for score in scores}
        expected = {
            **shared, "schema": "lure-review-rollover-v1",
            "target_status": statuses.pop() if len(statuses) == 1 else "indeterminate",
        }
        for key in ("on_time", "missed", "overdue_at_end"):
            values = [score[key] for score in scores]
            expected[key] = {"low": min(values), "high": max(values)}
        assert bench.review_rollover(counts) == expected, counts


def test_pinned_cli_counts_include_left_closure_due_in_right(bench, tmp_path, capsys):
    from lurebench import cli as bench_cli

    history = [(0, 0), (0, 1)]
    root = tmp_path.resolve()
    left, right, output = root / "left.json", root / "right.json", root / "counts.json"
    args = ["review-rollover", str(left), str(right)]
    for start, path in enumerate((left, right)):
        register = _window(history, start, start + 1, within=1, target=10_000)
        raw = json.dumps(register, indent=2).encode()
        path.touch(mode=0o600)
        path.write_bytes(raw)
        args.extend([f"--expected-{path.stem}-sha256", sha256(raw).hexdigest()])

    policy = {"within": 1, "target_bps": 10_000}
    counts = {
        "schema": "lure-review-rollover-counts-v1",
        "left": {
            **policy, "schema": "lure-review-counts-v1",
            "periods": [{"arrived": 2, "closed": 1}],
        },
        "right": {
            **policy, "schema": "lure-review-window-counts-v1",
            "opening_overdue": 0, "opening_due": [1],
            "periods": [{"arrived": 0, "closed": 1}],
        },
    }
    payload = (json.dumps(counts, sort_keys=True, separators=(",", ":")) + "\n").encode()
    shared = {
        **policy, "left_periods": 1, "right_periods": 1, "opening": 0, "arrived": 2,
        "closed": 2, "open": 0, "carried": 1, "carried_overdue": 0, "closed_ahead": 1,
        "matured": 2, "required_on_time": 2, "target_status": "met",
    }
    for extra in ([], ["--counts-out", str(output)]):
        assert cli.main([*args, *extra]) == 0
        out, err = capsys.readouterr()
        assert not err
        receipt = json.loads(out)
        assert receipt == {
            **shared, "schema": "lurescope-review-rollover-v1",
            "on_time": 2, "missed": 0, "overdue_at_end": 0,
            "counts_sha256": sha256(payload).hexdigest(),
        }
    assert output.read_bytes() == payload

    for extra in (["--expected-sha256", receipt["counts_sha256"]], []):
        assert bench_cli.main(["review-rollover", str(output), *extra]) == 0
        out, err = capsys.readouterr()
        assert not err
        assert json.loads(out) == {
            **shared, "schema": "lure-review-rollover-v1",
            "on_time": {"low": 2, "high": 2}, "missed": {"low": 0, "high": 0},
            "overdue_at_end": {"low": 0, "high": 0},
        }
