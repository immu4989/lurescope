"""Compare linked synthetic windows with sharp bounds after removing the case IDs."""

import json
from collections import defaultdict
from hashlib import sha256
from itertools import product
from math import ceil

import pytest

from lurescope import cli
from lurescope.review_cohort import analyze_cohort


@pytest.fixture(scope="module")
def bench_delay():
    # Older Bench releases have review_delay but not the window contract.
    pytest.importorskip("lurebench.review_reserve")
    from lurebench.review_delay import review_delay

    return review_delay


def _register(starts, ends, periods, within, target):
    return {
        "schema": "lurescope-review-window-v1",
        "periods": periods,
        "within": within,
        "target_bps": target,
        "cases": [
            {"id": f"{i:032x}", "arrived": start, "closed": end}
            for i, (start, end) in enumerate(zip(starts, ends, strict=True))
        ],
    }


def _score(deadlines, ends, periods, required):
    linked = list(zip(deadlines, ends, strict=True))
    due = [(d, e) for d, e in linked if 0 <= d < periods]
    timely = sum(e is not None and e <= d for d, e in due)
    return {
        "on_time": timely,
        "missed": len(due) - timely,
        "closed_late": sum(e is not None and e > d for d, e in due),
        "overdue_open": sum(e is None for _, e in due),
        "opening_overdue_remaining": sum(e is None and d < 0 for d, e in linked),
        "overdue_at_end": sum(e is None and d < periods for d, e in linked),
        "target_status": "no_matured" if not due else "met" if timely >= required else "missed",
    }


@pytest.mark.parametrize("periods,within,target,starts", [
    (1, 0, 1, (-1, 0, -2, 0)),
    (2, 1, 7500, (-2, -1, 0, 1)),
    (3, 0, 5001, (2, -1, 0, 1, 0)),
    (3, 1, 10_000, (-1, 2, -1, 0, 1)),
    (4, 2, 5001, (3, -2, 0, -3, -1, 1)),
    (2, 4, 7500, (-4, -3, -2, -1, -5)),
    (1, 3659, 10_000, (-1_000_000_000, -3658, -1, 0)),
])
def test_all_linkages_by_closure_totals(bench_delay, periods, within, target, starts):
    deadlines = [start + within for start in starts]
    matured = sum(0 <= d < periods for d in deadlines)
    required = ceil(target * matured / 10_000) if matured else None
    opening_overdue = sum(d < 0 for d in deadlines)
    policy = {"within": within, "target_bps": target}

    # With starts fixed, only the closure histogram distinguishes exports. Generate
    # every legal end for each labeled case, including those still open at the end.
    groups = defaultdict(list)
    choices = [(None, *range(max(0, start), periods)) for start in starts]
    for ends in product(*choices):
        closures = tuple(ends.count(t) for t in range(periods))
        groups[closures].append((ends, _score(deadlines, ends, periods, required)))

    for closures, histories in groups.items():
        expected_counts = {
            **policy, "schema": "lure-review-window-counts-v1",
            "opening_overdue": opening_overdue,
            "opening_due": [starts.count(t - within) for t in range(within)],
            "periods": [
                {"arrived": starts.count(t), "closed": count}
                for t, count in enumerate(closures)
            ],
        }
        shared = {
            **policy, "periods": periods,
            "opening": sum(s < 0 for s in starts), "opening_overdue": opening_overdue,
            "arrived": sum(s >= 0 for s in starts), "closed": sum(closures),
            "open": len(starts) - sum(closures), "matured": matured,
            "not_yet_due": sum(d >= periods for d in deadlines), "required_on_time": required,
        }
        statuses = {score["target_status"] for _, score in histories}
        bounds = {
            **shared, "schema": "lure-review-window-delay-v1",
            "target_status": statuses.pop() if len(statuses) == 1 else "indeterminate",
        }
        # Extremes for different metrics need not occur in the same history.
        for key in ("on_time", "missed", "opening_overdue_remaining", "overdue_at_end"):
            values = [score[key] for _, score in histories]
            bounds[key] = {"low": min(values), "high": max(values)}

        for ends, score in histories:
            data = _register(starts, ends, periods, within, target)
            counts, exact = analyze_cohort(data)
            assert counts == expected_counts, data
            assert exact == {**shared, **score, "schema": "lurescope-review-window-delay-v1"}, data
            assert bench_delay(counts) == bounds, counts


def test_window_counts_cli_roundtrip(bench_delay, tmp_path, capsys):
    from lurebench import cli as bench_cli

    data = _register((-2, -1, 0, 1), (1, 0, None, None), periods=2, within=1, target=7500)
    source = tmp_path.resolve() / "window.json"
    output = tmp_path.resolve() / "counts.json"
    raw = json.dumps(data, indent=2).encode()
    source.touch(mode=0o600)
    source.write_bytes(raw)
    assert cli.main([
        "review-delay", str(source), "--expected-sha256", sha256(raw).hexdigest(),
        "--counts-out", str(output),
    ]) == 0
    out, err = capsys.readouterr()
    assert not err
    counts, exact = analyze_cohort(data)
    payload = output.read_bytes()
    assert payload == (json.dumps(counts, sort_keys=True, separators=(",", ":")) + "\n").encode()
    receipt = json.loads(out)
    assert receipt == {**exact, "counts_sha256": sha256(payload).hexdigest()}
    assert receipt["target_status"] == "missed"

    expected = bench_delay(counts)
    assert expected["target_status"] == "indeterminate"
    assert "counts_sha256" not in expected
    for args in ([], ["--expected-sha256", receipt["counts_sha256"]]):
        assert bench_cli.main(["review-delay", str(output), *args]) == 0
        out, err = capsys.readouterr()
        assert not err and json.loads(out) == expected
