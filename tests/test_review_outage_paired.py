"""Compare installed LureBench outage limits with LureScope's forward replays."""

import json
import random
from hashlib import sha256

import pytest

from lurescope import cli
from lurescope.review_outage import review_outage


@pytest.fixture(scope="module")
def bench():
    continuity = pytest.importorskip("lurebench.review_continuity")
    from lurebench.review_plan import plan_review

    return plan_review, continuity.review_continuity


def _scenario(within, rows):
    return {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in rows],
    }


def test_every_generated_outage_matches_both_limits(bench):
    plan_review, review_continuity = bench
    rng = random.Random(59173)
    outcomes = set()
    for _ in range(200):
        periods = rng.randint(1, 10)
        within = rng.randrange(periods)
        arrivals = [rng.randrange(6) for _ in range(periods - within)]
        arrivals[rng.randrange(len(arrivals))] += 1
        data = _scenario(within, [
            (a, rng.randrange(5), rng.randrange(4)) for a in arrivals + [0] * within
        ])
        plan = plan_review(data)
        forecast = review_continuity(data)
        for key in ("feasible", "minimum_added", "bottleneck"):
            assert forecast[key] == plan[key], data
        if not plan["feasible"]:
            outcomes.add("infeasible")
            assert forecast["committed"] is forecast["surge"] is None
            with pytest.raises(ValueError):
                review_outage(data, plan, start=0, length=1)
            continue

        outcomes.add("standby" if plan["minimum_added"] else "base")
        # Enumerate independently of the forecast, including all lengths after a miss.
        limits = {"committed": [], "surge": []}
        for start in range(periods):
            replays = [
                review_outage(data, plan, start=start, length=length)
                for length in range(1, periods - start + 1)
            ]
            for mode in limits:
                met = [report[mode]["met"] for report in replays]
                maximum = sum(met)
                assert met == [True] * maximum + [False] * (len(met) - maximum), (data, start, mode)
                limits[mode].append(maximum)
        for mode, maxima in limits.items():
            assert forecast[mode] == {
                "max_outage": maxima,
                "critical_starts": [i for i, limit in enumerate(maxima) if limit == 0],
            }, (data, mode)
    assert outcomes == {"base", "standby", "infeasible"}


def test_pinned_plan_and_stress_cli_match_outage_replay(bench, tmp_path, capsysbinary):
    from lurebench import cli as bench_cli

    plan_review, review_continuity = bench
    data = _scenario(1, [(2, 2, 0), (2, 2, 0), (0, 0, 2)])
    scenario = tmp_path.resolve() / "scenario.json"
    raw = json.dumps(data, indent=2).encode()
    scenario.touch(mode=0o600)
    scenario.write_bytes(raw)
    pin = sha256(raw).hexdigest()
    args = [str(scenario), "--expected-sha256", pin]

    assert bench_cli.main(["plan-review", *args]) == 0
    payload, err = capsysbinary.readouterr()
    assert not err
    plan = plan_review(data)
    assert json.loads(payload) == {**plan, "scenario_sha256": pin}
    # Hand off the exact stdout bytes, including the newline, without re-encoding.
    report = tmp_path.resolve() / "plan.json"
    report.touch(mode=0o600)
    report.write_bytes(payload)

    assert bench_cli.main(["stress-review", *args]) == 0
    out, err = capsysbinary.readouterr()
    assert not err
    forecast = json.loads(out)
    assert forecast == {**review_continuity(data), "scenario_sha256": pin}
    assert forecast["committed"] == {"max_outage": [0, 0, 1], "critical_starts": [0, 1]}
    assert forecast["surge"] == {"max_outage": [1, 1, 1], "critical_starts": []}

    assert cli.main([
        "review-outage", str(scenario), str(report),
        "--expected-scenario-sha256", pin, "--expected-plan-sha256", sha256(payload).hexdigest(),
        "--start", "1", "--length", "1",
    ]) == 0
    out, err = capsysbinary.readouterr()
    assert not err
    replay = json.loads(out)
    assert replay == review_outage(data, plan, start=1, length=1)
    assert replay["committed"]["met"] is False
    assert replay["surge"]["met"] is True
