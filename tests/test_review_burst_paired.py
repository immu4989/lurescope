"""Check installed LureBench headroom and LureScope bursts against a small FIFO."""

import json
import random
from hashlib import sha256

import pytest

from lurescope import cli
from lurescope.review_burst import review_burst

MODES = ("committed", "surge")


@pytest.fixture(scope="module")
def bench():
    headroom = pytest.importorskip("lurebench.review_headroom")
    from lurebench.review_plan import plan_review

    return plan_review, headroom.review_headroom


def _scenario(within, rows):
    return {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in rows],
    }


def _burst(counts):
    return {"schema": "lure-review-burst-v1", "extra": counts}


def _fifo(data, plan, counts, mode):
    # Store one deadline per case, without cumulative margins or prefix counts.
    pending = []
    active = False
    miss = None
    peak = shortfall = 0
    for t, row in enumerate(data["periods"]):
        extra = counts[t] if t < len(counts) else 0
        pending.extend([t + data["within"]] * (row["arrived"] + extra))
        scheduled = plan["schedule"][t]
        active = active or extra > 0
        slots = scheduled["closed"]
        if active:
            slots = row["base"] + (row["standby"] if mode == "surge" else scheduled["added"])
        del pending[:slots]
        peak = max(peak, len(pending))
        if miss is None and pending and pending[0] <= t:
            miss = t
            shortfall = sum(deadline <= t for deadline in pending)
    return {
        "met": miss is None, "first_miss": miss, "due_shortfall": shortfall,
        "peak_open": peak, "open_at_end": len(pending),
    }


def _check_replay(data, plan, counts):
    expected = {
        "schema": "lurescope-review-burst-v1",
        "periods": len(data["periods"]),
        "within": data["within"],
        "arrived": sum(row["arrived"] for row in data["periods"]),
        "extra": sum(counts),
        "first_extra": next(i for i, count in enumerate(counts) if count),
        **{mode: _fifo(data, plan, counts, mode) for mode in MODES},
    }
    assert review_burst(data, plan, _burst(counts)) == expected, (data, counts)
    return expected


def test_exact_limits_and_earliest_misses(bench):
    plan_review, review_headroom = bench
    rng = random.Random(7841)
    outcomes = set()
    for _ in range(120):
        periods = rng.randint(1, 8)
        within = rng.randrange(periods)
        eligible = periods - within
        arrivals = [rng.randrange(5) for _ in range(eligible)]
        arrivals[rng.randrange(eligible)] += 1
        data = _scenario(within, [
            (a, rng.randrange(5), rng.randrange(4)) for a in arrivals + [0] * within
        ])
        plan = plan_review(data)
        forecast = review_headroom(data)
        for key in ("feasible", "minimum_added", "bottleneck"):
            assert forecast[key] == plan[key], data
        if not plan["feasible"]:
            outcomes.add("infeasible")
            assert forecast["committed"] is forecast["surge"] is None
            with pytest.raises(ValueError):
                review_burst(data, plan, _burst([1] * eligible))
            continue

        outcomes.add("standby" if plan["minimum_added"] else "base")
        # Probe through the first failure in both modes, independent of Bench's limits.
        capacity = sum(row["base"] + row["standby"] for row in data["periods"])
        limits = {mode: [] for mode in MODES}
        deadlines = {mode: [] for mode in MODES}
        for i in range(eligible):
            replays = [
                _check_replay(data, plan, [0] * i + [n] + [0] * (eligible - i - 1))
                for n in range(1, capacity + 2)
            ]
            for mode in MODES:
                met = [result[mode]["met"] for result in replays]
                limit = met.index(False)
                assert not any(met[limit:]), (data, i, mode)
                limits[mode].append(limit)
                deadlines[mode].append(replays[limit][mode]["first_miss"])
        for mode, maxima in limits.items():
            guaranteed = min(maxima)
            assert forecast[mode] == {
                "extra_by_period": maxima,
                "binding_deadline": deadlines[mode],
                "guaranteed_extra": guaranteed,
                "weakest_periods": [i for i, n in enumerate(maxima) if n == guaranteed],
            }, (data, mode)
    assert outcomes == {"base", "standby", "infeasible"}


def test_guaranteed_total_is_sharp_across_distributions(bench):
    plan_review, review_headroom = bench
    data = _scenario(1, [(1, 3, 1), (2, 2, 0), (2, 3, 1), (0, 1, 0)])
    plan = plan_review(data)
    forecast = review_headroom(data)
    for mode, safe in (("committed", 2), ("surge", 3)):
        assert forecast[mode]["guaranteed_extra"] == safe
        # Enumerate every nonnegative allocation, including gaps and delayed starts.
        for total in range(1, safe + 2):
            split_outcomes = set()
            for a in range(total + 1):
                for b in range(total - a + 1):
                    counts = [a, b, total - a - b]
                    met = _check_replay(data, plan, counts)[mode]["met"]
                    if total <= safe:
                        assert met, (mode, counts)
                    elif max(counts) < total:
                        split_outcomes.add(met)
            # One above the guarantee, even genuinely split bursts can go either way.
            if total == safe + 1:
                assert split_outcomes == {True, False}

    for invalid in ([0, 0, 0], [2, -1, 1], [1, 0, 10_000_000_000_000]):
        with pytest.raises(ValueError):
            review_burst(data, plan, _burst(invalid))


def test_full_horizon_limits_do_not_clip_large_bursts(bench):
    plan_review, review_headroom = bench
    unit = 1_000_000_000
    data = _scenario(3659, [(1, unit, unit)] + [(0, unit, unit)] * 3659)
    plan = plan_review(data)
    forecast = review_headroom(data)
    for mode, slots in (("committed", 3660 * unit), ("surge", 7320 * unit)):
        assert forecast[mode] == {
            "extra_by_period": [slots - 1], "binding_deadline": [3659],
            "guaranteed_extra": slots - 1, "weakest_periods": [0],
        }
        assert review_burst(data, plan, _burst([slots - 1]))[mode]["met"] is True
        assert review_burst(data, plan, _burst([slots]))[mode] == {
            "met": False, "first_miss": 3659, "due_shortfall": 1,
            "peak_open": slots + 1 - slots // 3660, "open_at_end": 1,
        }


def test_pinned_headroom_and_burst_cli_roundtrip(bench, tmp_path, capsysbinary):
    from lurebench import cli as bench_cli

    plan_review, review_headroom = bench
    data = _scenario(1, [(2, 2, 0), (2, 2, 0), (0, 1, 2)])
    scenario = tmp_path.resolve() / "scenario.json"
    report = tmp_path.resolve() / "plan.json"
    extra = tmp_path.resolve() / "extra.json"
    for path in (scenario, report, extra):
        path.touch(mode=0o600)
    raw = json.dumps(data, indent=2).encode()
    scenario.write_bytes(raw)
    pin = sha256(raw).hexdigest()
    args = [str(scenario), "--expected-sha256", pin]

    assert bench_cli.main(["plan-review", *args]) == 0
    payload, err = capsysbinary.readouterr()
    assert not err
    plan = plan_review(data)
    assert json.loads(payload) == {**plan, "scenario_sha256": pin}
    report.write_bytes(payload)  # Preserve the producer's exact bytes, including the newline.

    assert bench_cli.main(["review-headroom", *args]) == 0
    out, err = capsysbinary.readouterr()
    assert not err
    forecast = json.loads(out)
    assert forecast == {**review_headroom(data), "scenario_sha256": pin}
    assert forecast["committed"] == {
        "extra_by_period": [1, 1], "binding_deadline": [2, 2],
        "guaranteed_extra": 1, "weakest_periods": [0, 1],
    }
    assert forecast["surge"] == {
        "extra_by_period": [2, 3], "binding_deadline": [1, 2],
        "guaranteed_extra": 2, "weakest_periods": [0],
    }

    counts = [1, 1]
    burst = json.dumps(_burst(counts), indent=2).encode()
    extra.write_bytes(burst)
    assert cli.main([
        "review-burst", str(scenario), str(report), str(extra),
        "--expected-scenario-sha256", pin,
        "--expected-plan-sha256", sha256(payload).hexdigest(),
        "--expected-extra-sha256", sha256(burst).hexdigest(),
    ]) == 0
    out, err = capsysbinary.readouterr()
    assert not err
    replay = json.loads(out)
    assert replay == _check_replay(data, plan, counts)
    assert replay["committed"]["first_miss"] == 2
    assert replay["committed"]["due_shortfall"] == 1
    assert replay["surge"]["met"] is True
