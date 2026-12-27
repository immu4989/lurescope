"""Verify synthetic LureBench plans and exact CLI evidence with LureScope."""

import json
import random
from hashlib import sha256

import pytest

from lurescope import cli
from lurescope.review_schedule import verify_plan


@pytest.fixture(scope="module")
def bench():
    return pytest.importorskip("lurebench.review_plan")


def _scenario(within, rows):
    return {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in rows],
    }


def _receipt(data, minimum, shortfall):
    return {
        "schema": "lurescope-review-plan-check-v1",
        "verified": True,
        "feasible": minimum is not None,
        "arrived": sum(p["arrived"] for p in data["periods"]),
        "periods": len(data["periods"]),
        "within": data["within"],
        "minimum_added": minimum,
        "shortfall": shortfall,
    }


def test_random_histories_pass_independent_proof(bench):
    rng = random.Random(38109)
    outcomes = set()
    for _ in range(300):
        length = rng.randint(1, 80)
        within = rng.choice([0, min(2, length - 1), rng.randrange(length)])
        unit = rng.choice([1, 1_000_000])
        arrivals = [rng.randrange(9) for _ in range(length - within)]
        arrivals[rng.randrange(len(arrivals))] += 1
        data = _scenario(within, [
            (a * unit, rng.randrange(6) * unit, rng.randrange(4) * unit)
            for a in arrivals + [0] * within
        ])
        plan = bench.plan_review(data)
        result = verify_plan(data, plan)
        if plan["feasible"]:
            minimum = sum(row["added"] for row in plan["schedule"])
            outcomes.add("standby" if minimum else "base")
            assert result == _receipt(data, minimum, None)
        else:
            outcomes.add("infeasible")
            window = plan["bottleneck"]
            start, end = window["start"], window["end"]
            required = sum(a * unit for i, a in enumerate(arrivals) if start <= i <= end - within)
            available = sum(p["base"] + p["standby"] for p in data["periods"][start:end + 1])
            assert required > available
            assert result == _receipt(data, None, required - available)
    assert outcomes == {"base", "standby", "infeasible"}


@pytest.mark.parametrize("rows,minimum,shortfall", [
    pytest.param([(2, 0, 2), (2, 2, 0), (0, 0, 0)], 2, None, id="early-standby"),
    pytest.param([(0, 3, 0), (3, 1, 1), (0, 0, 0)], None, 1, id="late-shortfall"),
])
def test_pinned_cli_handoff_and_altered_evidence(
    bench, tmp_path, capsysbinary, rows, minimum, shortfall,
):
    from lurebench import cli as bench_cli

    scenario = tmp_path.resolve() / "scenario.json"
    report = tmp_path.resolve() / "plan.json"
    data = _scenario(1, rows)
    raw = json.dumps(data, indent=2).encode()
    scenario_pin = sha256(raw).hexdigest()
    scenario.touch(mode=0o600)
    scenario.write_bytes(raw)
    status = bench_cli.main(["plan-review", str(scenario), "--expected-sha256", scenario_pin])
    payload, err = capsysbinary.readouterr()
    assert status == (1 if minimum is None else 0)
    assert not err
    plan = json.loads(payload)
    assert plan == {**bench.plan_review(data), "scenario_sha256": scenario_pin}

    # Pin the producer's stdout verbatim, including its terminating newline.
    report.touch(mode=0o600)
    report.write_bytes(payload)
    plan_pin = sha256(payload).hexdigest()

    def check(source_digest, plan_digest, expected_status):
        status = cli.main([
            "verify-review-plan", str(scenario), str(report),
            "--expected-scenario-sha256", source_digest, "--expected-plan-sha256", plan_digest,
        ])
        out, err = capsysbinary.readouterr()
        assert status == expected_status
        if expected_status == 0:
            assert not err
            assert json.loads(out) == _receipt(data, minimum, shortfall)
        else:
            assert not out and err

    check(scenario_pin, plan_pin, 0)
    assert scenario.read_bytes() == raw and report.read_bytes() == payload

    # Even a fresh scenario pin cannot rebind the report to an equivalent encoding.
    scenario.write_bytes(raw + b"\n")
    check(scenario_pin, plan_pin, 2)
    check(sha256(raw + b"\n").hexdigest(), plan_pin, 2)
    scenario.write_bytes(raw)
    report.write_bytes(payload + b" ")
    check(scenario_pin, plan_pin, 2)

    # A fresh plan pin cannot make a false FIFO replay or capacity claim true.
    if minimum is not None:
        plan["schedule"][0]["open"] += 1
    else:
        plan["bottleneck"].update(available=1, shortfall=2)  # Omit the standby slot.
    altered = json.dumps(plan).encode()
    report.write_bytes(altered)
    check(scenario_pin, sha256(altered).hexdigest(), 2)
