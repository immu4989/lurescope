"""Cross-check fixed LureBench reservations and LureScope receipts on synthetic data."""

import json
import random
from hashlib import sha256
from itertools import product

import pytest

from lurescope import cli
from lurescope.review_reserve import verify_reserve

REFERENCE = [(2, 2, 0), (2, 2, 2), (0, 0, 0)]


@pytest.fixture(scope="module")
def bench():
    return pytest.importorskip("lurebench.review_reserve")


def _scenario(within, rows):
    return {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in rows],
    }


def _receipt(data, extra, minimum, guaranteed=None, first=None, shortfall=0):
    return {
        "schema": "lurescope-review-reserve-check-v1",
        "verified": True,
        "periods": len(data["periods"]),
        "within": data["within"],
        "arrived": sum(row["arrived"] for row in data["periods"]),
        "extra": extra,
        "feasible": minimum is not None,
        "minimum_reserved": minimum,
        "guaranteed_extra": guaranteed,
        "first_binding_deadline": first,
        "shortfall": shortfall,
    }


def _coverage(data, reserved):
    # Directly enumerate every demand window, independently of the FIFO verifier.
    rows, within = data["periods"], data["within"]
    slots = [row["base"] + z for row, z in zip(rows, reserved, strict=True)]
    return min(
        (sum(slots[i:e + 1]) - sum(r["arrived"] for r in rows[i:e + 1 - within]), e)
        for e in range(within, len(rows))
        for i in range(e + 1 - within)
    )


def test_seeded_fixed_bookings_against_all_windows(bench):
    rng = random.Random(53761)
    outcomes = set()
    for _ in range(120):
        periods = rng.randint(1, 6)
        within = rng.randrange(periods)
        arrivals = [rng.randrange(4) for _ in range(periods - within)]
        arrivals[rng.randrange(len(arrivals))] += 1
        data = _scenario(within, [
            (a, rng.randrange(4), rng.randrange(3)) for a in arrivals + [0] * within
        ])
        rows = data["periods"]
        bookings = product(*(range(row["standby"] + 1) for row in rows))
        coverage = {z: _coverage(data, z) for z in bookings}
        for extra in (0, 1, 2):
            safe = [z for z, (limit, _) in coverage.items() if limit >= extra]
            plan = bench.reserve_review(data, extra)
            result = verify_reserve(data, plan)
            if safe:
                minimum = min(map(sum, safe))
                reserved = tuple(plan["reserved"])
                assert reserved in safe and sum(reserved) == minimum, (data, extra)
                assert result == _receipt(data, extra, minimum, *coverage[reserved])
                outcomes.add("paid" if minimum else "base")
            else:
                witness = plan["bottleneck"]
                i, e = witness["start"], witness["end"]
                required = sum(arrivals[i:e + 1 - within]) + extra
                available = sum(r["base"] + r["standby"] for r in rows[i:e + 1])
                assert required > available
                assert result == _receipt(data, extra, None, shortfall=required - available)
                outcomes.add("infeasible")
    assert outcomes == {"base", "paid", "infeasible"}


def test_shared_reservation_covers_every_split_up_to_two(bench):
    data = _scenario(1, REFERENCE)
    plan = bench.reserve_review(data, 2)
    assert plan["reserved"] == [0, 2, 0]
    assert verify_reserve(data, plan) == _receipt(data, 2, 2, 2, 2)
    # Replay the same bookings from period zero, even for a delayed or absent burst.
    for early in range(3):
        for late in range(3 - early):
            pending = []
            for t, row in enumerate(data["periods"]):
                count = row["arrived"] + (early, late, 0)[t]
                pending.extend([t + 1] * count)
                del pending[:row["base"] + plan["reserved"][t]]
                assert not pending or pending[0] > t, (early, late)
            assert not pending

    impossible = bench.reserve_review(data, 3)
    assert verify_reserve(data, impossible) == _receipt(data, 3, None, shortfall=1)


def test_overlapping_windows_and_tied_deadlines(bench):
    # Each two-period window needs two slots, including the shared middle slot.
    data = _scenario(1, [(1, 1, 1), (1, 0, 1), (0, 1, 1)])
    plan = bench.reserve_review(data, 2)
    assert plan["reserved"] == [1, 1, 1]
    assert verify_reserve(data, plan) == _receipt(data, 2, 3, 2, 1)
    # Only the paid intervals must be disjoint. Double-charging the middle
    # slot instead gives the same total below, but is not a valid certificate.
    with pytest.raises(ValueError):
        verify_reserve(data, {**plan, "lower_bound": [[0, 1, 1], [1, 1, 2]]})


def test_full_horizon_and_maximum_extra(bench):
    unit = 1_000_000_000
    # Even empty periods need paid slots when extras could arrive that day.
    data = _scenario(0, [(unit, unit, unit)] + [(0, 0, unit)] * 3659)
    plan = bench.reserve_review(data, unit)
    assert plan["reserved"] == [unit] * 3660
    assert verify_reserve(data, plan) == _receipt(data, unit, 3660 * unit, unit, 0)

    data = _scenario(3659, [(unit, unit, unit)] + [(0, unit, unit)] * 3659)
    extra = 10**13
    plan = bench.reserve_review(data, extra)
    assert verify_reserve(data, plan) == _receipt(
        data, extra, None, shortfall=extra + unit - 2 * 3660 * unit,
    )


def test_pinned_reservation_cli_roundtrip(bench, tmp_path, capsysbinary):
    from lurebench import cli as bench_cli

    data = _scenario(1, REFERENCE)
    scenario = tmp_path.resolve() / "scenario.json"
    report = tmp_path.resolve() / "plan.json"
    raw = json.dumps(data, indent=2).encode()
    pin = sha256(raw).hexdigest()
    scenario.touch(mode=0o600)
    scenario.write_bytes(raw)
    assert bench_cli.main([
        "reserve-review", str(scenario), "--extra", "002", "--expected-sha256", pin,
    ]) == 0
    payload, err = capsysbinary.readouterr()
    assert not err
    plan = bench.reserve_review(data, 2)
    assert json.loads(payload) == {**plan, "scenario_sha256": pin}

    # Preserve and pin the exact producer bytes, including the newline.
    report.touch(mode=0o600)
    report.write_bytes(payload)
    args = [
        "verify-review-reserve", str(scenario), str(report),
        "--expected-scenario-sha256", pin, "--expected-plan-sha256", sha256(payload).hexdigest(),
    ]
    assert cli.main([*args, "--extra", "02"]) == 0
    out, err = capsysbinary.readouterr()
    assert not err
    # Deadline slacks are 4 and 2, so only deadline 2 binds.
    expected = _receipt(data, 2, 2, 2, 2)
    assert out == (json.dumps(expected, sort_keys=True, separators=(",", ":")) + "\n").encode()

    # Both hashes still match, but the independent reservation target does not.
    assert cli.main([*args, "--extra", "3"]) == 2
    out, err = capsysbinary.readouterr()
    assert not out and err
