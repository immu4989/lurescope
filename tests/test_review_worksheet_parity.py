"""Check the actual offline reservation core with and without a paired LureBench."""

import json
import random
import shutil
import subprocess
from itertools import accumulate, pairwise, product
from pathlib import Path

import pytest

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node is optional outside browser CI")
WORKSHEET = Path(__file__).resolve().parents[1] / "lurescope/static/review.html"
UNIT = 1_000_000_000


def _coverage(rows, within, reserved):
    """Minimum slack over every window, breaking ties by earliest deadline."""
    arrivals = list(accumulate((a for a, _, _ in rows), initial=0))
    slots = [b + z for (_, b, _), z in zip(rows, reserved, strict=True)]
    capacity = list(accumulate(slots, initial=0))
    return min(
        (capacity[e + 1] - capacity[i] - (arrivals[e + 1 - within] - arrivals[i]), e)
        for e in range(within, len(rows))
        for i in range(e + 1 - within)
    )


def _cases():
    example = [(2, 2, 0), (2, 2, 2), (0, 0, 0)]
    yield example, 1, 2
    yield example, 1, 3
    yield [(1, 1, 2), (0, 0, 2), (0, 0, 2)], 0, 2  # Pay even for unused slots.
    yield [(3, 1, 1), (3, 3, 0), (0, 2, 0), (0, 2, 0)], 1, 1  # Early backlog.
    yield [(1, 10, 0), (0, 2, 0), (0, 1, 0), (0, 1, 7), (0, 2, 0)], 2, 0

    rng = random.Random(4989)
    for _ in range(128):
        n = rng.randint(1, 6)
        within = rng.randrange(n)
        counts = [rng.randrange(4) for _ in range(n - within)]
        counts[rng.randrange(len(counts))] += 1
        rows = [(a, rng.randrange(4), rng.randrange(3)) for a in counts + [0] * within]
        for extra in (0, 1, 3):
            yield rows, within, extra

    # Random partitions of the maximum arrival total. Straddle the exact limit
    # of fully staffed slots, including deadlines well inside a full horizon.
    for within in (0, 1, 6, 30, 177, 364, 365):
        cuts = sorted(rng.sample(range(1, UNIT), 365 - within))
        counts = [b - a for a, b in pairwise([0, *cuts, UNIT])]
        rows = [(a, rng.randint(0, UNIT), rng.randint(a, UNIT)) for a in counts + [0] * within]
        limit, _ = _coverage(rows, within, [s for _, _, s in rows])
        for extra in (limit // 2, limit, limit + 1):
            yield rows, within, extra

    yield [(UNIT, UNIT, UNIT)] + [(0, 0, UNIT)] * 365, 0, UNIT
    full = [(UNIT, UNIT, UNIT)] + [(0, UNIT, UNIT)] * 365
    for extra in (0, 731 * UNIT, 731 * UNIT + 1, 10**13):
        yield full, 365, extra


@pytest.fixture(scope="module")
def worksheet_batch():
    cases = list(_cases())
    inputs = []
    for index, (rows, within, extra) in enumerate(cases):
        delimiter, newline = ("\t", "\r\n") if index % 2 else (",", "\n")
        lines = [delimiter.join(map(str, row)) for row in rows]
        inputs.append([newline.join(lines), str(within), str(extra)])

    script = r"""
const fs = require("node:fs");
const vm = require("node:vm");
const html = fs.readFileSync(process.argv[1], "utf8");
const source = html.split('<script id="reviewCore">')[1].split("</script>")[0];
const context = vm.createContext({});
vm.runInContext(source, context, {filename: "review.html#reviewCore"});
const inputs = JSON.parse(fs.readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify(inputs.map(args => context.reviewReserve(...args))));
"""
    completed = subprocess.run(
        [NODE, "-e", script, str(WORKSHEET)], input=json.dumps(inputs),
        stdout=subprocess.PIPE, text=True, check=True, timeout=30,
    )
    return list(zip(cases, json.loads(completed.stdout), strict=True))


def _check_shortage(rows, within, extra, result):
    for key in ("minimum_reserved", "reserved", "guaranteed_extra", "first_binding_deadline"):
        assert result[key] is None
    witness = result["bottleneck"]
    assert all(type(value) is int for value in witness.values())
    i, e = witness["start"], witness["end"]
    assert 0 <= i <= e - within and e < len(rows)
    required = extra + sum(a for a, _, _ in rows[i:e + 1 - within])
    available = sum(b + s for _, b, s in rows[i:e + 1])
    assert required > available
    assert witness == {
        "start": i, "end": e, "required": required, "available": available,
        "shortfall": required - available,
    }


def test_worksheet_checks_every_window_or_proves_shortage(worksheet_batch):
    for (rows, within, extra), result in worksheet_batch:
        expected = {
            "periods": len(rows), "within": within, "extra": extra,
            "arrived": sum(a for a, _, _ in rows),
        }
        for key, value in expected.items():
            assert type(result[key]) is int and result[key] == value, expected
        assert type(result["feasible"]) is bool
        assert "lower_bound" not in result
        if not result["feasible"]:
            _check_shortage(rows, within, extra, result)
            continue

        assert result["bottleneck"] is None
        reserved = result["reserved"]
        assert type(reserved) is list and len(reserved) == len(rows)
        for (_, _, standby), z in zip(rows, reserved, strict=True):
            assert type(z) is int and 0 <= z <= standby
        assert type(result["minimum_reserved"]) is int
        assert result["minimum_reserved"] == sum(reserved)
        guaranteed, first = _coverage(rows, within, reserved)
        assert guaranteed >= extra, expected
        assert type(result["guaranteed_extra"]) is int
        assert type(result["first_binding_deadline"]) is int
        assert (result["guaranteed_extra"], result["first_binding_deadline"]) == (guaranteed, first)


def test_small_optima_by_enumerating_fixed_bookings(worksheet_batch):
    for (rows, within, extra), result in worksheet_batch:
        if len(rows) > 6:
            continue
        bookings = product(*(range(s + 1) for _, _, s in rows))
        costs = (sum(z) for z in bookings if _coverage(rows, within, z)[0] >= extra)
        minimum = min(costs, default=None)
        assert result["feasible"] is (minimum is not None), (rows, within, extra)
        assert result["minimum_reserved"] == minimum, (rows, within, extra)


def test_full_horizon_cost_is_forced_by_disjoint_charges(worksheet_batch):
    for (rows, within, extra), result in worksheet_batch:
        if len(rows) != 366 or not result["feasible"]:
            continue
        arrivals = list(accumulate((a for a, _, _ in rows), initial=0))
        base = list(accumulate((b for _, b, _ in rows), initial=0))
        # bound[i] is an unavoidable cost strictly before i. For each start i,
        # shrink the paid interval from the right, granting every removed
        # standby slot for free. Only disjoint paid intervals can be added.
        bound = [0] * (len(rows) + 1)
        for i in range(len(rows)):
            bound[i + 1] = max(bound[i + 1], bound[i])
            charge = 0
            for t in range(len(rows) - 1, i - 1, -1):
                if t >= i + within:
                    due = arrivals[t + 1 - within] - arrivals[i] + extra
                    charge = max(charge, due - (base[t + 1] - base[i]))
                bound[t + 1] = max(bound[t + 1], bound[i] + charge)
                charge -= rows[t][2]
        assert result["minimum_reserved"] == bound[-1], (within, extra)


def test_worksheet_matches_paired_lurebench(worksheet_batch):
    bench = pytest.importorskip("lurebench.review_reserve")
    for (rows, within, extra), result in worksheet_batch:
        data = {
            "schema": "lure-review-capacity-v1", "within": within,
            "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in rows],
        }
        plan = bench.reserve_review(data, extra)
        # Optimal bookings, binding deadlines and true deficit witnesses can differ.
        assert result["feasible"] is plan["feasible"], (data, extra)
        assert result["minimum_reserved"] == plan["minimum_reserved"], (data, extra)
