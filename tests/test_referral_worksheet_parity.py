"""Compare the standalone worksheet with local arithmetic and optional paired LureBench."""

import json
import random
import shutil
import subprocess
from itertools import product
from pathlib import Path

import pytest

from lurescope.routing_ranges import project
from lurescope.unrouted_inspection import _endpoint

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node is optional outside browser CI")
WORKSHEET = Path(__file__).resolve().parents[1] / "lurescope/static/referrals.html"
FIELDS = (
    "population", "sample", "confirmed", "unresolved",
    "routed_fraud", "routed_benign", "routed_unresolved", "confidence_bps",
)


def _rows():
    yield 900, 50, 0, 0, 18, 72, 10, 9500
    # Every small sample partition, including censuses and undefined rate endpoints.
    routes = [(0, 0, 0), (1, 0, 0), (0, 1, 0), (0, 0, 1), (2, 3, 4)]
    scenarios = list(product(routes, (1, 5000, 9500, 9999)))
    for n in range(1, 6):
        for sample in range(1, n + 1):
            for possible in range(sample + 1):
                for confirmed in range(possible + 1):
                    for routed, confidence in scenarios:
                        yield n, sample, confirmed, possible - confirmed, *routed, confidence

    # Exact lower-tail ties (1/20 and 1/5) and their one-basis-point neighbors.
    for offset in (-1, 0, 1):
        yield 6, 3, 0, 0, 0, 1, 1, 9500 + offset
        yield 6, 3, 0, 1, 1, 0, 1, 8000 + offset

    yield 1000, 1, 0, 0, 0, 0, 1000, 9999
    yield 1000, 500, 123, 127, 333, 444, 223, 9500
    yield 1000, 999, 998, 0, 0, 1000, 0, 1
    yield 1000, 1000, 1000, 0, 1000, 0, 0, 9999
    rng = random.Random(4989)
    for _ in range(64):
        n = rng.randint(6, 1000)
        sample = rng.randint(1, n)
        confirmed = rng.randint(0, sample)
        unresolved = rng.randint(0, sample - confirmed)
        fraud, decided, total = sorted(rng.choices(range(1001), k=3))
        routed = fraud, decided - fraud, total - decided
        yield n, sample, confirmed, unresolved, *routed, rng.randint(1, 9999)


@pytest.fixture(scope="module")
def worksheet_batch():
    cases = [dict(zip(FIELDS, row, strict=True)) for row in _rows()]
    # Execute only the checked-in scripts. Parse stdin in their realm so ordinary
    # objects have the same prototype as inputs created by the worksheet UI.
    script = r"""
const fs = require("node:fs");
const vm = require("node:vm");
const html = fs.readFileSync(process.argv[1], "utf8");
const nodes = new Map();
const document = {getElementById(id) {
    if (!nodes.has(id)) nodes.set(id, {
        value: "", textContent: "", hidden: id === "results", addEventListener() {}, focus() {}
    });
    return nodes.get(id);
}};
const context = vm.createContext({document, batch: fs.readFileSync(0, "utf8")});
for (const id of ["referralCore", "referralUI"]) {
    const source = html.split('<script id="' + id + '">')[1].split("</script>")[0];
    vm.runInContext(source, context, {filename: id});
}
process.stdout.write(vm.runInContext(
    "JSON.stringify(JSON.parse(batch).map(input => routingBounds(input)))", context
));
"""
    completed = subprocess.run(
        [NODE, "-e", script, str(WORKSHEET)], input=json.dumps(cases),
        stdout=subprocess.PIPE, text=True, check=True, timeout=30,
    )
    return list(zip(cases, json.loads(completed.stdout), strict=True))


def _local_projection(*, population, sample, confirmed, unresolved, routed_fraud,
                      routed_benign, routed_unresolved, confidence_bps):
    possible = confirmed + unresolved
    upper = _endpoint(population, sample, possible, confidence_bps, low=possible)
    bound = {
        "schema": "lurebench-finite-audit-v1", "population": population, "sample": sample,
        "confirmed": confirmed, "unresolved": unresolved, "possible": possible,
        "cleared": sample - possible, "confidence_bps": confidence_bps, "upper_total": upper,
        "upper_fraction": {"numerator": upper, "denominator": population},
    }
    return project(bound, {
        "fraud": routed_fraud, "benign": routed_benign,
        "uncertain": routed_unresolved, "missing": 0,
    })


def _check_batch(batch, oracle):
    for case, actual in batch:
        expected = oracle(**case)
        # Python equality alone would accept an integer in place of a boolean.
        assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True), case


def test_worksheet_matches_local_projection(worksheet_batch):
    _check_batch(worksheet_batch, _local_projection)


def test_worksheet_matches_paired_lurebench(worksheet_batch):
    producer = pytest.importorskip("lurebench.routing_bounds")
    _check_batch(worksheet_batch, producer.routing_bounds)
