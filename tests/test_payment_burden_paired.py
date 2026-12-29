"""Compare conditional benign referral changes before and after payment aggregation."""

import random
from itertools import product

import pytest

from lurescope.payment_burden import payment_burden
from lurescope.payment_exposure import payment_exposure
from lurescope.payment_tradeoff import payment_tradeoff

DECISIONS = ("referred", "not_referred", "unknown")
TRIPLES = tuple(product(DECISIONS, DECISIONS, ("fraud", "benign", "unresolved")))
MAX_CENTS = 100_000_000_000


@pytest.fixture(scope="module")
def bench():
    return pytest.importorskip("lurebench.payment_burden").payment_burden


def _register(rows):
    return {
        "schema": "lurescope-payment-register-v1",
        "payments": [
            {"id": f"{i:032x}", "baseline": b, "candidate": c, "label": label, "usd_cents": cents}
            for i, (b, c, label, cents) in enumerate(rows)
        ],
    }


def test_same_cell_hides_a_wider_benign_value_range(bench):
    def split(amounts):
        return _register([("unknown", "unknown", "unresolved", cents) for cents in amounts])

    equal, skewed = split([5, 5]), split([9, 1])
    cells, _ = payment_exposure(equal)
    assert payment_exposure(skewed)[0] == cells

    # At K=1 the 9-cent payment can be the new miss OR the added benign
    # referral, never both. The two reports optimize independently.
    assert payment_tradeoff(skewed, 1)["usd_cents"] == {"low": 1, "high": 9}
    for k in range(-3, 4):
        remaining = 2 - abs(k)
        extreme_cents = 9 if remaining == 1 else 5 * remaining
        for report, basis, cents in (
            (payment_burden(equal, k), "register", 5 * remaining),
            (payment_burden(skewed, k), "register", extreme_cents),
            (bench(cells, k), "cells", extreme_cents),
        ):
            assert report == {
                "schema": "lure-payment-burden-v1",
                "basis": basis,
                "missed_change": k,
                "feasible": remaining >= 0,
                "benign_referred": None if remaining < 0 else {
                    "payments": {"low": -remaining, "high": remaining},
                    "usd_cents": {"low": -cents, "high": cents},
                },
            }


def _extreme_register(cells):
    # Give each row as much as possible while reserving one cent per later
    # row. Within each cell at most one amount is neither 1 nor MAX_CENTS.
    rows = []
    for cell in cells["cells"]:
        total = cell["usd_cents"]
        for left in range(cell["payments"], 0, -1):
            cents = min(MAX_CENTS, total - left + 1)
            rows.append((cell["baseline"], cell["candidate"], cell["label"], cents))
            total -= cents
    register = _register(rows)
    assert payment_exposure(register)[0] == cells
    return register


def _profile(burden, tradeoff, data, change):
    counts = change["missed_fraud"]["payments"]
    reports = {}
    for k in range(counts["low"] - 1, counts["high"] + 2):
        report = burden(data, k)
        missed = tradeoff(data, k)
        assert report["basis"] == missed["basis"]
        assert report["missed_change"] == missed["missed_change"] == k
        feasible = counts["low"] <= k <= counts["high"]
        assert report["feasible"] is missed["feasible"] is feasible
        bounds = report["benign_referred"]
        if not report["feasible"]:
            assert bounds is None
            continue
        reports[k] = bounds

        # In every completion benign change = all referral change + missed
        # fraud change. Even with different optimizers, the difference of
        # like endpoints lies within the unconditional referral bounds.
        for unit, shift in change["referred"].items():
            for end in ("low", "high"):
                fraud = k if unit == "payments" else missed["usd_cents"][end]
                assert shift["low"] <= bounds[unit][end] - fraud <= shift["high"]

    # Removing the condition on K must recover both ordinary exposure ranges.
    for unit, ordinary in change["benign_referred"].items():
        assert min(b[unit]["low"] for b in reports.values()) == ordinary["low"]
        assert max(b[unit]["high"] for b in reports.values()) == ordinary["high"]
    return reports


@pytest.mark.parametrize("kind", ["singletons", "merged", "resolved"])
def test_seeded_private_bounds_and_attainable_cell_endpoints(bench, kind):
    from lurebench.payment_exposure import payment_exposure as cell_exposure
    from lurebench.payment_tradeoff import payment_tradeoff as cell_tradeoff

    rng = random.Random(47031)
    states = [t for t in TRIPLES if kind != "resolved" or t[2] != "unresolved"]
    for size in range(1, len(states) + 1):
        triples = rng.sample(states, size)
        if kind != "singletons":
            triples.extend(rng.choices(triples, k=size))
        rows = [
            (*triple, rng.choice((1, MAX_CENTS, rng.randint(2, MAX_CENTS - 1))))
            for triple in triples
        ]
        rng.shuffle(rows)
        register = _register(rows)
        cells, exposure = payment_exposure(register)
        extreme = _extreme_register(cells)
        rng.shuffle(cells["cells"])
        change = exposure["change"]
        assert cell_exposure(cells)["change"] == change
        private = _profile(payment_burden, payment_tradeoff, register, change)
        grouped = _profile(bench, cell_tradeoff, cells, change)
        for k, inner in private.items():
            outer = grouped[k]
            assert outer == payment_burden(extreme, k)["benign_referred"]
            assert outer["payments"] == inner["payments"]
            low, high = inner["usd_cents"]["low"], inner["usd_cents"]["high"]
            assert outer["usd_cents"]["low"] <= low <= high <= outer["usd_cents"]["high"]
            if kind == "singletons":
                assert outer == inner
            if kind == "resolved":
                # Fraud and benign decisions are now on disjoint payments.
                assert outer == inner == change["benign_referred"]


def test_full_cell_with_forced_amounts_at_both_target_limits(bench):
    register = _register([("unknown", "unknown", "unresolved", MAX_CENTS)] * 10_000)
    cells, _ = payment_exposure(register)
    for k in (-10_000, -1, 0, 1, 10_000):
        remaining = 10_000 - abs(k)
        private = payment_burden(register, k)
        assert bench(cells, k) == {**private, "basis": "cells"}
        assert private["benign_referred"] == {
            "payments": {"low": -remaining, "high": remaining},
            "usd_cents": {"low": -remaining * MAX_CENTS, "high": remaining * MAX_CENTS},
        }
