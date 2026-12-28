"""Compare missed-fraud face value changes before and after cell aggregation."""

import random
from itertools import product

import pytest

from lurescope.payment_exposure import payment_exposure
from lurescope.payment_tradeoff import payment_tradeoff

DECISIONS = ("referred", "not_referred", "unknown")
TRIPLES = tuple(product(DECISIONS, DECISIONS, ("fraud", "benign", "unresolved")))
MAX_CENTS = 100_000_000_000
FLAGS = (
    "fewer_misses_more_value_possible",
    "more_misses_less_value_possible",
    "same_misses_different_value_possible",
)


@pytest.fixture(scope="module")
def bench():
    return pytest.importorskip("lurebench.payment_tradeoff").payment_tradeoff


def _register(rows):
    return {
        "schema": "lurescope-payment-register-v1",
        "payments": [
            {"id": f"{i:032x}", "baseline": b, "candidate": c, "label": label, "usd_cents": cents}
            for i, (b, c, label, cents) in enumerate(rows)
        ],
    }


def test_one_cell_hides_both_sign_reversals(bench):
    def register(amounts):
        return _register([("unknown", "unknown", "fraud", cents) for cents in amounts])

    equal = register([5, 5, 5])
    skewed = register([1, 1, 13])
    cells, _ = payment_exposure(equal)
    assert cells == payment_exposure(skewed)[0]

    # Equal amounts force 5*K cents. The cell retains only 3 payments and 15 cents,
    # so one payment can be as large as 13. At K=0 swap a 13-cent miss for a
    # 1-cent miss (or vice versa). At K=1, adding two 1-cent misses and removing
    # the 13-cent miss gives -11; adding just the 13-cent miss gives +13.
    # Reversing the policies negates both changes. The skewed split attains
    # every endpoint, even though the equal split admits none of the three flags.
    for k, low, high in [(-1, -13, 11), (0, -12, 12), (1, -11, 13), (4, None, None)]:
        expected = {
            "schema": "lure-payment-tradeoff-v1",
            "basis": "register",
            "missed_change": k,
            "feasible": low is not None,
            "usd_cents": None if low is None else {"low": low, "high": high},
            **dict.fromkeys(FLAGS, True),
        }
        assert bench(cells, k) == {**expected, "basis": "cells"}
        assert payment_tradeoff(skewed, k) == expected
        assert payment_tradeoff(equal, k) == {
            **expected,
            "usd_cents": None if low is None else {"low": 5 * k, "high": 5 * k},
            **dict.fromkeys(FLAGS, False),
        }


def _profile(tradeoff, data, size, counts):
    # Each payment's possible count changes form an integer interval, so every
    # count between the unconditional exposure endpoints must be feasible.
    reports = {k: tradeoff(data, k) for k in range(-size - 1, size + 2)}
    feasible = {}
    for k, report in reports.items():
        assert report["missed_change"] == k
        assert report["feasible"] is (counts["low"] <= k <= counts["high"])
        if report["feasible"]:
            feasible[k] = report["usd_cents"]
        else:
            assert report["usd_cents"] is None

    # A witness must use the value bound at the same count. Even an infeasible
    # query must report these global possibilities.
    flags = (
        any(k < 0 and v["high"] > 0 for k, v in feasible.items()),
        any(k > 0 and v["low"] < 0 for k, v in feasible.items()),
        any(k == 0 and (v["low"] < 0 or v["high"] > 0) for k, v in feasible.items()),
    )
    for report in reports.values():
        for key, possible in zip(FLAGS, flags, strict=True):
            assert report[key] is possible
    return reports


@pytest.mark.parametrize("singletons", [True, False], ids=["singletons", "merged"])
def test_seeded_cell_bounds_enclose_register(bench, singletons):
    rng = random.Random(75139)
    for _ in range(48):
        triples = rng.sample(TRIPLES, rng.randint(1, 6))
        if not singletons:
            triples.extend(rng.choices(triples, k=rng.randint(1, 4)))
        rows = [
            (*triple, rng.choice((1, MAX_CENTS, rng.randint(2, MAX_CENTS - 1))))
            for triple in triples
        ]
        rng.shuffle(rows)
        register = _register(rows)
        cells, exposure = payment_exposure(register)
        rng.shuffle(cells["cells"])
        counts = exposure["change"]["missed_fraud"]["payments"]
        private = _profile(payment_tradeoff, register, len(rows), counts)
        public = _profile(bench, cells, len(rows), counts)
        for k, exact in private.items():
            aggregate = public[k]
            assert exact["basis"] == "register" and aggregate["basis"] == "cells"
            if singletons:
                assert aggregate == {**exact, "basis": "cells"}, (rows, k)
            for flag in FLAGS:
                assert not exact[flag] or aggregate[flag], (rows, k, flag)
            if exact["feasible"]:
                outer, inner = aggregate["usd_cents"], exact["usd_cents"]
                assert outer["low"] <= inner["low"] <= inner["high"] <= outer["high"], (rows, k)
