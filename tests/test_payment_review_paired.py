"""Compare private review optima with the bounds after payment aggregation."""

import random
from itertools import product

import pytest

from lurescope.payment_exposure import payment_exposure
from lurescope.payment_review import payment_review

DECISIONS = ("referred", "not_referred", "unknown")
TRIPLES = tuple(product(DECISIONS, DECISIONS, ("fraud", "benign", "unresolved")))
MAX_CENTS = 100_000_000_000


@pytest.fixture(scope="module")
def bench():
    return pytest.importorskip("lurebench.payment_review").payment_review


def _register(rows):
    return {
        "schema": "lurescope-payment-register-v1",
        "payments": [
            {"id": f"{i:032x}", "baseline": b, "candidate": c, "label": label, "usd_cents": cents}
            for i, (b, c, label, cents) in enumerate(rows)
        ],
    }


def test_same_cells_change_which_review_wins_on_cents(bench):
    def split(doubles, singles):
        return _register([
            *(("unknown", "unknown", "unresolved", cents) for cents in doubles),
            *(("referred", "not_referred", "unresolved", cents) for cents in singles),
            ("not_referred", "not_referred", "unresolved", MAX_CENTS),
        ])

    balanced = split([4, 3], [6, 5, 5])
    concentrated = split([6, 1], [14, 1, 1])
    cells, _ = payment_exposure(balanced)
    assert payment_exposure(concentrated)[0] == cells

    # At K=1 the 14-cent row wins on cents but removes only one count step.
    # Balancing changes the winner to a width-two row. Count always takes
    # both width-two rows first; the expensive unresolved agreement never helps.
    for k in range(6):
        count = [0, 2, 4, 5, 6, 7][k]
        low = [0, 8, 14, 20, 25, 30][k]
        high = [0, 14, 26, 28, 29, 30][k]
        for report, basis, least, most in (
            (bench(cells, k), "cells", low, high),
            (payment_review(balanced, k), "register", low, low),
            (payment_review(concentrated, k), "register", high, high),
        ):
            assert report == {
                "schema": "lure-payment-review-v1",
                "basis": basis,
                "budget": k,
                "informative": 5,
                "selected": k,
                "initial_width": {"payments": 7, "usd_cents": 30},
                "best_reduction": {
                    "payments": {"low": count, "high": count},
                    "usd_cents": {"low": least, "high": most},
                },
                "remaining_width": {
                    "payments": {"low": 7 - count, "high": 7 - count},
                    "usd_cents": {"low": 30 - most, "high": 30 - least},
                },
            }


def _witness(cells, *, concentrate):
    rows = []
    for cell in cells["cells"]:
        total = cell["usd_cents"]
        for left in range(cell["payments"], 0, -1):
            # Leave at least one cent per later row, or share the remainder evenly.
            cents = min(MAX_CENTS, total - left + 1) if concentrate else total // left
            rows.append((cell["baseline"], cell["candidate"], cell["label"], cents))
            total -= cents
    register = _register(rows)
    assert payment_exposure(register)[0] == cells
    return register


@pytest.mark.parametrize("singletons", [True, False], ids=["singletons", "merged"])
def test_seeded_register_nested_between_attainable_endpoints(bench, singletons):
    rng = random.Random(84361)
    for size in range(1, len(TRIPLES) + 1):
        triples = rng.sample(TRIPLES, size)
        if not singletons:
            triples.extend(rng.choices(triples, k=2 * size))
        rows = [
            (*triple, rng.choice((1, MAX_CENTS, rng.randint(2, MAX_CENTS - 1))))
            for triple in triples
        ]
        rng.shuffle(rows)
        register = _register(rows)
        cells, exposure = payment_exposure(register)
        balanced = _witness(cells, concentrate=False)
        concentrated = _witness(cells, concentrate=True)
        rng.shuffle(cells["cells"])
        initial = {
            unit: interval["high"] - interval["low"]
            for unit, interval in exposure["change"]["missed_fraud"].items()
        }

        # Each informative row contributes one count step, plus one more
        # exactly when both decisions are unknown and fraud is possible.
        doubles = sum(b == c == "unknown" and label != "benign" for b, c, label in triples)
        informative = initial["payments"] - doubles
        for k in (*range(informative + 1), 10_000):
            public = bench(cells, k)
            private = payment_review(register, k)
            worst = payment_review(balanced, k)
            best = payment_review(concentrated, k)
            selected = min(k, informative)
            gain = selected + min(k, doubles)
            for report in (public, private, worst, best):
                assert report["initial_width"] == initial
                assert report["informative"] == informative
                assert report["selected"] == selected
                assert report["best_reduction"]["payments"] == {"low": gain, "high": gain}
                left = initial["payments"] - gain
                assert report["remaining_width"]["payments"] == {"low": left, "high": left}
                cents = report["best_reduction"]["usd_cents"]
                assert report["remaining_width"]["usd_cents"] == {
                    "low": initial["usd_cents"] - cents["high"],
                    "high": initial["usd_cents"] - cents["low"],
                }
            for metric, lower, upper in (
                ("best_reduction", worst, best),
                ("remaining_width", best, worst),
            ):
                outer = public[metric]["usd_cents"]
                inner = private[metric]["usd_cents"]
                assert outer["low"] <= inner["low"] == inner["high"] <= outer["high"]
                assert lower[metric]["usd_cents"] == dict.fromkeys(("low", "high"), outer["low"])
                assert upper[metric]["usd_cents"] == dict.fromkeys(("low", "high"), outer["high"])
            if singletons:
                assert public == {**private, "basis": "cells"}
