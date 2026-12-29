"""Replay synthetic cents-first reviews using only Scope's anonymous transitions."""

import json
import random
from collections import defaultdict
from hashlib import sha256
from itertools import product

import pytest

from lurescope.payment_exposure import payment_exposure
from lurescope.payment_followup import payment_followup
from lurescope.payment_review import review_list

FIELDS = ("baseline", "candidate", "label")
DECISIONS = ("referred", "not_referred", "unknown")
LABELS = ("fraud", "benign", "unresolved")
STATES = tuple(product(DECISIONS, DECISIONS, LABELS))
WIDE = ("unknown", "unknown", "unresolved")
NARROW = ("referred", "not_referred", "unresolved")
MAX_CENTS = 100_000_000_000


@pytest.fixture(scope="module")
def bench():
    return pytest.importorskip("lurebench.payment_followup").payment_followup


def _encode(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _state(triple):
    return dict(zip(FIELDS, triple, strict=True))


def _replay(bench, rows, budget):
    # Propose a result for every ID, but apply it only if the private list chose it.
    payments = [
        {"id": f"{i:032x}", "usd_cents": cents, **_state(old)}
        for i, (cents, old, _) in enumerate(rows)
    ]
    before = {"schema": "lurescope-payment-register-v1", "payments": payments[::-1]}
    pin = sha256(_encode(before)).hexdigest()
    worklist = review_list(before, budget, pin)
    selected = set(worklist["ids"])
    groups = defaultdict(list)
    updates = []
    for payment, (cents, old, proposed) in zip(payments, rows, strict=True):
        chosen = payment["id"] in selected
        new = proposed if chosen else old
        updates.append({**payment, **_state(new)})
        groups[old, new, chosen].append(cents)
    after = {**before, "payments": updates}

    changes, report = payment_followup(before, worklist, after, pin)
    payload = _encode(changes)
    assert len(payload) <= 64 * 1024
    assert payload == _encode({
        "schema": "lure-payment-changes-v1",
        "budget": budget,
        "changes": [
            {
                "before": _state(old), "after": _state(new), "selected": chosen,
                "payments": len(amounts), "usd_cents": sum(amounts),
            }
            for (old, new, chosen), amounts in sorted(groups.items())
        ],
    })
    for side, register in (("before", before), ("after", after)):
        cells, exposure = payment_exposure(register)
        assert report[f"{side}_cells_sha256"] == sha256(_encode(cells)).hexdigest()
        assert report[side] == exposure["change"]["missed_fraud"]

    replay = json.loads(payload)
    assert _encode(bench(replay)) == _encode(report)
    random.Random(718).shuffle(replay["changes"])
    assert _encode(bench(replay)) == _encode(report)
    return report


def test_same_before_cells_choose_different_count_and_value_gains(bench):
    def run(first, second):
        return _replay(bench, [
            (first, NARROW, ("referred", "not_referred", "fraud")),
            (second, NARROW, NARROW),
            (6, WIDE, ("unknown", "unknown", "benign")),
            (6, WIDE, WIDE),
        ], 1)

    # All four offer 12 cents. Width wins first, then the lower ID. Learning
    # only "benign" leaves both decisions missing but removes both count steps.
    tied = run(12, 12)
    assert tied["partial"] == 1
    assert tied["planned_reduction"] == tied["observed_reduction"] == {
        "payments": 2, "usd_cents": 12,
    }

    # Moving 11 cents within one cell makes a single count step worth more.
    skewed = run(23, 1)
    assert skewed["before_cells_sha256"] == tied["before_cells_sha256"]
    assert skewed["completed"] == 1
    assert skewed["planned_reduction"] == skewed["observed_reduction"] == {
        "payments": 1, "usd_cents": 23,
    }


def test_spare_capacity_does_not_select_uninformative_gaps(bench):
    report = _replay(bench, [
        (MAX_CENTS, ("unknown", "unknown", "benign"), ("referred", "referred", "benign")),
        (1, ("not_referred", "not_referred", "unresolved"),
         ("not_referred", "not_referred", "fraud")),
    ], 10_000)
    assert report["selected"] == report["unchanged"] == 0
    assert report["before_cells_sha256"] == report["after_cells_sha256"]


@pytest.mark.parametrize("budget, completed, partial, unchanged, removed", [
    (0, 0, 0, 0, 0),
    (1, 0, 1, 0, 0),
    (9_999, 2_000, 6_000, 1_999, 10_000),
    (10_000, 2_000, 6_000, 2_000, 10_000),
])
def test_ties_across_the_cutoff(bench, budget, completed, partial, unchanged, removed):
    # Each block includes three partial reviews removing zero, one and two
    # steps, a complete review and an unchanged payment. At K=9999 the last
    # unchanged payment shares both states with selected unchanged payments.
    outcomes = [
        ("unknown", "unknown", "fraud"),
        ("unknown", "referred", "unresolved"),
        ("unknown", "unknown", "benign"),
        ("not_referred", "referred", "fraud"),
        WIDE,
    ]
    rows = [(MAX_CENTS, WIDE, end) for end in outcomes]
    if budget > len(rows):
        rows *= 2_000
    report = _replay(bench, rows, budget)
    assert report["selected"] == budget
    assert report["completed"] == completed
    assert report["partial"] == partial
    assert report["unchanged"] == unchanged
    assert report["planned_reduction"] == {
        "payments": 2 * budget, "usd_cents": 2 * budget * MAX_CENTS,
    }
    assert report["observed_reduction"] == {
        "payments": removed, "usd_cents": removed * MAX_CENTS,
    }


def test_seeded_mixed_registers_with_skewed_and_tied_values(bench):
    rng = random.Random(30917)
    for size in (1, 13, 127, 1_024, 10_000):
        rows = []
        for old in rng.choices(STATES, k=size):
            cents = rng.choice((
                1, 2, MAX_CENTS // 2, MAX_CENTS, MAX_CENTS - rng.randrange(10),
                rng.randint(1, MAX_CENTS),
            ))
            # Draw each missing field independently, including leaving it open.
            proposed = tuple(
                rng.choice(options) if value == options[-1] else value
                for value, options in zip(old, (DECISIONS, DECISIONS, LABELS), strict=True)
            )
            rows.append((cents, old, proposed))
        for budget in (0, rng.randint(1, max(1, size // 2)), 10_000):
            report = _replay(bench, rows, budget)
            assert report["total"] == size
            assert report["selected"] == sum(
                report[key] for key in ("completed", "partial", "unchanged")
            )
            if budget == 10_000:
                for unit, bounds in report["before"].items():
                    assert report["planned_reduction"][unit] == bounds["high"] - bounds["low"]
