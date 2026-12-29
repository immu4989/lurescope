"""Exhaust whole-payment reviews and completions of small synthetic registers."""

import hashlib
import json
from copy import deepcopy
from itertools import combinations, product

import pytest

from lurescope.payment_review import payment_review, review_list

DECISIONS = ("referred", "not_referred")
LABELS = ("fraud", "benign")
STATES = (*DECISIONS, "unknown")
MAX_CENTS = 100_000_000_000


def _payment(i, cents, baseline="unknown", candidate="unknown", label="fraud"):
    return {
        "id": f"{i:032x}",
        "usd_cents": cents,
        "baseline": baseline,
        "candidate": candidate,
        "label": label,
    }


def _register(rows):
    return {"schema": "lurescope-payment-register-v1", "payments": rows}


def _completions(row):
    for baseline, candidate, label in product(
        DECISIONS if row["baseline"] == "unknown" else (row["baseline"],),
        DECISIONS if row["candidate"] == "unknown" else (row["candidate"],),
        LABELS if row["label"] == "unresolved" else (row["label"],),
    ):
        yield dict(row, baseline=baseline, candidate=candidate, label=label)


def _width(rows):
    counts, cents = [], []
    for world in product(*map(_completions, rows)):
        fraud = [row for row in world if row["label"] == "fraud"]
        old = [row["usd_cents"] for row in fraud if row["baseline"] == "not_referred"]
        new = [row["usd_cents"] for row in fraud if row["candidate"] == "not_referred"]
        counts.append(len(new) - len(old))
        cents.append(sum(new) - sum(old))
    return max(counts) - min(counts), max(cents) - min(cents)


def _after_review(rows, subset):
    # Fix the entire observed outcome, then vary only the untouched rows.
    widths = set()
    for outcome in product(*(_completions(rows[i]) for i in subset)):
        partial = rows.copy()
        for i, resolved in zip(subset, outcome, strict=True):
            partial[i] = resolved
        count, cents = _width(partial)
        assert payment_review(_register(partial), 0)["initial_width"] == {
            "payments": count,
            "usd_cents": cents,
        }
        widths.add((count, cents))
    # The endpoints may shift, but every outcome must leave the same widths.
    assert len(widths) == 1
    return widths.pop()


def _fixed(count, cents):
    return {
        "payments": {"low": count, "high": count},
        "usd_cents": {"low": cents, "high": cents},
    }


def _check_all_budgets(rows, priority):
    register = _register(rows)
    original = deepcopy(register)
    pin = hashlib.sha256(json.dumps(register).encode()).hexdigest()
    remaining = {
        frozenset(rows[i]["id"] for i in subset): _after_review(rows, subset)
        for k in range(len(rows) + 1)
        for subset in combinations(range(len(rows)), k)
    }
    count, cents = remaining[frozenset()]
    informative = sum(len(ids) == 1 and n < count for ids, (n, _) in remaining.items())
    assert len(priority) == informative
    for budget in (*range(len(rows) + 1), 10_000):
        # Minimize each residual separately: there need not be a joint optimum.
        feasible = [width for ids, width in remaining.items() if len(ids) <= budget]
        left_count = min(n for n, _ in feasible)
        left_cents = min(v for _, v in feasible)
        expected = {
            "schema": "lure-payment-review-v1",
            "basis": "register",
            "budget": budget,
            "informative": informative,
            "selected": min(budget, informative),
            "initial_width": {"payments": count, "usd_cents": cents},
            "best_reduction": _fixed(count - left_count, cents - left_cents),
            "remaining_width": _fixed(left_count, left_cents),
        }
        actual = payment_review(register, budget)
        assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)
        worklist = review_list(register, budget, pin)
        assert type(worklist["budget"]) is int
        assert worklist == {
            "schema": "lurescope-payment-review-list-v1",
            "register_sha256": pin,
            "budget": budget,
            "ids": priority[:budget],
        }
        assert remaining[frozenset(worklist["ids"])][1] == left_cents
        assert register == original


@pytest.mark.parametrize(
    "baseline,candidate,label", tuple(product(STATES, STATES, (*LABELS, "unresolved")))
)
def test_every_payment_category(baseline, candidate, label):
    row = _payment(1, 1, baseline, candidate, label)
    _check_all_budgets([row], [row["id"]] if _width([row])[0] else [])


def test_count_and_value_optima_compete_and_uninformative_rows_are_skipped():
    # For one review the largest count reduction is two, but the most valuable
    # review removes just one count of uncertainty. A forced change adds no width.
    small = _payment(2, 1)
    large = _payment(5, MAX_CENTS, "not_referred", "referred", "unresolved")
    medium = _payment(6, 7)
    rows = [
        _payment(1, MAX_CENTS, label="benign"),
        small,
        _payment(3, MAX_CENTS, "not_referred", "not_referred", "unresolved"),
        _payment(4, MAX_CENTS, "referred", "not_referred"),
        large,
        medium,
    ]
    _check_all_budgets(rows, [large["id"], medium["id"], small["id"]])


def test_private_priority_breaks_equal_value_by_width_then_id_in_either_order():
    # Three reviews remove 20 cents each. The two width-two rows come first,
    # even though the width-one row has the smallest ID and largest face value.
    narrow = _payment(1, 20, "unknown", "referred")
    later = _payment(15, 10, label="unresolved")
    earlier = _payment(10, 10)
    last = _payment(2, 19, "referred", "unknown")
    rows = [narrow, later, last, earlier]
    priority = [earlier["id"], later["id"], narrow["id"], last["id"]]
    _check_all_budgets(rows, priority)
    _check_all_budgets(rows[::-1], priority)
