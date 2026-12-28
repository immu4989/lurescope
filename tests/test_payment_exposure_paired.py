"""Compare synthetic private payments with the same frame reduced to anonymous cells."""

import json
import random
from collections import defaultdict
from hashlib import sha256
from itertools import product

import pytest

from lurescope import cli
from lurescope.payment_exposure import payment_exposure

DECISIONS = ("referred", "not_referred", "unknown")
LABELS = ("fraud", "benign", "unresolved")
TRIPLES = tuple(product(DECISIONS, DECISIONS, LABELS))
MAX_CENTS = 100_000_000_000


@pytest.fixture(scope="module")
def bench():
    return pytest.importorskip("lurebench.payment_exposure").payment_exposure


def _register(rows):
    return {
        "schema": "lurescope-payment-register-v1",
        "payments": [
            {"id": f"{i:032x}", "baseline": b, "candidate": c, "label": label, "usd_cents": cents}
            for i, (b, c, label, cents) in enumerate(rows)
        ],
    }


def _encode(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _amount(rows):
    return {"payments": len(rows), "usd_cents": sum(row[3] for row in rows)}


def _cells(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[row[:3]].append(row)
    return {
        "schema": "lure-payment-cells-v1",
        "cells": [
            {"baseline": b, "candidate": c, "label": label, **_amount(group)}
            for (b, c, label), group in sorted(groups.items())
        ],
    }


def _score(world):
    def policy(index):
        referred = [row for row in world if row[index] == "referred"]
        missed = [row for row in world if row[index] == "not_referred" and row[2] == "fraud"]
        return {
            "referred": _amount(referred),
            "missed_fraud": _amount(missed),
            "benign_referred": _amount([row for row in referred if row[2] == "benign"]),
        }

    before, after = policy(0), policy(1)
    change = {
        key: {unit: after[key][unit] - value for unit, value in amount.items()}
        for key, amount in before.items()
    }
    new = ("referred", "not_referred", "fraud")
    removed = ("not_referred", "referred", "fraud")
    return {
        "baseline": before, "candidate": after, "change": change,
        "new_misses": _amount([row for row in world if row[:3] == new]),
        "removed_misses": _amount([row for row in world if row[:3] == removed]),
    }


def _exhaustive_report(rows):
    # Complete the whole register before taking any extrema. Each payment gets
    # two independent decisions but only one label for both policies.
    choices = [
        product(
            DECISIONS[:2] if b == "unknown" else (b,),
            DECISIONS[:2] if c == "unknown" else (c,),
            LABELS[:2] if label == "unresolved" else (label,),
            (cents,),
        )
        for b, c, label, cents in rows
    ]
    scores = [_score(world) for world in product(*choices)]

    def bounds(amounts):
        return {
            unit: {"low": min(a[unit] for a in amounts), "high": max(a[unit] for a in amounts)}
            for unit in ("payments", "usd_cents")
        }

    report = {
        "schema": "lure-payment-exposure-v1",
        "total": _amount(rows),
        "incomplete": _amount([
            row for row in rows if "unknown" in row[:2] or row[2] == "unresolved"
        ]),
        "unresolved": _amount([row for row in rows if row[2] == "unresolved"]),
        "baseline_unknown": _amount([row for row in rows if row[0] == "unknown"]),
        "candidate_unknown": _amount([row for row in rows if row[1] == "unknown"]),
        "new_misses": bounds([s["new_misses"] for s in scores]),
        "removed_misses": bounds([s["removed_misses"] for s in scores]),
    }
    for group in ("baseline", "candidate", "change"):
        report[group] = {
            key: bounds([s[group][key] for s in scores]) for key in scores[0][group]
        }
    return report


def test_generated_registers_match_all_completions(bench):
    rng = random.Random(31859)
    frames = [[(*triple, 1)] for triple in TRIPLES]
    for _ in range(120):
        rows = [
            (*rng.choice(TRIPLES), rng.randint(1, MAX_CENTS)) for _ in range(rng.randint(1, 3))
        ]
        # A repeated triple need not have the same face value or completion.
        rows.append((*rows[0][:3], rng.choice((1, MAX_CENTS))))
        rng.shuffle(rows)
        frames.append(rows)

    for rows in frames:
        cells, report = payment_exposure(_register(rows))
        assert _encode(cells) == _encode(_cells(rows)), rows
        expected = _exhaustive_report(rows)
        assert _encode(report) == _encode(expected), rows
        rng.shuffle(cells["cells"])
        assert _encode(bench(cells)) == _encode(expected), rows


def test_full_mixed_register_fits_one_table(bench):
    rows = [
        (*TRIPLES[i % len(TRIPLES)], MAX_CENTS if i % 2 else 1) for i in range(10_000)
    ]
    cells, report = payment_exposure(_register(rows))
    assert len(cells["cells"]) == 27
    assert len(_encode(cells)) <= 16 * 1024
    assert cells == _cells(rows)
    assert report["total"] == {"payments": 10_000, "usd_cents": 5000 * (MAX_CENTS + 1)}
    assert _encode(bench(cells)) == _encode(report)


def test_pinned_cli_roundtrip_without_payment_ids(bench, tmp_path, capsys):
    from lurebench import cli as bench_cli

    rows = [
        ("unknown", "unknown", "unresolved", 17),
        ("referred", "not_referred", "fraud", MAX_CENTS),
        ("not_referred", "referred", "fraud", 1),
        ("referred", "not_referred", "fraud", 48),
        ("referred", "referred", "unresolved", 25),
    ]
    register = _register(rows)
    root = tmp_path.resolve()
    source, output = root / "private.json", root / "cells.json"
    raw = json.dumps(register, indent=2).encode()
    source.touch(mode=0o600)
    source.write_bytes(raw)
    args = ["payment-exposure", str(source), "--expected-sha256", sha256(raw).hexdigest()]
    expected = _exhaustive_report(rows)
    expected_bytes = _encode(_cells(rows))
    for extra in ([], ["--cells-out", str(output)]):
        assert cli.main([*args, *extra]) == 0
        out, err = capsys.readouterr()
        assert not err
        receipt = json.loads(out)
        assert receipt == {**expected, "cells_sha256": sha256(expected_bytes).hexdigest()}
        assert all(row["id"] not in out for row in register["payments"])
    payload = output.read_bytes()
    assert payload == expected_bytes
    assert all(row["id"].encode() not in payload for row in register["payments"])

    pinned = ["--expected-sha256", receipt["cells_sha256"]]
    replay = ["payment-exposure", str(output)]
    for extra in (pinned, []):
        assert bench_cli.main([*replay, *extra]) == 0
        out, err = capsys.readouterr()
        assert not err
        assert json.loads(out) == expected
        assert all(row["id"] not in out for row in register["payments"])

    # The same cells with different whitespace no longer match Scope's receipt.
    output.write_bytes(payload + b"\n")
    assert bench_cli.main([*replay, *pinned]) == 2
    out, err = capsys.readouterr()
    assert not out and err
    assert output.name not in err and receipt["cells_sha256"] not in err
