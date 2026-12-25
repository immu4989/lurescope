"""The aggregate-only checker must work even without a compatible producer."""

import hashlib
import json
import subprocess
import sys
from itertools import combinations
from pathlib import Path
from types import SimpleNamespace

import pytest

from lurescope import unrouted_inspection as inspector
from lurescope.cli import main


def _report():
    # 1 of 20 triples is clean at K=3, exactly the rejection threshold.
    return {
        **inspector.REPORT_FIELDS,
        "protocol_sha256": "a" * 64, "plan_sha256": "b" * 64,
        "draw_sha256": "c" * 64, "labels_sha256": "d" * 64,
        "frame": {"candidates": 11, "duplicates": 1, "failed": 1, "routed": 3, "unrouted": 6},
        "reviews": {"benign": 3, "fraud": 0, "uncertain": 0, "missing": 0,
                    "events": 4, "revisions": 1},
        "bound": {
            "schema": "lurebench-finite-audit-v1", "population": 6, "sample": 3,
            "confirmed": 0, "unresolved": 0, "possible": 0, "cleared": 3,
            "confidence_bps": 9500, "upper_total": 2,
            "upper_fraction": {"numerator": 2, "denominator": 6},
        },
    }


def _args(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)
    return ["audit-unrouted", "inspect", "--report", str(path),
            "--expected-report-sha256", hashlib.sha256(raw).hexdigest()]


def test_isolated_aggregate_inspection_has_no_producer_or_source_dependency(tmp_path):
    root = Path(__file__).resolve().parents[1]
    script = """
import sys
sys.path.insert(0, sys.argv.pop(1))
from lurescope.cli import main
status = main()
assert 'lurescope.shadow' not in sys.modules
assert 'lurebench' not in sys.modules
sys.exit(status)
"""
    path = tmp_path / "private-logical-name"
    raw = json.dumps(_report()).encode()
    args = _args(path, raw)
    completed = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", script, str(root), *args],
                               cwd=tmp_path, capture_output=True, check=True)
    assert not completed.stderr
    assert json.loads(completed.stdout) == {
        "status": "aggregate_arithmetic_only", "sources_verified": False,
        "randomness_verified": False, "bound": _report()["bound"],
    }
    assert path.read_bytes() == raw and list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("key,value", [
    ("frame.duplicates", True), ("frame.failed", 0), ("frame.candidates", 1001),
    ("reviews.uncertain", 1), ("reviews.revisions", False), ("reviews.events", 10_001),
    ("reviews.fraud", 0.0), ("reviews.extra", "private-value"),
    ("bound.confidence_bps", 9501), ("bound.confidence_bps", 9500.0),
    ("bound.sample", 2), ("bound.possible", False), ("bound.cleared", 2),
    ("bound.upper_fraction.numerator", 2.0), ("bound.upper_fraction.denominator", 3),
    ("plan_sha256", "A" * 64), ("labels_sha256", "000"), ("scope", "approved"),
    ("assumptions", []), ("unresolved_policy", "omit"), ("case_id", "private-case"),
])
def test_valid_pin_does_not_excuse_bad_report(tmp_path, capsys, key, value):
    doc = _report()
    node = doc
    *parents, last = key.split(".")
    for parent in parents:
        node = node[parent]
    node[last] = value
    assert main(_args(tmp_path / "private-path", json.dumps(doc).encode())) == 2
    captured = capsys.readouterr()
    assert not captured.out and captured.err and "private-" not in captured.err


@pytest.mark.parametrize("upper", [0, 1, 3, 4, 99, True, 2.0])
def test_coherent_but_wrong_or_noninteger_bound_rejected_by_both_paths(upper):
    from lurescope import unrouted

    doc = _report()
    bound = doc["bound"]
    bound["upper_total"] = bound["upper_fraction"]["numerator"] = upper
    with pytest.raises(ValueError):
        inspector._inspect(doc)
    with pytest.raises(ValueError):
        unrouted._bound(SimpleNamespace(audit_bound=lambda *_: bound), bound, doc["reviews"])


def test_pin_precedes_parsing_and_duplicate_fields_fail(tmp_path, monkeypatch):
    path = tmp_path / "aggregate"
    raw = b'{"scope":"extra",' + json.dumps(_report()).encode()[1:]
    args = _args(path, raw)
    assert main(args) == 2
    monkeypatch.setattr(inspector, "strict_json_loads", lambda _: pytest.fail("unbound parse"))
    assert main([*args[:-1], "0" * 64]) == 2
    assert main([*args, *args[-2:]]) == 2
    assert main(args[:-2]) == 2


@pytest.mark.parametrize("target,last,first,upper", [
    (0, None, 0, 2), (2, 0, 1, 4), (4, 1, 2, 5), (6, 3, None, None),
])
def test_clearance_margin_is_separate_from_original_evidence(
    tmp_path, capsys, target, last, first, upper,
):
    path = tmp_path / "aggregate"
    raw = json.dumps(_report()).encode()
    args = _args(path, raw)
    assert main([*args, "--max-total", str(target)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result.pop("margin") == {
        "max_total": target, "last_within": last, "first_exceeding": first,
        "upper_at_first_exceeding": upper,
    }
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out) == result
    assert path.read_bytes() == raw


def test_clearance_margin_rejects_bad_count_even_with_valid_pin(tmp_path):
    args = _args(tmp_path / "report", json.dumps(_report()).encode())
    for bad in ("-1", "1.0", "7", "1_0"):
        assert main([*args, "--max-total", bad]) == 2
    assert main([*args, "--max-total", "0", "--max-total", "0"]) == 2
    with pytest.raises(ValueError):
        inspector.inspect_report(tmp_path / "report", expected_report_sha256=args[-1],
                                 max_total=False)


def test_margins_match_paired_producer_with_nonresponse_and_ties():
    producer = pytest.importorskip("lurebench.finite_audit")
    for population in range(1, 9):
        for sample in range(1, population + 1):
            for unresolved in range(sample + 1):
                for cap in range(population + 1):
                    for confidence in (1, 5000, 9500, 9999):
                        oracle = producer.clearance_margin(
                            population, sample, 0, unresolved, cap, confidence
                        )
                        assert inspector._margin(oracle["bound"], cap) == oracle["margin"]


def test_exhaustive_endpoint_acceptance_against_subsets():
    for population in range(1, 9):
        for sample in range(1, population + 1):
            subsets = list(combinations(range(population), sample))
            for possible in range(sample + 1):
                ways = [sum(sum(i < k for i in row) <= possible for row in subsets)
                        for k in range(population + 1)]
                for confidence in (1, 5000, 9500, 9999):
                    expected = max(k for k, count in enumerate(ways)
                                   if count * 10_000 > len(subsets) * (10_000 - confidence))
                    for k in range(population + 1):
                        if k == expected:
                            inspector.check_endpoint(population, sample, possible, confidence, k)
                        else:
                            with pytest.raises(ValueError):
                                inspector.check_endpoint(
                                    population, sample, possible, confidence, k
                                )
