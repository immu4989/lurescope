"""Replay a real synthetic Shadow audit and compare the two referral implementations."""

import json
import sys

import pytest
from test_label_review import cohort
from test_unrouted import (
    HIGH,
    ORDER,
    PROTOCOL,
    REVIEW,
    digest,
    encode,
    event,
    fixed_draw,
    lines,
    load,
)
from test_unrouted import bundle as bundle
from test_unrouted import source as source
from test_unrouted_io import _snapshot

from lurescope import cli, unrouted


@pytest.fixture
def assess(tmp_path, monkeypatch, capsys):
    producer = pytest.importorskip("lurebench.routing_bounds")

    def run(frame, sample_events, routed_events, routed_reviews):
        plan, draw = tmp_path / "private-plan", tmp_path / "private-draw"
        labels, routed = tmp_path / "private-sample.jsonl", tmp_path / "private-routed.jsonl"
        report = tmp_path / "private-report"
        design = unrouted.plan(frame, plan, sample=5, protocol_sha256=PROTOCOL, confidence_bps=6250)
        selection = fixed_draw(frame, plan, draw, monkeypatch, 5)
        for path, events in ((labels, sample_events), (routed, routed_events)):
            path.touch(mode=0o600)
            path.write_bytes(lines(*events))
        receipt = unrouted.report(
            frame, plan, draw, labels, report, expected_plan_sha256=design["plan_sha256"],
            expected_draw_sha256=selection["draw_sha256"], expected_labels_sha256=digest(labels),
        )
        site = load(report)
        bound = site["bound"]
        expected = producer.routing_bounds(
            8, 5, bound["confirmed"], bound["unresolved"], confidence_bps=6250,
            routed_fraud=routed_reviews["fraud"], routed_benign=routed_reviews["benign"],
            routed_unresolved=routed_reviews["uncertain"] + routed_reviews["missing"],
        )
        assert expected["bound"] == bound
        report_pin, routed_pin = receipt["report_sha256"], digest(routed)
        before = _snapshot(tmp_path)
        capsys.readouterr()
        # The two approvals suffice: replay must neither redraw nor call the producer.
        with monkeypatch.context() as offline:
            for name in ("lurebench", "lurebench.finite_audit", "lurebench.routing_bounds"):
                offline.setitem(sys.modules, name, None)
            assessment = unrouted.routing(
                frame, plan, draw, labels, report, routed,
                expected_report_sha256=report_pin, expected_routed_labels_sha256=routed_pin,
            )
        assert capsys.readouterr() == ("", "")
        assert cli.main([
            "audit-unrouted", "routing", str(frame), "--plan", str(plan), "--draw", str(draw),
            "--labels", str(labels), "--report", str(report),
            "--expected-report-sha256", report_pin, "--routed-labels", str(routed),
            "--expected-routed-labels-sha256", routed_pin,
        ]) == 0
        out, err = capsys.readouterr()
        assert not err
        assert encode(json.loads(out)) == encode(assessment)
        assert _snapshot(tmp_path) == before
        raw = encode(assessment)
        for private in (str(tmp_path), "private-", "case-", "sha256", PROTOCOL,
                        report_pin, routed_pin, digest(plan), digest(draw), digest(labels)):
            assert private.encode() not in raw
        # Encoded equality also distinguishes floats and booleans from integer counts.
        assert raw == encode({
            "schema": "lurescope-routing-assessment-v1", "frame": site["frame"],
            "sample_reviews": site["reviews"], "routed_reviews": routed_reviews,
            "result": expected, "scope": "processed_unique_in_this_frozen_run_only",
            "sources_authenticated": False,
        })
        return assessment

    return run


def _rate(low, high, *, undefined=False):
    def fraction(pair):
        return {"numerator": pair[0], "denominator": pair[1]} if pair else None

    return {"low": fraction(low), "high": fraction(high), "undefined_possible": undefined}


def test_both_tiers_and_only_processed_unique_cases_count(bundle, assess):
    # Last physical event wins. Pilot labels cannot resolve missing or uncertain decisions.
    (bundle / "analyst-labels.jsonl").write_bytes(lines(
        event(ORDER[4], "fraud"), event(REVIEW, "benign"),
    ))
    sample = [
        event(ORDER[0], "fraud"), event(ORDER[1], "fraud"), event(ORDER[2], "uncertain"),
        event(ORDER[3], "benign"), event(ORDER[0], "benign", labeled_at="2000-01-01T00:00:00Z"),
    ]
    routed = [
        event(HIGH, "benign"), event(REVIEW, "uncertain"),
        event(HIGH, "fraud", labeled_at="2000-01-01T00:00:00Z"),
    ]
    assessment = assess(bundle, sample, routed, {
        "fraud": 1, "benign": 0, "uncertain": 1, "missing": 0, "events": 3, "revisions": 1,
    })
    assert assessment["frame"] == {
        "candidates": 12, "duplicates": 1, "failed": 1, "routed": 2, "unrouted": 8,
    }
    assert assessment["sample_reviews"] == {
        "fraud": 1, "benign": 2, "uncertain": 1, "missing": 1, "events": 5, "revisions": 1,
    }
    result = assessment["result"]
    assert result["processed"] == 10
    assert result["bound"]["unresolved"] == 2
    assert result["bound"]["upper_fraction"] == {"numerator": 5, "denominator": 8}
    assert result["counts"] == {
        "tp": {"low": 1, "high": 2}, "fp": {"low": 0, "high": 1},
        "fn": {"low": 1, "high": 5}, "tn": {"low": 3, "high": 7},
    }
    assert result["rates"] == {
        "recall": _rate((1, 6), (2, 3)), "false_positive_rate": _rate((0, 1), (1, 4)),
        "precision": _rate((1, 2), (1, 1)),
    }


def test_missing_high_is_still_a_referral_and_recall_can_be_undefined(bundle, assess):
    (bundle / "analyst-labels.jsonl").write_bytes(lines(event(HIGH, "fraud")))
    sample = [event(case, "benign") for case in ORDER[:5]]
    result = assess(bundle, sample, [event(REVIEW, "benign")], {
        "fraud": 0, "benign": 1, "uncertain": 0, "missing": 1, "events": 1, "revisions": 0,
    })["result"]
    # P(no sample fraud | K=1) = 3/8, exactly alpha. Only K=0 survives.
    assert result["bound"]["upper_total"] == 0
    assert result["rates"] == {
        "recall": _rate((1, 1), (1, 1), undefined=True),
        "false_positive_rate": _rate((1, 9), (1, 5)), "precision": _rate((0, 1), (1, 2)),
    }


def test_empty_distinct_logs_leave_both_queues_unresolved(bundle, assess):
    result = assess(bundle, [], [], {
        "fraud": 0, "benign": 0, "uncertain": 0, "missing": 2, "events": 0, "revisions": 0,
    })["result"]
    assert result["rates"] == {
        "recall": _rate((0, 1), (1, 1), undefined=True),
        "false_positive_rate": _rate((0, 1), (1, 1), undefined=True),
        "precision": _rate((0, 1), (1, 1)),
    }


def test_no_referrals_makes_only_precision_always_undefined(tmp_path, assess):
    frame, *_ = cohort(tmp_path, count=8, failed=0)
    result = assess(frame, [], [], {
        "fraud": 0, "benign": 0, "uncertain": 0, "missing": 0, "events": 0, "revisions": 0,
    })["result"]
    assert result["processed"] == 8
    assert result["rates"] == {
        "recall": _rate((0, 1), (0, 1), undefined=True),
        "false_positive_rate": _rate((0, 1), (0, 1), undefined=True),
        "precision": _rate(None, None, undefined=True),
    }
