"""Read-only routing must replay private evidence, not just validate a pinned aggregate."""

import json
import os
import re
import secrets
import sys
from types import SimpleNamespace

import pytest
from test_label_review import cohort
from test_unrouted import digest, encode, event, lines, load, manifest_rows, rebind
from test_unrouted_io import _snapshot

from lurescope import unrouted
from lurescope.unrouted_inspection import REPORT_FIELDS, inspect_report


def _repin(audit, report):
    audit.report.write_bytes(encode(report))
    audit.report_pin = digest(audit.report)


@pytest.fixture
def audit(tmp_path, monkeypatch, capsys):
    # Build minimized synthetic evidence without scoring, or requiring a paired producer.
    for module in ("lurebench.finite_audit", "lurebench.routing_bounds"):
        monkeypatch.setitem(sys.modules, module, None)
    bundle, labels, routed, ids = cohort(tmp_path, count=8)
    rows = manifest_rows(bundle)
    rows[6].update(risk_tier="review", recommended_action="hold_and_verify_sender")
    rows[6]["assessment"]["evidence_codes"] = ["archive_attachment"]
    rows[7].update(risk_tier="high", recommended_action="quarantine_and_review")
    rows[7]["assessment"]["evidence_codes"] = ["executable_attachment"]
    summary = bundle / "summary.json"
    summary.write_bytes(encode(load(summary) | {"risk_counts": {"low": 6, "review": 1, "high": 1}}))
    rebind(bundle, rows)
    plan, draw, report = (tmp_path / f"private-{name}" for name in ("plan", "draw", "report"))
    unrouted.plan(bundle, plan, sample=3, protocol_sha256="b" * 64, confidence_bps=5000)
    with monkeypatch.context() as patch:
        patch.setattr(secrets, "randbelow", lambda limit: 0)
        unrouted.draw(bundle, plan, draw, expected_plan_sha256=digest(plan))
    assert load(draw)["case_ids"] == ids[:3]

    # Matching histories make swapped logs indistinguishable by counts alone.
    for path, (first, second) in ((labels, ids[:2]), (routed, ids[6:8])):
        path.chmod(0o600)
        path.write_bytes(lines(event(first, "fraud", reason_code="confirmed_external"),
                               event(first, "uncertain"), event(second, "benign")))
    audit = SimpleNamespace(bundle=bundle, plan=plan, draw=draw, report=report, ids=ids,
                            labels=labels, routed=routed, routed_pin=digest(routed))
    report.touch(mode=0o600)
    _repin(audit, {
        **REPORT_FIELDS, "protocol_sha256": "b" * 64, "plan_sha256": digest(plan),
        "draw_sha256": digest(draw), "labels_sha256": digest(labels), "frame": load(plan)["frame"],
        "reviews": {"fraud": 0, "benign": 1, "uncertain": 1, "missing": 1,
                    "events": 3, "revisions": 1},
        # At K=5 exactly 10 of 20 triples have <=2 positives: equality excludes 5.
        "bound": {
            "schema": "lurebench-finite-audit-v1", "population": 6, "sample": 3,
            "confirmed": 0, "unresolved": 2, "possible": 2, "cleared": 1,
            "confidence_bps": 5000, "upper_total": 4,
            "upper_fraction": {"numerator": 4, "denominator": 6},
        },
    })
    yield audit
    captured = capsys.readouterr()
    assert not captured.out and not captured.err


def _route(audit):
    root = audit.bundle.parent
    before = _snapshot(root)
    try:
        return unrouted.routing(
            audit.bundle, audit.plan, audit.draw, audit.labels, audit.report, audit.routed,
            expected_report_sha256=audit.report_pin, expected_routed_labels_sha256=audit.routed_pin,
        )
    finally:
        assert _snapshot(root) == before


def _assert_redacted(text):
    assert not re.search(r"case-|[0-9a-f]{64}|private-|confirmed_external|2026-10-01|\.jsonl", text)


def _reject(audit):
    with pytest.raises(ValueError) as error:
        _route(audit)
    _assert_redacted(str(error.value))


def test_replay_exposes_only_aggregates_without_a_producer(audit):
    result = _route(audit)
    assert result["sources_authenticated"] is False
    raw = json.dumps(result, allow_nan=False)
    _assert_redacted(raw)
    assert "/" not in raw and "sha256" not in raw and "labeled_at" not in raw
    json.loads(raw, parse_float=lambda _: pytest.fail("floating-point disclosure"))


@pytest.mark.parametrize("pin", ["report_pin", "routed_pin"])
@pytest.mark.parametrize("bad", ["0" * 64, "A" * 64, None])
def test_both_approvals_are_required(audit, pin, bad):
    setattr(audit, pin, bad)
    _reject(audit)


@pytest.mark.parametrize("link", ["plan_sha256", "draw_sha256", "labels_sha256", "protocol_sha256"])
def test_fresh_report_pin_does_not_replace_an_embedded_link(audit, link):
    _repin(audit, load(audit.report) | {link: "c" * 64})
    _reject(audit)


@pytest.mark.parametrize("role", ["labels", "routed"])
def test_unchanged_decisions_cannot_hide_a_stale_log_pin(audit, role):
    path = getattr(audit, role)
    path.write_bytes(path.read_bytes().replace(b"confirmed_external", b"other"))
    _reject(audit)


@pytest.mark.parametrize("fault", [
    "stale-source", "bad-index", "risk-counts", "plan-frame", "method", "draw-link", "offset",
    "order",
])
def test_rehashing_the_chain_does_not_replace_source_and_selection_replay(audit, fault):
    plan, draw, report = load(audit.plan), load(audit.draw), load(audit.report)
    if fault == "stale-source":
        run = audit.bundle / "shadow-run.json"
        run.write_bytes(run.read_bytes() + b"\n")
    elif fault == "bad-index":
        rows = manifest_rows(audit.bundle)
        rows[0]["input_index"] = len(rows) + 1  # Unique indices, but a hole in the frame.
        rebind(audit.bundle, rows)
        plan["source_sha256"].update(manifest=digest(audit.bundle / "manifest.jsonl"),
                                    summary=digest(audit.bundle / "summary.json"))
    elif fault == "risk-counts":
        # Keep routed and unrouted totals correct; the underlying tier counts are false.
        summary = audit.bundle / "summary.json"
        doc = load(summary)
        doc["risk_counts"].update(review=0, high=2)
        summary.write_bytes(encode(doc))
        plan["source_sha256"]["summary"] = digest(summary)
    elif fault == "plan-frame":
        plan["frame"].update(duplicates=1, failed=0)
        report["frame"] = plan["frame"]
    elif fault == "method":
        plan["method"] = "with-replacement"
    elif fault == "offset":
        draw["offsets"][0] = False
    elif fault == "order":
        draw["case_ids"].reverse()
    audit.plan.write_bytes(encode(plan))
    draw["plan_sha256"] = "c" * 64 if fault == "draw-link" else digest(audit.plan)
    audit.draw.write_bytes(encode(draw))
    report.update(plan_sha256=digest(audit.plan), draw_sha256=digest(audit.draw))
    _repin(audit, report)
    inspect_report(audit.report, expected_report_sha256=audit.report_pin)
    _reject(audit)


@pytest.mark.parametrize("fault", ["frame", "revisions", "decision", "confidence"])
def test_valid_aggregate_still_has_to_match_the_actual_run_and_log(audit, fault):
    report = load(audit.report)
    if fault == "frame":
        report["frame"].update(duplicates=1, failed=0)
    elif fault == "revisions":
        report["reviews"].update(events=2, revisions=0)
    elif fault == "decision":
        # Count a superseded fraud label instead of the final uncertain decision.
        report["reviews"].update(uncertain=0, fraud=1)
        report["bound"].update(confirmed=1, unresolved=1)
    else:
        report["bound"]["confidence_bps"] = 4999  # Same exact endpoint, wrong design.
    _repin(audit, report)
    inspect_report(audit.report, expected_report_sha256=audit.report_pin)
    _reject(audit)


@pytest.mark.parametrize("upper", [3, 5, 4.0])
def test_pinned_matching_numerator_does_not_establish_the_exact_endpoint(audit, upper):
    report = load(audit.report)
    bound = report["bound"]
    bound["upper_total"] = bound["upper_fraction"]["numerator"] = upper
    _repin(audit, report)
    _reject(audit)


@pytest.mark.parametrize("fault", ["extra", "bool", "duplicate", "noncanonical"])
def test_repinning_does_not_relax_the_report_format(audit, fault):
    report = load(audit.report)
    if fault == "extra":
        report["case_id"] = audit.ids[0]
    elif fault == "bool":
        report["reviews"]["uncertain"] = True
    raw = encode(report)
    if fault == "duplicate":
        raw = b'{"labels_sha256":"private-decoy",' + raw[1:]
    elif fault == "noncanonical":
        raw += b"\n"
    audit.report.write_bytes(raw)
    audit.report_pin = digest(audit.report)
    _reject(audit)


def test_even_fresh_approvals_do_not_allow_swapped_dedicated_logs(audit):
    audit.labels, audit.routed = audit.routed, audit.labels
    _repin(audit, load(audit.report) | {"labels_sha256": digest(audit.labels)})
    audit.routed_pin = digest(audit.routed)
    _reject(audit)


@pytest.mark.parametrize("role,index", [
    ("labels", 3), ("labels", 6), ("labels", 7),
    ("routed", 0), ("routed", 3), ("routed", 8), ("routed", None),
], ids=["undrawn", "review", "high", "sampled", "other-low", "failed", "foreign"])
def test_rejects_wrong_queue_even_when_all_counts_are_preserved(audit, role, index):
    path = getattr(audit, role)
    original = audit.ids[0 if role == "labels" else 6]
    replacement = audit.ids[index] if index is not None else "case-ffffffffffffffff"
    path.write_bytes(path.read_bytes().replace(original.encode(), replacement.encode()))
    if role == "labels":
        _repin(audit, load(audit.report) | {"labels_sha256": digest(path)})
    else:
        audit.routed_pin = digest(path)
    _reject(audit)


@pytest.mark.parametrize("bad", [
    {"notes": "private-comment"}, {"reason_code": "private-reason"},
    {"schema_version": True}, {"labeled_at": "2026-10-01T00:00:00"},
])
def test_a_valid_revision_cannot_hide_an_invalid_routed_event(audit, bad):
    invalid = event(audit.ids[6], "fraud", **bad)
    audit.routed.write_bytes(lines(invalid) + audit.routed.read_bytes())
    audit.routed_pin = digest(audit.routed)
    _reject(audit)


def test_identical_empty_logs_must_still_be_distinct_files(audit):
    audit.labels.write_bytes(b"")
    audit.routed.write_bytes(b"")
    audit.routed_pin = digest(audit.routed)
    report = load(audit.report)
    report["labels_sha256"] = digest(audit.labels)
    report["reviews"].update(benign=0, uncertain=0, missing=3, events=0, revisions=0)
    report["bound"].update(unresolved=3, possible=3, cleared=0, upper_total=6)
    report["bound"]["upper_fraction"]["numerator"] = 6
    _repin(audit, report)
    _route(audit)  # Same bytes and pins are valid on distinct paths.
    audit.routed = audit.bundle / ".." / audit.labels.name
    _reject(audit)


@pytest.mark.parametrize("role", ["labels", "routed"])
def test_valid_pinned_pilot_log_is_not_dedicated(audit, role):
    pilot = audit.bundle / "analyst-labels.jsonl"
    getattr(audit, role).rename(pilot)
    setattr(audit, role, pilot)
    _reject(audit)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("role,mode", [
    ("plan", 0o640), ("draw", 0o640), ("report", 0o604),
    ("labels", 0o640), ("routed", 0o644), ("routed", 0o700),
])
def test_unsafe_permissions_cannot_be_approved_by_digest(audit, role, mode):
    getattr(audit, role).chmod(mode)
    _reject(audit)


@pytest.mark.parametrize("link", ["hardlink_to", "symlink_to"])
def test_routed_log_cannot_be_an_alias_even_outside_the_pilot(audit, link):
    alias = audit.routed.with_name("private-alias")
    getattr(alias, link)(audit.routed)
    audit.routed = alias
    _reject(audit)
