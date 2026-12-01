"""Pre-registration, statistical correctness, and fail-closed Pilot Gate tests."""

from __future__ import annotations

import hashlib
import json
import math
import os
from email.message import EmailMessage
from pathlib import Path

import pytest

pytest.importorskip("sklearn")

import lurescope.pilot as pilot_module
from lurescope.cli import main
from lurescope.pilot import (
    build_pilot_gate,
    create_pilot_plan,
    detector_artifact_sha256,
    load_pilot_plan,
    pilot_plan_sha256,
)


def _create_plan(path: Path, **overrides):
    values = {
        "plan_id": "soc-pilot-001",
        "min_processed_count": 400,
        "min_fraud_labels": 100,
        "min_benign_labels": 300,
        "max_uncertain_rate": 0.0,
        "max_processing_failure_rate": 0.0,
        "min_routing_recall_lower_bound": 0.97,
        "max_routing_false_positive_rate_upper_bound": 0.01,
        "max_routed_rate": 0.25,
        "max_routed_count": 100,
        "confidence": 0.95,
    }
    values.update(overrides)
    return create_pilot_plan(path, **values)


def _report(
    *,
    processed: int = 400,
    failed: int = 0,
    fraud: int = 100,
    benign: int = 300,
    uncertain: int = 0,
    latest: int = 400,
    true_positive: int = 100,
    false_positive: int = 0,
    true_negative: int = 300,
    false_negative: int = 0,
    routed: int = 100,
):
    return {
        "volume": {"processed_count": processed, "failed_count": failed},
        "routing": {"routed_count": routed},
        "analyst_review": {
            "latest_label_count": latest,
            "label_counts": {
                "fraud": fraud,
                "benign": benign,
                "uncertain": uncertain,
            },
            "confusion": {
                "true_positive": true_positive,
                "false_positive": false_positive,
                "true_negative": true_negative,
                "false_negative": false_negative,
            },
        },
    }


def _fake_bundle(tmp_path: Path, monkeypatch, report=None) -> Path:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "manifest.jsonl").write_text("minimized manifest\n", encoding="utf-8")
    (bundle / "analyst-labels.jsonl").write_text("aggregate labels\n", encoding="utf-8")
    monkeypatch.setattr(
        pilot_module,
        "load_shadow_run",
        lambda unused: {
            "generated_at": "2099-01-01T00:00:00+00:00",
            "manifest": "manifest.jsonl",
            "labels": "analyst-labels.jsonl",
        },
    )
    monkeypatch.setattr(
        pilot_module, "build_shadow_report", lambda unused: report or _report()
    )
    monkeypatch.setattr(
        pilot_module,
        "load_inbox_manifest",
        lambda unused: [{
            "status": "processed",
            "assessment": {
                "detector": "tfidf-logreg",
                "detector_artifact_sha256": detector_artifact_sha256("tfidf-logreg"),
                "threshold": 0.5,
                "policy_id": None,
            },
        }],
    )
    monkeypatch.setattr(
        pilot_module, "load_analyst_labels", lambda unused: ([], {})
    )
    return bundle


def _email(subject: str, body: str) -> bytes:
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = "sender@example.org"
    message["To"] = "soc@example.org"
    message.set_content(body)
    return message.as_bytes()


@pytest.mark.parametrize("case,code", [
    ("pass", 0), ("fail", 1), ("insufficient_evidence", 1),
    ("tampered", 2), ("different_plan", 2), ("missing_gate", 2),
])
def test_cli_verifies_saved_gate_without_refreshing_evidence(
    tmp_path, monkeypatch, capsys, case, code,
):
    source = tmp_path / "registered-plan.json"
    _create_plan(source)
    report = (_report(true_positive=90, false_negative=10, routed=90) if case == "fail"
              else _report(processed=399, benign=299, latest=399, true_negative=299)
              if case == "insufficient_evidence" else _report())
    bundle = _fake_bundle(tmp_path, monkeypatch, report)
    (bundle / "pilot-plan.json").write_bytes(source.read_bytes())
    gate = build_pilot_gate(bundle, source)
    gate["generated_at"] = "2100-01-01T00:00:00+00:00"
    if case == "tampered":
        gate["metrics"]["processed_count"] += 1
    if case == "different_plan":
        source.write_bytes(source.read_bytes() + b"\n")
    if case != "missing_gate":
        (bundle / "pilot-gate.json").write_text(json.dumps(gate))
    (bundle / "pilot-gate.md").write_text("must not refresh this saved human report")
    before = {p.name: p.read_bytes() for p in bundle.iterdir()}
    assert main(["shadow", "verify-gate", str(bundle), "--plan", str(source)]) == code
    assert {p.name: p.read_bytes() for p in bundle.iterdir()} == before
    captured = capsys.readouterr()
    if code != 2:
        assert f"reproduced {case}" in captured.out
        assert "read-only" in captured.out
    else:
        assert captured.out == ""
        assert captured.err


def test_plan_is_strict_private_non_overwriting_and_schema_valid(tmp_path):
    path = tmp_path / "pilot-plan.json"
    plan = _create_plan(path)

    assert load_pilot_plan(path) == plan
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert len(pilot_plan_sha256(path)) == 64
    with pytest.raises(FileExistsError):
        _create_plan(path)
    with pytest.raises(ValueError):
        _create_plan(tmp_path / "nan.json", confidence=float("nan"))

    jsonschema = pytest.importorskip("jsonschema")
    root = Path(__file__).parents[1]
    schema = json.loads((root / "spec/pilot-plan-v1.schema.json").read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.Draft202012Validator(
        schema, format_checker=jsonschema.FormatChecker()
    ).validate(plan)

    tampered = dict(plan)
    tampered["unexpected_free_text"] = "copied message body"
    path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ValueError, match="allowlist"):
        load_pilot_plan(path)

    duplicate = json.dumps(plan, sort_keys=True).replace(
        '"schema":', '"schema": "duplicate", "schema":', 1
    )
    path.write_text(duplicate, encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON key"):
        load_pilot_plan(path)


def test_pilot_plan_refuses_extreme_confidence_even_with_fixed_tail_math(tmp_path):
    with pytest.raises(ValueError, match="confidence must be between"):
        _create_plan(tmp_path / "plan.json", confidence=1e-20)


def test_exact_bounds_and_pre_registered_gate_pass(tmp_path, monkeypatch):
    plan_path = tmp_path / "pilot-plan.json"
    _create_plan(plan_path)
    bundle = _fake_bundle(tmp_path, monkeypatch)

    gate = build_pilot_gate(bundle, plan_path)

    expected_recall_lower = math.pow(0.05, 1 / 100)
    expected_fpr_upper = 1 - math.pow(0.05, 1 / 300)
    assert gate["verdict"] == "pass"
    assert gate["failed_checks"] == []
    assert gate["metrics"]["routing_recall_lower_bound"] == pytest.approx(
        expected_recall_lower, abs=1e-11
    )
    assert gate["metrics"]["routing_false_positive_rate_upper_bound"] == pytest.approx(
        expected_fpr_upper, abs=1e-11
    )
    assert gate["plan_binding"]["sha256"] == pilot_plan_sha256(plan_path)
    assert len(gate["run_binding"]["manifest_sha256"]) == 64

    jsonschema = pytest.importorskip("jsonschema")
    root = Path(__file__).parents[1]
    schema = json.loads((root / "spec/pilot-gate-v1.schema.json").read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.Draft202012Validator(
        schema, format_checker=jsonschema.FormatChecker()
    ).validate(gate)


@pytest.mark.parametrize("field,value", [
    ("schema_version", True), ("schema_version", 1.0), ("plan_id", 123),
])
def test_plan_rejects_coerced_identity_types(tmp_path, field, value):
    path = tmp_path / "plan.json"
    plan = _create_plan(path)
    plan[field] = value
    path.write_text(json.dumps(plan), encoding="utf-8")
    with pytest.raises(ValueError):
        load_pilot_plan(path)


def test_probability_overflow_is_a_validation_error(tmp_path):
    path = tmp_path / "plan.json"
    plan = _create_plan(path)
    plan["confidence"] = 10 ** 1000
    path.write_text(json.dumps(plan), encoding="utf-8")
    with pytest.raises(ValueError):
        load_pilot_plan(path)


def test_plan_fingerprint_hashes_the_same_bytes_it_validates(tmp_path, monkeypatch):
    path = tmp_path / "plan.json"
    _create_plan(path)
    first = path.read_bytes()
    second = first + b"\n"
    reads = []

    def alternating_read(unused, *args):
        reads.append(1)
        return first if len(reads) == 1 else second

    monkeypatch.setattr(pilot_module, "_read_regular", alternating_read)
    assert pilot_plan_sha256(path) == hashlib.sha256(first).hexdigest()
    assert len(reads) == 1


def test_gate_does_not_parse_a_different_plan_from_its_commitment(tmp_path, monkeypatch):
    path = tmp_path / "plan.json"
    _create_plan(path)
    bundle = _fake_bundle(tmp_path, monkeypatch)
    original_bytes = path.read_bytes()
    original_loader = pilot_module._load_strict_json

    def replace_during_separate_parse(source, *args):
        if source != path:
            return original_loader(source, *args)
        changed = json.loads(original_bytes)
        changed["acceptance"]["max_routed_count"] = 99
        path.write_text(json.dumps(changed), encoding="utf-8")
        try:
            return original_loader(source, *args)
        finally:
            path.write_bytes(original_bytes)

    monkeypatch.setattr(pilot_module, "_load_strict_json", replace_during_separate_parse)
    gate = build_pilot_gate(bundle, path)
    assert gate["verdict"] == "pass"
    assert gate["plan_binding"]["sha256"] == hashlib.sha256(original_bytes).hexdigest()


def test_gate_publication_checks_registered_source_binding(tmp_path, monkeypatch):
    path = tmp_path / "plan.json"
    _create_plan(path)
    bundle = _fake_bundle(tmp_path, monkeypatch)
    gate = build_pilot_gate(bundle, path)
    gate["plan_binding"]["sha256"] = "f" * 64
    monkeypatch.setattr(pilot_module, "build_pilot_gate", lambda *args: gate)
    with pytest.raises(ValueError, match="plan"):
        pilot_module.write_pilot_gate(bundle, path)
    assert not (bundle / "pilot-gate.json").exists()


def test_gate_replay_checks_the_supplied_plan_after_evaluation(tmp_path, monkeypatch):
    path = tmp_path / "plan.json"
    _create_plan(path)
    bundle = _fake_bundle(tmp_path, monkeypatch)
    (bundle / "pilot-plan.json").write_bytes(path.read_bytes())
    gate = build_pilot_gate(bundle, path)
    gate["generated_at"] = "2100-01-01T00:00:00+00:00"
    gate["plan_binding"]["sha256"] = "f" * 64
    (bundle / "pilot-gate.json").write_text(json.dumps(gate), encoding="utf-8")
    monkeypatch.setattr(pilot_module, "build_pilot_gate", lambda *args: gate)
    with pytest.raises(ValueError, match="supplied assurance plan"):
        pilot_module.load_pilot_gate(bundle, path)


@pytest.mark.parametrize("payload", ["{}", b" " * (pilot_module.MAX_PILOT_PLAN_BYTES + 1)])
def test_plan_byte_parser_checks_input_type_and_limit(payload):
    with pytest.raises(ValueError, match="bounded UTF-8 bytes"):
        pilot_module.parse_pilot_plan(payload)


@pytest.mark.parametrize("field,value", [
    ("schema_version", True), ("schema_version", 1.0),
    ("aggregate_only", 1), ("processed_count", 400.0),
])
def test_gate_replay_rejects_equal_but_wrong_json_types(
    tmp_path, monkeypatch, field, value,
):
    plan_path = tmp_path / "pilot-plan.json"
    _create_plan(plan_path)
    bundle = _fake_bundle(tmp_path, monkeypatch)
    expected = build_pilot_gate(bundle, plan_path)
    expected["generated_at"] = "2100-01-01T00:00:00+00:00"
    actual = json.loads(json.dumps(expected))
    target = (actual["privacy"] if field == "aggregate_only" else
              actual["metrics"] if field == "processed_count" else actual)
    target[field] = value
    assert actual == expected  # Python equality is not JSON type validation.
    monkeypatch.setattr(pilot_module, "build_pilot_gate", lambda *args: expected)
    (bundle / "pilot-gate.json").write_text(json.dumps(actual), encoding="utf-8")
    with pytest.raises(ValueError, match="does not match"):
        pilot_module.load_pilot_gate(bundle)


@pytest.mark.parametrize("payload", [
    b'{"x": 1e999}', b'{"x": "\\ud800"}',
    b'[' * 129 + b'0' + b']' * 129,
])
def test_pilot_json_rejects_unsafe_scalar_and_structure(tmp_path, payload):
    path = tmp_path / "plan.json"
    path.write_bytes(payload)
    with pytest.raises(ValueError):
        pilot_module._load_strict_json(path)


def test_gate_distinguishes_insufficient_evidence_from_performance_failure(
    tmp_path, monkeypatch
):
    plan_path = tmp_path / "pilot-plan.json"
    _create_plan(plan_path)
    incomplete = _report(
        latest=399,
        fraud=99,
        uncertain=0,
        true_positive=99,
        false_negative=0,
    )
    bundle = _fake_bundle(tmp_path, monkeypatch, incomplete)

    gate = build_pilot_gate(bundle, plan_path)
    assert gate["verdict"] == "insufficient_evidence"
    assert set(gate["failed_checks"]) == {"fraud_label_count", "label_coverage"}
    assert all(
        item["status"] == "not_evaluable"
        for item in gate["checks"]
        if item["group"] == "acceptance"
    )

    failed = _report(
        true_positive=99,
        false_negative=1,
        routed=99,
    )
    monkeypatch.setattr(pilot_module, "build_shadow_report", lambda unused: failed)
    gate = build_pilot_gate(bundle, plan_path)
    assert gate["verdict"] == "fail"
    assert gate["failed_checks"] == ["routing_recall_lower_bound"]


def test_plan_created_after_run_is_rejected(tmp_path, monkeypatch):
    plan_path = tmp_path / "pilot-plan.json"
    plan = _create_plan(plan_path)
    plan["created_at"] = "2100-01-01T00:00:00+00:00"
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    bundle = _fake_bundle(tmp_path, monkeypatch)

    with pytest.raises(ValueError, match="created before"):
        build_pilot_gate(bundle, plan_path)


def test_gate_rejects_unregistered_control_and_pre_run_labels(tmp_path, monkeypatch):
    plan_path = tmp_path / "pilot-plan.json"
    _create_plan(plan_path)
    bundle = _fake_bundle(tmp_path, monkeypatch)
    monkeypatch.setattr(
        pilot_module,
        "load_inbox_manifest",
        lambda unused: [{
            "status": "processed",
            "assessment": {
                "detector": "tfidf-logreg",
                "detector_artifact_sha256": detector_artifact_sha256("tfidf-logreg"),
                "threshold": 0.6,
                "policy_id": None,
            },
        }],
    )
    with pytest.raises(ValueError, match="does not match"):
        build_pilot_gate(bundle, plan_path)

    monkeypatch.setattr(
        pilot_module,
        "load_inbox_manifest",
        lambda unused: [{
            "status": "processed",
            "assessment": {
                "detector": "tfidf-logreg",
                "detector_artifact_sha256": detector_artifact_sha256("tfidf-logreg"),
                "threshold": 0.5,
                "policy_id": None,
            },
        }],
    )
    monkeypatch.setattr(
        pilot_module,
        "load_analyst_labels",
        lambda unused: ([{"labeled_at": "2098-12-31T23:59:59+00:00"}], {}),
    )
    with pytest.raises(ValueError, match="cannot predate"):
        build_pilot_gate(bundle, plan_path)


def test_gate_rejects_inputs_changed_during_evaluation(tmp_path, monkeypatch):
    plan_path = tmp_path / "pilot-plan.json"
    _create_plan(plan_path)
    bundle = _fake_bundle(tmp_path, monkeypatch)

    def change_plan_during_report(unused):
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        plan["acceptance"]["max_routed_count"] = 101
        plan_path.write_text(json.dumps(plan), encoding="utf-8")
        return _report()

    monkeypatch.setattr(pilot_module, "build_shadow_report", change_plan_during_report)
    with pytest.raises(ValueError, match="changed during"):
        build_pilot_gate(bundle, plan_path)


def test_cli_plan_then_unlabeled_gate_fails_closed_and_writes_private_artifacts(
    tmp_path, capsys
):
    plan_path = tmp_path / "pilot-plan.json"
    assert main([
        "shadow",
        "plan",
        "--out",
        str(plan_path),
        "--plan-id",
        "integration-pilot",
        "--min-processed",
        "2",
        "--min-fraud-labels",
        "1",
        "--min-benign-labels",
        "1",
        "--max-uncertain-rate",
        "0",
        "--max-failure-rate",
        "0",
        "--min-recall-lower",
        "0.1",
        "--max-fpr-upper",
        "0.99",
        "--max-routed-rate",
        "1",
        "--max-routed-count",
        "2",
    ]) == 0
    assert "sha256:" in capsys.readouterr().out

    first = tmp_path / "first.eml"
    second = tmp_path / "second.eml"
    first.write_bytes(_email("Account alert", "Verify your account immediately."))
    second.write_bytes(_email("Team agenda", "Agenda for the project meeting."))
    bundle = tmp_path / "pilot"
    assert main([
        "shadow", "run", str(first), str(second), "--out", str(bundle),
        "--threshold", "0.5",
    ]) == 0
    capsys.readouterr()

    assert main(["shadow", "gate", str(bundle), "--plan", str(plan_path)]) == 1
    assert "insufficient_evidence" in capsys.readouterr().out
    for name in ("pilot-gate.json", "pilot-gate.md"):
        assert os.stat(bundle / name).st_mode & 0o777 == 0o600
    assert (bundle / "pilot-plan.json").read_bytes() == plan_path.read_bytes()
    assert os.stat(bundle / "pilot-plan.json").st_mode & 0o777 == 0o600
    gate = json.loads((bundle / "pilot-gate.json").read_text(encoding="utf-8"))
    assert gate["privacy"] == {
        "aggregate_only": True,
        "contains_case_identifiers": False,
        "contains_message_content": False,
    }
    persisted = json.dumps(gate)
    assert "case-" not in persisted
    assert "Verify your account" not in persisted

    prior_labels_digest = gate["run_binding"]["labels_sha256"]
    first_entry = json.loads(
        (bundle / "manifest.jsonl").read_text(encoding="utf-8").splitlines()[0]
    )
    assert main([
        "shadow",
        "label",
        str(bundle),
        first_entry["case_id"],
        "fraud",
        "--reason",
        "confirmed_external",
    ]) == 0
    assert "and Pilot Gate" in capsys.readouterr().out
    refreshed = json.loads((bundle / "pilot-gate.json").read_text(encoding="utf-8"))
    assert refreshed["run_binding"]["labels_sha256"] != prior_labels_digest
    assert refreshed["verdict"] == "insufficient_evidence"
