"""Privacy-minimized inbox manifest export tests."""

from __future__ import annotations

import json
import os
from copy import deepcopy
from uuid import UUID

import pytest

from lurescope.cli import main
from lurescope.inbox import INBOX_SCHEMA
from lurescope.integrations import load_inbox_manifest, render_export


def _entry(status="processed"):
    base = {
        "schema": INBOX_SCHEMA,
        "schema_version": 1,
        "generated_at": "2026-08-12T12:00:00+00:00",
        "case_id": "case-1234567890abcdef",
        "input_index": 1,
        "status": status,
    }
    if status == "error":
        return {
            **base, "case_id": "case-0000000000000002", "input_index": 2,
            "error_type": "ValueError",
        }
    return {
        **base,
        "risk_tier": "high",
        "recommended_action": "quarantine_and_review",
        "assessment": {
            "detector": "tfidf-logreg",
            "detector_model": "tfidf-logreg-fraud.joblib",
            "detector_artifact_sha256": "a" * 64,
            "fraud_probability": 0.93,
            "label": "fraud",
            "threshold": 0.5,
            "threshold_source": "default",
            "policy_id": None,
            "evidence_codes": ["reply_to_domain_mismatch"],
            "url_count": 1,
            "attachment_count": 0,
        },
        "resilience": {
            "clean_flagged": True,
            "attack_count": 4,
            "eligible_attack_count": 4,
            "evasion_count": 1,
            "defense_recovery_count": 1,
        },
        "proof": {
            "file": "case-1234567890abcdef.lureproof.json",
            "artifact_type": "statement",
            "statement_sha256": "b" * 64,
            "signature_count": 0,
            "key_ids": [],
        },
    }




@pytest.mark.parametrize("output_format", [
    "json-array", "splunk-hec", "sentinel", "ocsf-1.8", "ecs-9.4", "stix-2.1",
])
@pytest.mark.parametrize("mutation", ["label", "flag", "eligibility", "downgrade"])
def test_exports_reject_contradictory_processed_claims(output_format, mutation):
    entry = _entry()
    if mutation == "label":
        entry["assessment"]["label"] = "benign"
    elif mutation == "flag":
        entry["resilience"]["clean_flagged"] = False
    elif mutation == "eligibility":
        entry["resilience"]["eligible_attack_count"] = 2
    else:
        entry["risk_tier"] = "low"
        entry["recommended_action"] = "continue_normal_controls"
    with pytest.raises(ValueError, match="inconsistent"):
        render_export([entry], output_format)


@pytest.mark.parametrize("field", ["case_id", "input_index"])
@pytest.mark.parametrize("output_format", [
    "json-array", "splunk-hec", "sentinel", "ocsf-1.8", "ecs-9.4", "stix-2.1",
])
def test_exports_reject_duplicate_manifest_identity(field, output_format):
    first, second = _entry(), _entry("error")
    second["case_id"] = "case-fedcba0987654321"
    second["input_index"] = 2
    second[field] = first[field]
    with pytest.raises(ValueError, match="duplicate"):
        render_export([first, second], output_format)


@pytest.mark.parametrize("field", ["case_id", "input_index"])
def test_manifest_loader_rejects_duplicate_identity(tmp_path, field):
    first, second = _entry(), _entry("error")
    second["case_id"] = "case-fedcba0987654321"
    second["input_index"] = 2
    second[field] = first[field]
    path = tmp_path / "duplicate.jsonl"
    path.write_text("\n".join(json.dumps(row) for row in (first, second)))
    with pytest.raises(ValueError, match="duplicate"):
        load_inbox_manifest(path)


def _below_threshold(entry):
    entry["assessment"]["fraud_probability"] = 0.1
    entry["assessment"]["label"] = "benign"
    entry["resilience"]["clean_flagged"] = False
    for name in ("eligible_attack_count", "evasion_count", "defense_recovery_count"):
        entry["resilience"][name] = 0
    return entry


def test_context_can_require_high_risk_despite_benign_detector_label():
    entry = _below_threshold(_entry())
    # Risk routing may depend on context omitted from minimized probability claims.
    assert json.loads(render_export([entry], "sentinel"))[0]["RiskTier"] == "high"


def test_below_threshold_attack_counts_cannot_be_eligible():
    entry = _below_threshold(_entry())
    entry["resilience"]["eligible_attack_count"] = 1
    with pytest.raises(ValueError, match="inconsistent"):
        render_export([entry], "json-array")


@pytest.mark.parametrize("probability,threshold", [(0.0, 0.0), (0.5, 0.5), (1.0, 1.0)])
def test_threshold_equality_is_flagged_including_zero(probability, threshold):
    entry = _entry()
    entry["assessment"]["fraud_probability"] = probability
    entry["assessment"]["threshold"] = threshold
    assert json.loads(render_export([entry], "sentinel"))[0]["Label"] == "fraud"


def test_direct_renderer_has_manifest_event_budget(monkeypatch):
    import lurescope.integrations as integrations

    monkeypatch.setattr(integrations, "MAX_INBOX_MESSAGES", 1)
    with pytest.raises(ValueError, match="event safety limit"):
        render_export([_entry(), _entry("error")], "json-array")


def test_rejected_claims_create_no_export_file(tmp_path):
    from lurescope.integrations import export_inbox_manifest

    entry = _entry()
    entry["assessment"]["label"] = "benign"
    path = tmp_path / "manifest.jsonl"
    output = tmp_path / "should-not-exist.json"
    path.write_text(json.dumps(entry), encoding="utf-8")
    before = path.read_bytes()
    with pytest.raises(ValueError, match="inconsistent"):
        export_inbox_manifest(path, output, "sentinel")
    assert not output.exists()
    assert path.read_bytes() == before


def _analyst_label(case_id, label):
    return {
        "schema": "https://github.com/immu4989/lurescope/spec/shadow-label/v1",
        "schema_version": 1,
        "labeled_at": "2026-08-12T13:00:00+00:00",
        "case_id": case_id,
        "label": label,
        "reason_code": "confirmed_external",
    }


def test_render_splunk_hec_wraps_each_event_as_ndjson():
    payload = render_export([_entry(), _entry("error")], "splunk-hec").decode()
    lines = [json.loads(line) for line in payload.splitlines()]
    assert len(lines) == 2
    assert lines[0]["sourcetype"] == "lurescope:inbox:v1"
    assert lines[0]["event"]["risk_tier"] == "high"
    assert lines[1]["event"]["error_type"] == "ValueError"


def test_render_sentinel_flattens_operational_fields():
    records = json.loads(render_export([_entry()], "sentinel"))
    assert records[0]["CaseId"] == "case-1234567890abcdef"
    assert records[0]["FraudProbability"] == 0.93
    assert records[0]["EvidenceCodes"] == ["reply_to_domain_mismatch"]
    assert records[0]["ProofStatementSha256"] == "b" * 64


def test_loader_rejects_mixed_schema_and_invalid_json(tmp_path):
    wrong = tmp_path / "wrong.jsonl"
    wrong.write_text('{"schema":"other","schema_version":1,"status":"processed"}\n')
    with pytest.raises(ValueError, match="not an inbox-manifest"):
        load_inbox_manifest(wrong)
    malformed = tmp_path / "malformed.jsonl"
    malformed.write_text("not-json\n")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_inbox_manifest(malformed)


@pytest.mark.parametrize("version", [True, 1.0])
def test_manifest_rejects_coerced_version(tmp_path, version):
    entry = _entry()
    entry["schema_version"] = version
    path = tmp_path / "manifest.jsonl"
    path.write_text(json.dumps(entry), encoding="utf-8")
    with pytest.raises(ValueError):
        load_inbox_manifest(path)


@pytest.mark.parametrize("mutation", ["duplicate", "surrogate", "overflow"])
def test_manifest_rejects_ambiguous_or_unrepresentable_json(tmp_path, mutation):
    entry = _entry()
    if mutation == "surrogate":
        entry["assessment"]["detector_model"] = "\ud800"
    elif mutation == "overflow":
        entry["assessment"]["threshold"] = 10 ** 1000
    payload = json.dumps(entry)
    if mutation == "duplicate":
        payload = payload.replace('"schema_version":', '"schema_version": 99, "schema_version":')
    path = tmp_path / "manifest.jsonl"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(ValueError):
        load_inbox_manifest(path)


def test_manifest_rejects_symlink(tmp_path):
    source = tmp_path / "source.jsonl"
    source.write_text(json.dumps(_entry()), encoding="utf-8")
    link = tmp_path / "linked.jsonl"
    link.symlink_to(source)
    with pytest.raises(ValueError):
        load_inbox_manifest(link)


def test_manifest_unicode_line_separator_is_content_not_jsonl_delimiter(tmp_path):
    entry = _entry()
    entry["assessment"]["detector_model"] = "local\u2028model"
    path = tmp_path / "manifest.jsonl"
    path.write_text(json.dumps(entry, ensure_ascii=False) + "\n", encoding="utf-8")
    assert load_inbox_manifest(path) == [entry]


@pytest.mark.parametrize("field", ["risk_tier", "label", "artifact_type"])
def test_manifest_unhashable_enum_is_a_validation_error(tmp_path, field):
    entry = _entry()
    target = (entry["assessment"] if field == "label" else
              entry["proof"] if field == "artifact_type" else entry)
    target[field] = []
    path = tmp_path / "manifest.jsonl"
    path.write_text(json.dumps(entry), encoding="utf-8")
    with pytest.raises(ValueError):
        load_inbox_manifest(path)


def test_export_rejects_fields_outside_the_privacy_schema(tmp_path):
    top_level = _entry()
    top_level["raw_subject"] = "sensitive subject"
    with pytest.raises(ValueError, match="unexpected field count: 1"):
        render_export([top_level], "splunk-hec")

    nested = _entry()
    nested["assessment"]["source_path"] = "/sensitive/mailbox/message.eml"
    with pytest.raises(ValueError, match="unexpected field count: 1"):
        render_export([nested], "sentinel")


def test_manifest_validation_error_does_not_echo_sensitive_field_names():
    entry = _entry()
    sensitive = "private-recipient@example.invalid\nINJECTED LOG LINE"
    entry["assessment"][sensitive] = "private body"
    with pytest.raises(ValueError) as error:
        render_export([entry], "sentinel")
    assert sensitive not in str(error.value)
    assert "private body" not in str(error.value)


def test_export_rejects_invalid_values_and_inconsistent_counters():
    probability = _entry()
    probability["assessment"]["fraud_probability"] = float("nan")
    with pytest.raises(ValueError, match="fraud_probability"):
        render_export([probability], "ocsf-1.8")

    routing = _entry()
    routing["recommended_action"] = "continue_normal_controls"
    with pytest.raises(ValueError, match="risk routing"):
        render_export([routing], "ecs-9.4")

    resilience = _entry()
    resilience["resilience"]["defense_recovery_count"] = 2
    with pytest.raises(ValueError, match="resilience counts"):
        render_export([resilience], "stix-2.1")


def test_cli_export_refuses_overwrite(tmp_path, capsys):
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(json.dumps(_entry()) + "\n")
    output = tmp_path / "sentinel.json"
    assert main([
        "export", str(manifest), "--format", "sentinel", "--out", str(output)
    ]) == 0
    assert os.stat(output).st_mode & 0o777 == 0o600
    assert "exported 1 events" in capsys.readouterr().out
    assert main([
        "export", str(manifest), "--format", "sentinel", "--out", str(output)
    ]) == 2
    assert "File exists" in capsys.readouterr().err


def test_render_ocsf_18_detection_finding_uses_required_class_fields():
    entry = _entry()
    labels = {entry["case_id"]: _analyst_label(entry["case_id"], "fraud")}
    records = json.loads(render_export([entry, _entry("error")], "ocsf-1.8", labels))

    assert len(records) == 1
    record = records[0]
    assert record["category_uid"] == 2
    assert record["class_uid"] == 2004
    assert record["activity_id"] == 1
    assert record["type_uid"] == 200401
    assert record["metadata"]["version"] == "1.8.0"
    assert record["finding_info"]["uid"] == entry["case_id"]
    assert record["is_alert"] is True
    assert record["unmapped"]["lurescope"]["analyst_label"] == "fraud"


def test_render_ecs_94_is_ndjson_and_downgrades_analyst_benign_alert():
    entry = _entry()
    labels = {entry["case_id"]: _analyst_label(entry["case_id"], "benign")}
    payload = render_export([entry], "ecs-9.4", labels).decode()
    records = [json.loads(line) for line in payload.splitlines()]

    assert len(records) == 1
    record = records[0]
    assert record["@timestamp"] == "2026-08-12T12:00:00.000Z"
    assert record["ecs"]["version"] == "9.4.0"
    assert record["event"]["kind"] == "event"
    assert record["event"]["category"] == ["email", "intrusion_detection"]
    assert record["labels"]["lurescope_analyst_label"] == "benign"
    assert "message" not in record
    assert "email" not in record


def test_render_stix_21_emits_only_actionable_or_confirmed_incidents():
    high = _entry()
    benign_labels = {
        high["case_id"]: _analyst_label(high["case_id"], "benign")
    }
    benign_bundle = json.loads(render_export([high], "stix-2.1", benign_labels))
    assert [item["type"] for item in benign_bundle["objects"]] == ["identity"]

    low_confirmed = deepcopy(high)
    low_confirmed["case_id"] = "case-fedcba0987654321"
    low_confirmed["proof"]["file"] = "case-fedcba0987654321.lureproof.json"
    low_confirmed["risk_tier"] = "low"
    low_confirmed["recommended_action"] = "continue_normal_controls"
    _below_threshold(low_confirmed)
    # This fixture represents no model/context cue, later confirmed by an analyst.
    low_confirmed["assessment"]["evidence_codes"] = []
    fraud_labels = {
        low_confirmed["case_id"]: _analyst_label(low_confirmed["case_id"], "fraud")
    }
    first = json.loads(render_export([low_confirmed], "stix-2.1", fraud_labels))
    assert first["type"] == "bundle"
    assert [item["type"] for item in first["objects"]] == ["identity", "incident"]
    incident = first["objects"][1]
    assert incident["spec_version"] == "2.1"
    assert incident["labels"] == ["fraud-lure", "risk-low", "analyst-fraud"]
    assert "objects" not in incident
    for value in (first["id"], first["objects"][0]["id"], incident["id"]):
        assert UUID(value.split("--", 1)[1]).version == 4


def test_standard_exports_reject_invalid_analyst_label_shape():
    entry = _entry()
    label = _analyst_label(entry["case_id"], "fraud")
    label["notes"] = "sensitive free text"
    with pytest.raises(ValueError, match="privacy allowlist"):
        render_export([entry], "ocsf-1.8", {entry["case_id"]: label})


def test_legacy_exports_reject_ignored_analyst_labels():
    entry = _entry()
    label = _analyst_label(entry["case_id"], "fraud")
    with pytest.raises(ValueError, match="supported only"):
        render_export([entry], "sentinel", {entry["case_id"]: label})


def test_cli_standard_export_applies_latest_shadow_label(tmp_path, capsys):
    manifest = tmp_path / "manifest.jsonl"
    entry = _entry()
    manifest.write_text(json.dumps(entry) + "\n")
    labels = tmp_path / "analyst-labels.jsonl"
    labels.write_text(json.dumps(_analyst_label(entry["case_id"], "benign")) + "\n")
    output = tmp_path / "ocsf.json"

    assert main([
        "export", str(manifest), "--format", "ocsf-1.8", "--labels", str(labels),
        "--out", str(output),
    ]) == 0
    assert json.loads(output.read_text())[0]["is_alert"] is False
    assert "exported 1 events" in capsys.readouterr().out
