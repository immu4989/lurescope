"""One-command operational pilot packaging, evidence, and tamper tests."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import socket
from datetime import datetime
from pathlib import Path

import jsonschema
import pytest

pytest.importorskip("sklearn")

from lurescope.cli import main
from lurescope.operational_pilot import (
    DEFAULT_FIXTURE_DIR,
    run_operational_pilot,
    verify_operational_pilot,
)

ROOT = Path(__file__).parents[1]


@pytest.fixture(scope="module")
def pilot_bundle_for_intake(tmp_path_factory):
    path = tmp_path_factory.mktemp("receipt-intake") / "pilot"
    run_operational_pilot(path)
    return path


@pytest.fixture(scope="module")
def receipt_for_intake(pilot_bundle_for_intake):
    return json.loads((pilot_bundle_for_intake / "operational-pilot-receipt.json").read_bytes())


def _rebind_synthetic_artifacts(bundle, *filenames):
    """Model a caller updating the unsigned artifact index, not forging a signature."""
    path = bundle / "operational-pilot-receipt.json"
    receipt = json.loads(path.read_bytes())
    for item in receipt["artifacts"]:
        if item["file"] in filenames:
            raw = (bundle / item["file"]).read_bytes()
            item.update(sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw))
    path.write_text(json.dumps(receipt), encoding="utf-8")


@pytest.mark.parametrize("mutation", [
    "observations", "status", "controls", "remarks", "duplicate_prop",
])
def test_oscal_must_reconstruct_not_just_bind_hashes(tmp_path, pilot_bundle_for_intake, mutation):
    output = tmp_path / "pilot"
    shutil.copytree(pilot_bundle_for_intake, output)
    path = output / "oscal-assessment-results.json"
    value = json.loads(path.read_bytes())
    body = value["assessment-results"]
    result = body["results"][0]
    if mutation == "observations":
        result["observations"] = []
    elif mutation == "status":
        result["observations"][0]["props"][2]["value"] = "fail"
    elif mutation == "controls":
        result["reviewed-controls"]["control-selections"][0]["include-controls"] = []
    elif mutation == "remarks":
        result["remarks"] = "This result authorizes deployment."
    else:
        prop = next(p for p in body["metadata"]["props"] if p["name"] == "pilot-gate-sha256")
        body["metadata"]["props"].insert(0, {**prop, "value": "f" * 64})
    path.write_text(json.dumps(value), encoding="utf-8")
    _rebind_synthetic_artifacts(output, path.name)
    before = path.read_bytes()
    with pytest.raises(ValueError):
        verify_operational_pilot(output)
    assert path.read_bytes() == before


def test_valid_signature_from_another_pilot_is_not_current_evidence(
    tmp_path, pilot_bundle_for_intake,
):
    other = tmp_path / "other"
    run_operational_pilot(other)
    output = tmp_path / "pilot"
    shutil.copytree(pilot_bundle_for_intake, output)
    for name in ("lureeval.dsse.json", "lureeval-public.pem"):
        (output / name).write_bytes((other / name).read_bytes())
    _rebind_synthetic_artifacts(output, "lureeval.dsse.json", "lureeval-public.pem")
    with pytest.raises(ValueError):
        verify_operational_pilot(output)


@pytest.mark.parametrize("section,key,value", [
    ("control", "threshold", 0.6), ("producer", "name", "another-producer"),
    ("producer", "issuer", "another-issuer"),
    ("protocol", "sampling", "operator_declared_other"),
    ("cohort", "plan_id", "another-plan"),
])
def test_signed_lureeval_claims_must_match_operational_workflow(
    tmp_path, pilot_bundle_for_intake, section, key, value,
):
    from lurebench.receipts import sign_statement

    from lurescope.operational_pilot import _ephemeral_keypair

    output = tmp_path / "pilot"
    shutil.copytree(pilot_bundle_for_intake, output)
    path = output / "lureeval.dsse.json"
    envelope = json.loads(path.read_bytes())
    statement = json.loads(base64.b64decode(envelope["payload"], validate=True))
    statement["predicate"][section][key] = value
    private_key, public_key = _ephemeral_keypair()
    # The producer validator and a real fresh signature accept this internally
    # valid statement. The operational verifier must additionally bind the run.
    envelope = sign_statement(statement, private_key)
    path.write_text(json.dumps(envelope), encoding="utf-8")
    (output / "lureeval-public.pem").write_bytes(public_key)
    _rebind_synthetic_artifacts(output, path.name, "lureeval-public.pem")
    with pytest.raises(ValueError):
        verify_operational_pilot(output)


@pytest.mark.parametrize("timestamp", [
    None, False, "yesterday", "2026-11-19T00:00:00", "2000-01-01T00:00:00Z",
])
def test_shadow_report_timestamp_must_be_valid_and_not_predate_run(
    tmp_path, pilot_bundle_for_intake, timestamp,
):
    output = tmp_path / "pilot"
    shutil.copytree(pilot_bundle_for_intake, output)
    path = output / "shadow-report.json"
    report = json.loads(path.read_bytes())
    report["generated_at"] = timestamp
    path.write_text(json.dumps(report), encoding="utf-8")
    _rebind_synthetic_artifacts(output, path.name)
    with pytest.raises(ValueError):
        verify_operational_pilot(output)


def test_operational_receipt_cannot_predate_its_run(tmp_path, pilot_bundle_for_intake):
    output = tmp_path / "pilot"
    shutil.copytree(pilot_bundle_for_intake, output)
    path = output / "operational-pilot-receipt.json"
    receipt = json.loads(path.read_bytes())
    receipt["generated_at"] = "2000-01-01T00:00:00Z"
    path.write_text(json.dumps(receipt), encoding="utf-8")
    with pytest.raises(ValueError):
        verify_operational_pilot(output)


def test_historical_self_reported_versions_preserve_same_v1_reconstruction(
    tmp_path, pilot_bundle_for_intake,
):
    from lurebench.receipts import sign_statement

    from lurescope.operational_pilot import _ephemeral_keypair

    output = tmp_path / "pilot"
    shutil.copytree(pilot_bundle_for_intake, output)
    oscal_path = output / "oscal-assessment-results.json"
    oscal = json.loads(oscal_path.read_bytes())
    for prop in oscal["assessment-results"]["metadata"]["props"]:
        if prop["name"] == "lurescope-version":
            prop["value"] = "0.10.0"
    oscal_path.write_text(json.dumps(oscal), encoding="utf-8")
    path = output / "lureeval.dsse.json"
    envelope = json.loads(path.read_bytes())
    statement = json.loads(base64.b64decode(envelope["payload"], validate=True))
    statement["predicate"]["producer"]["version"] = "0.10.0"
    private_key, public_key = _ephemeral_keypair()
    path.write_text(json.dumps(sign_statement(statement, private_key)), encoding="utf-8")
    (output / "lureeval-public.pem").write_bytes(public_key)
    _rebind_synthetic_artifacts(output, path.name, "lureeval-public.pem", oscal_path.name)
    before = {p.name: p.read_bytes() for p in output.iterdir()}
    assert verify_operational_pilot(output)["status"] == "verified"
    assert {p.name: p.read_bytes() for p in output.iterdir()} == before


def test_operational_verifier_refuses_an_aggregate_artifact(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from lurescope import operational_pilot

    (tmp_path / "lureeval-public.pem").write_bytes(b"synthetic")
    aggregate = SimpleNamespace(authenticated=True, statement={"predicateType": "aggregate"})
    monkeypatch.setattr(
        operational_pilot, "load_verified_artifact", lambda *args, **kwargs: aggregate,
    )
    with pytest.raises(ValueError, match="single-cohort"):
        operational_pilot._verify_lureeval(tmp_path)


@pytest.mark.parametrize("section,field,value", [
    (None, "schema_version", True), (None, "schema_version", 1.0),
    ("workflow", "candidate_count", 6.0), ("workflow", "duplicate_count", True),
    ("privacy", "synthetic_only", 1), ("privacy", "network_required", 0),
    ("verification", "pilot_gate_passed", 1),
])
def test_operational_receipt_rejects_coerced_claim_types(receipt_for_intake, section, field, value):
    from lurescope.operational_pilot import _validate_receipt

    receipt = json.loads(json.dumps(receipt_for_intake))
    (receipt[section] if section else receipt)[field] = value
    with pytest.raises(ValueError):
        _validate_receipt(receipt)


@pytest.mark.parametrize("reader", ["assurance", "operational", "scuba"])
@pytest.mark.parametrize("payload", [
    b'{"x": 1e999}', b'{"x": "\\ud800"}', b'{"x": ' + b'[' * 129 + b'0' + b']' * 129 + b'}',
])
def test_operational_parsers_reject_unrepresentable_json(tmp_path, reader, payload):
    from lurescope import assurance, operational_pilot, scuba

    path = tmp_path / "evidence.json"
    path.write_bytes(payload)
    readers = {
        "assurance": lambda: assurance._load_json(path),
        "operational": lambda: operational_pilot._strict_json(payload, "evidence"),
        "scuba": lambda: scuba._parse_json_object(payload, "evidence"),
    }
    with pytest.raises(ValueError):
        readers[reader]()


def test_receipt_cannot_substitute_the_other_reviewed_model_pin(tmp_path):
    from lurescope.operational_pilot import LEGACY_DETECTOR_SHA256

    output = tmp_path / "pilot"
    run_operational_pilot(output)
    path = output / "operational-pilot-receipt.json"
    receipt = json.loads(path.read_text())
    receipt["workflow"]["detector_artifact_sha256"] = LEGACY_DETECTOR_SHA256
    path.write_text(json.dumps(receipt))
    with pytest.raises(ValueError, match="control binding"):
        verify_operational_pilot(output)


def _property(document: dict, name: str) -> str:
    properties = document["assessment-results"]["metadata"]["props"]
    matches = [item["value"] for item in properties if item["name"] == name]
    assert len(matches) == 1
    return matches[0]


def test_packaged_fixtures_are_byte_identical_to_reviewed_source_examples():
    source = ROOT / "examples" / "shadow-pilot" / "eml"
    assert {item.name for item in source.iterdir()} == {
        item.name for item in DEFAULT_FIXTURE_DIR.glob("*.eml")
    }
    for path in source.iterdir():
        assert path.read_bytes() == (DEFAULT_FIXTURE_DIR / path.name).read_bytes()


def test_one_command_pilot_is_offline_private_cross_bound_and_schema_valid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    def network_forbidden(*args, **kwargs):
        raise AssertionError("operational pilot attempted a network connection")

    monkeypatch.setattr(socket, "socket", network_forbidden)
    output = tmp_path / "operational-pilot"
    assert main(["pilot", "run", "--out", str(output)]) == 0
    assert "OPERATIONAL PILOT CREATED: PASS" in capsys.readouterr().out
    receipt_path = output / "operational-pilot-receipt.json"
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))

    schema = json.loads(
        (ROOT / "spec" / "operational-pilot-receipt-v1.schema.json").read_text(
            encoding="utf-8"
        )
    )
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.Draft202012Validator(
        schema, format_checker=jsonschema.FormatChecker()
    ).validate(receipt)
    assert receipt["status"] == "verified"
    assert receipt["workflow"]["pilot_gate_verdict"] == "pass"
    assert len(receipt["artifacts"]) == 17
    assert "case-" not in json.dumps(receipt)
    assert "example.invalid" not in json.dumps(receipt)
    assert os.stat(output).st_mode & 0o777 == 0o700
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in output.iterdir())
    assert all(b"PRIVATE KEY" not in path.read_bytes() for path in output.iterdir())

    plan = json.loads((output / "pilot-plan.json").read_text(encoding="utf-8"))
    run = json.loads((output / "shadow-run.json").read_text(encoding="utf-8"))
    gate = json.loads((output / "pilot-gate.json").read_text(encoding="utf-8"))
    assert datetime.fromisoformat(plan["created_at"]) <= datetime.fromisoformat(
        run["generated_at"]
    )
    assert datetime.fromisoformat(run["generated_at"]) <= datetime.fromisoformat(
        gate["generated_at"]
    )

    gate_digest = hashlib.sha256((output / "pilot-gate.json").read_bytes()).hexdigest()
    envelope = json.loads((output / "lureeval.dsse.json").read_text(encoding="utf-8"))
    statement = json.loads(base64.b64decode(envelope["payload"], validate=True))
    assert statement["predicate"]["cohort"]["gate_sha256"] == gate_digest
    oscal = json.loads(
        (output / "oscal-assessment-results.json").read_text(encoding="utf-8")
    )
    assert _property(oscal, "pilot-gate-sha256") == gate_digest
    assert "findings" not in oscal["assessment-results"]["results"][0]
    assert {
        "siem-ocsf-1.8.json",
        "siem-sentinel.json",
        "siem-splunk-hec.jsonl",
    } <= {path.name for path in output.iterdir()}

    assert main(["pilot", "verify", str(output)]) == 0
    assert "OPERATIONAL PILOT VERIFIED: PASS" in capsys.readouterr().out
    original = receipt_path.read_bytes()
    assert main(["pilot", "run", "--out", str(output)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert receipt_path.read_bytes() == original


def test_operational_pilot_detects_export_tampering_without_rewriting(tmp_path: Path):
    output = tmp_path / "operational-pilot"
    run_operational_pilot(output)
    target = output / "siem-sentinel.json"
    original = target.read_bytes()
    target.write_bytes(original + b"\n")

    with pytest.raises(ValueError, match="artifact binding failed"):
        verify_operational_pilot(output)
    assert target.read_bytes() == original + b"\n"


def test_operational_pilot_refuses_fixture_tampering_before_output(tmp_path: Path):
    fixture_copy = tmp_path / "fixtures"
    shutil.copytree(DEFAULT_FIXTURE_DIR, fixture_copy)
    target = fixture_copy / "05-benign-agenda.eml"
    target.write_bytes(target.read_bytes() + b"\nchanged\n")
    output = tmp_path / "must-not-exist"

    with pytest.raises(ValueError, match="fixture digest changed"):
        run_operational_pilot(output, fixture_dir=fixture_copy)
    assert not output.exists()
