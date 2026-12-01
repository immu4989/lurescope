"""Stored claims cannot downgrade their own score or context evidence."""

import base64
import json
import math
from copy import deepcopy
from email.message import EmailMessage
from types import SimpleNamespace

import pytest
from test_integrations import _below_threshold, _entry

from lurescope.email_risk import minimum_email_risk, validate_email_risk_claim
from lurescope.integrations import EXPORT_FORMATS, load_inbox_manifest, render_export
from lurescope.proof import create_email_proof, verify_proof, write_proof


@pytest.mark.parametrize("header", [
    b"Authentication-Results: mx.example; spf/2=fail\n",
    b"Authentication-Results: mx.example; spf=fail\n",
    b"From: sender@example.test\nReply-To: reply@other.example\n",
])
def test_proof_cannot_hide_context_review_with_benign_content_label(header):
    statement = create_email_proof(b"Subject: Notes\n" + header + b"\nRoutine notes.",
                                   detector_name="heuristic-v0")
    assessment = statement["predicate"]["assessment"]
    assert assessment["label"] == "benign" and assessment["risk_tier"] == "review"
    assert verify_proof(statement)["valid"]
    assessment["risk_tier"] = "low"
    result = verify_proof(statement)
    assert not result["valid"]
    assert any("risk_tier" in item for item in result["errors"])


@pytest.mark.parametrize("output_format", EXPORT_FORMATS)
@pytest.mark.parametrize("code,risk", [
    ("authentication_results_uninterpreted", "low"),
    ("archive_attachment", "low"), ("future_review_cue", "low"),
    ("executable_attachment", "low"), ("executable_attachment", "review"),
])
def test_every_export_rejects_context_downgrade(output_format, code, risk):
    entry = _below_threshold(_entry())
    entry["assessment"]["evidence_codes"] = [code]
    entry["risk_tier"] = risk
    entry["recommended_action"] = (
        "continue_normal_controls" if risk == "low" else "hold_and_verify_sender"
    )
    with pytest.raises(ValueError, match="inconsistent"):
        render_export([entry], output_format)


def test_manifest_loader_rejects_context_downgrade(tmp_path):
    entry = _below_threshold(_entry())
    entry.update(risk_tier="low", recommended_action="continue_normal_controls")
    source = tmp_path / "manifest.jsonl"
    source.write_text(json.dumps(entry) + "\n")
    with pytest.raises(ValueError, match="inconsistent"):
        load_inbox_manifest(source)


@pytest.mark.parametrize("probability,threshold,codes,expected", [
    (.1, .5, [], "low"), (.3, .5, [], "review"),
    (math.nextafter(.3, 0), .5, [], "low"),
    (math.nextafter(.3, 1), .5, [], "review"),
    (.5, .5, [], "high"), (math.nextafter(.5, 0), .5, [], "review"),
    (0., 0., [], "high"), (1., 1., [], "high"),
    (0., .5, ["future_context"], "review"),
    (0., .5, ["executable_attachment"], "high"),
    (.1, 1., ["archive_attachment", "executable_attachment"], "high"),
    (0., math.ulp(0.), [], "low"),
])
def test_existing_threshold_and_context_rules(probability, threshold, codes, expected):
    assert minimum_email_risk(probability, threshold, codes) == expected
    ranks = ["low", "review", "high"]
    for risk in ranks:
        if ranks.index(risk) < ranks.index(expected):
            with pytest.raises(ValueError, match="inconsistent"):
                validate_email_risk_claim(risk, probability, threshold, codes)
        else:
            assert validate_email_risk_claim(risk, probability, threshold, codes) is None


@pytest.mark.parametrize("value", [True, False, None, ".5", [], -1, 2, float("nan"), float("inf")])
@pytest.mark.parametrize("field", ["probability", "threshold"])
def test_invalid_probability_claims_fail_closed(value, field):
    values = {"probability": .1, "threshold": .5, "evidence_codes": []}
    values[field] = value
    with pytest.raises(ValueError):
        minimum_email_risk(**values)


@pytest.mark.parametrize("codes", [None, "cue", [{}], [False], [""], ["x" * 101],
                                   ["same", "same"], [str(i) for i in range(33)]])
def test_invalid_or_unbounded_context_claims_reject(codes):
    with pytest.raises(ValueError):
        minimum_email_risk(.1, .5, codes)


@pytest.mark.parametrize("risk", [None, [], 1, "LOW", " low", "unknown"])
def test_invalid_risk_declarations_reject(risk):
    with pytest.raises(ValueError):
        validate_email_risk_claim(risk, .1, .5, [])


def test_minimum_agrees_with_actual_triage_in_finite_grid(monkeypatch):
    from lurescope import triage
    for threshold in (0., math.ulp(0.), .1, .5, 1.):
        for probability in (0., math.ulp(0.), .1, .3, .5, .9, 1.):
            for codes in ([], ["synthetic_medium"], ["executable_attachment"]):
                scored = SimpleNamespace(
                    fraud_probability=probability, threshold=threshold,
                    label="fraud" if probability >= threshold else "benign", detector="synthetic",
                    threshold_source="request", policy_id=None, signals=[],
                )
                evidence = [triage.Evidence(
                    code, "high" if code == "executable_attachment" else "medium",
                    "Synthetic", "Synthetic",
                ) for code in codes]
                monkeypatch.setattr(triage.service, "score", lambda *a, value=scored, **k: value)
                monkeypatch.setattr(triage, "_context_evidence", lambda *a, value=evidence: value)
                observed = triage.triage_email(b"Subject: Synthetic\n\nRoutine notes.")
                assert minimum_email_risk(probability, threshold, codes) == observed.risk_tier


@pytest.mark.parametrize("risk", ["review", "low"])
def test_executable_cue_cannot_be_downgraded_in_proof_or_publication(tmp_path, risk):
    message = EmailMessage()
    message["Subject"] = "Notes"
    message.set_content("Routine notes.")
    message.add_attachment(b"synthetic-not-executed", maintype="application",
                           subtype="octet-stream", filename="fixture.js")
    statement = create_email_proof(message.as_bytes(), detector_name="heuristic-v0")
    assessment = statement["predicate"]["assessment"]
    assert assessment["label"] == "benign" and assessment["risk_tier"] == "high"
    assert assessment["evidence_codes"] == ["executable_attachment"]
    assessment["risk_tier"] = risk
    assert not verify_proof(statement)["valid"]
    target = tmp_path / "existing.json"
    target.write_bytes(b"previous reviewed evidence")
    with pytest.raises(FileExistsError):
        write_proof(target, statement)
    assert target.read_bytes() == b"previous reviewed evidence"
    new_target = tmp_path / "invalid.json"
    with pytest.raises(ValueError):
        write_proof(new_target, statement)
    assert not new_target.exists()


def test_valid_signature_does_not_waive_inconsistent_claims():
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from lurescope import proof
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    statement = create_email_proof(
        b"Subject: Notes\nAuthentication-Results: mx.example; spf=fail\n\nRoutine notes.",
        detector_name="heuristic-v0",
    )
    statement["predicate"]["assessment"]["risk_tier"] = "low"
    payload = json.dumps(statement).encode()
    signature = key.sign(proof._pae(proof.DSSE_PAYLOAD_TYPE, payload), ec.ECDSA(hashes.SHA256()))
    envelope = {"payloadType": proof.DSSE_PAYLOAD_TYPE,
                "payload": base64.b64encode(payload).decode(),
                "signatures": [{"keyid": proof._public_key_id(key.public_key()),
                                "sig": base64.b64encode(signature).decode()}]}
    result = verify_proof(envelope, public, require_signature=True)
    assert result["authenticated"] and not result["valid"] and not result["schema_valid"]
    assert any("risk_tier" in item for item in result["errors"])


@pytest.mark.parametrize("probability,expected", [(math.nextafter(.3, 0), True), (.3, False)])
def test_manifest_review_band_equality_is_not_rounded_away(probability, expected):
    entry = _below_threshold(_entry())
    entry["assessment"].update(fraud_probability=probability, evidence_codes=[])
    entry.update(risk_tier="low", recommended_action="continue_normal_controls")
    if expected:
        assert render_export([entry], "json-array")
    else:
        with pytest.raises(ValueError, match="inconsistent"):
            render_export([entry], "json-array")


def test_higher_tiers_remain_valid_without_rewriting_sources():
    entry = _below_threshold(_entry())
    entry["assessment"]["evidence_codes"] = []
    before = deepcopy(entry)
    assert json.loads(render_export([entry], "json-array"))[0]["risk_tier"] == "high"
    assert entry == before
