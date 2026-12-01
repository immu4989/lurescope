"""Cross-repository LureEval receipt production and authentication tests."""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import os
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

pytest.importorskip("sklearn")

from lurebench.receipts import validate_receipt_statement

from lurescope.cli import main
from lurescope.lureeval import (
    build_lureeval_statement,
    create_lureeval_receipt,
    verify_lureeval_receipt,
)
from scripts.run_golden_pilot import run_golden_pilot


def _policy_control(tmp_path, *, bound=False):
    from policy_fixtures import write_policy

    path = tmp_path / "policy.json"
    policy = write_policy(path, artifact="a" * 64 if bound else None)
    plan = {"control": {
        "detector": policy["detector"], "threshold": policy["threshold"],
        "policy_id": policy["policy_id"], "detector_artifact_sha256": "a" * 64,
    }}
    return path, plan


@pytest.mark.parametrize("field,value", [
    ("detector", "heuristic-v0"), ("threshold", .123),
])
def test_receipt_policy_must_match_registered_control(tmp_path, field, value):
    from lurescope.lureeval import _control

    path, plan = _policy_control(tmp_path)
    plan["control"][field] = value
    with pytest.raises(ValueError, match="registered"):
        _control(plan, path)


def test_bound_receipt_policy_must_match_registered_artifact(tmp_path):
    from lurescope.lureeval import _control

    path, plan = _policy_control(tmp_path, bound=True)
    plan["control"]["detector_artifact_sha256"] = "d" * 64
    with pytest.raises(ValueError, match="registered"):
        _control(plan, path)


def test_receipt_policy_cannot_hash_one_read_and_validate_another(tmp_path, monkeypatch):
    from lurescope import lureeval

    path, plan = _policy_control(tmp_path)
    original_load = lureeval.load_policy

    def replace_before_load(filename, **kwargs):
        payload = json.loads(path.read_text())
        payload["validation_sha256"] = "e" * 64
        path.write_text(json.dumps(payload))
        return original_load(filename, **kwargs)

    monkeypatch.setattr(lureeval, "load_policy", replace_before_load)
    with pytest.raises(ValueError, match="digest mismatch"):
        lureeval._control(plan, path)


@pytest.mark.parametrize("bound", [False, True])
def test_receipt_policy_keeps_matching_controls_and_exact_byte_digest(tmp_path, bound):
    from lurescope.lureeval import _control

    path, plan = _policy_control(tmp_path, bound=bound)
    raw = path.read_bytes()
    assert _control(plan, path) == {
        **plan["control"], "policy_sha256": hashlib.sha256(raw).hexdigest(),
    }
    assert path.read_bytes() == raw


def _golden_bundle(tmp_path: Path) -> Path:
    bundle = tmp_path / "golden-pilot"
    receipt = run_golden_pilot(bundle)
    assert receipt["outcome"]["verdict"] == "pass"
    return bundle


def _receipt_schema() -> dict:
    resource = importlib.resources.files("lurebench") / "spec/lureeval-receipt-v1.schema.json"
    if resource.is_file():
        return json.loads(resource.read_text(encoding="utf-8"))
    pinned_schema = Path(__file__).parent / "vendor/lureeval/receipt-v1.schema.json"
    return json.loads(pinned_schema.read_text(encoding="utf-8"))


def test_unsigned_reconstruction_matches_publication_without_changing_bundle(tmp_path):
    bundle = _golden_bundle(tmp_path)
    options = {
        "receipt_id": "11111111-1111-4111-8111-111111111111",
        "generated_at": "2099-01-01T00:00:00Z",
    }
    before = {p.name: p.read_bytes() for p in bundle.iterdir() if p.is_file()}
    reconstructed = build_lureeval_statement(bundle, **options)
    published = create_lureeval_receipt(
        bundle, tmp_path / "receipt.json", refresh_gate=False, **options,
    )
    assert reconstructed == published
    assert {p.name: p.read_bytes() for p in bundle.iterdir() if p.is_file()} == before


def test_create_receipt_from_current_pilot_gate_is_private_and_schema_valid(tmp_path):
    bundle = _golden_bundle(tmp_path)
    output = tmp_path / "site-receipt.json"

    artifact = create_lureeval_receipt(
        bundle,
        output,
        sampling="complete_population",
        minimum_slice_count=10,
        issuer="Synthetic Golden Pilot",
    )

    validate_receipt_statement(artifact)
    Draft202012Validator(_receipt_schema(), format_checker=FormatChecker()).validate(artifact)
    predicate = artifact["predicate"]
    assert predicate["producer"]["name"] == "lurescope"
    assert predicate["cohort"]["source_type"] == "shadow_inbox"
    assert predicate["cohort"]["processed_count"] == 5
    assert predicate["cohort"]["evaluated_count"] == 5
    assert predicate["outcome"]["pilot_gate"]["verdict"] == "pass"
    assert predicate["privacy"]["suppressed_slice_count"] == 4
    assert predicate["slices"] == []
    assert os.stat(output).st_mode & 0o777 == 0o600

    serialized = output.read_text(encoding="utf-8")
    for forbidden in (
        "case-",
        "example.invalid",
        "Benefits enrollment",
        "bank account",
        str(bundle),
    ):
        assert forbidden not in serialized
    with pytest.raises(FileExistsError):
        create_lureeval_receipt(bundle, output, minimum_slice_count=10)


def test_signed_receipt_authenticates_and_tampering_fails(tmp_path):
    cryptography = pytest.importorskip("cryptography")
    assert cryptography
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    private = ec.generate_private_key(ec.SECP256R1())
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    bundle = _golden_bundle(tmp_path)
    output = tmp_path / "site-receipt.dsse.json"
    create_lureeval_receipt(
        bundle,
        output,
        minimum_slice_count=10,
        signing_key_pem=private_pem,
    )

    verified = verify_lureeval_receipt(output, public_key_pem=public_pem, require_signature=True)
    assert verified["valid"] is True
    assert verified["signed"] is True
    assert verified["authenticated"] is True
    assert len(verified["key_ids"]) == 1

    envelope = json.loads(output.read_text())
    envelope["signatures"][0]["sig"] = "AAAA"
    output.write_text(json.dumps(envelope), encoding="utf-8")
    with pytest.raises(ValueError, match="no DSSE signature"):
        verify_lureeval_receipt(output, public_key_pem=public_pem, require_signature=True)


def test_cli_creates_and_verifies_unsigned_receipt(tmp_path, capsys):
    bundle = _golden_bundle(tmp_path)
    output = tmp_path / "site-receipt.json"

    assert (
        main(
            [
                "lureeval",
                "create",
                str(bundle),
                "--out",
                str(output),
                "--sampling",
                "consecutive_sample",
                "--minimum-slice-count",
                "10",
            ]
        )
        == 0
    )
    assert "unsigned statement" in capsys.readouterr().out
    assert main(["lureeval", "verify", str(output)]) == 0
    verification = json.loads(capsys.readouterr().out)
    assert verification["valid"] is True
    assert verification["signed"] is False
