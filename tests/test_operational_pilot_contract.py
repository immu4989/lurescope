"""The fixed synthetic pilot must reconstruct even under a freshly rebound index."""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from lurescope.assurance import export_assurance_results
from lurescope.integrations import export_inbox_manifest
from lurescope.lureeval import create_lureeval_receipt
from lurescope.operational_pilot import (
    DEFAULT_FIXTURE_DIR,
    run_operational_pilot,
    verify_operational_pilot,
)
from lurescope.shadow import append_analyst_label, run_shadow_inbox

RECEIPT = "operational-pilot-receipt.json"
REVIEWED_FIXTURE_SHA256 = "ae6848bcba5f69cf39326f7a21c107a493bcd4636514ddac10a9e8fada382266"


@pytest.fixture(scope="module")
def reviewed_pilot(tmp_path_factory):
    bundle = tmp_path_factory.mktemp("reviewed-pilot") / "pilot"
    receipt = run_operational_pilot(bundle)
    assert receipt["workflow"]["fixture_set_sha256"] == REVIEWED_FIXTURE_SHA256
    return bundle


def _write_receipt(bundle: Path, receipt: dict) -> None:
    for row in receipt["artifacts"]:
        raw = (bundle / row["file"]).read_bytes()
        row.update(sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw))
    (bundle / RECEIPT).write_text(
        json.dumps(receipt, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )


def _assert_rejected(bundle: Path) -> None:
    before = {path.name: path.read_bytes() for path in bundle.iterdir()}
    with pytest.raises(ValueError):
        verify_operational_pilot(bundle)
    assert {path.name: path.read_bytes() for path in bundle.iterdir()} == before


def test_receipt_cannot_claim_another_fixture_set(tmp_path, reviewed_pilot):
    bundle = shutil.copytree(reviewed_pilot, tmp_path / "pilot")
    receipt = json.loads((bundle / RECEIPT).read_bytes())
    receipt["workflow"]["fixture_set_sha256"] = hashlib.sha256(b"another cohort").hexdigest()
    _write_receipt(bundle, receipt)
    _assert_rejected(bundle)


@pytest.mark.parametrize("filename", ["shadow-report.md", "pilot-gate.md"])
@pytest.mark.parametrize("suffix", [b"\n", b"\nApproved for deployment.\n"])
def test_markdown_must_match_exactly_even_with_updated_receipt(
    tmp_path, reviewed_pilot, filename, suffix
):
    bundle = shutil.copytree(reviewed_pilot, tmp_path / "pilot")
    report = bundle / filename
    report.write_bytes(report.read_bytes() + suffix)
    _write_receipt(bundle, json.loads((bundle / RECEIPT).read_bytes()))
    _assert_rejected(bundle)


def _replay(tmp_path, reviewed_pilot, inputs, labels, *, edit_manifest=None) -> Path:
    """Use the general Shadow workflow so all downstream evidence genuinely agrees."""
    plan = tmp_path / "plan"
    plan.mkdir(mode=0o700)
    for name in ("pilot-plan.json", "assurance-profile.json", "oscal-assessment-plan.json"):
        shutil.copy2(reviewed_pilot / name, plan / name)

    bundle = tmp_path / "pilot"
    run = run_shadow_inbox(
        inputs, bundle, input_format="eml", detector_name="tfidf-logreg", threshold=0.5
    )
    assert len(run.inbox.items) == 5 and run.discovery.duplicate_count == 1
    if edit_manifest is not None:
        manifest = bundle / "manifest.jsonl"
        rows = [json.loads(line) for line in manifest.read_bytes().splitlines()]
        edit_manifest(rows)
        raw = b"".join(json.dumps(row, sort_keys=True).encode() + b"\n" for row in rows)
        manifest.write_bytes(raw)
        summary = run.inbox.summary | {"manifest_sha256": hashlib.sha256(raw).hexdigest()}
        (bundle / "summary.json").write_text(
            json.dumps(summary, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
    for index, label, reason in labels:
        append_analyst_label(bundle, run.inbox.items[index - 1].case_id, label, reason)
    results = export_assurance_results(bundle, plan)
    assert results["gate"]["verdict"] == "pass"

    key = ec.generate_private_key(ec.SECP256R1())
    public = bundle / "lureeval-public.pem"
    public.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    public.chmod(0o600)
    create_lureeval_receipt(
        bundle,
        bundle / "lureeval.dsse.json",
        sampling="complete_population",
        issuer="lurescope-synthetic-operational-pilot",
        signing_key_pem=key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        refresh_gate=False,
    )
    for filename, output_format in (
        ("siem-ocsf-1.8.json", "ocsf-1.8"),
        ("siem-sentinel.json", "sentinel"),
        ("siem-splunk-hec.jsonl", "splunk-hec"),
    ):
        export_inbox_manifest(
            bundle / "manifest.jsonl",
            bundle / filename,
            output_format,
            labels_path=bundle / "analyst-labels.jsonl" if output_format == "ocsf-1.8" else None,
        )

    shutil.copy2(reviewed_pilot / RECEIPT, bundle / RECEIPT)
    receipt = json.loads((bundle / RECEIPT).read_bytes())
    receipt["generated_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
    _write_receipt(bundle, receipt)
    return bundle


@pytest.fixture
def inputs():
    return sorted(DEFAULT_FIXTURE_DIR.glob("*.eml"))


@pytest.fixture
def labels():
    return [(i, "fraud", "confirmed_external") for i in range(1, 5)] + [
        (5, "benign", "known_legitimate")
    ]


def test_independently_replayed_reviewed_cohort_verifies(tmp_path, reviewed_pilot, inputs, labels):
    bundle = _replay(tmp_path, reviewed_pilot, inputs, labels)
    assert verify_operational_pilot(bundle) == json.loads((bundle / RECEIPT).read_bytes())


@pytest.mark.parametrize("index", [1, 5])
def test_valid_but_unreviewed_reason_is_rejected(tmp_path, reviewed_pilot, inputs, labels, index):
    _, label, _ = labels[index - 1]
    labels[index - 1] = (index, label, "other")
    _assert_rejected(_replay(tmp_path, reviewed_pilot, inputs, labels))


def test_extra_revision_is_rejected_even_if_identical(tmp_path, reviewed_pilot, inputs, labels):
    labels.append(labels[0])
    _assert_rejected(_replay(tmp_path, reviewed_pilot, inputs, labels))


def test_manifest_indices_cannot_be_reassigned(tmp_path, reviewed_pilot, inputs, labels):
    def reassign(rows):
        rows[0]["input_index"], rows[1]["input_index"] = 2, 1

    _assert_rejected(_replay(tmp_path, reviewed_pilot, inputs, labels, edit_manifest=reassign))


def test_manifest_assessment_must_match_its_proof(tmp_path, reviewed_pilot, inputs, labels):
    def change_count(rows):
        rows[2]["assessment"]["url_count"] += 1

    _assert_rejected(_replay(tmp_path, reviewed_pilot, inputs, labels, edit_manifest=change_count))


def test_proofs_must_match_reviewed_input_indices(tmp_path, reviewed_pilot, inputs, labels):
    # Both cases have the same reviewed label and reason; the set of messages is unchanged.
    inputs[0], inputs[1] = inputs[1], inputs[0]
    _assert_rejected(_replay(tmp_path, reviewed_pilot, inputs, labels))


def test_proof_must_commit_to_exact_fixture_bytes(tmp_path, reviewed_pilot, inputs, labels):
    # Only change one byte in an unscored header, preserving size and scored content.
    original = inputs[0].read_bytes()
    modified = original.replace(b"synthetic-qr-001", b"synthetic-qr-901")
    assert modified != original
    inputs[0] = tmp_path / inputs[0].name
    inputs[0].write_bytes(modified)
    _assert_rejected(_replay(tmp_path, reviewed_pilot, inputs, labels))
