"""Independent negative controls for the fixed synthetic pilot."""

import json
from hashlib import sha256

import pytest

from lurescope import assurance, cli, operational_pilot
from lurescope.pilot_attempt import make_attempt

PLAN = json.dumps({
    "schema": "lure-pilot-replication-plan-v1", "study_id": "ab" * 16,
    "slots": 1, "target_seconds": 60,
}).encode()
PIN = sha256(PLAN).hexdigest()
RECEIPT = "operational-pilot-receipt.json"


@pytest.mark.parametrize("artifact", ["pilot-plan.json", "*.lureproof.json", RECEIPT])
def test_external_alias_to_any_bundle_role_is_rejected(tmp_path, artifact):
    bundle = tmp_path / "pilot"
    operational_pilot.run_operational_pilot(bundle)
    target = next(bundle.glob(artifact))
    (tmp_path / "alias").hardlink_to(target)
    with pytest.raises(ValueError, match="single-link"):
        operational_pilot.verify_operational_pilot(bundle)


def test_surplus_artifact_is_not_opened(tmp_path, monkeypatch):
    bundle = tmp_path / "pilot"
    operational_pilot.run_operational_pilot(bundle)
    (bundle / "unrelated").touch(mode=0o600)
    monkeypatch.setattr(operational_pilot, "_read_regular",
                        lambda *args, **kwargs: pytest.fail("opened before inventory check"))
    with pytest.raises(ValueError):
        operational_pilot.verify_operational_pilot(bundle)


def test_verified_attempt_requires_summary_to_match_salted_proofs(tmp_path):
    bundle = tmp_path.resolve() / "pilot"
    receipt = operational_pilot.run_operational_pilot(bundle)
    summary = bundle / "summary.json"
    data = json.loads(summary.read_bytes())
    assert data["privacy_profile"] == "salted-commitment"
    data["privacy_profile"] = "correlatable"
    raw = json.dumps(data).encode()
    summary.write_bytes(raw)
    row = next(item for item in receipt["artifacts"] if item["file"] == summary.name)
    row.update(bytes=len(raw), sha256=sha256(raw).hexdigest())
    updated = json.dumps(receipt).encode()
    (bundle / RECEIPT).write_bytes(updated)
    with pytest.raises(ValueError):
        make_attempt(PLAN, PIN, 1, bundle=bundle, receipt_sha256=sha256(updated).hexdigest())


def test_operational_receipt_cannot_predate_its_fixture_proofs(tmp_path, monkeypatch):
    # Only the proof clock changes. The real gate, signature and verifier still run.
    monkeypatch.setattr("lurescope.proof._timestamp", lambda: "2099-01-01T00:00:00Z")
    with pytest.raises(ValueError):
        operational_pilot.run_operational_pilot(tmp_path / "pilot")


def test_fixed_pilot_cannot_reference_an_unrelated_system_plan(tmp_path, monkeypatch):
    def other_plan(*args, **kwargs):
        kwargs["ssp_href"] = "urn:synthetic:unrelated-ssp"
        return assurance.create_assurance_plan(*args, **kwargs)

    monkeypatch.setattr(operational_pilot, "create_assurance_plan", other_plan)
    with pytest.raises(ValueError):
        operational_pilot.run_operational_pilot(tmp_path / "pilot")


def test_reporting_missing_receipt_cannot_write_into_damaged_pilot(tmp_path):
    root = tmp_path.resolve()
    root.chmod(0o700)
    plan = root / "plan.json"
    plan.touch(mode=0o600)
    plan.write_bytes(PLAN)
    bundle = root / "pilot"
    operational_pilot.run_operational_pilot(bundle)
    (bundle / RECEIPT).rename(root / "saved.json")
    output = bundle / "attempt.json"
    status = cli.main([
        "pilot-attempt", str(plan), "--expected-sha256", PIN, "--slot", "1",
        "--outcome", "verification_failed", "--out", str(output),
    ])
    assert status == 2
    assert not output.exists()
