"""Synthetic pilot clocks check internal order, not trusted time or elapsed duration."""

import json
import shutil
from functools import partial
from hashlib import sha256

import pytest

from lurescope import inbox, operational_pilot, pilot, proof, shadow
from lurescope.pilot_attempt import make_attempt

PLAN = json.dumps({
    "schema": "lure-pilot-replication-plan-v1", "study_id": "ab" * 16,
    "slots": 1, "target_seconds": 60,
}).encode()


def _utc(second):
    return f"2099-01-01T00:00:{second:02d}Z"


def _set_clocks(patch, labels, report, gate):
    # Plan and run at :00, proofs at :01, signed evidence at :08, receipt at :09.
    plan = iter([_utc(0)])
    patch.setattr(pilot, "_timestamp", lambda: next(plan, gate))
    patch.setattr(inbox, "_timestamp", lambda: _utc(0))
    patch.setattr(proof, "_timestamp", lambda: _utc(1))
    patch.setattr(operational_pilot, "_timestamp", lambda: _utc(9))
    patch.setattr(
        operational_pilot, "create_lureeval_receipt",
        partial(operational_pilot.create_lureeval_receipt, generated_at=_utc(8)),
    )

    # Shadow stamps an initial report, then each append and its refreshed report.
    # The real producer binds those exact log bytes into the gate and signature.
    stamps = [_utc(1)]
    for label in labels:
        stamps.extend((label, label))
    stamps[-1] = report
    ticks = iter(stamps)
    patch.setattr(shadow, "_timestamp", lambda: next(ticks, report))


def _check_produced_times(bundle, labels, report, gate):
    lines = (bundle / "analyst-labels.jsonl").read_bytes().splitlines()
    assert [json.loads(line)["labeled_at"] for line in lines] == labels
    assert json.loads((bundle / "shadow-report.json").read_bytes())["generated_at"] == report
    assert json.loads((bundle / "pilot-gate.json").read_bytes())["generated_at"] == gate


def _attempt(bundle):
    receipt = (bundle / "operational-pilot-receipt.json").read_bytes()
    return make_attempt(
        PLAN, sha256(PLAN).hexdigest(), 1,
        bundle=bundle, receipt_sha256=sha256(receipt).hexdigest(),
    )


@pytest.mark.parametrize(("seconds", "report_at", "gate_at"), [
    pytest.param([2, 2, 2, 2, 7], 5, 6, id="label-after-report-and-gate"),
    pytest.param([2, 2, 2, 2, 5], 4, 6, id="label-after-report-before-gate"),
    pytest.param([2, 3, 2, 4, 4], 5, 6, id="label-clock-went-backwards"),
    pytest.param([0, 2, 2, 2, 2], 5, 6, id="review-before-proof"),
    pytest.param([2, 2, 2, 2, 2], 5, 4, id="gate-before-report"),
    pytest.param([2, 2, 2, 2, 2], 5, 9, id="signature-before-gate"),
])
def test_inconsistent_clocks_cannot_publish_or_earn_verified(
    tmp_path, monkeypatch, seconds, report_at, gate_at,
):
    output = tmp_path.resolve() / "pilot"
    saved = tmp_path.resolve() / "evidence"
    labels = [_utc(second) for second in seconds]
    report, gate = _utc(report_at), _utc(gate_at)
    verify = operational_pilot.verify_operational_pilot

    def retain_and_verify(staging):
        # Preserve the complete candidate for independent replay before atomic cleanup.
        shutil.copytree(staging, saved)
        return verify(staging)

    with monkeypatch.context() as patch:
        _set_clocks(patch, labels, report, gate)
        patch.setattr(operational_pilot, "verify_operational_pilot", retain_and_verify)
        with pytest.raises(ValueError):
            operational_pilot.run_operational_pilot(output)
    assert not output.exists()
    _check_produced_times(saved, labels, report, gate)
    with pytest.raises(ValueError):
        _attempt(saved)


def test_equal_instants_in_different_zones_do_not_require_a_trusted_clock(tmp_path, monkeypatch):
    bundle = tmp_path.resolve() / "pilot"
    labels = [_utc(2), "2099-01-01T05:30:02+05:30", _utc(2), _utc(2), "2098-12-31T18:00:02-06:00"]
    with monkeypatch.context() as patch:
        _set_clocks(patch, labels, _utc(2), _utc(2))
        operational_pilot.run_operational_pilot(bundle)
    _check_produced_times(bundle, labels, _utc(2), _utc(2))
    attempt = _attempt(bundle)
    assert attempt["outcome"] == "verified"
    assert attempt["elapsed_seconds"] is None
