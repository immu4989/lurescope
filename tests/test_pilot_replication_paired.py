"""Replay pinned Scope attempts against a fixed synthetic roster in LureBench."""

import json
from hashlib import sha256

import pytest

from lurescope.pilot_attempt import make_attempt


def _encode(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _digest(raw):
    return sha256(raw).hexdigest()


PLAN = _encode({
    "schema": "lure-pilot-replication-plan-v1",
    "study_id": "0123456789abcdef" * 2,
    "slots": 10,
    "target_seconds": 60,
})
PIN = _digest(PLAN)


@pytest.fixture(scope="module")
def bench():
    return pytest.importorskip("lurebench.pilot_replication").replication_report


@pytest.fixture(scope="module")
def pilots(bench, tmp_path_factory):
    # Only load the pilot runtime once the paired producer is available.
    from lurescope.operational_pilot import run_operational_pilot

    root = tmp_path_factory.mktemp("replication").resolve()
    pilots = []
    for name in ("first", "second", "third"):
        bundle = root / name
        run_operational_pilot(bundle)
        receipt = (bundle / "operational-pilot-receipt.json").read_bytes()
        pilots.append({"bundle": bundle, "receipt_sha256": _digest(receipt)})
    return pilots


def _attempt(slot, **options):
    raw = _encode(make_attempt(PLAN, PIN, slot, **options))
    manifest = None
    if "bundle" in options:
        manifest = _digest((options["bundle"] / "manifest.jsonl").read_bytes())
    assert raw == _encode({
        "schema": "lure-pilot-attempt-v1",
        "plan_sha256": PIN,
        "slot": slot,
        "outcome": options.get("outcome", "verified"),
        "elapsed_seconds": options.get("elapsed_seconds"),
        "manifest_sha256": manifest,
    })
    return raw, _digest(raw)


def test_mixed_returns_preserve_the_planned_denominator_and_exact_evidence(bench, pilots):
    first, second, third = pilots
    attempts = [
        _attempt(1, outcome="setup_failed", elapsed_seconds=1),
        _attempt(2, **first, elapsed_seconds=60),
        _attempt(4, outcome="run_failed"),
        _attempt(5, **second, elapsed_seconds=61),
        _attempt(7, outcome="verification_failed", elapsed_seconds=60),
        _attempt(9, outcome="stopped"),
        _attempt(10, **third),
    ]
    # Slot 10 follows 9, not 1. Only the untimed success and the three missing
    # slots can add to the one known on-time success.
    evidence = "".join(
        f"{slot}:{pin}\n"
        for slot, (_, pin) in zip((1, 2, 4, 5, 7, 9, 10), attempts, strict=True)
    )
    expected = {
        "schema": "lure-pilot-replication-v1",
        "plan_sha256": PIN,
        "evidence_sha256": _digest(evidence.encode("ascii")),
        "slots": 10,
        "target_seconds": 60,
        "reported": 7,
        "missing": 3,
        "outcomes": {
            "verified": 3, "setup_failed": 1, "run_failed": 1,
            "verification_failed": 1, "stopped": 1,
        },
        "verified_timing": {"within_target": 1, "over_target": 1, "unknown": 1},
        "possible_verified": {"low": 3, "high": 6},
        "possible_within_target": {"low": 1, "high": 5},
    }
    assert _encode(bench(PLAN, PIN, attempts[::-1])) == _encode(expected)
    assert _encode(bench(PLAN, PIN, attempts)) == _encode(expected)


def test_substituted_plan_receipt_or_attempt_cannot_use_the_original_pin(bench, pilots):
    first, second, _ = pilots
    alternate = PLAN + b"\n"
    with pytest.raises(ValueError):
        make_attempt(alternate, PIN, 1, **first)
    with pytest.raises(ValueError):
        make_attempt(PLAN, PIN, 1, bundle=first["bundle"], receipt_sha256=second["receipt_sha256"])

    original = _attempt(1, **first, elapsed_seconds=61)
    replacement = _attempt(1, **second, elapsed_seconds=60)
    with pytest.raises(ValueError):
        bench(PLAN, PIN, [(replacement[0], original[1])])
    # Even a freshly pinned, semantically identical plan cannot take this return.
    with pytest.raises(ValueError):
        bench(alternate, _digest(alternate), [original])


def test_distinct_pinned_returns_cannot_reuse_a_slot_or_pilot(bench, pilots):
    original = _attempt(1, **pilots[0], elapsed_seconds=60)
    conflict = _attempt(1, outcome="stopped")
    reuse = _attempt(2, **pilots[0], elapsed_seconds=61)
    with pytest.raises(ValueError):
        bench(PLAN, PIN, [original, conflict])
    with pytest.raises(ValueError):
        bench(PLAN, PIN, [original, reuse])
