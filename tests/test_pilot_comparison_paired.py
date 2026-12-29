"""Compare two pinned synthetic rosters using real Scope pilot verifications."""

import json
from hashlib import sha256

import pytest

from lurescope.pilot_attempt import make_attempt


def _encode(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _digest(raw):
    return sha256(raw).hexdigest()


def _plan(study_id):
    return _encode({
        "schema": "lure-pilot-replication-plan-v1",
        "study_id": study_id,
        "slots": 6,
        "target_seconds": 60,
    })


BASELINE = _plan("ab" * 16)
CANDIDATE = _plan("cd" * 16)


def _pairing(candidate_slots):
    return _encode({
        "schema": "lure-pilot-pairing-v1",
        "baseline_plan_sha256": _digest(BASELINE),
        "candidate_plan_sha256": _digest(CANDIDATE),
        "baseline_revision_sha256": _digest(b"synthetic baseline revision"),
        "candidate_revision_sha256": _digest(b"synthetic candidate revision"),
        "pairs": [
            {
                "baseline_slot": slot,
                "candidate_slot": candidate_slots[slot - 1],
                "first": "candidate" if slot in (2, 5) else "baseline",
            }
            for slot in (3, 5, 1, 4, 6, 2)
        ],
    })


PAIRING = _pairing((2, 3, 1, 5, 6, 4))
PIN = _digest(PAIRING)


@pytest.fixture(scope="module")
def compare():
    return pytest.importorskip("lurebench.pilot_comparison").comparison_report


@pytest.fixture(scope="module")
def pilots(compare, tmp_path_factory):
    from lurescope.operational_pilot import run_operational_pilot

    root = tmp_path_factory.mktemp("comparison").resolve()
    bundles = []
    for index in range(7):
        bundle = root / str(index)
        run_operational_pilot(bundle)
        receipt = (bundle / "operational-pilot-receipt.json").read_bytes()
        bundles.append({"bundle": bundle, "receipt_sha256": _digest(receipt)})
    return bundles


def _attempt(plan, slot, **options):
    raw = _encode(make_attempt(plan, _digest(plan), slot, **options))
    return raw, _digest(raw)


@pytest.fixture(scope="module")
def returns(pilots):
    baseline = [
        _attempt(BASELINE, 1, **pilots[0], elapsed_seconds=60),
        _attempt(BASELINE, 2, outcome="setup_failed"),
        _attempt(BASELINE, 3, outcome="run_failed", elapsed_seconds=10),
        _attempt(BASELINE, 4, **pilots[1], elapsed_seconds=55),
        _attempt(BASELINE, 5, **pilots[2], elapsed_seconds=45),
        _attempt(BASELINE, 6, **pilots[3]),
    ]
    # In matched order: failed, 55s, 60s, missing, missing, 40s.
    candidate = [
        _attempt(CANDIDATE, 4, **pilots[4], elapsed_seconds=40),
        _attempt(CANDIDATE, 1, **pilots[5], elapsed_seconds=60),
        _attempt(CANDIDATE, 2, outcome="verification_failed"),
        _attempt(CANDIDATE, 3, **pilots[6], elapsed_seconds=55),
    ]
    return baseline, candidate


def _binding(plan, attempts):
    rows = sorted((json.loads(raw)["slot"], pin) for raw, pin in attempts)
    evidence = "".join(f"{slot}:{pin}\n" for slot, pin in rows)
    return {
        "schema": "lure-pilot-replication-v1",
        "plan_sha256": _digest(plan),
        "evidence_sha256": _digest(evidence.encode("ascii")),
        "slots": 6,
        "target_seconds": 60,
    }


def test_public_comparison_contains_only_pinned_aggregates(compare, returns, capsys):
    baseline, candidate = returns
    expected = {
        "schema": "lure-pilot-comparison-v1",
        "pairing_sha256": PIN,
        "slots": 6,
        "target_seconds": 60,
        "planned_first": {"baseline": 4, "candidate": 2},
        "baseline": {
            **_binding(BASELINE, baseline),
            "reported": 6,
            "missing": 0,
            "outcomes": {
                "verified": 4, "setup_failed": 1, "run_failed": 1,
                "verification_failed": 0, "stopped": 0,
            },
            "verified_timing": {"within_target": 3, "over_target": 0, "unknown": 1},
            "possible_verified": {"low": 4, "high": 4},
            "possible_within_target": {"low": 3, "high": 4},
        },
        "candidate": {
            **_binding(CANDIDATE, candidate),
            "reported": 4,
            "missing": 2,
            "outcomes": {
                "verified": 3, "setup_failed": 0, "run_failed": 0,
                "verification_failed": 1, "stopped": 0,
            },
            "verified_timing": {"within_target": 3, "over_target": 0, "unknown": 0},
            "possible_verified": {"low": 3, "high": 5},
            "possible_within_target": {"low": 3, "high": 5},
        },
        "verified": {
            "gains": {"low": 2, "high": 2},
            "losses": {"low": 1, "high": 3},
            "change": {"low": -1, "high": 1},
            "both": 1, "neither": 0, "unresolved": 2,
        },
        "within_target": {
            "gains": {"low": 2, "high": 3},
            "losses": {"low": 1, "high": 3},
            "change": {"low": -1, "high": 2},
            "both": 0, "neither": 0, "unresolved": 3,
        },
    }
    # Exact projection excludes slot maps, study IDs, revision and per-return pins.
    report = compare(PAIRING, PIN, BASELINE, CANDIDATE, baseline, candidate)
    replay = compare(PAIRING, PIN, BASELINE, CANDIDATE, baseline[::-1], candidate[::-1])
    assert _encode(report) == _encode(replay) == _encode(expected)
    assert len(_encode(report)) <= 4096
    assert capsys.readouterr() == ("", "")


def test_same_returns_different_assignment_requires_its_own_pin(compare, returns):
    identity = _pairing((1, 2, 3, 4, 5, 6))
    with pytest.raises(ValueError):
        compare(identity, PIN, BASELINE, CANDIDATE, *returns)
    matched = compare(PAIRING, PIN, BASELINE, CANDIDATE, *returns)
    aligned = compare(identity, _digest(identity), BASELINE, CANDIDATE, *returns)
    assert aligned["baseline"] == matched["baseline"]
    assert aligned["candidate"] == matched["candidate"]
    assert aligned["verified"] == {
        "gains": {"low": 1, "high": 1},
        "losses": {"low": 0, "high": 2},
        "change": {"low": -1, "high": 1},
        "both": 2, "neither": 1, "unresolved": 2,
    }


def test_cross_arm_reuse_rejected_even_outside_the_matched_pair(compare, pilots, capsys):
    # Baseline 1 is matched to candidate 2, not candidate 4.
    original = _attempt(BASELINE, 1, **pilots[0], elapsed_seconds=60)
    fresh = _attempt(CANDIDATE, 4, **pilots[4], elapsed_seconds=40)
    reused = _attempt(CANDIDATE, 4, **pilots[0], elapsed_seconds=40)
    manifest = json.loads(original[0])["manifest_sha256"]
    assert manifest == json.loads(reused[0])["manifest_sha256"]
    compare(PAIRING, PIN, BASELINE, CANDIDATE, [original], [fresh])
    with pytest.raises(ValueError) as error:
        compare(PAIRING, PIN, BASELINE, CANDIDATE, [original], [reused])
    private_pins = (manifest, PIN, original[1], reused[1], _digest(BASELINE), _digest(CANDIDATE))
    for private in private_pins:
        assert private not in str(error.value)
    assert capsys.readouterr() == ("", "")
