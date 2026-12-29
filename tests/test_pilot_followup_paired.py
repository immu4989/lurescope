"""Reconcile private coordinator follow-up across revisions of real Scope returns."""

import json
from hashlib import sha256

import pytest

from lurescope.pilot_attempt import make_attempt


def _wire(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()


PLAN = _wire({
    "schema": "lure-pilot-replication-plan-v1",
    "study_id": "cd" * 16,
    "slots": 11,
    "target_seconds": 60,
})
PIN = sha256(PLAN).hexdigest()
MISSING = [1, 3, 5, 6, 7, 8, 9, 11]


@pytest.fixture(scope="module")
def bench():
    module = pytest.importorskip("lurebench.pilot_replication")
    if not hasattr(module, "replication_accounting"):
        pytest.skip("requires LureBench pilot follow-up support")
    return module


def _attempt(slot, **options):
    raw = _wire(make_attempt(PLAN, PIN, slot, **options))
    return raw, sha256(raw).hexdigest()


@pytest.fixture(scope="module")
def pilots(bench, tmp_path_factory):
    from lurescope.operational_pilot import run_operational_pilot

    root = tmp_path_factory.mktemp("followup").resolve()
    bundles = {}
    for slot in (2, 10):
        bundle = root / str(slot)
        run_operational_pilot(bundle)
        receipt = (bundle / "operational-pilot-receipt.json").read_bytes()
        bundles[slot] = {"bundle": bundle, "receipt_sha256": sha256(receipt).hexdigest()}
    return bundles


@pytest.fixture
def returns(pilots):
    return {
        10: _attempt(10, **pilots[10]),
        4: _attempt(4, outcome="setup_failed"),
        2: _attempt(2, **pilots[2]),
    }


def _check(bench, returns, *, missing, untimed):
    attempts = list(returns.values())
    lines = "".join(f"{slot}:{returns[slot][1]}\n" for slot in sorted(returns))
    evidence = sha256(lines.encode("ascii")).hexdigest()
    summary, private = bench.replication_accounting(PLAN, PIN, attempts)
    assert _wire(private) == _wire({
        "schema": "lure-pilot-followup-v1",
        "plan_sha256": PIN,
        "evidence_sha256": evidence,
        "missing_slots": missing,
        "untimed_verified_slots": untimed,
    })
    assert summary["evidence_sha256"] == evidence
    assert _wire(summary) == _wire(bench.replication_report(PLAN, PIN, attempts[::-1]))
    return summary


def test_only_the_coordinator_gets_slot_lists(bench, returns, capsys):
    summary = _check(bench, returns, missing=MISSING, untimed=[2, 10])
    # Freeze the public v1 shape independently of the summary-only wrapper.
    assert _wire(summary) == _wire({
        "schema": "lure-pilot-replication-v1",
        "plan_sha256": PIN,
        "evidence_sha256": summary["evidence_sha256"],
        "slots": 11,
        "target_seconds": 60,
        "reported": 3,
        "missing": 8,
        "outcomes": {
            "verified": 2, "setup_failed": 1, "run_failed": 0,
            "verification_failed": 0, "stopped": 0,
        },
        "verified_timing": {"within_target": 0, "over_target": 0, "unknown": 2},
        "possible_verified": {"low": 2, "high": 10},
        "possible_within_target": {"low": 0, "high": 10},
    })
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize(("held", "missing", "untimed", "upper"), [
    (4, [1, 3, 4, 5, 6, 7, 8, 9, 11], [2, 10], 11),
    (10, [1, 3, 5, 6, 7, 8, 9, 10, 11], [2], 10),
])
def test_withheld_return_becomes_missing_until_restored(
    bench, returns, held, missing, untimed, upper,
):
    original = _check(bench, returns, missing=MISSING, untimed=[2, 10])
    withheld = returns.pop(held)
    partial = _check(bench, returns, missing=missing, untimed=untimed)
    assert partial["evidence_sha256"] != original["evidence_sha256"]
    assert partial["possible_within_target"] == {"low": 0, "high": upper}
    returns[held] = withheld
    assert _check(bench, returns, missing=MISSING, untimed=[2, 10]) == original


def test_equal_counts_do_not_identify_which_untimed_return_is_missing(bench, returns):
    without_two = _check(
        bench, {4: returns[4], 10: returns[10]}, missing=sorted([*MISSING, 2]), untimed=[10],
    )
    without_ten = _check(
        bench, {4: returns[4], 2: returns[2]}, missing=sorted([*MISSING, 10]), untimed=[2],
    )
    assert without_two["evidence_sha256"] != without_ten["evidence_sha256"]
    assert without_two == dict(without_ten, evidence_sha256=without_two["evidence_sha256"])


def test_supplying_the_original_time_replaces_one_return_not_the_pilot(bench, returns, pilots):
    untimed = returns[10]
    timed = _attempt(10, **pilots[10], elapsed_seconds=60)
    with pytest.raises(ValueError):
        bench.replication_accounting(PLAN, PIN, [*returns.values(), timed])
    returns[10] = (timed[0], untimed[1])
    with pytest.raises(ValueError):
        bench.replication_accounting(PLAN, PIN, list(returns.values()))

    returns[10] = timed
    updated = _check(bench, returns, missing=MISSING, untimed=[2])
    assert updated["verified_timing"] == {"within_target": 1, "over_target": 0, "unknown": 1}
    assert updated["possible_within_target"] == {"low": 1, "high": 10}

    # A different reported time in the same bucket changes both evidence pins,
    # even when neither aggregate counts nor private membership can distinguish it.
    returns[10] = _attempt(10, **pilots[10], elapsed_seconds=59)
    changed = _check(bench, returns, missing=MISSING, untimed=[2])
    assert changed["evidence_sha256"] != updated["evidence_sha256"]
    assert changed == dict(updated, evidence_sha256=changed["evidence_sha256"])
