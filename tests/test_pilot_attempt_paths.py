"""Failure reports must leave recognizable pilot evidence alone, even without a receipt."""

import json
import sys
from hashlib import sha256

import pytest

import lurescope
from lurescope import cli

PLAN = json.dumps({
    "schema": "lure-pilot-replication-plan-v1", "study_id": "ab" * 16,
    "slots": 1, "target_seconds": 60,
}).encode()
PIN = sha256(PLAN).hexdigest()


@pytest.fixture
def report(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    root.chmod(0o700)
    plan = root / "plan.json"
    plan.touch(mode=0o600)
    plan.write_bytes(PLAN)
    directory = root / "private-output"
    directory.mkdir(mode=0o700)
    output = directory / "attempt.json"
    args = ["pilot-attempt", str(plan), "--expected-sha256", PIN, "--slot", "1",
            "--outcome", "verification_failed", "--out", str(output)]
    # Reporting must still work if the pilot runtime cannot be imported.
    monkeypatch.delattr(lurescope, "operational_pilot", raising=False)
    monkeypatch.setitem(sys.modules, "lurescope.operational_pilot", None)
    return output, args


@pytest.mark.parametrize("markers", [
    ("pilot-plan.json", "manifest.jsonl"),
    ("pilot-gate.json", "manifest.jsonl"),
    ("pilot-plan.json", "pilot-gate.json"),
    ("pilot-gate.md", "manifest.jsonl"),
])
def test_failure_refuses_partial_pilot_without_receipt(report, capsys, markers):
    output, args = report
    for name in markers:
        (output.parent / name).touch(mode=0o600)

    assert cli.main(args) == 2
    out, err = capsys.readouterr()
    assert not out and err and str(output.parent) not in err and PIN not in err
    assert {path.name for path in output.parent.iterdir()} == set(markers)


@pytest.mark.parametrize("names", [
    ("manifest.jsonl", "summary.json"),
    ("pilot-plan.json",),
    ("pilot-gate.json",),
])
def test_failure_allows_unrelated_directory_without_pilot_runtime(report, capsys, names):
    output, args = report
    for name in names:
        (output.parent / name).touch(mode=0o600)

    assert cli.main(args) == 0
    out, err = capsys.readouterr()
    assert not err
    raw = output.read_bytes()
    assert json.loads(out) == {
        "outcome": "verification_failed", "attempt_sha256": sha256(raw).hexdigest(),
    }
    assert json.loads(raw)["manifest_sha256"] is None
