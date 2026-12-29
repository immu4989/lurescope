"""The opt-in rehearsal reconciles private evidence and publishes only counts."""

import json
import socket
import sys
import tempfile
from hashlib import sha256
from pathlib import Path
from stat import S_IMODE
from types import SimpleNamespace

import pytest

from scripts import run_replication_demo as demo


def test_followup_only_producer_cannot_start_addendum(monkeypatch, capsys):
    producer = SimpleNamespace(replication_accounting=dict, replication_report=dict)
    monkeypatch.setitem(sys.modules, "lurebench.pilot_replication", producer)
    monkeypatch.setattr(demo, "TemporaryDirectory", lambda: pytest.fail("unexpected staging"))
    assert demo.main(["--addendum"]) == 2
    out, err = capsys.readouterr()
    assert not out and "addendum" in err and "LureBench" in err


@pytest.fixture
def paired(monkeypatch, tmp_path):
    producer = pytest.importorskip("lurebench.pilot_replication")
    if not hasattr(producer, "addendum_report"):
        pytest.skip("paired LureBench with pilot addendum support required")
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    def network(*args, **kwargs):
        pytest.fail("unexpected network access")

    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, network)
    return producer


def _private(path, pin=None):
    path = Path(path)
    assert S_IMODE(path.parent.stat().st_mode) == 0o700
    assert S_IMODE(path.stat().st_mode) == 0o600
    raw = path.read_bytes()
    if pin is not None:
        assert sha256(raw).hexdigest() == pin
    return raw


def _rows(args, flag):
    rows = {}
    for i, arg in enumerate(args):
        if arg == flag:
            row = json.loads(_private(args[i + 1], args[i + 2]))
            assert row["slot"] not in rows
            rows[row["slot"]] = row
    return rows


def test_addendum_replays_original_pilot_and_rejects_substitution(
    paired, monkeypatch, capsys, tmp_path,
):
    from lurebench import cli as bench

    aggregate = bench.main
    calls = []

    def observe(args):
        if "--cutoff" not in args:
            return aggregate(args)
        i = args.index("--cutoff")
        cutoff = _private(args[i + 1], args[i + 2])
        original = _rows(args, "--attempt")
        updates = _rows(args, "--supplement")
        saved = _private(args[args.index("--verify") + 1]) if "--verify" in args else None
        status = aggregate(args)
        calls.append(SimpleNamespace(status=status, cutoff=cutoff, original=original,
                                     updates=updates, saved=saved))
        return status

    monkeypatch.setattr(bench, "main", observe)
    assert demo.main(["--addendum"]) == 0
    out, err = capsys.readouterr()
    assert not err and not list(tmp_path.iterdir())
    assert [call.status for call in calls] == [0, 0, 2, 2]
    first, replay, omitted, swapped = calls
    original, updates = first.original, first.updates
    assert all(c.cutoff == first.cutoff and c.original == original for c in calls)
    assert first.saved is None and json.loads(replay.saved)["cutoff"] == json.loads(first.cutoff)
    assert original[2]["elapsed_seconds"] is None and 5 not in original
    assert set(updates) == {2, 5}
    assert updates[2] == dict(original[2], elapsed_seconds=121)
    assert updates[5]["outcome"] == "run_failed"
    assert replay.updates == updates and list(replay.updates) == list(reversed(updates))
    assert omitted.updates == {2: updates[2]} and omitted.saved == replay.saved

    # The negative control must isolate substitution, not reuse or stale replay bytes.
    replacement = swapped.updates[2]["manifest_sha256"]
    assert replacement not in {row["manifest_sha256"] for row in original.values()}
    assert swapped.updates == {2: dict(updates[2], manifest_sha256=replacement), 5: updates[5]}
    assert swapped.saved is None

    before = {
        "slots": 5, "target_seconds": 120, "reported": 4, "missing": 1,
        "outcomes": {"verified": 2, "setup_failed": 1, "run_failed": 0,
                     "verification_failed": 0, "stopped": 1},
        "verified_timing": {"within_target": 1, "over_target": 0, "unknown": 1},
        "possible_verified": {"low": 2, "high": 3},
        "possible_within_target": {"low": 1, "high": 3},
    }
    after = {
        **before, "reported": 5, "missing": 0,
        "outcomes": {**before["outcomes"], "run_failed": 1},
        "verified_timing": {"within_target": 1, "over_target": 1, "unknown": 0},
        "possible_verified": {"low": 2, "high": 2},
        "possible_within_target": {"low": 1, "high": 1},
    }
    expected = {
        "synthetic": True, "cutoff": before, "supplemented": after,
        "late_returns": 1, "times_supplied": 1,
        "replay": "matched", "substitution": "rejected",
    }
    assert out == json.dumps(expected, sort_keys=True, separators=(",", ":")) + "\n"


def test_stale_evidence_with_correct_counts_cannot_publish_success(
    paired, monkeypatch, capsys, tmp_path,
):
    report = paired.addendum_report
    injected = False

    def stale(*args, **kwargs):
        nonlocal injected
        result = report(*args, **kwargs)
        result["supplemented"]["evidence_sha256"] = result["cutoff"]["evidence_sha256"]
        injected = True
        return result

    monkeypatch.setattr(paired, "addendum_report", stale)
    assert demo.main(["--addendum"]) == 2
    out, err = capsys.readouterr()
    assert injected and not out and not list(tmp_path.iterdir())
    assert err == ("Synthetic pilot rehearsal failed. Check both source versions and "
                   "private temporary storage.\n")
