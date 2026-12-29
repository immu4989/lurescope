"""The rehearsal must expose counts, not private artifacts or partial success."""

import json
import socket
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import run_replication_demo as demo


@pytest.mark.parametrize("producer", [None, SimpleNamespace(replication_report=dict)],
                         ids=["missing-module", "summary-only"])
def test_demo_requires_replication_support_before_creating_evidence(monkeypatch, capsys, producer):
    monkeypatch.setitem(sys.modules, "lurebench.pilot_replication", producer)
    monkeypatch.setattr(demo, "TemporaryDirectory", lambda: pytest.fail("unexpected staging"))
    assert demo.main([]) == 2
    out, err = capsys.readouterr()
    assert not out and "pilot-replication" in err and "follow-up" in err


def test_demo_takes_no_paths_or_provider_options(capsys):
    assert demo.main(["--out", "PRIVATE"]) == 2
    out, err = capsys.readouterr()
    assert not out and err and "PRIVATE" not in err


def test_failed_control_suppresses_results_and_cleans_up(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(demo, "_supports_followup", lambda: True)

    def failed(root):
        (root / "private").touch()
        raise ValueError("PRIVATE")

    monkeypatch.setattr(demo, "_run", failed)
    assert demo.main([]) == 2
    out, err = capsys.readouterr()
    assert not out and err and "PRIVATE" not in err
    assert not list(tmp_path.iterdir())


@pytest.fixture
def paired():
    producer = pytest.importorskip("lurebench.pilot_replication")
    if not hasattr(producer, "replication_accounting"):
        pytest.skip("paired LureBench with coordinator follow-up required")
    return producer


def test_demo_retains_every_slot_offline_and_rejects_duplicate(
    monkeypatch, capsys, tmp_path, paired,
):
    from lurebench import cli as bench

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    def network(*args, **kwargs):
        pytest.fail("rehearsal attempted network access")

    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, network)

    aggregate = bench.main
    replays = []

    def observe(args):
        checks = tuple(flag for flag in ("--verify", "--verify-followup") if flag in args)
        status = aggregate(args)
        if checks:
            rows = [json.loads(Path(args[i + 1]).read_bytes())
                    for i, arg in enumerate(args) if arg == "--attempt"]
            for row in rows:
                if row["slot"] == 3:
                    assert row["outcome"] == "setup_failed"
            replays.append((checks, tuple(row["slot"] for row in rows), status))
        return status

    monkeypatch.setattr(bench, "main", observe)
    assert demo.main([]) == 0
    out, err = capsys.readouterr()
    assert not err and not list(tmp_path.iterdir())
    assert replays == [
        (("--verify", "--verify-followup"), (4, 3, 2, 1), 0),
        (("--verify",), (1, 2, 4), 2),
        (("--verify-followup",), (1, 2, 4), 2),
    ]
    expected = {
        "synthetic": True, "slots": 5, "reported": 4, "missing": 1, "target_seconds": 120,
        "outcomes": {"verified": 2, "setup_failed": 1, "run_failed": 0,
                     "verification_failed": 0, "stopped": 1},
        "verified_timing": {"within_target": 1, "over_target": 0, "unknown": 1},
        "possible_verified": {"low": 2, "high": 3},
        "possible_within_target": {"low": 1, "high": 3},
        "replay": "matched", "duplicate": "rejected",
    }
    assert json.loads(out) == expected
    assert out == json.dumps(expected, sort_keys=True, separators=(",", ":")) + "\n"


def test_demo_rejects_consistently_wrong_private_roster(monkeypatch, capsys, tmp_path, paired):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    accounting = paired.replication_accounting

    def swapped(*args, **kwargs):
        report, followup = accounting(*args, **kwargs)
        # Even if a producer replays its own error, the counts alone cannot catch it.
        followup.update(missing_slots=[2], untimed_verified_slots=[5])
        return report, followup

    monkeypatch.setattr(paired, "replication_accounting", swapped)
    assert demo.main([]) == 2
    out, err = capsys.readouterr()
    assert not out and not list(tmp_path.iterdir())
    assert err == ("Synthetic pilot rehearsal failed. Check both source versions and "
                   "private temporary storage.\n")
