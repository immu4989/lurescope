"""Only synthetic counts may leave the matched pilot rehearsal."""

import json
import socket
import sys
import tempfile
from hashlib import sha256
from pathlib import Path
from stat import S_IMODE
from types import SimpleNamespace

import pytest

from scripts import run_pilot_comparison_demo as demo


@pytest.mark.parametrize("peer", [None, SimpleNamespace(comparison_report=None)])
def test_missing_comparison_stops_before_staging(peer, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "lurebench.pilot_comparison", peer)
    monkeypatch.setattr(demo, "TemporaryDirectory", lambda: pytest.fail("unexpected staging"))
    assert demo.main([]) == 2
    out, err = capsys.readouterr()
    assert not out and "reviewed LureBench" in err and "pilot-comparison" in err


@pytest.mark.parametrize("argv", [["PRIVATE"], ["--out", "PRIVATE"], ["--help"]])
def test_no_raw_inputs_or_options(argv, capsys):
    assert demo.main(argv) == 2
    out, err = capsys.readouterr()
    assert not out and err and "PRIVATE" not in err


def test_interrupted_demo_leaves_no_evidence(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(demo, "_supports_comparison", lambda: True)

    def interrupt(root):
        (root / "PRIVATE").touch()
        raise KeyboardInterrupt("PRIVATE")

    monkeypatch.setattr(demo, "_run", interrupt)
    assert demo.main([]) == 2
    out, err = capsys.readouterr()
    assert not out and err and "PRIVATE" not in err
    assert not list(tmp_path.iterdir())


@pytest.fixture
def paired(monkeypatch, tmp_path):
    producer = pytest.importorskip("lurebench.pilot_comparison")
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    def network(*args, **kwargs):
        pytest.fail("unexpected network access")

    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, network)
    return producer


def _private(path):
    path = Path(path)
    assert S_IMODE(path.parent.stat().st_mode) == 0o700
    assert S_IMODE(path.stat().st_mode) == 0o600
    return path.read_bytes()


def test_real_attempts_replay_and_cross_arm_control(paired, monkeypatch, capsys, tmp_path):
    from lurebench import cli as bench

    scope = demo.cli.main
    manifests = set()

    def pilot(args):
        status = scope(args)
        if args[:2] == ["pilot", "run"]:
            bundle = Path(args[args.index("--out") + 1])
            manifests.add(sha256(_private(bundle / "manifest.jsonl")).hexdigest())
        return status

    compare = bench.main
    calls = []

    def observe(args):
        assert args[0] == "pilot-comparison"
        pairing = _private(args[1])
        assert sha256(pairing).hexdigest() == args[args.index("--expected-sha256") + 1]
        rows = {}
        for i, arg in enumerate(args):
            if arg in ("--baseline-attempt", "--candidate-attempt"):
                raw = _private(args[i + 1])
                assert sha256(raw).hexdigest() == args[i + 2]
                row = json.loads(raw)
                rows[arg, row["slot"]] = row
        saved = _private(args[args.index("--verify") + 1]) if "--verify" in args else None
        status = compare(args)
        calls.append((status, rows, saved))
        return status

    monkeypatch.setattr(demo.cli, "main", pilot)
    monkeypatch.setattr(bench, "main", observe)
    assert demo.main([]) == 0
    out, err = capsys.readouterr()
    assert not err and not list(tmp_path.iterdir())
    assert [status for status, _, _ in calls] == [0, 0, 2, 2]
    (_, original, first), (_, replay, saved), (_, again, changed), (_, reused, last) = calls
    assert first is last is None
    assert saved.endswith(b"\n") and changed == saved[:-1]
    assert list(replay) == list(reversed(original))
    assert original == replay == again
    assert len(original) == 10
    assert len(manifests) == 7
    assert {row["manifest_sha256"] for row in original.values()} == manifests | {None}
    # The control must not be rejected because of a wrong plan, stale pin,
    # repeated slot or a saved summary: only the manifest is different.
    candidate = ("--candidate-attempt", 5)
    baseline = original["--baseline-attempt", 1]
    replacement = dict(original[candidate], manifest_sha256=baseline["manifest_sha256"])
    assert reused == {**original, candidate: replacement}
    assert reused != original

    expected = {
        "synthetic": True, "synthetic_revision_pins": True, "same_running_code": True,
        "slots": 6, "target_seconds": 60, "planned_first": {"baseline": 3, "candidate": 3},
        "baseline": {"reported": 6, "missing": 0, "verified": 4,
                     "within_target": 3, "untimed_verified": 1},
        "candidate": {"reported": 4, "missing": 2, "verified": 3,
                      "within_target": 3, "untimed_verified": 0},
        "verified": {
            "gains": {"low": 2, "high": 2}, "losses": {"low": 1, "high": 3},
            "change": {"low": -1, "high": 1}, "both": 1, "neither": 0, "unresolved": 2,
        },
        "within_target": {
            "gains": {"low": 2, "high": 3}, "losses": {"low": 1, "high": 3},
            "change": {"low": -1, "high": 2}, "both": 0, "neither": 0, "unresolved": 3,
        },
    }
    assert out == json.dumps(expected, sort_keys=True, separators=(",", ":")) + "\n"


@pytest.mark.parametrize("defect", ["wrong-counts", "accepts-reuse"])
def test_bad_producer_cannot_publish_partial_success(paired, monkeypatch, capsys, tmp_path, defect):
    compare = paired.comparison_report
    original = None

    def faulty(*args):
        nonlocal original
        try:
            report = compare(*args)
        except ValueError:
            if defect == "accepts-reuse" and original is not None:
                return original
            raise
        if defect == "wrong-counts":
            report["within_target"]["gains"]["high"] = 2
        original = report
        return report

    monkeypatch.setattr(paired, "comparison_report", faulty)
    assert demo.main([]) == 2
    out, err = capsys.readouterr()
    assert original is not None and not out and not list(tmp_path.iterdir())
    assert err == ("Synthetic pilot comparison failed. Check both source versions and "
                   "private temporary storage.\n")
