"""Exercise the private synthetic audit with the paired source checkouts."""

import hashlib
import json
import os
import socket

import pytest

from lurescope.operational_pilot import verify_operational_pilot
from lurescope.shadow import load_analyst_labels
from scripts import run_unrouted_audit_demo as demo


def test_synthetic_unresolved_census(tmp_path, monkeypatch, capsys):
    finite = pytest.importorskip("lurebench.finite_audit")

    def offline(*args, **kwargs):
        pytest.fail("synthetic audit attempted network access")

    monkeypatch.setattr(socket, "socket", offline)
    out = tmp_path / "private-demo"
    assert demo.main(["--out", str(out)]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert json.loads(captured.out) == {
        "population": 1,
        "sample": 1,
        "confirmed": 0,
        "unresolved": 1,
        "cleared": 0,
        "possible": 1,
        "upper_total": 1,
    }

    pilot = out / "synthetic-pilot"
    assert verify_operational_pilot(pilot)["status"] == "verified"
    if os.name == "posix":
        assert out.stat().st_mode & 0o777 == 0o700
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in out.iterdir() if p != pilot)
    pins = json.loads((out / "pins.json").read_bytes())
    labels = out / "audit-labels.jsonl"
    assert pins.pop("labels_sha256") == hashlib.sha256(labels.read_bytes()).hexdigest()
    assert pins == {
        path.stem + "_sha256": hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (out / "protocol.txt", out / "plan.json", out / "draw.json")
    }
    plan = json.loads((out / "plan.json").read_bytes())
    assert plan["protocol_sha256"] == pins["protocol_sha256"]
    draw = json.loads((out / "draw.json").read_bytes())
    assert draw["offsets"] == [0]  # The only possible outcome of randbelow(1).
    events, latest = load_analyst_labels(labels, allowed_case_ids=set(draw["case_ids"]))
    assert len(events) == 1 and list(latest) == draw["case_ids"]
    assert events[0]["label"] == "uncertain"
    report = json.loads((out / "report.json").read_bytes())
    assert report["labels_sha256"] == hashlib.sha256(labels.read_bytes()).hexdigest()
    assert report["plan_sha256"] == pins["plan_sha256"]
    assert report["draw_sha256"] == pins["draw_sha256"]
    assert report["bound"] == finite.audit_bound(1, 1, 0, 1)
    assert report["reviews"] == {
        "fraud": 0,
        "benign": 0,
        "uncertain": 1,
        "missing": 0,
        "events": 1,
        "revisions": 0,
    }


def test_rejects_existing_directory_without_echoing_path(tmp_path, capsys):
    out = tmp_path / "private-existing"
    out.mkdir()
    with pytest.raises(SystemExit) as exc:
        demo.main(["--out", str(out)])
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out and str(out) not in captured.err
    assert not list(out.iterdir())
