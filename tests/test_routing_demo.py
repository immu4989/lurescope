"""Run one offline Shadow draw, then check both referral comparisons."""

import hashlib
import json
import os
import secrets
import socket
import stat
from pathlib import Path

import pytest

from lurescope import operational_pilot, shadow, unrouted
from scripts import run_routing_demo as demo


def _read(path):
    return json.loads(path.read_bytes())


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def paired(monkeypatch):
    pytest.importorskip("lurebench.finite_audit")
    producer = pytest.importorskip("lurebench.routing_bounds")

    def offline(*args, **kwargs):
        pytest.fail("routing demo attempted network access")

    monkeypatch.setattr(socket, "socket", offline)
    return producer


def test_one_draw_two_scenarios(tmp_path, paired, monkeypatch, capsys):
    out = tmp_path / "private-demo"
    bundle, plan, draw = out / "shadow", out / "plan.json", out / "draw.json"
    routed = out / "routed-labels.jsonl"
    low_truth, routed_truth = {}, {}
    run_shadow = shadow.run_shadow_inbox

    def observe(inputs, destination, **options):
        assert options["detector_name"] == "heuristic-v0"
        fixtures = operational_pilot.DEFAULT_FIXTURE_DIR
        contract = operational_pilot.FIXTURE_CONTRACT
        assert {path for path in inputs if not path.is_relative_to(out)} == {
            fixtures / name for name in contract
        }
        run = run_shadow(inputs, destination, **options)
        assert run.inbox.summary["risk_counts"] == {"high": 1, "review": 3, "low": 20}
        for item in run.inbox.items:
            source = Path(item.source)
            truth = low_truth if item.risk_tier == "low" else routed_truth
            truth[item.case_id] = (
                contract[source.name]["label"] if source.parent == fixtures else "benign"
            )
        return run

    limits = []
    randbelow = secrets.randbelow

    def observe_draw(limit):
        assert plan.is_file() and not routed.exists()
        limits.append(limit)
        return randbelow(limit)

    monkeypatch.setattr(shadow, "run_shadow_inbox", observe)
    monkeypatch.setattr(secrets, "randbelow", observe_draw)
    assert demo.main(["--out", str(out)]) == 0
    captured = capsys.readouterr()
    assert not captured.err
    assert limits == list(range(20, 8, -1))
    assert (bundle / "analyst-labels.jsonl").read_bytes() == b""
    assert not list(out.rglob("*.eml"))
    if os.name == "posix":
        for path in [out, *out.rglob("*")]:
            assert not path.is_symlink()
            assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600)

    pins = _read(out / "pins.json")
    assert _digest(out / "protocol.txt") == pins["protocol_sha256"]
    assert _read(plan)["protocol_sha256"] == pins["protocol_sha256"]
    assert _digest(plan) == pins["plan_sha256"] == _read(draw)["plan_sha256"]
    assert _digest(draw) == pins["draw_sha256"]
    assert _digest(routed) == pins["routed_labels_sha256"]
    events, _ = shadow.load_analyst_labels(routed, allowed_case_ids=set(routed_truth))
    assert [(e["case_id"], e["label"]) for e in events] == sorted(routed_truth.items())
    selected = _read(draw)["case_ids"]
    assert len(set(selected)) == 12 and set(selected) <= low_truth.keys()
    # The packaged missed case may be adjudicated, unresolved or not selected.
    reviewed = [(key, low_truth[key]) for key in selected[:-2]]
    reviewed.append((selected[-2], "uncertain"))
    expected = {
        "synthetic_only": True, "scope": "processed_unique_in_this_frozen_run_only",
        "sources_authenticated": False, "confidence_bps": 9500,
        "frame": {"candidates": 25, "duplicates": 1, "failed": 0, "routed": 4, "unrouted": 20},
        "routed_reviews": {"fraud": 3, "benign": 1, "uncertain": 0, "missing": 0,
                           "events": 4, "revisions": 0},
    }
    for name, decisions in (("routed_census_only", []), ("with_unrouted_audit", reviewed)):
        site = out / name
        labels, report = site / "sample-labels.jsonl", site / "report.json"
        assert pins[name] == {"labels_sha256": _digest(labels), "report_sha256": _digest(report)}
        events, _ = shadow.load_analyst_labels(labels, allowed_case_ids=set(selected))
        assert [(e["case_id"], e["label"]) for e in events] == decisions
        evidence = bundle, plan, draw, labels, report
        verified = unrouted.verify(
            *evidence, expected_plan_sha256=pins["plan_sha256"],
            expected_draw_sha256=pins["draw_sha256"],
            expected_labels_sha256=pins[name]["labels_sha256"],
        )
        assert verified["report_sha256"] == pins[name]["report_sha256"]
        assessment = unrouted.routing(
            *evidence, routed, expected_report_sha256=pins[name]["report_sha256"],
            expected_routed_labels_sha256=pins["routed_labels_sha256"],
        )
        assert _read(site / "assessment.json") == assessment
        fraud = sum(label == "fraud" for _, label in decisions)
        result = paired.routing_bounds(
            20, 12, fraud, 2 if decisions else 12,
            routed_fraud=3, routed_benign=1, routed_unresolved=0,
        )
        assert assessment["result"] == result
        assert assessment["frame"] == expected["frame"]
        assert assessment["routed_reviews"] == expected["routed_reviews"]
        expected[name] = {
            "sample_reviews": {"fraud": fraud, "benign": 10 - fraud if decisions else 0,
                               "uncertain": int(bool(decisions)), "missing": 12 - len(decisions),
                               "events": len(decisions), "revisions": 0},
            "missed_fraud": result["counts"]["fn"], "rates": result["rates"],
        }
    assert captured.out == json.dumps(expected, sort_keys=True) + "\n"
    before, after = expected["routed_census_only"], expected["with_unrouted_audit"]
    assert before["missed_fraud"] == {"low": 0, "high": 20}
    assert after["missed_fraud"]["high"] < 20
    assert before["rates"]["precision"] == after["rates"]["precision"]


@pytest.mark.parametrize("operation", ["verify_draw", "verify", "routing"])
def test_private_failure(tmp_path, paired, monkeypatch, capsys, operation):
    out = tmp_path / "private-demo"

    def fail(*args, **kwargs):
        if operation == "routing":
            raise ValueError(str(out))
        return {"mismatch": str(out)}

    monkeypatch.setattr(unrouted, operation, fail)
    with pytest.raises(SystemExit) as exc:
        demo.main(["--out", str(out)])
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out and str(out) not in captured.err
    assert not (out / "pins.json").exists()


@pytest.mark.parametrize("kind", ["existing", "symlink", "parent", "mailbox"])
def test_requires_fresh_private_output_only(tmp_path, capsys, kind):
    existing = tmp_path / "private"
    existing.mkdir()
    out = existing
    if kind in ("symlink", "parent"):
        out = tmp_path / "linked"
        out.symlink_to(existing, target_is_directory=True)
        if kind == "parent":
            out /= "new"
    args = ["--out", str(out)]
    if kind == "mailbox":
        args = ["--out", str(existing / "new"), "--mailbox", str(existing)]
    with pytest.raises(SystemExit) as exc:
        demo.main(args)
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out and str(tmp_path) not in captured.err
    assert not list(existing.iterdir())
