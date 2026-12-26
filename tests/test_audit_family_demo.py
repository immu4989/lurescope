"""Offline end-to-end checks for the private, synthetic two-site exercise."""

import hashlib
import json
import os
import secrets
import socket
import stat

import pytest

from lurescope import audit_family, shadow, unrouted
from scripts import run_audit_family_demo as demo


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load(path):
    return json.loads(path.read_bytes())


@pytest.fixture
def paired(monkeypatch):
    finite = pytest.importorskip("lurebench.finite_audit")

    def offline(*args, **kwargs):
        pytest.fail("synthetic audit attempted network access")

    monkeypatch.setattr(socket, "socket", offline)
    return finite


def test_two_site_demo(tmp_path, paired, monkeypatch, capsys):
    out = tmp_path / "private-demo"
    sites = [out / "site-1", out / "site-2"]
    family = out / "family.json"
    summary = out / "summary.json"
    notices = set()
    run_shadow = shadow.run_shadow_inbox

    def observed_inbox(inputs, bundle, **options):
        assert options["detector_name"] == "heuristic-v0"
        assert all(path.is_relative_to(out) for path in inputs)
        run = run_shadow(inputs, bundle, **options)
        for message in run.discovery.messages:
            assert message.raw.startswith(b"Subject: Calendar reminder")
            assert message.raw not in notices
            notices.add(message.raw)
        return run

    limits = []
    randbelow = secrets.randbelow

    def observed_draw(limit):
        assert family.is_file()
        assert all(not (site / "audit-labels.jsonl").exists() for site in sites)
        limits.append(limit)
        return randbelow(limit)

    monkeypatch.setattr(shadow, "run_shadow_inbox", observed_inbox)
    monkeypatch.setattr(secrets, "randbelow", observed_draw)
    assert demo.main(["--out", str(out)]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert len(notices) == 20
    assert limits == [8, 7, 6, 12, 11, 10, 9, 8, 7, 6]
    budget = {
        "sites": 2, "confidence_bps": 9500, "site_confidence_bps": 9750,
        "coverage_floor_bps": 9500, "unused_alpha_bps": 0,
    }
    # The site limits are 6 and 5. Treating the samples as one draw would yield 8.
    totals = {
        "population": 20, "sample": 10, "confirmed": 0, "unresolved": 2,
        "cleared": 8, "possible": 2, "upper_total": 11,
        "upper_fraction": {"numerator": 11, "denominator": 20},
    }
    assert json.loads(captured.out) == {
        "synthetic_only": True, "budget": budget, "totals": totals, "sources_verified": False,
    }
    assert not list(out.rglob("*.eml"))
    if os.name == "posix":
        for path in [out, *out.rglob("*")]:
            assert not path.is_symlink()
            assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600)

    pins = _load(out / "pins.json")
    assert pins == {
        "protocol_sha256": _digest(out / "protocol.txt"),
        "family_sha256": _digest(family),
        "report_sha256": [_digest(site / "report.json") for site in sites],
        "summary_sha256": _digest(summary),
    }
    assert _load(family)["plans"] == [_load(site / "plan.json") for site in sites]
    reports = []
    for site, population, sample, report_pin in zip(
        sites, (8, 12), (3, 7), pins["report_sha256"], strict=True,
    ):
        bundle = site / "shadow"
        assert _load(bundle / "summary.json")["detector"] == "heuristic-v0"
        assert (bundle / "analyst-labels.jsonl").read_bytes() == b""
        plan, draw = site / "plan.json", site / "draw.json"
        assert _load(plan)["protocol_sha256"] == pins["protocol_sha256"]
        labels, report = site / "audit-labels.jsonl", site / "report.json"
        selected = _load(draw)["case_ids"]
        events, _ = shadow.load_analyst_labels(labels, allowed_case_ids=set(selected))
        assert [event["case_id"] for event in events] == selected[:len(events)]
        expected = ["benign", "benign", "uncertain"] if site == sites[0] else ["benign"] * 6
        assert [event["label"] for event in events] == expected
        assert unrouted.verify(bundle, plan, draw, labels, report, **_load(site / "pins.json")) == {
            "report_sha256": report_pin,
            "bound": paired.audit_bound(population, sample, 0, 1, 9750),
        }
        reports.append((report, report_pin))

    assert audit_family.verify(
        family, reports, summary, expected_family_sha256=pins["family_sha256"],
    ) == {
        "summary_sha256": pins["summary_sha256"],
        "budget": budget, "totals": totals, "sources_verified": False,
    }
    assert _load(summary)["schema"] == "lurescope-unrouted-family-v1"
    aggregate = family.read_text() + summary.read_text()
    for private in ('"case-', str(out), "site-1", "site-2", "Calendar reminder", "Team lunch"):
        assert private not in aggregate


@pytest.mark.parametrize(("module", "operation"), [
    (unrouted, "verify_draw"), (unrouted, "verify"), (audit_family, "verify"),
])
def test_replay_failure_is_private(tmp_path, paired, monkeypatch, capsys, module, operation):
    out = tmp_path / "private-demo"
    monkeypatch.setattr(module, operation, lambda *args, **kwargs: {"unexpected": str(out)})
    with pytest.raises(SystemExit) as exc:
        demo.main(["--out", str(out)])
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out and str(out) not in captured.err
    assert not (out / "pins.json").exists()


@pytest.mark.parametrize("kind", ["existing", "symlink", "parent", "bad-argument"])
def test_rejects_unsafe_output_without_echo(tmp_path, capsys, kind):
    directory = tmp_path / "private-directory"
    directory.mkdir()
    output = directory / "new" if kind == "bad-argument" else directory
    if kind in ("symlink", "parent"):
        output = tmp_path / "private-link"
        output.symlink_to(directory, target_is_directory=True)
        if kind == "parent":
            output /= "new"
    with pytest.raises(SystemExit) as exc:
        demo.main(["--ou" if kind == "bad-argument" else "--out", str(output)])
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out and str(tmp_path) not in captured.err
    assert not list(directory.iterdir())
